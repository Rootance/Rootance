//! RFC-003 application state. Each profile requires an explicit genesis schedule.
use crate::{
    chain_kernel::{
        AccountId, AccountState, CosePasskeyAlg, SignedPasskeyTx, SystemPrimitivePayload,
    },
    mtc_plants::{Hash256, OverlayMap},
    state_delta::{
        acct_state_key, global_state_key, state_db_key, NS_APP_COLLECTION, NS_APP_RECORD,
        TAG_APP_COLLECTION, TAG_APP_RECORD,
    },
};
use cbor2::Cbor;
use serde_bytes::{ByteArray, ByteBuf};
use std::collections::{BTreeMap, BTreeSet};

mod pq_auth;
pub use execution::{quote_owner_inserts, quote_owner_inserts_at_rate, CreationQuote, RowPrice};
pub use pq_auth::*;
mod portal;
mod recovery;
mod webauthn;
pub use portal::*;
pub use recovery::*;
pub use webauthn::*;
mod org;
mod org_genesis;
mod org_order;
pub use org::*;
pub use org_genesis::*;
pub use org_order::*;
mod derivation;
pub use derivation::*;
mod blueprint;
pub use blueprint::*;
mod execution;
mod protocol;
mod sealed;
pub(crate) use protocol::advance as advance_protocol;
pub use protocol::*;
pub use sealed::*;
mod governance;
pub(crate) use execution::{Budget, GovernanceContext, Plan as ExecutionPlan};
pub(crate) use governance::reconcile_governance as governance_restore;
pub use governance::*;
mod guard;
mod proof;
pub use guard::*;
pub use proof::*;

mod state;
mod transaction;
pub(crate) use execution::Position;
pub use state::*;
pub use transaction::*;

pub const MAX_APP_RECORD_WIRE_BYTES: usize = 4096;
pub const STORAGE_BOND_BYTES_PER_GAS: u64 = 128;

fn encode(value: &impl serde::Serialize) -> Result<Vec<u8>, String> {
    cbor2::to_canonical_vec(value).map_err(|e| format!("record CBOR: {e}"))
}

pub(crate) fn zero(x: &u64) -> bool {
    *x == 0
}

/// The absence of this extension preserves pre-Q0 state bytes and disables
/// application transactions. The schedule is part of the authenticated state.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Cbor)]
pub struct RecordsEconomics {
    #[cbor(key = 1)]
    pub activation_height: u64,
    #[cbor(key = 2)]
    pub next_collection_instance_id: u64,
    #[cbor(key = 3)]
    pub locked_storage_gas_supply: u64,
    #[cbor(key = 4)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub q1_activation_height: Option<u64>,
    #[cbor(key = 5)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub q2: Option<AppDerivationSchedule>,
    #[cbor(key = 6)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub q3: Option<OrgTestSchedule>,
    #[cbor(key = 7)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub q4: Option<Q4Schedule>,
    #[cbor(key = 8)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub g1_activation_height: Option<u64>,
    #[cbor(key = 9)]
    #[serde(default, skip_serializing_if = "zero")]
    pub locked_governance_gas_supply: u64,
    #[cbor(key = 10)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub g2: Option<G2Schedule>,
    #[cbor(key = 11)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol: Option<ProtocolRuntime>,
    #[cbor(key = 12)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub g3: Option<G3Schedule>,
    #[cbor(key = 13)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reveal_capacity: Option<RevealCapacity>,
}

impl RecordsEconomics {
    fn at_height(activation_height: u64) -> Self {
        Self {
            activation_height,
            next_collection_instance_id: 1,
            locked_storage_gas_supply: 0,
            q1_activation_height: None,
            q2: None,
            q3: None,
            q4: None,
            g1_activation_height: None,
            locked_governance_gas_supply: 0,
            g2: None,
            protocol: None,
            g3: None,
            reveal_capacity: None,
        }
    }

    /// Counters, escrow totals and the G2 runtime can change across an incremental delta.
    pub(crate) fn schedule(mut self) -> Self {
        self.next_collection_instance_id = 1;
        self.locked_storage_gas_supply = 0;
        self.locked_governance_gas_supply = 0;
        self.protocol = None;
        self.reveal_capacity = None;
        self
    }
    pub fn q1_active(self, height: u64) -> bool {
        self.q1_activation_height.is_some_and(|h| height >= h)
    }

    pub fn g1_active(self, height: u64) -> bool {
        self.q1_active(height) && self.g1_activation_height.is_some_and(|h| height >= h)
    }
    pub fn locked_gas_supply(self) -> Result<u64, String> {
        self.locked_storage_gas_supply
            .checked_add(self.locked_governance_gas_supply)
            .ok_or_else(|| "record locked supply overflow".into())
    }
    pub fn q2_active(self, height: u64) -> bool {
        self.q2.is_some_and(|a| height >= a.activation_height) && self.q1_active(height)
    }

    pub fn q3_active(self, height: u64) -> bool {
        self.q3.is_some_and(|a| height >= a.activation_height) && self.q2_active(height)
    }

    pub fn q4_at(self, height: u64) -> Option<Q4Schedule> {
        let mut s = self
            .q4
            .filter(|s| self.q2_active(height) && height >= s.activation_height)?;
        if self.g2_at(height).is_some() {
            if let Some(gov_origins) = self.protocol.and_then(|p| p.portal_federated_origins) {
                s.federated_origins = (gov_origins.count > 0).then_some(gov_origins);
            }
        }
        Some(s)
    }
    pub fn validate(self, height: u64, total: u64) -> Result<(), String> {
        self.validate_g2(height)?;
        self.validate_g3(height)?;
        if let Some(config) = self.q4 {
            config.validate(self)?;
        }
        if let Some(config) = self.q3 {
            config.validate(self)?;
        }
        if self
            .q2
            .is_some_and(|a| !self.q1_active(a.activation_height))
            || self.activation_height == 0
            || self.next_collection_instance_id == 0
            || self.locked_gas_supply()? > total
            || self
                .g1_activation_height
                .is_some_and(|h| !self.q1_active(h))
            || (!self.g1_active(height) && self.locked_governance_gas_supply != 0)
            || self
                .q1_activation_height
                .is_some_and(|h| h < self.activation_height)
            || (self.q3.is_none()
                && self.q4.is_none()
                && self.g2.is_none()
                && height < self.activation_height
                && (self.next_collection_instance_id != 1 || self.locked_storage_gas_supply != 0))
        {
            return Err("invalid record economics".into());
        }
        Ok(())
    }
}

impl crate::chain_kernel::ChainLedgerSnapshot {
    // Standalone genesis can already contain the Root and ICA registry rows.
    // Their registry height does not indicate a finalized ledger block.
    fn unsealed_head(&self) -> bool {
        self.height == self.smt_snapshot.block_height
            // Simplex initializes its height-zero clock to genesis_unix_ms.
            && (self.last_block_timestamp_ms == 0
                || (self.height == 0 && self.last_block_timestamp_ms == self.genesis_unix_ms))
            && *self.last_block_header_hash == [0; 32]
            && self.block_summaries.is_empty()
            && self.header_log_tree_size == 0
    }
    fn is_unsealed_genesis(&self) -> bool {
        self.unsealed_head()
            && self.app_rows.is_empty()
            && self.accounts.iter().all(|a| a.locked_storage_gas == 0)
    }

    /// Select the application extraction window and explicit genesis master compatibility.
    pub fn schedule_records_q2(&mut self, height: u64, allow_k0: bool) -> Result<(), String> {
        if !self.is_unsealed_genesis() || height <= self.height {
            return Err("Q2 requires unsealed genesis".into());
        }
        let q = self.records.as_mut().ok_or("schedule Q1 before Q2")?;
        if !q.q1_active(height) || q.q2.is_some() {
            return Err("invalid record Q2 schedule".into());
        }
        q.q2 = Some(AppDerivationSchedule {
            activation_height: height,
            allow_k0,
        });
        Ok(())
    }

    /// Explicit activation at genesis. Native voting separately requires a G0 cutover.
    pub fn schedule_records_g1(&mut self, height: u64) -> Result<(), String> {
        if !self.unsealed_head() || height <= self.height {
            return Err("G1 requires unsealed genesis".into());
        }
        let q = self.records.as_mut().ok_or("schedule Q1 before G1")?;
        if !q.q1_active(height) || q.g1_activation_height.is_some() {
            return Err("invalid G1 schedule".into());
        }
        q.g1_activation_height = Some(height);
        Ok(())
    }

    /// Enable the Q1 policy and lifecycle rules at or after Q0, once at genesis.
    pub fn schedule_records_q1(&mut self, height: u64) -> Result<(), String> {
        if !self.is_unsealed_genesis() || height <= self.height {
            return Err("Q1 requires an unsealed genesis and future height".into());
        }
        let q = self.records.as_mut().ok_or("schedule record before Q1")?;
        if q.q1_activation_height.is_some() || height < q.activation_height {
            return Err("invalid record Q1 genesis schedule".into());
        }
        q.q1_activation_height = Some(height);
        Ok(())
    }

    /// Configure an isolated test chain before its genesis commitment is computed.
    /// A running network cannot opt in by changing a transaction or a local flag.
    pub fn schedule_records(&mut self, activation_height: u64) -> Result<(), String> {
        if !self.is_unsealed_genesis() || activation_height <= self.height || self.records.is_some() {
            return Err("record requires a clean, unscheduled genesis".into());
        }
        self.records = Some(RecordsEconomics::at_height(activation_height));
        Ok(())
    }
}

/// Liquid supply is uniquely committed by the total and the locked balance.
/// A single source of truth also covers ordinary burns, fees and refunds.
pub(crate) fn liquid_gas_supply(total: u64, records: Option<RecordsEconomics>) -> u64 {
    total
        .checked_sub(records.map_or(0, |q| q.locked_storage_gas_supply))
        .and_then(|n| n.checked_sub(records.map_or(0, |q| q.locked_governance_gas_supply)))
        .expect("validated record supply")
}

pub fn storage_gas_bond(payload_bytes: u64, permanent: bool) -> Result<u64, String> {
    storage_gas_bond_at(payload_bytes, permanent, 0)
}

fn storage_gas_bond_at(payload_bytes: u64, permanent: bool, rate: u16) -> Result<u64, String> {
    let bytes = match rate {
        0 => STORAGE_BOND_BYTES_PER_GAS,
        32..=1024 => u64::from(rate),
        _ => return Err("invalid record storage rate".into()),
    };
    payload_bytes
        .checked_add(128)
        .and_then(|n| n.div_ceil(bytes).checked_mul(if permanent { 2 } else { 1 }))
        .ok_or_else(|| "record bond overflow".into())
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, Cbor)]
pub enum NamespaceOwner {
    Account {
        #[cbor(key = 1)]
        owner_account: AccountId,
    },
    SystemAuthority {
        #[cbor(key = 2)]
        authority_slug: String,
    },
}

fn push_slug(p: &mut Vec<u8>, slug: &str) -> Result<(), String> {
    let valid = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    if !(1..=32).contains(&slug.len())
        || !valid(slug.as_bytes()[0])
        || !slug.bytes().all(|b| valid(b) || matches!(b, b'_' | b'-'))
    {
        return Err("invalid record slug".into());
    }
    p.extend_from_slice(&(slug.len() as u16).to_be_bytes());
    p.extend_from_slice(slug.as_bytes());
    Ok(())
}

fn prefix(owner: &NamespaceOwner, slug: &str) -> Result<Vec<u8>, String> {
    let mut p = Vec::with_capacity(69);
    match owner {
        NamespaceOwner::Account { owner_account } if !owner_account.is_system_reserved() => {
            p.push(1);
            p.extend_from_slice(owner_account.as_bytes());
        }
        NamespaceOwner::SystemAuthority { authority_slug } => {
            p.push(2);
            push_slug(&mut p, authority_slug)?;
        }
        _ => return Err("reserved record owner".into()),
    }
    push_slug(&mut p, slug)?;
    Ok(p)
}

pub fn app_collection_state_key(owner: &NamespaceOwner, slug: &str) -> Result<Hash256, String> {
    Ok(state_db_key(NS_APP_COLLECTION, &prefix(owner, slug)?))
}

pub const FORMAL_SLOT: u8 = 0;
pub const STAGED_SLOT: u8 = 1;

pub fn app_record_state_key(
    owner: &NamespaceOwner,
    slug: &str,
    slot: u8,
    key: &[u8],
) -> Result<Hash256, String> {
    if !matches!(slot, FORMAL_SLOT | STAGED_SLOT) || !(1..=128).contains(&key.len()) {
        return Err("invalid record slot or record key".into());
    }
    let mut p = prefix(owner, slug)?;
    p.push(slot);
    p.extend_from_slice(&(key.len() as u16).to_be_bytes());
    p.extend_from_slice(key);
    Ok(state_db_key(NS_APP_RECORD, &p))
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct CollectionRef {
    #[cbor(key = 1)]
    pub ns_owner: NamespaceOwner,
    #[cbor(key = 2)]
    pub collection_slug: String,
    #[cbor(key = 3)]
    pub expected_instance_id: u64,
    #[cbor(key = 4)]
    pub expected_policy_seq: u64,
}

impl CollectionRef {
    pub fn key(&self) -> Result<Hash256, String> {
        app_collection_state_key(&self.ns_owner, &self.collection_slug)
    }
    pub fn record_key(&self, slot: u8, key: &[u8]) -> Result<Hash256, String> {
        app_record_state_key(&self.ns_owner, &self.collection_slug, slot, key)
    }
}
