//! Canonical APPC and APPR rows. All profiles share the same key space.
//! Fields reserved for later profiles must be absent (checked by re-encoding).
use super::*;

fn is_false(b: &bool) -> bool {
    !*b
}
fn no_rate(v: &u16) -> bool {
    *v == 0
}
fn zero32(x: &u32) -> bool {
    *x == 0
}

#[derive(Default, Debug)]
pub struct GuardRoleCache(std::sync::atomic::AtomicU64);

impl GuardRoleCache {
    #[inline]
    pub(crate) fn has(&self, stamp56: u64, role: GuardRole) -> bool {
        let cur = self.0.load(std::sync::atomic::Ordering::Relaxed);
        (cur & !0xFF) == stamp56 && (cur & (1u64 << (role as u8))) != 0
    }
    #[inline]
    pub(crate) fn insert(&self, stamp56: u64, role: GuardRole) {
        let bit = 1u64 << (role as u8);
        let cur = self.0.load(std::sync::atomic::Ordering::Relaxed);
        if (cur & !0xFF) == stamp56 {
            self.0.fetch_or(bit, std::sync::atomic::Ordering::Relaxed);
        } else {
            self.0
                .store(stamp56 | bit, std::sync::atomic::Ordering::Relaxed);
        }
    }
    #[inline]
    pub(crate) fn clear(&self) {
        self.0.store(0, std::sync::atomic::Ordering::Relaxed);
    }
}

impl Clone for GuardRoleCache {
    #[inline]
    fn clone(&self) -> Self {
        Self(std::sync::atomic::AtomicU64::new(
            self.0.load(std::sync::atomic::Ordering::Relaxed),
        ))
    }
}

impl PartialEq for GuardRoleCache {
    #[inline]
    fn eq(&self, _other: &Self) -> bool {
        true
    }
}
impl Eq for GuardRoleCache {}

impl std::hash::Hash for GuardRoleCache {
    #[inline]
    fn hash<H: std::hash::Hasher>(&self, _state: &mut H) {}
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, Cbor)]
pub struct VerifyGuard {
    #[cbor(key = 1)]
    pub nodes: Vec<GuardNode>,
    #[serde(skip)]
    pub validated_roles: GuardRoleCache,
}
impl VerifyGuard {
    #[inline]
    pub fn new(nodes: Vec<GuardNode>) -> Self {
        Self {
            nodes,
            validated_roles: GuardRoleCache::default(),
        }
    }
    #[inline]
    pub(crate) fn nodes_stamp56(&self) -> u64 {
        use std::hash::{Hash, Hasher};
        let mut h = std::collections::hash_map::DefaultHasher::new();
        self.nodes.hash(&mut h);
        // Never allow stamp56 == 0 to collide with Default (0).
        let raw = h.finish() & !0xFF;
        if raw == 0 {
            0x100
        } else {
            raw
        }
    }
    #[inline]
    pub fn invalidate_cache(&self) {
        self.validated_roles.clear();
    }
    pub fn owner(account: AccountId) -> Self {
        Self::new(vec![GuardNode::AccountSigned {
            subject: SubjectRef::PinnedAccount { account },
            require_pq: false,
        }])
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Cbor)]
pub enum BondAccountingMode {
    CollectionVault,
    RecordCreatorPayer,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, Cbor)]
pub enum MutationMode {
    ImmutableOnce,
    MonotonicSeq,
    RevocableClaim,
    TimelockStaged {
        #[cbor(key = 1)]
        delay_ms: u64,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, Cbor)]
pub struct AppCollectionSpec {
    #[cbor(key = 1)]
    pub version: u8,
    #[cbor(key = 2)]
    pub ns_owner: NamespaceOwner,
    #[cbor(key = 3)]
    pub collection_slug: String,
    #[cbor(key = 4)]
    pub mutation_mode: MutationMode,
    #[cbor(key = 5)]
    pub bond_mode: BondAccountingMode,
    #[cbor(key = 6)]
    #[serde(default, skip_serializing_if = "zero")]
    pub vault_bond_gas: u64,
    #[cbor(key = 7)]
    pub vault_sponsor: AccountId,
    #[cbor(key = 8)]
    pub max_record_bytes: u16,
    #[cbor(key = 9)]
    pub write_guard: VerifyGuard,
    #[cbor(key = 10)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoke_or_delete_guard: Option<VerifyGuard>,
    #[cbor(key = 11)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub veto_guard: Option<VerifyGuard>,
    #[cbor(key = 12)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tkd_read_guard: Option<VerifyGuard>,
    #[cbor(key = 13)]
    #[serde(default, skip_serializing_if = "zero")]
    pub spec_locked_bond_gas: u64,
    #[cbor(key = 14)]
    #[serde(default)]
    pub active_record_count: u64,
    #[cbor(key = 15)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub module: Option<ModuleBinding>,
    #[cbor(key = 16)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bound_weight_slot: Option<u8>,
    #[cbor(key = 17)]
    #[serde(default, skip_serializing_if = "zero")]
    pub total_active_weight: u64,
    #[cbor(key = 18)]
    pub instance_id: u64,
    #[cbor(key = 19)]
    pub policy_seq: u64,
    #[cbor(key = 20)]
    #[serde(default, skip_serializing_if = "zero")]
    pub allocated_record_bond_gas: u64,
    #[cbor(key = 21)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fixed_template_id: Option<ByteArray<32>>,
    /// Pinned at collection creation. Zero preserves the original price and wire.
    #[cbor(key = 22)]
    #[serde(default, skip_serializing_if = "no_rate")]
    pub storage_bytes_per_gas: u16,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, Cbor)]
pub enum ScalarAttr {
    Uint64 {
        #[cbor(key = 1)]
        val: u64,
    },
    Account {
        #[cbor(key = 2)]
        id: AccountId,
    },
    Bytes32 {
        #[cbor(key = 3)]
        digest: ByteArray<32>,
    },
    ShortAscii {
        #[cbor(key = 4)]
        text: String,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, Cbor)]
pub enum RecordLifecycleStatus {
    Active,
    Revoked {
        #[cbor(key = 1)]
        revoked_at_unix_ms: u64,
        #[cbor(key = 2)]
        reason_code: u8,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, Cbor)]
pub struct StagedRecordCandidate {
    #[cbor(key = 1)]
    pub candidate_id: u64,
    #[cbor(key = 2)]
    pub base_seq_no: u64,
    #[cbor(key = 3)]
    pub next_schema_id: ByteArray<32>,
    #[cbor(key = 4)]
    pub next_expires_at_unix_ms: u64,
    #[cbor(key = 5)]
    pub next_attrs: Vec<ScalarAttr>,
    #[cbor(key = 6)]
    pub next_body: ByteBuf,
    #[cbor(key = 7)]
    pub executable_after_unix_ms: u64,
    #[cbor(key = 8)]
    pub proposer: AccountId,
    #[cbor(key = 9)]
    #[serde(default, skip_serializing_if = "zero")]
    pub staged_bond_gas: u64,
    #[cbor(key = 10)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub staged_bond_payer: Option<AccountId>,
    #[cbor(key = 11)]
    pub base_policy_seq: u64,
    /// Pinned at collection creation. Zero preserves the original price and wire.
    #[cbor(key = 12)]
    #[serde(default, skip_serializing_if = "no_rate")]
    pub storage_bytes_per_gas: u16,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, Cbor)]
pub struct AppStateRecord {
    #[cbor(key = 1)]
    pub schema_id: ByteArray<32>,
    #[cbor(key = 2)]
    pub seq_no: u64,
    #[cbor(key = 3)]
    pub status: RecordLifecycleStatus,
    #[cbor(key = 4)]
    pub updated_at_unix_ms: u64,
    #[cbor(key = 5)]
    #[serde(default, skip_serializing_if = "zero")]
    pub updated_at_height: u64,
    #[cbor(key = 6)]
    #[serde(default, skip_serializing_if = "zero32")]
    pub updated_at_tx_idx: u32,
    #[cbor(key = 7)]
    pub expires_at_unix_ms: u64,
    #[cbor(key = 8)]
    pub attrs: Vec<ScalarAttr>,
    #[cbor(key = 9)]
    pub body: ByteBuf,
    #[cbor(key = 10)]
    #[serde(default, skip_serializing_if = "zero")]
    pub locked_bond_gas: u64,
    #[cbor(key = 11)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bond_payer: Option<AccountId>,
    // Makes the worst-case tombstone reserve independently checkable on APPR decode.
    #[cbor(key = 12)]
    #[serde(default, skip_serializing_if = "is_false")]
    pub revocable: bool,
    #[cbor(key = 13)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub module_role: Option<ModuleRole>,
    /// Pinned at collection creation. Zero preserves the original price and wire.
    #[cbor(key = 14)]
    #[serde(default, skip_serializing_if = "no_rate")]
    pub storage_bytes_per_gas: u16,
}

#[derive(Default, Debug)]
pub struct AppWireCache {
    stamp: std::sync::OnceLock<u64>,
    wire: std::sync::OnceLock<std::sync::Arc<[u8]>>,
    metrics: std::sync::OnceLock<(u64, usize)>,
}

impl AppWireCache {
    #[inline]
    fn set_all(
        &mut self,
        stamp: u64,
        bytes: std::sync::Arc<[u8]>,
        payload_bytes: u64,
        max_future_wire_len: usize,
    ) {
        self.stamp = std::sync::OnceLock::from(stamp);
        self.wire = std::sync::OnceLock::from(bytes);
        self.metrics = std::sync::OnceLock::from((payload_bytes, max_future_wire_len));
    }
    #[inline]
    fn get_wire(&self, expected_stamp: u64) -> Option<&std::sync::Arc<[u8]>> {
        if self.stamp.get() == Some(&expected_stamp) {
            self.wire.get()
        } else {
            None
        }
    }
    #[inline]
    fn get_metrics(&self, expected_stamp: u64) -> Option<(u64, usize)> {
        if self.stamp.get() == Some(&expected_stamp) {
            self.metrics.get().copied()
        } else {
            None
        }
    }
}

impl Clone for AppWireCache {
    #[inline]
    fn clone(&self) -> Self {
        let out = Self::default();
        if let Some(&s) = self.stamp.get() {
            let _ = out.stamp.set(s);
        }
        if let Some(w) = self.wire.get() {
            let _ = out.wire.set(std::sync::Arc::clone(w));
        }
        if let Some(&m) = self.metrics.get() {
            let _ = out.metrics.set(m);
        }
        out
    }
}

impl PartialEq for AppWireCache {
    #[inline]
    fn eq(&self, _other: &Self) -> bool {
        true
    }
}
impl Eq for AppWireCache {}

impl std::hash::Hash for AppWireCache {
    #[inline]
    fn hash<H: std::hash::Hasher>(&self, _state: &mut H) {}
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, Cbor)]
pub struct AppCollectionValueWire {
    #[cbor(key = 1)]
    pub spec: AppCollectionSpec,
    #[serde(skip)]
    pub(crate) cache: AppWireCache,
}

impl AppCollectionValueWire {
    #[inline]
    pub fn new(spec: AppCollectionSpec) -> Self {
        Self {
            spec,
            cache: AppWireCache::default(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, Cbor)]
pub struct AppRecordValueWire {
    #[cbor(key = 1)]
    pub ns_owner: NamespaceOwner,
    #[cbor(key = 2)]
    pub collection_slug: String,
    #[cbor(key = 3)]
    pub slot_kind: u8,
    #[cbor(key = 4)]
    pub record_key: ByteBuf,
    #[cbor(key = 5)]
    pub record: AppStateRecord,
    #[cbor(key = 6)]
    pub instance_id: u64,
    #[serde(skip)]
    pub(crate) cache: AppWireCache,
}

impl AppRecordValueWire {
    #[inline]
    pub fn new(
        ns_owner: NamespaceOwner,
        collection_slug: String,
        slot_kind: u8,
        record_key: ByteBuf,
        record: AppStateRecord,
        instance_id: u64,
    ) -> Self {
        Self {
            ns_owner,
            collection_slug,
            slot_kind,
            record_key,
            record,
            instance_id,
            cache: AppWireCache::default(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, Cbor)]
pub struct AppStagedValueWire {
    #[cbor(key = 1)]
    pub ns_owner: NamespaceOwner,
    #[cbor(key = 2)]
    pub collection_slug: String,
    #[cbor(key = 3)]
    pub slot_kind: u8,
    #[cbor(key = 4)]
    pub record_key: ByteBuf,
    #[cbor(key = 5)]
    pub candidate: StagedRecordCandidate,
    #[cbor(key = 6)]
    pub instance_id: u64,
    #[serde(skip)]
    pub(crate) cache: AppWireCache,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum AppValue {
    Collection(AppCollectionValueWire),
    Record(AppRecordValueWire),
    Staged(AppStagedValueWire),
}

pub(super) fn validate_attrs(attrs: &[ScalarAttr]) -> Result<(), String> {
    if attrs.len() > 8
        || encode(&attrs)?.len() > 512
        || attrs.iter().any(|a| match a {
            ScalarAttr::ShortAscii { text } => {
                text.len() > 64 || !text.bytes().all(|b| (32..=126).contains(&b))
            }
            ScalarAttr::Account { id } => id.is_system_reserved(),
            _ => false,
        })
    {
        return Err("invalid record attributes".into());
    }
    Ok(())
}

impl AppValue {
    pub fn key(&self) -> Result<Hash256, String> {
        match self {
            Self::Collection(v) => {
                app_collection_state_key(&v.spec.ns_owner, &v.spec.collection_slug)
            }
            Self::Record(v) => {
                app_record_state_key(&v.ns_owner, &v.collection_slug, FORMAL_SLOT, &v.record_key)
            }
            Self::Staged(v) => {
                app_record_state_key(&v.ns_owner, &v.collection_slug, STAGED_SLOT, &v.record_key)
            }
        }
    }

    fn wire(&self) -> Result<Vec<u8>, String> {
        let mut out = vec![if matches!(self, Self::Collection(_)) {
            TAG_APP_COLLECTION
        } else {
            TAG_APP_RECORD
        }];
        match self {
            Self::Collection(v) => cbor2::to_canonical_vec_into(v, &mut out),
            Self::Record(v) => cbor2::to_canonical_vec_into(v, &mut out),
            Self::Staged(v) => cbor2::to_canonical_vec_into(v, &mut out),
        }
        .map_err(|e| e.to_string())?;
        if out.len() > MAX_APP_RECORD_WIRE_BYTES {
            return Err("record wire exceeds 4096 bytes".into());
        }
        Ok(out)
    }

    #[inline]
    fn structural_stamp(&self) -> u64 {
        use std::hash::{Hash, Hasher};
        let mut h = std::collections::hash_map::DefaultHasher::new();
        self.hash(&mut h);
        h.finish()
    }

    #[inline]
    fn wire_cache(&self) -> &AppWireCache {
        match self {
            Self::Collection(v) => &v.cache,
            Self::Record(v) => &v.cache,
            Self::Staged(v) => &v.cache,
        }
    }

    #[inline]
    fn wire_cache_mut(&mut self) -> &mut AppWireCache {
        match self {
            Self::Collection(v) => &mut v.cache,
            Self::Record(v) => &mut v.cache,
            Self::Staged(v) => &mut v.cache,
        }
    }

    /// Fast `O(1)` canonical wire length for already-validated in-kernel `AppValue` rows
    /// (`Budget::map` & `Plan::check_budget`), avoiding any `Vec<u8>` allocation or re-simulation.
    pub fn wire_len(&self) -> Result<usize, String> {
        let stamp = self.structural_stamp();
        if let Some(w) = self.wire_cache().get_wire(stamp) {
            return Ok(w.len());
        }
        let n = match self {
            Self::Collection(v) => cbor2::serialized_size(v),
            Self::Record(v) => cbor2::serialized_size(v),
            Self::Staged(v) => cbor2::serialized_size(v),
        }
        .map_err(|e| e.to_string())?;
        let total = 1 + n as usize;
        if total > MAX_APP_RECORD_WIRE_BYTES {
            return Err("record wire exceeds 4096 bytes".into());
        }
        Ok(total)
    }

    /// Fast `O(1)` canonical wire bytes for validated in-kernel `AppValue` rows (`StateDelta::to_kv_writes`).
    pub(crate) fn trusted_wire_vec(&self) -> Result<Vec<u8>, String> {
        let stamp = self.structural_stamp();
        if let Some(w) = self.wire_cache().get_wire(stamp) {
            #[cfg(debug_assertions)]
            debug_assert_eq!(w.as_ref(), self.encode()?.as_slice());
            return Ok(w.as_ref().to_vec());
        }
        self.encode()
    }

    /// Project away whole bond fields (including their map keys). Reserve the
    /// widest count so crossing a CBOR width boundary needs no extra Gas.
    pub fn payload_bytes(&self) -> Result<u64, String> {
        let stamp = self.structural_stamp();
        if let Some((pb, _)) = self.wire_cache().get_metrics(stamp) {
            return Ok(pb);
        }
        self.compute_payload_bytes()
    }

    fn compute_payload_bytes(&self) -> Result<u64, String> {
        let mut v = self.clone();
        match &mut v {
            Self::Collection(v) => {
                let s = &mut v.spec;
                s.vault_bond_gas = 0;
                s.spec_locked_bond_gas = 0;
                s.allocated_record_bond_gas = 0;
                s.active_record_count = u64::MAX;
                if s.bound_weight_slot.is_some() {
                    s.total_active_weight = u64::MAX;
                }
                if s.module.is_some() {
                    s.policy_seq = u64::MAX;
                }
            }
            Self::Record(v) => {
                v.record.locked_bond_gas = 0;
                if v.ns_owner.is_gov()
                    && v.collection_slug != BULLETINS
                    && v.record.module_role.is_none()
                {
                    v.record.updated_at_unix_ms = u64::MAX;
                    v.record.updated_at_height = u64::MAX;
                    v.record.updated_at_tx_idx = u32::MAX;
                    v.record.seq_no = u64::MAX;
                }
                if v.record.module_role.is_some() {
                    governance::reserve(&mut v.record)?;
                    let mut widest = v.clone();
                    widest.record.locked_bond_gas = u64::MAX;
                    Self::Record(widest).wire()?;
                }
            }
            Self::Staged(v) => v.candidate.staged_bond_gas = 0,
        }
        let n = match &v {
            Self::Collection(c) => cbor2::serialized_size(c),
            Self::Record(r) => cbor2::serialized_size(r),
            Self::Staged(s) => cbor2::serialized_size(s),
        }
        .map_err(|e| e.to_string())?;
        let total = 1 + n as usize;
        if total > MAX_APP_RECORD_WIRE_BYTES {
            return Err("record wire exceeds 4096 bytes".into());
        }
        Ok(total as u64)
    }

    pub fn bond(&self) -> u64 {
        match self {
            Self::Collection(v) => v.spec.spec_locked_bond_gas,
            Self::Record(v) => v.record.locked_bond_gas,
            Self::Staged(v) => v.candidate.staged_bond_gas,
        }
    }

    fn storage_rate(&self) -> u16 {
        match self {
            Self::Collection(v) => v.spec.storage_bytes_per_gas,
            Self::Record(v) => v.record.storage_bytes_per_gas,
            Self::Staged(v) => v.candidate.storage_bytes_per_gas,
        }
    }

    fn compute_pricing_metrics(&self) -> Result<(u64, u64, usize), String> {
        let permanent = match self {
            Self::Collection(_) => false,
            Self::Record(v) => {
                v.record.expires_at_unix_ms == 0
                    && matches!(v.record.status, RecordLifecycleStatus::Active)
            }
            Self::Staged(v) => v.candidate.next_expires_at_unix_ms == 0,
        };
        let pb = self.compute_payload_bytes()?;
        let bond = storage_gas_bond_at(pb, permanent, self.storage_rate())?;
        if let Self::Record(r) = self {
            if r.record.revocable && matches!(r.record.status, RecordLifecycleStatus::Active) {
                let worst = r.tombstone(u64::MAX, u32::MAX, u64::MAX, u8::MAX)?;
                let future_len = worst.wire_len()?;
                return Ok((pb, bond.max(worst.bond()), future_len));
            }
        }
        if let Self::Staged(s) = self {
            let future = s.activate(u64::MAX, u32::MAX, u64::MAX, false)?;
            let future_len = future.wire_len()?;
            return Ok((pb, bond.max(future.bond()), future_len));
        }
        Ok((pb, bond, 0))
    }

    pub fn required_bond(&self) -> Result<u64, String> {
        self.compute_pricing_metrics().map(|(_, bond, _)| bond)
    }

    pub(super) fn priced(mut self) -> Result<Self, String> {
        let (pb, cost, future_len) = self.compute_pricing_metrics()?;
        match &mut self {
            Self::Collection(v) => v.spec.spec_locked_bond_gas = cost,
            Self::Record(v) => v.record.locked_bond_gas = cost,
            Self::Staged(v) => v.candidate.staged_bond_gas = cost,
        }
        self.validate()?;
        let wire: std::sync::Arc<[u8]> = self.wire()?.into();
        let stamp = self.structural_stamp();
        self.wire_cache_mut().set_all(stamp, wire, pb, future_len);
        Ok(self)
    }

    fn validate(&self) -> Result<(), String> {
        self.key()?;
        match self {
            Self::Collection(v) => {
                let s = &v.spec;
                if s.version != 1
                    || s.instance_id == 0
                    || s.policy_seq == 0
                    || s.vault_sponsor.is_system_reserved()
                    || !(1..=MAX_APP_RECORD_WIRE_BYTES).contains(&usize::from(s.max_record_bytes))
                    || (s.veto_guard.is_some()
                        && !matches!(s.mutation_mode, MutationMode::TimelockStaged { .. }))
                    || (s.mutation_mode == MutationMode::RevocableClaim
                        && s.revoke_or_delete_guard.is_none())
                    || matches!(
                        s.mutation_mode,
                        MutationMode::TimelockStaged { delay_ms: 0 }
                    )
                    || (s.bond_mode == BondAccountingMode::RecordCreatorPayer
                        && (s.vault_bond_gas != 0 || s.allocated_record_bond_gas != 0))
                {
                    return Err("invalid record collection".into());
                }
                governance::validate_binding(s)?;
                s.validate_fixed_template()?;
                let owner = if s.ns_owner.is_gov() || s.ns_owner.is_ra() || s.ns_owner.is_portal() {
                    s.vault_sponsor
                } else {
                    s.ns_owner.account()?
                };
                if s.bond_mode == BondAccountingMode::RecordCreatorPayer && s.vault_sponsor != owner
                {
                    return Err("invalid independent sponsor".into());
                }
                s.write_guard.validate(GuardRole::Write)?;
                if let Some(g) = &s.revoke_or_delete_guard {
                    g.validate(GuardRole::RevokeOrDelete)?;
                }
                if let Some(g) = &s.veto_guard {
                    g.validate(GuardRole::Veto)?;
                }
                if let Some(g) = &s.tkd_read_guard {
                    g.validate(GuardRole::TkdRead)?;
                }
                s.total_bond()?;
                // Pricing excludes all three bond fields. The complete APPC must
                // still fit after any refund, even when zero fields reappear.
                let mut widest = v.clone();
                let spec = &mut widest.spec;
                spec.active_record_count = u64::MAX;
                if spec.bound_weight_slot.is_some() {
                    spec.total_active_weight = u64::MAX;
                }
                if spec.module.is_some() {
                    spec.policy_seq = u64::MAX;
                }
                // The sum of both balances is invariant across row changes.
                // Check the start of each CBOR width class for one side. Within
                // each class the other side can only get narrower.
                let total = s.vault_bond_gas + s.allocated_record_bond_gas;
                let width = |x| match x {
                    0 => 0,
                    1..=23 => 2,
                    24..=255 => 3,
                    256..=65535 => 4,
                    65536..=4294967295 => 6,
                    _ => 10,
                };
                let free = [0, 1, 24, 256, 65536, 4294967296]
                    .into_iter()
                    .filter(|&n| n <= total)
                    .max_by_key(|&n| width(n) + width(total - n))
                    .unwrap_or(0);
                spec.vault_bond_gas = free;
                spec.allocated_record_bond_gas = total - free;
                Self::Collection(widest).wire()?;
            }
            Self::Record(v) => {
                if v.slot_kind != FORMAL_SLOT
                    || v.instance_id == 0
                    || v.record.seq_no == 0
                    || (v.record.updated_at_height == 0
                        && !v.ns_owner.is_ra()
                        && !v.ns_owner.is_gov())
                {
                    return Err("invalid formal record".into());
                }
                if let RecordLifecycleStatus::Revoked {
                    revoked_at_unix_ms, ..
                } = v.record.status
                {
                    if !v.record.revocable
                        || !v.record.body.is_empty()
                        || revoked_at_unix_ms != v.record.updated_at_unix_ms
                        || v.record.seq_no < 2
                    {
                        return Err("invalid record tombstone".into());
                    }
                }
                validate_attrs(&v.record.attrs)?;
            }
            Self::Staged(v) => {
                if v.slot_kind != STAGED_SLOT
                    || v.instance_id == 0
                    || v.candidate.candidate_id >> 16 == 0
                    || v.candidate.base_policy_seq == 0
                    || v.candidate.proposer.is_system_reserved()
                {
                    return Err("invalid record candidate".into());
                }
                validate_attrs(&v.candidate.next_attrs)?;
            }
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<Vec<u8>, String> {
        self.validate()?;
        if self.bond() != self.required_bond()? {
            return Err("record bond mismatch".into());
        }
        self.wire()
    }

    pub fn decode(raw: &[u8]) -> Result<Self, String> {
        if raw.len() > MAX_APP_RECORD_WIRE_BYTES {
            return Err("record wire exceeds 4096 bytes".into());
        }
        let (&tag, b) = raw.split_first().ok_or("empty record row")?;
        let mut value = match tag {
            TAG_APP_COLLECTION => {
                Self::Collection(cbor2::from_slice(b).map_err(|e| e.to_string())?)
            }
            TAG_APP_RECORD => match cbor2::from_slice::<AppRecordValueWire>(b) {
                Ok(v) => Self::Record(v),
                Err(_) => Self::Staged(cbor2::from_slice(b).map_err(|e| e.to_string())?),
            },
            _ => return Err("invalid record tag".into()),
        };
        value.validate()?;
        let (pb, req_bond, future_len) = value.compute_pricing_metrics()?;
        if value.bond() != req_bond {
            return Err("record bond mismatch".into());
        }
        if value.wire()? != raw {
            return Err("noncanonical record value".into());
        }
        let stamp = value.structural_stamp();
        value
            .wire_cache_mut()
            .set_all(stamp, std::sync::Arc::from(raw), pb, future_len);
        Ok(value)
    }
}

impl AppCollectionSpec {
    pub fn total_bond(&self) -> Result<u64, String> {
        self.spec_locked_bond_gas
            .checked_add(self.vault_bond_gas)
            .and_then(|n| n.checked_add(self.allocated_record_bond_gas))
            .ok_or_else(|| "record pool overflow".into())
    }

    /// A sealed ticket admits one kernel-only opening. Proxy slots remain
    /// derived accumulators. All other immutable rows stay at sequence one.
    pub(super) fn permits_record_version(&self, r: &AppStateRecord) -> bool {
        let role = self
            .module
            .as_ref()
            .map(|b| b.role)
            .filter(|r| *r != ModuleRole::Members);
        if r.module_role != role {
            return false;
        }
        if self.mutation_mode != MutationMode::ImmutableOnce {
            return true;
        }
        if role != Some(ModuleRole::Ballots) {
            return r.seq_no == 1;
        }
        match GovernanceBallot::decode(r) {
            Ok(GovernanceBallot::Proxy { .. }) => true,
            Ok(GovernanceBallot::Sealed { opening, .. }) => {
                r.seq_no == 1 + u64::from(opening.is_some())
            }
            Ok(GovernanceBallot::Vote { .. }) => r.seq_no == 1,
            Err(_) => false,
        }
    }

    pub fn is_legacy(&self) -> bool {
        self.policy_seq == 1
            && self.mutation_mode != MutationMode::RevocableClaim
            && self.ns_owner.account() == Ok(self.vault_sponsor)
            && self.write_guard == VerifyGuard::owner(self.vault_sponsor)
            && self.revoke_or_delete_guard.is_none()
            && self.veto_guard.is_none()
            && self.tkd_read_guard.is_none()
            && self.max_record_bytes as usize == MAX_APP_RECORD_WIRE_BYTES
    }

    pub(crate) fn check_size(&self, value: &AppValue) -> Result<(), String> {
        let pinned_system_table = (self.ns_owner.is_gov() && self.collection_slug != BULLETINS)
            || self.ns_owner.is_ra()
            || self.ns_owner.is_portal();
        if pinned_system_table && value.storage_rate() != self.storage_bytes_per_gas {
            return Err("record storage price does not match system collection".into());
        }
        let max = usize::from(self.max_record_bytes);
        if value.wire_len()? > max {
            return Err("collection record limit".into());
        }
        let stamp = value.structural_stamp();
        if let Some((_, future_len)) = value.wire_cache().get_metrics(stamp) {
            if future_len > max {
                return Err("record future row exceeds limit".into());
            }
            return Ok(());
        }
        let future = match value {
            AppValue::Record(v)
                if v.record.revocable
                    && matches!(v.record.status, RecordLifecycleStatus::Active) =>
            {
                Some(v.tombstone(u64::MAX, u32::MAX, u64::MAX, u8::MAX)?)
            }
            AppValue::Staged(v) => Some(v.activate(u64::MAX, u32::MAX, u64::MAX, false)?),
            _ => None,
        };
        if let Some(v) = future {
            if v.wire_len()? > max {
                return Err("record future row exceeds limit".into());
            }
        }
        Ok(())
    }
}

impl AppStagedValueWire {
    pub(super) fn activate(
        &self,
        height: u64,
        idx: u32,
        now: u64,
        revocable: bool,
    ) -> Result<AppValue, String> {
        let c = &self.candidate;
        AppValue::Record(AppRecordValueWire {
            ns_owner: self.ns_owner.clone(),
            collection_slug: self.collection_slug.clone(),
            slot_kind: FORMAL_SLOT,
            record_key: self.record_key.clone(),
            instance_id: self.instance_id,
            cache: AppWireCache::default(),
            record: AppStateRecord {
                storage_bytes_per_gas: c.storage_bytes_per_gas,
                schema_id: c.next_schema_id,
                seq_no: c
                    .base_seq_no
                    .checked_add(1)
                    .ok_or("record sequence overflow")?,
                status: RecordLifecycleStatus::Active,
                updated_at_unix_ms: now,
                updated_at_height: height,
                updated_at_tx_idx: idx,
                expires_at_unix_ms: c.next_expires_at_unix_ms,
                attrs: c.next_attrs.clone(),
                body: c.next_body.clone(),
                locked_bond_gas: 0,
                bond_payer: c.staged_bond_payer,
                module_role: None,
                revocable,
            },
        })
        .priced()
    }
}

/// Reconcile after the entire stream has been read. APPR may precede APPC.
/// Do not publish partially restored state if any per-account or pool check fails.
pub(crate) fn restore_rows_with_predecoded(
    rows: &[ByteBuf],
    predecoded: Option<Vec<AppValue>>,
    accounts: &[AccountState],
    economics: Option<RecordsEconomics>,
    height: u64,
    timestamp_ms: u64,
    total: u64,
) -> Result<BTreeMap<Hash256, AppValue>, String> {
    let mut values = BTreeMap::new();
    let has_rows = !rows.is_empty() || predecoded.as_ref().is_some_and(|p| !p.is_empty());
    let Some(e) = economics else {
        if has_rows
            || accounts
                .iter()
                .any(|a| a.locked_storage_gas != 0 || a.locked_governance_gas != 0)
        {
            return Err("record rows without activation".into());
        }
        return Ok(values);
    };
    e.validate(height, total)?;
    let mut instances = BTreeSet::new();
    let mut locked = BTreeMap::<AccountId, u64>::new();
    let mut counts = BTreeMap::<Hash256, (u64, u64)>::new();
    let decoded_iter: Box<dyn Iterator<Item = Result<AppValue, String>> + '_> = match predecoded {
        Some(list) => Box::new(list.into_iter().map(Ok)),
        None => Box::new(rows.iter().map(|raw| AppValue::decode(raw))),
    };
    for item in decoded_iter {
        let value = item?;
        if value.storage_rate() != 0 && e.g2_at(height).is_none() {
            return Err("storage rate before G2".into());
        }
        if let AppValue::Collection(v) = &value {
            let s = &v.spec;
            s.check_rp_guards(e.q4_at(height))?;
            if s.ns_owner.is_gov() {
                e.g2.ok_or("system tables outside G2")?
                    .check_table(s, height)?;
            } else if s.ns_owner.is_portal() {
                e.q4.ok_or("portal outside test genesis")?.check_table(s)?;
            } else if s.ns_owner.is_ra() {
                e.q3.ok_or("RA table outside test genesis")?
                    .check_table(s)?;
            } else if s.fixed_template_id.is_some() && !e.q3_active(height) {
                return Err("organization template before activation".into());
            } else if !e.q1_active(height) && !s.is_legacy() {
                return Err("Q1 collection before activation".into());
            }
            if !s.ns_owner.is_ra() && !e.q2_active(height) && s.tkd_read_guard.is_some() {
                return Err("Q2 read guard before activation".into());
            }
            if s.instance_id >= e.next_collection_instance_id || !instances.insert(s.instance_id) {
                return Err("record duplicate or unallocated instance".into());
            }
            let entry = locked.entry(s.vault_sponsor).or_default();
            *entry = entry
                .checked_add(s.total_bond()?)
                .ok_or("record account sum overflow")?;
        }
        if values.insert(value.key()?, value).is_some() {
            return Err("duplicate record state key".into());
        }
    }
    if let Some(c) = e.q4 {
        c.check_accounts(accounts)?;
        if !matches!(
            values.get(&c.releases().key()?),
            Some(AppValue::Collection(_))
        ) {
            return Err("missing portal table".into());
        }
    }
    if let Some(schedule) = e.q3 {
        schedule.validate_rows(&values, accounts, height, e.g2)?;
    }
    for value in values.values() {
        let (owner, slug, id, payer) = match value {
            AppValue::Collection(_) => continue,
            AppValue::Record(v) => {
                let r = &v.record;
                if v.ns_owner.is_portal() {
                    if e.q4_at(r.updated_at_height).is_none() || v.record_key.as_ref() != b"current"
                    {
                        return Err("invalid portal record".into());
                    }
                    PortalRelease::decode(r.seq_no, r.schema_id, &r.attrs, &r.body)?;
                }
                if (!(e.activation_height..=height).contains(&r.updated_at_height)
                    && !((v.ns_owner.is_ra() || v.ns_owner.is_gov()) && r.updated_at_height == 0))
                    || r.updated_at_unix_ms > timestamp_ms
                    || (matches!(r.status, RecordLifecycleStatus::Active)
                        && r.expires_at_unix_ms != 0
                        && r.expires_at_unix_ms < r.updated_at_unix_ms)
                {
                    return Err("invalid record time".into());
                }
                (
                    &v.ns_owner,
                    &v.collection_slug,
                    v.instance_id,
                    v.record.bond_payer,
                )
            }
            AppValue::Staged(v) => {
                let c = &v.candidate;
                if v.ns_owner.is_portal() {
                    if e.q4_at(c.candidate_id >> 16).is_none()
                        || v.record_key.as_ref() != b"current"
                    {
                        return Err("invalid portal candidate".into());
                    }
                    PortalRelease::decode(
                        c.base_seq_no
                            .checked_add(1)
                            .ok_or("portal sequence overflow")?,
                        c.next_schema_id,
                        &c.next_attrs,
                        &c.next_body,
                    )?;
                }
                let k = app_record_state_key(
                    &v.ns_owner,
                    &v.collection_slug,
                    FORMAL_SLOT,
                    &v.record_key,
                )?;
                let base = match values.get(&k) {
                    Some(AppValue::Record(r)) => r.record.seq_no,
                    None => 0,
                    _ => return Err("wrong record base row".into()),
                };
                if !(e.activation_height..=height).contains(&(c.candidate_id >> 16))
                    || (c.next_expires_at_unix_ms != 0
                        && c.next_expires_at_unix_ms <= c.executable_after_unix_ms)
                    || c.base_seq_no != base
                    || (!e.q1_active(height) && v.ns_owner.account()? != c.proposer)
                {
                    return Err("invalid record candidate base".into());
                }
                (
                    &v.ns_owner,
                    &v.collection_slug,
                    v.instance_id,
                    c.staged_bond_payer,
                )
            }
        };
        let key = app_collection_state_key(owner, slug)?;
        let Some(AppValue::Collection(v)) = values.get(&key) else {
            return Err("orphan record".into());
        };
        let s = &v.spec;
        if let AppValue::Staged(row) = value {
            let MutationMode::TimelockStaged { delay_ms } = s.mutation_mode else {
                return Err("record candidate in a non-staged collection".into());
            };
            let created = row.candidate.executable_after_unix_ms.checked_sub(delay_ms);
            if !created.is_some_and(|ms| ms <= timestamp_ms) {
                return Err("invalid record candidate time".into());
            }
        }
        if id != s.instance_id
            || payer.is_some() != (s.bond_mode == BondAccountingMode::RecordCreatorPayer)
            || payer.is_some_and(|a| {
                a.is_system_reserved() || (!e.q1_active(height) && a != s.vault_sponsor)
            })
            || matches!(value, AppValue::Staged(r) if r.candidate.base_policy_seq!=s.policy_seq || payer.is_some_and(|id|id!=r.candidate.proposer))
            || matches!(value, AppValue::Record(r) if r.record.revocable!=(s.mutation_mode==MutationMode::RevocableClaim))
            || matches!(value, AppValue::Record(row) if !s.permits_record_version(&row.record))
        {
            return Err("record collection mismatch".into());
        }
        s.check_size(value)?;
        let (count, allocated) = counts.entry(key).or_default();
        *count = count.checked_add(1).ok_or("record count overflow")?;
        let sum = match payer {
            Some(id) => locked.entry(id).or_default(),
            None => allocated,
        };
        *sum = sum
            .checked_add(value.bond())
            .ok_or("record bond sum overflow")?;
    }
    for (key, v) in &values {
        if let AppValue::Collection(v) = v {
            if counts.get(key).copied().unwrap_or_default()
                != (v.spec.active_record_count, v.spec.allocated_record_bond_gas)
            {
                return Err("record count or pool allocation mismatch".into());
            }
        }
    }
    let mut sum = 0u64;
    for a in accounts {
        if locked.remove(&a.account_id).unwrap_or_default() != a.locked_storage_gas {
            return Err("record account bond mismatch".into());
        }
        sum = sum
            .checked_add(a.locked_storage_gas)
            .ok_or("record supply overflow")?;
    }
    if !locked.is_empty() || sum != e.locked_storage_gas_supply {
        return Err("record missing payer or locked supply mismatch".into());
    }
    Ok(values)
}

impl NamespaceOwner {
    pub fn account(&self) -> Result<AccountId, String> {
        match self {
            Self::Account { owner_account } if !owner_account.is_system_reserved() => {
                Ok(*owner_account)
            }
            _ => Err("records require a user namespace".into()),
        }
    }
}

impl AppStateRecord {
    pub fn active_at(&self, now: u64) -> bool {
        matches!(self.status, RecordLifecycleStatus::Active)
            && (self.expires_at_unix_ms == 0 || now <= self.expires_at_unix_ms)
    }
}
impl AppRecordValueWire {
    pub(super) fn tombstone(
        &self,
        height: u64,
        idx: u32,
        now: u64,
        reason_code: u8,
    ) -> Result<AppValue, String> {
        let mut row = self.clone();
        let r = &mut row.record;
        r.seq_no = r.seq_no.checked_add(1).ok_or("record sequence exhausted")?;
        r.status = RecordLifecycleStatus::Revoked {
            revoked_at_unix_ms: now,
            reason_code,
        };
        r.body.clear();
        r.updated_at_height = height;
        r.updated_at_tx_idx = idx;
        r.updated_at_unix_ms = now;
        AppValue::Record(row).priced()
    }
}
