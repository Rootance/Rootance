//! Same-roster multi-master vault. The existing FixedBytes<49> keys fit a
//! full K, epoch and slot/session, so an ordinal allocator and its crash
//! consistency boundary are unnecessary. Legacy slot tag 42 is disjoint.
//!
//! Static encrypted `SLOT` ciphertexts (`~84.5 KiB` each) are stored on disk in
//! chunked Commonware `Storage` blobs (up to 64 slots each). The `SLOT_INDEX`
//! stores 20-byte locations in one page per chunk. Expiry only encodes changed
//! pages; the Metadata backend still publishes its partition atomically.
use super::*;
use commonware_runtime::{Blob, WriteOptions};
use qtn_core::pq_vetkd::{
    replica_vetkd_share_from_vault_bytes, verify_vetkd_vault_bytes_and_anchor_commitment,
    vetkd_epoch_header, PqVetKdMasterPublicKey, ReplicaVetKdShare,
};
use slots::SlotKey;

// Storage tags below FIRST_DELIVERY. Slot and header keys are epoch-local.
const SLOT: u8 = 43;
const HEADER: u8 = 44;
const BINDING: u8 = 45;
const RETIRED: u8 = 46;
const OBSERVED: u8 = 47;
const SLOT_INDEX: u8 = 48;
const DISPUTE_INPUT: u8 = 49;
const DISPUTE_PROOF: u8 = 50;
const PRIOR_HEADER: u8 = 51;
const STAGED_MASTER_HEADER: u8 = 52;
const STAGED_MASTER_INDEX: u8 = 53;
/// Durable `vault_meta` key persisting post-rotation / post-retirement `DISPUTE_INPUT` blob keys
/// (`Vec<ByteArray<49>>`) atomically alongside epoch cutover so transient unlink failures survive
/// `Job::Discard`, worker restarts, and legacy `K_0` cold restarts (`P2-6`).
pub(super) const PENDING_DISPUTE_UNLINKS_KEY: U64 = U64::new(0, 7);

/// A committed handover may still owe deletion of private dispute inputs.
/// Finish checkpointing the installed masters before reporting that error.
#[derive(Debug)]
#[must_use = "report the outcome of committed dispute cleanup"]
pub(crate) enum RotationCleanup {
    Complete,
    PendingDisputeInputs(String),
}

impl RotationCleanup {
    pub(crate) fn finish(self) -> Result<(), String> {
        match self {
            Self::Complete => Ok(()),
            Self::PendingDisputeInputs(error) => Err(error),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct StagedMasterPoolInfo {
    pub new_anchor: [u8; 32],
    pub output: [u8; 32],
    pub old_anchor: [u8; 32],
    pub start: u64,
    pub new_cap: u64,
}

use qtn_core::pq_vetkd::protocol::{Contribution, ShareInput};
use qtn_core::threshold::VetKdDecision;

/// Compact delivery metadata for challengeable private-`tpk` derivations while this epoch is live
/// (`0 B` duplicated `172.8 KiB` `mpk.b_packed`; `0 B` written for public deterministic `tpk`s).
#[derive(Cbor)]
pub(crate) struct DisputeInput {
    #[cbor(key = 1)]
    pub decision: VetKdDecision,
    #[cbor(key = 2)]
    pub input: ShareInput,
    #[cbor(key = 3)]
    pub mpk_digest: ByteArray<32>,
    #[cbor(key = 4)]
    pub versions: BTreeMap<(u32, u32), u64>,
    #[cbor(key = 5)]
    pub delta: ByteBuf,
    #[cbor(key = 6)]
    pub ciphertext: Option<qtn_core::pq_vetkd::PqVetKdCiphertext>,
}

const SLOT_INDEX_MAGIC: &[u8; 4] = b"VSI1";
// Older readers must reject pages instead of treating the last page as the full index.
const SLOT_PAGE_MAGIC: &[u8; 4] = b"VSI2";
const SLOT_CHUNK_MAGIC: &[u8; 4] = b"VSK1";
const SLOTS_PER_CHUNK: usize = 64;
const MAX_CACHED_IMPORTED_MASTERS: usize = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SlotBlobLoc {
    chunk_id: u32,
    offset: u32,
    len: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct BindingMeta {
    retain_through: u64,
    epoch: u64,
    slot_id: u64,
    master: [u8; 32],
    public_tpk_verified: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ObservationMeta {
    seen: u64,
    epoch: u64,
    used: u64,
    master: [u8; 32],
}

struct CachedImportedMaster {
    kem_dk_hash: [u8; 32],
    mpk_digest: [u8; 32],
    share: Arc<ReplicaVetKdShare>,
    last_used: u64,
}

#[derive(Default)]
pub(super) struct ScopedMasterRuntime {
    slot_index: BTreeMap<(u64, [u8; 32]), BTreeMap<u64, SlotBlobLoc>>,
    // Durable retry set = existing chunk names minus all live and staged references.
    // This flag avoids rescanning blobs on the successful checkpoint path.
    chunk_cleanup_pending: bool,
    bindings: BTreeMap<SlotKey, BindingMeta>,
    unbound_slots: BTreeSet<(u64, [u8; 32], u64)>,
    // WAL uniqueness guarantees one delivery per (epoch, master, slot).
    retained_by_slot: BTreeMap<(u64, [u8; 32], u64), u64>,
    /// Min-ordered expiry index `(retain_through, key)` for `O(1)` fast-path / `O(expired)` cleanup.
    binding_expiry: BTreeSet<(u64, SlotKey)>,
    observations: BTreeMap<SlotKey, ObservationMeta>,
    /// Min-ordered expiry index `(seen + ATTEMPT_TTL, key)` for `O(1)` fast-path / `O(expired)` cleanup.
    observation_expiry: BTreeSet<(u64, SlotKey)>,
    verified_anchors: BTreeMap<(u64, [u8; 32]), ([u8; 32], [u8; 32])>,
    loaded_masters: BTreeMap<(u64, [u8; 32]), CachedImportedMaster>,
    lru_tick: u64,
}

impl ScopedMasterRuntime {
    pub(super) fn clear_epoch_caches(&mut self) {
        self.verified_anchors.clear();
        self.loaded_masters.clear();
    }

    pub(super) fn note_reserved_slot(&self, epoch: u64, master: &[u8; 32], slot: u64, session: u64) {
        if let Some(entry) = self.loaded_masters.get(&(epoch, *master)) {
            if let Ok(mut rt) = entry.share.runtime_slots.lock() {
                rt.reserved_slots.insert(slot, session);
            }
        }
    }

    fn insert_binding(&mut self, key: SlotKey, meta: BindingMeta) {
        if let Some(prev) = self.bindings.insert(key.clone(), meta) {
            self.binding_expiry
                .remove(&(prev.retain_through, key.clone()));
            self.retained_by_slot
                .remove(&(prev.epoch, prev.master, prev.slot_id));
        }
        self.unbound_slots
            .remove(&(meta.epoch, meta.master, meta.slot_id));
        self.retained_by_slot
            .insert((meta.epoch, meta.master, meta.slot_id), meta.retain_through);
        self.binding_expiry.insert((meta.retain_through, key));
    }

    fn remove_binding(&mut self, key: &SlotKey) {
        if let Some(prev) = self.bindings.remove(key) {
            self.retained_by_slot
                .remove(&(prev.epoch, prev.master, prev.slot_id));
            self.binding_expiry
                .remove(&(prev.retain_through, key.clone()));
        }
    }

    fn insert_observation(&mut self, key: SlotKey, meta: ObservationMeta) {
        let exp = meta.seen.saturating_add(qtn_core::threshold::ATTEMPT_TTL);
        if let Some(prev) = self.observations.insert(key.clone(), meta) {
            let prev_exp = prev.seen.saturating_add(qtn_core::threshold::ATTEMPT_TTL);
            self.observation_expiry.remove(&(prev_exp, key.clone()));
        }
        self.observation_expiry.insert((exp, key));
    }

    fn remove_observation(&mut self, key: &SlotKey) {
        if let Some(prev) = self.observations.remove(key) {
            let prev_exp = prev.seen.saturating_add(qtn_core::threshold::ATTEMPT_TTL);
            self.observation_expiry.remove(&(prev_exp, key.clone()));
        }
    }

    fn retain_bindings_by_master(&mut self, keep_master: impl Fn(&[u8; 32]) -> bool) {
        let drop_keys: Vec<SlotKey> = self
            .bindings
            .iter()
            .filter(|(_, m)| !keep_master(&m.master))
            .map(|(k, _)| k.clone())
            .collect();
        for k in drop_keys {
            self.remove_binding(&k);
        }
    }

    fn retain_observations(&mut self, keep: impl Fn(&ObservationMeta) -> bool) {
        let drop_keys: Vec<SlotKey> = self
            .observations
            .iter()
            .filter(|(_, o)| !keep(o))
            .map(|(k, _)| k.clone())
            .collect();
        for k in drop_keys {
            self.remove_observation(&k);
        }
    }

    fn next_tick(&mut self) -> u64 {
        self.lru_tick = self.lru_tick.wrapping_add(1);
        self.lru_tick
    }
}

fn parse_slot_chunk_blob_name(name: &[u8]) -> Option<(u64, u32, [u8; 32])> {
    if name.len() != 48 || &name[..4] != SLOT_CHUNK_MAGIC {
        return None;
    }
    let epoch = u64::from_be_bytes(name[4..12].try_into().ok()?);
    let chunk_id = u32::from_be_bytes(name[12..16].try_into().ok()?);
    let master: [u8; 32] = name[16..48].try_into().ok()?;
    Some((epoch, chunk_id, master))
}

fn kem_dk_hash(data: &SignerVaultData) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(b"QTN-VETKD-VAULT-KEM-HASH-V1|");
    h.update(data.node_id.to_be_bytes());
    h.update(data.epoch.to_be_bytes());
    h.update(data.kem_dk.as_slice());
    h.finalize().into()
}

fn slot_chunk_blob_name(epoch: u64, chunk_id: u32, master: &[u8; 32]) -> [u8; 48] {
    let mut name = [0u8; 48];
    name[..4].copy_from_slice(SLOT_CHUNK_MAGIC);
    name[4..12].copy_from_slice(&epoch.to_be_bytes());
    name[12..16].copy_from_slice(&chunk_id.to_be_bytes());
    name[16..].copy_from_slice(master);
    name
}

fn encode_slot_index(slots: &BTreeMap<u64, SlotBlobLoc>) -> Result<Vec<u8>, String> {
    let count = u32::try_from(slots.len()).map_err(|_| "VETKD_SLOT_INDEX_TOO_LARGE".to_string())?;
    let mut out = Vec::with_capacity(8 + slots.len() * 20);
    out.extend_from_slice(SLOT_INDEX_MAGIC);
    out.extend_from_slice(&count.to_be_bytes());
    for (&slot_id, loc) in slots {
        out.extend_from_slice(&slot_id.to_be_bytes());
        out.extend_from_slice(&loc.chunk_id.to_be_bytes());
        out.extend_from_slice(&loc.offset.to_be_bytes());
        out.extend_from_slice(&loc.len.to_be_bytes());
    }
    check_value_size(out.len())?;
    Ok(out)
}

// Page zero is the original monolithic index. One independently mutable
// page per physical chunk bounds a one-slot expiry to at most 64 entries.
fn encode_page(page: &BTreeMap<u64, SlotBlobLoc>) -> Result<Vec<u8>, String> {
    let mut bytes = encode_slot_index(page)?;
    bytes[..4].copy_from_slice(SLOT_PAGE_MAGIC);
    Ok(bytes)
}

fn page_key(epoch: u64, master: &[u8; 32], chunk: u32) -> SlotKey {
    address(SLOT_INDEX, epoch, u64::from(chunk) + 1, master)
}

fn encode_pages(
    epoch: u64,
    master: &[u8; 32],
    slots: &BTreeMap<u64, SlotBlobLoc>,
) -> Result<Vec<(SlotKey, Vec<u8>)>, String> {
    let mut pages = BTreeMap::<u32, BTreeMap<_, _>>::new();
    for (&slot, &loc) in slots {
        pages.entry(loc.chunk_id).or_default().insert(slot, loc);
    }
    pages
        .into_iter()
        .map(|(chunk, page)| {
            if page.len() > SLOTS_PER_CHUNK {
                return Err("oversized vetKD slot page".into());
            }
            Ok((page_key(epoch, master, chunk), encode_page(&page)?))
        })
        .collect()
}

fn decode_slot_index(raw: &[u8]) -> Result<BTreeMap<u64, SlotBlobLoc>, String> {
    if raw.len() < 8 || (&raw[..4] != SLOT_INDEX_MAGIC && &raw[..4] != SLOT_PAGE_MAGIC) {
        return Err("invalid vetKD slot index header".into());
    }
    let count = u32::from_be_bytes(raw[4..8].try_into().unwrap()) as usize;
    if raw.len() != 8 + count * 20 {
        return Err("invalid vetKD slot index length".into());
    }
    let mut out = BTreeMap::new();
    for i in 0..count {
        let base = 8 + i * 20;
        let slot_id = u64::from_be_bytes(raw[base..base + 8].try_into().unwrap());
        let chunk_id = u32::from_be_bytes(raw[base + 8..base + 12].try_into().unwrap());
        let offset = u32::from_be_bytes(raw[base + 12..base + 16].try_into().unwrap());
        let len = u32::from_be_bytes(raw[base + 16..base + 20].try_into().unwrap());
        if len == 0 || out.insert(slot_id, SlotBlobLoc { chunk_id, offset, len }).is_some() {
            return Err("invalid or duplicate vetKD slot index entry".into());
        }
    }
    Ok(out)
}

// The same 49-byte storage address, in a distinct material-key namespace.
// Only retention records survive erasure of the old transport key. Never
// use the persistent identity for a slot or a trapdoor header.
fn retention_key(key: &SlotKey) -> [u8; 49] {
    let mut raw: [u8; 49] = key.as_ref().try_into().unwrap();
    debug_assert!(matches!(
        raw[0],
        BINDING | OBSERVED | DISPUTE_INPUT | DISPUTE_PROOF
    ));
    raw[0] |= 0x80;
    raw
}

// Commonware calls Vec<u8>::read_cfg separately for each value, not for
// the concatenated partition. No additional cumulative limit is implied.
fn check_value_size(n: usize) -> Result<(), String> {
    if n > MAX_ENCRYPTED_VAULT_BYTES {
        return Err("VETKD_METADATA_VALUE_TOO_LARGE".into());
    }
    Ok(())
}

fn address(tag: u8, epoch: u64, id: u64, master: &[u8; 32]) -> SlotKey {
    let mut raw = [0; 49];
    raw[0] = tag;
    raw[1..9].copy_from_slice(&epoch.to_be_bytes());
    raw[9..17].copy_from_slice(&id.to_be_bytes());
    raw[17..].copy_from_slice(master);
    SlotKey::new(raw)
}

/// For old headerless bindings only. A decision stored in the binding cannot select its owner.
fn unique_wal_owners<'a>(
    sessions: &BTreeMap<u64, (u64, u64)>,
    unkeyed_sessions: &BTreeMap<u64, u64>,
    frames: impl Iterator<Item = &'a ConsumedNonceFrame>,
) -> Result<BTreeMap<u64, [u8; 32]>, String> {
    let mut owners = BTreeMap::new();
    for f in frames {
        if sessions.get(&f.primary_id) == Some(&(f.epoch, u64::from(f.bitmap)))
            && (unkeyed_sessions.get(&f.primary_id) == Some(&f.epoch)
                || owners.insert(f.primary_id, f.key_id).is_some())
        {
            return Err("VETKD_LEGACY_BINDING_OWNER_AMBIGUOUS".into());
        }
    }
    Ok(owners)
}

impl<E: StorageContext> IsolatedSignerVault<E> {
    fn epoch_legacy_owner(&self, epoch: u64) -> Option<[u8; 32]> {
        [self.legacy_owner, self.staged_legacy_owner]
            .into_iter()
            .flatten()
            .find_map(|(header_epoch, owner)| (header_epoch == epoch).then_some(owner))
    }

    fn stored_legacy_owner(&self, sid: u64) -> Result<Option<[u8; 32]>, String> {
        self.vault_meta
            .as_ref()
            .ok_or("missing vault")?
            .get(&U64::new(VETKD_BINDING_OWNER_PREFIX, sid))
            .map(|v| {
                v.as_slice()
                    .try_into()
                    .map_err(|_| "invalid legacy binding owner".into())
            })
            .transpose()
    }

    fn pinned_legacy_owner(
        &self,
        epoch: u64,
        stored: Option<[u8; 32]>,
    ) -> Result<Option<[u8; 32]>, String> {
        let header = self.epoch_legacy_owner(epoch);
        if matches!((stored, header), (Some(a), Some(b)) if a != b) {
            return Err("VETKD_DERIVED_BINDING_CONFLICT".into());
        }
        Ok(stored.or(header))
    }

    pub(super) fn resolve_legacy_owner(
        &self,
        b: &VetKdDerivedBinding,
    ) -> Result<Option<[u8; 32]>, String> {
        if let Some(owner) =
            self.pinned_legacy_owner(b.epoch, self.stored_legacy_owner(b.session_id)?)?
        {
            return Ok(Some(owner));
        }
        let Ok(slot) = u32::try_from(b.slot_id) else {
            return Ok(None);
        };
        let mut candidates = self
            .journal_index
            .epoch_slots
            .range((b.epoch, slot, [0; 32])..=(b.epoch, slot, [255; 32]))
            .filter_map(|((_, _, key), &sid)| (sid == b.session_id).then_some(*key));
        let first = candidates.next();
        if first.is_some()
            && (candidates.next().is_some()
                || self.legacy_vetkd_sessions.get(&b.session_id) == Some(&b.epoch))
        {
            return Err("VETKD_LEGACY_BINDING_OWNER_AMBIGUOUS".into());
        }
        Ok(first)
    }

    /// Upgrade retained pre-owner records before any recovery deletion. Only sessions without
    /// an authenticated epoch header need the single pass over the historical reservations.
    pub(super) async fn recover_legacy_binding_owners(&mut self) -> Result<(), String> {
        if self.data.key_slot != ThresholdKeySlot::VetKd {
            return Ok(());
        }
        let meta = self.vault_meta.as_ref().ok_or("missing vault")?;
        let mut unresolved = BTreeMap::new();
        let mut upgrades = Vec::new();
        for key in meta
            .keys()
            .filter(|k| k.prefix() == VETKD_DERIVED_BINDING_PREFIX)
        {
            let sid = key.value();
            let b = self.read_legacy_binding(sid)?.ok_or("missing binding")?;
            let stored = self.stored_legacy_owner(sid)?;
            if let Some(owner) = self.pinned_legacy_owner(b.epoch, stored)? {
                if let Some(frame) = self.journal_index.derived.get(&(owner, sid)) {
                    check_binding(frame, &b)?;
                }
                if stored.is_none() {
                    upgrades.push((U64::new(VETKD_BINDING_OWNER_PREFIX, sid), owner));
                }
            } else {
                unresolved.insert(sid, (b.epoch, b.slot_id));
            }
        }
        if !unresolved.is_empty() {
            for (sid, owner) in unique_wal_owners(
                &unresolved,
                &self.legacy_vetkd_sessions,
                self.journal_index.derived.values(),
            )? {
                let b = self.read_legacy_binding(sid)?.ok_or("missing binding")?;
                let frame = self
                    .journal_index
                    .derived
                    .get(&(owner, sid))
                    .ok_or("missing WAL reservation")?;
                check_binding(frame, &b)?;
                upgrades.push((U64::new(VETKD_BINDING_OWNER_PREFIX, sid), owner));
            }
        }
        if !upgrades.is_empty() {
            let mut meta = self.take_vault_meta()?;
            self.poisoned = true;
            for (key, owner) in upgrades {
                meta.put(key, owner.to_vec());
            }
            self.vault_meta = Some(
                meta.sync()
                    .await
                    .map_err(|e| format!("sync legacy binding owners: {e}"))?,
            );
            self.poisoned = false;
        }
        Ok(())
    }

    pub(super) fn find_legacy_reservation(
        &self,
        binding: &VetKdDerivedBinding,
    ) -> Result<Option<ConsumedNonceFrame>, String> {
        let sid = binding.session_id;
        let Some(owner) = self.resolve_legacy_owner(binding)? else {
            return Ok(None);
        };
        // A keyed WAL reserves (master, session) for the master's lifetime. Once the
        // owner is known, a disagreement with that reservation must remain an error.
        let Some(frame) = self.journal_index.derived.get(&(owner, sid)) else {
            return Ok(None);
        };
        check_binding(frame, binding)?;
        Ok(Some(*frame))
    }

    pub(super) fn legacy_binding_for_frame(
        &self,
        frame: &ConsumedNonceFrame,
    ) -> Result<Option<VetKdDerivedBinding>, String> {
        let Some(binding) = self.read_legacy_binding(frame.primary_id)? else {
            return Ok(None);
        };
        if binding.epoch != frame.epoch || binding.slot_id != u64::from(frame.bitmap) {
            return Ok(None);
        }
        Ok((self.find_legacy_reservation(&binding)? == Some(*frame)).then_some(binding))
    }

    async fn slot_blob_names(&self) -> Result<Vec<Vec<u8>>, String> {
        match self.storage_ctx.scan(&self.slot_blob_partition).await {
            Ok(blobs) => Ok(blobs),
            Err(commonware_runtime::Error::PartitionMissing(_)) => Ok(Vec::new()),
            Err(e) => Err(format!("scan dispute storage: {e}")),
        }
    }

    // A filename pins the epoch and master but has no slot number. An exact scoped
    // binding takes precedence. Preserve genuinely unattributed files for recovery.
    fn dispute_has_binding(&self, epoch: u64, sid: u64, master: &[u8; 32]) -> Result<bool, String> {
        if self
            .scoped_cache
            .bindings
            .contains_key(&address(BINDING, epoch, sid, master))
        {
            return Ok(true);
        }
        let Some(b) = self.read_legacy_binding(sid)? else {
            return Ok(false);
        };
        if b.epoch != epoch {
            return Ok(false);
        }
        if let Some(owner) = self.resolve_legacy_owner(&b)? {
            if &owner != master {
                return Ok(false);
            }
            if let Some(frame) = self.journal_index.derived.get(&(owner, sid)) {
                check_binding(frame, &b)?;
                return Ok(true);
            }
        }
        Err("VETKD_LEGACY_BINDING_OWNER_AMBIGUOUS".into())
    }

    pub(super) async fn check_unreserved_legacy_evidence(
        &self,
        sessions: &BTreeSet<u64>,
    ) -> Result<(), String> {
        if sessions.is_empty() {
            return Ok(());
        }
        for name in self.slot_blob_names().await? {
            if name.len() == 49 && matches!(name[0], DISPUTE_INPUT | DISPUTE_PROOF) {
                let sid = u64::from_be_bytes(name[9..17].try_into().unwrap());
                if sessions.contains(&sid) {
                    self.dispute_has_binding(
                        u64::from_be_bytes(name[1..9].try_into().unwrap()),
                        sid,
                        name[17..].try_into().unwrap(),
                    )?;
                }
            }
        }
        Ok(())
    }

    fn scoped_store(&self) -> Result<&Metadata<E, SlotKey, Vec<u8>>, String> {
        self.check_not_poisoned()?;
        self.vetkd_slots
            .as_ref()
            .ok_or_else(|| "missing vetKD slot partition".into())
    }

    fn scoped_runtime_store(&self) -> Result<&Metadata<E, SlotKey, Vec<u8>>, String> {
        self.check_not_poisoned()?;
        self.scoped_runtime_meta
            .as_ref()
            .ok_or_else(|| "missing vetKD scoped runtime partition".into())
    }

    fn get_runtime_record(&self, key: &SlotKey) -> Result<Option<&Vec<u8>>, String> {
        if let Some(v) = self.scoped_runtime_store()?.get(key) {
            return Ok(Some(v));
        }
        Ok(self.scoped_store()?.get(key))
    }

    pub(crate) fn has_imported_master(&self, key: &[u8; 32]) -> Result<bool, String> {
        Ok(self
            .scoped_store()?
            .get(&address(HEADER, self.data.epoch, 0, key))
            .is_some())
    }
    pub(crate) fn has_scoped_masters(&self) -> Result<bool, String> {
        Ok(self.scoped_store()?.keys().any(|k| {
            matches!(
                k.as_ref()[0],
                HEADER
                    | PRIOR_HEADER
                    | STAGED_MASTER_HEADER
                    | STAGED_MASTER_INDEX
                    | SLOT
                    | SLOT_INDEX
                    | BINDING
                    | RETIRED
                    | OBSERVED
            )
        }) || self
            .scoped_runtime_store()?
            .keys()
            .any(|k| matches!(k.as_ref()[0], BINDING | OBSERVED)))
    }

    pub(crate) fn has_scoped_slot(&self, epoch: u64, slot_id: u64, master: &[u8; 32]) -> bool {
        self.scoped_cache
            .slot_index
            .get(&(epoch, *master))
            .is_some_and(|m| m.contains_key(&slot_id))
            || self
                .vetkd_slots
                .as_ref()
                .is_some_and(|s| s.get(&address(SLOT, epoch, slot_id, master)).is_some())
    }

    /// The durable retirement marker is the commit point. A crash after its sync
    /// can leave hot records behind. Finish that deletion before opening bindings.
    pub(super) async fn recover_scoped_retirements(&mut self) -> Result<(), String> {
        if !self.imported_mode() {
            return Ok(());
        }
        let retired: BTreeSet<[u8; 32]> = self
            .scoped_store()?
            .keys()
            .filter(|k| k.as_ref()[0] == RETIRED)
            .map(|k| k.as_ref()[17..].try_into().unwrap())
            .collect();
        if retired.is_empty() {
            return Ok(());
        }
        let stale: Vec<_> = self
            .scoped_runtime_store()?
            .keys()
            .filter(|k| retired.contains(<&[u8; 32]>::try_from(&k.as_ref()[17..]).unwrap()))
            .cloned()
            .collect();
        if !stale.is_empty() {
            let rt = self
                .scoped_runtime_meta
                .as_mut()
                .ok_or("missing runtime partition")?;
            for key in stale {
                rt.remove(&key);
            }
            self.sync_scoped_runtime().await?;
        }
        self.prune_closed_deliveries(|f| retired.contains(&f.key_id))
    }

    // Build just the location index before streaming WAL recovery. This lets
    // replay retain exact frames for live slots and all retained evidence only.
    pub(super) fn load_scoped_indices(&mut self) -> Result<(), String> {
        if self.data.key_slot != ThresholdKeySlot::VetKd {
            return Ok(());
        }
        let store = self.vetkd_slots.as_ref().ok_or("missing vetKD slots")?;
        for key in store.keys().filter(|k| k.as_ref()[0] == SLOT_INDEX) {
            let raw: &[u8] = key.as_ref();
            let epoch = u64::from_be_bytes(raw[1..9].try_into().unwrap());
            let page = u64::from_be_bytes(raw[9..17].try_into().unwrap());
            let master: [u8; 32] = raw[17..].try_into().unwrap();
            let bytes = store.get(key).ok_or("missing slot index")?;
            let magic = if page == 0 {
                SLOT_INDEX_MAGIC
            } else {
                SLOT_PAGE_MAGIC
            };
            if !bytes.starts_with(magic) {
                return Err("wrong slot index layout".into());
            }
            let slots = decode_slot_index(bytes)?;
            if page != 0
                && (slots.len() > SLOTS_PER_CHUNK
                    || slots
                        .values()
                        .any(|loc| u64::from(loc.chunk_id) + 1 != page)
                    || store.get(&address(SLOT_INDEX, epoch, 0, &master)).is_some())
            {
                return Err("inconsistent vetKD slot page".into());
            }
            let index = self
                .scoped_cache
                .slot_index
                .entry((epoch, master))
                .or_default();
            for (slot, loc) in slots {
                if index.insert(slot, loc).is_some() {
                    return Err("duplicate vetKD slot across pages".into());
                }
            }
        }
        Ok(())
    }

    pub(super) fn retain_wal_delivery(&self, f: &ConsumedNonceFrame) -> Result<bool, String> {
        // Headerless legacy records need all candidates for owner resolution.
        if f.epoch > self.data.epoch
            || self
                .vault_meta
                .as_ref()
                .ok_or("missing vault metadata")?
                .get(&Self::vetkd_binding_meta_key(f.primary_id))
                .is_some()
            || self
                .get_runtime_record(&address(BINDING, f.epoch, f.primary_id, &f.key_id))?
                .is_some()
        {
            return Ok(true);
        }
        Ok(f.epoch == self.data.epoch && self.has_scoped_slot(f.epoch, f.bitmap.into(), &f.key_id))
    }

    // A cutover can remove many live locations. Keep detailed frames only for
    // the selected locations' remaining evidence; the spent bitmaps are permanent.
    pub(super) fn prune_closed_deliveries(
        &mut self,
        matches: impl Fn(&ConsumedNonceFrame) -> bool,
    ) -> Result<(), String> {
        let mut closed = Vec::new();
        for f in self.journal_index.derived.values().filter(|f| matches(f)) {
            if !self.retain_wal_delivery(f)? {
                closed.push((f.epoch, f.key_id, f.bitmap));
            }
        }
        for (epoch, key, slot) in closed {
            self.journal_index.forget_delivery(epoch, key, slot);
        }
        Ok(())
    }

    pub(super) fn prune_delivery_slot(
        &mut self,
        epoch: u64,
        key: [u8; 32],
        slot: u32,
    ) -> Result<(), String> {
        if let Some(sid) = self.journal_index.epoch_slots.get(&(epoch, slot, key)) {
            let frame = &self.journal_index.derived[&(key, *sid)];
            if !self.retain_wal_delivery(frame)? {
                self.journal_index.forget_delivery(epoch, key, slot);
            }
        }
        Ok(())
    }

    async fn migrate_slot_pages(&mut self) -> Result<(), String> {
        let mut edits = Vec::new();
        for (&(epoch, master), slots) in &self.scoped_cache.slot_index {
            let key = address(SLOT_INDEX, epoch, 0, &master);
            if self.scoped_store()?.get(&key).is_some() {
                edits.push((key, encode_pages(epoch, &master, slots)?));
            }
        }
        if edits.is_empty() {
            return Ok(());
        }
        let store = self.vetkd_slots.as_mut().ok_or("missing vetKD slots")?;
        for (old, pages) in edits {
            store.remove(&old);
            for (key, page) in pages {
                store.put(key, page);
            }
        }
        self.sync_scoped().await
    }

    /// Populates in-memory scoped slot index, expiry min-indices, and current-epoch
    /// verified anchors once on vault open/create (`O(live metadata)`).
    pub(super) fn hydrate_scoped_cache(&mut self) -> Result<(), String> {
        if self.data.key_slot != ThresholdKeySlot::VetKd {
            return Ok(());
        }
        let dk_hash = kem_dk_hash(&self.data);
        let cur_epoch = self.data.epoch;
        for (&(epoch, master), map) in &self.scoped_cache.slot_index {
            if epoch == cur_epoch {
                self.scoped_cache
                    .unbound_slots
                    .extend(map.keys().copied().map(|id| (epoch, master, id)));
            }
        }
        let all_keys: BTreeSet<_> = self
            .scoped_store()?
            .keys()
            .chain(self.scoped_runtime_store()?.keys())
            .cloned()
            .collect();
        for key in all_keys {
            let raw_k: &[u8] = key.as_ref();
            let tag = raw_k[0];
            let epoch = u64::from_be_bytes(raw_k[1..9].try_into().unwrap());
            let id = u64::from_be_bytes(raw_k[9..17].try_into().unwrap());
            let master: [u8; 32] = raw_k[17..].try_into().unwrap();
            match tag {
                SLOT if epoch == cur_epoch => {
                    self.scoped_cache.unbound_slots.insert((epoch, master, id));
                }
                BINDING => {
                    let b = self.binding_at(&key)?;
                    self.scoped_cache.insert_binding(
                        key,
                        BindingMeta {
                            retain_through: b.retain_through,
                            epoch: b.epoch,
                            slot_id: b.slot_id,
                            master,
                            public_tpk_verified: b.public_tpk_verified,
                        },
                    );
                }
                OBSERVED => {
                    let record = self
                        .get_runtime_record(&key)?
                        .ok_or("missing slot observation")?;
                    let bytes = self.data.open_material(&retention_key(&key), &[], record)?;
                    let seen = u64::from_be_bytes(
                        bytes
                            .as_slice()
                            .try_into()
                            .map_err(|_| "invalid scoped slot observation")?,
                    );
                    self.scoped_cache.insert_observation(
                        key,
                        ObservationMeta {
                            seen,
                            epoch,
                            used: id,
                            master,
                        },
                    );
                }
                HEADER if epoch == cur_epoch => {
                    if let Some(record) = self.scoped_store()?.get(&key) {
                        if let Some(anchor) = record.get(..32) {
                            if self.data.open_material(&key, anchor, &record[32..]).is_ok() {
                                self.scoped_cache.verified_anchors.insert(
                                    (epoch, master),
                                    (dk_hash, anchor.try_into().unwrap()),
                                );
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        self.scoped_cache
            .unbound_slots
            .retain(|slot| !self.scoped_cache.retained_by_slot.contains_key(slot));
        Ok(())
    }

    /// Crash-recovery self-healer executed once on vault open/create:
    /// 1. VetKD vaults, including legacy `K_0`, check all dispute references before deleting
    ///    orphaned blobs or old inputs with archived proofs. Every vault then drains its
    ///    durable `PENDING_DISPUTE_UNLINKS_KEY` queue.
    /// 2. For `imported_mode()` vaults, also completes or rolls back any interrupted
    ///    `rotate_scoped_masters_batch` by removing stale (`epoch != self.data.epoch`)
    ///    `HEADER | SLOT | SLOT_INDEX | OBSERVED` records while STRICTLY preserving
    ///    `retention_key`-sealed prior-epoch `BINDING` dispute records, and unlinks any orphaned
    ///    `VSK1` chunk blobs not referenced by a live `slot_index` entry.
    pub(super) async fn reconcile_scoped_storage_on_open(&mut self) -> Result<(), String> {
        let cur_epoch = self.data.epoch;
        let local_epoch_erased =
            self.data.kem_dk.is_empty() && self.data.vetkd_mp12_payload.is_none();
        if self.data.key_slot == ThresholdKeySlot::VetKd {
            let blobs = self.slot_blob_names().await?;
            let blob_set: BTreeSet<Vec<u8>> = blobs.iter().cloned().collect();
            let mut obsolete = Vec::new();
            for name in blobs {
                if name.len() == 49 && matches!(name[0], DISPUTE_INPUT | DISPUTE_PROOF) {
                    let blob_epoch = u64::from_be_bytes(name[1..9].try_into().unwrap());
                    let sid = u64::from_be_bytes(name[9..17].try_into().unwrap());
                    let master: [u8; 32] = name[17..49].try_into().unwrap();
                    let has_binding = self.dispute_has_binding(blob_epoch, sid, &master)?;
                    let mut proof_name: [u8; 49] = name.as_slice().try_into().unwrap();
                    proof_name[0] = DISPUTE_PROOF;
                    let superseded_input = name[0] == DISPUTE_INPUT
                        && (blob_epoch < cur_epoch || local_epoch_erased)
                        && blob_set.contains(proof_name.as_slice());
                    if !has_binding || superseded_input {
                        obsolete.push(name);
                    }
                }
            }
            // Finish reading the reference index before deleting any orphan candidates.
            for name in obsolete {
                self.storage_ctx
                    .remove(&self.slot_blob_partition, Some(&name))
                    .await
                    .map_err(|e| e.to_string())?;
            }
        }
        self.flush_pending_dispute_unlinks().await?;
        if self.data.key_slot != ThresholdKeySlot::VetKd {
            return Ok(());
        }
        // A staged legacy epoch is recoverable until the rotation decision is committed.
        let staged_epoch = self.staged.as_ref().map(|v| v.epoch);
        let live =
            |epoch| (epoch == cur_epoch && !local_epoch_erased) || Some(epoch) == staged_epoch;
        let stale_static_keys: Vec<SlotKey> = self
            .scoped_store()?
            .keys()
            .filter(|k| {
                let raw: &[u8] = k.as_ref();
                matches!(
                    raw[0],
                    42 | HEADER
                        | PRIOR_HEADER
                        | STAGED_MASTER_HEADER
                        | STAGED_MASTER_INDEX
                        | SLOT
                        | SLOT_INDEX
                        | OBSERVED
                ) && !live(u64::from_be_bytes(raw[1..9].try_into().unwrap()))
            })
            .cloned()
            .collect();
        if !stale_static_keys.is_empty() {
            let store = self.vetkd_slots.as_mut().ok_or("missing vetKD slots")?;
            for k in &stale_static_keys {
                store.remove(k);
            }
            self.sync_scoped().await?;
        }
        let stale_runtime_obs: Vec<SlotKey> = self
            .scoped_runtime_store()?
            .keys()
            .filter(|k| {
                let raw: &[u8] = k.as_ref();
                raw[0] == OBSERVED && !live(u64::from_be_bytes(raw[1..9].try_into().unwrap()))
            })
            .cloned()
            .collect();
        if !stale_runtime_obs.is_empty() {
            let rt = self
                .scoped_runtime_meta
                .as_mut()
                .ok_or("missing vetKD scoped runtime partition")?;
            for k in &stale_runtime_obs {
                rt.remove(k);
            }
            self.sync_scoped_runtime().await?;
        }
        self.scoped_cache
            .unbound_slots
            .retain(|(epoch, _, _)| live(*epoch));
        self.scoped_cache
            .verified_anchors
            .retain(|(epoch, _), _| live(*epoch));
        self.scoped_cache
            .loaded_masters
            .retain(|(epoch, _), _| live(*epoch));
        self.scoped_cache
            .slot_index
            .retain(|(epoch, _), _| live(*epoch));
        self.scoped_cache.retain_observations(|o| live(o.epoch));
        self.migrate_slot_pages().await?;

        self.scoped_cache.chunk_cleanup_pending = true;
        self.retry_slot_chunk_cleanup().await
    }

    #[cfg(test)]
    pub(crate) fn has_pending_slot_chunk_cleanup(&self) -> bool {
        self.scoped_cache.chunk_cleanup_pending
    }

    /// The durable list of orphans is reconstructed from the blob directory.
    /// Never replay a stale unlink by name: a refill may have reused the name.
    pub(crate) async fn retry_slot_chunk_cleanup(&mut self) -> Result<(), String> {
        if !self.scoped_cache.chunk_cleanup_pending {
            return Ok(());
        }
        let mut live = BTreeSet::new();
        for (&(epoch, master), slots) in &self.scoped_cache.slot_index {
            live.extend(slots.values().map(|loc| (epoch, master, loc.chunk_id)));
        }
        let store = self.scoped_store()?;
        for key in store
            .keys()
            .filter(|k| k.as_ref()[0] == STAGED_MASTER_INDEX)
        {
            let raw: &[u8] = key.as_ref();
            let epoch = u64::from_be_bytes(raw[1..9].try_into().unwrap());
            let master: [u8; 32] = raw[17..].try_into().unwrap();
            let slots = decode_slot_index(store.get(key).ok_or("missing staged slot index")?)?;
            live.extend(slots.values().map(|loc| (epoch, master, loc.chunk_id)));
        }
        let orphans = self
            .slot_blob_names()
            .await?
            .into_iter()
            .filter_map(|name| {
                let (epoch, chunk, master) = parse_slot_chunk_blob_name(&name)?;
                let entry = (epoch, master, chunk);
                (!live.contains(&entry)).then_some(entry)
            })
            .collect();
        // Only a complete reference scan can clear the previous retry request.
        // A failed physical removal below sets it again.
        self.scoped_cache.chunk_cleanup_pending = false;
        self.unlink_slot_chunks(orphans).await;
        Ok(())
    }

    /// Erases scoped epoch-bound trapdoor material (`HEADER | SLOT | SLOT_INDEX | OBSERVED` +
    /// chunk blobs) for `epoch` while strictly preserving `BINDING` dispute records.
    /// Safe to call during epoch cutover while `self.poisoned` is set (`install_rotation`).
    pub(super) async fn erase_scoped_epoch(&mut self, epoch: u64) -> Result<(), String> {
        let was_poisoned = self.poisoned;
        let mut chunks = BTreeSet::<([u8; 32], u32)>::new();
        for (&(ep, master), slots) in &self.scoped_cache.slot_index {
            if ep == epoch {
                for loc in slots.values() {
                    chunks.insert((master, loc.chunk_id));
                }
            }
        }
        if let Some(store) = self.vetkd_slots.as_ref() {
            for k in store.keys() {
                let raw: &[u8] = k.as_ref();
                if raw[0] == STAGED_MASTER_INDEX
                    && u64::from_be_bytes(raw[1..9].try_into().unwrap()) == epoch
                {
                    let master: [u8; 32] = raw[17..49].try_into().unwrap();
                    if let Some(rec) = store.get(k) {
                        for loc in decode_slot_index(rec)?.values() {
                            chunks.insert((master, loc.chunk_id));
                        }
                    }
                }
            }
        }
        let static_keys: Vec<SlotKey> = self
            .vetkd_slots
            .as_ref()
            .ok_or("missing vetKD slots")?
            .keys()
            .filter(|k| {
                let raw: &[u8] = k.as_ref();
                matches!(
                    raw[0],
                    42 | HEADER
                        | PRIOR_HEADER
                        | STAGED_MASTER_HEADER
                        | STAGED_MASTER_INDEX
                        | SLOT
                        | SLOT_INDEX
                        | OBSERVED
                ) && u64::from_be_bytes(raw[1..9].try_into().unwrap()) == epoch
            })
            .cloned()
            .collect();
        if !static_keys.is_empty() {
            let store = self.vetkd_slots.as_mut().ok_or("missing vetKD slots")?;
            for k in &static_keys {
                store.remove(k);
            }
            self.poisoned = true;
            slots::sync(&mut self.vetkd_slots).await?;
            self.poisoned = was_poisoned;
        }
        let rt_obs: Vec<SlotKey> = self
            .scoped_runtime_meta
            .as_ref()
            .ok_or("missing vetKD scoped runtime partition")?
            .keys()
            .filter(|k| {
                let raw: &[u8] = k.as_ref();
                raw[0] == OBSERVED && u64::from_be_bytes(raw[1..9].try_into().unwrap()) == epoch
            })
            .cloned()
            .collect();
        if !rt_obs.is_empty() {
            let rt = self
                .scoped_runtime_meta
                .as_mut()
                .ok_or("missing vetKD scoped runtime partition")?;
            for k in &rt_obs {
                rt.remove(k);
            }
            self.poisoned = true;
            slots::sync(&mut self.scoped_runtime_meta).await?;
            self.poisoned = was_poisoned;
        }
        self.scoped_cache
            .unbound_slots
            .retain(|(ep, _, _)| *ep != epoch);
        self.scoped_cache
            .slot_index
            .retain(|&(ep, _), _| ep != epoch);
        self.scoped_cache.retain_observations(|o| o.epoch != epoch);
        self.scoped_cache
            .verified_anchors
            .retain(|&(ep, _), _| ep != epoch);
        self.scoped_cache
            .loaded_masters
            .retain(|&(ep, _), _| ep != epoch);
        self.unlink_slot_chunks(
            chunks
                .into_iter()
                .map(|(master, chunk)| (epoch, master, chunk))
                .collect(),
        )
        .await;
        Ok(())
    }

    fn check_master_live(&self, master: &[u8; 32]) -> Result<(), String> {
        if self
            .scoped_store()?
            .get(&address(RETIRED, 0, 0, master))
            .is_some()
        {
            return Err("MASTER_RETIRED".into());
        }
        Ok(())
    }

    async fn sync_scoped(&mut self) -> Result<(), String> {
        self.poisoned = true;
        slots::sync(&mut self.vetkd_slots).await?;
        self.poisoned = false;
        Ok(())
    }

    async fn sync_scoped_runtime(&mut self) -> Result<(), String> {
        self.poisoned = true;
        slots::sync(&mut self.scoped_runtime_meta).await?;
        self.poisoned = false;
        Ok(())
    }

    async fn write_slot_chunk_blob(
        &self,
        epoch: u64,
        chunk_id: u32,
        master: &[u8; 32],
        bytes: Vec<u8>,
    ) -> Result<(), String> {
        let name = slot_chunk_blob_name(epoch, chunk_id, master);
        let len = bytes.len() as u64;
        let (blob, existing_len) = self
            .storage_ctx
            .open(&self.slot_blob_partition, &name)
            .await
            .map_err(|e| format!("open vetKD slot chunk blob: {e}"))?;
        if existing_len != len {
            blob.resize(len)
                .await
                .map_err(|e| format!("resize vetKD slot chunk blob: {e}"))?;
        }
        blob.write_at(0, bytes, WriteOptions::default())
            .await
            .map_err(|e| format!("write vetKD slot chunk blob: {e}"))?;
        blob.sync()
            .await
            .map_err(|e| format!("sync vetKD slot chunk blob: {e}"))?;
        Ok(())
    }

    async fn read_slot_from_chunk_blob(
        &self,
        epoch: u64,
        master: &[u8; 32],
        loc: SlotBlobLoc,
    ) -> Result<Vec<u8>, String> {
        let name = slot_chunk_blob_name(epoch, loc.chunk_id, master);
        let (blob, size) = self
            .storage_ctx
            .open(&self.slot_blob_partition, &name)
            .await
            .map_err(|e| format!("open vetKD slot chunk blob: {e}"))?;
        let end = u64::from(loc.offset)
            .checked_add(u64::from(loc.len))
            .ok_or("vetKD slot chunk offset overflow")?;
        if end > size {
            return Err("truncated vetKD slot chunk blob".into());
        }
        let buf = blob
            .read_at(u64::from(loc.offset), loc.len as usize, ReadOptions::default())
            .await
            .map_err(|e| format!("read vetKD slot chunk blob: {e}"))?;
        Ok(buf.coalesce().as_ref().to_vec())
    }

    /// All callers have already durably removed the references to these chunks.
    async fn unlink_slot_chunks(&mut self, chunks: Vec<(u64, [u8; 32], u32)>) {
        let mut failed = 0;
        let mut last = String::new();
        for (epoch, master, chunk) in chunks {
            let name = slot_chunk_blob_name(epoch, chunk, &master);
            #[cfg(test)]
            if FAIL_CHUNK_REMOVAL.with(|fail| fail.get()) {
                failed += 1;
                last = "injected unlink failure".into();
                continue;
            }
            match self
                .storage_ctx
                .remove(&self.slot_blob_partition, Some(&name))
                .await
            {
                Ok(())
                | Err(commonware_runtime::Error::BlobMissing(_, _))
                | Err(commonware_runtime::Error::PartitionMissing(_)) => {}
                Err(e) => {
                    failed += 1;
                    last = e.to_string();
                }
            }
        }
        if failed > 0 {
            self.scoped_cache.chunk_cleanup_pending = true;
            eprintln!("[signer-vault] VETKD_CHUNK_CLEANUP_PENDING: {failed} unlink(s) failed: {last}");
        }
    }

    /// Validate the detached header once and one opening at a time. Only one
    /// chunk of ciphertext is buffered. The caller publishes its index last.
    async fn stream_scoped_master(
        &self,
        data: &SignerVaultData,
        master: &[u8; 32],
        anchor: &[u8; 32],
        share: &ReplicaVetKdShare,
    ) -> Result<(Vec<u8>, BTreeMap<u64, SlotBlobLoc>), String> {
        let epoch = data.epoch;
        let header = vetkd_epoch_header(share)?;
        if verify_vetkd_vault_bytes_and_anchor_commitment(epoch, share.node_id, &header)? != *anchor {
            return Err("VETKD_HEADER_ANCHOR_MISMATCH".into());
        }
        let mut header_val = anchor.to_vec();
        header_val.extend(data.seal_material(&address(HEADER, epoch, 0, master), anchor, &header)?);
        check_value_size(header_val.len())?;
        drop(header);
        let mut index = BTreeMap::new();
        let mut buf = Vec::new();
        let mut chunk_id = 0;
        for (&slot, commitment) in &share.public_anchor.perturb_commitments {
            let opening = share.encode_vault_slot(slot)?;
            let sealed = data.seal_material(
                &address(SLOT, epoch, slot, master),
                commitment.as_ref(),
                &opening,
            )?;
            drop(opening);
            check_value_size(sealed.len())?;
            if buf.is_empty() {
                let count =
                    (share.public_anchor.perturb_commitments.len() - index.len()).min(SLOTS_PER_CHUNK);
                // The only varying integer in a canonical slot record is its 1–9 byte ID.
                let capacity = (sealed.len() + 8)
                    .checked_mul(count)
                    .ok_or("slot chunk overflow")?;
                buf.try_reserve_exact(capacity).map_err(|e| e.to_string())?;
            }
            let offset = u32::try_from(buf.len()).map_err(|_| "slot offset overflow")?;
            let len = u32::try_from(sealed.len()).map_err(|_| "slot length overflow")?;
            index.insert(
                slot,
                SlotBlobLoc {
                    chunk_id,
                    offset,
                    len,
                },
            );
            buf.extend_from_slice(&sealed);
            drop(sealed);
            if index.len() % SLOTS_PER_CHUNK == 0 {
                self.write_slot_chunk_blob(epoch, chunk_id, master, std::mem::take(&mut buf))
                    .await?;
                chunk_id = chunk_id.checked_add(1).ok_or("slot chunk overflow")?;
            }
        }
        if !buf.is_empty() {
            self.write_slot_chunk_blob(epoch, chunk_id, master, buf)
                .await?;
        }
        Ok((header_val, index))
    }

    /// Provision after validating the finalized (K, epoch, node) anchor and
    /// genesis seed externally. Use the node's existing encrypted identity
    /// vault, with no legacy single-key header. Never replace a live key.
    pub async fn import_vetkd_master(
        &mut self,
        master: &[u8; 32],
        rho: &[u8; 32],
        anchor: &[u8; 32],
        share: &ReplicaVetKdShare,
    ) -> Result<(), String> {
        self.check_master_live(master)?;
        let epoch = self.data.epoch;
        let header_key = address(HEADER, epoch, 0, master);
        if self.data.key_slot != ThresholdKeySlot::VetKd
            || self.data.vetkd_mp12_payload.is_some()
            || self.staged.is_some()
            || share.epoch != epoch
            || share.node_id != self.data.node_id
            || share.mpk.master_key_id()? != *master
            || *share.mpk.rho_a != *rho
            || share
                .public_anchor
                .anchor_commitment(epoch, share.node_id)?
                != *anchor
            || self.scoped_store()?.get(&header_key).is_some()
        {
            return Err("INVALID_VETKD_MASTER_PROVISIONING".into());
        }
        let (header_val, index_map) = self
            .stream_scoped_master(&self.data, master, anchor, share)
            .await?;
        let pages = encode_pages(epoch, master, &index_map)?;

        let store = self.vetkd_slots.as_mut().ok_or("missing vetKD slots")?;
        for (key, bytes) in pages {
            store.put(key, bytes);
        }
        store.put(header_key, header_val);
        self.sync_scoped().await?;

        if !index_map.is_empty() {
            self.scoped_cache
                .unbound_slots
                .extend(index_map.keys().copied().map(|id| (epoch, *master, id)));
            self.scoped_cache
                .slot_index
                .insert((epoch, *master), index_map);
        }
        self.scoped_cache
            .verified_anchors
            .insert((epoch, *master), (kem_dk_hash(&self.data), *anchor));
        self.scoped_cache.loaded_masters.remove(&(epoch, *master));
        Ok(())
    }

    /// Restores full public `v_off_packed` slot openings from chunked `SLOT` blobs into
    /// `rep.public_anchor.pool_v_off_packed` so `vetkd_epoch_header` can recompute slot leaf
    /// hashes after intra-epoch slot replenishment (`P1-6` / `P2-3`).
    pub(crate) async fn restore_imported_public_slots(
        &self,
        epoch: u64,
        master: &[u8; 32],
        rep: &mut ReplicaVetKdShare,
    ) -> Result<(), String> {
        self.check_not_poisoned()?;
        self.check_master_live(master)?;
        if epoch != self.data.epoch || rep.epoch != epoch || rep.node_id != self.data.node_id {
            return Err("wrong imported master epoch for slot restoration".into());
        }
        let mut loaded = BTreeMap::new();
        for (&id, com) in &rep.public_anchor.perturb_commitments {
            if !self.has_scoped_slot(epoch, id, master) {
                continue;
            }
            let key = address(SLOT, epoch, id, master);
            let raw = if let Some(loc) = self
                .scoped_cache
                .slot_index
                .get(&(epoch, *master))
                .and_then(|m| m.get(&id))
                .copied()
            {
                let sealed = self.read_slot_from_chunk_blob(epoch, master, loc).await?;
                self.data.open_material(&key, com.as_ref(), &sealed)?
            } else {
                let record = self
                    .scoped_store()?
                    .get(&key)
                    .ok_or("missing imported slot")?;
                self.data.open_material(&key, com.as_ref(), record)?
            };
            let v_off = ReplicaVetKdShare::verify_vault_slot_and_extract_public_v_off(
                epoch,
                self.data.node_id,
                &rep.public_anchor,
                id,
                &raw,
            )?;
            loaded.insert(id, v_off);
        }
        rep.public_anchor
            .restore_public_slots(|id, _| loaded.remove(&id))
    }

    /// Appends newly replenished intra-epoch perturbation slots (`new_slots > current_slots`) in
    /// 64-slot `VSK1` chunk blobs (`O(Δ_slots)` I/O and RAM), archives `PRIOR_HEADER` for
    /// pre-replenishment in-flight orders (`[P1-5]`), verifies every retained and newly appended
    /// Stages newly replenished intra-epoch perturbation slots (`new_cap > start`) in 64-slot
    /// `VSK1` chunk blobs (`O(Δ_slots)` I/O and RAM), verifies every live retained and newly
    /// appended slot opening (`[P1-4]`, `[P1-6]`), and persists `STAGED_MASTER_HEADER` +
    /// `STAGED_MASTER_INDEX` WITHOUT mutating live `HEADER` or `SLOT_INDEX` (`[P1-3]`).
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn stage_imported_master_slots(
        &mut self,
        master: &[u8; 32],
        rho: &[u8; 32],
        start: u64,
        new_cap: u64,
        new_anchor: &[u8; 32],
        output: [u8; 32],
        updated_share: &ReplicaVetKdShare,
    ) -> Result<(), String> {
        use qtn_core::pq_vetkd::VETKD_RESHARE_SELFTEST_SLOT_ID;
        let expected_voff_bytes = qtn_core::pq_vetkd::VETKD_SLOT_PUBLIC_BYTES;

        self.check_not_poisoned()?;
        self.check_master_live(master)?;
        let epoch = self.data.epoch;
        let header_key = address(HEADER, epoch, 0, master);
        if !self.imported_mode()
            || self.staged.is_some()
            || new_cap <= start
            || updated_share.epoch != epoch
            || updated_share.node_id != self.data.node_id
            || updated_share.mpk.master_key_id()? != *master
            || *updated_share.mpk.rho_a != *rho
            || updated_share
                .public_anchor
                .anchor_commitment(epoch, updated_share.node_id)?
                != *new_anchor
        {
            return Err("INVALID_VETKD_MASTER_SLOT_REPLENISHMENT".into());
        }

        let (old_anchor, old_raw) = {
            let store = self.scoped_store()?;
            let Some(old_rec) = store.get(&header_key) else {
                return Err("INVALID_VETKD_MASTER_SLOT_REPLENISHMENT".into());
            };
            let old_anchor_slice = old_rec.get(..32).ok_or("truncated vetKD header")?;
            let old_anchor_arr: [u8; 32] = old_anchor_slice.try_into().unwrap();
            let raw = self
                .data
                .open_material(&header_key, &old_anchor_arr, &old_rec[32..])?;
            (old_anchor_arr, raw)
        };
        let existing_share = replica_vetkd_share_from_vault_bytes(
            self.data.node_id,
            epoch,
            &updated_share.mpk,
            &old_raw,
            self.data.pairwise_prf_book(),
        )?;
        if existing_share
            .public_anchor
            .anchor_commitment(epoch, existing_share.node_id)?
            != old_anchor
        {
            return Err("mismatched existing imported anchor".into());
        }
        if existing_share.public_anchor.yr_packed != updated_share.public_anchor.yr_packed
            || existing_share.public_anchor.zr_packed != updated_share.public_anchor.zr_packed
            || existing_share.public_anchor.epoch_pad_commitment
                != updated_share.public_anchor.epoch_pad_commitment
        {
            return Err("VETKD_REPLENISHMENT_TRAPDOOR_ANCHOR_DRIFT".into());
        }
        if existing_share
            .public_anchor
            .perturb_commitments
            .keys()
            .any(|&s| s >= start && s != VETKD_RESHARE_SELFTEST_SLOT_ID)
        {
            return Err("NO_NEW_VETKD_SLOTS_TO_APPEND".into());
        }

        let live_index_map = self
            .scoped_cache
            .slot_index
            .get(&(epoch, *master))
            .cloned()
            .unwrap_or_default();
        // `P2-5`: Stage ONLY newly generated slots (`start..new_cap`) in `STAGED_MASTER_INDEX` so
        // pending candidates never pin historical chunks whose live slots expire before L1 finality.
        let mut staged_index_map = BTreeMap::<u64, SlotBlobLoc>::new();

        // 1. Verify every retained historical slot (`< start` or selftest) in
        //    `updated_share.public_anchor` matches `existing_share` and opens cleanly from stored
        //    chunk / slot records (`P1-4`, `P1-6`). Already-expired slots (`!has_scoped_slot`) may
        //    be compacted out of the active 4,096-slot anchor window (`P1-4`).
        for (&slot, new_com) in &updated_share.public_anchor.perturb_commitments {
            if slot < start || slot == VETKD_RESHARE_SELFTEST_SLOT_ID {
                let Some(old_com) = existing_share.public_anchor.perturb_commitments.get(&slot)
                else {
                    return Err("UNEXPECTED_HISTORICAL_VETKD_SLOT_IN_REPLENISHMENT".into());
                };
                if old_com != new_com {
                    return Err("HISTORICAL_VETKD_SLOT_COMMITMENT_CHANGED".into());
                }
                let Some(new_voff) = updated_share.public_anchor.pool_v_off_packed.get(&slot)
                else {
                    return Err("MISSING_VETKD_SLOT_PUBLIC_VOFF".into());
                };
                if new_voff.len() != expected_voff_bytes {
                    return Err("UNRESTORED_VETKD_SLOT_PUBLIC_VOFF".into());
                }
                if let Some(&loc) = live_index_map.get(&slot) {
                    let key = address(SLOT, epoch, slot, master);
                    let sealed = self.read_slot_from_chunk_blob(epoch, master, loc).await?;
                    let raw = self.data.open_material(&key, old_com.as_ref(), &sealed)?;
                    let stored_voff = ReplicaVetKdShare::verify_vault_slot_and_extract_public_v_off(
                        epoch,
                        self.data.node_id,
                        &existing_share.public_anchor,
                        slot,
                        &raw,
                    )?;
                    if stored_voff.as_slice() != new_voff.as_slice() {
                        return Err("HISTORICAL_VETKD_SLOT_VOFF_MISMATCH".into());
                    }
                } else {
                    let key = address(SLOT, epoch, slot, master);
                    let Some(record) = self.scoped_store()?.get(&key) else {
                        return Err("MISSING_STORED_VETKD_SLOT_FOR_ANCHOR".into());
                    };
                    let raw = self.data.open_material(&key, old_com.as_ref(), record)?;
                    let stored_voff = ReplicaVetKdShare::verify_vault_slot_and_extract_public_v_off(
                        epoch,
                        self.data.node_id,
                        &existing_share.public_anchor,
                        slot,
                        &raw,
                    )?;
                    if stored_voff.as_slice() != new_voff.as_slice() {
                        return Err("HISTORICAL_VETKD_SLOT_VOFF_MISMATCH".into());
                    }
                }
            } else if slot >= new_cap {
                return Err("INCOMPLETE_VETKD_SLOT_REPLENISHMENT_DELTA".into());
            }
        }
        for &slot in live_index_map.keys() {
            if !updated_share
                .public_anchor
                .perturb_commitments
                .contains_key(&slot)
            {
                return Err("LIVE_STORED_VETKD_SLOT_DROPPED_DURING_REPLENISHMENT".into());
            }
        }
        for &slot in existing_share.public_anchor.perturb_commitments.keys() {
            if !live_index_map.contains_key(&slot)
                && self.has_scoped_slot(epoch, slot, master)
                && !updated_share
                    .public_anchor
                    .perturb_commitments
                    .contains_key(&slot)
            {
                return Err("LIVE_STORED_VETKD_SLOT_DROPPED_DURING_REPLENISHMENT".into());
            }
        }

        // 2. Enforce that EVERY new slot in `start..new_cap` is contiguous, previously unused,
        //    and carries a complete verified private opening + public `v_off_packed` (`P1-6`).
        for slot in start..new_cap {
            if live_index_map.contains_key(&slot)
                || self.has_scoped_slot(epoch, slot, master)
                || self
                    .scoped_cache
                    .retained_by_slot
                    .contains_key(&(epoch, *master, slot))
                || !updated_share.perturbation_pool.contains_key(&slot)
                || !updated_share
                    .public_anchor
                    .perturb_commitments
                    .contains_key(&slot)
                || !updated_share
                    .public_anchor
                    .pool_v_off_packed
                    .get(&slot)
                    .is_some_and(|v| v.len() == expected_voff_bytes)
            {
                return Err("INCOMPLETE_VETKD_SLOT_REPLENISHMENT_DELTA".into());
            }
        }

        let header = vetkd_epoch_header(updated_share)?;
        if verify_vetkd_vault_bytes_and_anchor_commitment(epoch, updated_share.node_id, &header)?
            != *new_anchor
        {
            return Err("VETKD_HEADER_ANCHOR_MISMATCH".into());
        }
        let staged_header_key = address(STAGED_MASTER_HEADER, epoch, 0, master);
        let mut staged_header_val = Vec::with_capacity(112 + header.len() + 32);
        staged_header_val.extend_from_slice(new_anchor);
        staged_header_val.extend_from_slice(&output);
        staged_header_val.extend_from_slice(&old_anchor);
        staged_header_val.extend_from_slice(&start.to_be_bytes());
        staged_header_val.extend_from_slice(&new_cap.to_be_bytes());
        let sealed = self
            .data
            .seal_material(&staged_header_key, &staged_header_val, &header)?;
        drop(header);
        staged_header_val.extend_from_slice(&sealed);
        check_value_size(staged_header_val.len())?;

        let live_chunks: BTreeSet<u32> = live_index_map.values().map(|l| l.chunk_id).collect();
        let staged_index_key = address(STAGED_MASTER_INDEX, epoch, 0, master);
        let mut obsolete_staged_chunks = BTreeSet::<u32>::new();
        if let Some(prev_staged_raw) = self.scoped_store()?.get(&staged_index_key) {
            for loc in decode_slot_index(prev_staged_raw)?.values() {
                if !live_chunks.contains(&loc.chunk_id) {
                    obsolete_staged_chunks.insert(loc.chunk_id);
                }
            }
        }

        let next_chunk_base = live_chunks
            .iter()
            .chain(obsolete_staged_chunks.iter())
            .copied()
            .max()
            .map_or(Ok(0), |c| {
                c.checked_add(1)
                    .ok_or_else(|| "slot chunk overflow".to_string())
            })?;
        let mut chunk_id = next_chunk_base;
        let mut buf = Vec::new();
        let mut added_count = 0usize;
        for slot in start..new_cap {
            let commitment = &updated_share.public_anchor.perturb_commitments[&slot];
            let opening = updated_share.encode_vault_slot(slot)?;
            let sealed = self.data.seal_material(
                &address(SLOT, epoch, slot, master),
                commitment.as_ref(),
                &opening,
            )?;
            drop(opening);
            check_value_size(sealed.len())?;
            let offset = u32::try_from(buf.len()).map_err(|_| "slot offset overflow")?;
            let len = u32::try_from(sealed.len()).map_err(|_| "slot length overflow")?;
            staged_index_map.insert(
                slot,
                SlotBlobLoc {
                    chunk_id,
                    offset,
                    len,
                },
            );
            obsolete_staged_chunks.remove(&chunk_id);
            added_count += 1;
            buf.extend_from_slice(&sealed);
            if added_count % SLOTS_PER_CHUNK == 0 {
                self.write_slot_chunk_blob(epoch, chunk_id, master, std::mem::take(&mut buf))
                    .await?;
                chunk_id = chunk_id.checked_add(1).ok_or("slot chunk overflow")?;
            }
        }
        if !buf.is_empty() {
            obsolete_staged_chunks.remove(&chunk_id);
            self.write_slot_chunk_blob(epoch, chunk_id, master, buf)
                .await?;
        }
        let encoded_staged_index = encode_slot_index(&staged_index_map)?;
        let store = self.vetkd_slots.as_mut().ok_or("missing vetKD slots")?;
        store.put(staged_index_key, encoded_staged_index);
        store.put(staged_header_key, staged_header_val);
        self.sync_scoped().await?;
        self.unlink_slot_chunks(
            obsolete_staged_chunks
                .into_iter()
                .map(|chunk| (epoch, *master, chunk))
                .collect(),
        )
        .await;
        Ok(())
    }

    fn open_staged_header(
        &self,
        key: &SlotKey,
        record: &[u8],
    ) -> Result<zeroize::Zeroizing<Vec<u8>>, String> {
        let (bounds, sealed) = record
            .split_at_checked(112)
            .ok_or("truncated staged master header")?;
        self.data
            .open_material(key, bounds, sealed)
            .map_err(|_| "unauthenticated staged master pool boundary".into())
    }

    pub(crate) fn staged_master_pool_info(
        &self,
        epoch: u64,
        master: &[u8; 32],
    ) -> Result<Option<StagedMasterPoolInfo>, String> {
        self.check_not_poisoned()?;
        self.check_master_live(master)?;
        if !self.imported_mode() || epoch != self.data.epoch {
            return Ok(None);
        }
        let store = self.scoped_store()?;
        let staged_header_key = address(STAGED_MASTER_HEADER, epoch, 0, master);
        let staged_index_key = address(STAGED_MASTER_INDEX, epoch, 0, master);
        let Some(rec) = store.get(&staged_header_key) else {
            return Ok(None);
        };
        let Some(idx_rec) = store.get(&staged_index_key) else {
            return Ok(None);
        };
        if rec.len() <= 112 {
            return Ok(None);
        }
        let new_anchor: [u8; 32] = rec[0..32].try_into().unwrap();
        let output: [u8; 32] = rec[32..64].try_into().unwrap();
        let old_anchor: [u8; 32] = rec[64..96].try_into().unwrap();
        let start = u64::from_be_bytes(rec[96..104].try_into().unwrap());
        let new_cap = u64::from_be_bytes(rec[104..112].try_into().unwrap());
        if new_cap <= start {
            return Ok(None);
        }
        let raw = self.open_staged_header(&staged_header_key, rec)?;
        if verify_vetkd_vault_bytes_and_anchor_commitment(epoch, self.data.node_id, &raw).ok()
            != Some(new_anchor)
        {
            return Ok(None);
        }
        let Ok(idx_map) = decode_slot_index(idx_rec) else {
            return Ok(None);
        };
        if new_cap - start != idx_map.len() as u64 || !idx_map.keys().copied().eq(start..new_cap) {
            return Ok(None);
        }
        Ok(Some(StagedMasterPoolInfo {
            new_anchor,
            output,
            old_anchor,
            start,
            new_cap,
        }))
    }

    pub(crate) fn staged_master_ids(&self) -> Result<Vec<[u8; 32]>, String> {
        if !self.imported_mode() {
            return Ok(Vec::new());
        }
        let cur_epoch = self.data.epoch;
        let mut out = Vec::new();
        for k in self.scoped_store()?.keys() {
            let raw: &[u8] = k.as_ref();
            if raw[0] == STAGED_MASTER_HEADER
                && u64::from_be_bytes(raw[1..9].try_into().unwrap()) == cur_epoch
            {
                out.push(raw[17..49].try_into().unwrap());
            }
        }
        Ok(out)
    }

    pub(crate) async fn clear_staged_master_pool(
        &mut self,
        epoch: u64,
        master: &[u8; 32],
    ) -> Result<(), String> {
        self.check_not_poisoned()?;
        let staged_header_key = address(STAGED_MASTER_HEADER, epoch, 0, master);
        let staged_index_key = address(STAGED_MASTER_INDEX, epoch, 0, master);
        let live_chunks: BTreeSet<u32> = self
            .scoped_cache
            .slot_index
            .get(&(epoch, *master))
            .map(|m| m.values().map(|l| l.chunk_id).collect())
            .unwrap_or_default();
        let mut obsolete_chunks = BTreeSet::<u32>::new();
        let has_any = {
            let store = self.scoped_store()?;
            if let Some(raw) = store.get(&staged_index_key) {
                for loc in decode_slot_index(raw)?.values() {
                    if !live_chunks.contains(&loc.chunk_id) {
                        obsolete_chunks.insert(loc.chunk_id);
                    }
                }
            }
            store.get(&staged_header_key).is_some() || store.get(&staged_index_key).is_some()
        };
        if has_any {
            let store = self.vetkd_slots.as_mut().ok_or("missing vetKD slots")?;
            store.remove(&staged_header_key);
            store.remove(&staged_index_key);
            self.sync_scoped().await?;
            self.unlink_slot_chunks(
                obsolete_chunks
                    .into_iter()
                    .map(|chunk| (epoch, *master, chunk))
                    .collect(),
            )
            .await;
        }
        Ok(())
    }

    /// Atomically promotes a staged master pool replenishment (`STAGED_MASTER_HEADER` +
    /// `STAGED_MASTER_INDEX`) into live `HEADER` + `SLOT_INDEX` once finalized on L1, archiving
    /// the outgoing `HEADER` into `PRIOR_HEADER` for pre-replenishment in-flight orders (`[P1-3]`).
    pub(crate) async fn accept_staged_master_pool(
        &mut self,
        epoch: u64,
        master: &[u8; 32],
        expected_new_anchor: &[u8; 32],
    ) -> Result<bool, String> {
        use qtn_core::pq_vetkd::VETKD_RESHARE_SELFTEST_SLOT_ID;

        self.check_not_poisoned()?;
        self.check_master_live(master)?;
        if !self.imported_mode() || epoch != self.data.epoch {
            return Ok(false);
        }
        let header_key = address(HEADER, epoch, 0, master);
        let staged_header_key = address(STAGED_MASTER_HEADER, epoch, 0, master);
        // `P2-4`: Fast-path 32-byte prefix check (~40 ns, zero AEAD decrypt / zero CBOR decode)
        // before authenticating the full multi-MB staged header. When L1 still holds `old_anchor`
        // (`staged_new_anchor != expected_new_anchor`), return immediately and preserve the pending
        // candidate without adding ~8 ms decryption latency to normal in-flight orders.
        let already_promoted_residual = {
            let store = self.scoped_store()?;
            let Some(staged_new_anchor) = store
                .get(&staged_header_key)
                .and_then(|rec| (rec.len() > 112).then(|| &rec[0..32]))
            else {
                return Ok(false);
            };
            if staged_new_anchor != expected_new_anchor.as_slice() {
                return Ok(false);
            }
            store.get(&header_key).and_then(|r| r.get(..32))
                == Some(expected_new_anchor.as_slice())
        };
        if already_promoted_residual {
            // `P1-1`: Live `HEADER` ALREADY matches `expected_new_anchor` AND `STAGED_MASTER_HEADER`
            // carries the same anchor: clean up the already-promoted residual candidate.
            self.clear_staged_master_pool(epoch, master).await?;
            return Ok(false);
        }
        let Some(info) = self.staged_master_pool_info(epoch, master)? else {
            return Ok(false);
        };
        if info.new_anchor != *expected_new_anchor {
            return Ok(false);
        }

        let staged_index_key = address(STAGED_MASTER_INDEX, epoch, 0, master);
        let (old_anchor, old_raw, sealed_new_header, staged_index) = {
            let store = self.scoped_store()?;
            let old_rec = store
                .get(&header_key)
                .ok_or("missing active imported master header")?;
            let old_anchor_slice = old_rec.get(..32).ok_or("truncated vetKD header")?;
            let old_anchor_arr: [u8; 32] = old_anchor_slice.try_into().unwrap();
            if old_anchor_arr != info.old_anchor {
                return Err("staged master pool base anchor mismatch".into());
            }
            let old_raw = self
                .data
                .open_material(&header_key, &old_anchor_arr, &old_rec[32..])?;
            let staged_rec = store
                .get(&staged_header_key)
                .ok_or("missing staged master header")?;
            let raw = self.open_staged_header(&staged_header_key, staged_rec)?;
            let sealed_new_header = self
                .data
                .seal_material(&header_key, &info.new_anchor, &raw)?;
            let staged_idx_rec = store
                .get(&staged_index_key)
                .ok_or("missing staged master slot index")?;
            let staged_index = decode_slot_index(staged_idx_rec)?;
            (old_anchor_arr, old_raw, sealed_new_header, staged_index)
        };

        let mut merged_index = self
            .scoped_cache
            .slot_index
            .get(&(epoch, *master))
            .cloned()
            .unwrap_or_default();
        let mut dropped_staged_chunks = BTreeSet::<u32>::new();
        for (&slot, &loc) in &staged_index {
            if slot >= info.start
                && slot < info.new_cap
                && slot != VETKD_RESHARE_SELFTEST_SLOT_ID
            {
                merged_index.insert(slot, loc);
            } else {
                dropped_staged_chunks.insert(loc.chunk_id);
            }
        }
        for loc in merged_index.values() {
            dropped_staged_chunks.remove(&loc.chunk_id);
        }

        let mut header_val = Vec::with_capacity(32 + sealed_new_header.len());
        header_val.extend_from_slice(&info.new_anchor);
        header_val.extend_from_slice(&sealed_new_header);
        check_value_size(header_val.len())?;

        let prior_key = address(PRIOR_HEADER, epoch, info.start, master);
        let mut prior_val = old_anchor.to_vec();
        prior_val.extend(self.data.seal_material(&prior_key, &old_anchor, &old_raw)?);
        check_value_size(prior_val.len())?;

        // Staging allocates fresh chunks. Validate that promotion only appends
        // locations and never replaces an already live page.
        let additions = staged_index
            .into_iter()
            .filter(|(id, _)| {
                *id >= info.start && *id < info.new_cap && *id != VETKD_RESHARE_SELFTEST_SLOT_ID
            })
            .collect();
        let pages = encode_pages(epoch, master, &additions)?;
        let store = self.scoped_store()?;
        if pages.iter().any(|(key, _)| store.get(key).is_some()) {
            return Err("replenishment would overwrite a live chunk".into());
        }
        let store = self.vetkd_slots.as_mut().ok_or("missing vetKD slots")?;
        store.put(prior_key, prior_val);
        for (key, bytes) in pages {
            store.put(key, bytes);
        }
        store.put(header_key, header_val);
        store.remove(&staged_header_key);
        store.remove(&staged_index_key);
        self.sync_scoped().await?;

        for slot in info.start..info.new_cap {
            if !self
                .scoped_cache
                .retained_by_slot
                .contains_key(&(epoch, *master, slot))
            {
                self.scoped_cache
                    .unbound_slots
                    .insert((epoch, *master, slot));
            }
        }
        self.scoped_cache
            .slot_index
            .insert((epoch, *master), merged_index);
        self.scoped_cache
            .verified_anchors
            .insert((epoch, *master), (kem_dk_hash(&self.data), info.new_anchor));
        self.scoped_cache.loaded_masters.remove(&(epoch, *master));
        self.unlink_slot_chunks(
            dropped_staged_chunks
                .into_iter()
                .map(|chunk| (epoch, *master, chunk))
                .collect(),
        )
        .await;
        Ok(true)
    }

    /// Appends newly replenished intra-epoch perturbation slots (`new_slots > current_slots`) in
    /// 64-slot `VSK1` chunk blobs (`O(Δ_slots)` I/O and RAM), archives `PRIOR_HEADER` for
    /// pre-replenishment in-flight orders (`[P1-5]`), verifies every retained and newly appended
    /// slot opening (`[P1-6]`), and updates `HEADER` + `SLOT_INDEX` atomically.
    #[cfg(test)]
    pub async fn append_imported_master_slots(
        &mut self,
        master: &[u8; 32],
        rho: &[u8; 32],
        new_anchor: &[u8; 32],
        updated_share: &ReplicaVetKdShare,
    ) -> Result<(), String> {
        use qtn_core::pq_vetkd::VETKD_RESHARE_SELFTEST_SLOT_ID;

        self.check_not_poisoned()?;
        self.check_master_live(master)?;
        let epoch = self.data.epoch;
        let header_key = address(HEADER, epoch, 0, master);
        if !self.imported_mode() || self.staged.is_some() {
            return Err("INVALID_VETKD_MASTER_SLOT_REPLENISHMENT".into());
        }
        let old_raw = {
            let store = self.scoped_store()?;
            let Some(old_rec) = store.get(&header_key) else {
                return Err("INVALID_VETKD_MASTER_SLOT_REPLENISHMENT".into());
            };
            let old_anchor_slice = old_rec.get(..32).ok_or("truncated vetKD header")?;
            let old_anchor_arr: [u8; 32] = old_anchor_slice.try_into().unwrap();
            self.data
                .open_material(&header_key, &old_anchor_arr, &old_rec[32..])?
        };
        let existing_share = replica_vetkd_share_from_vault_bytes(
            self.data.node_id,
            epoch,
            &updated_share.mpk,
            &old_raw,
            self.data.pairwise_prf_book(),
        )?;
        let start = existing_share
            .public_anchor
            .perturb_commitments
            .keys()
            .copied()
            .filter(|&s| s != VETKD_RESHARE_SELFTEST_SLOT_ID)
            .max()
            .map_or(0, |m| m + 1);
        let new_cap = updated_share
            .public_anchor
            .perturb_commitments
            .keys()
            .copied()
            .filter(|&s| s != VETKD_RESHARE_SELFTEST_SLOT_ID)
            .max()
            .map_or(0, |m| m + 1);
        if new_cap <= start {
            return Err("NO_NEW_VETKD_SLOTS_TO_APPEND".into());
        }
        self.stage_imported_master_slots(
            master,
            rho,
            start,
            new_cap,
            new_anchor,
            [0u8; 32],
            updated_share,
        )
        .await?;
        let promoted = self
            .accept_staged_master_pool(epoch, master, new_anchor)
            .await?;
        if !promoted {
            return Err("FAILED_TO_PROMOTE_STAGED_MASTER_SLOTS".into());
        }
        Ok(())
    }

    pub(super) fn load_imported_master_for_anchor(
        &mut self,
        epoch: u64,
        mpk: &PqVetKdMasterPublicKey,
        expected_anchor: Option<&[u8; 32]>,
    ) -> Result<Arc<ReplicaVetKdShare>, String> {
        let master = mpk.master_key_id()?;
        self.check_master_live(&master)?;
        if self.data.key_slot != ThresholdKeySlot::VetKd || epoch != self.data.epoch {
            return Err("wrong imported master epoch".into());
        }
        let key = address(HEADER, epoch, 0, &master);
        let dk_hash = kem_dk_hash(&self.data);
        let header_matches_expected = self
            .scoped_store()?
            .get(&key)
            .and_then(|rec| rec.get(..32))
            .is_some_and(|anc| expected_anchor.is_none_or(|exp| anc == exp));
        if header_matches_expected {
            if let Some(entry) = self.scoped_cache.loaded_masters.get_mut(&(epoch, master)) {
                if entry.kem_dk_hash == dk_hash
                    && entry.mpk_digest == *mpk.mpk_digest
                    && &entry.share.mpk == mpk
                {
                    let tick = self.scoped_cache.lru_tick.wrapping_add(1);
                    self.scoped_cache.lru_tick = tick;
                    entry.last_used = tick;
                    return Ok(Arc::clone(&entry.share));
                }
            }
        }
        if let Some(exp_anchor) = expected_anchor.filter(|_| !header_matches_expected) {
            let store = self.scoped_store()?;
            let mut matched_prior: Option<SlotKey> = None;
            for k in store.keys() {
                let raw_k: &[u8] = k.as_ref();
                if raw_k[0] == PRIOR_HEADER
                    && u64::from_be_bytes(raw_k[1..9].try_into().unwrap()) == epoch
                    && raw_k[17..] == master
                    && store
                        .get(k)
                        .and_then(|rec| rec.get(..32))
                        .is_some_and(|anc| anc == exp_anchor)
                {
                    matched_prior = Some(k.clone());
                    break;
                }
            }
            let (anchor, raw) = if let Some(prior_key) = matched_prior {
                let record = store.get(&prior_key).ok_or("UNKNOWN_PRIOR_MASTER_ANCHOR")?;
                let anchor: [u8; 32] = record
                    .get(..32)
                    .ok_or("truncated vetKD prior header")?
                    .try_into()
                    .unwrap();
                let raw = self
                    .data
                    .open_material(&prior_key, &anchor, &record[32..])?;
                (anchor, raw)
            } else {
                let staged_key = address(STAGED_MASTER_HEADER, epoch, 0, &master);
                let record = store
                    .get(&staged_key)
                    .filter(|rec| rec.len() > 112 && rec.get(..32) == Some(exp_anchor.as_slice()))
                    .ok_or("UNKNOWN_PRIOR_MASTER_ANCHOR")?;
                let raw = self.open_staged_header(&staged_key, record)?;
                (*exp_anchor, raw)
            };
            let share = replica_vetkd_share_from_vault_bytes(
                self.data.node_id,
                epoch,
                mpk,
                &raw,
                self.data.pairwise_prf_book(),
            )?;
            if share
                .public_anchor
                .anchor_commitment(epoch, share.node_id)?
                != anchor
            {
                return Err("mismatched imported prior anchor".into());
            }
            {
                let mut rt = share
                    .runtime_slots
                    .lock()
                    .map_err(|_| "poisoned slot cache")?;
                for &slot in share.public_anchor.perturb_commitments.keys() {
                    if self.has_scoped_slot(epoch, slot, &master) {
                        rt.detached_slots.insert(slot);
                    }
                }
                for (_, frame) in self
                    .journal_index
                    .derived
                    .range((master, 0)..=(master, u64::MAX))
                {
                    if frame.epoch != epoch {
                        continue;
                    }
                    let slot = u64::from(frame.bitmap);
                    rt.reserved_slots.insert(slot, frame.primary_id);
                    if let Some(b) = self.frame_binding(frame)? {
                        rt.consumed_slots
                            .insert(slot, (frame.primary_id, *b.delta_z_digest));
                    }
                }
            }
            return Ok(Arc::new(share));
        }
        let store = self.scoped_store()?;
        let record = store.get(&key).ok_or("UNKNOWN_MASTER")?;
        let anchor = record.get(..32).ok_or("truncated vetKD header")?;
        let raw = self.data.open_material(&key, anchor, &record[32..])?;
        let share = replica_vetkd_share_from_vault_bytes(
            self.data.node_id,
            epoch,
            mpk,
            &raw,
            self.data.pairwise_prf_book(),
        )?;
        if share
            .public_anchor
            .anchor_commitment(epoch, share.node_id)?
            != anchor
        {
            return Err("mismatched imported anchor".into());
        }
        {
            let mut rt = share
                .runtime_slots
                .lock()
                .map_err(|_| "poisoned slot cache")?;
            for &slot in share.public_anchor.perturb_commitments.keys() {
                if self.has_scoped_slot(epoch, slot, &master) {
                    rt.detached_slots.insert(slot);
                }
            }
            for (_, frame) in self
                .journal_index
                .derived
                .range((master, 0)..=(master, u64::MAX))
            {
                if frame.epoch != epoch {
                    continue;
                }
                let slot = u64::from(frame.bitmap);
                rt.reserved_slots.insert(slot, frame.primary_id);
                if let Some(b) = self.frame_binding(frame)? {
                    rt.consumed_slots
                        .insert(slot, (frame.primary_id, *b.delta_z_digest));
                }
            }
        }
        let arc = Arc::new(share);
        let anchor_arr: [u8; 32] = anchor.try_into().unwrap();
        self.scoped_cache
            .verified_anchors
            .insert((epoch, master), (dk_hash, anchor_arr));
        if self.scoped_cache.loaded_masters.len() >= MAX_CACHED_IMPORTED_MASTERS
            && !self.scoped_cache.loaded_masters.contains_key(&(epoch, master))
        {
            if let Some(evict_key) = self
                .scoped_cache
                .loaded_masters
                .iter()
                .min_by_key(|(_, entry)| entry.last_used)
                .map(|(&k, _)| k)
            {
                self.scoped_cache.loaded_masters.remove(&evict_key);
            }
        }
        let tick = self.scoped_cache.next_tick();
        self.scoped_cache.loaded_masters.insert(
            (epoch, master),
            CachedImportedMaster {
                kem_dk_hash: dk_hash,
                mpk_digest: *mpk.mpk_digest,
                share: Arc::clone(&arc),
                last_used: tick,
            },
        );
        Ok(arc)
    }

    pub(super) async fn open_imported_slot(
        &self,
        rep: &ReplicaVetKdShare,
        frame: &ConsumedNonceFrame,
        com: &[u8; 32],
    ) -> Result<(), String> {
        self.check_master_live(&frame.key_id)?;
        let id = u64::from(frame.bitmap);
        let key = address(SLOT, frame.epoch, id, &frame.key_id);
        let raw = if let Some(loc) = self
            .scoped_cache
            .slot_index
            .get(&(frame.epoch, frame.key_id))
            .and_then(|m| m.get(&id))
            .copied()
        {
            let sealed = self
                .read_slot_from_chunk_blob(frame.epoch, &frame.key_id, loc)
                .await?;
            self.data.open_material(&key, com, &sealed)?
        } else {
            // Backward-compatible read fallback for vaults provisioned before blob chunking.
            let record = self
                .scoped_store()?
                .get(&key)
                .ok_or("missing imported slot")?;
            self.data.open_material(&key, com, record)?
        };
        // open_reserved_slot has verified the exact durable WAL frame.
        rep.runtime_slots
            .lock()
            .map_err(|_| "slot cache poisoned")?
            .reserved_slots
            .insert(id, frame.primary_id);
        rep.load_vault_slot(id, &raw)
    }

    pub(crate) fn frame_binding(
        &self,
        frame: &ConsumedNonceFrame,
    ) -> Result<Option<VetKdDerivedBinding>, String> {
        if self.imported_mode() {
            self.check_master_live(&frame.key_id)?;
        }
        let key = address(BINDING, frame.epoch, frame.primary_id, &frame.key_id);
        let record = self.get_runtime_record(&key)?;
        let reservation = self
            .journal_index
            .derived
            .get(&(frame.key_id, frame.primary_id));
        if reservation != Some(frame) {
            // After expiry the permanent bitmap still rejects reuse. A lookup
            // may report absence, but can never open or recreate a binding.
            if reservation.is_none()
                && frame.canonical()
                && frame.key_id != [0; 32]
                && frame.request_digest != [0; 32]
                && frame.binding_digest != [0; 32]
                && frame.epoch != 0
                && frame.kind == NonceTombstoneKind::VetKdSession
                && frame.key_slot == ThresholdKeySlot::VetKd
                && self.journal_index.spent(frame.key_id, frame.primary_id)
                && self.journal_index.use_spent(frame.key_id, frame.sub_slot)
                && self
                    .journal_index
                    .slot_spent(frame.key_id, frame.epoch, frame.bitmap)
                && record.is_none()
                && self.read_legacy_binding(frame.primary_id)?.is_none()
            {
                return Ok(None);
            }
            return Err("missing exact WAL reservation".into());
        }
        let Some(record) = record else {
            return self.legacy_binding_for_frame(frame);
        };
        let raw = self
            .data
            .open_material(&retention_key(&key), &frame.binding_digest, record)
            .or_else(|err| {
                // Initial scoped imports sealed bindings with epoch material.
                // Never skip an unreadable record or try another master.
                if frame.epoch != self.data.epoch {
                    return Err(err);
                }
                self.data.open_material(&key, &frame.binding_digest, record)
            })?;
        let binding: VetKdDerivedBinding = cbor2::from_slice(&raw).map_err(|e| e.to_string())?;
        check_binding(frame, &binding)?;
        Ok(Some(binding))
    }

    pub(crate) async fn record_frame_binding(
        &mut self,
        frame: &ConsumedNonceFrame,
        b: &VetKdDerivedBinding,
    ) -> Result<(), String> {
        if self.latest_vetkd_session(frame) != Some(*frame) {
            return Err("missing exact WAL reservation".into());
        }
        check_binding(frame, b)?;
        if let Some(prior) = self.frame_binding(frame)? {
            return if &prior == b {
                Ok(())
            } else {
                Err("VETKD_DERIVED_BINDING_CONFLICT".into())
            };
        }
        if self.data.vetkd_mp12_payload.is_some() {
            if self.data.epoch != frame.epoch
                || self
                    .legacy_owner
                    .is_some_and(|pin| pin != (frame.epoch, frame.key_id))
            {
                return Err("VETKD_DERIVED_BINDING_CONFLICT".into());
            }
            return self.write_legacy_binding(b, Some(frame.key_id)).await;
        }
        let key = address(BINDING, frame.epoch, frame.primary_id, &frame.key_id);
        let raw = Zeroizing::new(cbor2::to_canonical_vec(b).map_err(|e| e.to_string())?);
        if !self.has_scoped_slot(frame.epoch, b.slot_id, &frame.key_id) {
            return Err("missing imported slot".into());
        }
        let sealed = self
            .data
            .seal_material(&retention_key(&key), &frame.binding_digest, &raw)?;
        check_value_size(sealed.len())?;
        // Write hot-path BINDING strictly to the tiny `scoped_runtime_meta` partition so
        // derivations NEVER trigger full-partition rewrites of `HEADER`/`SLOT_INDEX`.
        self.scoped_runtime_meta
            .as_mut()
            .ok_or("missing vetKD scoped runtime partition")?
            .put(key.clone(), sealed);
        self.sync_scoped_runtime().await?;
        self.scoped_cache.insert_binding(
            key,
            BindingMeta {
                retain_through: b.retain_through,
                epoch: b.epoch,
                slot_id: b.slot_id,
                master: frame.key_id,
                public_tpk_verified: b.public_tpk_verified,
            },
        );
        if let Some(entry) = self
            .scoped_cache
            .loaded_masters
            .get(&(frame.epoch, frame.key_id))
        {
            if let Ok(mut rt) = entry.share.runtime_slots.lock() {
                rt.consumed_slots
                    .insert(b.slot_id, (frame.primary_id, *b.delta_z_digest));
            }
        }
        Ok(())
    }

    /// Local storage primitive, called only after external finality and
    /// retention checks. This does not claim physical erasure on flash.
    pub async fn retire_imported_vetkd_master(
        &mut self,
        master: &[u8; 32],
        height: u64,
    ) -> Result<(), String> {
        self.check_master_live(master)?;
        if height == 0 {
            return Err("UNKNOWN_MASTER".into());
        }
        for meta in self.scoped_cache.bindings.values() {
            if meta.master == *master && meta.retain_through >= height {
                return Err("VETKD_DISPUTE_RETENTION".into());
            }
        }
        let store = self.scoped_store()?;
        let rt_store = self.scoped_runtime_store()?;
        let mut static_keys = Vec::new();
        let mut rt_keys = Vec::new();
        let mut found = false;
        let mut chunks_to_remove = BTreeSet::<(u64, u32)>::new();
        for k in store.keys() {
            let raw: &[u8] = k.as_ref();
            if raw[17..] != *master
                || !matches!(
                    raw[0],
                    HEADER
                        | PRIOR_HEADER
                        | STAGED_MASTER_HEADER
                        | STAGED_MASTER_INDEX
                        | SLOT
                        | SLOT_INDEX
                        | BINDING
                        | OBSERVED
                )
            {
                continue;
            }
            found |= raw[0] == HEADER;
            if raw[0] == STAGED_MASTER_INDEX {
                let ep = u64::from_be_bytes(raw[1..9].try_into().unwrap());
                if let Some(rec) = store.get(k) {
                    for loc in decode_slot_index(rec)?.values() {
                        chunks_to_remove.insert((ep, loc.chunk_id));
                    }
                }
            }
            // Defensive check in case a binding was inserted outside cache.
            if raw[0] == BINDING
                && !self.scoped_cache.bindings.contains_key(k)
                && self.binding_at(k)?.retain_through >= height
            {
                return Err("VETKD_DISPUTE_RETENTION".into());
            }
            static_keys.push(k.clone());
        }
        for k in rt_store.keys() {
            let raw: &[u8] = k.as_ref();
            if raw[17..] != *master || !matches!(raw[0], BINDING | OBSERVED) {
                continue;
            }
            if raw[0] == BINDING
                && !self.scoped_cache.bindings.contains_key(k)
                && self.binding_at(k)?.retain_through >= height
            {
                return Err("VETKD_DISPUTE_RETENTION".into());
            }
            rt_keys.push(k.clone());
        }
        if !found {
            return Err("UNKNOWN_MASTER".into());
        }
        for (&(epoch, m), slots) in &self.scoped_cache.slot_index {
            if m == *master {
                for loc in slots.values() {
                    chunks_to_remove.insert((epoch, loc.chunk_id));
                }
            }
        }
        let store = self.vetkd_slots.as_mut().ok_or("missing vetKD slots")?;
        for k in &static_keys {
            store.remove(k);
        }
        store.put(
            address(RETIRED, 0, 0, master),
            height.to_be_bytes().to_vec(),
        );
        self.sync_scoped().await?;
        if !rt_keys.is_empty() {
            let rt = self
                .scoped_runtime_meta
                .as_mut()
                .ok_or("missing vetKD scoped runtime partition")?;
            for k in &rt_keys {
                rt.remove(k);
            }
            self.sync_scoped_runtime().await?;
        }

        self.scoped_cache
            .unbound_slots
            .retain(|(_, m, _)| m != master);
        self.scoped_cache
            .slot_index
            .retain(|&(_, m), _| m != *master);
        self.scoped_cache
            .retain_bindings_by_master(|m| *m != *master);
        self.scoped_cache
            .retain_observations(|o| o.master != *master);
        self.scoped_cache
            .verified_anchors
            .retain(|&(_, m), _| m != *master);
        self.scoped_cache
            .loaded_masters
            .retain(|&(_, m), _| m != *master);
        self.unlink_slot_chunks(
            chunks_to_remove
                .into_iter()
                .map(|(epoch, chunk)| (epoch, *master, chunk))
                .collect(),
        )
        .await;
        self.cleanup_expired_disputes(static_keys.iter().chain(&rt_keys))
            .await?;
        self.prune_closed_deliveries(|f| f.key_id == *master)
    }

    /// Atomically rotates ALL live (`Active` + `ExtractOnly`) scoped multi-master `PQ-vetKD` keys
    /// from `self.data.epoch` to `new_epoch = self.data.epoch + 1` in a single batch handover (`Phase 5`).
    ///
    /// Crash-safety & dispute retention order:
    /// 1. Validate `self.imported_mode()`, `new_epoch == self.data.epoch + 1`, fresh valid ML-KEM-768
    ///    epoch transport keypair, and that `next_masters` matches the EXACT set of live masters at
    ///    `self.data.epoch` (no live master skipped, no retired master resurrected).
    /// 2. Seal and flush + sync all `new_epoch` 64-slot chunk blobs (`VSK1`) to `self.storage_ctx` FIRST.
    /// 3. Write all `new_epoch` `SLOT_INDEX` + `HEADER` keys into `self.vetkd_slots` and `sync_scoped()`.
    /// 4. Atomically commit `next` (`SignerVaultData`) into `vault_meta` (`sync()`).
    /// 5. Swap `self.data = next`, update `self.scoped_cache`, erase prior-epoch `HEADER`/`SLOT`/
    ///    `SLOT_INDEX`/`OBSERVED` keys + prior-epoch chunk blobs from disk — strictly preserving
    ///    `retention_key`-sealed prior-epoch `BINDING` dispute records until `retain_through`!
    #[allow(clippy::too_many_arguments)]
    pub async fn rotate_scoped_masters_batch(
        &mut self,
        new_epoch: u64,
        new_share_salt: [u8; 32],
        new_pairwise_seeds: BTreeMap<NodeId, [u8; 32]>,
        new_kem_ek: [u8; ml_kem_768::EK_LEN],
        new_kem_dk: Zeroizing<[u8; ml_kem_768::DK_LEN]>,
        rho: &[u8; 32],
        next_masters: &[([u8; 32], [u8; 32], &ReplicaVetKdShare)],
        passphrase: &[u8],
    ) -> Result<(), String> {
        let live = self.installed_master_ids()?;
        if live.is_empty() {
            return Err("NO_LIVE_SCOPED_MASTERS_FOR_HANDOVER".into());
        }
        if self.data.epoch.checked_add(1) != Some(new_epoch) {
            return Err("INVALID_EPOCH_ROTATION".into());
        }
        self.rotate_finalized_scoped_batch(
            new_epoch, new_share_salt, new_pairwise_seeds, new_kem_ek, new_kem_dk,
            rho, next_masters, passphrase, &live, &BTreeMap::new(),
        )
        .await?
        .finish()
    }

    /// The worker authenticates the *destination* directory and the public keys
    /// of retired holders against a fresh head before calling this path. Joining
    /// members and catch-up across multiple epochs may have a different source set.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn rotate_finalized_scoped_batch(
        &mut self,
        new_epoch: u64,
        new_share_salt: [u8; 32],
        new_pairwise_seeds: BTreeMap<NodeId, [u8; 32]>,
        new_kem_ek: [u8; ml_kem_768::EK_LEN],
        new_kem_dk: Zeroizing<[u8; ml_kem_768::DK_LEN]>,
        rho: &[u8; 32],
        next_masters: &[([u8; 32], [u8; 32], &ReplicaVetKdShare)],
        passphrase: &[u8],
        live_masters: &BTreeSet<[u8; 32]>,
        retired: &BTreeMap<[u8; 32], PqVetKdMasterPublicKey>,
    ) -> Result<RotationCleanup, String> {
        self.check_not_poisoned()?;
        if !self.imported_mode() || self.staged.is_some() {
            return Err("INVALID_SCOPED_BATCH_HANDOVER_MODE".into());
        }
        let old_epoch = self.data.epoch;
        if old_epoch >= new_epoch {
            return Err("INVALID_EPOCH_ROTATION".into());
        }
        if self.installed_master_ids()?.difference(live_masters).any(|id| {
            retired.get(id).is_none_or(|mpk| mpk.master_key_id().ok().as_ref() != Some(id))
        }) {
            return Err("UNPROVEN_SCOPED_MASTER_RETIREMENT".into());
        }
        if new_kem_ek.as_slice() == self.data.kem_ek.as_slice() {
            return Err("reused epoch transport key".into());
        }
        let ek = ml_kem_768::EncapsKey::try_from_bytes(new_kem_ek)
            .map_err(|_| "invalid transport public key")?;
        let dk = ml_kem_768::DecapsKey::try_from_bytes(*new_kem_dk)
            .map_err(|_| "invalid transport secret key")?;
        let (ss, ct) = ek.try_encaps().map_err(|_| "encapsulation failed")?;
        let recovered = dk.try_decaps(&ct).map_err(|_| "decapsulation failed")?;
        if ss != recovered {
            return Err("mismatched epoch transport key pair".into());
        }
        if self.pending_rotation()?.is_some() {
            return Err("resolve existing rotation first".into());
        }

        if next_masters.len() != live_masters.len() {
            return Err(format!(
                "INCOMPLETE_SCOPED_BATCH_HANDOVER: expected {} live masters, got {}",
                live_masters.len(),
                next_masters.len()
            ));
        }
        let mut seen = BTreeSet::<[u8; 32]>::new();
        for (master, anchor, share) in next_masters {
            self.check_master_live(master)?;
            if !live_masters.contains(master) || !seen.insert(*master) {
                return Err("SCOPED_BATCH_HANDOVER_MASTER_SET_MISMATCH".into());
            }
            if share.epoch != new_epoch
                || share.node_id != self.data.node_id
                || share.mpk.master_key_id()? != *master
                || *share.mpk.rho_a != *rho
                || share
                    .public_anchor
                    .anchor_commitment(new_epoch, share.node_id)?
                    != *anchor
            {
                return Err("INVALID_SCOPED_BATCH_HANDOVER_SHARE".into());
            }
        }

        let next = SignerVaultData {
            node_id: self.data.node_id,
            key_slot: self.data.key_slot,
            epoch: new_epoch,
            offline: None,
            auth_sk_seed: self.data.auth_sk_seed,
            share_coeffs: Vec::new(),
            blind_coeffs: Vec::new(),
            share_salt: ByteArray::new(new_share_salt),
            pairwise_seeds: new_pairwise_seeds
                .into_iter()
                .map(|(k, v)| (k, ByteArray::new(v)))
                .collect(),
            kem_ek: ByteBuf::from(new_kem_ek.to_vec()),
            kem_dk: ByteBuf::from(new_kem_dk.to_vec()),
            vetkd_mp12_payload: None,
        };

        // Validate outgoing references before publishing successor material.
        let mut old_chunks = BTreeSet::<(u64, [u8; 32], u32)>::new();
        for (&(epoch, master), slots) in &self.scoped_cache.slot_index {
            if epoch < new_epoch {
                for loc in slots.values() {
                    old_chunks.insert((epoch, master, loc.chunk_id));
                }
            }
        }
        let store = self.scoped_store()?;
        let mut old_meta_keys = Vec::new();
        for key in store.keys() {
            let raw: &[u8] = key.as_ref();
            let epoch = u64::from_be_bytes(raw[1..9].try_into().unwrap());
            if epoch >= new_epoch
                || !matches!(
                    raw[0],
                    HEADER
                        | PRIOR_HEADER
                        | STAGED_MASTER_HEADER
                        | STAGED_MASTER_INDEX
                        | SLOT
                        | SLOT_INDEX
                        | OBSERVED
                )
            {
                continue;
            }
            if raw[0] == STAGED_MASTER_INDEX {
                let master: [u8; 32] = raw[17..].try_into().unwrap();
                let index = decode_slot_index(store.get(key).ok_or("missing staged slot index")?)?;
                old_chunks.extend(index.values().map(|loc| (epoch, master, loc.chunk_id)));
            }
            old_meta_keys.push(key.clone());
        }
        let old_observations: Vec<_> = self
            .scoped_runtime_store()?
            .keys()
            .filter(|key| {
                let raw: &[u8] = key.as_ref();
                raw[0] == OBSERVED && u64::from_be_bytes(raw[1..9].try_into().unwrap()) < new_epoch
            })
            .cloned()
            .collect();
        // 1–2. Seal and stream 64-slot chunk blobs directly to disk ONE CHUNK AT A TIME
        //      (one 64-slot output buffer at a time)
        //      BEFORE publishing Metadata pointers.
        struct PreparedMaster {
            master: [u8; 32],
            anchor: [u8; 32],
            header_key: SlotKey,
            header_val: Vec<u8>,
            index_map: BTreeMap<u64, SlotBlobLoc>,
            pages: Vec<(SlotKey, Vec<u8>)>,
        }
        let mut prepared = Vec::with_capacity(next_masters.len());
        for &(master, anchor, share) in next_masters {
            let header_key = address(HEADER, new_epoch, 0, &master);
            let (header_val, index_map) = self
                .stream_scoped_master(&next, &master, &anchor, share)
                .await?;
            let pages = encode_pages(new_epoch, &master, &index_map)?;
            prepared.push(PreparedMaster {
                master,
                anchor,
                header_key,
                header_val,
                index_map,
                pages,
            });
        }

        let next_mpks: BTreeMap<[u8; 32], &PqVetKdMasterPublicKey> = next_masters
            .iter()
            .map(|&(master, _, share)| (master, &share.mpk))
            .chain(retired.iter().map(|(&id, mpk)| (id, mpk)))
            .collect();
        let preserved_frames = self.preserve_dispute_proofs(&next_mpks).await?;

        // 3. Atomically publish all new-epoch SLOT_INDEX + HEADER entries into `vetkd_slots`.
        {
            let store = self.vetkd_slots.as_mut().ok_or("missing vetKD slots")?;
            for item in &prepared {
                for (key, bytes) in &item.pages {
                    store.put(key.clone(), bytes.clone());
                }
                store.put(item.header_key.clone(), item.header_val.clone());
            }
        }
        self.sync_scoped().await?;

        // 4. Atomically commit the rotated epoch `SignerVaultData` in `vault_meta` (cutover point).
        let enc = encrypt_vault_bytes(&next, passphrase, self.kdf_rounds)?;
        let mut meta = self.take_vault_meta()?;
        self.poisoned = true;
        meta.put(vault_blob_meta_key(), enc);
        meta.remove(&U64::new(0, 6));
        meta.put(U64::new(0, 5), new_epoch.to_be_bytes().to_vec());
        Self::stage_pending_dispute_unlinks_in_meta(&mut meta, &preserved_frames)?;
        match meta.sync().await {
            Ok(meta) => self.vault_meta = Some(meta),
            Err(e) => {
                self.poisoned = true;
                return Err(format!("sync batch-rotated signer vault Metadata failed: {e}"));
            }
        }

        // 5. Swap live epoch AND `self.scoped_cache` atomically in memory FIRST (`P2-1`), so a
        //    transient post-commit cleanup error can never leave `self.data` at `new_epoch` while
        //    `self.scoped_cache` still points at `< new_epoch`. Any leftover superseded
        //    `DISPUTE_INPUT` blobs or prior-epoch keys/chunks are self-healed on next open while
        //    STRICTLY preserving `retention_key`-sealed prior-epoch `BINDING` + public `DISPUTE_PROOF`!
        self.cached_vetkd_share = None;
        self.legacy_owner = None; // Scoped generation has no monolithic header.
        self.data = next;
        self.poisoned = false;

        let new_dk_hash = kem_dk_hash(&self.data);
        self.scoped_cache.clear_epoch_caches();
        self.scoped_cache.unbound_slots.clear();
        self.scoped_cache
            .slot_index
            .retain(|&(epoch, _), _| epoch >= new_epoch);
        self.scoped_cache
            .retain_observations(|o| o.epoch >= new_epoch);
        for item in prepared {
            self.scoped_cache.unbound_slots.extend(
                item.index_map
                    .keys()
                    .copied()
                    .map(|id| (new_epoch, item.master, id)),
            );
            if !item.index_map.is_empty() {
                self.scoped_cache
                    .slot_index
                    .insert((new_epoch, item.master), item.index_map);
            }
            self.scoped_cache
                .verified_anchors
                .insert((new_epoch, item.master), (new_dk_hash, item.anchor));
        }

        let dispute_cleanup = self.drain_dispute_unlinks().await?;
        if !old_meta_keys.is_empty() {
            let store = self.vetkd_slots.as_mut().ok_or("missing vetKD slots")?;
            for key in old_meta_keys {
                store.remove(&key);
            }
            self.sync_scoped().await.map_err(|e| {
                format!("ROTATION_COMMITTED_VAULT_REOPEN_REQUIRED: vetkd_slots sync: {e}")
            })?;
        }
        if !old_observations.is_empty() {
            let runtime = self.scoped_runtime_meta.as_mut().ok_or("missing scoped runtime partition")?;
            for key in old_observations {
                runtime.remove(&key);
            }
            self.sync_scoped_runtime().await.map_err(|e| {
                format!("ROTATION_COMMITTED_VAULT_REOPEN_REQUIRED: scoped_runtime_meta sync: {e}")
            })?;
        }
        self.prune_closed_deliveries(|f| f.epoch < new_epoch)?;
        self.unlink_slot_chunks(old_chunks.into_iter().collect()).await;
        Ok(dispute_cleanup)
    }

    /// Scan live records, not the entire lifetime WAL. A missing or mismatched
    /// authorization must never turn into permission to drop dispute evidence.
    fn binding_at(&self, key: &SlotKey) -> Result<VetKdDerivedBinding, String> {
        let raw: &[u8] = key.as_ref();
        let epoch = u64::from_be_bytes(raw[1..9].try_into().unwrap());
        let session = u64::from_be_bytes(raw[9..17].try_into().unwrap());
        let master = raw[17..].try_into().unwrap();
        let frame = self
            .journal_index
            .derived
            .get(&(master, session))
            .filter(|f| f.epoch == epoch)
            .ok_or("missing binding reservation")?;
        self.frame_binding(frame)?
            .ok_or_else(|| "missing scoped binding".into())
    }

    fn dispute_key(tag: u8, f: &ConsumedNonceFrame) -> SlotKey {
        address(tag, f.epoch, f.primary_id, &f.key_id)
    }

    async fn write_dispute_blob(
        &self,
        tag: u8,
        f: &ConsumedNonceFrame,
        bytes: &[u8],
    ) -> Result<(), String> {
        let key = Self::dispute_key(tag, f);
        let sealed = self
            .data
            .seal_material(&retention_key(&key), &f.binding_digest, bytes)?;
        check_value_size(sealed.len())?;
        let (blob, _) = self
            .storage_ctx
            .open(&self.slot_blob_partition, key.as_ref())
            .await
            .map_err(|e| e.to_string())?;
        blob.resize(sealed.len() as u64)
            .await
            .map_err(|e| e.to_string())?;
        blob.write_at(0, sealed, WriteOptions::default())
            .await
            .map_err(|e| e.to_string())?;
        blob.sync().await.map_err(|e| e.to_string())
    }

    async fn read_dispute_blob(
        &self,
        tag: u8,
        f: &ConsumedNonceFrame,
    ) -> Result<zeroize::Zeroizing<Vec<u8>>, String> {
        let key = Self::dispute_key(tag, f);
        let names = self.slot_blob_names().await?;
        if !names.iter().any(|n| n.as_slice() == key.as_ref()) {
            return Err("VETKD_DISPUTE_MATERIAL_REQUIRED".into());
        }
        self.open_dispute_blob(&key, f).await
    }

    async fn open_dispute_blob(
        &self,
        key: &SlotKey,
        f: &ConsumedNonceFrame,
    ) -> Result<zeroize::Zeroizing<Vec<u8>>, String> {
        let (blob, len) = self
            .storage_ctx
            .open(&self.slot_blob_partition, key.as_ref())
            .await
            .map_err(|e| e.to_string())?;
        let size = usize::try_from(len).map_err(|_| "oversize dispute record")?;
        check_value_size(size)?;
        if size == 0 {
            return Err("VETKD_DISPUTE_MATERIAL_REQUIRED".into());
        }
        let sealed = blob
            .read_at(0, size, ReadOptions::default())
            .await
            .map_err(|e| e.to_string())?;
        self.data.open_material(
            &retention_key(&key),
            &f.binding_digest,
            sealed.coalesce().as_ref(),
        )
    }

    pub(crate) async fn save_dispute_input(
        &self,
        f: &ConsumedNonceFrame,
        r: &DisputeInput,
    ) -> Result<(), String> {
        if self.latest_vetkd_session(f) != Some(*f) {
            return Err("missing exact WAL reservation".into());
        }
        let bytes = cbor2::to_canonical_vec(r).map_err(|e| e.to_string())?;
        self.write_dispute_blob(DISPUTE_INPUT, f, &bytes).await
    }

    pub(crate) async fn retained_ciphertext(
        &self,
        f: &ConsumedNonceFrame,
        input: &ShareInput,
    ) -> Result<Option<qtn_core::pq_vetkd::PqVetKdCiphertext>, String> {
        match self.read_dispute_blob(DISPUTE_INPUT, f).await {
            Ok(raw) => {
                let r: DisputeInput = cbor2::from_slice(&raw).map_err(|e| e.to_string())?;
                if &r.input != input {
                    return Err("VETKD_DISPUTE_INPUT_MISMATCH".into());
                }
                Ok(r.ciphertext)
            }
            Err(e) if e == "VETKD_DISPUTE_MATERIAL_REQUIRED" => Ok(None),
            Err(e) => Err(e),
        }
    }

    pub(crate) async fn load_retained_dispute_request(
        &self,
        d: &VetKdDecision,
    ) -> Result<(ShareInput, ByteBuf), String> {
        let f = crate::signer_worker::derivation_frame(d)?;
        if let Ok(raw) = self.read_dispute_blob(DISPUTE_INPUT, &f).await {
            let r: DisputeInput = cbor2::from_slice(&raw).map_err(|e| e.to_string())?;
            return Ok((r.input, r.delta));
        }
        let raw = self.read_dispute_blob(DISPUTE_PROOF, &f).await?;
        let (input, proof): (ShareInput, Contribution) =
            cbor2::from_slice(&raw).map_err(|e| e.to_string())?;
        Ok((input, proof.delta_z_packed))
    }

    pub(crate) async fn archived_dispute(
        &self,
        f: &ConsumedNonceFrame,
        input: &ShareInput,
        mpk: &PqVetKdMasterPublicKey,
    ) -> Result<Contribution, String> {
        if mpk.master_key_id()? != f.key_id {
            return Err("VETKD_DISPUTE_INPUT_MISMATCH".into());
        }
        let raw = self.read_dispute_blob(DISPUTE_PROOF, f).await?;
        let (saved_input, proof): (ShareInput, Contribution) =
            cbor2::from_slice(&raw).map_err(|e| e.to_string())?;
        if &saved_input != input {
            return Err("VETKD_DISPUTE_INPUT_MISMATCH".into());
        }
        Ok(proof)
    }

    /// Generate and archive public `Contribution` STARK proofs (`DISPUTE_PROOF`) for all
    /// challengeable private-`tpk` deliveries in the outgoing epoch before erasing epoch secrets.
    ///
    /// Preserves strict cross-epoch forward secrecy: ZERO secret shares, ZERO epoch pads, and ZERO
    /// slot perturbations survive `kem_dk` rotation under `retention_key`. Public deterministic
    /// `tpk` bindings (verified on-chain at delivery) need zero archival, and `DISPUTE_INPUT` is
    /// retained until AFTER `vault_meta.sync()` commits the new epoch (`P2-5`).
    pub(crate) async fn preserve_dispute_proofs(
        &mut self,
        mpks: &BTreeMap<[u8; 32], &PqVetKdMasterPublicKey>,
    ) -> Result<Vec<ConsumedNonceFrame>, String> {
        let frames: Vec<ConsumedNonceFrame> = if self.imported_mode() {
            self.scoped_cache
                .bindings
                .iter()
                .filter(|(_, b)| b.epoch == self.data.epoch && !b.public_tpk_verified)
                .map(|(key, b)| {
                    let sid = u64::from_be_bytes(key.as_ref()[9..17].try_into().unwrap());
                    self.journal_index
                        .derived
                        .get(&(b.master, sid))
                        .copied()
                        .ok_or_else(|| "missing WAL reservation".to_string())
                })
                .collect::<Result<_, _>>()?
        } else if self.data.key_slot == ThresholdKeySlot::VetKd
            && self.data.vetkd_mp12_payload.is_some()
        {
            let meta = self.vault_meta.as_ref().ok_or("missing vault")?;
            let mut out = Vec::new();
            let mut standalone = BTreeSet::new();
            for k in meta
                .keys()
                .filter(|k| k.prefix() == VETKD_DERIVED_BINDING_PREFIX)
            {
                let b = self
                    .read_legacy_binding(k.value())?
                    .ok_or("missing binding")?;
                if b.epoch == self.data.epoch && !b.public_tpk_verified {
                    if let Some(frame) = self.find_legacy_reservation(&b)? {
                        out.push(frame);
                    } else {
                        standalone.insert(b.session_id);
                    }
                }
            }
            self.check_unreserved_legacy_evidence(&standalone).await?;
            out
        } else {
            return Ok(Vec::new());
        };

        let mut preserved = Vec::with_capacity(frames.len());
        if frames.is_empty() {
            return Ok(preserved);
        }
        let available: BTreeSet<_> = self.slot_blob_names().await?.into_iter().collect();
        for f in frames {
            let proof = Self::dispute_key(DISPUTE_PROOF, &f);
            if available.contains(proof.as_ref())
                && self.open_dispute_blob(&proof, &f).await.is_ok()
            {
                preserved.push(f);
                continue;
            }
            let input = Self::dispute_key(DISPUTE_INPUT, &f);
            if !available.contains(input.as_ref()) {
                return Err("VETKD_DISPUTE_MATERIAL_REQUIRED".into());
            }
            let raw = self.open_dispute_blob(&input, &f).await?;
            let r: DisputeInput = cbor2::from_slice(&raw).map_err(|e| e.to_string())?;
            if crate::signer_worker::derivation_frame(&r.decision)? != f {
                return Err("VETKD_DISPUTE_INPUT_MISMATCH".into());
            }
            let base_mpk = *mpks.get(&f.key_id).ok_or("UNKNOWN_MASTER")?;
            if base_mpk.master_key_id()? != f.key_id || base_mpk.mpk_digest != r.mpk_digest {
                return Err("VETKD_DISPUTE_INPUT_MISMATCH".into());
            }
            let mut epoch_mpk = base_mpk.clone();
            epoch_mpk.threshold = r.decision.signers.len();
            epoch_mpk.num_parties = epoch_mpk.num_parties.max(epoch_mpk.threshold);
            let proof = self
                .prove_current_bound_delivery(
                    &r.decision,
                    &r.input,
                    &epoch_mpk,
                    &r.versions,
                    &r.delta,
                    r.ciphertext.as_ref(),
                )
                .await?;
            let bytes = cbor2::to_canonical_vec(&(&r.input, &proof)).map_err(|e| e.to_string())?;
            self.write_dispute_blob(DISPUTE_PROOF, &f, &bytes).await?;
            preserved.push(f);
        }
        Ok(preserved)
    }

    pub(super) fn stage_pending_dispute_unlinks_in_meta(
        meta: &mut Metadata<E, U64, Vec<u8>>,
        frames: &[ConsumedNonceFrame],
    ) -> Result<(), String> {
        if frames.is_empty() {
            return Ok(());
        }
        let mut keys: BTreeSet<[u8; 49]> = match meta.get(&PENDING_DISPUTE_UNLINKS_KEY) {
            Some(raw) => cbor2::from_slice::<Vec<ByteArray<49>>>(raw)
                .map_err(|e| format!("invalid pending dispute unlinks metadata: {e}"))?
                .into_iter()
                .map(|k| *k)
                .collect(),
            None => BTreeSet::new(),
        };
        for f in frames {
            let key: [u8; 49] = Self::dispute_key(DISPUTE_INPUT, f)
                .as_ref()
                .try_into()
                .map_err(|_| "invalid dispute key length")?;
            keys.insert(key);
        }
        let encoded = cbor2::to_canonical_vec(
            &keys.into_iter().map(ByteArray::new).collect::<Vec<_>>(),
        )
        .map_err(|e| format!("encode pending dispute unlinks metadata failed: {e}"))?;
        meta.put(PENDING_DISPUTE_UNLINKS_KEY, encoded);
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn has_pending_dispute_unlinks(&self) -> bool {
        self.vault_meta
            .as_ref()
            .and_then(|m| m.get(&PENDING_DISPUTE_UNLINKS_KEY))
            .is_some()
    }

    pub(crate) async fn flush_pending_dispute_unlinks(&mut self) -> Result<(), String> {
        self.drain_dispute_unlinks().await?.finish()
    }

    /// Durably drains `PENDING_DISPUTE_UNLINKS_KEY` (`P2-6`), unlinking each archived prior-epoch
    /// `DISPUTE_INPUT` blob and clearing the `vault_meta` marker ONLY once every unlink succeeds.
    async fn drain_dispute_unlinks(&mut self) -> Result<RotationCleanup, String> {
        self.check_not_poisoned()?;
        let Some(raw) = self
            .vault_meta
            .as_ref()
            .ok_or("missing vault")?
            .get(&PENDING_DISPUTE_UNLINKS_KEY)
            .cloned()
        else {
            return Ok(RotationCleanup::Complete);
        };
        let keys: Vec<ByteArray<49>> = cbor2::from_slice(&raw)
            .map_err(|e| format!("invalid pending dispute unlinks metadata: {e}"))?;
        let mut first_err: Option<String> = None;
        for key in keys {
            #[cfg(test)]
            if FAIL_DISPUTE_INPUT_REMOVAL.with(|flag| flag.get()) {
                first_err = Some("injected dispute input unlink failure".into());
                continue;
            }
            match self
                .storage_ctx
                .remove(&self.slot_blob_partition, Some(key.as_ref()))
                .await
            {
                Ok(())
                | Err(commonware_runtime::Error::BlobMissing(_, _))
                | Err(commonware_runtime::Error::PartitionMissing(_)) => {}
                Err(e) => {
                    if first_err.is_none() {
                        first_err = Some(e.to_string());
                    }
                }
            }
        }
        if let Some(err) = first_err {
            return Ok(RotationCleanup::PendingDisputeInputs(format!(
                "ROTATION_COMMITTED_CLEANUP_PENDING: dispute cleanup: {err}"
            )));
        }
        let mut meta = self.take_vault_meta()?;
        self.poisoned = true;
        meta.remove(&PENDING_DISPUTE_UNLINKS_KEY);
        #[cfg(test)]
        BEFORE_UNLINK_MARKER_SYNC.with(|hook| {
            if let Some(f) = hook.borrow_mut().take() {
                f();
            }
        });
        match meta.sync().await {
            Ok(meta) => {
                self.vault_meta = Some(meta);
                self.poisoned = false;
                Ok(RotationCleanup::Complete)
            }
            Err(e) => {
                self.poisoned = true;
                Err(format!("ROTATION_COMMITTED_VAULT_REOPEN_REQUIRED: sync cleared pending dispute unlinks failed: {e}"))
            }
        }
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) async fn unlink_dispute_inputs(
        &self,
        frames: &[ConsumedNonceFrame],
    ) -> Result<(), String> {
        for f in frames {
            let in_key = Self::dispute_key(DISPUTE_INPUT, f);
            match self
                .storage_ctx
                .remove(&self.slot_blob_partition, Some(in_key.as_ref()))
                .await
            {
                Ok(())
                | Err(commonware_runtime::Error::BlobMissing(_, _))
                | Err(commonware_runtime::Error::PartitionMissing(_)) => {}
                Err(e) => return Err(e.to_string()),
            }
        }
        Ok(())
    }

    pub(super) async fn remove_dispute_blobs_for_frame(
        &self,
        f: &ConsumedNonceFrame,
    ) -> Result<(), String> {
        let binding = address(BINDING, f.epoch, f.primary_id, &f.key_id);
        self.remove_dispute_blobs(&binding).await
    }

    // Binding deletion is already durable. On a crash before the retry marker is
    // committed, the open-time orphan scan also finds both types of orphaned blob.
    async fn cleanup_expired_disputes<'a>(
        &mut self,
        bindings: impl Iterator<Item = &'a SlotKey>,
    ) -> Result<(), String> {
        let mut failed = Vec::new();
        for key in bindings.filter(|key| key.as_ref()[0] == BINDING) {
            if self.remove_dispute_blobs(key).await.is_err() {
                for tag in [DISPUTE_INPUT, DISPUTE_PROOF] {
                    let mut name: [u8; 49] = key.as_ref().try_into().unwrap();
                    name[0] = tag;
                    failed.push(ByteArray::new(name));
                }
            }
        }
        if failed.is_empty() {
            return Ok(());
        }
        let mut meta = self.take_vault_meta()?;
        self.poisoned = true;
        if let Some(raw) = meta.get(&PENDING_DISPUTE_UNLINKS_KEY) {
            failed.extend(cbor2::from_slice::<Vec<ByteArray<49>>>(raw).map_err(|e| e.to_string())?);
        }
        failed.sort_unstable();
        failed.dedup();
        meta.put(
            PENDING_DISPUTE_UNLINKS_KEY,
            cbor2::to_canonical_vec(&failed).map_err(|e| e.to_string())?,
        );
        self.vault_meta = Some(meta.sync().await.map_err(|e| e.to_string())?);
        self.poisoned = false;
        eprintln!("[signer] deferred {} expired dispute unlinks", failed.len());
        Ok(())
    }

    async fn remove_dispute_blobs(&self, binding: &SlotKey) -> Result<(), String> {
        for tag in [DISPUTE_INPUT, DISPUTE_PROOF] {
            let mut key: [u8; 49] = binding.as_ref().try_into().unwrap();
            key[0] = tag;
            match self
                .storage_ctx
                .remove(&self.slot_blob_partition, Some(&key))
                .await
            {
                Ok(())
                | Err(commonware_runtime::Error::BlobMissing(_, _))
                | Err(commonware_runtime::Error::PartitionMissing(_)) => {}
                Err(e) => return Err(e.to_string()),
            }
        }
        Ok(())
    }

    /// A certified prefix is epoch-local. Keep its first observation until
    /// the attempt deadline passes, even if other masters advance faster.
    /// Delete each expired binding and slot index entry in the same Metadata
    /// sync, then reclaim empty slot chunk blobs from disk.
    pub(super) async fn expire_imported_slots(
        &mut self,
        h: u64,
        observation: Option<([u8; 32], u64)>,
    ) -> Result<(), String> {
        self.check_not_poisoned()?;

        // O(1) zero-allocation fast path when nothing expired and no new observation is pending.
        let has_expired_binding = self
            .scoped_cache
            .binding_expiry
            .first()
            .is_some_and(|(rt, _)| h > *rt);
        let has_expired_obs = self
            .scoped_cache
            .observation_expiry
            .first()
            .is_some_and(|(exp, _)| h > *exp);
        let pending = observation.filter(|(k, used)| {
            *used != 0
                && !self
                    .scoped_cache
                    .observations
                    .contains_key(&address(OBSERVED, self.data.epoch, *used, k))
        });
        if !has_expired_binding && !has_expired_obs && pending.is_none() {
            return Ok(());
        }

        let mut retired_runtime_keys = BTreeSet::<SlotKey>::new();
        let mut retired_static_keys = BTreeSet::<SlotKey>::new();
        let mut retired_slots = BTreeSet::<(u64, [u8; 32], u64)>::new();
        let mut before = BTreeMap::<([u8; 32], u64), u64>::new();

        if has_expired_binding {
            let max_key = SlotKey::new([0xFF; 49]);
            let cutoff = h.saturating_sub(1);
            for &(_, ref key) in self
                .scoped_cache
                .binding_expiry
                .range(..=(cutoff, max_key))
            {
                if let Some(meta) = self.scoped_cache.bindings.get(key) {
                    retired_slots.insert((meta.epoch, meta.master, meta.slot_id));
                    retired_runtime_keys.insert(key.clone());
                }
            }
        }
        if has_expired_obs {
            let max_key = SlotKey::new([0xFF; 49]);
            let cutoff = h.saturating_sub(1);
            for &(_, ref key) in self
                .scoped_cache
                .observation_expiry
                .range(..=(cutoff, max_key))
            {
                if let Some(obs) = self.scoped_cache.observations.get(key) {
                    let end = before.entry((obs.master, obs.epoch)).or_default();
                    *end = (*end).max(obs.used);
                    retired_runtime_keys.insert(key.clone());
                }
            }
        }

        let is_retained = |slot: &(u64, [u8; 32], u64)| {
            self.scoped_cache
                .retained_by_slot
                .get(slot)
                .is_some_and(|deadline| h <= *deadline)
        };
        retired_slots.retain(|slot| !is_retained(slot));

        for (&(master, epoch), &end) in &before {
            retired_slots.extend(
                self.scoped_cache
                    .unbound_slots
                    .range((epoch, master, 0)..(epoch, master, end))
                    .copied(),
            );
        }
        let has_pending_unexpired_slot = pending.is_some_and(|(master, used)| {
            let epoch = self.data.epoch;
            let start = before.get(&(master, epoch)).copied().unwrap_or(0);
            start < used
                && self
                    .scoped_cache
                    .unbound_slots
                    .range((epoch, master, start)..(epoch, master, used))
                    .next()
                    .is_some()
        });
        let store = self.scoped_store()?;
        for &(epoch, master, slot_id) in &retired_slots {
            let legacy_key = address(SLOT, epoch, slot_id, &master);
            if store.get(&legacy_key).is_some() {
                retired_static_keys.insert(legacy_key);
            }
        }
        // Also remove any legacy pre-split BINDING/OBSERVED keys still stored in `vetkd_slots`.
        for key in &retired_runtime_keys {
            if store.get(key).is_some() {
                retired_static_keys.insert(key.clone());
            }
        }

        let put = if has_pending_unexpired_slot {
            let (k, used) = pending.unwrap();
            let key = address(OBSERVED, self.data.epoch, used, &k);
            let sealed = self
                .data
                .seal_material(&retention_key(&key), &[], &h.to_be_bytes())?;
            Some((
                key,
                sealed,
                ObservationMeta {
                    seen: h,
                    epoch: self.data.epoch,
                    used,
                    master: k,
                },
            ))
        } else {
            None
        };

        if retired_runtime_keys.is_empty()
            && retired_static_keys.is_empty()
            && retired_slots.is_empty()
            && put.is_none()
        {
            return Ok(());
        }

        // Read each affected page once. Do not clone the live master map, or
        // scan its surviving slots for each possible chunk deletion.
        let mut removed = BTreeMap::<(u64, [u8; 32], u32), Vec<u64>>::new();
        for &(epoch, master, id) in &retired_slots {
            if let Some(loc) = self
                .scoped_cache
                .slot_index
                .get(&(epoch, master))
                .and_then(|m| m.get(&id))
            {
                removed
                    .entry((epoch, master, loc.chunk_id))
                    .or_default()
                    .push(id);
            }
        }
        let mut changes = Vec::new();
        let mut staged = BTreeMap::<(u64, [u8; 32]), BTreeSet<u32>>::new();
        let mut empty = Vec::new();
        for ((epoch, master, chunk), ids) in removed {
            let key = page_key(epoch, &master, chunk);
            let mut page = decode_slot_index(store.get(&key).ok_or("missing slot page")?)?;
            for id in ids {
                page.remove(&id).ok_or("slot absent in persistent page")?;
            }
            if !page.is_empty() {
                changes.push((key, encode_page(&page)?));
                continue;
            }
            retired_static_keys.insert(key);
            if let std::collections::btree_map::Entry::Vacant(entry) = staged.entry((epoch, master))
            {
                let staged_slots = store
                    .get(&address(STAGED_MASTER_INDEX, epoch, 0, &master))
                    .map(|raw| decode_slot_index(raw))
                    .transpose()?
                    .unwrap_or_default();
                entry.insert(staged_slots.values().map(|loc| loc.chunk_id).collect());
            }
            if !staged[&(epoch, master)].contains(&chunk) {
                empty.push((epoch, master, chunk));
            }
        }
        // Delete persistent locations before discarding expiry markers.
        if !retired_static_keys.is_empty() || !changes.is_empty() {
            let store = self.vetkd_slots.as_mut().ok_or("missing vetKD slots")?;
            for key in &retired_static_keys {
                store.remove(key);
            }
            for (key, bytes) in changes {
                store.put(key, bytes);
            }
            self.sync_scoped().await?;
        }

        // Sync tiny hot-path `scoped_runtime_meta` partition when BINDING/OBSERVED changed.
        let mut runtime_dirty = false;
        if !retired_runtime_keys.is_empty() || put.is_some() {
            let rt = self
                .scoped_runtime_meta
                .as_mut()
                .ok_or("missing vetKD scoped runtime partition")?;
            for key in &retired_runtime_keys {
                if rt.remove(key).is_some() {
                    runtime_dirty = true;
                }
            }
            if let Some((ref key, ref value, _)) = put {
                rt.put(key.clone(), value.clone());
                runtime_dirty = true;
            }
        }
        if runtime_dirty {
            self.sync_scoped_runtime().await?;
        }

        // Metadata is now durably synced: apply in-memory cache updates & unlink empty chunk blobs.
        for key in &retired_runtime_keys {
            self.scoped_cache.remove_binding(key);
            self.scoped_cache.remove_observation(key);
        }
        if let Some((key, _, obs_meta)) = put {
            self.scoped_cache.insert_observation(key, obs_meta);
        }
        for &(epoch, master, slot_id) in &retired_slots {
            if let Some(index) = self.scoped_cache.slot_index.get_mut(&(epoch, master)) {
                index.remove(&slot_id);
                if index.is_empty() {
                    self.scoped_cache.slot_index.remove(&(epoch, master));
                }
            }
            if let Ok(slot) = u32::try_from(slot_id) {
                self.prune_delivery_slot(epoch, master, slot)?;
            }
            self.scoped_cache
                .unbound_slots
                .remove(&(epoch, master, slot_id));
            if let Some(entry) = self.scoped_cache.loaded_masters.get(&(epoch, master)) {
                if let Ok(mut rt) = entry.share.runtime_slots.lock() {
                    rt.loaded_spill_cache.remove(&slot_id);
                    rt.detached_slots.remove(&slot_id);
                }
            }
        }
        self.unlink_slot_chunks(empty).await;
        self.cleanup_expired_disputes(retired_runtime_keys.iter())
            .await
    }

    pub(super) fn check_scoped_reservation(
        &self,
        frame: &ConsumedNonceFrame,
    ) -> Result<(), String> {
        self.check_master_live(&frame.key_id)?;
        if self.imported_mode()
            && !self.has_scoped_slot(frame.epoch, u64::from(frame.bitmap), &frame.key_id)
        {
            return Err("UNKNOWN_MASTER_OR_SLOT".into());
        }
        Ok(())
    }
}

pub(super) fn check_binding(
    frame: &ConsumedNonceFrame,
    b: &VetKdDerivedBinding,
) -> Result<(), String> {
    if frame.kind != NonceTombstoneKind::VetKdSession
        || b.session_id != frame.primary_id
        || *b.decision != frame.binding_digest
        || b.epoch != frame.epoch
        || b.slot_id != u64::from(frame.bitmap)
    {
        return Err("VETKD_DERIVED_BINDING_CONFLICT".into());
    }
    Ok(())
}

pub(super) fn watermark_key() -> U64 {
    U64::new(122, 0)
}

impl<E: StorageContext> IsolatedSignerVault<E> {
    pub(crate) fn imported_mode(&self) -> bool {
        self.data.key_slot == ThresholdKeySlot::VetKd && self.data.vetkd_mp12_payload.is_none()
    }

    /// Custody starts when a header is published, even before the first order.
    pub(crate) fn installed_master_ids(&self) -> Result<BTreeSet<[u8; 32]>, String> {
        let epoch = self.data.epoch.to_be_bytes();
        Ok(self.scoped_store()?.keys().filter_map(|key| {
            let bytes: &[u8] = key.as_ref();
            (bytes[0] == HEADER && bytes[1..9] == epoch)
                .then(|| bytes[17..].try_into().expect("fixed master address"))
        }).collect())
    }

    pub(crate) fn first_imported_master_id(&self) -> Option<[u8; 32]> {
        let store = self.scoped_store().ok()?;
        let cur_epoch = self.data.epoch;
        store.keys().find_map(|k| {
            let raw = k.as_ref();
            (raw[0] == HEADER && u64::from_be_bytes(raw[1..9].try_into().ok()?) == cur_epoch)
                .then(|| raw[17..49].try_into().ok())
                .flatten()
        })
    }

    pub(crate) fn imported_commitment(&self, master: &[u8; 32]) -> Result<[u8; 32], String> {
        self.check_master_live(master)?;
        let key = address(HEADER, self.data.epoch, 0, master);
        let record = self.scoped_store()?.get(&key).ok_or("UNKNOWN_MASTER")?;
        let dk_hash = kem_dk_hash(&self.data);
        if let Some(&(cached_hash, cached_anchor)) = self
            .scoped_cache
            .verified_anchors
            .get(&(self.data.epoch, *master))
        {
            if cached_hash == dk_hash && record.get(..32) == Some(cached_anchor.as_slice()) {
                return Ok(cached_anchor);
            }
        }
        let anchor = record.get(..32).ok_or("truncated vetKD header")?;
        // Authenticate the header before treating it as evidence of custody.
        let _raw = self.data.open_material(&key, anchor, &record[32..])?;
        Ok(anchor.try_into().unwrap())
    }

    /// Authenticates local custody of `master` at `self.data.epoch` against an L1-attested
    /// `expected` anchor, accepting either the current `HEADER`, an intra-epoch `PRIOR_HEADER`
    /// (`[P1-2]`), or a staged `STAGED_MASTER_HEADER` awaiting promotion (`[P1-3]`).
    pub(crate) fn imported_commitment_for_expected(
        &self,
        master: &[u8; 32],
        expected: Option<&[u8; 32]>,
    ) -> Result<[u8; 32], String> {
        let active = self.imported_commitment(master)?;
        let Some(exp) = expected else {
            return Ok(active);
        };
        if active == *exp {
            return Ok(active);
        }
        let epoch = self.data.epoch;
        let store = self.scoped_store()?;
        for k in store.keys() {
            let raw_k: &[u8] = k.as_ref();
            if raw_k[0] == PRIOR_HEADER
                && u64::from_be_bytes(raw_k[1..9].try_into().unwrap()) == epoch
                && raw_k[17..] == *master
            {
                if let Some(record) = store
                    .get(k)
                    .filter(|rec| rec.get(..32) == Some(exp.as_slice()))
                {
                    if let Ok(raw) = self.data.open_material(k, exp, &record[32..]) {
                        if verify_vetkd_vault_bytes_and_anchor_commitment(
                            epoch,
                            self.data.node_id,
                            &raw,
                        )
                        .ok()
                            == Some(*exp)
                        {
                            return Ok(*exp);
                        }
                    }
                }
            }
        }
        let staged_key = address(STAGED_MASTER_HEADER, epoch, 0, master);
        if let Some(record) = store
            .get(&staged_key)
            .filter(|rec| rec.len() > 112 && rec.get(..32) == Some(exp.as_slice()))
        {
            if let Ok(raw) = self.open_staged_header(&staged_key, record) {
                if verify_vetkd_vault_bytes_and_anchor_commitment(epoch, self.data.node_id, &raw)
                    .ok()
                    == Some(*exp)
                {
                    return Ok(*exp);
                }
            }
        }
        Ok(active)
    }

    pub(crate) async fn has_archived_dispute(
        &self,
        f: &ConsumedNonceFrame,
    ) -> bool {
        self.read_dispute_blob(DISPUTE_PROOF, f).await.is_ok()
    }

    pub(crate) fn has_legacy_vetkd_bindings(&self) -> bool {
        self.vault_meta.as_ref().is_some_and(|meta| {
            meta.keys()
                .any(|k| k.prefix() == VETKD_DERIVED_BINDING_PREFIX || k.prefix() == 121)
        })
    }

    pub(crate) async fn checkpoint_accounting(
        &mut self,
        h: u64,
        digest: [u8; 32],
        usage: &qtn_core::threshold::Accounting,
        scope: [u8; 32],
    ) -> Result<(), String> {
        let epoch = self.data.epoch;
        let slots = usage
            .vetkd_epoch_used
            .get(&epoch)
            .copied()
            .unwrap_or_default();
        if self.imported_mode() {
            if self.has_imported_master(&usage.master.master_key_id)? {
                self.checkpoint_master(
                    h,
                    digest,
                    usage.master.used,
                    slots,
                    scope,
                    usage.master.master_key_id,
                )
                .await
            } else if self.first_imported_master_id().is_some() {
                self.checkpoint_inner(h, digest, 0, scope, None, None).await
            } else {
                // `P2-1`: A retired legacy `K_0` vault (`erase_superseded` cleared `vetkd_mp12_payload`
                // while retaining its `U64(0, 2)` monotonic `used` watermark and/or legacy
                // `VETKD_DERIVED_BINDING_PREFIX` records) must keep advancing with `usage.master.used`
                // so expired `DISPUTE_PROOF` records can be reclaimed without triggering rollback errors.
                let prior_used = self.verified_checkpoint()?.map_or(0, |c| c.2);
                let keep_used = if prior_used > 0 || self.has_legacy_vetkd_bindings() {
                    usage.master.used
                } else {
                    0
                };
                self.checkpoint_inner(h, digest, keep_used, scope, None, None)
                    .await
            }
        } else {
            self.checkpoint(h, digest, usage.master.used, scope).await?;
            self.observe_legacy_slot_usage(epoch, h, slots)
        }
    }

    pub(crate) async fn checkpoint_master(
        &mut self,
        h: u64,
        digest: [u8; 32],
        usage: u64,
        epoch_slots_used: u64,
        scope: [u8; 32],
        master: ByteArray<32>,
    ) -> Result<(), String> {
        self.check_master_live(&master)?;
        if !self.imported_mode()
            || epoch_slots_used > usage
            || usage > qtn_core::threshold::MASTER_LIMIT
            || self
                .scoped_store()?
                .get(&address(HEADER, self.data.epoch, 0, &master))
                .is_none()
        {
            return Err("invalid master watermark".into());
        }
        let meta = self.vault_meta.as_ref().ok_or("missing vault metadata")?;
        let mut marks: BTreeMap<ByteArray<32>, (u64, u64)> = match meta.get(&watermark_key()) {
            None => BTreeMap::new(),
            Some(v) => cbor2::from_slice(v).map_err(|e| e.to_string())?,
        };
        if marks
            .get(&master)
            .is_some_and(|&(ep, used)| self.data.epoch < ep || usage < used)
        {
            return Err("vetKD master watermark rollback".into());
        }
        let updated = (self.data.epoch, usage);
        let changes = if marks.insert(master, updated) == Some(updated) {
            None
        } else {
            Some(cbor2::to_canonical_vec(&marks).map_err(|e| e.to_string())?)
        };
        self.checkpoint_inner(
            h,
            digest,
            0,
            scope,
            changes,
            Some((*master, epoch_slots_used)),
        )
        .await
    }
}

#[cfg(test)]
std::thread_local! {
    static FAIL_CHUNK_REMOVAL: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static FAIL_DISPUTE_INPUT_REMOVAL: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static BEFORE_UNLINK_MARKER_SYNC: std::cell::RefCell<Option<Box<dyn FnOnce()>>> = const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_runtime::{deterministic, Runner as _, Storage as _, Supervisor as _};
    use qtn_core::pq_vetkd::try_replica_vetkd_share_to_vault_bytes;
    use qtn_core::{pq_vetkd::run_pq_vetkd_dkg_with_rho, shamir::setup_pairwise_prf_network};
    use rand::SeedableRng;

    type Fixture = (ReplicaVetKdShare, ConsumedNonceFrame, VetKdDerivedBinding);

    fn fixture_with_slots(n: u8, pool_slots: usize) -> (SignerVaultData, [u8; 32], Vec<Fixture>) {
        let mut rng = rand_chacha::ChaCha20Rng::seed_from_u64(147);
        let books = setup_pairwise_prf_network(5, &mut rng);
        let data = SignerVaultData::generate_fresh_vetkd(
            1,
            1,
            Zeroizing::new(vec![]),
            books[&1].peer_seeds.clone(),
        );
        let rho = [47; 32];
        let mut fixtures = vec![];
        for tag in 1..=n {
            let (mpk, mut shares) = run_pq_vetkd_dkg_with_rho(
                1,
                3,
                &[1, 2, 3, 4, 5],
                pool_slots,
                &books,
                rho,
                &mut rng,
            )
            .unwrap();
            let rep = shares.remove(&1).unwrap();
            let frame = ConsumedNonceFrame {
                kind: NonceTombstoneKind::VetKdSession,
                key_slot: ThresholdKeySlot::VetKd,
                epoch: 1,
                primary_id: 1,
                sub_slot: 1,
                bitmap: 0,
                key_id: mpk.master_key_id().unwrap(),
                request_digest: [tag; 32],
                binding_digest: [tag + 1; 32],
            };
            let binding = VetKdDerivedBinding {
                decision: ByteArray::new(frame.binding_digest),
                epoch: 1,
                session_id: 1,
                slot_id: 0,
                delta_z_digest: ByteArray::new([tag + 2; 32]),
                transcript_digest: ByteArray::new([3; 32]),
                output_digest: ByteArray::new([4; 32]),
                retain_through: 101,
                path: None,
                public_tpk_verified: false,
            };
            fixtures.push((rep, frame, binding));
        }
        (data, rho, fixtures)
    }

    fn fixture(n: u8) -> (SignerVaultData, [u8; 32], Vec<Fixture>) {
        fixture_with_slots(n, 1)
    }

    #[test]
    fn multi_master_page_migration_expiry_and_retry() {
        let (data, rho, fixtures) = fixture_with_slots(1, 66);
        deterministic::Runner::seeded(602).start(|ctx| async move {
            let mut v = IsolatedSignerVault::create_with_rounds(
                ctx.child("create"),
                "pages",
                data,
                b"pass",
                50,
            )
            .await
            .unwrap();
            let (rep, f, b) = &fixtures[0];
            let k = f.key_id;
            let mut initial = rep.clone();
            initial.public_anchor.perturb_commitments.remove(&65);
            initial.public_anchor.pool_v_off_packed.remove(&65);
            initial.perturbation_pool.remove(&65);
            let root = initial.public_anchor.anchor_commitment(1, 1).unwrap();
            v.import_vetkd_master(&k, &rho, &root, &initial)
                .await
                .unwrap();
            drop(initial);
            v.record_authorized(*f).await.unwrap();
            v.record_frame_binding(f, b).await.unwrap();
            // Restore the old single-index layout, then migrate through public reopen.
            let flat = encode_slot_index(&v.scoped_cache.slot_index[&(1, k)]).unwrap();
            let store = v.vetkd_slots.as_mut().unwrap();
            for i in 0..2 {
                store.remove(&page_key(1, &k, i));
            }
            store.put(address(SLOT_INDEX, 1, 0, &k), flat);
            v.sync_scoped().await.unwrap();
            drop(v);
            let mut v =
                IsolatedSignerVault::open_with_rounds(ctx.child("upgrade"), "pages", b"pass", 50)
                    .await
                    .unwrap();
            let store = v.scoped_store().unwrap();
            assert!(store.get(&address(SLOT_INDEX, 1, 0, &k)).is_none());
            let tail = store.get(&page_key(1, &k, 1)).unwrap().clone();
            let start = std::time::Instant::now();
            v.expire_imported_slots(102, None).await.unwrap();
            let single_ns = start.elapsed().as_nanos();
            let store = v.scoped_store().unwrap();
            let changed = store.get(&page_key(1, &k, 0)).unwrap();
            assert_eq!(changed.len(), 8 + 63 * 20);
            assert_eq!(store.get(&page_key(1, &k, 1)), Some(&tail));
            assert!(v.latest_vetkd_session(f).is_none());
            assert!(v.frame_binding(f).unwrap().is_none());
            assert!(v.record_frame_binding(f, b).await.is_err());
            assert!(v.is_vetkd_session_consumed_for(&k, 1));
            assert!(v
                .record_authorized(ConsumedNonceFrame {
                    bitmap: 1,
                    sub_slot: 2,
                    ..*f
                })
                .await
                .is_err());
            let mut candidate = rep.clone();
            candidate.public_anchor.perturb_commitments.remove(&0);
            candidate.public_anchor.pool_v_off_packed.remove(&0);
            candidate.perturbation_pool.remove(&0);
            let next_anchor = candidate.public_anchor.anchor_commitment(1, 1).unwrap();
            v.stage_imported_master_slots(&k, &rho, 65, 66, &next_anchor, [91; 32], &candidate)
                .await
                .unwrap();
            // One holder has a staged refill throughout these independently synced expiries.
            for slot in 1..=47u32 {
                let sid = u64::from(slot) + 1;
                let h = 103 + sid;
                let frame = ConsumedNonceFrame {
                    primary_id: sid,
                    sub_slot: slot + 1,
                    bitmap: slot,
                    ..*f
                };
                let binding = VetKdDerivedBinding {
                    slot_id: slot.into(),
                    session_id: sid,
                    retain_through: h - 1,
                    ..b.clone()
                };
                v.record_authorized(frame).await.unwrap();
                v.record_frame_binding(&frame, &binding).await.unwrap();
                let start = std::time::Instant::now();
                v.expire_imported_slots(h, None).await.unwrap();
                let elapsed = start.elapsed().as_nanos();
                let written = v
                    .scoped_store()
                    .unwrap()
                    .get(&page_key(1, &k, 0))
                    .unwrap()
                    .len();
                assert_eq!(written, 8 + (63 - slot as usize) * 20);
                eprintln!("staged_expiry,{slot},{elapsed},{written}");
            }
            v.expire_imported_slots(160, Some((k, 64))).await.unwrap();
            FAIL_CHUNK_REMOVAL.with(|flag| flag.set(true));
            v.expire_imported_slots(161 + qtn_core::threshold::ATTEMPT_TTL, None)
                .await.unwrap();
            v.retry_slot_chunk_cleanup().await.unwrap();
            assert!(v.has_pending_slot_chunk_cleanup());
            FAIL_CHUNK_REMOVAL.with(|flag| flag.set(false));
            assert_eq!(v.slot_blob_names().await.unwrap().len(), 3);
            drop(v);
            let mut v =
                IsolatedSignerVault::open_with_rounds(ctx.child("retry"), "pages", b"pass", 50)
                    .await
                    .unwrap();
            assert_eq!(v.slot_blob_names().await.unwrap().len(), 2);
            assert!(v
                .accept_staged_master_pool(1, &k, &next_anchor)
                .await
                .unwrap());
            assert!(v.has_scoped_slot(1, 65, &k));
            assert!(v.is_vetkd_session_consumed_for(&k, 1));
            assert!(!v.has_scoped_slot(1, 63, &k) && v.has_scoped_slot(1, 64, &k));
            assert!(v
                .record_authorized(ConsumedNonceFrame {
                    bitmap: 64,
                    sub_slot: 2,
                    ..*f
                })
                .await
                .is_err());
            assert!(v
                .record_authorized(ConsumedNonceFrame {
                    bitmap: 64,
                    primary_id: 2,
                    ..*f
                })
                .await
                .is_err());
            eprintln!("page_expiry,65,1,{single_ns},{}", 8 + 63 * 20);
        });
    }

    #[test]
    fn chunk_cleanup_failure_never_stalls_checkpoint_or_reopen_and_rejects_tampered_expired_frame() {
        let (data, rho, fixtures) = fixture_with_slots(1, 2);
        deterministic::Runner::seeded(604).start(|ctx| async move {
            let mut v = IsolatedSignerVault::create_with_rounds(
                ctx.child("create"),
                "cleanup_resilience",
                data,
                b"pass",
                50,
            )
            .await
            .unwrap();
            let (rep, f, b) = &fixtures[0];
            let k = f.key_id;
            let root = rep.public_anchor.anchor_commitment(1, 1).unwrap();
            v.import_vetkd_master(&k, &rho, &root, rep).await.unwrap();
            v.record_authorized(*f).await.unwrap();
            v.record_frame_binding(f, b).await.unwrap();
            let f2 = ConsumedNonceFrame {
                primary_id: 2,
                sub_slot: 2,
                bitmap: 1,
                ..*f
            };
            let b2 = VetKdDerivedBinding {
                slot_id: 1,
                session_id: 2,
                retain_through: 101,
                ..b.clone()
            };
            v.record_authorized(f2).await.unwrap();
            v.record_frame_binding(&f2, &b2).await.unwrap();

            // Inject persistent unlink failure while checkpointing past expiry (empties chunk 0).
            // The checkpoint and watermark must still persist, and cold reopen must succeed.
            FAIL_CHUNK_REMOVAL.with(|flag| flag.set(true));
            v.checkpoint_master(102, [0xA5; 32], 2, 2, [0x33; 32], k.into())
                .await
                .unwrap();
            assert_eq!(
                v.verified_checkpoint().unwrap(),
                Some((102, [0xA5; 32], 0, [0x33; 32]))
            );
            assert!(v.has_pending_slot_chunk_cleanup());
            assert_eq!(v.slot_blob_names().await.unwrap().len(), 1);

            // Authentic expired frame reports Ok(None); tampered/non-canonical frames fail closed.
            assert!(v.frame_binding(f).unwrap().is_none());
            assert!(v
                .frame_binding(&ConsumedNonceFrame { bitmap: 99, ..*f })
                .is_err());
            assert!(v
                .frame_binding(&ConsumedNonceFrame { sub_slot: 99, ..*f })
                .is_err());
            assert!(v
                .frame_binding(&ConsumedNonceFrame { epoch: 9, ..*f })
                .is_err());
            assert!(v
                .frame_binding(&ConsumedNonceFrame {
                    request_digest: [0; 32].into(),
                    ..*f
                })
                .is_err());
            assert!(v
                .frame_binding(&ConsumedNonceFrame {
                    binding_digest: [0; 32].into(),
                    ..*f
                })
                .is_err());

            // Cold reopen with unlink still failing must succeed (never crash-loop dispute defense).
            drop(v);
            let mut v = IsolatedSignerVault::open_with_rounds(
                ctx.child("reopen_blocked"),
                "cleanup_resilience",
                b"pass",
                50,
            )
            .await
            .unwrap();
            assert!(v.has_pending_slot_chunk_cleanup());
            assert_eq!(v.slot_blob_names().await.unwrap().len(), 1);
            v.retry_slot_chunk_cleanup().await.unwrap();
            assert!(v.has_pending_slot_chunk_cleanup());

            // Once the filesystem glitch clears, maintenance retry removes the orphan chunk.
            FAIL_CHUNK_REMOVAL.with(|flag| flag.set(false));
            v.retry_slot_chunk_cleanup().await.unwrap();
            assert!(!v.has_pending_slot_chunk_cleanup());
            assert!(v.slot_blob_names().await.unwrap().is_empty());

            // Re-import into epoch 1 on a fresh vault and verify departed-signer erase prunes
            // closed deliveries even when chunk unlink fails, then retry_slot_chunk_cleanup clears disk.
            let (data2, rho2, fixtures2) = fixture_with_slots(1, 1);
            let mut v2 = IsolatedSignerVault::create_with_rounds(
                ctx.child("depart"),
                "cleanup_depart",
                data2,
                b"pass",
                50,
            )
            .await
            .unwrap();
            let (rep2, frame2, _) = &fixtures2[0];
            let k2 = frame2.key_id;
            let root2 = rep2.public_anchor.anchor_commitment(1, 1).unwrap();
            v2.import_vetkd_master(&k2, &rho2, &root2, rep2)
                .await
                .unwrap();
            v2.record_authorized(*frame2).await.unwrap();
            assert!(!v2.journal_index.derived.is_empty());
            FAIL_CHUNK_REMOVAL.with(|flag| flag.set(true));
            v2.erase_superseded_with_dispute_unlinks(b"pass", &[])
                .await.unwrap();
            assert!(v2.journal_index.derived.is_empty());
            assert!(v2.has_pending_slot_chunk_cleanup());
            assert_eq!(v2.slot_blob_names().await.unwrap().len(), 1);
            FAIL_CHUNK_REMOVAL.with(|flag| flag.set(false));
            v2.retry_slot_chunk_cleanup().await.unwrap();
            assert!(!v2.has_pending_slot_chunk_cleanup());
            assert!(v2.slot_blob_names().await.unwrap().is_empty());
        });
    }

    #[test]
    fn multi_master_streaming_replay_keeps_all_three_tombstones() {
        let (data, _, fixtures) = fixture(1);
        deterministic::Runner::seeded(603).start(|ctx| async move {
            let mut v = IsolatedSignerVault::create_with_rounds(
                ctx.child("history"),
                "stream",
                data,
                b"pass",
                50,
            )
            .await
            .unwrap();
            let f = fixtures[0].1;
            let mut wal = v.take_wal().unwrap();
            // Synthetic expired history, without generating thousands of real slots.
            for i in 0..4096u32 {
                let row = ConsumedNonceFrame {
                    primary_id: u64::from(i) + 1,
                    sub_slot: i + 1,
                    bitmap: i,
                    ..f
                };
                wal = wal.append(&row).await.unwrap().0;
            }
            v.wal = Some(wal.sync().await.unwrap());
            drop(v);
            let start = std::time::Instant::now();
            let mut v =
                IsolatedSignerVault::open_with_rounds(ctx.child("replay"), "stream", b"pass", 50)
                    .await
                    .unwrap();
            let elapsed = start.elapsed().as_nanos();
            let i = &mut v.journal_index;
            assert_eq!(i.session_count, 4096);
            assert!(i.derived.is_empty() && i.epoch_slots.is_empty());
            assert_eq!(
                (i.sessions.len(), i.uses.len(), i.slots.len()),
                (65, 65, 64)
            );
            let fresh = ConsumedNonceFrame {
                primary_id: 5001,
                sub_slot: 5001,
                bitmap: 5000,
                ..f
            };
            for conflict in [
                ConsumedNonceFrame {
                    primary_id: 1,
                    ..fresh
                },
                ConsumedNonceFrame {
                    sub_slot: 64,
                    ..fresh
                },
                ConsumedNonceFrame {
                    bitmap: 4095,
                    ..fresh
                },
            ] {
                assert!(i.accept(conflict).is_err());
            }
            i.accept(fresh).unwrap();
            eprintln!("wal_replay,4096,{elapsed},194");
        });
    }

    #[test]
    #[ignore = "machine-dependent sweep timings for the paper"]
    fn scoped_retention_sweep_timings() {
        let (data, rho, fixtures) = fixture(1);
        deterministic::Runner::seeded(171).start(|ctx| async move {
            let mut vault = IsolatedSignerVault::create_with_rounds(
                ctx.child("sweep"),
                "retention",
                data,
                b"fixture",
                50,
            )
            .await
            .unwrap();
            let (rep, frame, binding) = &fixtures[0];
            let anchor = rep.public_anchor.anchor_commitment(1, 1).unwrap();
            vault
                .import_vetkd_master(&frame.key_id, &rho, &anchor, rep)
                .await
                .unwrap();
            vault.record_authorized(*frame).await.unwrap();
            vault.record_frame_binding(frame, binding).await.unwrap();
            // A real observed prefix is already bound. Populate unrelated live in-memory
            // obligations outside the timer to isolate lookup cost from encryption and I/O.
            let unrelated = [0xA9; 32];
            let mut prior = 0;
            for count in [0u64, 1_000, 20_000] {
                for slot_id in prior..count {
                    vault.scoped_cache.insert_binding(
                        address(BINDING, 1, slot_id, &unrelated),
                        BindingMeta {
                            epoch: 1,
                            master: unrelated,
                            slot_id,
                            retain_through: 101,
                            public_tpk_verified: false,
                        },
                    );
                }
                prior = count;
                for batch in 0..=15 {
                    let start = std::time::Instant::now();
                    for _ in 0..32 {
                        vault
                            .expire_imported_slots(10, Some((frame.key_id, 1)))
                            .await
                            .unwrap();
                    }
                    let ns = start.elapsed().as_nanos();
                    if batch != 0 {
                        eprintln!("sweep,{batch},{count},32,{ns}");
                    }
                }
                assert_eq!(vault.scoped_cache.bindings.len(), count as usize + 1);
                assert!(vault.scoped_cache.observations.is_empty());
            }
        });
    }

    #[test]
    fn multi_master_unsynced_tail_cannot_release_a_slot_or_erase_another_binding() {
        use commonware_runtime::deterministic::{FaultConfig, PartialWriteMode, WriteConfig};
        use commonware_utils::probability;
        let cfg = deterministic::Config::default()
            .with_seed(205)
            .with_storage_fault_config(FaultConfig::default().write(WriteConfig {
                failure_rate: probability!(0.0),
                retention_rate: probability!(0.45),
                mode: PartialWriteMode::Subset,
            }));
        let (data, rho, fixtures) = fixture(2);
        let ((first, binding, second), snapshot) = deterministic::Runner::new(cfg)
            .start_and_recover(|ctx| async move {
                let mut v = IsolatedSignerVault::create_with_rounds(
                    ctx.child("writer"),
                    "torn",
                    data,
                    b"pass",
                    50,
                )
                .await
                .unwrap();
                for (rep, f, _) in &fixtures {
                    let root = rep.public_anchor.anchor_commitment(1, 1).unwrap();
                    v.import_vetkd_master(&f.key_id, &rho, &root, rep)
                        .await
                        .unwrap();
                }
                let (_, f, b) = &fixtures[0];
                v.record_authorized(*f).await.unwrap();
                v.record_frame_binding(f, b).await.unwrap();
                let (other, tail, b2) = &fixtures[1];
                let loaded = v.load_cached_vetkd_share(1, &other.mpk).unwrap();
                v.append_unsynced_frame_for_fault_test(*tail).await.unwrap();
                assert!(v.open_reserved_slot(&loaded, tail).await.is_err());
                assert!(v.record_frame_binding(tail, b2).await.is_err());
                (*f, b.clone(), *tail)
            });
        deterministic::Runner::from(snapshot).start(|ctx| async move {
            *ctx.storage_fault_config().write() = FaultConfig::default();
            let mut v =
                IsolatedSignerVault::open_with_rounds(ctx.child("reader"), "torn", b"pass", 50)
                    .await
                    .unwrap();
            assert_eq!(v.frame_binding(&first).unwrap(), Some(binding));
            assert!(v.record_authorized(first).await.is_err());
            // A fully written unsynced frame might survive. In that case
            // burn it. An absent tail did not release anything before crash.
            if v.latest_vetkd_session(&second).is_some() {
                assert!(v.record_authorized(second).await.is_err());
            } else {
                v.record_authorized(second).await.unwrap();
            }
            assert_eq!(v.frame_binding(&second).unwrap(), None);
        });
    }

    #[test]
    fn multi_master_retention_is_inclusive_and_isolated_across_restart_and_epochs() {
        assert!(check_value_size(MAX_ENCRYPTED_VAULT_BYTES).is_ok());
        assert!(check_value_size(MAX_ENCRYPTED_VAULT_BYTES + 1).is_err());
        let (data, rho, mut fixtures) = fixture(3);
        fixtures[1].2.retain_through = 150;
        deterministic::Runner::seeded(148).start(|ctx| async move {
            let mut v = IsolatedSignerVault::create_with_rounds(
                ctx.child("writer"),
                "prune",
                data,
                b"pass",
                50,
            )
            .await
            .unwrap();
            for (i, (rep, f, b)) in fixtures.iter().enumerate() {
                let anchor = rep.public_anchor.anchor_commitment(1, 1).unwrap();
                v.import_vetkd_master(&f.key_id, &rho, &anchor, rep)
                    .await
                    .unwrap();
                if i < 2 {
                    v.record_authorized(*f).await.unwrap();
                    v.record_frame_binding(f, b).await.unwrap();
                }
            }
            let (_, first, b) = &fixtures[0];
            let (_, other, longer) = &fixtures[1];
            let (_, skipped, _) = &fixtures[2];
            let scope = [52; 32];
            // Lifetime use is independent of the physical cursor. The third
            // key has no allocation in this epoch until the following block.
            for (f, used) in [(first, 1), (skipped, 0)] {
                v.checkpoint_master(40, [40; 32], 100, used, scope, ByteArray::new(f.key_id))
                    .await
                    .unwrap();
            }
            v.checkpoint_master(41, [41; 32], 101, 1, scope, ByteArray::new(skipped.key_id))
                .await
                .unwrap();
            drop(v);
            let mut v =
                IsolatedSignerVault::open_with_rounds(ctx.child("reader"), "prune", b"pass", 50)
                    .await
                    .unwrap();
            let ttl = qtn_core::threshold::ATTEMPT_TTL;
            v.checkpoint(41 + ttl, [71; 32], 0, scope).await.unwrap();
            assert!(v.has_scoped_slot(1, 0, &skipped.key_id));
            v.checkpoint(42 + ttl, [72; 32], 0, scope).await.unwrap();
            assert!(!v.has_scoped_slot(1, 0, &skipped.key_id));
            v.checkpoint(101, [101; 32], 0, scope).await.unwrap();
            assert_eq!(v.frame_binding(first).unwrap().as_ref(), Some(b));
            assert!(v.has_scoped_slot(1, 0, &first.key_id));
            v.checkpoint(102, [102; 32], 0, scope).await.unwrap();
            drop(v);
            let mut v =
                IsolatedSignerVault::open_with_rounds(ctx.child("after"), "prune", b"pass", 50)
                    .await
                    .unwrap();
            assert!(!v.has_scoped_slot(1, 0, &first.key_id));
            assert!(v.frame_binding(first).unwrap().is_none());
            assert!(v.record_frame_binding(first, b).await.is_err());
            assert!(v.record_authorized(*first).await.is_err());
            assert_eq!(v.consumed_vetkd_count(), 2);
            assert_eq!(v.frame_binding(other).unwrap().as_ref(), Some(longer));
            assert!(v.has_scoped_slot(1, 0, &other.key_id));

            // Simulate an old, unreshared header with its transport key gone.
            // The public rotation path still requires explicit reprovisioning.
            v.data.epoch = 2;
            v.data.kem_dk[0] ^= 1;
            assert_eq!(
                v.retire_imported_vetkd_master(&other.key_id, 150)
                    .await
                    .unwrap_err(),
                "VETKD_DISPUTE_RETENTION",
            );
            v.retire_imported_vetkd_master(&other.key_id, 151)
                .await
                .unwrap();
            assert_eq!(
                v.check_master_live(&other.key_id).unwrap_err(),
                "MASTER_RETIRED"
            );
            assert!(!v.has_scoped_slot(1, 0, &other.key_id));
            let store = v.scoped_store().unwrap();
            assert!(store.get(&address(HEADER, 1, 0, &other.key_id)).is_none());
            assert!(store.get(&address(BINDING, 1, 1, &other.key_id)).is_none());
            assert!(store.get(&address(HEADER, 1, 0, &first.key_id)).is_some());
        });
    }

    #[test]
    fn erased_epoch_recovery_drops_scoped_and_legacy_slots() {
        let (data, rho, fixtures) = fixture(1);
        deterministic::Runner::seeded(332).start(|ctx| async move {
            let mut v = IsolatedSignerVault::create_with_rounds(ctx, "erased", data, b"pass", 50)
                .await
                .unwrap();
            let (rep, frame, _) = &fixtures[0];
            let anchor = rep.public_anchor.anchor_commitment(1, 1).unwrap();
            v.import_vetkd_master(&frame.key_id, &rho, &anchor, rep)
                .await
                .unwrap();
            let legacy = address(42, 1, 0, &[1; 32]);
            v.vetkd_slots.as_mut().unwrap().put(legacy.clone(), vec![1]);
            v.sync_scoped().await.unwrap();
            assert!(v.has_scoped_masters().unwrap());
            v.data.kem_dk = ByteBuf::new();
            v.reconcile_scoped_storage_on_open().await.unwrap();
            assert!(!v.has_scoped_masters().unwrap());
            assert!(v.scoped_store().unwrap().get(&legacy).is_none());
            assert!(v.scoped_cache.slot_index.is_empty());
            assert!(v.slot_blob_names().await.unwrap().is_empty());
        });
    }

    #[test]
    fn multi_master_one_vault_shared_wal_and_retirement() {
        let (data, rho, fixtures) = fixture(5);
        deterministic::Runner::seeded(147).start(|ctx| async move {
            let mut v = IsolatedSignerVault::create_with_rounds(
                ctx.child("writer"),
                "multi",
                data,
                b"pass",
                50,
            )
            .await
            .unwrap();
            for (i, (rep, f, b)) in fixtures.iter().enumerate() {
                let anchor = rep.public_anchor.anchor_commitment(1, 1).unwrap();
                assert!(v
                    .import_vetkd_master(&f.key_id, &rho, &[0; 32], rep)
                    .await
                    .is_err());
                v.import_vetkd_master(&f.key_id, &rho, &anchor, rep)
                    .await
                    .unwrap();
                assert_eq!(v.imported_commitment(&f.key_id).unwrap(), anchor);
                v.checkpoint_master(
                    42,
                    [51; 32],
                    (5 - i) as u64,
                    1,
                    [52; 32],
                    ByteArray::new(f.key_id),
                )
                .await
                .unwrap();
                let loaded = v.load_cached_vetkd_share(1, &rep.mpk).unwrap();
                let loaded_again = v.load_cached_vetkd_share(1, &rep.mpk).unwrap();
                assert!(Arc::ptr_eq(&loaded, &loaded_again));
                assert!(v.open_reserved_slot(&loaded, f).await.is_err());
                assert!(v.record_frame_binding(f, b).await.is_err());
                v.record_authorized(*f).await.unwrap();
                v.open_reserved_slot(&loaded, f).await.unwrap();
                v.record_frame_binding(f, b).await.unwrap();
                assert!(v.is_vetkd_session_consumed_for(&f.key_id, f.primary_id));
                assert_eq!(v.consumed_vetkd_count(), i + 1);
            }
            assert!(!v.is_vetkd_session_consumed(1));
            assert!(!v.is_vetkd_session_consumed_for(&[99; 32], 1));
            drop(v);
            let mut v =
                IsolatedSignerVault::open_with_rounds(ctx.child("reader"), "multi", b"pass", 50)
                    .await
                    .unwrap();
            assert_eq!(v.wal_frame_count(), 5);
            assert_eq!(v.consumed_vetkd_count(), 5);
            for (rep, f, b) in &fixtures {
                assert!(v.is_vetkd_session_consumed_for(&f.key_id, f.primary_id));
                assert_eq!(v.frame_binding(f).unwrap().as_ref(), Some(b));
                let loaded = v.load_cached_vetkd_share(1, &rep.mpk).unwrap();
                assert!(!loaded.has_available_slot(0));
                assert!(v.record_authorized(*f).await.is_err());
                let mut reuse = *f;
                reuse.primary_id = 2;
                assert!(v.record_authorized(reuse).await.is_err());
                reuse.sub_slot = 2;
                assert!(v.record_authorized(reuse).await.is_err());
                assert!(v
                    .checkpoint_master(43, [53; 32], 0, 0, [52; 32], ByteArray::new(f.key_id))
                    .await
                    .is_err());
                assert!(v
                    .retire_imported_vetkd_master(&f.key_id, 101)
                    .await
                    .is_err());
            }
            let (first, f, _) = &fixtures[0];
            let binding_key = address(BINDING, f.epoch, f.primary_id, &f.key_id);
            let residual = v
                .scoped_runtime_store()
                .unwrap()
                .get(&binding_key)
                .unwrap()
                .clone();
            v.retire_imported_vetkd_master(&f.key_id, 102)
                .await
                .unwrap();
            assert!(v.latest_vetkd_session(f).is_none());
            assert!(v.is_vetkd_session_consumed_for(&f.key_id, f.primary_id));
            drop(v);
            let mut v =
                IsolatedSignerVault::open_with_rounds(ctx.child("retired"), "multi", b"pass", 50)
                    .await
                    .unwrap();
            // Durable state between the static tombstone sync and the runtime deletion sync.
            v.scoped_runtime_meta
                .as_mut()
                .unwrap()
                .put(binding_key.clone(), residual);
            v.sync_scoped_runtime().await.unwrap();
            drop(v);
            let mut v = IsolatedSignerVault::open_with_rounds(
                ctx.child("after_tombstone"),
                "multi",
                b"pass",
                50,
            )
            .await
            .unwrap();
            assert!(v
                .scoped_runtime_store()
                .unwrap()
                .get(&binding_key)
                .is_none());
            assert!(v.load_cached_vetkd_share(1, &first.mpk).is_err());
            assert_eq!(v.consumed_vetkd_count(), 5);
            assert!(v.is_vetkd_session_consumed_for(&f.key_id, f.primary_id));
            assert!(v
                .import_vetkd_master(
                    &f.key_id,
                    &rho,
                    &first.public_anchor.anchor_commitment(1, 1).unwrap(),
                    first
                )
                .await
                .is_err());
            let (other, next, b) = &fixtures[1];
            assert!(v.load_cached_vetkd_share(1, &other.mpk).is_ok());
            assert_eq!(v.frame_binding(next).unwrap().as_ref(), Some(b));
        });
    }

    #[test]
    fn multi_master_chunked_blob_storage_65_slots_x_5_masters_and_cache() {
        // 5 masters × 65 slots = 325 encrypted slots (~26 MiB) stored strictly in on-disk
        // chunked blobs, never inside Metadata RAM!
        let (data, rho, fixtures) = fixture_with_slots(5, 65);
        deterministic::Runner::seeded(151).start(|ctx| async move {
            let mut v = IsolatedSignerVault::create_with_rounds(
                ctx.child("writer"),
                "chunked64",
                data,
                b"pass",
                50,
            )
            .await
            .unwrap();
            let started = std::time::Instant::now();
            for (rep, f, _) in &fixtures {
                let anchor = rep.public_anchor.anchor_commitment(1, 1).unwrap();
                v.import_vetkd_master(&f.key_id, &rho, &anchor, rep)
                    .await
                    .unwrap();
            }
            let import_elapsed = started.elapsed();
            // Verify ZERO raw SLOT (tag=43) / BINDING / OBSERVED records live in `vetkd_slots`
            // (hot-path BINDING & OBSERVED live strictly in the tiny `scoped_runtime_meta` partition!).
            let raw_slot_keys = v
                .scoped_store()
                .unwrap()
                .keys()
                .filter(|k| matches!(k.as_ref()[0], SLOT | BINDING | OBSERVED))
                .count();
            assert_eq!(raw_slot_keys, 0, "static slots & runtime metadata must stay separated");
            // Every master has a full chunk plus a separately addressable final slot.
            let blobs = v
                .storage_ctx
                .scan(&v.slot_blob_partition)
                .await
                .unwrap();
            assert_eq!(blobs.len(), 10);
            let mut sizes = [Vec::new(), Vec::new()];
            for name in blobs {
                let (_, chunk, _) = parse_slot_chunk_blob_name(&name).unwrap();
                let (_, size) = v
                    .storage_ctx
                    .open(&v.slot_blob_partition, &name)
                    .await
                    .unwrap();
                sizes[chunk as usize].push(size);
            }
            let max = *sizes[0].iter().max().unwrap();
            assert!(sizes[1].iter().all(|&size| size < max / 2));
            eprintln!(
                "vault_import,5,65,{},{},{}",
                import_elapsed.as_nanos(),
                max,
                sizes.iter().flatten().sum::<u64>()
            );

            // Exercise O(1) cache hits + random slot reads (0, 31, 63) across all 5 masters.
            for (i, (rep, f, _)) in fixtures.iter().enumerate() {
                let loaded1 = v.load_cached_vetkd_share(1, &rep.mpk).unwrap();
                let loaded2 = v.load_cached_vetkd_share(1, &rep.mpk).unwrap();
                assert!(Arc::ptr_eq(&loaded1, &loaded2));
                assert!(loaded1.has_available_slot(0));
                assert!(loaded1.has_available_slot(63));
                let slot_id = match i % 3 {
                    0 => 0u32,
                    1 => 31u32,
                    _ => 64u32,
                };
                let frame = ConsumedNonceFrame {
                    bitmap: slot_id,
                    ..*f
                };
                v.record_authorized(frame).await.unwrap();
                assert!(!loaded1.has_available_slot(u64::from(slot_id)));
                v.open_reserved_slot(&loaded1, &frame).await.unwrap();
            }

            // Expire all 64 slots of master 0 via prefix observation + ATTEMPT_TTL and verify
            // its chunk blob is physically unlinked from storage!
            let k0 = fixtures[0].1.key_id;
            let scope = [77; 32];
            v.checkpoint_master(10, [10; 32], 64, 64, scope, ByteArray::new(k0))
                .await
                .unwrap();
            v.checkpoint(
                10 + qtn_core::threshold::ATTEMPT_TTL + 1,
                [11; 32],
                0,
                scope,
            )
            .await
            .unwrap();
            assert!(!v.has_scoped_slot(1, 0, &k0));
            assert!(!v.has_scoped_slot(1, 63, &k0));
            let blobs_after = v
                .storage_ctx
                .scan(&v.slot_blob_partition)
                .await
                .unwrap();
            assert_eq!(blobs_after.len(), 9, "drained chunk blob must be unlinked");

            assert!(v.has_scoped_slot(1, 64, &k0));
            // Cold reopen preserves the unconsumed tail chunk and the four other masters.
            drop(v);
            let mut v = IsolatedSignerVault::open_with_rounds(
                ctx.child("reader"),
                "chunked64",
                b"pass",
                50,
            )
            .await
            .unwrap();
            assert!(!v.has_scoped_slot(1, 0, &k0));
            let (rep1, f1, _) = &fixtures[1];
            let loaded = v.load_cached_vetkd_share(1, &rep1.mpk).unwrap();
            assert!(loaded.has_available_slot(62));
            let f_next = ConsumedNonceFrame {
                primary_id: 2,
                sub_slot: 2,
                bitmap: 62,
                ..*f1
            };
            v.record_authorized(f_next).await.unwrap();
            v.open_reserved_slot(&loaded, &f_next).await.unwrap();
        });
    }

    #[test]
    fn scoped_vault_blocks_legacy_dkg_pool_and_unbacked_sessions() {
        let (data, rho, fixtures) = fixture(1);
        deterministic::Runner::seeded(149).start(|ctx| async move {
            let mut v = IsolatedSignerVault::create_with_rounds(
                ctx.child("writer"),
                "iso",
                data.clone(),
                b"pass",
                50,
            )
            .await
            .unwrap();
            let (rep, frame, _) = &fixtures[0];
            // Even an empty imported-mode vault must refuse unbacked VetKdSession WAL writes.
            assert_eq!(
                v.record_authorized(*frame).await.unwrap_err(),
                "UNKNOWN_MASTER_OR_SLOT"
            );
            let anchor = rep.public_anchor.anchor_commitment(1, 1).unwrap();
            v.import_vetkd_master(&frame.key_id, &rho, &anchor, rep)
                .await
                .unwrap();
            assert!(v.has_scoped_masters().unwrap());
            assert!(v.stage_pool(&data, b"pass", 1, 2, &[0; 32]).await.is_err());
            let mut legacy = data.clone();
            legacy.vetkd_mp12_payload = Some(ByteBuf::from(
                try_replica_vetkd_share_to_vault_bytes(rep)
                    .unwrap()
                    .to_vec(),
            ));
            assert!(v.install_dkg(legacy.clone(), b"pass").await.is_err());
            v.retire_imported_vetkd_master(&frame.key_id, 200)
                .await
                .unwrap();
            // Even after all masters retire, RETIRED tombstones preserve scoped-vault isolation.
            assert!(v.has_scoped_masters().unwrap());
            assert!(v.stage_pool(&data, b"pass", 1, 2, &[0; 32]).await.is_err());
            assert!(v.install_dkg(legacy, b"pass").await.is_err());
            let mut other_master = *frame;
            other_master.key_id = [99; 32];
            assert_eq!(
                v.record_authorized(other_master).await.unwrap_err(),
                "UNKNOWN_MASTER_OR_SLOT"
            );
        });
    }

    #[test]
    fn transport_only_handover_allows_catchup_without_active_masters() {
        use fips203::traits::KeyGen as _;
        let data = SignerVaultData::generate_fresh(1, ThresholdKeySlot::VetKd, 1, vec![], vec![], BTreeMap::new());
        deterministic::Runner::seeded(117).start(|ctx| async move {
            let mut v = IsolatedSignerVault::create_with_rounds(ctx.child("writer"),
                "transport-only", data, b"pass", 50).await.unwrap();
            let (ek, dk) = ml_kem_768::KG::try_keygen().unwrap();
            let ek = ek.into_bytes();
            let dk = Zeroizing::new(dk.into_bytes());
            assert!(v.installed_master_ids().unwrap().is_empty());
            assert!(v.rotate_finalized_scoped_batch(3, [7;32], BTreeMap::new(),
                ek, dk.clone(), &[0;32], &[], b"pass", &BTreeSet::from([[9;32]]), &BTreeMap::new()).await.is_err());
            assert_eq!(v.data.epoch, 1);
            v.rotate_finalized_scoped_batch(3, [7;32], BTreeMap::new(),
                ek, dk, &[0;32], &[], b"pass", &BTreeSet::new(), &BTreeMap::new()).await.unwrap().finish().unwrap();
            assert_eq!(v.data.epoch, 3);
            drop(v);
            let reopened = IsolatedSignerVault::open_with_rounds(ctx.child("reader"),
                "transport-only", b"pass", 50).await.unwrap();
            assert_eq!(reopened.data.epoch, 3);
            assert_eq!(reopened.data.kem_ek.as_slice(), ek);
        });
    }

    #[test]
    fn multi_master_cross_epoch_batch_handover_preserves_dispute_retention() {
        run_batch_handover(HandoverCase::Normal);
    }

    #[test]
    fn multi_master_cross_epoch_batch_handover_reports_post_commit_sync_failure() {
        run_batch_handover(HandoverCase::SyncFailure);
    }

    #[test]
    fn worker_rotation_and_pool_replenish_with_persistent_orphan() {
        run_batch_handover(HandoverCase::WorkerOrphan);
    }

    #[test]
    fn worker_rotation_preserves_dispute_proof_and_reports_pending_input_after_commit() {
        run_batch_handover(HandoverCase::WorkerDispute);
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum HandoverCase {
        Normal,
        SyncFailure,
        WorkerOrphan,
        WorkerDispute,
    }

    fn run_batch_handover(case: HandoverCase) {
        use fips203::traits::KeyGen as _;
        use qtn_core::pq_vetkd::reshare_pq_vetkd_committee_with_ids;
        use crate::worker_rpc::maintenance_tests;

        let mut rng = rand_chacha::ChaCha20Rng::seed_from_u64(505);
        let books_e1 = setup_pairwise_prf_network(5, &mut rng);
        let books_e2 = setup_pairwise_prf_network(5, &mut rng);
        let data = SignerVaultData::generate_fresh_vetkd(
            1,
            1,
            Zeroizing::new(vec![]),
            books_e1[&1].peer_seeds.clone(),
        );
        let worker_genesis = matches!(case, HandoverCase::WorkerOrphan | HandoverCase::WorkerDispute)
            .then(maintenance_tests::template);
        let rho = worker_genesis.as_ref().map_or([88; 32], |g| *g.vetkd_mpk.rho_a);
        let mut records = Vec::new();
        let mut e1_reps = Vec::new();
        let mut e2_reps = Vec::new();
        let mut e2_k1_all = None;
        let mut original = None;
        for i in 0..3 {
            let (mpk, shares_e1) = run_pq_vetkd_dkg_with_rho(
                1,
                3,
                &[1, 2, 3, 4, 5],
                4,
                &books_e1,
                rho,
                &mut rng,
            )
            .unwrap();
            let (mpk2, mut shares_e2) = reshare_pq_vetkd_committee_with_ids(
                &shares_e1,
                2,
                3,
                &[1, 2, 3, 4, 5],
                4,
                &books_e2,
                &mut rng,
            )
            .unwrap();
            assert_eq!(mpk.master_key_id().unwrap(), mpk2.master_key_id().unwrap());
            if worker_genesis.is_some() {
                records.push(maintenance_tests::record(&shares_e2, i + 1));
            }
            if i == 1 {
                e2_k1_all = Some(shares_e2.clone());
            }
            e1_reps.push((mpk.master_key_id().unwrap(), shares_e1[&1].clone()));
            e2_reps.push((mpk2.master_key_id().unwrap(), shares_e2.remove(&1).unwrap()));
            if i == 0 {
                original = Some(shares_e1);
            }
        }
        let (ek2, dk2) = ml_kem_768::KG::try_keygen().unwrap();
        let new_kem_ek = ek2.into_bytes();
        let new_kem_dk = Zeroizing::new(dk2.into_bytes());
        let new_seeds = books_e2[&1].peer_seeds.clone();

        deterministic::Runner::seeded(509).start(|ctx| async move {
            let mut v = IsolatedSignerVault::create_with_rounds(
                ctx.child("writer"),
                "handover",
                data,
                b"pass",
                50,
            )
            .await
            .unwrap();
            for (kid, rep) in &e1_reps {
                let anchor = rep.public_anchor.anchor_commitment(1, 1).unwrap();
                v.import_vetkd_master(kid, &rho, &anchor, rep)
                    .await
                    .unwrap();
            }

            assert!(v.verified_checkpoint().unwrap().is_none());
            assert_eq!(v.installed_master_ids().unwrap(), e1_reps.iter().map(|(id,_)| *id).collect());
            // Record an epoch-1 derivation & dispute retention binding on master 0 (`retain_through = 150`).
            let k0 = e1_reps[0].0;
            use qtn_core::{
                pq_vetkd::{
                    compute_vetkd_delta_z_digest, generate_transport_keypair, protocol::Session,
                    run_quorum_distributed_sample_g,
                },
                threshold::{AttemptContext, OrderContext, VetKdDecision},
            };
            let d = VetKdDecision {
                attempt: AttemptContext {
                    order: OrderContext {
                        version: 21,
                        chain_id: "handover".into(),
                        key_slot: ThresholdKeySlot::VetKd,
                        key_id: k0.into(),
                        call_id: 1,
                        enqueued_height: 1,
                        expires_at_height: 151,
                        request_digest: [17; 32].into(),
                    },
                    exec_epoch: 1,
                    roster_root: [10; 32].into(),
                    attempt: 0,
                    authorization_id: [21; 32].into(),
                    policy_version: 21,
                },
                signers: vec![1, 2, 3],
                pair_version_root: [31; 32].into(),
                session_id: 1,
                slot_id: 0,
                use_index: 1,
            };
            let e1_frame = crate::signer_worker::derivation_frame(&d).unwrap();
            let original = original.unwrap();
            let scope = "chain:handover|test";
            let (tpk, _) = generate_transport_keypair(&mut rng);
            let versions = BTreeMap::from([((1, 2), 1), ((1, 3), 1), ((2, 3), 1)]);
            let session = Session {
                chain: "handover",
                epoch: 1,
                sid: 1,
                use_index: 1,
                slot_id: 0,
                decision: e1_frame.binding_digest,
                request: e1_frame.request_digest,
                signers: &d.signers,
                master: &original[&1].mpk,
                scope,
                identity: "x",
                ct: None,
                tpk: &tpk,
                versions: &versions,
            };
            let (delta, _) =
                run_quorum_distributed_sample_g(&original, &d.signers, 1, 0, scope, "x", &mut rng)
                    .unwrap();
            let input = session.share_input().unwrap();
            let loaded_e1 = v.load_cached_vetkd_share(1, &original[&1].mpk).unwrap();
            v.record_authorized(e1_frame).await.unwrap();
            v.open_reserved_slot(&loaded_e1, &e1_frame).await.unwrap();
            let mut contributions = vec![];
            let mut keys = BTreeMap::new();
            let mut anchors = BTreeMap::new();
            for &id in &d.signers {
                let key = crate::mldsa_scheme::MlDsa65PrivateKey::from_seed_bytes(if id == 1 {
                    *v.data.auth_sk_seed
                } else {
                    [id as u8; 32]
                });
                keys.insert(id, *key.raw_pk_bytes());
                let share = if id == 1 { &loaded_e1 } else { &original[&id] };
                anchors.insert(
                    id,
                    ByteArray::new(share.public_anchor.anchor_commitment(1, id).unwrap()),
                );
                contributions.push(
                    session
                        .contribute(share, &delta, key.raw_sk_bytes())
                        .unwrap(),
                );
            }
            let aggregate = session.aggregate(&contributions, &keys, &anchors).unwrap();
            let e1_binding = VetKdDerivedBinding {
                decision: e1_frame.binding_digest.into(),
                epoch: 1,
                session_id: 1,
                slot_id: 0,
                delta_z_digest: compute_vetkd_delta_z_digest(&delta).into(),
                transcript_digest: [68; 32].into(),
                output_digest: contributions[0].claim().unwrap().output_digest,
                retain_through: 150,
                path: Some(contributions[0].delivery_path().unwrap()),
                public_tpk_verified: false,
            };
            v.save_dispute_input(
                &e1_frame,
                &DisputeInput {
                    decision: d.clone(),
                    input: input.clone(),
                    mpk_digest: session.master.mpk_digest,
                    versions: versions.clone(),
                    delta: ByteBuf::from(delta.to_vec()),
                    ciphertext: None,
                },
            )
            .await
            .unwrap();
            v.record_frame_binding(&e1_frame, &e1_binding)
                .await
                .unwrap();

            // `Opt-1`: Public deterministic `tpk` delivery (`public_tpk_verified: true`) writes
            // ZERO `DisputeInput` blob and must pass `rotate_scoped_masters_batch` with zero archival!
            let k1 = e1_reps[1].0;
            let pub_frame = ConsumedNonceFrame {
                kind: NonceTombstoneKind::VetKdSession,
                key_slot: ThresholdKeySlot::VetKd,
                epoch: 1,
                primary_id: 2,
                sub_slot: 1,
                bitmap: 0,
                key_id: k1,
                request_digest: [0x33; 32],
                binding_digest: [0x44; 32],
            };
            let loaded_k1_e1 = v.load_cached_vetkd_share(1, &e1_reps[1].1.mpk).unwrap();
            v.record_authorized(pub_frame).await.unwrap();
            v.open_reserved_slot(&loaded_k1_e1, &pub_frame).await.unwrap();
            v.record_frame_binding(
                &pub_frame,
                &VetKdDerivedBinding {
                    decision: pub_frame.binding_digest.into(),
                    epoch: 1,
                    session_id: 2,
                    slot_id: 0,
                    delta_z_digest: [0x45; 32].into(),
                    transcript_digest: [0x46; 32].into(),
                    output_digest: [0x47; 32].into(),
                    retain_through: 105,
                    path: None,
                    public_tpk_verified: true,
                },
            )
            .await
            .unwrap();
            assert!(v.read_dispute_blob(DISPUTE_INPUT, &pub_frame).await.is_err());

            // Incomplete handover (only 2 of 3 live masters) MUST fail atomically without mutating epoch!
            let partial: Vec<([u8; 32], [u8; 32], &ReplicaVetKdShare)> = e2_reps[..2]
                .iter()
                .map(|(kid, rep)| (*kid, rep.public_anchor.anchor_commitment(2, 1).unwrap(), rep))
                .collect();
            assert!(v
                .rotate_scoped_masters_batch(
                    2,
                    [0x77; 32],
                    new_seeds.clone(),
                    new_kem_ek,
                    new_kem_dk.clone(),
                    &rho,
                    &partial,
                    b"pass",
                )
                .await
                .unwrap_err()
                .contains("INCOMPLETE_SCOPED_BATCH_HANDOVER"));
            assert_eq!(v.data.epoch, 1);

            // Complete batch handover across ALL 3 live masters atomically!
            let full: Vec<([u8; 32], [u8; 32], &ReplicaVetKdShare)> = e2_reps
                .iter()
                .map(|(kid, rep)| (*kid, rep.public_anchor.anchor_commitment(2, 1).unwrap(), rep))
                .collect();
            if let Some(genesis) = worker_genesis {
                use crate::worker_rpc::{read_frame, write_frame, Job, Reply};
                let dir = std::env::temp_dir().join(format!(
                    "qtn-worker-maintenance-{}-{}",
                    std::process::id(),
                    case as u8
                ));
                let masters = dir.join("masters");
                std::fs::create_dir_all(&masters).unwrap();
                let mut next = v.data.clone();
                next.epoch = 2;
                next.share_salt = [0x77; 32].into();
                next.kem_ek = new_kem_ek.to_vec().into();
                next.kem_dk = new_kem_dk.to_vec().into();
                next.pairwise_seeds = new_seeds
                    .iter()
                    .map(|(&id, seed)| (id, (*seed).into()))
                    .collect();
                for (id, share) in &e2_reps {
                    let mut candidate = next.clone();
                    candidate.vetkd_mp12_payload = Some(
                        try_replica_vetkd_share_to_vault_bytes(share)
                            .unwrap()
                            .to_vec()
                            .into(),
                    );
                    let path = masters.join(format!("epoch-2-{}.vault", hex::encode(id)));
                    std::fs::write(path, encrypt_vault_bytes(&candidate, b"pass", 50).unwrap()).unwrap();
                }
                let network = maintenance_tests::certified_worker(
                    ctx.child("validator"),
                    genesis,
                    &next,
                    records,
                    &dir,
                )
                .await;
                let orphan = (1, [0xAA; 32], 31);
                if case == HandoverCase::WorkerOrphan {
                    v.write_slot_chunk_blob(orphan.0, orphan.2, &orphan.1, vec![1])
                        .await
                        .unwrap();
                    FAIL_CHUNK_REMOVAL.with(|flag| flag.set(true));
                    v.unlink_slot_chunks(vec![orphan]).await;
                    assert!(v.has_pending_slot_chunk_cleanup());
                } else {
                    FAIL_DISPUTE_INPUT_REMOVAL.with(|flag| flag.set(true));
                }
                let mut request = Vec::new();
                write_frame(&mut request, &Job::ReconcileRotation).unwrap();
                let mut output = Vec::new();
                network
                    .worker
                    .serve(&mut v, b"pass", request.as_slice(), &mut output)
                    .await
                    .unwrap();
                let reply: Reply =
                    cbor2::from_slice(&read_frame(&mut output.as_slice()).unwrap().unwrap()).unwrap();
                assert_eq!(
                    v.data.epoch,
                    2,
                    "worker refusal: {:?}",
                    match &reply {
                        Reply::Refused { reason } => Some(reason),
                        _ => None,
                    }
                );
                assert_eq!(v.installed_master_ids().unwrap().len(), 3);
                assert!(masters.read_dir().unwrap().next().is_none());
                assert!(v.read_dispute_blob(DISPUTE_PROOF, &e1_frame).await.is_ok());
                if case == HandoverCase::WorkerDispute {
                    assert!(
                        matches!(reply, Reply::Refused { reason } if reason.contains("dispute cleanup"))
                    );
                    assert!(v.has_pending_dispute_unlinks());
                    assert!(!v.has_pending_slot_chunk_cleanup());
                    assert!(v.read_dispute_blob(DISPUTE_INPUT, &e1_frame).await.is_ok());
                    FAIL_DISPUTE_INPUT_REMOVAL.with(|flag| flag.set(false));
                } else {
                    assert!(matches!(reply, Reply::Status { node: 1, .. }));
                    assert!(v.has_pending_slot_chunk_cleanup());
                    // A second holder state has staged the extension 3 -> 4 that L1 already finalized.
                    let mut pool = IsolatedSignerVault::create_with_rounds(
                        ctx.child("pool"),
                        "refill-worker",
                        next,
                        b"pass",
                        50,
                    )
                    .await
                    .unwrap();
                    let (id, full) = &e2_reps[0];
                    let mut initial = full.clone();
                    initial.perturbation_pool.remove(&3);
                    initial.public_anchor.perturb_commitments.remove(&3);
                    initial.public_anchor.pool_v_off_packed.remove(&3);
                    let base = initial.public_anchor.anchor_commitment(2, 1).unwrap();
                    let target = full.public_anchor.anchor_commitment(2, 1).unwrap();
                    pool.import_vetkd_master(id, &rho, &base, &initial)
                        .await
                        .unwrap();
                    pool.stage_imported_master_slots(
                        id,
                        &rho,
                        3,
                        4,
                        &target,
                        network.pool_outputs[id],
                        full,
                    )
                    .await
                    .unwrap();
                    pool.write_slot_chunk_blob(orphan.0, orphan.2, &orphan.1, vec![2])
                        .await
                        .unwrap();
                    pool.unlink_slot_chunks(vec![orphan]).await;
                    network
                        .worker
                        .reconcile_pool(&mut pool, b"pass")
                        .await
                        .unwrap();
                    assert_eq!(pool.imported_commitment(id).unwrap(), target);
                    assert!(pool.has_scoped_slot(2, 3, id) && pool.staged_master_ids().unwrap().is_empty());
                    assert!(pool.has_pending_slot_chunk_cleanup());
                    // An unreadable staged index prevents proving that a blob is orphaned.
                    let damaged = address(STAGED_MASTER_INDEX, 2, 0, id);
                    pool.vetkd_slots.as_mut().unwrap().put(damaged.clone(), vec![0]);
                    pool.sync_scoped().await.unwrap();
                    let error = network.worker.reconcile_pool(&mut pool, b"pass").await.unwrap_err();
                    assert!(error.contains("invalid vetKD slot index header"), "{error}");
                    assert!(pool.has_pending_slot_chunk_cleanup());
                    pool.vetkd_slots.as_mut().unwrap().remove(&damaged);
                    pool.sync_scoped().await.unwrap();
                    FAIL_CHUNK_REMOVAL.with(|flag| flag.set(false));
                    network
                        .worker
                        .reconcile_pool(&mut pool, b"pass")
                        .await
                        .unwrap();
                    assert!(!pool.has_pending_slot_chunk_cleanup());
                    assert!(pool.has_scoped_slot(2, 3, id));
                }
                output.clear();
                network
                    .worker
                    .serve(&mut v, b"pass", request.as_slice(), &mut output)
                    .await
                    .unwrap();
                let retry: Reply =
                    cbor2::from_slice(&read_frame(&mut output.as_slice()).unwrap().unwrap()).unwrap();
                assert!(matches!(retry, Reply::Status { node: 1, .. }));
                assert!(!v.has_pending_slot_chunk_cleanup() && !v.has_pending_dispute_unlinks());
                assert!(v.read_dispute_blob(DISPUTE_INPUT, &e1_frame).await.is_err());
                assert!(v.read_dispute_blob(DISPUTE_PROOF, &e1_frame).await.is_ok());
                std::fs::remove_dir_all(dir).unwrap();
                return;
            }
            if case == HandoverCase::SyncFailure {
                let faults = ctx.storage_fault_config();
                BEFORE_UNLINK_MARKER_SYNC.with(|hook| {
                    hook.replace(Some(Box::new(move || {
                        *faults.write() = commonware_runtime::deterministic::FaultConfig::default()
                            .sync(commonware_utils::probability!(1.0));
                    })));
                });
            }
            let handover_started = std::time::Instant::now();
            let result = v
                .rotate_scoped_masters_batch(
                    2, [0x77; 32], new_seeds, new_kem_ek, new_kem_dk, &rho, &full, b"pass",
                )
                .await;
            if case == HandoverCase::SyncFailure {
                assert!(result
                    .unwrap_err()
                    .contains("ROTATION_COMMITTED_VAULT_REOPEN_REQUIRED"));
                assert_eq!(v.data.epoch, 2);
                assert!(v.is_poisoned());
                *ctx.storage_fault_config().write() = deterministic::FaultConfig::default();
                drop(v);
                let reopened = IsolatedSignerVault::open_with_rounds(
                    ctx.child("reopen_after_sync"),
                    "handover",
                    b"pass",
                    50,
                )
                .await
                .unwrap();
                assert_eq!(reopened.data.epoch, 2);
                assert!(!reopened.is_poisoned() && !reopened.has_pending_dispute_unlinks());
                assert!(reopened
                    .read_dispute_blob(DISPUTE_PROOF, &e1_frame)
                    .await
                    .is_ok());
                return;
            }
            result.unwrap();
            let handover_ns = handover_started.elapsed().as_nanos();
            assert_eq!(v.data.epoch, 2);

            // Prior-epoch chunk blobs & headers are erased; only the 3 epoch-2 chunk blobs remain!
            let blobs = v.storage_ctx.scan(&v.slot_blob_partition).await.unwrap();
            assert_eq!(
                blobs
                    .iter()
                    .filter(|b| parse_slot_chunk_blob_name(b).is_some())
                    .count(),
                3,
                "epoch-1 chunks must be unlinked"
            );
            assert!(!v.has_scoped_slot(1, 0, &k0));
            assert!(v.has_scoped_slot(2, 0, &k0));

            // Strict cross-epoch forward secrecy: only the public `DISPUTE_PROOF` survives
            // `kem_dk` rotation (`DISPUTE_INPUT` unlinked post-commit, public-tpk skipped)!
            assert!(v.read_dispute_blob(DISPUTE_PROOF, &e1_frame).await.is_ok());
            assert!(v.read_dispute_blob(DISPUTE_INPUT, &e1_frame).await.is_err());
            assert!(v.read_dispute_blob(DISPUTE_PROOF, &pub_frame).await.is_err());
            assert!(v.read_dispute_blob(DISPUTE_INPUT, &pub_frame).await.is_err());
            assert_eq!(
                v.load_retained_dispute_request(&d).await.unwrap(),
                (input.clone(), ByteBuf::from(delta.to_vec()))
            );

            // `[P2-1]` verification: `checkpoint_accounting` with unimported legacy `K_0` (`used > 0`)
            // must NOT pollute `U64(0, 2)` watermark on an `imported_mode` vault!
            let mut foreign_k0_acc = qtn_core::threshold::Accounting::genesis([0xFE; 32]);
            foreign_k0_acc.master.used = 987;
            v.checkpoint_accounting(100, [100; 32], &foreign_k0_acc, [99; 32])
                .await
                .unwrap();
            assert_eq!(v.verified_checkpoint().unwrap().unwrap().2, 0);

            // Epoch-1 dispute retention BINDING MUST survive kem_dk rotation & block premature retirement!
            assert_eq!(v.frame_binding(&e1_frame).unwrap(), Some(e1_binding.clone()));
            assert_eq!(
                v.retire_imported_vetkd_master(&k0, 150).await.unwrap_err(),
                "VETKD_DISPUTE_RETENTION"
            );

            // Cold restart verifies epoch-2 persistence, all 3 masters usable, and epoch-1 binding readable!
            drop(v);
            let mut v = IsolatedSignerVault::open_with_rounds(
                ctx.child("reader"),
                "handover",
                b"pass",
                50,
            )
            .await
            .unwrap();
            assert_eq!(v.data.epoch, 2);
            assert_eq!(v.frame_binding(&e1_frame).unwrap(), Some(e1_binding));
            assert!(
                v.read_dispute_blob(DISPUTE_PROOF, &e1_frame).await.is_ok(),
                "public DISPUTE_PROOF must be archived during handover before old secrets are erased"
            );
            assert!(
                v.read_dispute_blob(DISPUTE_INPUT, &e1_frame).await.is_err(),
                "DISPUTE_INPUT must be unlinked after epoch cutover commits"
            );
            contributions[0] = v
                .prove_disputed_derivation_post_delivery(
                    &d,
                    &input,
                    session.master,
                    &versions,
                    &delta,
                )
                .await
                .unwrap();
            assert!(!contributions[0].proof.is_empty());

            // `[P1-5]` & `[P1-6]` verification: online intra-epoch slot replenishment (`4 -> 8` slots)
            // on the SAME `k1` trapdoor, rejecting incomplete slot deltas, preserving `PRIOR_HEADER`
            // for pre-replenishment in-flight sessions, and extracting cleanly on newly appended slot 7!
            let old_k1_anchor = e2_reps[1]
                .1
                .public_anchor
                .anchor_commitment(2, 1)
                .unwrap();
            let mut e2_k1_committee = e2_k1_all.take().unwrap();
            qtn_core::pq_vetkd::replenish_vetkd_perturbation_pool_dev(
                &mut e2_k1_committee,
                4,
                &mut rng,
            )
            .unwrap();
            let mut replenished_k1 = (*v.load_cached_vetkd_share(2, &e2_reps[1].1.mpk).unwrap()).clone();
            v.restore_imported_public_slots(2, &k1, &mut replenished_k1)
                .await
                .unwrap();
            for sid in 4..8u64 {
                let sl = e2_k1_committee[&1].perturbation_pool[&sid].clone();
                replenished_k1
                    .public_anchor
                    .perturb_commitments
                    .insert(sid, e2_k1_committee[&1].public_anchor.perturb_commitments[&sid]);
                replenished_k1
                    .public_anchor
                    .pool_v_off_packed
                    .insert(sid, e2_k1_committee[&1].public_anchor.pool_v_off_packed[&sid].clone());
                replenished_k1.perturbation_pool.insert(sid, sl);
            }
            let new_k1_anchor = replenished_k1
                .public_anchor
                .anchor_commitment(2, 1)
                .unwrap();
            // `[P1-6]` negative test: omitting a private slot opening for an anchored new slot MUST fail!
            let mut missing_slot_k1 = replenished_k1.clone();
            missing_slot_k1.perturbation_pool.remove(&5);
            assert_eq!(
                v.append_imported_master_slots(&k1, &rho, &new_k1_anchor, &missing_slot_k1)
                    .await
                    .unwrap_err(),
                "INCOMPLETE_VETKD_SLOT_REPLENISHMENT_DELTA"
            );

            v.append_imported_master_slots(&k1, &rho, &new_k1_anchor, &replenished_k1)
                .await
                .unwrap();
            assert!(v.has_scoped_slot(2, 7, &k1));

            // `[P1-5]`: Pre-replenishment in-flight order bound to `old_k1_anchor` at `slot_id = 1`
            // still loads `PRIOR_HEADER` and opens its 4-slot Merkle anchor cleanly!
            let prior_k1 = v
                .load_cached_vetkd_share_for_anchor(2, &e2_reps[1].1.mpk, Some(&old_k1_anchor))
                .unwrap();
            let f_inflight = ConsumedNonceFrame {
                kind: NonceTombstoneKind::VetKdSession,
                key_slot: ThresholdKeySlot::VetKd,
                epoch: 2,
                primary_id: 76,
                sub_slot: 2,
                bitmap: 1,
                key_id: k1,
                request_digest: [0x86; 32],
                binding_digest: [0x87; 32],
            };
            v.record_authorized(f_inflight).await.unwrap();
            v.open_reserved_slot(&prior_k1, &f_inflight).await.unwrap();
            prior_k1
                .open_anchor_slot(1)
                .unwrap()
                .verify_against_commitment(2, 1, &old_k1_anchor, 1)
                .unwrap();

            // `[P1-6]`: Real threshold derivation & client decryption on replenished `slot_id = 7` of `k1`!
            let loaded_repl_k1 = v.load_cached_vetkd_share(2, &e2_reps[1].1.mpk).unwrap();
            let f_repl = ConsumedNonceFrame {
                kind: NonceTombstoneKind::VetKdSession,
                key_slot: ThresholdKeySlot::VetKd,
                epoch: 2,
                primary_id: 77,
                sub_slot: 3,
                bitmap: 7,
                key_id: k1,
                request_digest: [0x88; 32],
                binding_digest: [0x89; 32],
            };
            v.record_authorized(f_repl).await.unwrap();
            v.open_reserved_slot(&loaded_repl_k1, &f_repl).await.unwrap();
            let (tpk_repl, tsk_repl) = generate_transport_keypair(&mut rng);
            let ct_repl = qtn_core::pq_vetkd::vetkd_ibe_encrypt(
                &e2_reps[1].1.mpk,
                "chain:handover|repl",
                "slot7",
                b"replenished-k1-slot7-secret",
                &mut rng,
            );
            let repl_signers = [1u32, 2, 3];
            let (delta_repl, _) = run_quorum_distributed_sample_g(
                &e2_k1_committee,
                &repl_signers,
                77,
                7,
                "chain:handover|repl",
                "slot7",
                &mut rng,
            )
            .unwrap();
            let repl_versions: BTreeMap<(u32, u32), u64> = [(1, 2), (1, 3), (2, 3)]
                .into_iter()
                .map(|p| (p, 1u64))
                .collect();
            let repl_session = Session {
                chain: "handover",
                epoch: 2,
                sid: 77,
                use_index: 1,
                slot_id: 7,
                decision: [0x89; 32],
                request: [0x88; 32],
                signers: &repl_signers,
                master: &e2_reps[1].1.mpk,
                scope: "chain:handover|repl",
                identity: "slot7",
                ct: Some(&ct_repl),
                tpk: &tpk_repl,
                versions: &repl_versions,
            };
            let mut repl_keys = BTreeMap::new();
            let mut repl_anchors = BTreeMap::new();
            let mut repl_contribs = Vec::new();
            for &nid in &repl_signers {
                let sk_n = if nid == 1 {
                    crate::mldsa_scheme::MlDsa65PrivateKey::from_seed_bytes(*v.data.auth_sk_seed)
                } else {
                    crate::mldsa_scheme::MlDsa65PrivateKey::from_seed_bytes([nid as u8; 32])
                };
                repl_keys.insert(nid, *sk_n.raw_pk_bytes());
                let rep_ref: &ReplicaVetKdShare = if nid == 1 {
                    &loaded_repl_k1
                } else {
                    &e2_k1_committee[&nid]
                };
                repl_anchors.insert(
                    nid,
                    ByteArray::new(
                        e2_k1_committee[&nid]
                            .public_anchor
                            .anchor_commitment(2, nid)
                            .unwrap(),
                    ),
                );
                repl_contribs.push(
                    repl_session
                        .contribute(rep_ref, &delta_repl, sk_n.raw_sk_bytes())
                        .unwrap(),
                );
            }
            let repl_agg = repl_session
                .aggregate(&repl_contribs, &repl_keys, &repl_anchors)
                .unwrap();
            assert_eq!(
                qtn_core::pq_vetkd::client_decrypt_with_vetkd_share(
                    &e2_reps[1].1.mpk,
                    &tsk_repl,
                    &ct_repl,
                    &repl_agg,
                )
                .unwrap(),
                b"replenished-k1-slot7-secret"
            );
            eprintln!("vault_handover,3,4,1,{handover_ns},{}", contributions[0].proof.len());
            assert_eq!(
                session.aggregate(&contributions, &keys, &anchors).unwrap(),
                aggregate
            );
            let mut wrong_input = input.clone();
            wrong_input.identity.push('!');
            assert!(v
                .prove_disputed_derivation_post_delivery(
                    &d,
                    &wrong_input,
                    session.master,
                    &versions,
                    &delta
                )
                .await
                .is_err());
            for (i, (kid, rep2)) in e2_reps.iter().enumerate() {
                let loaded = v.load_cached_vetkd_share(2, &rep2.mpk).unwrap();
                // Per-master lifetime use index (`sub_slot`) never resets across epochs,
                // while epoch-local `bitmap` (slot_id) resets cleanly to 0 in epoch 2.
                if i == 0 {
                    let reused_use = ConsumedNonceFrame {
                        kind: NonceTombstoneKind::VetKdSession,
                        key_slot: ThresholdKeySlot::VetKd,
                        epoch: 2,
                        primary_id: 99,
                        sub_slot: 1,
                        bitmap: 0,
                        key_id: *kid,
                        request_digest: [0xEE; 32],
                        binding_digest: [0xEF; 32],
                    };
                    assert!(v.record_authorized(reused_use).await.is_err());
                }
                let f2 = ConsumedNonceFrame {
                    kind: NonceTombstoneKind::VetKdSession,
                    key_slot: ThresholdKeySlot::VetKd,
                    epoch: 2,
                    primary_id: 10 + i as u64,
                    sub_slot: if i == 1 { 4 } else { 2 },
                    bitmap: 0,
                    key_id: *kid,
                    request_digest: [0x60 + i as u8; 32],
                    binding_digest: [0x70 + i as u8; 32],
                };
                v.record_authorized(f2).await.unwrap();
                v.open_reserved_slot(&loaded, &f2).await.unwrap();
            }

            // Once height > 150, `expire_imported_slots` reclaims the epoch-1 dispute binding!
            v.checkpoint(151, [151; 32], 0, [99; 32]).await.unwrap();
            assert_eq!(v.frame_binding(&e1_frame).unwrap(), None);
            v.retire_imported_vetkd_master(&k0, 151).await.unwrap();

            // Simulate an orphaned VSK1 chunk blob (e.g. from a mid-import or mid-rotation crash)
            // plus a stale prior-epoch HEADER; cold reopen MUST self-heal both automatically!
            v.write_slot_chunk_blob(1, 7, &[0xAB; 32], vec![0xDE, 0xAD, 0xBE, 0xEF])
                .await
                .unwrap();
            v.vetkd_slots
                .as_mut()
                .unwrap()
                .put(address(HEADER, 1, 0, &[0xAB; 32]), vec![0u8; 40]);
            v.sync_scoped().await.unwrap();
            drop(v);
            let mut v = IsolatedSignerVault::open_with_rounds(
                ctx.child("self_heal"),
                "handover",
                b"pass",
                50,
            )
            .await
            .unwrap();
            let healed_blobs = v
                .storage_ctx
                .scan(&v.slot_blob_partition)
                .await
                .unwrap();
            assert_eq!(
                healed_blobs.len(),
                3,
                "open must self-heal orphaned chunk blobs (only k1 chunk 0+1 & k2 chunk 0 remain)"
            );
            assert!(v
                .scoped_store()
                .unwrap()
                .get(&address(HEADER, 1, 0, &[0xAB; 32]))
                .is_none());

            // `erase_superseded` must also erase scoped headers & chunk blobs for the current epoch.
            v.erase_superseded(b"pass").await.unwrap();
            assert_eq!(
                v.storage_ctx
                    .scan(&v.slot_blob_partition)
                    .await
                    .unwrap()
                    .len(),
                0,
                "erase_superseded must unlink all scoped chunk blobs for the erased epoch"
            );
        });
    }

    #[test]
    fn staged_master_replenishment_compacts_expired_slots_and_preserves_inflight_identity() {
        use qtn_core::account_id::AccountId;
        use qtn_core::committee::{CommitteeEpochState, L2SignerRegistration};
        use qtn_core::threshold::Id;

        let mut rng = rand_chacha::ChaCha20Rng::seed_from_u64(611);
        let books = setup_pairwise_prf_network(3, &mut rng);
        let data = SignerVaultData::generate_fresh_vetkd(
            1,
            1,
            Zeroizing::new(vec![]),
            books[&1].peer_seeds.clone(),
        );
        let rho = [0x61; 32];
        let (mpk, mut committee) =
            run_pq_vetkd_dkg_with_rho(1, 2, &[1, 2, 3], 4, &books, rho, &mut rng).unwrap();
        let k1 = mpk.master_key_id().unwrap();
        let rep1 = committee[&1].clone();
        let old_anchor = rep1.public_anchor.anchor_commitment(1, 1).unwrap();

        deterministic::Runner::seeded(612).start(|ctx| async move {
            let mut v = IsolatedSignerVault::create_with_rounds(
                ctx.child("writer"),
                "staged_repl",
                data,
                b"pass",
                50,
            )
            .await
            .unwrap();
            v.import_vetkd_master(&k1, &rho, &old_anchor, &rep1)
                .await
                .unwrap();

            let auth_pk =
                *crate::mldsa_scheme::MlDsa65PrivateKey::from_seed_bytes(*v.data.auth_sk_seed)
                    .raw_pk_bytes();
            let acct = AccountId::from_u128(1 << 80);
            let member = L2SignerRegistration {
                account: acct,
                auth_pk: ByteArray::new(auth_pk),
                kem_ek: v.data.kem_ek.clone(),
                endpoint_hint: "127.0.0.1:0".into(),
                registered_height: 1,
                active: true,
                key_lock_until_height: 0,
            };
            let make_state = |anchor: [u8; 32]| CommitteeEpochState {
                transport_keys: BTreeMap::new(),
                key_slot: ThresholdKeySlot::VetKd,
                epoch: 1,
                threshold: 2,
                public_key_bytes: ByteBuf::from(cbor2::to_canonical_vec(&mpk).unwrap()),
                members: BTreeMap::from([(1, acct)]),
                share_commitments: BTreeMap::from([(1, ByteArray::new(anchor))]),
                pending_reshare: None,
                pairwise_seed_commitments: BTreeMap::new(),
                pair_versions: BTreeMap::new(),
                active_signing_disputes: BTreeMap::new(),
            };

            // 1. Consume and expire `slot 0` (`retain_through = 10`, `checkpoint` at height 11),
            //    leaving `slots 1..4` live while `slot 0` is pruned from `SLOT_INDEX` (`P1-4`).
            let f0 = ConsumedNonceFrame {
                kind: NonceTombstoneKind::VetKdSession,
                key_slot: ThresholdKeySlot::VetKd,
                epoch: 1,
                primary_id: 1,
                sub_slot: 1,
                bitmap: 0,
                key_id: k1,
                request_digest: [0x11; 32],
                binding_digest: [0x12; 32],
            };
            let loaded0 = v.load_cached_vetkd_share(1, &mpk).unwrap();
            v.record_authorized(f0).await.unwrap();
            v.open_reserved_slot(&loaded0, &f0).await.unwrap();
            v.record_frame_binding(
                &f0,
                &VetKdDerivedBinding {
                    decision: f0.binding_digest.into(),
                    epoch: 1,
                    session_id: 1,
                    slot_id: 0,
                    delta_z_digest: [0x13; 32].into(),
                    transcript_digest: [0x14; 32].into(),
                    output_digest: [0x15; 32].into(),
                    retain_through: 10,
                    path: None,
                    public_tpk_verified: true,
                },
            )
            .await
            .unwrap();
            let (scope_old, _) = v
                .local_identity("staged-chain", Id::new(k1), &make_state(old_anchor), &member)
                .unwrap();
            v.checkpoint_master(11, [11; 32], 1, 1, scope_old, k1.into())
                .await
                .unwrap();
            assert!(!v.has_scoped_slot(1, 0, &k1), "expired slot 0 must be reclaimed");
            assert!(v.has_scoped_slot(1, 1, &k1));

            // 2. Compact expired `slot 0` out of the anchor window before replenishing slots `4, 5`
            //    (`P1-4`: avoids `UNRESTORED_VETKD_SLOT_PUBLIC_VOFF` while preserving live slots `1..4`).
            for share in committee.values_mut() {
                share.public_anchor.perturb_commitments.remove(&0);
                share.public_anchor.pool_v_off_packed.remove(&0);
                share.perturbation_pool.remove(&0);
            }
            let added =
                qtn_core::pq_vetkd::replenish_vetkd_perturbation_pool_dev(&mut committee, 2, &mut rng)
                    .unwrap();
            assert_eq!(added, vec![4, 5]);

            let mut candidate = (*v.load_cached_vetkd_share(1, &mpk).unwrap()).clone();
            v.restore_imported_public_slots(1, &k1, &mut candidate)
                .await
                .unwrap();
            candidate
                .public_anchor
                .perturb_commitments
                .retain(|&id, _| v.has_scoped_slot(1, id, &k1));
            candidate
                .public_anchor
                .pool_v_off_packed
                .retain(|&id, _| v.has_scoped_slot(1, id, &k1));
            candidate
                .perturbation_pool
                .retain(|&id, _| v.has_scoped_slot(1, id, &k1));
            for sid in [4u64, 5] {
                candidate
                    .public_anchor
                    .perturb_commitments
                    .insert(sid, committee[&1].public_anchor.perturb_commitments[&sid]);
                candidate
                    .public_anchor
                    .pool_v_off_packed
                    .insert(sid, committee[&1].public_anchor.pool_v_off_packed[&sid].clone());
                candidate
                    .perturbation_pool
                    .insert(sid, committee[&1].perturbation_pool[&sid].clone());
            }
            let new_anchor = candidate.public_anchor.anchor_commitment(1, 1).unwrap();

            // 3. Stage replenishment (`P1-3`): live `HEADER` MUST remain `old_anchor` across a cold
            //    restart before L1 finalizes `ReplenishVetKdMasterPool`!
            v.stage_imported_master_slots(&k1, &rho, 4, 6, &new_anchor, [0x99; 32], &candidate)
                .await
                .unwrap();
            assert_eq!(v.imported_commitment(&k1).unwrap(), old_anchor);
            assert_eq!(
                v.staged_master_pool_info(1, &k1).unwrap().unwrap().new_anchor,
                new_anchor
            );
            drop(v);
            let mut v = IsolatedSignerVault::open_with_rounds(
                ctx.child("reopen_staged"),
                "staged_repl",
                b"pass",
                50,
            )
            .await
            .unwrap();
            assert_eq!(v.imported_commitment(&k1).unwrap(), old_anchor);
            assert_eq!(
                v.staged_master_pool_info(1, &k1).unwrap().unwrap().new_anchor,
                new_anchor
            );
            // Both `old_anchor` (live HEADER) and `new_anchor` (staged candidate) pass identity checks.
            v.local_identity("staged-chain", Id::new(k1), &make_state(old_anchor), &member)
                .unwrap();
            v.local_identity("staged-chain", Id::new(k1), &make_state(new_anchor), &member)
                .unwrap();

            // `P1-1`: Observing `old_anchor` still on L1 after restart MUST NOT delete the pending
            // staged candidate (retrying replenishment or serving orders before finality calls this).
            assert!(!v
                .accept_staged_master_pool(1, &k1, &old_anchor)
                .await
                .unwrap());
            assert_eq!(
                v.staged_master_pool_info(1, &k1).unwrap().unwrap().new_anchor,
                new_anchor
            );
            assert_eq!(v.imported_commitment(&k1).unwrap(), old_anchor);

            // `P2-4`: Verify `accept_staged_master_pool(1, &k1, &old_anchor)` takes the zero-decrypt
            // 32-byte prefix fast path without opening the staged ciphertext body: corrupt the
            // ciphertext byte after the 112-byte metadata header in memory and confirm calling with
            // `old_anchor` still returns `Ok(false)` (leaving the staged entry untouched), whereas
            // calling with `new_anchor` actually decrypts and rejects the corrupted ciphertext!
            {
                let sk = address(STAGED_MASTER_HEADER, 1, 0, &k1);
                let orig = v.scoped_store().unwrap().get(&sk).unwrap().clone();
                let mut mutated = orig.clone();
                mutated[120] ^= 0xFF;
                v.vetkd_slots.as_mut().unwrap().put(sk.clone(), mutated);
                assert!(!v
                    .accept_staged_master_pool(1, &k1, &old_anchor)
                    .await
                    .unwrap());
                assert!(v.scoped_store().unwrap().get(&sk).is_some());
                assert!(v
                    .accept_staged_master_pool(1, &k1, &new_anchor)
                    .await
                    .is_err());
                for offset in [32, 64, 103, 111] {
                    let mut changed = orig.clone();
                    changed[offset] ^= 1;
                    v.vetkd_slots.as_mut().unwrap().put(sk.clone(), changed);
                    assert!(v.staged_master_pool_info(1, &k1).is_err());
                    assert_eq!(v.imported_commitment(&k1).unwrap(), old_anchor);
                }
                v.vetkd_slots.as_mut().unwrap().put(sk, orig);
            }

            // 4. Promote staged pool after L1 finalization (`P1-3`), then verify that a
            //    pre-replenishment order on `slot 1` that has NOT yet started `SampleG` (`P1-2`)
            //    STILL passes `local_identity` under `old_anchor` AND opens its `PRIOR_HEADER` slot!
            assert!(v.accept_staged_master_pool(1, &k1, &new_anchor).await.unwrap());
            assert!(v.staged_master_pool_info(1, &k1).unwrap().is_none());
            assert_eq!(v.imported_commitment(&k1).unwrap(), new_anchor);

            v.local_identity("staged-chain", Id::new(k1), &make_state(old_anchor), &member)
                .unwrap();
            let prior_rep = v
                .load_cached_vetkd_share_for_anchor(1, &mpk, Some(&old_anchor))
                .unwrap();
            let f_pre = ConsumedNonceFrame {
                kind: NonceTombstoneKind::VetKdSession,
                key_slot: ThresholdKeySlot::VetKd,
                epoch: 1,
                primary_id: 2,
                sub_slot: 2,
                bitmap: 1,
                key_id: k1,
                request_digest: [0x21; 32],
                binding_digest: [0x22; 32],
            };
            v.record_authorized(f_pre).await.unwrap();
            v.open_reserved_slot(&prior_rep, &f_pre).await.unwrap();
            prior_rep
                .open_anchor_slot(1)
                .unwrap()
                .verify_against_commitment(1, 1, &old_anchor, 1)
                .unwrap();

            // Post-replenishment order on `slot 5` passes `local_identity` under `new_anchor` and opens!
            v.local_identity("staged-chain", Id::new(k1), &make_state(new_anchor), &member)
                .unwrap();
            let new_rep = v
                .load_cached_vetkd_share_for_anchor(1, &mpk, Some(&new_anchor))
                .unwrap();
            let f_post = ConsumedNonceFrame {
                kind: NonceTombstoneKind::VetKdSession,
                key_slot: ThresholdKeySlot::VetKd,
                epoch: 1,
                primary_id: 3,
                sub_slot: 3,
                bitmap: 5,
                key_id: k1,
                request_digest: [0x31; 32],
                binding_digest: [0x32; 32],
            };
            v.record_authorized(f_post).await.unwrap();
            v.open_reserved_slot(&new_rep, &f_post).await.unwrap();
            new_rep
                .open_anchor_slot(5)
                .unwrap()
                .verify_against_commitment(1, 1, &new_anchor, 5)
                .unwrap();
        });
    }

    #[test]
    fn retired_legacy_k0_signer_serves_archived_dispute_proof_after_cold_restart() {
        exercise_retained_k0(false);
    }

    #[test]
    fn qvsp_app_witness_requires_reloaded_binding_and_preserves_response_window() {
        exercise_retained_k0(true);
    }

    fn exercise_retained_k0(app: bool) {
        use qtn_core::{
            pq_vetkd::{
                compute_vetkd_delta_z_digest, generate_transport_keypair, protocol::Session,
                run_pq_vetkd_dkg_with_rho, run_quorum_distributed_sample_g,
            },
            threshold::{AttemptContext, OrderContext, VetKdDecision},
        };

        let mut rng = rand_chacha::ChaCha20Rng::seed_from_u64(615);
        let books = setup_pairwise_prf_network(3, &mut rng);
        let rho = [0x65; 32];
        let (mpk, shares) =
            run_pq_vetkd_dkg_with_rho(1, 2, &[1, 2, 3], 2, &books, rho, &mut rng).unwrap();
        let k0 = mpk.master_key_id().unwrap();
        let payload = try_replica_vetkd_share_to_vault_bytes(&shares[&1]).unwrap();
        let data = SignerVaultData::generate_fresh_vetkd(
            1,
            1,
            payload,
            books[&1].peer_seeds.clone(),
        );

        deterministic::Runner::seeded(616).start(|ctx| async move {
            let mut v = IsolatedSignerVault::create_with_rounds(
                ctx.child("k0_writer"),
                "retired_k0",
                data,
                b"pass",
                50,
            )
            .await
            .unwrap();
            assert!(!v.imported_mode());

            let d = VetKdDecision {
                attempt: AttemptContext {
                    order: OrderContext {
                        version: 21,
                        chain_id: "k0-chain".into(),
                        key_slot: ThresholdKeySlot::VetKd,
                        key_id: k0.into(),
                        call_id: 9,
                        enqueued_height: 5,
                        expires_at_height: 120,
                        request_digest: [0x41; 32].into(),
                    },
                    exec_epoch: 1,
                    roster_root: [0x42; 32].into(),
                    attempt: 0,
                    authorization_id: [0x43; 32].into(),
                    policy_version: 21,
                },
                signers: vec![1, 2],
                pair_version_root: [0x44; 32].into(),
                session_id: 9,
                slot_id: 0,
                use_index: 1,
            };
            let frame = crate::signer_worker::derivation_frame(&d).unwrap();
            let app_scope = qtn_core::pq_vetkd::VetKdIdentityScope::AppStateGuarded {
                ns_owner: qtn_core::qvsp::NamespaceOwner::Account {
                    owner_account: qtn_core::account_id::AccountId::from_u128(1 << 64),
                },
                collection_slug: "docs".into(),
                expected_instance_id: 1,
                expected_policy_seq: 1,
            }
            .canonical_scope_for_chain("k0-chain");
            let scope = if app {
                app_scope.as_str()
            } else {
                "chain:k0-chain|acct"
            };
            let (tpk, _) = generate_transport_keypair(&mut rng);
            let versions = BTreeMap::from([((1, 2), 1), ((1, 3), 1), ((2, 3), 1)]);
            let session = Session {
                chain: "k0-chain",
                epoch: 1,
                sid: 9,
                use_index: 1,
                slot_id: 0,
                decision: frame.binding_digest,
                request: frame.request_digest,
                signers: &d.signers,
                master: &mpk,
                scope,
                identity: "bob",
                ct: None,
                tpk: &tpk,
                versions: &versions,
            };
            let (delta, _) =
                run_quorum_distributed_sample_g(&shares, &d.signers, 9, 0, scope, "bob", &mut rng)
                    .unwrap();
            let input = session.share_input().unwrap();
            let loaded = v.load_cached_vetkd_share(1, &mpk).unwrap();
            v.record_authorized(frame).await.unwrap();
            v.open_reserved_slot(&loaded, &frame).await.unwrap();

            let mut contributions = Vec::new();
            let mut keys = BTreeMap::new();
            let mut anchors = BTreeMap::new();
            for &id in &d.signers {
                let key = crate::mldsa_scheme::MlDsa65PrivateKey::from_seed_bytes(if id == 1 {
                    *v.data.auth_sk_seed
                } else {
                    [id as u8; 32]
                });
                keys.insert(id, *key.raw_pk_bytes());
                let share = if id == 1 { &loaded } else { &shares[&id] };
                anchors.insert(
                    id,
                    ByteArray::new(share.public_anchor.anchor_commitment(1, id).unwrap()),
                );
                contributions.push(session.contribute(share, &delta, key.raw_sk_bytes()).unwrap());
            }
            let expected_agg = session.aggregate(&contributions, &keys, &anchors).unwrap();
            let binding = VetKdDerivedBinding {
                decision: frame.binding_digest.into(),
                epoch: 1,
                session_id: 9,
                slot_id: 0,
                delta_z_digest: compute_vetkd_delta_z_digest(&delta).into(),
                transcript_digest: [0x45; 32].into(),
                output_digest: contributions[0].claim().unwrap().output_digest,
                retain_through: if app {
                    120 + qtn_core::threshold_history::VETKD_DISPUTE_CHALLENGE_WINDOW_BLOCKS
                        + qtn_core::threshold_history::VETKD_DISPUTE_RESPONSE_WINDOW_BLOCKS
                } else {
                    120
                },
                path: Some(contributions[0].delivery_path().unwrap()),
                public_tpk_verified: false,
            };
            v.save_dispute_input(
                &frame,
                &DisputeInput {
                    decision: d.clone(),
                    input: input.clone(),
                    mpk_digest: mpk.mpk_digest,
                    versions: versions.clone(),
                    delta: ByteBuf::from(delta.to_vec()),
                    ciphertext: None,
                },
            )
            .await
            .unwrap();
            if app {
                assert!(v.frame_binding(&frame).unwrap().is_none());
            }
            v.record_frame_binding(&frame, &binding).await.unwrap();
            if app {
                use crate::signer_worker::check_app_witness;
                drop(v);
                let mut reopened = IsolatedSignerVault::open_with_rounds(
                    ctx.child("app_witness"),
                    "retired_k0",
                    b"pass",
                    50,
                )
                .await
                .unwrap();
                let saved = reopened.frame_binding(&frame).unwrap().unwrap();
                check_app_witness(&d, 1, &saved, &contributions[0]).unwrap();
                assert!(check_app_witness(&d, 1, &saved, &contributions[1]).is_err());
                let mut wrong = saved.clone();
                wrong.output_digest = [0; 32].into();
                assert!(check_app_witness(&d, 1, &wrong, &contributions[0]).is_err());
                let mut another = d.clone();
                another.session_id += 1;
                assert!(check_app_witness(&another, 1, &saved, &contributions[0]).is_err());
                let limit = binding.retain_through;
                reopened
                    .checkpoint(limit, [12; 32], 1, [0x77; 32])
                    .await
                    .unwrap();
                assert!(reopened
                    .read_dispute_blob(DISPUTE_INPUT, &frame)
                    .await
                    .is_ok());
                assert_eq!(reopened.frame_binding(&frame).unwrap(), Some(binding));
                reopened
                    .checkpoint(limit + 1, [13; 32], 1, [0x77; 32])
                    .await
                    .unwrap();
                assert!(reopened.frame_binding(&frame).unwrap().is_none());
                assert!(reopened
                    .read_dispute_blob(DISPUTE_INPUT, &frame)
                    .await
                    .is_err());
                assert!(reopened.record_authorized(frame).await.is_err());
                return;
            }
            // Record pre-exit `K_0` accounting watermark (`used = 1`) so post-exit advancement to
            // height `121` exercises the `P2-1` retired-`K_0` monotonic counter & cleanup path.
            v.checkpoint(10, [10; 32], 1, [0x77; 32]).await.unwrap();

            // Exact `K_0` committee-exit sequence (`worker_rpc.rs:1512`, `P1-5`):
            // archive STARK proof -> `erase_superseded` (keeping `epoch = 1`, clearing payload) -> unlink input.
            let preserved = v
                .preserve_dispute_proofs(&BTreeMap::from([(k0, &mpk)]))
                .await
                .unwrap();
            assert_eq!(preserved, vec![frame]);
            v.erase_superseded(b"pass").await.unwrap();
            v.unlink_dispute_inputs(&preserved).await.unwrap();
            assert_eq!(v.data.epoch, 1);
            assert!(v.data.vetkd_mp12_payload.is_none());

            // Must serve archived dispute proof BEFORE restart even though `frame.epoch == v.data.epoch`!
            let proof_live = v
                .prove_disputed_derivation_post_delivery(&d, &input, &mpk, &versions, &delta)
                .await
                .unwrap();
            assert!(!proof_live.proof.is_empty());

            // Cold restart MUST NOT delete `DISPUTE_PROOF` as an orphan (`reconcile_scoped_storage_on_open`)!
            drop(v);
            let mut v = IsolatedSignerVault::open_with_rounds(
                ctx.child("k0_reopen"),
                "retired_k0",
                b"pass",
                50,
            )
            .await
            .unwrap();
            assert_eq!(v.frame_binding(&frame).unwrap(), Some(binding));
            assert!(v.read_dispute_blob(DISPUTE_PROOF, &frame).await.is_ok());
            assert!(v.read_dispute_blob(DISPUTE_INPUT, &frame).await.is_err());

            contributions[0] = v
                .prove_disputed_derivation_post_delivery(&d, &input, &mpk, &versions, &delta)
                .await
                .unwrap();
            assert!(!contributions[0].proof.is_empty());
            assert_eq!(
                session.aggregate(&contributions, &keys, &anchors).unwrap(),
                expected_agg
            );

            // `P2-1`: Once finalized height passes `retain_through` (`120 -> 121`), advancing via
            // `checkpoint_accounting` MUST NOT fail with `"rollback or foreign vault"` and MUST
            // reclaim the expired legacy `K_0` binding and archived `DISPUTE_PROOF` blob!
            let acc = qtn_core::threshold::Accounting {
                master: qtn_core::threshold::MasterUsage {
                    master_key_id: k0.into(),
                    used: 1,
                    limit: qtn_core::threshold::MASTER_LIMIT,
                    retired: true,
                },
                spent_bundles: BTreeMap::new(),
                retired_masters: BTreeMap::new(),
                rotation_seq: BTreeMap::new(),
                signed_genesis: true,
                crls: BTreeMap::new(),
                ceremonies: BTreeMap::new(),
                vetkd_epoch_used: BTreeMap::from([(1, 1)]),
                vetkd_epoch_capacity: BTreeMap::new(),
                vetkd_policy: None,
            };
            v.checkpoint_accounting(121, [121; 32], &acc, [0x77; 32])
                .await
                .unwrap();
            assert_eq!(v.frame_binding(&frame).unwrap(), None);
            assert!(v.read_dispute_blob(DISPUTE_PROOF, &frame).await.is_err());
            assert!(!v.has_legacy_vetkd_bindings());
            // Subsequent height advancement after all legacy bindings are gone stays monotonic.
            v.checkpoint_accounting(122, [122; 32], &acc, [0x77; 32])
                .await
                .unwrap();
        });
    }

    #[test]
    fn staged_master_index_does_not_pin_expired_historical_chunks() {
        let mut rng = rand_chacha::ChaCha20Rng::seed_from_u64(617);
        let books = setup_pairwise_prf_network(3, &mut rng);
        let data = SignerVaultData::generate_fresh_vetkd(
            1,
            1,
            Zeroizing::new(vec![]),
            books[&1].peer_seeds.clone(),
        );
        let rho = [0x67; 32];
        let (mpk, mut committee) =
            run_pq_vetkd_dkg_with_rho(1, 2, &[1, 2, 3], 2, &books, rho, &mut rng).unwrap();
        let k1 = mpk.master_key_id().unwrap();
        let rep1 = committee[&1].clone();
        let old_anchor = rep1.public_anchor.anchor_commitment(1, 1).unwrap();

        deterministic::Runner::seeded(618).start(|ctx| async move {
            let mut v = IsolatedSignerVault::create_with_rounds(
                ctx.child("p2_5_writer"),
                "staged_no_pin",
                data,
                b"pass",
                50,
            )
            .await
            .unwrap();
            v.import_vetkd_master(&k1, &rho, &old_anchor, &rep1)
                .await
                .unwrap();
            assert_eq!(
                v.storage_ctx.scan(&v.slot_blob_partition).await.unwrap().len(),
                1,
                "initial 2 slots live in chunk 0"
            );

            // Stage slots `2, 3` in chunk 1 while slots `0, 1` remain live in chunk 0.
            let added = qtn_core::pq_vetkd::replenish_vetkd_perturbation_pool_dev(
                &mut committee,
                2,
                &mut rng,
            )
            .unwrap();
            assert_eq!(added, vec![2, 3]);
            let mut candidate = (*v.load_cached_vetkd_share(1, &mpk).unwrap()).clone();
            v.restore_imported_public_slots(1, &k1, &mut candidate)
                .await
                .unwrap();
            for sid in [2u64, 3] {
                candidate
                    .public_anchor
                    .perturb_commitments
                    .insert(sid, committee[&1].public_anchor.perturb_commitments[&sid]);
                candidate
                    .public_anchor
                    .pool_v_off_packed
                    .insert(sid, committee[&1].public_anchor.pool_v_off_packed[&sid].clone());
                candidate
                    .perturbation_pool
                    .insert(sid, committee[&1].perturbation_pool[&sid].clone());
            }
            let new_anchor = candidate.public_anchor.anchor_commitment(1, 1).unwrap();
            v.stage_imported_master_slots(&k1, &rho, 2, 4, &new_anchor, [0x71; 32], &candidate)
                .await
                .unwrap();
            assert_eq!(
                v.storage_ctx.scan(&v.slot_blob_partition).await.unwrap().len(),
                2,
                "live chunk 0 + staged chunk 1"
            );

            // Consume and expire ALL historical slots (`0, 1`) in chunk 0 while the staged
            // candidate is still pending (`P2-5`): chunk 0 MUST be reclaimed immediately!
            let loaded = v.load_cached_vetkd_share(1, &mpk).unwrap();
            for sid in [0u64, 1] {
                let f = ConsumedNonceFrame {
                    kind: NonceTombstoneKind::VetKdSession,
                    key_slot: ThresholdKeySlot::VetKd,
                    epoch: 1,
                    primary_id: sid + 1,
                    sub_slot: (sid + 1) as u32,
                    bitmap: sid as u32,
                    key_id: k1,
                    request_digest: [0x80 + sid as u8; 32],
                    binding_digest: [0x90 + sid as u8; 32],
                };
                v.record_authorized(f).await.unwrap();
                v.open_reserved_slot(&loaded, &f).await.unwrap();
                v.record_frame_binding(
                    &f,
                    &VetKdDerivedBinding {
                        decision: f.binding_digest.into(),
                        epoch: 1,
                        session_id: sid + 1,
                        slot_id: sid,
                        delta_z_digest: [0xA0; 32].into(),
                        transcript_digest: [0xA1; 32].into(),
                        output_digest: [0xA2; 32].into(),
                        retain_through: 20,
                        path: None,
                        public_tpk_verified: true,
                    },
                )
                .await
                .unwrap();
            }
            v.checkpoint_master(21, [21; 32], 2, 2, [0x55; 32], k1.into())
                .await
                .unwrap();
            assert!(!v.has_scoped_slot(1, 0, &k1));
            assert!(!v.has_scoped_slot(1, 1, &k1));
            assert_eq!(
                v.storage_ctx.scan(&v.slot_blob_partition).await.unwrap().len(),
                1,
                "P2-5: pending STAGED_MASTER_INDEX must NOT pin expired historical chunk 0"
            );

            // Reopen from disk while still pending, then promote `new_anchor`: only staged chunk 1
            // survives and slots `2, 3` open cleanly.
            drop(v);
            let mut v = IsolatedSignerVault::open_with_rounds(
                ctx.child("p2_5_reopen"),
                "staged_no_pin",
                b"pass",
                50,
            )
            .await
            .unwrap();
            assert_eq!(
                v.storage_ctx.scan(&v.slot_blob_partition).await.unwrap().len(),
                1
            );
            assert!(v.accept_staged_master_pool(1, &k1, &new_anchor).await.unwrap());
            assert!(!v.has_scoped_slot(1, 0, &k1));
            assert!(!v.has_scoped_slot(1, 1, &k1));
            assert!(v.has_scoped_slot(1, 2, &k1));
            assert!(v.has_scoped_slot(1, 3, &k1));
            let promoted = v
                .load_cached_vetkd_share_for_anchor(1, &mpk, Some(&new_anchor))
                .unwrap();
            let f2 = ConsumedNonceFrame {
                kind: NonceTombstoneKind::VetKdSession,
                key_slot: ThresholdKeySlot::VetKd,
                epoch: 1,
                primary_id: 3,
                sub_slot: 3,
                bitmap: 2,
                key_id: k1,
                request_digest: [0xB1; 32],
                binding_digest: [0xB2; 32],
            };
            v.record_authorized(f2).await.unwrap();
            v.open_reserved_slot(&promoted, &f2).await.unwrap();
            promoted
                .open_anchor_slot(2)
                .unwrap()
                .verify_against_commitment(1, 1, &new_anchor, 2)
                .unwrap();
        });
    }

    #[test]
    fn legacy_k0_rotated_epoch_persists_and_reconciles_dispute_unlinks_on_cold_restart() {
        run_legacy_k0_recovery(false);
    }

    #[test]
    fn legacy_k0_cold_restart_preserves_evidence_on_binding_error() {
        run_legacy_k0_recovery(true);
    }

    fn run_legacy_k0_recovery(incomplete_binding: bool) {
        use fips203::traits::KeyGen as _;
        use qtn_core::pq_vetkd::{
            run_pq_vetkd_dkg_with_rho, try_replica_vetkd_share_to_vault_bytes,
        };

        let mut rng = rand_chacha::ChaCha20Rng::seed_from_u64(621);
        let books = setup_pairwise_prf_network(3, &mut rng);
        let (mpk, shares_e1) =
            run_pq_vetkd_dkg_with_rho(1, 2, &[1, 2, 3], 2, &books, [0x61; 32], &mut rng).unwrap();
        let (_, shares_e2) =
            run_pq_vetkd_dkg_with_rho(2, 2, &[1, 2, 3], 2, &books, [0x62; 32], &mut rng).unwrap();
        let k0 = mpk.master_key_id().unwrap();
        let payload_e1 = try_replica_vetkd_share_to_vault_bytes(&shares_e1[&1]).unwrap();
        let payload_e2 = try_replica_vetkd_share_to_vault_bytes(&shares_e2[&1]).unwrap();
        let data = SignerVaultData::generate_fresh_vetkd(
            1,
            1,
            payload_e1,
            books[&1].peer_seeds.clone(),
        );
        let (ek2, dk2) = fips203::ml_kem_768::KG::keygen_from_seed([0x71; 32], [0x72; 32]);
        let ek2_bytes = ek2.into_bytes();
        let dk2_bytes = zeroize::Zeroizing::new(dk2.into_bytes());

        deterministic::Runner::seeded(622).start(|ctx| async move {
            let mut v = IsolatedSignerVault::create_with_rounds(
                ctx.child("k0_rot_writer"),
                "rotated_k0_dispute_cleanup",
                data,
                b"pass",
                50,
            )
            .await
            .unwrap();
            assert!(!v.imported_mode());

            let mk_frame = |sid: u64, use_index: u32, slot_id: u32, tag: u8| ConsumedNonceFrame {
                kind: NonceTombstoneKind::VetKdSession,
                key_slot: ThresholdKeySlot::VetKd,
                epoch: 1,
                primary_id: sid,
                sub_slot: use_index,
                bitmap: slot_id,
                key_id: k0,
                request_digest: [tag; 32],
                binding_digest: [tag.wrapping_add(1); 32],
            };
            let f_durable = mk_frame(11, 1, 0, 0x10);
            let f_scan = mk_frame(12, 2, 1, 0x20);
            for f in [f_durable, f_scan] {
                v.record_authorized(f).await.unwrap();
                let binding = VetKdDerivedBinding {
                    decision: f.binding_digest.into(),
                    epoch: 1,
                    session_id: f.primary_id,
                    slot_id: u64::from(f.bitmap),
                    delta_z_digest: [0x33; 32].into(),
                    transcript_digest: [0x44; 32].into(),
                    output_digest: [0x55; 32].into(),
                    retain_through: 500,
                    path: None,
                    public_tpk_verified: false,
                };
                v.record_frame_binding(&f, &binding).await.unwrap();
                v.write_dispute_blob(DISPUTE_INPUT, &f, b"archived-dispute-input")
                    .await
                    .unwrap();
                v.write_dispute_blob(DISPUTE_PROOF, &f, b"archived-dispute-proof")
                    .await
                    .unwrap();
            }

            if incomplete_binding {
                let mut meta = v.take_vault_meta().unwrap();
                let key = IsolatedSignerVault::<deterministic::Context>::vetkd_binding_meta_key(
                    f_durable.primary_id,
                );
                let mut bytes = meta.get(&key).unwrap().clone();
                bytes.truncate(1);
                meta.put(key, bytes);
                v.vault_meta = Some(meta.sync().await.unwrap());
                let partition = v.slot_blob_partition.clone();
                let before: BTreeSet<_> = ctx.scan(&partition).await.unwrap().into_iter().collect();
                assert_eq!(before.len(), 4);
                drop(v);
                let error = IsolatedSignerVault::open_with_rounds(
                    ctx.child("damaged_binding"),
                    "rotated_k0_dispute_cleanup",
                    b"pass",
                    50,
                )
                .await
                .err()
                .expect("unreadable live binding must stop recovery");
                assert!(error.contains("decode VetKdDerivedBinding"), "{error}");
                let after: BTreeSet<_> = ctx.scan(&partition).await.unwrap().into_iter().collect();
                assert_eq!(after, before);
                return;
            }

            // Rotate legacy `K_0` vault `epoch 1 -> 2` while retaining a new-epoch `K_0` payload
            // (`imported_mode()` remains `false`!). Stage ONLY `f_durable` in `PENDING_DISPUTE_UNLINKS_KEY`
            // and deliberately skip calling `flush_pending_dispute_unlinks` before cold restart to
            // simulate a crash / `Job::Discard` right after epoch cutover; leave `f_scan` unstaged
            // to also verify legacy `K_0` cold-start blob reconciliation!
            v.install_rotation_with_dispute_unlinks(
                2,
                Vec::new(),
                Vec::new(),
                Some(ByteBuf::from(payload_e2.to_vec())),
                [0x88; 32],
                books[&1].peer_seeds.clone(),
                ek2_bytes,
                dk2_bytes,
                None,
                b"pass",
                &[f_durable],
            )
            .await
            .unwrap();
            assert_eq!(v.data.epoch, 2);
            assert!(!v.imported_mode());
            assert!(
                v.has_pending_dispute_unlinks(),
                "P2-6: pending dispute unlink marker must be persisted atomically with epoch rotation"
            );
            assert!(v.read_dispute_blob(DISPUTE_INPUT, &f_durable).await.is_ok());
            assert!(v.read_dispute_blob(DISPUTE_INPUT, &f_scan).await.is_ok());
            drop(v);

            // Cold restart of the legacy `K_0` epoch-2 vault MUST drain `PENDING_DISPUTE_UNLINKS_KEY`,
            // unlink BOTH prior-epoch `DISPUTE_INPUT` blobs, clear the metadata marker, and strictly
            // preserve both archived `DISPUTE_PROOF` blobs!
            let v2 = IsolatedSignerVault::open_with_rounds(
                ctx.child("k0_rot_reopen"),
                "rotated_k0_dispute_cleanup",
                b"pass",
                50,
            )
            .await
            .unwrap();
            assert_eq!(v2.data.epoch, 2);
            assert!(!v2.imported_mode());
            assert!(
                !v2.has_pending_dispute_unlinks(),
                "P2-6: cold restart must flush and clear persisted pending dispute unlinks"
            );
            assert!(
                v2.read_dispute_blob(DISPUTE_INPUT, &f_durable).await.is_err(),
                "P2-6: durable pending dispute input must be unlinked on cold restart"
            );
            assert!(
                v2.read_dispute_blob(DISPUTE_INPUT, &f_scan).await.is_err(),
                "P2-6: legacy K_0 rotated vault cold restart must reconcile prior-epoch DISPUTE_INPUT"
            );
            assert!(
                v2.read_dispute_blob(DISPUTE_PROOF, &f_durable).await.is_ok(),
                "P2-6: archived DISPUTE_PROOF must be preserved on cold restart"
            );
            assert!(
                v2.read_dispute_blob(DISPUTE_PROOF, &f_scan).await.is_ok(),
                "P2-6: archived DISPUTE_PROOF must be preserved on cold restart"
            );
        });
    }

    #[test]
    fn multi_master_cold_restart_tolerates_shared_sid_between_legacy_k0_and_orphan_scoped_blob() {
        check_legacy_shared_sid_recovery(false);
    }

    #[test]
    fn legacy_k0_cross_linked_decision_preserves_archived_evidence() {
        check_legacy_shared_sid_recovery(true);
    }

    #[test]
    fn shared_sid_first_load_of_imported_master_after_legacy_rotation() {
        check_old_vault_upgrade(true, false);
    }

    #[test]
    fn standalone_legacy_binding_without_owner_survives_scoped_sid_reuse() {
        check_old_vault_upgrade(false, false);
    }

    #[test]
    fn standalone_legacy_binding_with_owner_survives_scoped_sid_reuse() {
        check_old_vault_upgrade(false, true);
    }

    fn check_old_vault_upgrade(reserved: bool, header_has_owner: bool) {
        let (mut data, rho, mut fixtures) = fixture(1);
        let (old, k0, b0) = fixtures.pop().unwrap();
        let mut payload = try_replica_vetkd_share_to_vault_bytes(&old).unwrap();
        if !header_has_owner {
            let mut header: cbor2::Value = cbor2::from_slice(&payload).unwrap();
            let cbor2::Value::Map(fields) = &mut header else {
                panic!("expected a vault map")
            };
            fields.retain(|(key, _)| key != &cbor2::Value::from(10u8));
            payload = Zeroizing::new(cbor2::to_canonical_vec(&header).unwrap());
        }
        data.vetkd_mp12_payload = Some(ByteBuf::from(std::mem::take(&mut *payload)));
        let mut rng = rand_chacha::ChaCha20Rng::seed_from_u64(633);
        let books = setup_pairwise_prf_network(3, &mut rng);
        let (mpk, shares) =
            run_pq_vetkd_dkg_with_rho(2, 2, &[1, 2, 3], 2, &books, rho, &mut rng).unwrap();
        let k1 = ConsumedNonceFrame {
            key_id: mpk.master_key_id().unwrap(),
            epoch: 2,
            binding_digest: [0x72; 32],
            ..k0
        };
        assert_ne!(k0.key_id, k1.key_id);
        let (ek, dk) = ml_kem_768::KG::keygen_from_seed([0x71; 32], [0x72; 32]);
        deterministic::Runner::seeded(634).start(|ctx| async move {
            let mut v = IsolatedSignerVault::create_with_rounds(
                ctx.child("legacy"),
                "load_shared_sid",
                data,
                b"pass",
                50,
            )
            .await
            .unwrap();
            if reserved {
                v.record_authorized(k0).await.unwrap();
            } else {
                // Metadata alone has no authority to retire the physical slot.
                let expired = VetKdDerivedBinding {
                    session_id: 99,
                    retain_through: 1,
                    ..b0.clone()
                };
                v.record_vetkd_derived_binding(&expired).await.unwrap();
                v.checkpoint(2, [0x50; 32], 0, [0x44; 32]).await.unwrap();
                assert!(v.read_legacy_binding(99).unwrap().is_none());
                assert!(v.has_slot_record(&old, b0.slot_id));
            }
            v.record_vetkd_derived_binding(&b0).await.unwrap();
            assert_eq!(
                v.stored_legacy_owner(b0.session_id).unwrap(),
                (reserved || header_has_owner).then_some(k0.key_id)
            );
            // The old public writer and the immediately following first load must agree.
            let share = v.load_cached_vetkd_share(1, &old.mpk).unwrap();
            assert_eq!(
                share
                    .runtime_slots
                    .lock()
                    .unwrap()
                    .consumed_slots
                    .contains_key(&b0.slot_id),
                reserved
            );
            if reserved {
                v.write_dispute_blob(DISPUTE_PROOF, &k0, b"retained K0 proof")
                    .await
                    .unwrap();
            } else {
                assert!(v
                    .preserve_dispute_proofs(&BTreeMap::new())
                    .await
                    .unwrap()
                    .is_empty());
            }
            v.rotate_epoch(
                2,
                vec![],
                vec![],
                [0x66; 32],
                books[&1].peer_seeds.clone(),
                ek.into_bytes(),
                Zeroizing::new(dk.into_bytes()),
                b"pass",
            )
            .await
            .unwrap();
            let anchor = shares[&1].public_anchor.anchor_commitment(2, 1).unwrap();
            v.import_vetkd_master(&k1.key_id, &rho, &anchor, &shares[&1])
                .await
                .unwrap();
            v.record_authorized(k1).await.unwrap();
            v.write_dispute_blob(DISPUTE_INPUT, &k1, b"unfinished K1 input")
                .await
                .unwrap();
            if !header_has_owner {
                // Pre-owner versions persisted no sidecar. The old header is gone at cutover.
                let mut meta = v.take_vault_meta().unwrap();
                meta.remove(&U64::new(VETKD_BINDING_OWNER_PREFIX, b0.session_id));
                v.vault_meta = Some(meta.sync().await.unwrap());
            }
            drop(v);

            let mut v = IsolatedSignerVault::open_with_rounds(
                ctx.child("restart"),
                "load_shared_sid",
                b"pass",
                50,
            )
            .await
            .unwrap();
            let loaded = v
                .load_cached_vetkd_share_for_anchor(2, &mpk, Some(&anchor))
                .unwrap();
            assert!(!loaded.has_available_slot(0));
            assert!(v.frame_binding(&k1).unwrap().is_none());
            assert_eq!(
                v.load_vetkd_derived_binding(b0.session_id, &b0.decision)
                    .unwrap()
                    .as_ref(),
                Some(&b0)
            );
            if reserved {
                assert_eq!(v.frame_binding(&k0).unwrap().as_ref(), Some(&b0));
            }
            assert!(v.read_dispute_blob(DISPUTE_INPUT, &k1).await.is_err());
            if reserved {
                assert_eq!(
                    &*v.read_dispute_blob(DISPUTE_PROOF, &k0).await.unwrap(),
                    b"retained K0 proof"
                );
            }
            let b1 = VetKdDerivedBinding {
                decision: k1.binding_digest.into(),
                epoch: 2,
                retain_through: 200,
                ..b0.clone()
            };
            v.record_frame_binding(&k1, &b1).await.unwrap();
            v.write_dispute_blob(DISPUTE_PROOF, &k1, b"retained K1 proof")
                .await
                .unwrap();
            v.checkpoint(102, [0x55; 32], 0, [0x44; 32]).await.unwrap();
            assert!(v.read_legacy_binding(b0.session_id).unwrap().is_none());
            assert_eq!(v.frame_binding(&k1).unwrap().as_ref(), Some(&b1));
            assert_eq!(
                &*v.read_dispute_blob(DISPUTE_PROOF, &k1).await.unwrap(),
                b"retained K1 proof"
            );
        });
    }

    #[test]
    fn legacy_header_owner_tracks_a_replaced_generation() {
        let (mut data, rho, mut fixtures) = fixture(1);
        let (old, f0, b0) = fixtures.pop().unwrap();
        let mut raw = try_replica_vetkd_share_to_vault_bytes(&old).unwrap();
        data.vetkd_mp12_payload = Some(ByteBuf::from(std::mem::take(&mut *raw)));
        let mut rng = rand_chacha::ChaCha20Rng::seed_from_u64(639);
        let books = setup_pairwise_prf_network(3, &mut rng);
        let (mpk, replicas) =
            run_pq_vetkd_dkg_with_rho(2, 2, &[1, 2, 3], 1, &books, rho, &mut rng).unwrap();
        let id = mpk.master_key_id().unwrap();
        assert_ne!(f0.key_id, id);
        let mut next = try_replica_vetkd_share_to_vault_bytes(&replicas[&1]).unwrap();
        let (ek, dk) = ml_kem_768::KG::keygen_from_seed([0x75; 32], [0x76; 32]);
        deterministic::Runner::seeded(639).start(|ctx| async move {
            let mut v = IsolatedSignerVault::create_with_rounds(
                ctx.child("first"),
                "new-owner",
                data,
                b"pass",
                50,
            )
            .await
            .unwrap();
            v.record_vetkd_derived_binding(&b0).await.unwrap();
            let reads = LEGACY_HEADER_READS.get();
            v.install_rotation(
                2,
                vec![],
                vec![],
                Some(ByteBuf::from(std::mem::take(&mut *next))),
                [0x66; 32],
                books[&1].peer_seeds.clone(),
                ek.into_bytes(),
                Zeroizing::new(dk.into_bytes()),
                None,
                b"pass",
            )
            .await
            .unwrap();
            let b1 = VetKdDerivedBinding {
                epoch: 2,
                session_id: 2,
                ..b0.clone()
            };
            v.record_vetkd_derived_binding(&b1).await.unwrap();
            assert_eq!(LEGACY_HEADER_READS.get(), reads + 1);
            assert_eq!(
                v.stored_legacy_owner(b0.session_id).unwrap(),
                Some(f0.key_id)
            );
            assert_eq!(v.stored_legacy_owner(b1.session_id).unwrap(), Some(id));
            drop(v);
            let v = IsolatedSignerVault::open_with_rounds(
                ctx.child("reopened"),
                "new-owner",
                b"pass",
                50,
            )
            .await
            .unwrap();
            assert_eq!(v.epoch_legacy_owner(2), Some(id));
            assert_eq!(
                v.stored_legacy_owner(b0.session_id).unwrap(),
                Some(f0.key_id)
            );
        });
    }

    #[test]
    fn mixed_legacy_and_scoped_expiry_finishes_before_checkpoint_despite_failed_unlink() {
        let (data, rho, keys) = fixture(2);
        deterministic::Runner::seeded(656).start(|ctx| async move {
            let mut v = IsolatedSignerVault::create_with_rounds(
                ctx.child("writer"),
                "mixed-expiry",
                data,
                b"pass",
                50,
            )
            .await
            .unwrap();
            let (_, first, binding) = &keys[0];
            let legacy = ConsumedNonceFrame {
                primary_id: 7,
                ..*first
            };
            let old_binding = VetKdDerivedBinding {
                session_id: 7,
                ..binding.clone()
            };
            // Persist the layout written by a legacy holder before it switched to scoped custody.
            v.append_and_sync_frame(legacy).await.unwrap();
            v.write_legacy_binding(&old_binding, Some(legacy.key_id))
                .await
                .unwrap();
            v.write_dispute_blob(DISPUTE_PROOF, &legacy, b"retained evidence")
                .await
                .unwrap();
            drop(v);
            let mut v = IsolatedSignerVault::open_with_rounds(
                ctx.child("migrated"), "mixed-expiry", b"pass", 50,
            ).await.unwrap();
            assert_eq!(v.find_legacy_reservation(&old_binding).unwrap(), Some(legacy));
            let (rep, scoped, binding) = &keys[1];
            let anchor = rep.public_anchor.anchor_commitment(1, 1).unwrap();
            v.import_vetkd_master(&scoped.key_id, &rho, &anchor, rep)
                .await
                .unwrap();
            v.record_authorized(*scoped).await.unwrap();
            v.record_frame_binding(scoped, binding).await.unwrap();

            v.checkpoint(101, [1; 32], 0, [7; 32]).await.unwrap();
            assert!(v.read_legacy_binding(7).unwrap().is_some());
            FAIL_CHUNK_REMOVAL.with(|flag| flag.set(true));
            v.checkpoint(102, [2; 32], 0, [7; 32]).await.unwrap();
            assert_eq!(v.verified_checkpoint().unwrap().unwrap().0, 102);
            assert!(v.has_pending_slot_chunk_cleanup());
            assert!(v.read_legacy_binding(7).unwrap().is_none());
            assert!(v.stored_legacy_owner(7).unwrap().is_none());
            assert!(v.read_dispute_blob(DISPUTE_PROOF, &legacy).await.is_err());
            assert!(v.frame_binding(scoped).unwrap().is_none());
            drop(v);
            let mut v =
                IsolatedSignerVault::open_with_rounds(ctx.child("reader"), "mixed-expiry", b"pass", 50)
                    .await
                    .unwrap();
            assert!(v.read_legacy_binding(7).unwrap().is_none());
            FAIL_CHUNK_REMOVAL.with(|flag| flag.set(false));
            v.checkpoint(102, [2; 32], 0, [7; 32]).await.unwrap();
            assert!(v.slot_blob_names().await.unwrap().is_empty());
        });
    }

    #[test]
    fn standalone_legacy_binding_expires_independently_of_scoped_evidence_in_same_epoch() {
        let (data, rho, fixtures) = fixture(2);
        deterministic::Runner::seeded(636).start(|ctx| async move {
            let mut v = IsolatedSignerVault::create_with_rounds(
                ctx.child("writer"),
                "standalone-scope",
                data,
                b"pass",
                50,
            )
            .await
            .unwrap();
            let (_, legacy, b0) = &fixtures[0];
            let (rep, scoped, template) = &fixtures[1];
            let b1 = VetKdDerivedBinding {
                retain_through: 200,
                ..template.clone()
            };
            v.write_legacy_binding(b0, Some(legacy.key_id))
                .await
                .unwrap();
            let anchor = rep.public_anchor.anchor_commitment(1, 1).unwrap();
            v.import_vetkd_master(&scoped.key_id, &rho, &anchor, rep)
                .await
                .unwrap();
            v.record_authorized(*scoped).await.unwrap();
            v.record_frame_binding(scoped, &b1).await.unwrap();
            v.write_dispute_blob(DISPUTE_PROOF, scoped, b"scoped evidence")
                .await
                .unwrap();
            drop(v);
            let mut v = IsolatedSignerVault::open_with_rounds(
                ctx.child("reader"),
                "standalone-scope",
                b"pass",
                50,
            )
            .await
            .unwrap();
            v.checkpoint(102, [0x55; 32], 0, [0x44; 32]).await.unwrap();
            assert!(v.read_legacy_binding(b0.session_id).unwrap().is_none());
            assert_eq!(v.frame_binding(scoped).unwrap().as_ref(), Some(&b1));
            assert_eq!(
                &*v.read_dispute_blob(DISPUTE_PROOF, scoped).await.unwrap(),
                b"scoped evidence"
            );

            // A legacy file in the standalone record's own namespace still needs attribution.
            v.write_legacy_binding(b0, Some(legacy.key_id))
                .await
                .unwrap();
            v.write_dispute_blob(DISPUTE_PROOF, legacy, b"unattributed evidence")
                .await
                .unwrap();
            assert!(v
                .checkpoint(103, [0x56; 32], 0, [0x44; 32])
                .await
                .unwrap_err()
                .contains("OWNER_AMBIGUOUS"));
            assert!(v.read_legacy_binding(b0.session_id).unwrap().is_some());
            assert_eq!(
                &*v.read_dispute_blob(DISPUTE_PROOF, legacy).await.unwrap(),
                b"unattributed evidence"
            );
        });
    }

    #[test]
    fn headerless_binding_migration_indexes_only_requested_sessions_in_one_wal_pass() {
        let frame = ConsumedNonceFrame {
            kind: NonceTombstoneKind::VetKdSession,
            key_slot: ThresholdKeySlot::VetKd,
            epoch: 1,
            primary_id: 1,
            sub_slot: 1,
            bitmap: 0,
            key_id: [1; 32],
            request_digest: [2; 32],
            binding_digest: [3; 32],
        };
        let frames: Vec<_> = (1u32..=4096)
            .map(|id| ConsumedNonceFrame {
                primary_id: u64::from(id),
                sub_slot: id,
                bitmap: id - 1,
                ..frame
            })
            .collect();
        let wanted: BTreeMap<_, _> = (1..=4096)
            .step_by(4)
            .map(|sid| (sid, (1, sid - 1)))
            .collect();
        let mut visits = 0;
        let unkeyed = BTreeMap::new();
        let owners =
            unique_wal_owners(&wanted, &unkeyed, frames.iter().inspect(|_| visits += 1)).unwrap();
        assert_eq!(visits, frames.len());
        assert_eq!(owners.len(), wanted.len());
        assert!(wanted.keys().all(|sid| owners[sid] == frame.key_id));
        let different_epoch = ConsumedNonceFrame {
            epoch: 2,
            key_id: [8; 32],
            ..frame
        };
        let different_slot = ConsumedNonceFrame {
            bitmap: 2,
            key_id: [9; 32],
            ..frame
        };
        assert_eq!(
            unique_wal_owners(
                &wanted,
                &BTreeMap::from([(frame.primary_id, 3)]),
                frames.iter().chain([&different_epoch, &different_slot])
            )
            .unwrap(),
            owners
        );
        let second = ConsumedNonceFrame {
            key_id: [9; 32],
            ..frame
        };
        let error =
            unique_wal_owners(&wanted, &unkeyed, frames.iter().chain([&second])).unwrap_err();
        assert!(error.contains("OWNER_AMBIGUOUS"), "{error}");
        let error = unique_wal_owners(
            &wanted,
            &BTreeMap::from([(frame.primary_id, frame.epoch)]),
            frames.iter(),
        )
        .unwrap_err();
        assert!(error.contains("OWNER_AMBIGUOUS"), "{error}");
    }

    #[test]
    fn headerless_binding_migration_commits_only_unambiguous_owners_before_cleanup() {
        for shared in [false, true] {
            deterministic::Runner::seeded(635).start(|ctx| async move {
                let (mut data, _, mut fixtures) = fixture_with_slots(1, 16);
                let (replica, base, binding_template) = fixtures.pop().unwrap();
                let mut payload = try_replica_vetkd_share_to_vault_bytes(&replica).unwrap();
                data.vetkd_mp12_payload = Some(ByteBuf::from(std::mem::take(&mut *payload)));
                let mut v = IsolatedSignerVault::create_with_rounds(
                    ctx.child("writer"),
                    "archived_owners",
                    data,
                    b"pass",
                    50,
                )
                .await
                .unwrap();
                let reads = LEGACY_HEADER_READS.get();
                let mut frames = Vec::new();
                for id in 1u32..=16 {
                    let frame = ConsumedNonceFrame {
                        primary_id: u64::from(id),
                        sub_slot: id,
                        bitmap: id - 1,
                        binding_digest: [id as u8; 32],
                        ..base
                    };
                    let binding = VetKdDerivedBinding {
                        session_id: frame.primary_id,
                        slot_id: u64::from(frame.bitmap),
                        decision: frame.binding_digest.into(),
                        retain_through: 150,
                        ..binding_template.clone()
                    };
                    v.record_authorized(frame).await.unwrap();
                    if id % 2 == 0 {
                        v.record_vetkd_derived_binding(&binding).await.unwrap();
                    } else {
                        v.record_frame_binding(&frame, &binding).await.unwrap();
                    }
                    v.write_dispute_blob(DISPUTE_PROOF, &frame, b"evidence")
                        .await
                        .unwrap();
                    frames.push(frame);
                }
                assert_eq!(
                    LEGACY_HEADER_READS.get(),
                    reads,
                    "binding writes traversed the epoch header again"
                );
                if shared {
                    let other = ConsumedNonceFrame {
                        key_id: [9; 32],
                        binding_digest: [0x99; 32],
                        ..frames[0]
                    };
                    v.record_authorized(other).await.unwrap();
                    v.write_dispute_blob(DISPUTE_PROOF, &other, b"evidence")
                        .await
                        .unwrap();
                }

                // Simulate upgrade from a writer that stored only the legacy bindings,
                // after normal retirement has erased the authenticated epoch header.
                v.erase_superseded(b"pass").await.unwrap();
                assert!(v.data.vetkd_mp12_payload.is_none());
                let mut meta = v.take_vault_meta().unwrap();
                for frame in &frames {
                    meta.remove(&U64::new(VETKD_BINDING_OWNER_PREFIX, frame.primary_id));
                }
                v.vault_meta = Some(meta.sync().await.unwrap());
                let partition = v.slot_blob_partition.clone();
                let before = ctx
                    .scan(&partition)
                    .await
                    .unwrap()
                    .into_iter()
                    .collect::<BTreeSet<_>>();
                drop(v);
                let result = IsolatedSignerVault::open_with_rounds(
                    ctx.child("reader"),
                    "archived_owners",
                    b"pass",
                    50,
                )
                .await;
                if shared {
                    assert!(result
                        .err()
                        .unwrap()
                        .contains("VETKD_LEGACY_BINDING_OWNER_AMBIGUOUS"));
                    let after = ctx
                        .scan(&partition)
                        .await
                        .unwrap()
                        .into_iter()
                        .collect::<BTreeSet<_>>();
                    assert_eq!(after, before);
                } else {
                    let mut v = result.unwrap();
                    for frame in &frames {
                        assert!(v.frame_binding(frame).unwrap().is_some());
                        assert_eq!(
                            &*v.read_dispute_blob(DISPUTE_PROOF, frame).await.unwrap(),
                            b"evidence"
                        );
                    }
                    // The original public metadata API also allowed standalone records without
                    // a keyed WAL reservation. They can expire once there is no dispute file.
                    let mut standalone = v.frame_binding(&frames[0]).unwrap().unwrap();
                    standalone.session_id = 99;
                    v.record_vetkd_derived_binding(&standalone).await.unwrap();
                    v.checkpoint(151, [0x55; 32], 0, [0x44; 32]).await.unwrap();
                    assert!(v.read_legacy_binding(99).unwrap().is_none());
                }
            });
        }
    }

    fn check_legacy_shared_sid_recovery(cross_link: bool) {
        use qtn_core::pq_vetkd::{
            run_pq_vetkd_dkg_with_rho, try_replica_vetkd_share_to_vault_bytes,
        };

        let mut rng = rand_chacha::ChaCha20Rng::seed_from_u64(631);
        let books = setup_pairwise_prf_network(3, &mut rng);
        let (mpk, shares) =
            run_pq_vetkd_dkg_with_rho(1, 2, &[1, 2, 3], 2, &books, [0x71; 32], &mut rng).unwrap();
        let k0 = mpk.master_key_id().unwrap();
        let k1 = [0x99u8; 32];
        assert_ne!(k0, k1);
        let payload = try_replica_vetkd_share_to_vault_bytes(&shares[&1]).unwrap();
        let data =
            SignerVaultData::generate_fresh_vetkd(1, 1, payload, books[&1].peer_seeds.clone());

        deterministic::Runner::seeded(632).start(|ctx| async move {
            let mut v = IsolatedSignerVault::create_with_rounds(
                ctx.child("shared_sid_writer"),
                "shared_sid_open",
                data,
                b"pass",
                50,
            )
            .await
            .unwrap();

            // 1. Legacy `K_0` derives `sid = 1` with decision `D_0`, persisting its legacy
            //    `vault_meta[sid = 1]` binding and archived `DISPUTE_PROOF(1, 1, K_0)`.
            let f_k0 = ConsumedNonceFrame {
                kind: NonceTombstoneKind::VetKdSession,
                key_slot: ThresholdKeySlot::VetKd,
                epoch: 1,
                primary_id: 1,
                sub_slot: 1,
                bitmap: 0,
                key_id: k0,
                request_digest: [0x11; 32],
                binding_digest: [0x22; 32],
            };
            v.record_authorized(f_k0).await.unwrap();
            let b_k0 = VetKdDerivedBinding {
                decision: f_k0.binding_digest.into(),
                epoch: 1,
                session_id: 1,
                slot_id: 0,
                delta_z_digest: [0x33; 32].into(),
                transcript_digest: [0x44; 32].into(),
                output_digest: [0x55; 32].into(),
                retain_through: 500,
                path: None,
                public_tpk_verified: false,
            };
            v.record_frame_binding(&f_k0, &b_k0).await.unwrap();
            v.write_dispute_blob(DISPUTE_PROOF, &f_k0, b"k0-retained-proof")
                .await
                .unwrap();

            // 2. Scoped master `K_1` reuses `sid = 1` with decision `D_1 != D_0`, recording its
            //    WAL entry and `DISPUTE_INPUT(1, 1, K_1)`, while its scoped `BINDING` is absent
            //    (e.g. expired or crashed before binding write).
            let f_k1 = ConsumedNonceFrame {
                kind: NonceTombstoneKind::VetKdSession,
                key_slot: ThresholdKeySlot::VetKd,
                epoch: 1,
                primary_id: 1,
                sub_slot: 1,
                bitmap: 0,
                key_id: k1,
                request_digest: [0x61; 32],
                binding_digest: [0x72; 32],
            };
            v.record_authorized(f_k1).await.unwrap();
            v.write_dispute_blob(DISPUTE_INPUT, &f_k1, b"k1-orphan-input")
                .await
                .unwrap();
            // An older vault has only the session-keyed record. Its authenticated K0
            // header independently identifies the owner even though both WAL slots match.
            let owner_key = U64::new(VETKD_BINDING_OWNER_PREFIX, f_k0.primary_id);
            let mut meta = v.take_vault_meta().unwrap();
            assert_eq!(meta.get(&owner_key).unwrap().as_slice(), k0);
            meta.remove(&owner_key);
            v.vault_meta = Some(meta.sync().await.unwrap());
            drop(v);

            // Cold restart MUST succeed (never brick on `VETKD_DERIVED_BINDING_CONFLICT`),
            // cleanly remove orphan `K_1` blob, and preserve `K_0`'s retained proof!
            let mut v2 = IsolatedSignerVault::open_with_rounds(
                ctx.child("shared_sid_reopen"),
                "shared_sid_open",
                b"pass",
                50,
            )
            .await
            .unwrap();
            assert!(
                v2.read_dispute_blob(DISPUTE_INPUT, &f_k1).await.is_err(),
                "orphan scoped K_1 dispute blob must be removed on open"
            );
            assert!(
                v2.read_dispute_blob(DISPUTE_PROOF, &f_k0).await.is_ok(),
                "retained legacy K_0 dispute proof must remain intact"
            );
            assert_eq!(
                v2.vault_meta
                    .as_ref()
                    .unwrap()
                    .get(&owner_key)
                    .unwrap()
                    .as_slice(),
                k0
            );

            // Both an unknown decision and the other master's real decision conflict with K0.
            let mut tampered = b_k0;
            tampered.decision = if cross_link {
                f_k1.binding_digest
            } else {
                [0xFF; 32]
            }
            .into();
            v2.write_dispute_blob(DISPUTE_INPUT, &f_k0, b"retained K0 input")
                .await
                .unwrap();
            let mut meta = v2.take_vault_meta().unwrap();
            meta.put(
                IsolatedSignerVault::<deterministic::Context>::vetkd_binding_meta_key(1),
                cbor2::to_canonical_vec(&tampered).unwrap(),
            );
            v2.vault_meta = Some(meta.sync().await.unwrap());
            let partition = v2.slot_blob_partition.clone();
            let before: BTreeSet<_> = ctx.scan(&partition).await.unwrap().into_iter().collect();
            drop(v2);

            let err = IsolatedSignerVault::open_with_rounds(
                ctx.child("tampered_decision_reopen"),
                "shared_sid_open",
                b"pass",
                50,
            )
            .await
            .err()
            .expect("a decision inconsistent with the independent K0 reservation must fail closed");
            assert!(err.contains("VETKD_DERIVED_BINDING_CONFLICT"), "{err}");
            let after: BTreeSet<_> = ctx.scan(&partition).await.unwrap().into_iter().collect();
            assert_eq!(after, before);
        });
    }
}
