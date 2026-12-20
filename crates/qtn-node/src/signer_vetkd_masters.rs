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
#[path = "signer_vetkd_masters/tests/mod.rs"]
mod tests;
