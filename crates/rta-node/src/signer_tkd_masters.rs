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
use rta_core::pq_tkd::{
    replica_tkd_share_from_vault_bytes, verify_tkd_vault_bytes_and_anchor_commitment,
    tkd_epoch_header, PqTkdMasterPublicKey, ReplicaTkdShare,
};
use slots::SlotKey;
#[path = "signer_tkd_masters/chunks.rs"]
mod chunks;
#[path = "signer_tkd_masters/evidence.rs"]
mod evidence;
#[path = "signer_tkd_masters/expiry.rs"]
mod expiry;
#[path = "signer_tkd_masters/recovery.rs"]
mod recovery;
#[path = "signer_tkd_masters/replenish.rs"]
mod replenish;
#[path = "signer_tkd_masters/rotation.rs"]
mod rotation;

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

use rta_core::pq_tkd::protocol::{Contribution, ShareInput};
use rta_core::threshold::TkdDecision;

/// Compact delivery metadata for challengeable private-`tpk` derivations while this epoch is live
/// (`0 B` duplicated `172.8 KiB` `mpk.b_packed`; `0 B` written for public deterministic `tpk`s).
#[derive(Cbor)]
pub(crate) struct DisputeInput {
    #[cbor(key = 1)]
    pub decision: TkdDecision,
    #[cbor(key = 2)]
    pub input: ShareInput,
    #[cbor(key = 3)]
    pub mpk_digest: ByteArray<32>,
    #[cbor(key = 4)]
    pub versions: BTreeMap<(u32, u32), u64>,
    #[cbor(key = 5)]
    pub delta: ByteBuf,
    #[cbor(key = 6)]
    pub ciphertext: Option<rta_core::pq_tkd::PqTkdCiphertext>,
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
    share: Arc<ReplicaTkdShare>,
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
        let exp = meta.seen.saturating_add(rta_core::threshold::ATTEMPT_TTL);
        if let Some(prev) = self.observations.insert(key.clone(), meta) {
            let prev_exp = prev.seen.saturating_add(rta_core::threshold::ATTEMPT_TTL);
            self.observation_expiry.remove(&(prev_exp, key.clone()));
        }
        self.observation_expiry.insert((exp, key));
    }

    fn remove_observation(&mut self, key: &SlotKey) {
        if let Some(prev) = self.observations.remove(key) {
            let prev_exp = prev.seen.saturating_add(rta_core::threshold::ATTEMPT_TTL);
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
    h.update(b"RTA-TKD-VAULT-KEM-HASH-V1|");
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
    let count = u32::try_from(slots.len()).map_err(|_| "TKD_SLOT_INDEX_TOO_LARGE".to_string())?;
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
                return Err("oversized TKD slot page".into());
            }
            Ok((page_key(epoch, master, chunk), encode_page(&page)?))
        })
        .collect()
}

fn decode_slot_index(raw: &[u8]) -> Result<BTreeMap<u64, SlotBlobLoc>, String> {
    if raw.len() < 8 || (&raw[..4] != SLOT_INDEX_MAGIC && &raw[..4] != SLOT_PAGE_MAGIC) {
        return Err("invalid TKD slot index header".into());
    }
    let count = u32::from_be_bytes(raw[4..8].try_into().unwrap()) as usize;
    if raw.len() != 8 + count * 20 {
        return Err("invalid TKD slot index length".into());
    }
    let mut out = BTreeMap::new();
    for i in 0..count {
        let base = 8 + i * 20;
        let slot_id = u64::from_be_bytes(raw[base..base + 8].try_into().unwrap());
        let chunk_id = u32::from_be_bytes(raw[base + 8..base + 12].try_into().unwrap());
        let offset = u32::from_be_bytes(raw[base + 12..base + 16].try_into().unwrap());
        let len = u32::from_be_bytes(raw[base + 16..base + 20].try_into().unwrap());
        if len == 0 || out.insert(slot_id, SlotBlobLoc { chunk_id, offset, len }).is_some() {
            return Err("invalid or duplicate TKD slot index entry".into());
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
        return Err("TKD_METADATA_VALUE_TOO_LARGE".into());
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
            return Err("TKD_LEGACY_BINDING_OWNER_AMBIGUOUS".into());
        }
    }
    Ok(owners)
}

impl<E: StorageContext> IsolatedSignerVault<E> {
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
        Err("TKD_LEGACY_BINDING_OWNER_AMBIGUOUS".into())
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
        self.tkd_slots
            .as_ref()
            .ok_or_else(|| "missing TKD slot partition".into())
    }

    fn scoped_runtime_store(&self) -> Result<&BTreeMap<SlotKey, Vec<u8>>, String> {
        self.check_not_poisoned()?;
        Ok(&self.scoped_runtime_records)
    }

    fn get_runtime_record(&self, key: &SlotKey) -> Result<Option<&Vec<u8>>, String> {
        self.check_not_poisoned()?;
        if let Some(v) = self.scoped_runtime_records.get(key) {
            return Ok(Some(v));
        }
        if let Some(ref meta) = self.scoped_runtime_meta {
            if let Some(v) = meta.get(key) {
                return Ok(Some(v));
            }
        }
        Ok(self.scoped_store()?.get(key))
    }

    /// Replays the append-only `scoped_runtime_wal` (`F-11`) and merges any legacy
    /// `scoped_runtime_meta` keys into `self.scoped_runtime_records`.
    pub(in crate::signer_vault) async fn replay_scoped_runtime_wal(&mut self) -> Result<(), String> {
        self.scoped_runtime_records.clear();
        self.scoped_runtime_wal_dead_ops = 0;
        let wal = self
            .scoped_runtime_wal
            .take()
            .ok_or("missing TKD scoped runtime WAL")?;
        let bounds = wal.bounds();
        if bounds.start < bounds.end {
            let stream = wal
                .replay(bounds, NZUsize!(64 * 1024), ReadOptions::default())
                .await
                .map_err(|e| format!("replay TKD scoped runtime WAL failed: {e}"))?;
            pin_mut!(stream);
            while let Some(batch_res) = stream.next().await {
                let batch = batch_res
                    .map_err(|e| format!("corrupt frame in TKD scoped runtime WAL: {e}"))?;
                for raw in batch.items {
                    let Some(&op) = raw.first() else {
                        return Err("empty frame in TKD scoped runtime WAL".into());
                    };
                    match op {
                        1 => {
                            if raw.len() < 1 + 49 {
                                return Err("truncated PUT in TKD scoped runtime WAL".into());
                            }
                            let k_arr: [u8; 49] = raw[1..50].try_into().unwrap();
                            let key = SlotKey::new(k_arr);
                            let val = raw[50..].to_vec();
                            if self.scoped_runtime_records.insert(key, val).is_some() {
                                self.scoped_runtime_wal_dead_ops += 1;
                            }
                        }
                        2 => {
                            if raw.len() < 5 || (raw.len() - 5) % 49 != 0 {
                                return Err("malformed DEL batch in TKD scoped runtime WAL".into());
                            }
                            let count = u32::from_be_bytes(raw[1..5].try_into().unwrap()) as usize;
                            if raw.len() != 5 + count * 49 {
                                return Err("DEL batch length mismatch in TKD scoped runtime WAL".into());
                            }
                            for chunk in raw[5..].chunks_exact(49) {
                                let k_arr: [u8; 49] = chunk.try_into().unwrap();
                                let _ = self.scoped_runtime_records.remove(&SlotKey::new(k_arr));
                                self.scoped_runtime_wal_dead_ops += 2;
                            }
                        }
                        _ => return Err("unknown opcode in TKD scoped runtime WAL".into()),
                    }
                }
            }
        }
        self.scoped_runtime_wal = Some(wal);
        // Merge any legacy or crash-residual entries from `scoped_runtime_meta`.
        if let Some(ref meta) = self.scoped_runtime_meta {
            for k in meta.keys() {
                if let Some(v) = meta.get(k) {
                    self.scoped_runtime_records.insert(k.clone(), v.clone());
                }
            }
        }
        Ok(())
    }

    pub(in crate::signer_vault) async fn apply_scoped_runtime_mutations(
        &mut self,
        puts: &[(SlotKey, Vec<u8>)],
        deletes: &[SlotKey],
        allow_while_poisoned: bool,
    ) -> Result<(), String> {
        if !allow_while_poisoned {
            self.check_not_poisoned()?;
        }
        if puts.is_empty() && deletes.is_empty() {
            return Ok(());
        }
        let was_poisoned = self.poisoned;
        let mut wal = self
            .scoped_runtime_wal
            .take()
            .ok_or("missing TKD scoped runtime WAL")?;
        self.poisoned = true;
        if !deletes.is_empty() {
            let count = u32::try_from(deletes.len()).map_err(|_| "runtime delete batch overflow")?;
            let mut frame = Vec::with_capacity(5 + deletes.len() * 49);
            frame.push(2u8);
            frame.extend_from_slice(&count.to_be_bytes());
            for k in deletes {
                frame.extend_from_slice(k.as_ref());
            }
            wal = wal
                .append(&frame)
                .await
                .map_err(|e| format!("append TKD scoped runtime WAL delete failed: {e}"))?
                .0;
        }
        for (k, v) in puts {
            let mut frame = Vec::with_capacity(1 + 49 + v.len());
            frame.push(1u8);
            frame.extend_from_slice(k.as_ref());
            frame.extend_from_slice(v);
            wal = wal
                .append(&frame)
                .await
                .map_err(|e| format!("append TKD scoped runtime WAL put failed: {e}"))?
                .0;
        }
        wal = wal
            .sync()
            .await
            .map_err(|e| format!("sync TKD scoped runtime WAL failed: {e}"))?;

        for k in deletes {
            let _ = self.scoped_runtime_records.remove(k);
            self.scoped_runtime_wal_dead_ops += 2;
        }
        for (k, v) in puts {
            if self
                .scoped_runtime_records
                .insert(k.clone(), v.clone())
                .is_some()
            {
                self.scoped_runtime_wal_dead_ops += 1;
            }
        }

        // Compact dead history once 512 expired/deleted records accumulate so replay stays `O(live)`.
        if self.scoped_runtime_wal_dead_ops >= 512 {
            let mut first_compact_pos: Option<u64> = None;
            if self.scoped_runtime_records.is_empty() {
                let bounds_end = wal.bounds().end;
                wal = wal
                    .prune(bounds_end)
                    .await
                    .map_err(|e| format!("prune empty TKD scoped runtime WAL failed: {e}"))?
                    .0;
            } else {
                for (k, v) in &self.scoped_runtime_records {
                    let mut frame = Vec::with_capacity(1 + 49 + v.len());
                    frame.push(1u8);
                    frame.extend_from_slice(k.as_ref());
                    frame.extend_from_slice(v);
                    let (next_w, pos) = wal
                        .append(&frame)
                        .await
                        .map_err(|e| format!("compact TKD scoped runtime WAL append failed: {e}"))?;
                    wal = next_w;
                    if first_compact_pos.is_none() {
                        first_compact_pos = Some(pos);
                    }
                }
                wal = wal
                    .sync()
                    .await
                    .map_err(|e| format!("compact TKD scoped runtime WAL sync failed: {e}"))?;
                if let Some(p) = first_compact_pos {
                    wal = wal
                        .prune(p)
                        .await
                        .map_err(|e| format!("compact TKD scoped runtime WAL prune failed: {e}"))?
                        .0;
                }
            }
            self.scoped_runtime_wal_dead_ops = 0;
        }
        self.scoped_runtime_wal = Some(wal);

        // Also clear any legacy/crash-residual copies from `scoped_runtime_meta` when present.
        if !deletes.is_empty() {
            let mut meta_dirty = false;
            if let Some(ref mut meta) = self.scoped_runtime_meta {
                for k in deletes {
                    if meta.remove(k).is_some() {
                        meta_dirty = true;
                    }
                }
            }
            if meta_dirty {
                slots::sync(&mut self.scoped_runtime_meta).await?;
            }
        }
        self.poisoned = was_poisoned;
        Ok(())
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
                .tkd_slots
                .as_ref()
                .is_some_and(|s| s.get(&address(SLOT, epoch, slot_id, master)).is_some())
    }

    pub(super) fn retain_wal_delivery(&self, f: &ConsumedNonceFrame) -> Result<bool, String> {
        // Headerless legacy records need all candidates for owner resolution.
        if f.epoch > self.data.epoch
            || self
                .vault_meta
                .as_ref()
                .ok_or("missing vault metadata")?
                .get(&Self::tkd_binding_meta_key(f.primary_id))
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
        if let Some(store) = self.tkd_slots.as_ref() {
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
            .tkd_slots
            .as_ref()
            .ok_or("missing TKD slots")?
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
            let store = self.tkd_slots.as_mut().ok_or("missing TKD slots")?;
            for k in &static_keys {
                store.remove(k);
            }
            self.poisoned = true;
            slots::sync(&mut self.tkd_slots).await?;
            self.poisoned = was_poisoned;
        }
        let rt_obs: Vec<SlotKey> = self
            .scoped_runtime_records
            .keys()
            .filter(|k| {
                let raw: &[u8] = k.as_ref();
                raw[0] == OBSERVED && u64::from_be_bytes(raw[1..9].try_into().unwrap()) == epoch
            })
            .cloned()
            .collect();
        if !rt_obs.is_empty() {
            self.apply_scoped_runtime_mutations(&[], &rt_obs, true)
                .await?;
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
        slots::sync(&mut self.tkd_slots).await?;
        self.poisoned = false;
        Ok(())
    }

    #[cfg(test)]
    async fn sync_scoped_runtime(&mut self) -> Result<(), String> {
        self.poisoned = true;
        slots::sync(&mut self.scoped_runtime_meta).await?;
        self.poisoned = false;
        Ok(())
    }

    pub(super) fn load_imported_master_for_anchor(
        &mut self,
        epoch: u64,
        mpk: &PqTkdMasterPublicKey,
        expected_anchor: Option<&[u8; 32]>,
    ) -> Result<Arc<ReplicaTkdShare>, String> {
        let master = mpk.master_key_id()?;
        self.check_master_live(&master)?;
        if self.data.key_slot != ThresholdKeySlot::Tkd || epoch != self.data.epoch {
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
                    .ok_or("truncated TKD prior header")?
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
            let share = replica_tkd_share_from_vault_bytes(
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
        let anchor = record.get(..32).ok_or("truncated TKD header")?;
        let raw = self.data.open_material(&key, anchor, &record[32..])?;
        let share = replica_tkd_share_from_vault_bytes(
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
        rep: &ReplicaTkdShare,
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
    ) -> Result<Option<TkdDerivedBinding>, String> {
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
                && frame.kind == NonceTombstoneKind::TkdSession
                && frame.key_slot == ThresholdKeySlot::Tkd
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
        let binding: TkdDerivedBinding = cbor2::from_slice(&raw).map_err(|e| e.to_string())?;
        check_binding(frame, &binding)?;
        Ok(Some(binding))
    }

    pub(crate) async fn record_frame_binding(
        &mut self,
        frame: &ConsumedNonceFrame,
        b: &TkdDerivedBinding,
    ) -> Result<(), String> {
        if self.latest_tkd_session(frame) != Some(*frame) {
            return Err("missing exact WAL reservation".into());
        }
        check_binding(frame, b)?;
        if let Some(prior) = self.frame_binding(frame)? {
            return if &prior == b {
                Ok(())
            } else {
                Err("TKD_DERIVED_BINDING_CONFLICT".into())
            };
        }
        if self.data.tkd_mp12_payload.is_some() {
            if self.data.epoch != frame.epoch
                || self
                    .legacy_owner
                    .is_some_and(|pin| pin != (frame.epoch, frame.key_id))
            {
                return Err("TKD_DERIVED_BINDING_CONFLICT".into());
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
        // Append hot-path BINDING strictly to the `O(1)` `scoped_runtime_wal` journal (`F-11`) so
        // derivations NEVER rewrite the full `Metadata` blob (`~350 B` append vs `O(N)` MB/s!).
        self.apply_scoped_runtime_mutations(&[(key.clone(), sealed)], &[], false)
            .await?;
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

    /// Scan live records, not the entire lifetime WAL. A missing or mismatched
    /// authorization must never turn into permission to drop dispute evidence.
    fn binding_at(&self, key: &SlotKey) -> Result<TkdDerivedBinding, String> {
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
    b: &TkdDerivedBinding,
) -> Result<(), String> {
    if frame.kind != NonceTombstoneKind::TkdSession
        || b.session_id != frame.primary_id
        || *b.decision != frame.binding_digest
        || b.epoch != frame.epoch
        || b.slot_id != u64::from(frame.bitmap)
    {
        return Err("TKD_DERIVED_BINDING_CONFLICT".into());
    }
    Ok(())
}

pub(super) fn watermark_key() -> U64 {
    U64::new(122, 0)
}

impl<E: StorageContext> IsolatedSignerVault<E> {
    pub(crate) fn imported_mode(&self) -> bool {
        self.data.key_slot == ThresholdKeySlot::Tkd && self.data.tkd_mp12_payload.is_none()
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
        let anchor = record.get(..32).ok_or("truncated TKD header")?;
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
                        if verify_tkd_vault_bytes_and_anchor_commitment(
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
                if verify_tkd_vault_bytes_and_anchor_commitment(epoch, self.data.node_id, &raw)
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

    pub(crate) fn has_legacy_tkd_bindings(&self) -> bool {
        self.vault_meta.as_ref().is_some_and(|meta| {
            meta.keys()
                .any(|k| k.prefix() == TKD_DERIVED_BINDING_PREFIX || k.prefix() == 121)
        })
    }

    pub(crate) async fn checkpoint_accounting(
        &mut self,
        h: u64,
        digest: [u8; 32],
        usage: &rta_core::threshold::Accounting,
        scope: [u8; 32],
    ) -> Result<(), String> {
        let epoch = self.data.epoch;
        let slots = usage
            .tkd_epoch_used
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
                // `P2-1`: A retired legacy `K_0` vault (`erase_superseded` cleared `tkd_mp12_payload`
                // while retaining its `U64(0, 2)` monotonic `used` watermark and/or legacy
                // `TKD_DERIVED_BINDING_PREFIX` records) must keep advancing with `usage.master.used`
                // so expired `DISPUTE_PROOF` records can be reclaimed without triggering rollback errors.
                let prior_used = self.verified_checkpoint()?.map_or(0, |c| c.2);
                let keep_used = if prior_used > 0 || self.has_legacy_tkd_bindings() {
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
            || usage > rta_core::threshold::MASTER_LIMIT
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
            return Err("TKD master watermark rollback".into());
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
#[path = "signer_tkd_masters/tests/mod.rs"]
mod tests;
