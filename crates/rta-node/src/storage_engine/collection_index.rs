//! Secondary Ordered Collection Prefix Index (`Phase 3A` — Paginated Range Scans + `StateDb` Proofs).
//!
//! Consensus `StateDb` hashes keys uniformly (`Sha256("RTA-STATE-V8|APPR|" || ...)`) to prevent
//! adversarial partition prefix hotspots across `16,777,216` (`P = 3`) / `65,536` (`P = 2`) prefix
//! buckets. To support deterministic lexicographic `record_key` enumeration and cursor pagination
//! within any `(ns_owner, collection_slug, slot)` collection without sacrificing uniform consensus
//! hashing, `StorageEngine` maintains an append-only journaled secondary ordered index:
//! - Maps prefix-free composite key `(owner_scope || slug_len_be16 || slug || slot_u8 || record_key)`
//!   -> `state_key ([u8; 32])`, plus reverse `HashMap<[u8; 32], Vec<u8>>` for `O(1)` deletion handling.
//! - Rebuilds on legacy/window-B upgrades by scanning `StateDb::stream_range(..)` and filtering
//!   the `64 B` `FixedStateLeafV1` tag header (`TAG_APP_RECORD`) *before* touching `ExternalValueStore`
//!   (`Freezer`), skipping 100% of non-record state rows without external disk reads.
//! - Pairs every returned `record_key` with a cryptographic `VerifiableStateProof::Inclusion`
//!   anchored to `CommitAnchor.state_root`.

use super::{
    value_store::ExternalValueStore, CommitAnchor, StateDb, StorageEngine, VerifiableStateProof,
    MAX_MTC_AUX_BYTES,
};
use cbor2::Cbor;
use commonware_parallel::Strategy;
use commonware_runtime::{buffer::paged::CacheRef, ReadOptions, Spawner, Supervisor};
use commonware_storage::{
    journal::contiguous::{
        variable::{Config as VariableJournalConfig, Journal as VariableJournal},
        Contiguous as _,
    },
    Context as StorageContext,
};
use commonware_utils::NZUsize;
use futures::{pin_mut, StreamExt};
use rta_core::{
    light_client::{decode_fixed_state_leaf_v1, DecodedFixedStateLeaf},
    records::{
        app_collection_state_key, AppValue, NamespaceOwner, FORMAL_SLOT, STAGED_SLOT,
    },
    state_delta::{decode_state_db_entry, DecodedStateEntry, StateDelta, TAG_APP_RECORD},
};
use serde_bytes::{ByteArray, ByteBuf};
use std::{
    collections::{BTreeMap, HashMap},
    num::{NonZeroU64, NonZeroUsize},
    ops::Bound,
};

/// Maximum entries per `CollectionIndexJournalFrame::SnapshotChunk` (`<< 64 MiB` `MAX_MTC_AUX_BYTES`).
pub const COLLECTION_INDEX_SNAPSHOT_CHUNK_ENTRIES: usize = 16_384;

/// Maximum records returned per paginated [`StorageEngine::list_collection_records_verified`] call.
pub const MAX_COLLECTION_PAGE_LIMIT: usize = 256;

/// One authenticated collection record item returned by [`StorageEngine::list_collection_records_verified`].
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct VerifiedCollectionRecordItem {
    #[cbor(key = 1)]
    pub record_key: ByteBuf,
    #[cbor(key = 2)]
    pub state_key: ByteArray<32>,
    #[cbor(key = 3)]
    pub proof: VerifiableStateProof,
}

/// Paginated, cryptographically proven collection record listing anchored to [`CommitAnchor`].
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct VerifiedCollectionRecordPage {
    #[cbor(key = 1)]
    pub anchor: CommitAnchor,
    #[cbor(key = 2)]
    pub slot: u8,
    #[cbor(key = 3)]
    pub items: Vec<VerifiedCollectionRecordItem>,
    #[cbor(key = 4)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<ByteBuf>,
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
enum CollectionIndexJournalFrame {
    SnapshotBegin {
        #[cbor(key = 1)]
        height: u64,
        #[cbor(key = 2)]
        state_root: ByteArray<32>,
        #[cbor(key = 3)]
        chunk_count: u32,
    },
    SnapshotChunk {
        #[cbor(key = 1)]
        height: u64,
        #[cbor(key = 4)]
        chunk_idx: u32,
        #[cbor(key = 5)]
        entries: Vec<(ByteBuf, ByteArray<32>)>,
    },
    SnapshotCommit {
        #[cbor(key = 1)]
        height: u64,
        #[cbor(key = 2)]
        state_root: ByteArray<32>,
        #[cbor(key = 6)]
        total_entries: u64,
    },
    Delta {
        #[cbor(key = 1)]
        height: u64,
        #[cbor(key = 2)]
        state_root: ByteArray<32>,
        #[cbor(key = 7)]
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        upserts: Vec<(ByteBuf, ByteArray<32>)>,
        #[cbor(key = 8)]
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        deletes: Vec<ByteArray<32>>,
    },
}

/// Encodes a prefix-free collection+slot prefix `(owner_scope || slug_len_be16 || slug || slot_u8)`.
///
/// Because `slot` is strictly `0` (`FORMAL_SLOT`) or `1` (`STAGED_SLOT`), incrementing the final
/// byte of the returned prefix (`slot + 1`) yields the exact exclusive upper bound for all
/// `prefix || record_key` entries in `BTreeMap::range`.
pub fn encode_collection_slot_prefix(
    ns_owner: &NamespaceOwner,
    collection_slug: &str,
    slot: u8,
) -> Result<Vec<u8>, String> {
    if !matches!(slot, FORMAL_SLOT | STAGED_SLOT) {
        return Err(format!("invalid collection record slot {slot} (expected 0 or 1)"));
    }
    // Reuse consensus slug + owner validation rules identically:
    let _ = app_collection_state_key(ns_owner, collection_slug)?;
    let mut out = Vec::with_capacity(64);
    match ns_owner {
        NamespaceOwner::Account { owner_account } => {
            out.push(1u8);
            out.extend_from_slice(owner_account.as_bytes());
        }
        NamespaceOwner::SystemAuthority { authority_slug } => {
            out.push(2u8);
            out.extend_from_slice(&(authority_slug.len() as u16).to_be_bytes());
            out.extend_from_slice(authority_slug.as_bytes());
        }
    }
    out.extend_from_slice(&(collection_slug.len() as u16).to_be_bytes());
    out.extend_from_slice(collection_slug.as_bytes());
    out.push(slot);
    Ok(out)
}

pub fn encode_collection_record_sort_key(
    ns_owner: &NamespaceOwner,
    collection_slug: &str,
    slot: u8,
    record_key: &[u8],
) -> Result<Vec<u8>, String> {
    if !(1..=128).contains(&record_key.len()) {
        return Err(format!("invalid record_key length {}", record_key.len()));
    }
    let mut key = encode_collection_slot_prefix(ns_owner, collection_slug, slot)?;
    key.extend_from_slice(record_key);
    Ok(key)
}

fn sort_key_from_app_value(val: &AppValue) -> Result<Option<Vec<u8>>, String> {
    match val {
        AppValue::Collection(_) => Ok(None),
        AppValue::Record(r) => Ok(Some(encode_collection_record_sort_key(
            &r.ns_owner,
            &r.collection_slug,
            FORMAL_SLOT,
            &r.record_key,
        )?)),
        AppValue::Staged(s) => Ok(Some(encode_collection_record_sort_key(
            &s.ns_owner,
            &s.collection_slug,
            STAGED_SLOT,
            &s.record_key,
        )?)),
    }
}

/// Persistent + in-memory ordered secondary index for Verifiable Records collections (`Phase 3A`).
pub struct SecondaryCollectionIndex<E: StorageContext> {
    height: u64,
    state_root: [u8; 32],
    by_sort_key: BTreeMap<Vec<u8>, [u8; 32]>,
    by_state_key: HashMap<[u8; 32], Vec<u8>>,
    journal: Option<VariableJournal<E, Vec<u8>>>,
    dirty: bool,
}

impl<E: StorageContext + Spawner> SecondaryCollectionIndex<E> {
    #[allow(clippy::too_many_arguments)]
    pub async fn open_and_align<S: Strategy>(
        context: E,
        partition_prefix: &str,
        items_per_section: NonZeroU64,
        write_buf: NonZeroUsize,
        replay_buf: NonZeroUsize,
        page_cache: CacheRef,
        anchor: Option<&CommitAnchor>,
        db: &StateDb<E, S>,
        val_store: &ExternalValueStore<E>,
    ) -> Result<Self, String> {
        let journal = VariableJournal::<E, Vec<u8>>::init(
            context,
            VariableJournalConfig {
                partition: format!("{partition_prefix}-app-col-index-journal"),
                items_per_section,
                write_buffer: write_buf,
                replay_buffer: replay_buf,
                compression: None,
                codec_config: ((0..=MAX_MTC_AUX_BYTES).into(), ()),
                page_cache,
            },
        )
        .await
        .map_err(|e| format!("SecondaryCollectionIndex journal init failed: {e}"))?;

        let Some(anchor) = anchor else {
            return Ok(Self {
                height: 0,
                state_root: [0u8; 32],
                by_sort_key: BTreeMap::new(),
                by_state_key: HashMap::new(),
                journal: Some(journal),
                dirty: false,
            });
        };

        // Replay persisted frames up to `anchor.height`:
        let mut replayed: Option<(
            u64,
            [u8; 32],
            BTreeMap<Vec<u8>, [u8; 32]>,
            HashMap<[u8; 32], Vec<u8>>,
        )> = None;
        let mut pending_snap: Option<(
            u64,
            [u8; 32],
            u32,
            u32,
            BTreeMap<Vec<u8>, [u8; 32]>,
            HashMap<[u8; 32], Vec<u8>>,
        )> = None;
        let bounds = journal.bounds();
        if bounds.start < bounds.end {
            if let Ok(stream) = journal
                .replay(bounds, NZUsize!(64 * 1024), ReadOptions::default())
                .await
            {
                pin_mut!(stream);
                while let Some(Ok(batch)) = stream.next().await {
                    for raw in batch.items {
                        match cbor2::from_slice::<CollectionIndexJournalFrame>(&raw) {
                            Ok(CollectionIndexJournalFrame::SnapshotBegin {
                                height,
                                state_root,
                                chunk_count,
                            }) if height <= anchor.height => {
                                pending_snap = Some((
                                    height,
                                    *state_root,
                                    chunk_count,
                                    0,
                                    BTreeMap::new(),
                                    HashMap::new(),
                                ));
                            }
                            Ok(CollectionIndexJournalFrame::SnapshotChunk {
                                height,
                                chunk_idx,
                                entries,
                            }) => {
                                if let Some((
                                    h,
                                    _,
                                    total_chunks,
                                    ref mut next_idx,
                                    ref mut map,
                                    ref mut rev,
                                )) = pending_snap
                                {
                                    if h == height
                                        && chunk_idx == *next_idx
                                        && chunk_idx < total_chunks
                                    {
                                        for (sk_buf, state_k) in entries {
                                            let sk = sk_buf.into_vec();
                                            if let Some(prev_sk) = rev.insert(*state_k, sk.clone())
                                            {
                                                if prev_sk != sk {
                                                    map.remove(&prev_sk);
                                                }
                                            }
                                            map.insert(sk, *state_k);
                                        }
                                        *next_idx += 1;
                                    } else {
                                        pending_snap = None;
                                    }
                                }
                            }
                            Ok(CollectionIndexJournalFrame::SnapshotCommit {
                                height,
                                state_root,
                                total_entries,
                            }) => {
                                if let Some((h, sr, total_chunks, next_idx, map, rev)) =
                                    pending_snap.take()
                                {
                                    if h == height
                                        && sr == *state_root
                                        && next_idx == total_chunks
                                        && map.len() as u64 == total_entries
                                    {
                                        replayed = Some((h, sr, map, rev));
                                    }
                                }
                            }
                            Ok(CollectionIndexJournalFrame::Delta {
                                height,
                                state_root,
                                upserts,
                                deletes,
                            }) => {
                                pending_snap = None;
                                if let Some((ref mut h, ref mut sr, ref mut map, ref mut rev)) =
                                    replayed
                                {
                                    if height == *h + 1 && height <= anchor.height {
                                        for del_k in deletes {
                                            if let Some(old_sk) = rev.remove(del_k.as_ref()) {
                                                map.remove(&old_sk);
                                            }
                                        }
                                        for (sk_buf, state_k) in upserts {
                                            let sk = sk_buf.into_vec();
                                            if let Some(prev_sk) = rev.insert(*state_k, sk.clone())
                                            {
                                                if prev_sk != sk {
                                                    map.remove(&prev_sk);
                                                }
                                            }
                                            map.insert(sk, *state_k);
                                        }
                                        *h = height;
                                        *sr = *state_root;
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }
        }

        if let Some((h, sr, by_sort_key, by_state_key)) =
            replayed.filter(|(h, sr, _, _)| *h == anchor.height && *sr == *anchor.state_root)
        {
            return Ok(Self {
                height: h,
                state_root: sr,
                by_sort_key,
                by_state_key,
                journal: Some(journal),
                dirty: false,
            });
        }

        // Fast rebuild from `StateDb::stream_range(..)`: inspect the `64 B` `FixedStateLeafV1`
        // tag header first so non-`TAG_APP_RECORD` rows never touch `ExternalValueStore` (`Freezer`)!
        let mut by_sort_key = BTreeMap::new();
        let mut by_state_key = HashMap::new();
        if !db.is_empty() {
            let stream = db.stream_range(..);
            pin_mut!(stream);
            while let Some(item) = stream.next().await {
                let (k_fb, leaf_fb) =
                    item.map_err(|e| format!("SecondaryCollectionIndex rebuild scan failed: {e}"))?;
                let leaf_arr: &[u8; 64] = leaf_fb
                    .as_ref()
                    .try_into()
                    .map_err(|_| "StateDb FixedStateLeaf length != 64".to_string())?;
                let is_app_record = match decode_fixed_state_leaf_v1(leaf_arr)? {
                    DecodedFixedStateLeaf::Inline(s) => s.first() == Some(&TAG_APP_RECORD),
                    DecodedFixedStateLeaf::External { tag7, .. } => tag7 == (TAG_APP_RECORD & 0x7F),
                };
                if !is_app_record {
                    continue;
                }
                let key_arr: [u8; 32] = k_fb
                    .as_ref()
                    .try_into()
                    .map_err(|_| "StateDb key length != 32".to_string())?;
                let raw = val_store.resolve_leaf(&leaf_fb).await?;
                if let DecodedStateEntry::App(val) = decode_state_db_entry(&key_arr, &raw)? {
                    if let Some(sort_key) = sort_key_from_app_value(&val)? {
                        by_state_key.insert(key_arr, sort_key.clone());
                        by_sort_key.insert(sort_key, key_arr);
                    }
                }
            }
        }

        let mut built = Self {
            height: anchor.height,
            state_root: *anchor.state_root,
            by_sort_key,
            by_state_key,
            journal: Some(journal),
            dirty: false,
        };
        built.write_compacted_snapshot(true).await?;
        Ok(built)
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.by_sort_key.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.by_sort_key.is_empty()
    }

    #[inline]
    pub const fn is_dirty(&self) -> bool {
        self.dirty
    }

    /// Applies finalized `delta.app_rows` mutations at `(height, state_root)` and appends a
    /// compact journal delta (or compacts a full chunked snapshot on `compact_snapshot == true`).
    pub async fn apply_finalized_delta(
        &mut self,
        height: u64,
        state_root: [u8; 32],
        delta: &StateDelta,
        compact_snapshot: bool,
    ) -> Result<(), String> {
        let mut upserts = Vec::new();
        let mut deletes = Vec::new();
        for (&state_key, opt_val) in &delta.app_rows {
            match opt_val {
                Some(val) => {
                    if let Some(sort_key) = sort_key_from_app_value(val)? {
                        if let Some(prev_sort) =
                            self.by_state_key.insert(state_key, sort_key.clone())
                        {
                            if prev_sort != sort_key {
                                self.by_sort_key.remove(&prev_sort);
                            }
                        }
                        self.by_sort_key.insert(sort_key.clone(), state_key);
                        upserts.push((ByteBuf::from(sort_key), ByteArray::new(state_key)));
                    }
                }
                None => {
                    if let Some(old_sort) = self.by_state_key.remove(&state_key) {
                        self.by_sort_key.remove(&old_sort);
                        deletes.push(ByteArray::new(state_key));
                    }
                }
            }
        }
        self.height = height;
        self.state_root = state_root;

        if compact_snapshot {
            self.write_compacted_snapshot(true).await?;
        } else {
            // Append a compact frame on every block (even when no records changed, ~45 B) so
            // `open_and_align` replays contiguously across non-record blocks without falling back
            // to a full `StateDb::stream_range(..)` rebuild on restart.
            let frame = CollectionIndexJournalFrame::Delta {
                height,
                state_root: ByteArray::new(state_root),
                upserts,
                deletes,
            };
            let raw = cbor2::to_canonical_vec(&frame)
                .map_err(|e| format!("encode CollectionIndex Delta: {e}"))?;
            if raw.len() > MAX_MTC_AUX_BYTES {
                return Err(format!(
                    "CollectionIndex Delta frame ({} B) exceeds MAX_MTC_AUX_BYTES ({MAX_MTC_AUX_BYTES} B)",
                    raw.len()
                ));
            }
            let journal = self
                .journal
                .take()
                .ok_or("SecondaryCollectionIndex poisoned: journal missing")?;
            let (journal, _) = journal
                .append(&raw)
                .await
                .map_err(|e| format!("SecondaryCollectionIndex Delta append failed: {e}"))?;
            self.journal = Some(journal);
            self.dirty = true;
        }
        Ok(())
    }

    pub async fn write_compacted_snapshot(&mut self, sync_now: bool) -> Result<u64, String> {
        let all_entries: Vec<(ByteBuf, ByteArray<32>)> = self
            .by_sort_key
            .iter()
            .map(|(sk, state_k)| (ByteBuf::from(sk.clone()), ByteArray::new(*state_k)))
            .collect();
        let chunks: Vec<&[(ByteBuf, ByteArray<32>)]> = all_entries
            .chunks(COLLECTION_INDEX_SNAPSHOT_CHUNK_ENTRIES)
            .collect();
        let chunk_count = u32::try_from(chunks.len())
            .map_err(|_| "CollectionIndex snapshot chunk count overflow".to_string())?;
        let mut frames = Vec::with_capacity(chunks.len() + 2);
        frames.push(
            cbor2::to_canonical_vec(&CollectionIndexJournalFrame::SnapshotBegin {
                height: self.height,
                state_root: ByteArray::new(self.state_root),
                chunk_count,
            })
            .map_err(|e| format!("encode CollectionIndex SnapshotBegin: {e}"))?,
        );
        for (idx, chunk) in chunks.iter().enumerate() {
            frames.push(
                cbor2::to_canonical_vec(&CollectionIndexJournalFrame::SnapshotChunk {
                    height: self.height,
                    chunk_idx: idx as u32,
                    entries: chunk.to_vec(),
                })
                .map_err(|e| format!("encode CollectionIndex SnapshotChunk: {e}"))?,
            );
        }
        frames.push(
            cbor2::to_canonical_vec(&CollectionIndexJournalFrame::SnapshotCommit {
                height: self.height,
                state_root: ByteArray::new(self.state_root),
                total_entries: all_entries.len() as u64,
            })
            .map_err(|e| format!("encode CollectionIndex SnapshotCommit: {e}"))?,
        );

        let mut journal = self
            .journal
            .take()
            .ok_or("SecondaryCollectionIndex poisoned: journal missing")?;
        let mut first_pos = None;
        for fb in &frames {
            let (next_j, pos) = journal
                .append(fb)
                .await
                .map_err(|e| format!("SecondaryCollectionIndex snapshot append failed: {e}"))?;
            journal = next_j;
            if first_pos.is_none() {
                first_pos = Some(pos);
            }
        }
        let start_pos = first_pos.expect("at least SnapshotBegin + SnapshotCommit");
        if sync_now {
            journal = journal
                .sync()
                .await
                .map_err(|e| format!("SecondaryCollectionIndex snapshot sync failed: {e}"))?;
            self.dirty = false;
        } else {
            self.dirty = true;
        }
        let (journal, _) = journal
            .prune(start_pos)
            .await
            .map_err(|e| format!("SecondaryCollectionIndex journal prune failed: {e}"))?;
        self.journal = Some(journal);
        Ok(start_pos)
    }

    pub async fn flush(&mut self) -> Result<(), String> {
        if !self.dirty {
            return Ok(());
        }
        let journal = self
            .journal
            .take()
            .ok_or("SecondaryCollectionIndex poisoned: journal missing")?;
        let journal = journal
            .sync()
            .await
            .map_err(|e| format!("SecondaryCollectionIndex flush failed: {e}"))?;
        self.journal = Some(journal);
        self.dirty = false;
        Ok(())
    }

    /// Queries up to `limit` (`1..=MAX_COLLECTION_PAGE_LIMIT`) records in deterministic
    /// lexicographic `record_key` order for `(ns_owner, collection_slug, slot)` strictly after
    /// `cursor_after`, returning `(items, next_cursor)`.
    pub fn query_page(
        &self,
        ns_owner: &NamespaceOwner,
        collection_slug: &str,
        slot: u8,
        cursor_after: Option<&[u8]>,
        limit: usize,
    ) -> Result<(Vec<(Vec<u8>, [u8; 32])>, Option<Vec<u8>>), String> {
        let clamped = limit.clamp(1, MAX_COLLECTION_PAGE_LIMIT);
        let prefix = encode_collection_slot_prefix(ns_owner, collection_slug, slot)?;
        let lower = match cursor_after {
            Some(after) => {
                if after.len() > 128 {
                    return Err(format!("invalid cursor_after length {}", after.len()));
                }
                let mut start = prefix.clone();
                start.extend_from_slice(after);
                Bound::Excluded(start)
            }
            None => Bound::Excluded(prefix.clone()),
        };
        let mut upper_vec = prefix.clone();
        *upper_vec
            .last_mut()
            .expect("collection slot prefix non-empty") += 1;
        let upper = Bound::Excluded(upper_vec);

        let mut iter = self.by_sort_key.range((lower, upper));
        let mut page = Vec::with_capacity(clamped);
        for _ in 0..clamped {
            let Some((composite_key, &state_key)) = iter.next() else {
                break;
            };
            debug_assert!(composite_key.starts_with(&prefix));
            let record_key = composite_key[prefix.len()..].to_vec();
            page.push((record_key, state_key));
        }
        let has_more = iter.next().is_some();
        let next_cursor = if has_more {
            page.last().map(|(rk, _)| rk.clone())
        } else {
            None
        };
        Ok((page, next_cursor))
    }
}

impl<E: StorageContext + Spawner + Supervisor, S: Strategy> StorageEngine<E, S> {
    /// Lists up to `limit` (`1..=256`) Verifiable Records in `(ns_owner, collection_slug, slot)`
    /// in deterministic lexicographic `record_key` order after `cursor_after`, pairing every
    /// returned entry with an authoritative `StateDb` [`VerifiableStateProof::Inclusion`] anchored
    /// to [`CommitAnchor`] (`Phase 3A`).
    pub async fn list_collection_records_verified(
        &self,
        ns_owner: &NamespaceOwner,
        collection_slug: &str,
        slot: u8,
        cursor_after: Option<&[u8]>,
        limit: usize,
    ) -> Result<VerifiedCollectionRecordPage, String> {
        self.check_not_poisoned()?;
        let anchor = self
            .commit_anchor
            .clone()
            .ok_or_else(|| "store has no committed anchor yet".to_string())?;
        let idx = self.collection_index.as_ref().ok_or_else(|| {
            "COLLECTION_INDEX_DISABLED: restart validator with --enable-collection-index to serve /rpc/app-list/*".to_string()
        })?;
        let (rows, next_cursor) =
            idx.query_page(ns_owner, collection_slug, slot, cursor_after, limit)?;
        let mut items = Vec::with_capacity(rows.len());
        for (record_key, state_key) in rows {
            let (root, proof) = self.prove_state_key(&state_key).await?;
            if <[u8; 32]>::from(root) != *anchor.state_root {
                return Err("StateDb::root() mutated during collection page proof assembly".into());
            }
            if !matches!(proof, VerifiableStateProof::Inclusion { .. }) {
                return Err(
                    "SecondaryCollectionIndex desynchronized: indexed key proved excluded".into(),
                );
            }
            items.push(VerifiedCollectionRecordItem {
                record_key: ByteBuf::from(record_key),
                state_key: ByteArray::new(state_key),
                proof,
            });
        }
        Ok(VerifiedCollectionRecordPage {
            anchor,
            slot,
            items,
            next_cursor: next_cursor.map(ByteBuf::from),
        })
    }
}
