//! Independent, epoch-bound slot envelopes. Publish the epoch header last.
//! Candidate and active slots may coexist until finality selects a commitment.
use super::*;
use qtn_core::pq_vetkd::{split_vetkd_provisioning, ReplicaVetKdShare};

pub(super) type SlotKey = commonware_utils::sequence::fixed_bytes::FixedBytes<49>;
type SlotStore<E> = Metadata<E, SlotKey, Vec<u8>>;

fn slot_key(epoch: u64, slot: u64, commitment: &[u8; 32]) -> SlotKey {
    let mut key = [0; 49];
    key[0] = 42; // epoch-local material, disjoint from nonce and delivery keys
    key[1..9].copy_from_slice(&epoch.to_be_bytes());
    key[9..17].copy_from_slice(&slot.to_be_bytes());
    key[17..].copy_from_slice(commitment);
    SlotKey::new(key)
}

const PUBLIC_LEN: usize = qtn_core::pq_vetkd::VETKD_SLOT_PUBLIC_BYTES;

fn save<E: StorageContext>(
    store: &mut SlotStore<E>,
    data: &SignerVaultData,
    slot: u64,
    commitment: &[u8; 32],
    public: &[u8],
    raw: &[u8],
) -> Result<(), String> {
    if public.len() != PUBLIC_LEN {
        return Err("wrong slot public length".into());
    }
    let key = slot_key(data.epoch, slot, commitment);
    if let Some(old) = store.get(&key) {
        // A retry may retain an old opening but must never overwrite it.
        if old.get(..PUBLIC_LEN) != Some(public)
            || data
                .open_material(&key, public, &old[PUBLIC_LEN..])?
                .as_slice()
                != raw
        {
            return Err("conflicting vetKD slot".into());
        }
    } else {
        let mut record = public.to_vec();
        record.extend(data.seal_material(&key, public, raw)?);
        store.put(key, record);
    }
    Ok(())
}

pub(super) async fn provision<E: StorageContext>(
    store: &mut Option<SlotStore<E>>,
    data: &mut SignerVaultData,
    poisoned: Option<&mut bool>,
) -> Result<(), String> {
    let Some(raw) = data.vetkd_mp12_payload.as_ref() else {
        return Ok(());
    };
    let entries = store.as_mut().ok_or("missing vetKD slot partition")?;
    let mut header =
        split_vetkd_provisioning(data.epoch, data.node_id, raw, |id, com, public, bytes| {
            save(entries, data, id, com, public, bytes)
        })?;
    if let Some(p) = poisoned {
        *p = true;
        sync(store).await?;
        *p = false;
    } else {
        sync(store).await?;
    }
    if let Some(mut old) = data
        .vetkd_mp12_payload
        .replace(ByteBuf::from(std::mem::take(&mut *header)))
    {
        old.as_mut().zeroize();
    }
    Ok(())
}

pub(super) async fn sync<E: StorageContext>(
    store: &mut Option<SlotStore<E>>,
) -> Result<(), String> {
    let entries = store.take().ok_or("missing vetKD slot partition")?;
    *store = Some(
        entries
            .sync()
            .await
            .map_err(|e| format!("sync vetKD slots: {e}"))?,
    );
    Ok(())
}

impl<E: StorageContext> IsolatedSignerVault<E> {
    pub(super) fn legacy_slot_locations(&self) -> BTreeSet<(u64, u64)> {
        self.vetkd_slots
            .iter()
            .flat_map(|store| store.keys())
            .filter_map(|key| {
                let k: &[u8] = key.as_ref();
                (k[0] == 42).then(|| {
                    (
                        u64::from_be_bytes(k[1..9].try_into().unwrap()),
                        u64::from_be_bytes(k[9..17].try_into().unwrap()),
                    )
                })
            })
            .collect()
    }

    pub(crate) async fn save_pool_slots(
        &mut self,
        rep: &ReplicaVetKdShare,
        start: u64,
        end: u64,
    ) -> Result<(), String> {
        self.check_not_poisoned()?;
        if rep.node_id != self.data.node_id || rep.epoch != self.data.epoch || start >= end {
            return Err("wrong vetKD slot batch".into());
        }
        let store = self.vetkd_slots.as_mut().ok_or("missing slot partition")?;
        for id in start..end {
            let commitment = rep
                .public_anchor
                .perturb_commitments
                .get(&id)
                .ok_or("missing slot commitment")?;
            save(
                store,
                &self.data,
                id,
                commitment,
                &rep.public_anchor.pool_v_off_packed[&id],
                &rep.encode_vault_slot(id)?,
            )?;
        }
        self.poisoned = true;
        sync(&mut self.vetkd_slots).await?;
        self.poisoned = false;
        Ok(())
    }

    pub(crate) fn restore_public_slots(&self, rep: &mut ReplicaVetKdShare) -> Result<(), String> {
        let store = self.vetkd_slots.as_ref().ok_or("missing slot store")?;
        let epoch = rep.epoch;
        rep.public_anchor.restore_public_slots(|id, com| {
            store
                .get(&slot_key(epoch, id, com))
                .and_then(|v| v.get(..PUBLIC_LEN))
                .map(|v| v.to_vec())
        })
    }

    pub(crate) fn has_slot_record(&self, rep: &ReplicaVetKdShare, id: u64) -> bool {
        rep.public_anchor
            .perturb_commitments
            .get(&id)
            .is_some_and(|com| {
                self.vetkd_slots
                    .as_ref()
                    .is_some_and(|m| m.get(&slot_key(rep.epoch, id, com)).is_some())
            })
    }

    pub(crate) async fn open_reserved_slot(
        &self,
        rep: &ReplicaVetKdShare,
        frame: &ConsumedNonceFrame,
    ) -> Result<(), String> {
        self.check_not_poisoned()?;
        if frame.kind != NonceTombstoneKind::VetKdSession
            || self.latest_vetkd_session(frame) != Some(*frame)
            || frame.epoch != rep.epoch
            || frame.key_id != rep.mpk.master_key_id()?
            || rep.node_id != self.data.node_id
        {
            return Err("missing matching vetKD slot reservation".into());
        }
        let id = u64::from(frame.bitmap);
        let com = rep
            .public_anchor
            .perturb_commitments
            .get(&id)
            .ok_or("unanchored vetKD slot")?;
        if self.data.vetkd_mp12_payload.is_none() {
            return self.open_imported_slot(rep, frame, com).await;
        }
        let key = slot_key(rep.epoch, id, com);
        let record = self
            .vetkd_slots
            .as_ref()
            .and_then(|m| m.get(&key))
            .ok_or("missing vetKD slot")?;
        let public = record.get(..PUBLIC_LEN).ok_or("truncated vetKD record")?;
        let raw = self
            .data
            .open_material(&key, public, &record[PUBLIC_LEN..])?;
        rep.load_vault_slot(id, &raw)
    }

    pub(super) async fn erase_vetkd_epoch(&mut self, epoch: u64) -> Result<(), String> {
        let store = self.vetkd_slots.as_mut().ok_or("missing slot partition")?;
        let keys: Vec<_> = store
            .keys()
            .filter(|k| k.as_ref()[0] == 42 && k.as_ref()[1..9] == epoch.to_be_bytes())
            .cloned()
            .collect();
        if !keys.is_empty() {
            for key in keys {
                store.remove(&key);
            }
            self.poisoned = true;
            sync(&mut self.vetkd_slots).await?;
            self.poisoned = false;
        }
        self.erase_scoped_epoch(epoch).await?;
        Ok(())
    }

    /// A holder is often outside the selected quorum. Remember the first
    /// certified observation of an allocated prefix so those slots and
    /// abandoned reservations can also be collected after the attempt TTL.
    pub(super) fn observe_legacy_slot_usage(
        &mut self,
        epoch: u64,
        h: u64,
        used: u64,
    ) -> Result<(), String> {
        if used == 0 || self.data.key_slot != ThresholdKeySlot::VetKd || self.data.epoch != epoch {
            return Ok(());
        }
        let meta = self.vault_meta.as_mut().ok_or("missing vault")?;
        let key = U64::new(121, epoch);
        if meta.get(&key).is_none() {
            meta.put(key, [h.to_be_bytes(), used.to_be_bytes()].concat());
        }
        Ok(())
    }

    pub(super) async fn expire_vetkd_slots(
        &mut self,
        h: u64,
        observed: Option<([u8; 32], u64)>,
    ) -> Result<(), String> {
        if self.data.key_slot != ThresholdKeySlot::VetKd {
            return Ok(());
        }
        if self.imported_mode() {
            self.expire_imported_slots(h, observed).await?;
            // `P2-1`: A retired legacy `K_0` vault has `vetkd_mp12_payload == None` (so
            // `imported_mode()` is true), yet still carries legacy `VETKD_DERIVED_BINDING_PREFIX`
            // bindings and archived `DISPUTE_PROOF` blobs in `vault_meta`; fall through whenever
            // any legacy binding/watermark remains so expired `K_0` proofs are reclaimed cleanly.
            if !self.has_legacy_vetkd_bindings() {
                return Ok(());
            }
        }
        let meta = self.vault_meta.as_ref().ok_or("missing vault")?;
        let mut expired = BTreeSet::new();
        let mut expired_frames = Vec::new();
        let mut unreserved = BTreeSet::new();
        let mut retained = BTreeSet::new();
        let epoch = self.data.epoch;
        let watermark = U64::new(121, epoch);
        let mut before = 0;
        if let Some(raw) = meta.get(&watermark) {
            if raw.len() != 16 {
                return Err("invalid slot watermark".into());
            }
            let seen = u64::from_be_bytes(raw[..8].try_into().unwrap());
            if h > seen.saturating_add(qtn_core::threshold::ATTEMPT_TTL) {
                before = u64::from_be_bytes(raw[8..].try_into().unwrap());
            }
        }
        for k in meta
            .keys()
            .filter(|k| k.prefix() == VETKD_DERIVED_BINDING_PREFIX)
        {
            let b = self
                .read_legacy_binding(k.value())?
                .ok_or("missing binding")?;
            if h > b.retain_through {
                if let Some(frame) = self.find_legacy_reservation(&b)? {
                    expired_frames.push(frame);
                } else {
                    unreserved.insert(b.session_id);
                }
                expired.insert((b.epoch, b.slot_id, b.session_id));
            } else {
                retained.insert((b.epoch, b.slot_id));
            }
        }
        if expired.is_empty() && before == 0 {
            return Ok(());
        }
        self.check_unreserved_legacy_evidence(&unreserved).await?;
        let store = self.vetkd_slots.as_mut().ok_or("missing slot partition")?;
        let retired: BTreeSet<_> = expired_frames
            .iter()
            .map(|f| (f.epoch, u64::from(f.bitmap)))
            .collect();
        let keys: Vec<_> = store
            .keys()
            .filter(|key| {
                let k: &[u8] = key.as_ref();
                if k[0] != 42 {
                    return false;
                }
                let pair = (
                    u64::from_be_bytes(k[1..9].try_into().unwrap()),
                    u64::from_be_bytes(k[9..17].try_into().unwrap()),
                );
                (retired.contains(&pair) || (pair.0 == epoch && pair.1 < before))
                    && !retained.contains(&pair)
            })
            .cloned()
            .collect();
        let mut closed: BTreeSet<_> = expired_frames
            .iter()
            .map(|f| (f.epoch, f.key_id, f.bitmap))
            .collect();
        if !keys.is_empty() {
            for key in keys {
                let raw: &[u8] = key.as_ref();
                let e = u64::from_be_bytes(raw[1..9].try_into().unwrap());
                let id = u64::from_be_bytes(raw[9..17].try_into().unwrap());
                store.remove(&key);
                if let Ok(slot) = u32::try_from(id) {
                    for (&(_, _, master), _) in self
                        .journal_index
                        .epoch_slots
                        .range((e, slot, [0; 32])..=(e, slot, [255; 32]))
                    {
                        closed.insert((e, master, slot));
                    }
                }
                if let Some(c) = self
                    .cached_vetkd_share
                    .as_ref()
                    .filter(|c| c.share.epoch == e)
                {
                    let mut rt = c
                        .share
                        .runtime_slots
                        .lock()
                        .map_err(|_| "poisoned slot cache")?;
                    rt.loaded_spill_cache.remove(&id);
                    rt.detached_slots.remove(&id);
                }
            }
            self.poisoned = true;
            sync(&mut self.vetkd_slots).await?;
            self.poisoned = false;
        }
        if before > 0 {
            self.vault_meta
                .as_mut()
                .ok_or("missing vault")?
                .remove(&watermark);
        }
        for f in &expired_frames {
            self.remove_dispute_blobs_for_frame(f).await?;
        }
        let meta = self.vault_meta.as_mut().ok_or("missing vault")?;
        for (_, _, sid) in expired {
            meta.remove(&Self::vetkd_binding_meta_key(sid));
            meta.remove(&U64::new(VETKD_BINDING_OWNER_PREFIX, sid));
        }
        for (epoch, master, slot) in closed {
            self.prune_delivery_slot(epoch, master, slot)?;
        }
        Ok(())
    }
}
