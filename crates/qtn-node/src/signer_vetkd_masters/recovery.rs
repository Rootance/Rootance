use super::*;

impl<E: StorageContext> IsolatedSignerVault<E> {
    pub(super) fn epoch_legacy_owner(&self, epoch: u64) -> Option<[u8; 32]> {
        [self.legacy_owner, self.staged_legacy_owner]
            .into_iter()
            .flatten()
            .find_map(|(header_epoch, owner)| (header_epoch == epoch).then_some(owner))
    }

    pub(super) fn stored_legacy_owner(&self, sid: u64) -> Result<Option<[u8; 32]>, String> {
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

    pub(in crate::signer_vault) fn resolve_legacy_owner(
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
    pub(in crate::signer_vault) async fn recover_legacy_binding_owners(&mut self) -> Result<(), String> {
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

    pub(in crate::signer_vault) fn find_legacy_reservation(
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

    pub(in crate::signer_vault) fn legacy_binding_for_frame(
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

    /// The durable retirement marker is the commit point. A crash after its sync
    /// can leave hot records behind. Finish that deletion before opening bindings.
    pub(in crate::signer_vault) async fn recover_scoped_retirements(&mut self) -> Result<(), String> {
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
    pub(in crate::signer_vault) fn load_scoped_indices(&mut self) -> Result<(), String> {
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
    pub(in crate::signer_vault) fn hydrate_scoped_cache(&mut self) -> Result<(), String> {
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
    pub(in crate::signer_vault) async fn reconcile_scoped_storage_on_open(&mut self) -> Result<(), String> {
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
}
