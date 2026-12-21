use super::*;

impl<E: StorageContext> IsolatedSignerVault<E> {
    /// A certified prefix is epoch-local. Keep its first observation until
    /// the attempt deadline passes, even if other masters advance faster.
    /// Delete each expired binding and slot index entry in the same Metadata
    /// sync, then reclaim empty slot chunk blobs from disk.
    pub(in crate::signer_vault) async fn expire_imported_slots(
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
}
