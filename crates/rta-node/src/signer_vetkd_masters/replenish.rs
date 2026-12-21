use super::*;

impl<E: StorageContext> IsolatedSignerVault<E> {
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
        use rta_core::pq_vetkd::VETKD_RESHARE_SELFTEST_SLOT_ID;
        let expected_voff_bytes = rta_core::pq_vetkd::VETKD_SLOT_PUBLIC_BYTES;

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

    pub(super) fn open_staged_header(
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
        use rta_core::pq_vetkd::VETKD_RESHARE_SELFTEST_SLOT_ID;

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
        use rta_core::pq_vetkd::VETKD_RESHARE_SELFTEST_SLOT_ID;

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
}
