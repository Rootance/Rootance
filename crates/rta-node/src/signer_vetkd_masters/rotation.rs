use super::*;

impl<E: StorageContext> IsolatedSignerVault<E> {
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
}
