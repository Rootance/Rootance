use super::*;

impl<E: StorageContext> IsolatedSignerVault<E> {
    fn dispute_key(tag: u8, f: &ConsumedNonceFrame) -> SlotKey {
        address(tag, f.epoch, f.primary_id, &f.key_id)
    }

    pub(super) async fn write_dispute_blob(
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

    pub(super) async fn read_dispute_blob(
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

    pub(in crate::signer_vault) fn stage_pending_dispute_unlinks_in_meta(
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
    pub(super) async fn drain_dispute_unlinks(&mut self) -> Result<RotationCleanup, String> {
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

    pub(in crate::signer_vault) async fn remove_dispute_blobs_for_frame(
        &self,
        f: &ConsumedNonceFrame,
    ) -> Result<(), String> {
        let binding = address(BINDING, f.epoch, f.primary_id, &f.key_id);
        self.remove_dispute_blobs(&binding).await
    }

    // Binding deletion is already durable. On a crash before the retry marker is
    // committed, the open-time orphan scan also finds both types of orphaned blob.
    pub(super) async fn cleanup_expired_disputes<'a>(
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
}
