use super::*;

impl<E: StorageContext> IsolatedSignerVault<E> {
    pub(super) async fn write_slot_chunk_blob(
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

    pub(super) async fn read_slot_from_chunk_blob(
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
    pub(super) async fn unlink_slot_chunks(&mut self, chunks: Vec<(u64, [u8; 32], u32)>) {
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
    pub(super) async fn stream_scoped_master(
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
}
