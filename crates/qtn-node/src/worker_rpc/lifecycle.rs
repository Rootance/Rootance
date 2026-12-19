//! Apply finalized master registrations, handovers and retirements to local custody.
use super::*;
use sha3::Digest as _;

impl WorkerNetwork {
    /// The worker reads only locally provisioned, encrypted candidates. The driver
    /// cannot supply private material or authorize a cutover through a pipe message.
    pub(super) async fn reconcile_scoped_lifecycle<E: Context>(
        &self,
        v: &mut IsolatedSignerVault<E>,
        pass: &[u8],
    ) -> Result<ReconcileOutcome, String> {
        use crate::signer_vault::{decrypt_vault_bytes, SignerVaultData, VAULT_KDF_ROUNDS};
        use qtn_core::pq_vetkd::{
            protocol::epoch_pair_commitment, replica_vetkd_share_from_vault_bytes,
        };
        if !v.imported_mode() || v.pending_rotation()?.is_some() {
            return Ok(ReconcileOutcome::Unchanged);
        }
        let Some(base) = self.beacon_dir.as_deref().and_then(|dir| dir.parent()) else {
            return Ok(ReconcileOutcome::Unchanged);
        };
        let dir = base.join("masters");
        if !dir.is_dir() {
            return Ok(ReconcileOutcome::Unchanged);
        }
        let node = v.data.node_id;
        let (head, proofs) = self.fresh(
            v,
            0,
            action_digest("ScopedMasterLifecycle", node, &[0; 32])?,
        )?;
        let DecodedStateEntry::CommitteeEpoch(state) =
            head.lookup(&proofs, comm_state_key(Slot::VetKd))?
        else {
            return Err("missing finalized committee".into());
        };
        let DecodedStateEntry::Global(global) = head.lookup(&proofs, global_state_key())? else {
            return Err("missing authenticated global state".into());
        };
        let (height, digest) = head.checkpoint();
        if !global.threshold_accounting.signed_genesis
            || global.height != height
            || state.epoch < v.data.epoch
        {
            return Err("invalid master lifecycle head".into());
        }
        global
            .threshold_accounting
            .require_active(Some(&state), Slot::VetKd)?;
        let Some(acct) = state.members.get(&node) else {
            return Ok(ReconcileOutcome::Unchanged);
        };
        let DecodedStateEntry::L2Signer(reg) = head.lookup(&proofs, signer_state_key(acct))? else {
            return Err("missing finalized master owner".into());
        };
        if !reg.active
            || *reg.auth_pk
                != *MlDsa65PrivateKey::from_seed_bytes(*v.data.auth_sk_seed).raw_pk_bytes()
        {
            return Ok(ReconcileOutcome::Unchanged);
        }
        let Some(DecodedStateEntry::VetKdDirectory(directory)) =
            head.lookup_optional(&proofs, vetkd_directory_state_key())?
        else {
            return Ok(ReconcileOutcome::Unchanged);
        };
        let rotating = state.epoch != v.data.epoch;
        if rotating
            && Self::outgoing_beacon_round_in_flight(
                &head,
                &proofs,
                Slot::VetKd,
                v.data.epoch,
                node,
                &global,
            )?
        {
            return Ok(ReconcileOutcome::DeferredForBeacon);
        }
        let mut changed = false;
        if let Some((_, _, _, scope)) = v.verified_checkpoint()? {
            let marks = v.checkpointed_imports()?;
            for id in marks {
                if id == self.genesis.vetkd_mpk.master_key_id()?
                    || directory.entries.iter().any(|m| *m.master_key_id == id)
                {
                    continue;
                }
                head.still_fresh()?;
                v.checkpoint(height, digest, 0, scope).await?;
                match v.retire_imported_vetkd_master(&id, height).await {
                    Ok(()) => changed = true,
                    Err(e) if e == "VETKD_DISPUTE_RETENTION" => {}
                    Err(e) => return Err(e),
                }
            }
        }
        let mut inputs = Vec::new();
        let mut published = Vec::new();
        let mut transport: Option<SignerVaultData> = None;
        let expected_ek = state.transport_keys.get(&node).unwrap_or(&reg.kem_ek);
        for item in &directory.entries {
            let id = *item.master_key_id;
            if item.activated_epoch != state.epoch {
                // Committee activation can precede the batch operation.
                return Ok(ReconcileOutcome::Unchanged);
            }
            let path = dir.join(format!("epoch-{}-{}.vault", state.epoch, hex::encode(id)));
            let installed = !rotating && v.has_imported_master(&id)?;
            if installed && !path.try_exists().map_err(|e| e.to_string())? {
                continue;
            }
            let DecodedStateEntry::VetKdMaster(rec) =
                head.lookup(&proofs, vetkd_master_state_key(&id))?
            else {
                return Err("missing finalized master".into());
            };
            rec.order_committee(&state)?;
            let expected = **rec
                .anchor_commitments
                .get(&node)
                .ok_or("missing member anchor")?;
            let metadata = std::fs::symlink_metadata(&path)
                .map_err(|e| format!("master candidate {}: {e}", path.display()))?;
            if !metadata.is_file() || metadata.len() > 32 * 1024 * 1024 {
                return Err("invalid local master candidate".into());
            }
            let sealed = std::fs::read(&path).map_err(|e| e.to_string())?;
            let mut data = decrypt_vault_bytes(&sealed, pass, VAULT_KDF_ROUNDS)?;
            let file_digest = sha3::Sha3_256::digest(&sealed);
            if data.node_id != node
                || data.epoch != state.epoch
                || data.key_slot != Slot::VetKd
                || data.auth_sk_seed != v.data.auth_sk_seed
                || &data.kem_ek != expected_ek
                || (!rotating
                    && (data.kem_ek != v.data.kem_ek
                        || data.kem_dk != v.data.kem_dk
                        || data.pairwise_seeds != v.data.pairwise_seeds))
                || transport.as_ref().is_some_and(|t| {
                    t.kem_dk != data.kem_dk || t.pairwise_seeds != data.pairwise_seeds
                })
            {
                return Err("master candidate identity mismatch".into());
            }
            let mpk = rec.mpk.for_epoch(&state)?;
            let share = replica_vetkd_share_from_vault_bytes(
                node,
                state.epoch,
                &mpk,
                data.vetkd_mp12_payload
                    .as_deref()
                    .ok_or("missing encrypted candidate share")?,
                data.pairwise_prf_book(),
            )?;
            if share.public_anchor.anchor_commitment(state.epoch, node)? != expected
                || rec.pool_capacity() > 4096
                || !(0..rec.pool_capacity()).all(|slot| share.perturbation_pool.contains_key(&slot))
            {
                return Err("master candidate anchor or slot mismatch".into());
            }
            for (&pair, root) in &rec.pair_commitments {
                if pair.0 != node && pair.1 != node {
                    continue;
                }
                let peer = if pair.0 == node { pair.1 } else { pair.0 };
                let seed = share.prf_book.peer_seed(peer).ok_or("missing pair seed")?;
                if epoch_pair_commitment(&self.genesis.chain_id, &id, state.epoch, pair, 1, seed)?
                    != **root
                {
                    return Err("master candidate pair mismatch".into());
                }
            }
            if let Some(raw) = data.vetkd_mp12_payload.as_mut() {
                raw.as_mut().zeroize();
            }
            // A crash after import but before unlink leaves the sealed input behind.
            // Validate it again without re-installing a consumed slot.
            if installed {
                if v.imported_commitment(&id)? != expected {
                    return Err("installed master differs from candidate".into());
                }
            } else {
                transport = Some(data);
                inputs.push((id, expected, share));
            }
            published.push((path, file_digest));
        }
        head.still_fresh()?;
        let rho = &self.genesis.vetkd_mpk.rho_a;
        if rotating {
            if let Some(data) = transport {
                let refs: Vec<_> = inputs
                    .iter()
                    .map(|(id, anchor, share)| (*id, *anchor, share))
                    .collect();
                let seeds = data
                    .pairwise_seeds
                    .iter()
                    .map(|(&id, seed)| (id, **seed))
                    .collect();
                let ek = data
                    .kem_ek
                    .as_slice()
                    .try_into()
                    .map_err(|_| "invalid new EK")?;
                let dk = data
                    .kem_dk
                    .as_slice()
                    .try_into()
                    .map_err(|_| "invalid new DK")?;
                v.rotate_scoped_masters_batch(
                    state.epoch,
                    *data.share_salt,
                    seeds,
                    ek,
                    zeroize::Zeroizing::new(dk),
                    rho,
                    &refs,
                    pass,
                )
                .await?;
                changed = true;
            }
        } else {
            for (id, anchor, share) in &inputs {
                v.import_vetkd_master(id, rho, anchor, share).await?;
                changed = true;
            }
        }
        let needs_sync = changed || !published.is_empty();
        for (path, expected) in published {
            let current = std::fs::read(&path).map_err(|e| e.to_string())?;
            if sha3::Sha3_256::digest(current) != expected {
                return Err("master candidate changed during publication".into());
            }
            std::fs::remove_file(path)
                .map_err(|e| format!("committed master candidate cleanup: {e}"))?;
        }
        if needs_sync {
            std::fs::File::open(dir)
                .and_then(|d| d.sync_all())
                .map_err(|e| e.to_string())?;
        }
        Ok(if changed {
            ReconcileOutcome::Updated
        } else {
            ReconcileOutcome::Unchanged
        })
    }
}
