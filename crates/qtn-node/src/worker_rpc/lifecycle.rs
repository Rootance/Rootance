//! Apply finalized master registrations, handovers and retirements to local custody.
use super::*;
use crate::signer_vault::decrypt_vault_bytes;
use qtn_core::pq_vetkd::{
    lifecycle::MasterLifecycleStatus, protocol::epoch_pair_commitment,
    replica_vetkd_share_from_vault_bytes, ReplicaVetKdShare,
};
use sha3::Digest as _;
use std::path::{Path, PathBuf};

struct Candidate {
    path: PathBuf,
    digest: Hash,
    data: SignerVaultData,
}

impl Candidate {
    fn read(path: PathBuf, pass: &[u8], rounds: u32) -> Result<Option<Self>, String> {
        let metadata = match std::fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(format!("{}: {e}", path.display())),
        };
        if !metadata.is_file() || metadata.len() > 32 * 1024 * 1024 {
            return Err("invalid local master candidate".into());
        }
        let sealed = std::fs::read(&path).map_err(|e| e.to_string())?;
        let data = decrypt_vault_bytes(&sealed, pass, rounds)?;
        Ok(Some(Self {
            path,
            digest: sha3::Sha3_256::digest(&sealed).into(),
            data,
        }))
    }

    fn cleanup(&self) -> Result<(), String> {
        let current = std::fs::read(&self.path).map_err(|e| e.to_string())?;
        if sha3::Sha3_256::digest(current).as_slice() != self.digest {
            return Err("master candidate changed during publication".into());
        }
        std::fs::remove_file(&self.path).map_err(|e| e.to_string())?;
        std::fs::File::open(self.path.parent().ok_or("missing candidate parent")?)
            .and_then(|d| d.sync_all())
            .map_err(|e| e.to_string())
    }

    fn validate_identity(
        &self,
        local: &SignerVaultData,
        epoch: u64,
        expected_ek: &ByteBuf,
        other: Option<&SignerVaultData>,
    ) -> Result<(), String> {
        let data = &self.data;
        if data.node_id != local.node_id
            || data.epoch != epoch
            || data.key_slot != Slot::VetKd
            || data.auth_sk_seed != local.auth_sk_seed
            || &data.kem_ek != expected_ek
            || other.is_some_and(|t| {
                t.kem_ek != data.kem_ek
                    || t.kem_dk != data.kem_dk
                    || t.pairwise_seeds != data.pairwise_seeds
            })
        {
            return Err("master candidate identity mismatch".into());
        }
        Ok(())
    }
}

struct Prepared {
    input: Candidate,
    id: Hash,
    anchor: Hash,
    share: ReplicaVetKdShare,
}

fn active_directory(head: &VerifiedHead, proofs: &Proofs) -> Result<VetKdDirectorySummary, String> {
    match head.lookup_optional(proofs, vetkd_directory_state_key())? {
        Some(DecodedStateEntry::VetKdDirectory(dir)) => Ok(dir),
        None => Ok(VetKdDirectorySummary::default()),
        _ => Err("invalid master directory".into()),
    }
}

fn record(head: &VerifiedHead, proofs: &Proofs, id: &Hash) -> Result<VetKdMasterRecord, String> {
    let DecodedStateEntry::VetKdMaster(rec) = head.lookup(proofs, vetkd_master_state_key(id))?
    else {
        return Err("missing finalized master".into());
    };
    if *rec.master_key_id != *id || rec.mpk.master_key_id()? != *id {
        return Err("master record identity mismatch".into());
    }
    Ok(rec)
}

impl WorkerNetwork {
    /// Do not acknowledge a deferred cutover as complete to the driver.
    pub(super) fn confirm_scoped_ready<E: Context>(
        &self,
        v: &IsolatedSignerVault<E>,
    ) -> Result<(), String> {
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
        if state.epoch != v.data.epoch {
            return Err("waiting for finalized epoch credentials".into());
        }
        for item in active_directory(&head, &proofs)?.entries {
            let id = *item.master_key_id;
            let rec = record(&head, &proofs, &id)?;
            if rec.activated_epoch != state.epoch
                || !v.has_imported_master(&id)?
                || rec.anchor_commitments.get(&node).map(|anchor| **anchor)
                    != Some(v.imported_commitment(&id)?)
            {
                return Err(format!("waiting for finalized master {}", hex::encode(id)));
            }
        }
        head.still_fresh()
    }

    fn prepare_master<E: Context>(
        &self,
        v: &IsolatedSignerVault<E>,
        state: &CommitteeEpochState,
        reg: &L2SignerRegistration,
        rec: &VetKdMasterRecord,
        mut input: Candidate,
        first: Option<&Prepared>,
    ) -> Result<Option<Prepared>, String> {
        let node = v.data.node_id;
        let id = *rec.master_key_id;
        let installed = state.epoch == v.data.epoch && v.has_imported_master(&id)?;
        let transport = if state.epoch == v.data.epoch {
            Some(&v.data)
        } else {
            first.map(|p| &p.input.data)
        };
        input.validate_identity(
            &v.data,
            state.epoch,
            state.transport_keys.get(&node).unwrap_or(&reg.kem_ek),
            transport,
        )?;
        let mpk = rec.mpk.for_epoch(state)?;
        let share = replica_vetkd_share_from_vault_bytes(
            node,
            state.epoch,
            &mpk,
            input
                .data
                .vetkd_mp12_payload
                .as_deref()
                .ok_or("missing encrypted candidate share")?,
            input.data.pairwise_prf_book(),
        )?;
        if let Some(mut bytes) = input.data.vetkd_mp12_payload.take() {
            bytes.as_mut().zeroize();
        }
        if installed {
            // A crash may leave this authenticated input behind. The installed
            // header (possibly already refilled) is authoritative. Never replay slots.
            v.imported_commitment(&id)?;
            if let Err(e) = input.cleanup() {
                eprintln!("[worker] committed candidate cleanup deferred: {e}");
            }
            return Ok(None);
        }
        rec.order_committee(state)?;
        let anchor = **rec
            .anchor_commitments
            .get(&node)
            .ok_or("missing member anchor")?;
        let used = rec.epoch_slots_used.get(&state.epoch).copied().unwrap_or(0);
        let end = rec.pool_capacity();
        if share.public_anchor.anchor_commitment(state.epoch, node)? != anchor
            || used > end
            || end - used > 4096
            || !(used..end).all(|slot| share.perturbation_pool.contains_key(&slot))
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
        Ok(Some(Prepared {
            input,
            id,
            anchor,
            share,
        }))
    }

    /// Read only locally provisioned encrypted candidates. Always reconcile
    /// retirements, even if there is no local directory of new candidates.
    pub(super) async fn reconcile_scoped_lifecycle<E: Context>(
        &self,
        v: &mut IsolatedSignerVault<E>,
        pass: &[u8],
    ) -> Result<ReconcileOutcome, String> {
        if !v.imported_mode() || v.pending_rotation()?.is_some() || v.data.kem_dk.is_empty() {
            return Ok(ReconcileOutcome::Unchanged);
        }
        let dir = self
            .beacon_dir
            .as_deref()
            .and_then(Path::parent)
            .map(|base| base.join("masters"));
        let node = v.data.node_id;
        let action = action_digest("ScopedMasterLifecycle", node, &[0; 32])?;
        let (head, proofs) = self.fresh(v, 0, action)?;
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
        let k0 = self.genesis.vetkd_mpk.master_key_id()?;
        global.threshold_accounting.validate(k0)?;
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
        let scope = hash(
            "VaultScope",
            &(
                21u8,
                &self.genesis.chain_id,
                Slot::VetKd.tag_byte(),
                Id::new([0; 32]),
                reg.account,
                &reg.auth_pk,
            ),
        )?;
        let directory = active_directory(&head, &proofs)?;
        let live: BTreeSet<_> = directory.entries.iter().map(|m| *m.master_key_id).collect();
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
        let mut retired = BTreeMap::new();
        for &id in v.installed_master_ids()?.difference(&live) {
            let mpk = if id == k0 {
                if !global.threshold_accounting.master.retired {
                    // K0 has its own rotation path. Never treat directory absence as retirement.
                    if rotating {
                        return Ok(ReconcileOutcome::Unchanged);
                    }
                    continue;
                }
                self.genesis.vetkd_mpk.as_ref().clone()
            } else {
                let rec = record(&head, &proofs, &id)?;
                if !matches!(rec.status, MasterLifecycleStatus::Retired { .. }) {
                    return Err("missing live master in directory".into());
                }
                rec.mpk
            };
            head.still_fresh()?;
            v.checkpoint(height, digest, 0, scope).await?;
            match v.retire_imported_vetkd_master(&id, height).await {
                Ok(()) => changed = true,
                Err(e) if e == "VETKD_DISPUTE_RETENTION" => {
                    retired.insert(id, mpk);
                }
                Err(e) => return Err(e),
            }
        }
        let outcome = if changed {
            ReconcileOutcome::Updated
        } else {
            ReconcileOutcome::Unchanged
        };
        let Some(dir) = dir else { return Ok(outcome) };
        if directory
            .entries
            .iter()
            .any(|e| e.activated_epoch != state.epoch)
        {
            return Ok(outcome);
        }
        let mut prepared = Vec::new();
        for id in &live {
            let path = dir.join(format!("epoch-{}-{}.vault", state.epoch, hex::encode(id)));
            let result = (|| {
                let Some(input) = Candidate::read(path, pass, v.kdf_rounds)? else {
                    return Ok(None);
                };
                let rec = record(&head, &proofs, id)?;
                self.prepare_master(v, &state, &reg, &rec, input, prepared.first())
            })();
            match result {
                Ok(Some(value)) => prepared.push(value),
                Ok(None) => {}
                Err(e) => eprintln!("[worker] local master {} deferred: {e}", hex::encode(id)),
            }
        }
        if rotating && prepared.len() != live.len() {
            return Ok(outcome);
        }
        let transport_only = if rotating && live.is_empty() {
            let path = dir.join(format!("epoch-{}-transport.vault", state.epoch));
            let Some(input) = Candidate::read(path, pass, v.kdf_rounds)? else {
                return Ok(outcome);
            };
            input.validate_identity(
                &v.data,
                state.epoch,
                state.transport_keys.get(&node).unwrap_or(&reg.kem_ek),
                None,
            )?;
            if input.data.vetkd_mp12_payload.is_some() {
                return Err("expected transport-only candidate".into());
            }
            Some(input)
        } else {
            None
        };
        if prepared.is_empty() && transport_only.is_none() {
            return Ok(outcome);
        }

        // Argon2 and slot validation may take longer than a freshness challenge.
        // Renew it after that work and compare every authorization input again.
        let (fresh, current) = self.fresh(v, 0, action)?;
        let DecodedStateEntry::Global(now) = fresh.lookup(&current, global_state_key())? else {
            return Err("missing lifecycle accounting".into());
        };
        let (h, d) = fresh.checkpoint();
        if h < height
            || (h == height && digest != d)
            || !now.threshold_accounting.signed_genesis
            || now.height != h
            || active_directory(&fresh, &current)? != directory
            || !matches!(fresh.lookup(&current, comm_state_key(Slot::VetKd))?, DecodedStateEntry::CommitteeEpoch(st) if st == state)
            || !matches!(fresh.lookup(&current, signer_state_key(acct))?, DecodedStateEntry::L2Signer(r) if r == reg)
        {
            return Err("lifecycle changed during candidate preparation".into());
        }
        now.threshold_accounting
            .require_active(Some(&state), Slot::VetKd)?;
        if rotating
            && Self::outgoing_beacon_round_in_flight(
                &fresh,
                &current,
                Slot::VetKd,
                v.data.epoch,
                node,
                &now,
            )?
        {
            return Ok(ReconcileOutcome::DeferredForBeacon);
        }
        let mut usage = BTreeMap::new();
        for p in &prepared {
            let rec = record(&fresh, &current, &p.id)?;
            let initial = record(&head, &proofs, &p.id)?;
            if rec.activated_epoch != state.epoch
                || rec.anchor_commitments != initial.anchor_commitments
                || rec.pair_commitments != initial.pair_commitments
                || rec.pool_capacity() != initial.pool_capacity()
                || rec.mpk != initial.mpk
            {
                return Err("master changed during candidate preparation".into());
            }
            usage.insert(
                p.id,
                (
                    rec.budget.used,
                    rec.epoch_slots_used.get(&state.epoch).copied().unwrap_or(0),
                ),
            );
        }
        fresh.still_fresh()?;
        v.checkpoint(h, d, 0, scope).await?;
        let rho = &self.genesis.vetkd_mpk.rho_a;
        if rotating {
            let data = &transport_only
                .as_ref()
                .or_else(|| prepared.first().map(|p| &p.input))
                .ok_or("missing new transport")?
                .data;
            let refs: Vec<_> = prepared
                .iter()
                .map(|p| (p.id, p.anchor, &p.share))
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
            v.rotate_finalized_scoped_batch(
                state.epoch,
                *data.share_salt,
                seeds,
                ek,
                Zeroizing::new(dk),
                rho,
                &refs,
                pass,
                &live,
                &retired,
            )
            .await?;
        }
        for p in &prepared {
            if !rotating {
                v.import_vetkd_master(&p.id, rho, &p.anchor, &p.share)
                    .await?;
            }
            let (used, slots) = usage[&p.id];
            v.checkpoint_master(h, d, used, slots, scope, p.id.into())
                .await?;
            p.input.cleanup()?;
        }
        if let Some(input) = transport_only {
            input.cleanup()?;
        }
        Ok(ReconcileOutcome::Updated)
    }
}

#[test]
fn local_candidate_uses_vault_kdf_and_checks_cleanup_identity() {
    use crate::signer_vault::encrypt_vault_bytes;
    let path =
        std::env::temp_dir().join(format!("qtn-master-candidate-{}.vault", std::process::id()));
    let data = SignerVaultData::generate_fresh(1, Slot::VetKd, 3, vec![], vec![], BTreeMap::new());
    assert!(Candidate::read(path.clone(), b"pwd", 50).unwrap().is_none());
    let raw = encrypt_vault_bytes(&data, b"pwd", 50).unwrap();
    std::fs::write(&path, &raw).unwrap();
    let saved = Candidate::read(path.clone(), b"pwd", 50).unwrap().unwrap();
    saved
        .validate_identity(&data, 3, &data.kem_ek, Some(&data))
        .unwrap();
    assert!(saved
        .validate_identity(&data, 4, &data.kem_ek, None)
        .is_err());
    std::fs::write(&path, b"replacement").unwrap();
    assert!(saved.cleanup().is_err());
    assert_eq!(std::fs::read(&path).unwrap(), b"replacement");
    std::fs::write(&path, &raw).unwrap();
    saved.cleanup().unwrap();
    assert!(!path.exists());
}
