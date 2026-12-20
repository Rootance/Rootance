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

fn transport_candidate(
    dir: &Path,
    local: &SignerVaultData,
    epoch: u64,
    ek: &ByteBuf,
    pass: &[u8],
    rounds: u32,
) -> Result<Option<Candidate>, String> {
    let path = dir.join(format!("epoch-{epoch}-transport.vault"));
    let Some(input) = Candidate::read(path, pass, rounds)? else { return Ok(None) };
    input.validate_identity(local, epoch, ek, (local.epoch == epoch).then_some(local))?;
    if input.data.vetkd_mp12_payload.is_some() {
        return Err("expected transport-only candidate".into());
    }
    Ok(Some(input))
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

type RetiredKeys = BTreeMap<Hash, qtn_core::pq_vetkd::PqVetKdMasterPublicKey>;

fn missing_retired_ids(
    installed: &BTreeSet<Hash>,
    dir: &VetKdDirectorySummary,
    k0: Hash,
) -> Vec<Hash> {
    let mut present: BTreeSet<_> = dir.entries.iter().map(|m| *m.master_key_id).collect();
    present.insert(k0);
    installed.difference(&present).copied().collect()
}

pub(super) struct ScopedLifecycleSummary {
    pub outcome: ReconcileOutcome,
    /// True once `reconcile_scoped_lifecycle` has already verified on a fresh BFT head that
    /// `state.epoch == v.data.epoch` (so `retire_superseded` needs no second `fresh_for_custody`).
    pub current_epoch_verified: bool,
    /// Pre-evaluated `confirm_scoped_ready` result from the same fresh head, avoiding a third
    /// `fresh()` round-trip in `Job::ReconcileRotation`.
    pub ready_check: Option<Result<Option<BTreeSet<Id>>, String>>,
}

impl WorkerNetwork {
    /// Normal requests never include local history. For erasure, only immutable
    /// retired MPKs can cross page boundaries. All mutable policy comes from the
    /// last verified head. Never mix state proofs from different roots.
    pub(super) fn fresh_for_custody<E: Context>(
        &self,
        v: &IsolatedSignerVault<E>,
        action: Hash,
    ) -> Result<(VerifiedHead, Proofs, RetiredKeys), String> {
        let (mut head, mut proofs) = self.fresh(v, 0, action)?;
        let mut retired = BTreeMap::new();
        if v.imported_mode() {
            let installed = v.installed_master_ids()?;
            let k0 = self.genesis.vetkd_mpk.master_key_id()?;
            let missing = missing_retired_ids(&installed, &active_directory(&head, &proofs)?, k0);
            for page in missing.chunks(16) {
                let (next, bundle) = self.fresh_with_masters(v, 0, action, None, page)?;
                let (h, d) = head.checkpoint();
                let (nh, nd) = next.checkpoint();
                if nh < h || (nh == h && nd != d) {
                    return Err("custody proof head regressed".into());
                }
                for id in page {
                    let rec = record(&next, &bundle, id)?;
                    if !matches!(rec.status, MasterLifecycleStatus::Retired { .. }) {
                        return Err("master missing from live directory".into());
                    }
                    retired.insert(*id, rec.mpk);
                }
                (head, proofs) = (next, bundle);
            }
            if missing_retired_ids(&installed, &active_directory(&head, &proofs)?, k0) != missing {
                return Err("master directory changed while collecting retired keys".into());
            }
        }
        head.still_fresh()?;
        Ok((head, proofs, retired))
    }

    fn evaluate_scoped_ready<E: Context>(
        &self,
        v: &IsolatedSignerVault<E>,
        head: &VerifiedHead,
        proofs: &Proofs,
        state: &CommitteeEpochState,
        global: &GlobalEconomicsState,
        reg: &L2SignerRegistration,
    ) -> Result<Option<BTreeSet<Id>>, String> {
        let node = v.data.node_id;
        if state.epoch != v.data.epoch {
            return Err("waiting for finalized epoch credentials".into());
        }
        if *reg.auth_pk != *MlDsa65PrivateKey::from_seed_bytes(*v.data.auth_sk_seed).raw_pk_bytes()
            || state.transport_keys.get(&node).unwrap_or(&reg.kem_ek) != &v.data.kem_ek
        {
            return Err("waiting for current transport credentials".into());
        }
        let mut retained = v.installed_master_ids()?;
        let k0 = self.genesis.vetkd_mpk.master_key_id()?;
        if !global.threshold_accounting.master.retired {
            retained.remove(&k0);
        }
        let mut missing = BTreeSet::new();
        for item in active_directory(head, proofs)?.entries {
            let id = *item.master_key_id;
            retained.remove(&id);
            let rec = record(head, proofs, &id)?;
            if rec.activated_epoch != state.epoch
                || !v.has_imported_master(&id)?
                || rec.anchor_commitments.get(&node).map(|anchor| **anchor)
                    != Some(v.imported_commitment(&id)?)
            {
                missing.insert(item.master_key_id);
            }
        }
        head.still_fresh()?;
        Ok((!retained.is_empty() || !missing.is_empty()).then_some(missing))
    }

    /// A deferred epoch is unusable. A deferred import affects only its own key.
    /// Some(empty) requests a later pass for dispute retention cleanup.
    pub(super) fn confirm_scoped_ready<E: Context>(
        &self,
        v: &IsolatedSignerVault<E>,
    ) -> Result<Option<BTreeSet<Id>>, String> {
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
        if state.epoch != v.data.epoch {
            return Err("waiting for finalized epoch credentials".into());
        }
        let account = state
            .members
            .get(&node)
            .ok_or("not a current master holder")?;
        let DecodedStateEntry::L2Signer(reg) = head.lookup(&proofs, signer_state_key(account))?
        else { return Err("missing current signer".into()) };
        self.evaluate_scoped_ready(v, &head, &proofs, &state, &global, &reg)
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
    ) -> Result<ScopedLifecycleSummary, String> {
        let unchanged = |current_epoch_verified, ready_check| ScopedLifecycleSummary {
            outcome: ReconcileOutcome::Unchanged,
            current_epoch_verified,
            ready_check,
        };
        if !v.imported_mode() || v.pending_rotation()?.is_some() || v.data.kem_dk.is_empty() {
            return Ok(unchanged(false, None));
        }
        let dir = self
            .beacon_dir
            .as_deref()
            .and_then(Path::parent)
            .map(|base| base.join("masters"));
        if let Some(dir) = &dir {
            // The epoch may already be durable despite a crash before unlink.
            match transport_candidate(
                dir,
                &v.data,
                v.data.epoch,
                &v.data.kem_ek,
                pass,
                v.kdf_rounds,
            ) {
                Ok(Some(input)) => {
                    if let Err(e) = input.cleanup() {
                        eprintln!("[worker] committed transport cleanup deferred: {e}");
                    }
                }
                Err(e) => eprintln!("[worker] transport cleanup deferred: {e}"),
                Ok(None) => {}
            }
        }
        let node = v.data.node_id;
        let action = action_digest("ScopedMasterLifecycle", node, &[0; 32])?;
        let (head, proofs, mut past) = self.fresh_for_custody(v, action)?;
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
            return Ok(unchanged(state.epoch == v.data.epoch, None));
        };
        let DecodedStateEntry::L2Signer(reg) = head.lookup(&proofs, signer_state_key(acct))? else {
            return Err("missing finalized master owner".into());
        };
        if !reg.active
            || *reg.auth_pk
                != *MlDsa65PrivateKey::from_seed_bytes(*v.data.auth_sk_seed).raw_pk_bytes()
        {
            return Ok(unchanged(state.epoch == v.data.epoch, None));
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
            return Ok(ScopedLifecycleSummary {
                outcome: ReconcileOutcome::DeferredForBeacon,
                current_epoch_verified: false,
                ready_check: None,
            });
        }
        let mut changed = false;
        let mut hold_rotation_for_k0 = false;
        let mut retired = BTreeMap::new();
        for &id in v.installed_master_ids()?.difference(&live) {
            let mpk = if id == k0 {
                if !global.threshold_accounting.master.retired {
                    // K0 has its own rotation path. Never treat directory absence as retirement,
                    // while still retiring all other retired masters (`id > k0`) in this pass.
                    if rotating {
                        hold_rotation_for_k0 = true;
                    }
                    continue;
                }
                self.genesis.vetkd_mpk.as_ref().clone()
            } else {
                past.remove(&id).ok_or("missing retired key")?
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
        let finish_at_head = |v: &IsolatedSignerVault<E>, outcome| {
            let current_epoch_verified = !rotating && state.epoch == v.data.epoch;
            let ready_check = (current_epoch_verified && head.still_fresh().is_ok())
                .then(|| self.evaluate_scoped_ready(v, &head, &proofs, &state, &global, &reg));
            ScopedLifecycleSummary {
                outcome,
                current_epoch_verified,
                ready_check,
            }
        };
        if hold_rotation_for_k0 {
            return Ok(finish_at_head(v, outcome));
        }
        let Some(dir) = dir else {
            return Ok(finish_at_head(v, outcome));
        };
        if directory
            .entries
            .iter()
            .any(|e| e.activated_epoch != state.epoch)
        {
            return Ok(finish_at_head(v, outcome));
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
            return Ok(finish_at_head(v, outcome));
        }
        let transport_only = if rotating && live.is_empty() {
            match transport_candidate(
                &dir,
                &v.data,
                state.epoch,
                state.transport_keys.get(&node).unwrap_or(&reg.kem_ek),
                pass,
                v.kdf_rounds,
            ) {
                Ok(input) => input,
                Err(e) => {
                    eprintln!("[worker] transport candidate deferred: {e}");
                    return Ok(finish_at_head(v, outcome));
                }
            }
        } else {
            None
        };
        if prepared.is_empty() && transport_only.is_none() {
            return Ok(finish_at_head(v, outcome));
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
            return Ok(ScopedLifecycleSummary {
                outcome: ReconcileOutcome::DeferredForBeacon,
                current_epoch_verified: false,
                ready_check: None,
            });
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
        let mut rotation_cleanup_err = None;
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
            if let Err(err) = v
                .rotate_finalized_scoped_batch(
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
                .await
            {
                if err.starts_with("ROTATION_COMMITTED_CLEANUP_PENDING:") {
                    rotation_cleanup_err = Some(err);
                } else {
                    return Err(err);
                }
            }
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
        if let Some(err) = rotation_cleanup_err {
            if v.has_pending_slot_chunk_cleanup() {
                return Err(err);
            }
        }
        let ready_check = (v.data.epoch == state.epoch && fresh.still_fresh().is_ok())
            .then(|| self.evaluate_scoped_ready(v, &fresh, &current, &state, &now, &reg));
        Ok(ScopedLifecycleSummary {
            outcome: ReconcileOutcome::Updated,
            current_epoch_verified: v.data.epoch == state.epoch,
            ready_check,
        })
    }
}

#[test]
fn retired_proofs_page_only_absent_non_genesis_ids() {
    let installed = (0..=39).map(|i| [i; 32]).collect();
    let ids = missing_retired_ids(&installed, &VetKdDirectorySummary::default(), [0; 32]);
    assert_eq!(ids.len(), 39);
    assert_eq!(
        ids.chunks(16).map(|p| p.len()).collect::<Vec<_>>(),
        [16, 16, 7]
    );
    assert!(!ids.contains(&[0; 32]));
}

#[test]
fn local_candidate_uses_vault_kdf_and_checks_cleanup_identity() {
    use crate::signer_vault::encrypt_vault_bytes;
    let path =
        std::env::temp_dir().join(format!("qtn-master-candidate-{}.vault", std::process::id()));
    let data = SignerVaultData::generate_fresh(1, Slot::VetKd, 3, vec![], vec![], BTreeMap::new());
    assert!(Candidate::read(path.clone(), b"pwd", 50).unwrap().is_none());
    let dir = path.with_extension("transport");
    std::fs::create_dir_all(&dir).unwrap();
    let transport = dir.join(format!("epoch-{}-transport.vault", data.epoch));
    std::fs::write(&transport, b"broken").unwrap();
    assert!(transport_candidate(&dir, &data, data.epoch, &data.kem_ek, b"pwd", 50).is_err());
    assert!(transport.exists());
    std::fs::write(&transport, encrypt_vault_bytes(&data, b"pwd", 50).unwrap()).unwrap();
    let old = transport_candidate(&dir, &data, data.epoch, &data.kem_ek, b"pwd", 50)
        .unwrap()
        .unwrap();
    old.cleanup().unwrap();
    assert!(!transport.exists());
    std::fs::remove_dir(dir).unwrap();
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
