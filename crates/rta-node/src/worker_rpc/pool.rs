//! All-holder replenishment. Only the operator signs the transaction. A ready vote is released only
//! after every holder has persisted the same prospective committee output.
use super::*;
use crate::ceremony_net::MeshAbort;
use rta_core::{
    chain_kernel::SystemPrimitivePayload,
    pq_vetkd::{
        vetkd_epoch_header, ReplicaVetKdShare, SecretMatrix, VETKD_RESHARE_SELFTEST_SLOT_ID,
    },
};
use rta_mpc::vetkd_trapdoor_dkg::{
    run_offline_perturbation_pool_replenish_mpc, run_schur_factor_lr_mpc, TrapdoorMpcChannel,
    verify_mp12_private_openings, VerifiedAnchorOpenings,
};

type Generated = (
    LocalMpcParticipant<Mesh>,
    Option<(ReplicaVetKdShare, VerifiedAnchorOpenings)>,
);

pub(super) struct PendingPool {
    pub master_key_id: Option<Id>,
    pub capacity: u64,
    pub participants: Vec<u32>,
    start: u64,
    first_unused: u64,
    state: CommitteeEpochState,
    current: Hash,
    registered_mpk: Option<rta_core::pq_vetkd::PqVetKdMasterPublicKey>,
    resume: Option<crate::signer_vault::SignerVaultData>,
    abort: MeshAbort,
    generation: Option<std::thread::JoinHandle<Result<Generated, String>>>,
}

impl PendingPool {
    pub fn ready(&self) -> bool {
        self.generation
            .as_ref()
            .is_some_and(|task| task.is_finished())
    }
}

impl Drop for PendingPool {
    fn drop(&mut self) {
        // finish_pool takes ownership of the actor for the readiness vote.
        if let Some(task) = self.generation.take() {
            self.abort.shutdown();
            let _ = task.join();
        }
    }
}

pub const LOW_WATER: u64 = rta_core::pq_vetkd::DEFAULT_PERTURBATION_POOL_SLOTS as u64 / 2;

/// Negotiate once per batch series. Even a single missing cache entry
/// requires *all* participants to take the same distributed factorization path.
fn generate_slots<C: TrapdoorMpcChannel>(
    actor: &mut C,
    rep: &mut ReplicaVetKdShare,
    start: u64,
    new_capacity: u64,
) -> Result<VerifiedAnchorOpenings, String> {
    let n = actor.member_ids().len();
    let full_n = rep.mpk.num_parties;
    let threshold = rep.mpk.threshold;
    if rep.node_id != actor.local_id()
        || n < threshold
        || n > full_n
        || !(2..full_n).contains(&threshold)
    {
        return Err("wrong refill participant or threshold".into());
    }
    let f_priv = rta_mpc::vetkd_trapdoor_dkg::mp12_offline_privacy(full_n, threshold)?;
    let flags = actor.broadcast_public(44, &[u8::from(rep.lr_q2_share.is_some())])?;
    if flags.len() != n
        || flags
            .iter()
            .any(|flag| !matches!(flag.as_slice(), [0] | [1]))
    {
        return Err("invalid Schur cache status".into());
    }
    if flags.iter().any(|flag| flag[0] == 0) {
        rep.lr_q2_share = Some(SecretMatrix(run_schur_factor_lr_mpc(
            actor,
            threshold - 1,
            f_priv,
            &rep.r_trap_share,
        )?));
    }
    let factor = rep
        .lr_q2_share
        .as_deref()
        .ok_or("inconsistent Schur cache status")?;
    let mut cursor = start;
    while cursor < new_capacity {
        let count = (new_capacity - cursor).min(16) as usize;
        let (slots, public) = run_offline_perturbation_pool_replenish_mpc(
            actor,
            rep.epoch,
            threshold,
            cursor,
            count,
            &rep.mpk,
            &rep.r_trap_share,
            factor,
        )?;
        for (id, slot) in slots {
            rep.public_anchor
                .perturb_commitments
                .insert(id, Id::new(slot.perturbation_commitment));
            rep.perturbation_pool.insert(id, slot);
        }
        rep.public_anchor.pool_v_off_packed.extend(public);

        cursor += count as u64;
    }
    // Keep proving in the cancellable background task. Only the verified
    // fixed fields and new slot commitments survive into finalization.
    verify_mp12_private_openings(actor, rep, start..new_capacity)
}

pub(super) fn pool_output(state: &CommitteeEpochState, headers: &Headers) -> Result<Id, String> {
    hash(
        "CommitteeKeys",
        &(
            &state.public_key_bytes,
            headers,
            &state.pairwise_seed_commitments,
        ),
    )
    .map(Id::new)
}

fn agreed_refill_cursor(reports: &[Vec<u8>], n: usize, start: u64) -> Result<u64, String> {
    if reports.len() != n || n == 0 {
        return Err("missing refill cursors".into());
    }
    reports.iter().try_fold(0, |max, raw| {
        let cursor = u64::from_be_bytes(
            raw.as_slice()
                .try_into()
                .map_err(|_| "invalid refill cursor")?,
        );
        if cursor > start {
            return Err("refill cursor exceeds capacity".into());
        }
        Ok(max.max(cursor))
    })
}

impl WorkerNetwork {
    /// Re-read the finalized cursor after generation. The high-water mark
    /// reported by peers is a synchronization hint, never proof of consumption.
    fn refill_cursor<E: Context>(
        &self,
        v: &IsolatedSignerVault<E>,
        pending: &PendingPool,
        actor: &mut impl TrapdoorMpcChannel,
    ) -> Result<u64, String> {
        let node = v.data.node_id;
        let epoch = pending.state.epoch;
        let chain = &self.genesis.chain_id;
        let action = if let Some(id) = pending.master_key_id {
            let intent = hash(
                "ReplenishVetKdMasterPool",
                &(chain, id, epoch, pending.capacity),
            )?;
            action_digest("ReplenishVetKdMasterPool", node, &intent)?
        } else {
            let intent = hash("ReplenishVetKdPool", &(chain, epoch, pending.capacity))?;
            action_digest("ReplenishVetKdPool", node, &intent)?
        };
        let read = || -> Result<u64, String> {
            let (head, proofs) = self.fresh(v, 0, action)?;
            let DecodedStateEntry::CommitteeEpoch(base) =
                head.lookup(&proofs, comm_state_key(Slot::VetKd))?
            else { return Err("missing refill committee".into()) };
            let DecodedStateEntry::Global(g) = head.lookup(&proofs, global_state_key())?
            else { return Err("missing refill accounting".into()) };
            let usage = &g.threshold_accounting;
            usage.validate(self.genesis.vetkd_mpk.master_key_id()?)?;
            if !usage.signed_genesis || base.epoch != epoch || base.pending_reshare.is_some() {
                return Err("refill committee changed".into());
            }
            let (state, capacity, used) = if let Some(id) = pending.master_key_id {
                let DecodedStateEntry::VetKdMaster(rec) = head.lookup(&proofs, vetkd_master_state_key(&id))?
                else { return Err("missing finalized refill key".into()) };
                if rec.master_key_id != id || rec.activated_epoch != epoch
                    || matches!(rec.status, rta_core::pq_vetkd::lifecycle::MasterLifecycleStatus::Retired { .. }) {
                    return Err("registered refill key changed".into());
                }
                (
                    rec.order_committee(&base)?,
                    rec.pool_capacity(),
                    rec.epoch_slots_used.get(&epoch).copied().unwrap_or(0),
                )
            } else {
                usage.require_active(Some(&base), Slot::VetKd)?;
                if usage.master.retired {
                    return Err("retired refill key".into());
                }
                (
                    base,
                    usage.vetkd_epoch_pool_capacity(epoch),
                    usage.vetkd_epoch_used.get(&epoch).copied().unwrap_or(0),
                )
            };
            if capacity != pending.start
                || state != pending.state
                || !(pending.first_unused..=capacity).contains(&used)
            {
                return Err("finalized refill state changed".into());
            }
            head.still_fresh()?;
            Ok(used)
        };
        let mut local = read()?;
        let reports = actor.broadcast_public(56, &local.to_be_bytes())?;
        let target = agreed_refill_cursor(&reports, pending.participants.len(), pending.start)?;
        for attempt in 0..4 {
            if local >= target {
                return Ok(target);
            }
            if attempt > 0 {
                std::thread::sleep(Duration::from_millis(500));
            }
            local = read()?;
        }
        if local < target {
            return Err("unconfirmed peer refill cursor".into());
        }
        Ok(target)
    }

    /// Keep serving the old pool until the exact new commitments are finalized.
    pub async fn reconcile_pool<E: Context>(
        &self,
        v: &mut IsolatedSignerVault<E>,
        pass: &[u8],
    ) -> Result<(), String> {
        if v.imported_mode() {
            v.retry_slot_chunk_cleanup().await?;
            let staged_ids = v.staged_master_ids()?;
            if staged_ids.is_empty() {
                return Ok(());
            }
            let node = v.data.node_id;
            let (head, proofs) = self.fresh(
                v,
                0,
                action_digest("ReplenishVetKdMasterPool", node, &staged_ids[0])?,
            )?;
            let DecodedStateEntry::CommitteeEpoch(base_state) =
                head.lookup(&proofs, comm_state_key(Slot::VetKd))?
            else {
                return Err("missing pool committee".into());
            };
            if base_state.epoch != v.data.epoch {
                return Ok(());
            }
            let (height, digest) = head.checkpoint();
            let checkpoint_scope = v.verified_checkpoint()?.map(|c| c.3);
            let active_dir_ids: BTreeSet<[u8; 32]> = match head
                .lookup_optional(&proofs, vetkd_directory_state_key())?
            {
                Some(DecodedStateEntry::VetKdDirectory(dir)) => dir
                    .entries
                    .into_iter()
                    .filter(|e| {
                        !matches!(
                            e.status,
                            rta_core::pq_vetkd::lifecycle::MasterLifecycleStatus::Retired { .. }
                        )
                    })
                    .map(|e| *e.master_key_id)
                    .collect(),
                None => BTreeSet::new(),
                Some(_) => return Err("invalid vetKD directory proof".into()),
            };
            head.still_fresh()?;
            for master_id in staged_ids {
                let Some(info) = v.staged_master_pool_info(v.data.epoch, &master_id)? else {
                    continue;
                };
                // `P1-5`: `threshold_proofs` only attaches `VetKdMaster` proofs for masters in the
                // active directory. If L1 retired (or removed) `master_id`, clear its stale staged
                // candidate cleanly instead of failing startup with `missing state proof`!
                if !active_dir_ids.contains(&master_id) {
                    v.clear_staged_master_pool(v.data.epoch, &master_id).await?;
                    continue;
                }
                let Some(DecodedStateEntry::VetKdMaster(rec)) =
                    head.lookup_optional(&proofs, vetkd_master_state_key(&master_id))?
                else {
                    v.clear_staged_master_pool(v.data.epoch, &master_id).await?;
                    continue;
                };
                if rec.activated_epoch != v.data.epoch {
                    continue;
                }
                if rec.anchor_commitments.get(&node).map(|x| **x) == Some(info.new_anchor) {
                    let state = rec.order_committee(&base_state)?;
                    let output = pool_output(&state, &state.share_commitments)?;
                    if *output != info.output {
                        return Err("different finalized master pool roster".into());
                    }
                    v.accept_staged_master_pool(v.data.epoch, &master_id, &info.new_anchor)
                        .await?;
                    if let Some(scope) = checkpoint_scope {
                        let used = rec
                            .epoch_slots_used
                            .get(&v.data.epoch)
                            .copied()
                            .unwrap_or(0);
                        v.checkpoint_master(
                            height,
                            digest,
                            rec.budget.used,
                            used,
                            scope,
                            ByteArray::new(master_id),
                        )
                        .await?;
                    }
                } else if rec.pool_capacity() > info.start
                    || rec.anchor_commitments.get(&node).map(|x| **x) != Some(info.old_anchor)
                {
                    v.clear_staged_master_pool(v.data.epoch, &master_id).await?;
                }
            }
            return Ok(());
        }
        let Some(next) = v.pending_pool(pass)? else {
            return Ok(());
        };
        let node = v.data.node_id;
        let proposed = next.active_share_commitment()?;
        let (head, proofs) =
            self.fresh(v, 0, action_digest("ReplenishVetKdPool", node, &proposed)?)?;
        let DecodedStateEntry::CommitteeEpoch(state) =
            head.lookup(&proofs, comm_state_key(Slot::VetKd))?
        else {
            return Err("missing pool committee".into());
        };
        let DecodedStateEntry::Global(g) = head.lookup(&proofs, global_state_key())? else {
            return Err("missing pool accounting".into());
        };
        if state.epoch != next.epoch
            || state.share_commitments.get(&node).map(|x| **x) != Some(proposed)
        {
            return Ok(());
        }
        let output = pool_output(&state, &state.share_commitments)?;
        if next.offline.as_ref().map(|k| k.output) != Some(output) {
            return Err("different finalized pool roster".into());
        }
        let (height, digest) = head.checkpoint();
        let (_, _, _, scope) = v.verified_checkpoint()?.ok_or("missing pool checkpoint")?;
        head.still_fresh()?;
        v.checkpoint_accounting(height, digest, &g.threshold_accounting, scope)
            .await?;
        v.accept_pool(next, proposed).await
    }

    pub async fn replenish_pool<E: Context>(
        &self,
        v: &mut IsolatedSignerVault<E>,
        pass: &[u8],
        new_capacity: u64,
    ) -> Result<SystemPrimitivePayload, String> {
        let pending = self
            .start_pool_with_participants(v, pass, new_capacity, Vec::new(), false)
            .await?;
        self.finish_pool(v, pass, pending).await
    }

    /// Replenishes an active registered multi-master (`NS_VETKD_KEY`) online across the MPC mesh
    /// and returns a committee-quorum-signed [`rta_core::system_ops::SystemOp::ReplenishVetKdMasterPool`].
    pub async fn replenish_master_pool<E: Context>(
        &self,
        v: &mut IsolatedSignerVault<E>,
        pass: &[u8],
        master_key_id: Id,
        new_capacity: u64,
    ) -> Result<rta_core::system_ops::SystemOp, String> {
        let pending = self
            .start_pool_for_target_with_participants(
                v,
                pass,
                Some(master_key_id),
                new_capacity,
                Vec::new(),
                false,
            )
            .await?;
        self.finish_master_pool(v, pending).await
    }

    pub(super) async fn start_pool_for_target_with_participants<E: Context>(
        &self,
        v: &mut IsolatedSignerVault<E>,
        pass: &[u8],
        master_key_id: Option<Id>,
        new_capacity: u64,
        participants: Vec<u32>,
        automatic: bool,
    ) -> Result<PendingPool, String> {
        if let Some(target_id) = master_key_id {
            return self
                .start_master_pool(v, target_id, new_capacity, participants, automatic)
                .await;
        }
        self.start_pool_with_participants(v, pass, new_capacity, participants, automatic)
            .await
    }

    pub(super) async fn finish_pool_raw<E: Context>(
        &self,
        v: &mut IsolatedSignerVault<E>,
        pass: &[u8],
        pending: PendingPool,
    ) -> Result<(Vec<u8>, bool), String> {
        if pending.master_key_id.is_some() {
            let op = self.finish_master_pool(v, pending).await?;
            let bytes = cbor2::to_canonical_vec(&op).map_err(|e| e.to_string())?;
            Ok((bytes, true))
        } else {
            let payload = self.finish_pool(v, pass, pending).await?;
            if let SystemPrimitivePayload::ReplenishVetKdPerturbationPool {
                epoch,
                new_capacity,
                new_share_commitments,
                votes,
            } = payload
            {
                let op = rta_core::system_ops::SystemOp::ReplenishLegacyVetKdPool {
                    target_epoch: epoch,
                    new_pool_slots: new_capacity,
                    anchor_commitments: new_share_commitments
                        .into_iter()
                        .map(|(id, com)| (id, ByteArray::new(*com)))
                        .collect(),
                    readiness_signatures: votes,
                };
                let bytes = cbor2::to_canonical_vec(&op).map_err(|e| e.to_string())?;
                Ok((bytes, true))
            } else {
                Err("unexpected pool replenishment payload".into())
            }
        }
    }

    async fn start_master_pool<E: Context>(
        &self,
        v: &mut IsolatedSignerVault<E>,
        target_id: Id,
        new_capacity: u64,
        participants: Vec<u32>,
        automatic: bool,
    ) -> Result<PendingPool, String> {
        use rta_core::pq_vetkd::lifecycle::MasterLifecycleStatus;

        let node = v.data.node_id;
        let epoch = v.data.epoch;
        if v.data.key_slot != Slot::VetKd || !v.imported_mode() || v.pending_rotation()?.is_some() {
            return Err("registered master replenishment requires an active multi-master vetKD vault".into());
        }
        let chain = &self.genesis.chain_id;
        let intent = hash(
            "ReplenishVetKdMasterPool",
            &(chain, target_id, epoch, new_capacity),
        )?;
        let (head, proofs) = self.fresh(
            v,
            0,
            action_digest("ReplenishVetKdMasterPool", node, &intent)?,
        )?;
        let DecodedStateEntry::CommitteeEpoch(base_state) =
            head.lookup(&proofs, comm_state_key(Slot::VetKd))?
        else {
            return Err("missing pool committee".into());
        };
        let DecodedStateEntry::Global(g) = head.lookup(&proofs, global_state_key())? else {
            return Err("missing pool accounting".into());
        };
        let DecodedStateEntry::VetKdMaster(rec) =
            head.lookup(&proofs, vetkd_master_state_key(&target_id))?
        else {
            return Err("missing registered vetKD master proof".into());
        };
        let usage = &g.threshold_accounting;
        usage.validate(self.genesis.vetkd_mpk.master_key_id()?)?;
        if !usage.signed_genesis
            || matches!(rec.status, MasterLifecycleStatus::Retired { .. })
            || rec.activated_epoch != epoch
            || base_state.epoch != epoch
            || base_state.pending_reshare.is_some()
        {
            return Err("wrong epoch or retired master for pool replenishment".into());
        }
        let state = rec.order_committee(&base_state)?;
        let master = rec.mpk.for_epoch(&state)?;
        let start = rec.pool_capacity();
        let used = rec.epoch_slots_used.get(&epoch).copied().unwrap_or(0);
        let remaining = start.saturating_sub(used);
        if new_capacity <= start
            || new_capacity > rta_core::threshold::MASTER_LIMIT
            || !self.peers.keys().eq(state.members.keys())
        {
            return Err("wrong capacity or peer set for master pool".into());
        }
        if automatic
            && (remaining > LOW_WATER
                || new_capacity
                    != start
                        .saturating_add(LOW_WATER)
                        .min(rta_core::threshold::MASTER_LIMIT))
        {
            return Err("unconfirmed automatic master refill request".into());
        }
        if new_capacity - start > 4095 {
            return Err("requested batch exceeds the active anchor window".into());
        }
        let active_ids: Vec<u32> = if participants.is_empty() {
            state.members.keys().copied().collect()
        } else {
            participants
        };
        if active_ids.len() < state.threshold
            || active_ids.len() > state.members.len()
            || !active_ids.contains(&node)
            || active_ids.windows(2).any(|w| w[0] >= w[1])
            || active_ids.iter().any(|id| !state.members.contains_key(id))
        {
            return Err("invalid active participant subset for master pool".into());
        }
        let mut regs = BTreeMap::new();
        for (&id, who) in &state.members {
            let DecodedStateEntry::L2Signer(mut reg) =
                head.lookup(&proofs, signer_state_key(who))?
            else {
                return Err("missing pool member".into());
            };
            if let Some(ek) = state.transport_keys.get(&id) {
                reg.kem_ek = ek.clone();
            }
            if active_ids.contains(&id)
                && (!reg.active
                    || self.peers[&id].auth != reg.auth_pk
                    || self.peers[&id].transport != reg.kem_ek)
            {
                return Err("unavailable or unpinned pool member".into());
            }
            regs.insert(*who, reg);
        }
        let roster = Roster {
            state: &state,
            registrations: &regs,
        }
        .root()?;
        let (h, d) = head.checkpoint();
        head.still_fresh()?;
        if let Some(exp) = state.share_commitments.get(&node) {
            v.accept_staged_master_pool(epoch, &target_id, exp).await?;
        }
        let (scope, sk) = v.local_identity(
            chain,
            target_id,
            &state,
            &local_member(node, &state, &regs)?,
        )?;
        v.checkpoint_master(h, d, rec.budget.used, used, scope, target_id)
            .await?;

        let active_peers: BTreeMap<u32, Peer> = active_ids
            .iter()
            .map(|&id| (id, self.peers[&id].clone()))
            .collect();
        let width = if active_ids.len() == state.members.len() {
            0
        } else {
            2
        };
        let net = Network {
            plan: Plan {
                chain: chain.clone(),
                slot: Slot::VetKd,
                key: target_id,
                epoch,
                number: new_capacity,
                participants: active_ids.clone(),
                roster_root: Network::root(&active_peers)?,
                width,
                proving_parallelism: 1,
            },
            peers: active_peers,
        };
        let session = if active_ids.len() == state.members.len() {
            hash(
                "ReplenishVetKdMasterPool",
                &(chain, target_id, epoch, start, new_capacity, roster),
            )?
        } else {
            hash(
                "ReplenishVetKdMasterPoolSubset",
                &(
                    chain,
                    target_id,
                    epoch,
                    start,
                    new_capacity,
                    roster,
                    &active_ids,
                ),
            )?
        };
        let io = SealedDelivery::for_network(&net, &v.data)?;
        let mesh = if automatic {
            Mesh::connect_refill(&net, &v.data, &io, session)?
        } else {
            Mesh::connect_for(&net, &v.data, &io, session)?
        };
        let abort = mesh.abort_handle()?;
        let keys = net.peers.iter().map(|(&id, p)| (id, *p.auth)).collect();
        let mut actor = LocalMpcParticipant::new_vetkd_refill(
            node,
            state.members.len(),
            state.threshold,
            session,
            keys,
            Zeroizing::new(*sk.raw_sk_bytes()),
            mesh,
        )?;

        let loaded = v.load_cached_vetkd_share(epoch, &master)?;
        let current_anchor = loaded.public_anchor.anchor_commitment(epoch, node)?;
        if state.share_commitments.get(&node).map(|x| **x) != Some(current_anchor) {
            return Err("local master anchor out of sync with on-chain record".into());
        }
        let staged = v
            .staged_master_pool_info(epoch, &target_id)?
            .filter(|info| {
                info.old_anchor == current_anchor
                    && info.start == start
                    && info.new_cap == new_capacity
            });
        let versions = actor.broadcast_public(
            40,
            staged
                .as_ref()
                .map_or(&[], |info| info.output.as_slice()),
        )?;
        if versions.len() != active_ids.len()
            || versions.iter().any(|f| !f.is_empty() && f.len() != 32)
        {
            return Err("invalid master refill resume flag".into());
        }
        let resume = !versions[0].is_empty() && versions.iter().all(|f| f == &versions[0]);
        if !resume && staged.is_some() {
            v.clear_staged_master_pool(epoch, &target_id).await?;
        }
        let work = if resume {
            None
        } else {
            let mut rep = (*loaded).clone();
            if rep
                .public_anchor
                .perturb_commitments
                .keys()
                .any(|&slot| slot >= start && slot != VETKD_RESHARE_SELFTEST_SLOT_ID)
            {
                return Err("overlapping master pool slots".into());
            }
            v.restore_imported_public_slots(epoch, &target_id, &mut rep)
                .await?;
            let live: BTreeSet<_> = rep
                .public_anchor
                .perturb_commitments
                .keys()
                .copied()
                .filter(|&id| v.has_scoped_slot(epoch, id, &target_id))
                .collect();
            rep.public_anchor
                .perturb_commitments
                .retain(|id, _| live.contains(id));
            rep.public_anchor
                .pool_v_off_packed
                .retain(|id, _| live.contains(id));
            if live.len() + (new_capacity - start) as usize > 4096 {
                return Err("active vetKD anchor window full".into());
            }
            rep.runtime_slots
                .lock()
                .map_err(|_| "poisoned slot cache")?
                .loaded_spill_cache
                .clear();
            Some(rep)
        };
        let generation = std::thread::Builder::new()
            .name("vetkd-master-refill".into())
            .spawn(move || {
                let Some(mut rep) = work else {
                    return Ok((actor, None));
                };
                let verified = generate_slots(&mut actor, &mut rep, start, new_capacity)?;
                Ok((actor, Some((rep, verified))))
            })
            .map_err(|e| e.to_string())?;
        Ok(PendingPool {
            master_key_id: Some(target_id),
            capacity: new_capacity,
            participants: active_ids,
            start,
            first_unused: used,
            state,
            current: current_anchor,
            registered_mpk: Some((*master).clone()),
            resume: None,
            abort,
            generation: Some(generation),
        })
    }

    async fn finish_master_pool<E: Context>(
        &self,
        v: &mut IsolatedSignerVault<E>,
        mut pending: PendingPool,
    ) -> Result<rta_core::system_ops::SystemOp, String> {
        use fips204::ml_dsa_65;
        use fips204::traits::{SerDes, Signer, Verifier};

        let target_id = pending
            .master_key_id
            .ok_or("missing registered master_key_id")?;
        let master = pending
            .registered_mpk
            .take()
            .ok_or("missing registered master MPK")?;
        let (mut actor, output) = pending
            .generation
            .take()
            .ok_or("missing refill task")?
            .join()
            .map_err(|_| "refill thread stopped")??;
        let (mut generated, openings) = output.unzip();
        let new_capacity = pending.capacity;
        let current = pending.current;
        let state = &pending.state;
        let node = v.data.node_id;
        let epoch = state.epoch;
        if v.data.epoch != epoch || !v.imported_mode() || v.pending_rotation()?.is_some() {
            return Err("master pool epoch changed".into());
        }
        let cursor = if generated.is_some() {
            self.refill_cursor(v, &pending, &mut actor)?
        } else {
            pending.first_unused
        };
        let (local, saved_output) = if let Some(ref mut rep) = generated {
            // A concurrent Sweep may have retired historical slots while MPC ran.
            let retain_slot = |id: &u64| {
                (*id >= pending.start && *id < new_capacity)
                    || v.has_scoped_slot(epoch, *id, &target_id)
            };
            rep.public_anchor
                .perturb_commitments
                .retain(|id, _| retain_slot(id));
            rep.public_anchor
                .pool_v_off_packed
                .retain(|id, _| retain_slot(id));
            let existing = v.load_cached_vetkd_share(epoch, &master)?;
            if existing.public_anchor.anchor_commitment(epoch, node)? != current {
                return Err("master active anchor changed during refill".into());
            }
            (rep.public_anchor.anchor_commitment(epoch, node)?, None)
        } else {
            let info = v
                .staged_master_pool_info(epoch, &target_id)?
                .ok_or("missing staged master pool")?;
            if info.old_anchor != current
                || info.start != pending.start
                || info.new_cap != new_capacity
            {
                return Err("staged master pool boundary mismatch".into());
            }
            (info.new_anchor, Some(info.output))
        };
        let commitments = if let Some(rep) = generated.as_ref() {
            let existing = v.load_cached_vetkd_share(epoch, &master)?;
            let checked = rta_mpc::vetkd_trapdoor_dkg::verify_mp12_anchor_exchange(
                &mut actor,
                epoch,
                state.threshold,
                pending.start..new_capacity,
                &rep.public_anchor,
                openings.as_ref().ok_or("missing private opening checks")?,
                None,
                Some((&existing.public_anchor, &state.share_commitments, cursor)),
            )?;
            checked.into_values().map(|v| v.to_vec()).collect()
        } else {
            // Resume only an exact output already checked and sealed by this worker.
            actor.broadcast_public(41, &local)?
        };
        let mut headers = state.share_commitments.clone();
        for (&id, raw) in pending.participants.iter().zip(commitments) {
            let digest: [u8; 32] = raw.try_into().map_err(|_| "wrong commitment length")?;
            let _ = rta_zk::poseidon::bytes_to_digest(&digest)?;
            headers.insert(id, Id::new(digest));
        }
        let anchor_commitments: BTreeMap<u32, ByteArray<32>> = headers
            .iter()
            .map(|(&id, com)| (id, ByteArray::new(**com)))
            .collect();
        let output = pool_output(state, &headers)?;
        if let Some(old_out) = saved_output {
            if old_out != *output {
                return Err("inconsistent saved master pool".into());
            }
        }
        if let Some(rep) = generated {
            v.stage_imported_master_slots(
                &target_id,
                &master.rho_a,
                pending.start,
                new_capacity,
                &local,
                *output,
                &rep,
            )
            .await?;
        }
        if v.staged_master_pool_info(epoch, &target_id)?
            != Some(crate::signer_vault::StagedMasterPoolInfo {
                new_anchor: local,
                output: *output,
                old_anchor: current,
                start: pending.start,
                new_cap: new_capacity,
            })
        {
            return Err("wrong staged master pool boundary".into());
        }
        if actor
            .broadcast_public(42, output.as_slice())?
            .iter()
            .any(|b| b.as_slice() != output.as_slice())
        {
            return Err("master pool readiness disagreement".into());
        }
        let digest = rta_core::chain_kernel::Chain::vetkd_master_pool_replenish_digest(
            &self.genesis.chain_id,
            &target_id,
            epoch,
            new_capacity,
            &anchor_commitments,
        )?;
        let sk = MlDsa65PrivateKey::from_seed_bytes(*v.data.auth_sk_seed);
        let priv_key = ml_dsa_65::PrivateKey::try_from_bytes(*sk.raw_sk_bytes())
            .map_err(|_| "invalid local ML-DSA-65 private key".to_string())?;
        let sig = priv_key
            .try_sign(&digest, b"QTN-VETKD-MASTER-REPLENISH-SIG-V1")
            .map_err(|_| "failed to sign master pool replenishment".to_string())?;
        let mut readiness_signatures = BTreeMap::new();
        for (&id, raw_sig) in pending.participants.iter().zip(actor.broadcast_public(43, &sig)?) {
            let sig_arr: [u8; ml_dsa_65::SIG_LEN] = raw_sig
                .as_slice()
                .try_into()
                .map_err(|_| "invalid peer replenishment signature length".to_string())?;
            let pub_key = ml_dsa_65::PublicKey::try_from_bytes(*self.peers[&id].auth)
                .map_err(|_| "invalid peer ML-DSA-65 public key".to_string())?;
            if !pub_key.verify(&digest, &sig_arr, b"QTN-VETKD-MASTER-REPLENISH-SIG-V1") {
                return Err(format!("invalid master pool replenishment signature from node {id}"));
            }
            readiness_signatures.insert(id, ByteBuf::from(raw_sig));
        }
        Ok(rta_core::system_ops::SystemOp::ReplenishVetKdMasterPool {
            target_master_key_id: ByteArray::new(*target_id),
            target_epoch: epoch,
            new_pool_slots: new_capacity,
            anchor_commitments,
            readiness_signatures,
        })
    }

    pub(super) async fn start_pool_with_participants<E: Context>(
        &self,
        v: &mut IsolatedSignerVault<E>,
        pass: &[u8],
        new_capacity: u64,
        participants: Vec<u32>,
        automatic: bool,
    ) -> Result<PendingPool, String> {
        let node = v.data.node_id;
        let epoch = v.data.epoch;
        if v.data.key_slot != Slot::VetKd || v.pending_rotation()?.is_some() {
            return Err("replenishment requires the active vetKD vault".into());
        }
        self.vetkd_key(v)?;
        let chain = &self.genesis.chain_id;
        let intent = hash("ReplenishVetKdPool", &(chain, epoch, new_capacity))?;
        let (head, proofs) =
            self.fresh(v, 0, action_digest("ReplenishVetKdPool", node, &intent)?)?;
        let DecodedStateEntry::CommitteeEpoch(state) =
            head.lookup(&proofs, comm_state_key(Slot::VetKd))?
        else {
            return Err("missing pool committee".into());
        };
        let DecodedStateEntry::Global(g) = head.lookup(&proofs, global_state_key())? else {
            return Err("missing pool accounting".into());
        };
        let usage = &g.threshold_accounting;
        let master = self.genesis.vetkd_mpk.for_epoch(&state)?;
        usage.validate(master.master_key_id()?)?;
        usage.require_active(Some(&state), Slot::VetKd)?;
        let start = usage.vetkd_epoch_pool_capacity(epoch);
        if !usage.signed_genesis
            || usage.master.retired
            || state.epoch != epoch
            || state.pending_reshare.is_some()
            || new_capacity <= start
            || new_capacity > rta_core::threshold::MASTER_LIMIT
            || !self.peers.keys().eq(state.members.keys())
        {
            return Err("wrong epoch, capacity or peer set for pool".into());
        }
        if automatic
            && (usage.vetkd_epoch_remaining_slots(epoch) > LOW_WATER
                || new_capacity
                    != start
                        .saturating_add(LOW_WATER)
                        .min(rta_core::threshold::MASTER_LIMIT))
        {
            return Err("unconfirmed automatic refill request".into());
        }
        if new_capacity - start > 4095 {
            return Err("requested batch exceeds the active anchor window".into());
        }
        let active_ids: Vec<u32> = if participants.is_empty() {
            state.members.keys().copied().collect()
        } else {
            participants
        };
        if active_ids.len() < state.threshold
            || active_ids.len() > state.members.len()
            || !active_ids.contains(&node)
            || active_ids.windows(2).any(|w| w[0] >= w[1])
            || active_ids.iter().any(|id| !state.members.contains_key(id))
        {
            return Err("invalid active participant subset for pool".into());
        }
        let mut regs = BTreeMap::new();
        for (&id, who) in &state.members {
            let DecodedStateEntry::L2Signer(mut reg) =
                head.lookup(&proofs, signer_state_key(who))?
            else {
                return Err("missing pool member".into());
            };
            if let Some(ek) = state.transport_keys.get(&id) {
                reg.kem_ek = ek.clone();
            }
            if active_ids.contains(&id)
                && (!reg.active
                    || self.peers[&id].auth != reg.auth_pk
                    || self.peers[&id].transport != reg.kem_ek)
            {
                return Err("unavailable or unpinned pool member".into());
            }
            regs.insert(*who, reg);
        }
        let roster = Roster {
            state: &state,
            registrations: &regs,
        }
        .root()?;
        let (scope, sk) = v.local_identity(
            chain,
            usage.master.master_key_id,
            &state,
            &local_member(node, &state, &regs)?,
        )?;
        let (h, d) = head.checkpoint();
        head.still_fresh()?;
        v.checkpoint_accounting(h, d, usage, scope).await?;
        let active_peers: BTreeMap<u32, Peer> = active_ids
            .iter()
            .map(|&id| (id, self.peers[&id].clone()))
            .collect();
        let width = if active_ids.len() == state.members.len() {
            0
        } else {
            2
        };
        let net = Network {
            plan: Plan {
                chain: chain.clone(),
                slot: Slot::VetKd,
                key: usage.master.master_key_id,
                epoch,
                number: new_capacity,
                participants: active_ids.clone(),
                roster_root: Network::root(&active_peers)?,
                width,
                proving_parallelism: 1,
            },
            peers: active_peers,
        };
        let session = if active_ids.len() == state.members.len() {
            hash(
                "ReplenishVetKdPool",
                &(chain, epoch, start, new_capacity, roster),
            )?
        } else {
            hash(
                "ReplenishVetKdPoolSubset",
                &(chain, epoch, start, new_capacity, roster, &active_ids),
            )?
        };
        let io = SealedDelivery::for_network(&net, &v.data)?;
        let mesh = if automatic {
            Mesh::connect_refill(&net, &v.data, &io, session)?
        } else {
            Mesh::connect_for(&net, &v.data, &io, session)?
        };
        let abort = mesh.abort_handle()?;
        let keys = net.peers.iter().map(|(&id, p)| (id, *p.auth)).collect();
        let mut actor = LocalMpcParticipant::new_vetkd_refill(
            node,
            state.members.len(),
            state.threshold,
            session,
            keys,
            Zeroizing::new(*sk.raw_sk_bytes()),
            mesh,
        )?;
        let current = v.verified_commitment()?;
        let mut pending = v.pending_pool(pass)?;
        if let Some(candidate) = &pending {
            let valid = v.pending_pool_matches(start, new_capacity, &current)?
                && candidate.epoch == epoch
                && candidate.node_id == node
                && candidate.key_slot == Slot::VetKd
                && state.share_commitments.get(&node).map(|id| **id) == Some(current)
                && candidate.vetkd_mp12_payload.as_ref().is_some_and(|raw| {
                    rta_core::committee::vetkd_share_from_vault_bytes(
                        node,
                        epoch,
                        &master,
                        raw,
                        candidate.pairwise_prf_book(),
                    )
                    .is_ok_and(|rep| {
                        let slots = &rep.public_anchor.perturb_commitments;
                        slots
                            .keys()
                            .all(|&id| id < new_capacity || id == VETKD_RESHARE_SELFTEST_SLOT_ID)
                            && (start..new_capacity).all(|id| v.has_slot_record(&rep, id))
                            && candidate.offline.as_ref().is_some_and(|k| {
                                k.commitments.get(&node).map(|c| **c)
                                    == candidate.active_share_commitment().ok()
                                    && pool_output(&state, &k.commitments).ok() == Some(k.output)
                            })
                    })
                });
            if !valid {
                v.clear_pending_pool().await?;
                pending = None;
            }
        }
        let old_output = pending
            .as_ref()
            .and_then(|x| x.offline.as_ref())
            .map(|x| x.output);
        let versions =
            actor.broadcast_public(40, old_output.as_ref().map_or(&[], |x| x.as_slice()))?;
        let resume = !versions[0].is_empty() && versions.iter().all(|b| b == &versions[0]);
        let work = if resume {
            None
        } else {
            let mut rep = (*v.load_cached_vetkd_share(epoch, &master)?).clone();
            if rep
                .public_anchor
                .perturb_commitments
                .keys()
                .any(|&slot| slot >= start && slot != VETKD_RESHARE_SELFTEST_SLOT_ID)
            {
                return Err("overlapping pool slots".into());
            }
            v.restore_public_slots(&mut rep)?;
            let live: BTreeSet<_> = rep
                .public_anchor
                .perturb_commitments
                .keys()
                .copied()
                .filter(|&id| v.has_slot_record(&rep, id))
                .collect();
            rep.public_anchor
                .perturb_commitments
                .retain(|id, _| live.contains(id));
            rep.public_anchor
                .pool_v_off_packed
                .retain(|id, _| live.contains(id));
            if live.len() + (new_capacity - start) as usize > 4096 {
                return Err("active vetKD anchor window full".into());
            }
            rep.runtime_slots
                .lock()
                .map_err(|_| "poisoned slot cache")?
                .loaded_spill_cache
                .clear();
            Some(rep)
        };
        // The background thread owns the mesh and an immutable epoch snapshot.
        // Only the worker event loop can publish records to the active vault.
        let generation = std::thread::Builder::new()
            .name("vetkd-refill".into())
            .spawn(move || {
                let Some(mut rep) = work else {
                    return Ok((actor, None));
                };
                let verified = generate_slots(&mut actor, &mut rep, start, new_capacity)?;
                Ok((actor, Some((rep, verified))))
            })
            .map_err(|e| e.to_string())?;
        Ok(PendingPool {
            master_key_id: None,
            capacity: new_capacity,
            participants: active_ids,
            start,
            first_unused: usage.vetkd_epoch_used.get(&epoch).copied().unwrap_or(0),
            state,
            current,
            registered_mpk: None,
            resume: pending.filter(|_| resume),
            abort,
            generation: Some(generation),
        })
    }

    pub(super) async fn finish_pool<E: Context>(
        &self,
        v: &mut IsolatedSignerVault<E>,
        pass: &[u8],
        mut pending: PendingPool,
    ) -> Result<SystemPrimitivePayload, String> {
        let (mut actor, output) = pending
            .generation
            .take()
            .ok_or("missing refill task")?
            .join()
            .map_err(|_| "refill thread stopped")??;
        let (mut generated, openings) = output.unzip();
        let new_capacity = pending.capacity;
        let start = pending.start;
        let current = pending.current;
        let resume = pending.resume.take();
        let state = &pending.state;
        let node = v.data.node_id;
        let epoch = state.epoch;
        if v.data.epoch != epoch
            || v.pending_rotation()?.is_some()
            || v.verified_commitment()? != current
        {
            return Err("pool epoch or active commitment changed".into());
        }
        let chain = &self.genesis.chain_id;
        let master = self.genesis.vetkd_mpk.for_epoch(state)?;
        let sk = MlDsa65PrivateKey::from_seed_bytes(*v.data.auth_sk_seed);
        let cursor = if let Some(rep) = generated.as_mut() {
            let cursor = self.refill_cursor(v, &pending, &mut actor)?;
            let present: BTreeSet<_> = rep.public_anchor.perturb_commitments.keys().copied()
                .filter(|&slot| (start..new_capacity).contains(&slot) || v.has_slot_record(rep, slot))
                .collect();
            rep.public_anchor
                .perturb_commitments
                .retain(|slot, _| present.contains(slot));
            rep.public_anchor
                .pool_v_off_packed
                .retain(|slot, _| present.contains(slot));
            cursor
        } else {
            pending.first_unused
        };
        let old_output = resume
            .as_ref()
            .and_then(|n| n.offline.as_ref())
            .map(|k| k.output);
        let mut next = if let Some(ref rep) = generated {
            let mut bytes = vetkd_epoch_header(&rep)?;
            let mut next = v.data.clone();
            if let Some(old) = next.vetkd_mp12_payload.as_mut() {
                old.as_mut().zeroize();
            }
            next.vetkd_mp12_payload = Some(ByteBuf::from(std::mem::take(&mut *bytes)));
            next
        } else {
            resume.ok_or("missing saved pool")?
        };
        let restored = rta_core::committee::vetkd_share_from_vault_bytes(
            node,
            epoch,
            &master,
            next.vetkd_mp12_payload
                .as_ref()
                .ok_or("missing pool payload")?,
            next.pairwise_prf_book(),
        )?;
        let local = restored.public_anchor.anchor_commitment(epoch, node)?;
        let commitments = if let Some(rep) = generated.as_ref() {
            let existing = v.load_cached_vetkd_share(epoch, &master)?;
            let checked = rta_mpc::vetkd_trapdoor_dkg::verify_mp12_anchor_exchange(
                &mut actor,
                epoch,
                state.threshold,
                pending.start..new_capacity,
                &rep.public_anchor,
                openings.as_ref().ok_or("missing private opening checks")?,
                None,
                Some((&existing.public_anchor, &state.share_commitments, cursor)),
            )?;
            checked.into_values().map(|v| v.to_vec()).collect()
        } else {
            // Resume only an exact output already checked and sealed by this worker.
            actor.broadcast_public(41, &local)?
        };
        let mut headers = state.share_commitments.clone();
        for (&id, raw) in pending.participants.iter().zip(commitments) {
            let digest = raw.try_into().map_err(|_| "wrong commitment length")?;
            let _ = rta_zk::poseidon::bytes_to_digest(&digest)?;
            headers.insert(id, Id::new(digest));
        }
        let output = pool_output(state, &headers)?;
        if old_output.is_some_and(|old| old != output) {
            return Err("inconsistent saved pool".into());
        }
        if let Some(rep) = generated.as_ref() {
            v.save_pool_slots(rep, start, new_capacity).await?;
        }
        if !v.has_slot_record(&restored, start)
            || !v.has_slot_record(&restored, new_capacity - 1)
            || v.has_slot_record(&restored, new_capacity)
        {
            return Err("wrong staged pool boundary".into());
        }
        // A directly provisioned dev vault has no offline DKG record yet.
        // Persist its verified epoch-one context with the new commitments.
        let mut key = self.vetkd_key(v)?.clone();
        key.output = output;
        key.commitments.clone_from(&headers);
        next.offline = Some(key);
        v.stage_pool(&next, pass, start, new_capacity, &current)
            .await?;
        if actor
            .broadcast_public(42, output.as_slice())?
            .iter()
            .any(|b| b.as_slice() != output.as_slice())
        {
            return Err("pool readiness disagreement".into());
        }
        let digest = hash(
            "ReplenishVetKdPool",
            &(chain, epoch, new_capacity, &headers),
        )?;
        let vote = sign_threshold_vote(node, "ReplenishVetKdPool", &digest, sk.raw_sk_bytes())?;
        let mut votes = Votes::new();
        for (&id, sig) in pending.participants.iter().zip(actor.broadcast_public(43, &vote)?) {
            rta_core::p2p_node::verify_threshold_vote(
                id,
                "ReplenishVetKdPool",
                &digest,
                &sig,
                &self.peers[&id].auth,
            )?;
            votes.insert(id, ByteBuf::from(sig));
        }
        Ok(SystemPrimitivePayload::ReplenishVetKdPerturbationPool {
            epoch,
            new_capacity,
            new_share_commitments: headers,
            votes,
        })
    }
}

#[cfg(test)]
#[test]
fn refill_cursor_requires_complete_bounded_reports() {
    let mut reports: Vec<_> = [48u64, 49, 48, 49]
        .into_iter()
        .map(|n| n.to_be_bytes().to_vec())
        .collect();
    assert_eq!(agreed_refill_cursor(&reports, 4, 64).unwrap(), 49);
    assert!(agreed_refill_cursor(&reports, 5, 64).is_err());
    assert!(agreed_refill_cursor(&reports, 4, 48).is_err());
    reports[0].pop();
    assert!(agreed_refill_cursor(&reports, 4, 64).is_err());
}

#[test]
fn dev_epoch_refills_and_repairs_a_single_missing_factor() {
    use rta_core::{
        pq_vetkd::{
            aggregate_encrypted_vetkd_shares, client_decrypt_with_vetkd_share,
            derive_quorum_encrypted_vetkd_shares, generate_transport_keypair,
            replica_vetkd_share_from_vault_bytes, reshare_pq_vetkd_committee_with_ids,
            run_pq_vetkd_dkg_with_ids, vetkd_ibe_encrypt,
        },
        shamir::setup_pairwise_prf_network_for_ids,
    };
    use rta_mpc::{
        aead_channel::MpcPeerPrivateIdentity, vetkd_trapdoor_dkg::build_scoped_aead_endpoints,
    };
    use rand::SeedableRng;

    // A detached header is sufficient to start a refill. Rehydrate only
    // the public offsets from the old slots, as the worker does.
    fn reload(rep: &ReplicaVetKdShare) -> ReplicaVetKdShare {
        let raw = vetkd_epoch_header(rep).unwrap();
        let mut restored = replica_vetkd_share_from_vault_bytes(
            rep.node_id,
            rep.epoch,
            &rep.mpk,
            &raw,
            rep.prf_book.clone(),
        )
        .unwrap();
        assert!(restored.lr_q2_share.as_deref() == rep.lr_q2_share.as_deref());
        restored
            .public_anchor
            .restore_public_slots(|id, _| Some(rep.public_anchor.pool_v_off_packed[&id].to_vec()))
            .unwrap();
        restored
    }

    let mut rng = rand_chacha::ChaCha20Rng::seed_from_u64(44);
    let ids = [2, 8, 21, 30];
    let first = setup_pairwise_prf_network_for_ids(&ids, &mut rng);
    let (master, initial) = run_pq_vetkd_dkg_with_ids(1, 3, &ids, 1, &first, &mut rng).unwrap();
    let next = setup_pairwise_prf_network_for_ids(&ids, &mut rng);
    let (rotated, reshared) =
        reshare_pq_vetkd_committee_with_ids(&initial, 2, 3, &ids, 1, &next, &mut rng).unwrap();
    let ct = vetkd_ibe_encrypt(&master, "chain:test|pool", "alice", b"refilled", &mut rng);
    let keys = ids
        .iter()
        .map(|&id| {
            (
                id,
                MpcPeerPrivateIdentity::from_seeds(id, &[id as u8; 32], &[id as u8; 64]),
            )
        })
        .collect();
    for (epoch, mpk, mut reps) in [(1, master, initial), (2, rotated, reshared)] {
        assert!(reps.values().all(|r| r.lr_q2_share.is_some()));
        if epoch == 2 {
            reps.get_mut(&21).unwrap().lr_q2_share = None;
        }
        let links =
            build_scoped_aead_endpoints("test", epoch, [epoch as u8; 32], &keys, &mut rng).unwrap();
        let bases: BTreeMap<_, _> = reps
            .iter()
            .map(|(&id, rep)| {
                (
                    id,
                    ByteArray::new(rep.public_anchor.anchor_commitment(epoch, id).unwrap()),
                )
            })
            .collect();
        let refilled = std::thread::scope(|scope| {
            let mut handles = Vec::new();
            for (node, mut link) in links {
                let mut rep = reload(&reps[&node]);
                let prior = &reps[&node].public_anchor;
                let bases = &bases;
                handles.push(scope.spawn(move || {
                    let checked_openings = generate_slots(&mut link, &mut rep, 1, 2).unwrap();
                    let checked = rta_mpc::vetkd_trapdoor_dkg::verify_mp12_anchor_exchange(
                        &mut link,
                        epoch,
                        3,
                        1..2,
                        &rep.public_anchor,
                        &checked_openings,
                        None,
                        Some((prior, bases, 0)),
                    )
                    .unwrap();
                    assert_eq!(
                        checked[&node],
                        rep.public_anchor.anchor_commitment(epoch, node).unwrap()
                    );
                    assert!(rep.lr_q2_share.is_some());
                    assert!(reload(&rep).lr_q2_share.is_some());
                    (node, rep)
                }));
            }
            handles
                .into_iter()
                .map(|task| task.join().unwrap())
                .collect::<BTreeMap<_, _>>()
        });
        if epoch == 1 {
            assert!(ids
                .iter()
                .all(|id| refilled[id].lr_q2_share.as_deref() == reps[id].lr_q2_share.as_deref()));
        }
        let (tpk, tsk) = generate_transport_keypair(&mut rng);
        let (shares, _) = derive_quorum_encrypted_vetkd_shares(
            &refilled,
            &ids[..3],
            epoch,
            1,
            "chain:test|pool",
            "alice",
            Some(&ct),
            &tpk,
            &mut rng,
        )
        .unwrap();
        let aggregate = aggregate_encrypted_vetkd_shares(&shares, 3).unwrap();
        assert_eq!(
            client_decrypt_with_vetkd_share(&mpk, &tsk, &ct, &aggregate).unwrap(),
            b"refilled"
        );
    }
}

#[cfg(test)]
#[test]
fn cancelling_a_refill_interrupts_the_actor_before_rebinding() {
    crate::ceremony_net::assert_mesh_released_on_drop(|mesh, session| {
        let abort = mesh.abort_handle().unwrap();
        let key = MlDsa65PrivateKey::from_seed_bytes([1; 32]);
        let keys = (1..=3)
            .map(|id| {
                (
                    id,
                    *MlDsa65PrivateKey::from_seed_bytes([id as u8; 32]).raw_pk_bytes(),
                )
            })
            .collect();
        let mut actor = LocalMpcParticipant::new(
            1,
            1,
            session,
            keys,
            Zeroizing::new(*key.raw_sk_bytes()),
            mesh,
        )
        .unwrap();
        let generation = std::thread::spawn(move || {
            actor.broadcast_public(44, &[1])?;
            Ok((actor, None))
        });
        PendingPool {
            master_key_id: None,
            capacity: 2,
            participants: vec![1, 2, 3],
            start: 1,
            first_unused: 0,
            current: [1; 32],
            registered_mpk: None,
            resume: None,
            state: test_pool_state(),
            abort,
            generation: Some(generation),
        }
    });
}

#[cfg(test)]
fn test_pool_state() -> CommitteeEpochState {
    CommitteeEpochState {
        key_slot: Slot::VetKd,
        epoch: 1,
        threshold: 3,
        public_key_bytes: ByteBuf::new(),
        transport_keys: Default::default(),
        members: Default::default(),
        share_commitments: Default::default(),
        pending_reshare: None,
        pairwise_seed_commitments: Default::default(),
        pair_versions: Default::default(),
        active_signing_disputes: Default::default(),
    }
}

#[cfg(test)]
#[test]
fn dev_pool_uses_genesis_commitments_and_epoch_transport_pins() {
    let mut genesis = GenesisTemplate::deterministic("pool", 7, 0, BTreeMap::new());
    let mut state = test_pool_state();
    let snapshot = &mut genesis.genesis_snapshot;
    let transcript = Id::new([11; 32]);
    let mut expected = BTreeMap::new();
    for id in 1..=3u32 {
        let key = MlDsa65PrivateKey::from_seed_bytes([id as u8; 32]);
        let auth_pk = ByteArray::new(*key.raw_pk_bytes());
        let account = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, &*auth_pk, 0);
        let kem_ek = ByteBuf::from(vec![id as u8; 32]);
        state.members.insert(id, account);
        state.share_commitments.insert(id, Id::new([id as u8; 32]));
        if id == 2 {
            state.transport_keys.insert(id, ByteBuf::from(vec![9; 32]));
        }
        let transport = state.transport_keys.get(&id).unwrap_or(&kem_ek);
        expected.insert(
            id,
            Id::new(hash("OfflinePeer", &(id, &auth_pk, transport)).unwrap()),
        );
        snapshot.l2_signers.push((
            account,
            L2SignerRegistration {
                account,
                auth_pk,
                kem_ek,
                active: true,
                endpoint_hint: String::new(),
                registered_height: 0,
                key_lock_until_height: 0,
            },
        ));
    }
    snapshot.committee_epochs.push((Slot::VetKd, state.clone()));
    let key = StoredKey::dev_vetkd(&genesis, transcript).unwrap();
    assert_eq!(key.transcript_root, transcript);
    assert_eq!(key.roster, expected);
    assert_eq!(key.commitments, state.share_commitments);
    assert_eq!(key.output, pool_output(&state, &key.commitments).unwrap());
    genesis.genesis_snapshot.l2_signers.pop();
    assert!(StoredKey::dev_vetkd(&genesis, transcript).is_err());
}

#[cfg(test)]
#[test]
fn m_of_n_subset_refill_succeeds_with_offline_peer_and_preserves_privacy() {
    use rand::SeedableRng;
    use rta_core::{
        pq_vetkd::{
            aggregate_encrypted_vetkd_shares, client_decrypt_with_vetkd_share,
            derive_quorum_encrypted_vetkd_shares, generate_transport_keypair,
            replica_vetkd_share_from_vault_bytes, run_pq_vetkd_dkg_with_ids,
            vetkd_ibe_encrypt,
        },
        shamir::setup_pairwise_prf_network_for_ids,
    };

    let mut rng = rand_chacha::ChaCha20Rng::seed_from_u64(0x4D4F_464E);
    let all_ids = [2u32, 8, 21, 30]; // 3-of-4 committee; node 30 is OFFLINE during refill!
    let active_subset = [2u32, 8, 21];
    let prf = setup_pairwise_prf_network_for_ids(&all_ids, &mut rng);
    let (mpk, initial) = run_pq_vetkd_dkg_with_ids(1, 3, &all_ids, 1, &prf, &mut rng).unwrap();
    let ct = vetkd_ibe_encrypt(&mpk, "chain:test|m-of-n", "bob", b"m-of-n-refilled", &mut rng);

    let mut sockets = Vec::new();
    let mut peers = BTreeMap::new();
    let mut vaults = BTreeMap::new();
    let mut auth_keys = BTreeMap::new();
    for &node in &active_subset {
        let sock = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let v = SignerVaultData::generate_fresh(node, Slot::VetKd, 1, vec![], vec![], BTreeMap::new());
        let sk = MlDsa65PrivateKey::from_seed_bytes(*v.auth_sk_seed);
        auth_keys.insert(node, *sk.raw_pk_bytes());
        peers.insert(
            node,
            Peer {
                addr: sock.local_addr().unwrap().to_string(),
                auth: ByteArray::new(*sk.raw_pk_bytes()),
                transport: v.kem_ek.clone(),
            },
        );
        sockets.push(sock);
        vaults.insert(node, v);
    }
    let key_id = Id::new(mpk.master_key_id().unwrap());
    let net = Network::presign("test-m-of-n".into(), Slot::VetKd, key_id, 1, 2, peers).unwrap();
    assert_eq!(net.plan.width, 2);
    let session = net.plan.session().unwrap();
    drop(sockets);

    let bases: BTreeMap<_, _> = active_subset
        .iter()
        .map(|&id| {
            (
                id,
                ByteArray::new(initial[&id].public_anchor.anchor_commitment(1, id).unwrap()),
            )
        })
        .collect();

    let refilled = std::thread::scope(|scope| {
        let mut handles = Vec::new();
        for &node in &active_subset {
            let vault = &vaults[&node];
            let net = &net;
            let auth_keys = auth_keys.clone();
            let raw = vetkd_epoch_header(&initial[&node]).unwrap();
            let mut rep = replica_vetkd_share_from_vault_bytes(
                node,
                1,
                &mpk,
                &raw,
                initial[&node].prf_book.clone(),
            )
            .unwrap();
            rep.public_anchor
                .restore_public_slots(|id, _| {
                    Some(initial[&node].public_anchor.pool_v_off_packed[&id].to_vec())
                })
                .unwrap();
            let prior = &initial[&node].public_anchor;
            let bases = &bases;
            handles.push(scope.spawn(move || {
                let io = SealedDelivery::for_network(net, vault).unwrap();
                let mesh = Mesh::connect_for(net, vault, &io, session).unwrap();
                let sk = MlDsa65PrivateKey::from_seed_bytes(*vault.auth_sk_seed);
                // `m = 3` of `full_n = 4` nodes participate, keeping full `f_priv = 1` privacy!
                let mut actor = LocalMpcParticipant::new_vetkd_refill(
                    node,
                    all_ids.len(),
                    3,
                    session,
                    auth_keys,
                    Zeroizing::new(*sk.raw_sk_bytes()),
                    mesh,
                )
                .unwrap();
                let checked_openings = generate_slots(&mut actor, &mut rep, 1, 2).unwrap();
                let checked = rta_mpc::vetkd_trapdoor_dkg::verify_mp12_anchor_exchange(
                    &mut actor,
                    1,
                    3,
                    1..2,
                    &rep.public_anchor,
                    &checked_openings,
                    None,
                    Some((prior, bases, 0)),
                )
                .unwrap();
                assert_eq!(checked.len(), 3);
                assert!(!checked.contains_key(&30));
                assert_eq!(
                    checked[&node],
                    rep.public_anchor.anchor_commitment(1, node).unwrap()
                );
                (node, rep)
            }));
        }
        handles
            .into_iter()
            .map(|h| h.join().unwrap())
            .collect::<BTreeMap<_, _>>()
    });

    let (tpk, tsk) = generate_transport_keypair(&mut rng);
    let (shares, _) = derive_quorum_encrypted_vetkd_shares(
        &refilled,
        &active_subset,
        1,
        1,
        "chain:test|m-of-n",
        "bob",
        Some(&ct),
        &tpk,
        &mut rng,
    )
    .unwrap();
    let aggregate = aggregate_encrypted_vetkd_shares(&shares, 3).unwrap();
    assert_eq!(
        client_decrypt_with_vetkd_share(&mpk, &tsk, &ct, &aggregate).unwrap(),
        b"m-of-n-refilled"
    );
}
