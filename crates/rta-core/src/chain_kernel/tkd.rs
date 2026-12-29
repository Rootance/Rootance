//! Master directory, handover rules and operation preflight.

use super::*;

/// Validates a `PQ-TKD` identity suffix (`1..=128` bytes of `[A-Za-z0-9._:/@+-]`).
pub fn validate_tkd_identity_suffix(suffix: &str) -> Result<(), String> {
    if suffix.is_empty() || suffix.len() > MAX_TKD_IDENTITY_SUFFIX_BYTES {
        return Err(format!(
            "INVALID_TKD_IDENTITY: suffix must be 1..={} bytes",
            MAX_TKD_IDENTITY_SUFFIX_BYTES
        ));
    }
    if !suffix
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"._:/@+-".contains(&b))
    {
        return Err("INVALID_TKD_IDENTITY: suffix contains forbidden characters".into());
    }
    Ok(())
}

/// Complete STAGE-1 validation of a Module-MP12 `PQ-TKD` key-extraction request: payload size,
/// canonical `82.5 KiB` Ring-LWE transport public key structure, and ciphertext scope/identity/KEM
/// header validation (zero client STARK proof!). Anything a replica would reject is rejected here
/// BEFORE `Gas` is charged and the call is queued for post-finality execution.
pub fn validate_tkd_request(
    mpk: &PqTkdMasterPublicKey,
    enforced_scope: &str,
    enforced_identity: &str,
    ciphertext: &PqTkdCiphertext,
    tpk: &PqTransportPublicKey,
) -> Result<(), String> {
    let _ = mpk.master_key_id()?;
    if ciphertext.encrypted_payload.len() > MAX_TKD_PAYLOAD_BYTES {
        return Err(format!(
            "TKD_PAYLOAD_TOO_LARGE: {} B > {} B",
            ciphertext.encrypted_payload.len(),
            MAX_TKD_PAYLOAD_BYTES
        ));
    }
    tpk.validate()
        .map_err(|e| format!("INVALID_TRANSPORT_PUBLIC_KEY: {}", e))?;
    ciphertext.validate_structure(enforced_scope, enforced_identity)?;
    Ok(())
}

/// Lock-free cryptographic and semantic preflight validator for ephemeral `StrongBeacon` and
/// multi-master `PQ-TKD` [`SystemOp`]s submitted to `POST /rpc/beacon/op`.
pub struct BeaconOpPreflight {
    chain_id: String,
    kind: BeaconOpPreflightKind,
}

struct HandoverChecks {
    threshold: usize,
    outgoing: BTreeMap<NodeId, [u8; PK_BYTES]>,
    masters: BTreeMap<ByteArray<32>, (crate::pq_tkd::PqTkdMasterPublicKey, u64, u64)>,
}

impl HandoverChecks {
    fn verify(
        &self,
        chain: &str,
        epoch: u64,
        digest: &Hash256,
        signatures: &BTreeMap<NodeId, ByteBuf>,
        tests: &BTreeMap<ByteArray<32>, crate::pq_tkd::PackedTkdIdentityKeyV3>,
    ) -> Result<(), String> {
        if self.threshold < 2 {
            return Err("INCOMPLETE_TKD_HANDOVER_SELF_TEST".into());
        }
        Chain::verify_committee_quorum_sigs_with(
            self.threshold,
            &self.outgoing,
            digest,
            b"RTA-TKD-HANDOVER-OUTGOING-V1",
            signatures,
        )?;
        let scope = format!("chain:{chain}|tkd-handover:{epoch}");
        let identity = hex::encode(digest);
        for (id, test) in tests {
            let Some((mpk, maint, used)) = self.masters.get(id) else {
                return Err("INCOMPLETE_TKD_HANDOVER_SELF_TEST".into());
            };
            if *maint == 0 || *used >= crate::threshold::MASTER_LIMIT {
                return Err("TKD_HANDOVER_SELF_TEST_BUDGET_EXHAUSTED".into());
            }
            if test.canister_scope != scope || test.identity != identity {
                return Err("INVALID_TKD_HANDOVER_CHALLENGE".into());
            }
            test.into_verified_key(mpk)?;
        }
        // Only a master without any budget left for a test extraction may skip its self-test.
        if self.masters.iter().any(|(id, (_, maint, used))| {
            *maint > 0 && *used < crate::threshold::MASTER_LIMIT && !tests.contains_key(id)
        }) {
            return Err("INCOMPLETE_TKD_HANDOVER_SELF_TEST".into());
        }
        Ok(())
    }
}

enum BeaconOpPreflightKind {
    RegisterBeaconPkBatch {
        active_beacon_batch_id: Option<u64>,
        latest_strong_beacon_round: u64,
        duplicate: bool,
        roster: Vec<NodeId>,
        tkd_committee: Option<(u64, usize)>,
        auth_pks: BTreeMap<NodeId, [u8; PK_BYTES]>,
    },
    SettleEphemeralBeaconRound {
        expected_round: u64,
        active_batch_id: u64,
        manifest: crate::beacon_pke::BeaconPkBatchManifest,
    },
    RegisterTkdMaster {
        roster_ids: Vec<NodeId>,
        height: u64,
        legacy_k0_id: Hash256,
        rho_a: Hash256,
        tkd_epoch: Option<u64>,
        threshold: usize,
        auth_pks: BTreeMap<NodeId, [u8; PK_BYTES]>,
        all_member_auth_pks: BTreeMap<NodeId, [u8; PK_BYTES]>,
        existing_masters: Vec<(
            Hash256,
            u64,
            crate::pq_tkd::lifecycle::Purpose,
            crate::pq_tkd::lifecycle::MasterLifecycleStatus,
            crate::pq_tkd::lifecycle::MasterBudget,
        )>,
    },
    TransitionTkdMasterStatus {
        chain_height: u64,
        current_status: crate::pq_tkd::lifecycle::MasterLifecycleStatus,
        has_open_orders: bool,
        threshold: usize,
        auth_pks: BTreeMap<NodeId, [u8; PK_BYTES]>,
    },
    CompleteTkdBatchHandover {
        roster_ids: Vec<NodeId>,
        roster_root: Hash256,
        target_committee_epoch: Option<u64>,
        threshold: usize,
        auth_pks: BTreeMap<NodeId, [u8; PK_BYTES]>,
        all_member_auth_pks: BTreeMap<NodeId, [u8; PK_BYTES]>,
        live_masters: BTreeMap<Hash256, u64>,
        checks: HandoverChecks,
    },
    ReplenishTkdMasterPool {
        roster_ids: Vec<NodeId>,
        active_committee_epoch: Option<u64>,
        master_activated_epoch: u64,
        master_status: crate::pq_tkd::lifecycle::MasterLifecycleStatus,
        current_pool_capacity: u64,
        current_anchors: BTreeMap<NodeId, ByteArray<32>>,
        threshold: usize,
        auth_pks: BTreeMap<NodeId, [u8; PK_BYTES]>,
        all_member_auth_pks: BTreeMap<NodeId, [u8; PK_BYTES]>,
    },
    PlanTkdMaster {
        chain_height: u64,
        duplicate: bool,
        threshold: usize,
        auth_pks: BTreeMap<NodeId, [u8; PK_BYTES]>,
        existing_masters: Vec<(
            u64,
            crate::pq_tkd::lifecycle::Purpose,
            crate::pq_tkd::lifecycle::MasterLifecycleStatus,
            crate::pq_tkd::lifecycle::MasterBudget,
        )>,
    },
    ReplenishLegacyTkdPool {
        roster_ids: Vec<NodeId>,
        active_committee_epoch: Option<u64>,
        current_pool_capacity: u64,
        current_share_commitments: BTreeMap<NodeId, ByteArray<32>>,
        threshold: usize,
        auth_pks: BTreeMap<NodeId, [u8; PK_BYTES]>,
        all_member_auth_pks: BTreeMap<NodeId, [u8; PK_BYTES]>,
    },
    SubmitTkdDisputeProof {
        next_height: u64,
        derivation_anchor: crate::threshold::Id,
        expected_output_digest: Option<crate::threshold::Id>,
        history: crate::threshold_history::History,
    },
}

impl BeaconOpPreflight {
    /// Runs full cryptographic signature and state-invariant verification without holding any
    /// consensus state mutex.
    pub fn verify(&self, op: &SystemOp) -> Result<(), String> {
        use crate::pq_tkd::lifecycle::{MasterBudget, MasterLifecycleStatus};
        match (&self.kind, op) {
            (
                BeaconOpPreflightKind::RegisterBeaconPkBatch {
                    active_beacon_batch_id,
                    latest_strong_beacon_round,
                    duplicate,
                    tkd_committee,
                    roster,
                    auth_pks,
                },
                SystemOp::RegisterBeaconPkBatch { batch },
            ) => {
                let _ = batch.manifest.round_count()?;
                let batch_id = batch.manifest.batch_id;
                if let Some(prev_id) = active_beacon_batch_id {
                    if batch_id <= *prev_id {
                        return Err(format!(
                            "NON_MONOTONIC_BEACON_PK_BATCH_ID: new={batch_id} <= active={prev_id}"
                        ));
                    }
                }
                if *duplicate {
                    return Err(format!("DUPLICATE_BEACON_PK_BATCH: batch_id={batch_id}"));
                }
                let next_round = latest_strong_beacon_round.saturating_add(1);
                if batch.manifest.end_round <= next_round {
                    return Err("STALE_BEACON_PK_BATCH".into());
                }
                if let Some((epoch, threshold)) = tkd_committee {
                    if batch.manifest.epoch != *epoch {
                        return Err(format!(
                            "BEACON_BATCH_EPOCH_MISMATCH: manifest={} active={epoch}",
                            batch.manifest.epoch
                        ));
                    }
                    if (batch.manifest.threshold as usize) != (*threshold).max(2) {
                        return Err(format!(
                            "BEACON_BATCH_THRESHOLD_MISMATCH: manifest={} committee={threshold}",
                            batch.manifest.threshold
                        ));
                    }
                    if !batch.manifest.has_complete_images()
                        || batch.manifest.dealer_transcript_root.is_none()
                        || !batch.manifest.member_share_roots.keys().eq(roster.iter())
                    {
                        return Err("BEACON_BATCH_MEMBER_NOT_IN_COMMITTEE".into());
                    }
                }
                crate::beacon_pke::verify_beacon_batch_record(&self.chain_id, batch, auth_pks)?;
                // Only fully verified future batches can be deferred in the op pool.
                if batch.manifest.start_round > next_round {
                    return Err("BEACON_BATCH_SWITCH_TOO_EARLY".into());
                }
                Ok(())
            }
            (
                BeaconOpPreflightKind::SettleEphemeralBeaconRound {
                    expected_round,
                    active_batch_id,
                    manifest,
                },
                SystemOp::SettleEphemeralBeaconRound {
                    round,
                    pk,
                    pk_proof,
                    sk_s_packed,
                    sk_e_packed,
                    ..
                },
            ) => {
                if *round != *expected_round {
                    return Err(format!(
                        "BEACON_ROUND_MISMATCH: expected round {expected_round}, got {round}"
                    ));
                }
                if pk.round != *round {
                    return Err("BEACON_PK_ROUND_MISMATCH".into());
                }
                if pk.batch_id != *active_batch_id {
                    return Err(format!(
                        "INACTIVE_EPHEMERAL_BEACON_BATCH: pk.batch_id={} active={active_batch_id}",
                        pk.batch_id
                    ));
                }
                crate::beacon_pke::verify_opened_beacon_round_secret(
                    &self.chain_id,
                    manifest,
                    pk,
                    pk_proof,
                    sk_s_packed,
                    sk_e_packed,
                )?;
                Ok(())
            }
            (
                BeaconOpPreflightKind::RegisterTkdMaster {
                    roster_ids,
                    height,
                    legacy_k0_id,
                    rho_a,
                    tkd_epoch,
                    threshold,
                    auth_pks,
                    all_member_auth_pks,
                    existing_masters,
                },
                SystemOp::RegisterTkdMaster {
                    master_record: rec,
                    readiness_signatures,
                },
            ) => {
                if rec.generation == 0 || rec.status != MasterLifecycleStatus::Active {
                    return Err("INVALID_TKD_MASTER_REGISTRATION_STATE".into());
                }
                if rec.activated_height == 0 || rec.activated_height > height.saturating_add(1) {
                    return Err("INVALID_TKD_ACTIVATION_HEIGHT".into());
                }
                if rec.authority.is_some()
                    || !rec.epoch_slots_used.is_empty()
                    || !rec.prior_anchor_generations.is_empty()
                    || rec.retired_effective_height.is_some()
                    || rec.epoch_pool_capacity.len() != 1
                    || !(1..=crate::threshold::MASTER_LIMIT).contains(&rec.pool_capacity())
                {
                    return Err("INVALID_INITIAL_TKD_EPOCH_SLOTS".into());
                }
                let digest = Chain::tkd_master_readiness_digest(&self.chain_id, rec)?;
                Chain::verify_all_member_anchor_consent_with(
                    *threshold,
                    auth_pks,
                    all_member_auth_pks,
                    roster_ids,
                    &digest,
                    b"RTA-TKD-MASTER-READY-SIG-V1",
                    readiness_signatures,
                )?;
                rec.mpk.validate()?;
                let computed_id = rec.mpk.master_key_id()?;
                if computed_id == *legacy_k0_id {
                    return Err("CANNOT_REGISTER_LEGACY_K0_AS_MULTI_MASTER".into());
                }
                if computed_id != *rec.master_key_id
                    || *rec.budget.key_id != computed_id
                    || *rec.mpk.rho_a != *rho_a
                {
                    return Err("TKD_MASTER_KEY_OR_RHO_MISMATCH".into());
                }
                TkdMasterRecord::validate_pair_roots(
                    &rec.pair_commitments,
                    &rec.anchor_commitments,
                )?;
                let expected_budget = MasterBudget::prepare(rec.master_key_id, rec.purpose)?;
                if rec.budget != expected_budget {
                    return Err("INVALID_INITIAL_TKD_BUDGET".into());
                }
                if let Some(active_epoch) = tkd_epoch {
                    if rec.activated_epoch != *active_epoch {
                        return Err(format!(
                            "TKD_MASTER_EPOCH_MISMATCH: record={} active={active_epoch}",
                            rec.activated_epoch
                        ));
                    }
                }
                TkdMasterRecord::validate_anchor_commitments(
                    &rec.anchor_commitments,
                    roster_ids.iter().copied(),
                )?;
                rec.purpose.range()?;
                if existing_masters.iter().any(|(id, ..)| *id == computed_id) {
                    return Err("DUPLICATE_TKD_MASTER_KEY".into());
                }
                let live_count = existing_masters
                    .iter()
                    .filter(|(_, _, _, st, _)| !matches!(st, MasterLifecycleStatus::Retired { .. }))
                    .count();
                if live_count >= MAX_TKD_DIRECTORY_MASTERS {
                    return Err(format!(
                        "TKD_ACTIVE_MASTER_CAP_EXCEEDED: max {MAX_TKD_DIRECTORY_MASTERS} directory masters"
                    ));
                }
                let scoped_live_count = existing_masters
                    .iter()
                    .filter(|(_, _, p, st, _)| {
                        !matches!(st, MasterLifecycleStatus::Retired { .. })
                            && if rec.purpose.is_identity_sharded() {
                                rec.purpose.identity_shard_overlaps(*p)
                            } else {
                                !p.is_identity_sharded()
                            }
                    })
                    .count();
                if scoped_live_count >= MAX_ACTIVE_TKD_MASTERS {
                    return Err(format!(
                        "TKD_ACTIVE_MASTER_CAP_EXCEEDED: max {MAX_ACTIVE_TKD_MASTERS} live masters"
                    ));
                }
                for (_, generation, purpose, status, budget) in existing_masters {
                    rec.purpose.follows(rec.generation, *purpose, *generation)?;
                    if rec.purpose.is_identity()
                        && purpose.is_identity()
                        && rec.purpose.identity_shard_overlaps(*purpose)
                        && *status == MasterLifecycleStatus::Active
                        && !budget.should_switch_identity()?
                    {
                        return Err("PREMATURE_IDENTITY_MASTER_SWITCH".into());
                    }
                }
                Ok(())
            }
            (
                BeaconOpPreflightKind::TransitionTkdMasterStatus {
                    chain_height,
                    current_status,
                    has_open_orders,
                    threshold,
                    auth_pks,
                },
                SystemOp::TransitionTkdMasterStatus {
                    target_master_key_id,
                    new_status,
                    height,
                    readiness_signatures,
                },
            ) => {
                let next_height = chain_height.checked_add(1).ok_or("block height overflow")?;
                if *height == 0
                    || next_height < *height
                    || next_height
                        > height.saturating_add(TKD_MASTER_OP_HEIGHT_WINDOW_BLOCKS)
                {
                    return Err(format!(
                        "INVALID_TRANSITION_HEIGHT: op_height={height}, next_height={next_height}"
                    ));
                }
                match (*current_status, *new_status) {
                    (
                        MasterLifecycleStatus::Active,
                        MasterLifecycleStatus::ExtractOnly { sunset_height },
                    ) => {
                        if sunset_height <= next_height || sunset_height <= *height {
                            return Err("INVALID_TKD_SUNSET_HEIGHT".into());
                        }
                    }
                    (
                        MasterLifecycleStatus::ExtractOnly { sunset_height },
                        MasterLifecycleStatus::Retired { retired_height },
                    ) => {
                        if retired_height < sunset_height
                            || *height < sunset_height
                            || retired_height != *height
                            || next_height < sunset_height
                        {
                            return Err("TKD_MASTER_BEFORE_SUNSET".into());
                        }
                        if *has_open_orders {
                            return Err("TKD_MASTER_HAS_PENDING_HOLDS".into());
                        }
                    }
                    _ => return Err("INVALID_TKD_STATUS_TRANSITION".into()),
                }
                let digest = Chain::tkd_master_status_transition_digest(
                    &self.chain_id,
                    target_master_key_id.as_ref(),
                    *new_status,
                    *height,
                )?;
                Chain::verify_committee_quorum_sigs_with(
                    *threshold,
                    auth_pks,
                    &digest,
                    b"RTA-TKD-MASTER-STATUS-SIG-V1",
                    readiness_signatures,
                )
            }
            (
                BeaconOpPreflightKind::CompleteTkdBatchHandover {
                    roster_ids,
                    roster_root,
                    target_committee_epoch,
                    threshold,
                    auth_pks,
                    all_member_auth_pks,
                    live_masters,
                    checks,
                },
                SystemOp::CompleteTkdBatchHandover {
                    target_epoch,
                    master_anchors,
                    master_pairs,
                    master_capacities,
                    outgoing_signatures,
                    test_keys,
                    readiness_signatures,
                },
            ) => {
                if Some(*target_epoch) != *target_committee_epoch {
                    return Err("INVALID_HANDOVER_EPOCH".into());
                }
                if live_masters.is_empty() {
                    return Err("NO_LIVE_TKD_MASTERS_FOR_HANDOVER".into());
                }
                if master_anchors.len() != live_masters.len()
                    || !master_pairs.keys().eq(master_anchors.keys())
                    || !master_capacities.keys().eq(master_anchors.keys())
                    || master_capacities
                        .values()
                        .any(|n| !(1..=crate::threshold::MASTER_LIMIT).contains(n))
                {
                    return Err("INCOMPLETE_TKD_BATCH_HANDOVER".into());
                }
                for (id, activated_epoch) in live_masters {
                    if activated_epoch.checked_add(1) != Some(*target_epoch) {
                        return Err("STALE_TKD_BATCH_HANDOVER_EPOCH".into());
                    }
                    let Some(anchors) = master_anchors.get(&ByteArray::new(*id)) else {
                        return Err("MISSING_MASTER_IN_BATCH_HANDOVER".into());
                    };
                    TkdMasterRecord::validate_pair_roots(
                        &master_pairs[&ByteArray::new(*id)],
                        anchors,
                    )?;
                    if !anchors.keys().eq(roster_ids.iter())
                        || anchors
                            .values()
                            .any(|c| rta_zk::poseidon::bytes_to_digest(c).is_err())
                    {
                        return Err("INVALID_HANDOVER_ANCHORS".into());
                    }
                }
                let digest = Chain::tkd_batch_handover_digest(
                    &self.chain_id,
                    *target_epoch,
                    master_anchors,
                    master_pairs,
                    master_capacities,
                    roster_root,
                )?;
                Chain::verify_all_member_anchor_consent_with(
                    *threshold,
                    auth_pks,
                    all_member_auth_pks,
                    roster_ids,
                    &Chain::tkd_handover_readiness_digest(&digest, test_keys)?,
                    b"RTA-TKD-BATCH-HANDOVER-SIG-V2",
                    readiness_signatures,
                )?;
                checks.verify(
                    &self.chain_id,
                    *target_epoch,
                    &digest,
                    outgoing_signatures,
                    test_keys,
                )
            }
            (
                BeaconOpPreflightKind::ReplenishTkdMasterPool {
                    roster_ids,
                    active_committee_epoch,
                    master_activated_epoch,
                    master_status,
                    current_pool_capacity,
                    current_anchors,
                    threshold,
                    auth_pks,
                    all_member_auth_pks,
                },
                SystemOp::ReplenishTkdMasterPool {
                    target_master_key_id,
                    target_epoch,
                    new_pool_slots,
                    anchor_commitments,
                    readiness_signatures,
                },
            ) => {
                if *target_epoch == 0 || Some(*target_epoch) != *active_committee_epoch {
                    return Err("TKD_MASTER_EPOCH_MISMATCH".into());
                }
                if matches!(master_status, MasterLifecycleStatus::Retired { .. }) {
                    return Err("TKD_MASTER_RETIRED".into());
                }
                if *master_activated_epoch != *target_epoch {
                    return Err("TKD_MASTER_EPOCH_MISMATCH".into());
                }
                if *new_pool_slots <= *current_pool_capacity
                    || *new_pool_slots > crate::threshold::MASTER_LIMIT
                {
                    return Err("TKD_POOL_REPLENISH_INVALID_CAPACITY".into());
                }
                TkdMasterRecord::validate_anchor_commitments(
                    anchor_commitments,
                    roster_ids.iter().copied(),
                )?;
                let digest = Chain::tkd_master_pool_replenish_digest(
                    &self.chain_id,
                    target_master_key_id.as_ref(),
                    *target_epoch,
                    *new_pool_slots,
                    anchor_commitments,
                )?;
                Chain::verify_changed_anchor_consent_with(
                    *threshold,
                    auth_pks,
                    all_member_auth_pks,
                    current_anchors,
                    anchor_commitments,
                    &digest,
                    b"RTA-TKD-MASTER-REPLENISH-SIG-V1",
                    readiness_signatures,
                )
            }
            (
                BeaconOpPreflightKind::PlanTkdMaster {
                    chain_height,
                    duplicate,
                    threshold,
                    auth_pks,
                    existing_masters,
                },
                SystemOp::PlanTkdMaster {
                    purpose,
                    target_generation,
                    height,
                    readiness_signatures,
                },
            ) => {
                let next_height = chain_height.checked_add(1).ok_or("block height overflow")?;
                if *height == 0
                    || next_height < *height
                    || next_height
                        > height.saturating_add(TKD_MASTER_OP_HEIGHT_WINDOW_BLOCKS)
                {
                    return Err("INVALID_PLAN_HEIGHT".into());
                }
                if *target_generation == 0 {
                    return Err("INVALID_TKD_PLAN_GENERATION".into());
                }
                if *duplicate {
                    return Err("DUPLICATE_TKD_MASTER_PLAN".into());
                }
                purpose.range()?;
                for (generation, existing_purpose, status, budget) in existing_masters {
                    purpose.follows(*target_generation, *existing_purpose, *generation)?;
                    if purpose.is_identity()
                        && existing_purpose.is_identity()
                        && purpose.identity_shard_overlaps(*existing_purpose)
                        && *status == MasterLifecycleStatus::Active
                        && !budget.plan_identity_successor()?
                    {
                        return Err("PREMATURE_IDENTITY_MASTER_PLAN".into());
                    }
                }
                let digest = Chain::tkd_master_plan_digest(
                    &self.chain_id,
                    *purpose,
                    *target_generation,
                    *height,
                )?;
                Chain::verify_committee_quorum_sigs_with(
                    *threshold,
                    auth_pks,
                    &digest,
                    b"RTA-TKD-MASTER-PLAN-SIG-V1",
                    readiness_signatures,
                )
            }
            (
                BeaconOpPreflightKind::ReplenishLegacyTkdPool {
                    roster_ids,
                    active_committee_epoch,
                    current_pool_capacity,
                    current_share_commitments,
                    threshold,
                    auth_pks,
                    all_member_auth_pks,
                },
                SystemOp::ReplenishLegacyTkdPool {
                    target_epoch,
                    new_pool_slots,
                    anchor_commitments,
                    readiness_signatures,
                },
            ) => {
                if *target_epoch == 0 || Some(*target_epoch) != *active_committee_epoch {
                    return Err("TKD_POOL_REPLENISH_EPOCH_MISMATCH".into());
                }
                if *new_pool_slots <= *current_pool_capacity
                    || *new_pool_slots > crate::threshold::MASTER_LIMIT
                {
                    return Err("TKD_POOL_REPLENISH_INVALID_CAPACITY".into());
                }
                TkdMasterRecord::validate_anchor_commitments(
                    anchor_commitments,
                    roster_ids.iter().copied(),
                )?;
                let digest = rta_zk::threshold::hash(
                    "ReplenishTkdPool",
                    &(
                        &self.chain_id,
                        *target_epoch,
                        *new_pool_slots,
                        anchor_commitments,
                    ),
                )?;
                Chain::verify_changed_legacy_pool_votes_with(
                    *threshold,
                    auth_pks,
                    all_member_auth_pks,
                    current_share_commitments,
                    anchor_commitments,
                    &digest,
                    readiness_signatures,
                )
            }
            (
                BeaconOpPreflightKind::SubmitTkdDisputeProof {
                    next_height,
                    derivation_anchor,
                    expected_output_digest,
                    history,
                },
                SystemOp::SubmitTkdDisputeProof {
                    share_input,
                    contribution,
                    ..
                },
            ) => {
                let _ = crate::threshold_history::evaluate_tkd_challenge_proof(
                    &self.chain_id,
                    *next_height,
                    history,
                    *derivation_anchor,
                    expected_output_digest.as_ref(),
                    share_input,
                    contribution,
                )?;
                Ok(())
            }
            _ => Err("BEACON_OP_PREFLIGHT_MISMATCH".into()),
        }
    }
}

impl Chain {
    fn current_master_authority(
        &self,
    ) -> Result<crate::state_delta::TkdHandoverAuthority, String> {
        let state = self
            .committee_epochs
            .get(&ThresholdKeySlot::Tkd)
            .ok_or("MISSING_TKD_COMMITTEE")?;
        let mut members = BTreeMap::new();
        for (&id, &account) in &state.members {
            let reg = self
                .l2_signers
                .get(&account)
                .ok_or("missing L2 registration")?;
            let digest: Hash256 = <Sha3_256 as sha3::Digest>::digest(reg.auth_pk.as_slice()).into();
            members.insert(id, (account, ByteArray::new(digest)));
        }
        Ok(crate::state_delta::TkdHandoverAuthority {
            threshold: u32::try_from(state.threshold).map_err(|_| "invalid threshold")?,
            members,
        })
    }

    pub(super) fn master_requires_authority(master: &TkdMasterRecord, account: AccountId) -> bool {
        !matches!(
            master.status,
            crate::pq_tkd::lifecycle::MasterLifecycleStatus::Retired { .. }
        ) && master
            .authority
            .as_ref()
            .is_some_and(|a| a.members.values().any(|(owner, _)| *owner == account))
    }

    // Retain only the amount needed to keep a usable outgoing endorsement.
    // Anchor the grace period to the original cooldown, never to a later rotation.
    pub(super) fn handover_reserve(
        acct: &AccountState,
        active_authority: bool,
        clocked: bool,
        timestamp_ms: u64,
        height: u64,
    ) -> u64 {
        let gap = MIN_L2_SIGNER_BOND_URTA.saturating_sub(acct.signer_bond());
        if !active_authority || gap == 0 {
            return 0;
        }
        let now = StakeTime {
            height,
            timestamp_ms,
            clocked,
        };
        let eligible = acct.stake.as_ref().map_or(0, |stake| {
            stake
                .unbonding
                .iter()
                .filter(|t| t.can_back_handover(now))
                .fold(0u64, |sum, t| sum.saturating_add(t.amount_urta))
        });
        if gap <= eligible { gap } else { 0 }
    }

    fn handover_checks(&self) -> Result<HandoverChecks, String> {
        use crate::pq_tkd::lifecycle::MasterLifecycleStatus;
        let mut live = self
            .tkd_masters
            .values()
            .filter(|m| !matches!(m.status, MasterLifecycleStatus::Retired { .. }));
        let authority = live
            .clone()
            .next()
            .ok_or("NO_LIVE_TKD_MASTERS_FOR_HANDOVER")?
            .authority
            .as_ref()
            .ok_or("MISSING_OUTGOING_AUTHORITY")?;
        let clocked = self.genesis_unix_ms > 0;
        let ts = self.last_block_timestamp_ms;
        let h = self.height;
        let mut outgoing = BTreeMap::new();
        for (&id, (acct, hash)) in &authority.members {
            if let Some(reg) = self.l2_signers.get(acct).filter(|r| {
                r.active
                    && <Sha3_256 as sha3::Digest>::digest(r.auth_pk.as_slice()).as_slice()
                        == hash.as_slice()
                    && self.accounts.get(acct).is_some_and(|a| {
                        a.signer_bond()
                            .saturating_add(Self::handover_reserve(a, true, clocked, ts, h))
                            >= MIN_L2_SIGNER_BOND_URTA
                    })
            }) {
                outgoing.insert(id, *reg.auth_pk);
            }
        }
        let mut masters = BTreeMap::new();
        for m in &mut live {
            if m.authority.as_ref() != Some(authority) {
                return Err("TKD_HANDOVER_NOT_READY".into());
            }
            masters.insert(
                m.master_key_id,
                (m.mpk.clone(), m.budget.maintenance, m.budget.used),
            );
        }
        Ok(HandoverChecks {
            outgoing,
            threshold: authority.threshold as usize,
            masters,
        })
    }

    pub fn tkd_handover_roster_root(&self) -> Result<Hash256, String> {
        let state = self
            .committee_epochs
            .get(&ThresholdKeySlot::Tkd)
            .ok_or("missing target committee")?;
        self.threshold_accounting.require_active(Some(state), ThresholdKeySlot::Tkd)?;
        Ok(*crate::threshold::Roster {
            state,
            registrations: &self.l2_signers,
        }
        .root()?)
    }

    /// Canonical committee signing digest for `SystemOp::RegisterTkdMaster` (`Phase 5`).
    pub fn tkd_master_readiness_digest(
        chain_id: &str,
        rec: &TkdMasterRecord,
    ) -> Result<Hash256, String> {
        use sha3::Digest;
        let raw = cbor2::to_canonical_vec(rec)
            .map_err(|e| format!("TKD_MASTER_READINESS_CBOR: {e}"))?;
        let mut h = Sha3_256::new();
        h.update(b"RTA-TKD-MASTER-READY-V1|");
        h.update((chain_id.len() as u32).to_be_bytes());
        h.update(chain_id.as_bytes());
        h.update(&raw);
        Ok(h.finalize().into())
    }

    /// Canonical committee signing digest for `SystemOp::CompleteTkdBatchHandover` (`Phase 5`).
    pub fn tkd_batch_handover_digest(
        chain_id: &str,
        target_epoch: u64,
        master_anchors: &BTreeMap<ByteArray<32>, BTreeMap<NodeId, ByteArray<32>>>,
        master_pairs: &BTreeMap<ByteArray<32>, crate::state_delta::TkdPairRoots>,
        master_capacities: &BTreeMap<ByteArray<32>, u64>,
        roster_root: &Hash256,
    ) -> Result<Hash256, String> {
        use sha3::Digest;
        let raw = cbor2::to_canonical_vec(&(master_anchors, master_pairs, master_capacities))
            .map_err(|e| format!("TKD_BATCH_HANDOVER_CBOR: {e}"))?;
        let mut h = Sha3_256::new();
        h.update(b"RTA-TKD-BATCH-HANDOVER-V3|");
        h.update(roster_root);
        h.update((chain_id.len() as u32).to_be_bytes());
        h.update(chain_id.as_bytes());
        h.update(target_epoch.to_be_bytes());
        h.update(&raw);
        Ok(h.finalize().into())
    }

    /// The incoming quorum attests to the exact self-test outputs, including
    /// their packed bytes. The challenge alone authorizes no substitution.
    pub fn tkd_handover_readiness_digest(
        challenge: &Hash256,
        tests: &BTreeMap<ByteArray<32>, crate::pq_tkd::PackedTkdIdentityKeyV3>,
    ) -> Result<Hash256, String> {
        use sha3::Digest;
        let mut h = Sha3_256::new();
        h.update(b"RTA-TKD-HANDOVER-READINESS-V1|");
        h.update(challenge);
        h.update(cbor2::to_canonical_vec(tests).map_err(|e| e.to_string())?);
        Ok(h.finalize().into())
    }

    /// Canonical committee signing digest for `SystemOp::ReplenishTkdMasterPool`.
    pub fn tkd_master_pool_replenish_digest(
        chain_id: &str,
        target_master_key_id: &Hash256,
        target_epoch: u64,
        new_pool_slots: u64,
        anchor_commitments: &BTreeMap<NodeId, ByteArray<32>>,
    ) -> Result<Hash256, String> {
        use sha3::Digest;
        let raw = cbor2::to_canonical_vec(anchor_commitments)
            .map_err(|e| format!("TKD_MASTER_REPLENISH_CBOR: {e}"))?;
        let mut h = Sha3_256::new();
        h.update(b"RTA-TKD-MASTER-REPLENISH-V1|");
        h.update((chain_id.len() as u32).to_be_bytes());
        h.update(chain_id.as_bytes());
        h.update(target_master_key_id);
        h.update(target_epoch.to_be_bytes());
        h.update(new_pool_slots.to_be_bytes());
        h.update(&raw);
        Ok(h.finalize().into())
    }

    /// Canonical committee signing digest for `SystemOp::PlanTkdMaster`.
    pub fn tkd_master_plan_digest(
        chain_id: &str,
        purpose: crate::pq_tkd::lifecycle::Purpose,
        target_generation: u64,
        height: u64,
    ) -> Result<Hash256, String> {
        use sha3::Digest;
        let raw = cbor2::to_canonical_vec(&(purpose, target_generation))
            .map_err(|e| format!("TKD_MASTER_PLAN_CBOR: {e}"))?;
        let mut h = Sha3_256::new();
        h.update(b"RTA-TKD-MASTER-PLAN-V1|");
        h.update((chain_id.len() as u32).to_be_bytes());
        h.update(chain_id.as_bytes());
        h.update(height.to_be_bytes());
        h.update(&raw);
        Ok(h.finalize().into())
    }

    /// Collects all active registered L2 committee members' `ML-DSA-65` authentication public keys
    /// (`NodeId -> PK`), including members currently in unbonding grace, for `n-of-n` self-anchor consent.
    pub fn l2_all_committee_member_auth_pks(&self) -> BTreeMap<NodeId, [u8; PK_BYTES]> {
        let mut pks = BTreeMap::new();
        if let Some(st) = self.committee_epochs.get(&ThresholdKeySlot::Tkd) {
            for (&node_id, acct) in &st.members {
                if let Some(reg) = self.l2_signers.get(acct).filter(|r| r.active) {
                    pks.insert(node_id, *reg.auth_pk);
                }
            }
        }
        pks
    }

    fn verify_all_member_anchor_consent_with(
        threshold: usize,
        bonded_auth_pks: &BTreeMap<NodeId, [u8; PK_BYTES]>,
        all_member_auth_pks: &BTreeMap<NodeId, [u8; PK_BYTES]>,
        roster_ids: &[NodeId],
        digest: &Hash256,
        domain: &[u8],
        sigs: &BTreeMap<NodeId, ByteBuf>,
    ) -> Result<(), String> {
        if sigs.len() < threshold {
            return Err(format!(
                "TKD_COMMITTEE_QUORUM_INSUFFICIENT: got {}, need {threshold}",
                sigs.len()
            ));
        }
        if roster_ids.is_empty() || !sigs.keys().eq(roster_ids.iter()) {
            return Err("INCOMPLETE_TKD_ANCHOR_CONSENT".into());
        }
        let mut bonded_valid = 0usize;
        for (&node_id, sig_bytes) in sigs {
            let pk_bytes = all_member_auth_pks
                .get(&node_id)
                .ok_or_else(|| format!("TKD_UNKNOWN_COMMITTEE_SIGNER: {node_id}"))?;
            let pk = ml_dsa_65::PublicKey::try_from_bytes(*pk_bytes)
                .map_err(|_| "INVALID_TKD_SIGNER_PK".to_string())?;
            let sig: [u8; SIG_BYTES] = sig_bytes
                .as_slice()
                .try_into()
                .map_err(|_| "INVALID_TKD_QUORUM_SIG_LEN".to_string())?;
            if !pk.verify(digest, &sig, domain) {
                return Err(format!("INVALID_TKD_QUORUM_SIG: node_id={node_id}"));
            }
            if bonded_auth_pks.contains_key(&node_id) {
                bonded_valid += 1;
            }
        }
        if bonded_valid < threshold {
            return Err(format!(
                "TKD_COMMITTEE_QUORUM_INSUFFICIENT: got {bonded_valid} bonded signers, need {threshold}"
            ));
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn verify_changed_anchor_consent_with(
        threshold: usize,
        bonded_auth_pks: &BTreeMap<NodeId, [u8; PK_BYTES]>,
        all_member_auth_pks: &BTreeMap<NodeId, [u8; PK_BYTES]>,
        current_anchors: &BTreeMap<NodeId, ByteArray<32>>,
        new_anchors: &BTreeMap<NodeId, ByteArray<32>>,
        digest: &Hash256,
        domain: &[u8],
        sigs: &BTreeMap<NodeId, ByteBuf>,
    ) -> Result<(), String> {
        for (id, new_com) in new_anchors {
            if current_anchors.get(id) != Some(new_com) && !sigs.contains_key(id) {
                return Err("UNATTESTED_TKD_ANCHOR_MUTATION".into());
            }
        }
        if sigs.len() < threshold {
            return Err(format!(
                "TKD_COMMITTEE_QUORUM_INSUFFICIENT: got {}, need {threshold}",
                sigs.len()
            ));
        }
        let mut bonded_valid = 0usize;
        for (&node_id, sig_bytes) in sigs {
            let pk_bytes = all_member_auth_pks
                .get(&node_id)
                .ok_or_else(|| format!("TKD_UNKNOWN_COMMITTEE_SIGNER: {node_id}"))?;
            let pk = ml_dsa_65::PublicKey::try_from_bytes(*pk_bytes)
                .map_err(|_| "INVALID_TKD_SIGNER_PK".to_string())?;
            let sig: [u8; SIG_BYTES] = sig_bytes
                .as_slice()
                .try_into()
                .map_err(|_| "INVALID_TKD_QUORUM_SIG_LEN".to_string())?;
            if !pk.verify(digest, &sig, domain) {
                return Err(format!("INVALID_TKD_QUORUM_SIG: node_id={node_id}"));
            }
            if bonded_auth_pks.contains_key(&node_id) {
                bonded_valid += 1;
            }
        }
        if bonded_valid < threshold {
            return Err(format!(
                "TKD_COMMITTEE_QUORUM_INSUFFICIENT: got {bonded_valid} bonded signers, need {threshold}"
            ));
        }
        Ok(())
    }

    fn verify_changed_legacy_pool_votes_with(
        threshold: usize,
        bonded_auth_pks: &BTreeMap<NodeId, [u8; PK_BYTES]>,
        all_member_auth_pks: &BTreeMap<NodeId, [u8; PK_BYTES]>,
        current_anchors: &BTreeMap<NodeId, ByteArray<32>>,
        new_anchors: &BTreeMap<NodeId, ByteArray<32>>,
        digest: &Hash256,
        sigs: &BTreeMap<NodeId, ByteBuf>,
    ) -> Result<(), String> {
        for (id, new_com) in new_anchors {
            if current_anchors.get(id) != Some(new_com) && !sigs.contains_key(id) {
                return Err("UNATTESTED_TKD_ANCHOR_MUTATION".into());
            }
        }
        if sigs.len() < threshold {
            return Err(format!(
                "TKD_COMMITTEE_QUORUM_INSUFFICIENT: got {}, need {threshold}",
                sigs.len()
            ));
        }
        let mut bonded_valid = 0usize;
        for (&node_id, sig_bytes) in sigs {
            let pk_bytes = all_member_auth_pks
                .get(&node_id)
                .ok_or_else(|| format!("TKD_UNKNOWN_COMMITTEE_SIGNER: {node_id}"))?;
            crate::p2p_node::verify_threshold_vote(
                node_id,
                "ReplenishTkdPool",
                digest,
                sig_bytes,
                pk_bytes,
            )?;
            if bonded_auth_pks.contains_key(&node_id) {
                bonded_valid += 1;
            }
        }
        if bonded_valid < threshold {
            return Err(format!(
                "TKD_COMMITTEE_QUORUM_INSUFFICIENT: got {bonded_valid} bonded signers, need {threshold}"
            ));
        }
        Ok(())
    }

    fn verify_committee_quorum_sigs_with(
        threshold: usize,
        auth_pks: &BTreeMap<NodeId, [u8; PK_BYTES]>,
        digest: &Hash256,
        domain: &[u8],
        sigs: &BTreeMap<NodeId, ByteBuf>,
    ) -> Result<(), String> {
        if sigs.len() < threshold {
            return Err(format!(
                "TKD_COMMITTEE_QUORUM_INSUFFICIENT: got {}, need {threshold}",
                sigs.len()
            ));
        }
        let mut valid = 0usize;
        for (&node_id, sig_bytes) in sigs {
            let pk_bytes = auth_pks
                .get(&node_id)
                .ok_or_else(|| format!("TKD_UNKNOWN_COMMITTEE_SIGNER: {node_id}"))?;
            let pk = ml_dsa_65::PublicKey::try_from_bytes(*pk_bytes)
                .map_err(|_| "INVALID_TKD_SIGNER_PK".to_string())?;
            let sig: [u8; SIG_BYTES] = sig_bytes
                .as_slice()
                .try_into()
                .map_err(|_| "INVALID_TKD_QUORUM_SIG_LEN".to_string())?;
            if !pk.verify(digest, &sig, domain) {
                return Err(format!("INVALID_TKD_QUORUM_SIG: node_id={node_id}"));
            }
            valid += 1;
        }
        if valid < threshold {
            return Err("TKD_COMMITTEE_QUORUM_INSUFFICIENT".into());
        }
        Ok(())
    }

    fn verify_tkd_committee_quorum_sigs(
        &self,
        digest: &Hash256,
        domain: &[u8],
        sigs: &BTreeMap<NodeId, ByteBuf>,
    ) -> Result<(), String> {
        let threshold = self
            .committee_epochs
            .get(&ThresholdKeySlot::Tkd)
            .map(|st| st.threshold)
            .unwrap_or(self.tkd_mpk.threshold)
            .max(1);
        let auth_pks = self.l2_committee_auth_pks();
        Self::verify_committee_quorum_sigs_with(threshold, &auth_pks, digest, domain, sigs)
    }

    /// Returns `true` when a pooled ephemeral-beacon or multi-master `SystemOp` is already
    /// superseded on `self` and can never validly execute.
    pub fn is_beacon_pool_op_stale(&self, op: &SystemOp) -> bool {
        use crate::pq_tkd::lifecycle::MasterLifecycleStatus;
        match op {
            SystemOp::SettleEphemeralBeaconRound { round, .. } => {
                *round <= self.latest_strong_beacon_round
            }
            SystemOp::RegisterBeaconPkBatch { batch } => {
                self.active_beacon_batch_id
                    .is_some_and(|id| batch.manifest.batch_id <= id)
                    || batch.manifest.end_round <= self.latest_strong_beacon_round.saturating_add(1)
                    || self
                        .committee_epochs
                        .get(&ThresholdKeySlot::Tkd)
                        .is_some_and(|st| batch.manifest.epoch != st.epoch)
            }
            SystemOp::RegisterTkdMaster { master_record, .. } => {
                self.tkd_masters
                    .contains_key(master_record.master_key_id.as_ref())
                    || self
                        .committee_epochs
                        .get(&ThresholdKeySlot::Tkd)
                        .is_some_and(|st| master_record.activated_epoch != st.epoch)
            }
            SystemOp::TransitionTkdMasterStatus {
                target_master_key_id,
                new_status,
                height,
                ..
            } => {
                *height == 0
                    || self.height.saturating_add(1)
                        > height.saturating_add(TKD_MASTER_OP_HEIGHT_WINDOW_BLOCKS)
                    || self
                        .tkd_masters
                        .get(target_master_key_id.as_ref())
                        .is_none_or(|rec| {
                            rec.status == *new_status
                                || matches!(rec.status, MasterLifecycleStatus::Retired { .. })
                        })
            }
            SystemOp::CompleteTkdBatchHandover {
                target_epoch,
                master_anchors,
                ..
            } => {
                let live = self
                    .tkd_masters
                    .values()
                    .filter(|m| !matches!(m.status, MasterLifecycleStatus::Retired { .. }));
                master_anchors.is_empty()
                    || !live
                        .clone()
                        .map(|m| &m.master_key_id)
                        .eq(master_anchors.keys())
                    || live.into_iter().any(|m| *target_epoch <= m.activated_epoch)
            }
            SystemOp::ReplenishTkdMasterPool {
                target_master_key_id,
                target_epoch,
                new_pool_slots,
                ..
            } => {
                let cur_ep = self
                    .committee_epochs
                    .get(&ThresholdKeySlot::Tkd)
                    .map(|st| st.epoch);
                cur_ep != Some(*target_epoch)
                    || self
                        .tkd_masters
                        .get(target_master_key_id.as_ref())
                        .is_none_or(|rec| {
                            matches!(rec.status, MasterLifecycleStatus::Retired { .. })
                                || rec.activated_epoch != *target_epoch
                                || *new_pool_slots <= rec.pool_capacity()
                        })
            }
            SystemOp::PlanTkdMaster {
                purpose,
                target_generation,
                height,
                ..
            } => {
                *height == 0
                    || self.height.saturating_add(1)
                        > height.saturating_add(TKD_MASTER_OP_HEIGHT_WINDOW_BLOCKS)
                    || self.beacon_entries.contains_key(
                        &crate::state_delta::tkd_plan_state_key(*purpose, *target_generation),
                    )
                    || self
                        .tkd_masters
                        .values()
                        .any(|m| purpose.follows(*target_generation, m.purpose, m.generation).is_err())
            }
            SystemOp::ReplenishLegacyTkdPool {
                target_epoch,
                new_pool_slots,
                ..
            } => {
                let cur_ep = self
                    .committee_epochs
                    .get(&ThresholdKeySlot::Tkd)
                    .map(|st| st.epoch);
                cur_ep != Some(*target_epoch)
                    || *new_pool_slots
                        <= self
                            .threshold_accounting
                            .tkd_epoch_pool_capacity(*target_epoch)
            }
            SystemOp::SubmitTkdDisputeProof {
                delivery_anchor,
                contribution,
                ..
            } => {
                let next_h = self.height.saturating_add(1);
                self.threshold_history
                    .get(delivery_anchor)
                    .filter(|r| next_h <= r.until)
                    .is_none_or(|r| match &r.body {
                        crate::threshold_history::EvidenceRecord::TkdDelivery {
                            response_deadline_height,
                            response_deadline_unix_ms,
                            proven_signers,
                            resolved,
                            ..
                        } => {
                            let expired =
                                if self.genesis_unix_ms > 0 && *response_deadline_unix_ms > 0 {
                                    self.last_block_timestamp_ms >= *response_deadline_unix_ms
                                } else {
                                    next_h > *response_deadline_height
                                };
                            *resolved
                                || *response_deadline_height == 0
                                || expired
                                || proven_signers.contains(&contribution.node)
                        }
                        _ => true,
                    })
            }
            _ => false,
        }
    }

    /// Captures the minimal immutable state snapshot needed to run full cryptographic and
    /// semantic preflight verification of an ephemeral-beacon or multi-master `SystemOp`
    /// completely outside any consensus mutex.
    pub fn capture_beacon_op_preflight(&self, op: &SystemOp) -> Result<BeaconOpPreflight, String> {
        use crate::pq_tkd::lifecycle::MasterLifecycleStatus;
        if self.is_beacon_pool_op_stale(op) {
            return Err("stale beacon system op".into());
        }
        let chain_id = self.chain_id.clone();
        let auth_pks = self.l2_committee_auth_pks();
        let all_member_auth_pks = self.l2_all_committee_member_auth_pks();
        let tkd_committee = self
            .committee_epochs
            .get(&ThresholdKeySlot::Tkd)
            .map(|st| (st.epoch, st.threshold));
        let kind = match op {
            SystemOp::RegisterBeaconPkBatch { batch } => {
                self.ensure_no_legacy_beacon_pending()?;
                let batch_id = batch.manifest.batch_id;
                let duplicate = self
                    .beacon_entries
                    .contains_key(&beacon_batch_state_key(batch_id));
                BeaconOpPreflightKind::RegisterBeaconPkBatch {
                    active_beacon_batch_id: self.active_beacon_batch_id,
                    latest_strong_beacon_round: self.latest_strong_beacon_round,
                    duplicate,
                    tkd_committee,
                    roster: self
                        .committee_epochs
                        .get(&ThresholdKeySlot::Tkd)
                        .ok_or("MISSING_TKD_COMMITTEE")?
                        .members
                        .keys()
                        .copied()
                        .collect(),
                    auth_pks,
                }
            }
            SystemOp::SettleEphemeralBeaconRound { round, pk, .. } => {
                self.ensure_no_legacy_beacon_pending()?;
                if !self.strong_beacon_enabled() {
                    return Err("STRONG_BEACON_DISABLED: beacon window is 0".into());
                }
                let expected_round = self.latest_strong_beacon_round.saturating_add(1);
                if *round != expected_round {
                    return Err(format!(
                        "BEACON_ROUND_MISMATCH: expected round {expected_round}, got {round}"
                    ));
                }
                if pk.round != *round {
                    return Err("BEACON_PK_ROUND_MISMATCH".into());
                }
                if self.active_beacon_batch_id != Some(pk.batch_id) {
                    return Err(format!(
                        "INACTIVE_EPHEMERAL_BEACON_BATCH: pk.batch_id={} active={:?}",
                        pk.batch_id, self.active_beacon_batch_id
                    ));
                }
                if self
                    .beacon_buffer
                    .range((*round, AccountId::MIN)..=(*round, AccountId::MAX))
                    .next()
                    .is_some()
                    && self.frozen_ephemeral_beacon().is_none()
                {
                    return Err("BEACON_FREEZE_NOT_FINALIZED".into());
                }
                let Some(BeaconNamespaceEntry::EphemeralBatch { batch }) = self
                    .beacon_entries
                    .get(&beacon_batch_state_key(pk.batch_id))
                else {
                    return Err("unknown ephemeral beacon batch".into());
                };
                BeaconOpPreflightKind::SettleEphemeralBeaconRound {
                    expected_round,
                    active_batch_id: pk.batch_id,
                    manifest: batch.manifest.clone(),
                }
            }
            SystemOp::RegisterTkdMaster { master_record, .. } => {
                self.check_beacon_route_change(master_record.purpose)?;
                self.ensure_tkd_handover_complete()?;
                let legacy_k0_id = self.tkd_mpk.master_key_id()?;
                let threshold = tkd_committee
                    .map(|(_, t)| t)
                    .unwrap_or(self.tkd_mpk.threshold)
                    .max(1);
                let existing_masters = self
                    .tkd_masters
                    .iter()
                    .map(|(&id, rec)| (id, rec.generation, rec.purpose, rec.status, rec.budget.clone()))
                    .collect();
                BeaconOpPreflightKind::RegisterTkdMaster {
                    roster_ids: self.committee_epochs.get(&ThresholdKeySlot::Tkd).ok_or("MISSING_TKD_COMMITTEE")?.members.keys().copied().collect(),
                    height: self.height,
                    legacy_k0_id,
                    rho_a: *self.tkd_mpk.rho_a,
                    tkd_epoch: tkd_committee.map(|(e, _)| e),
                    threshold,
                    auth_pks,
                    all_member_auth_pks,
                    existing_masters,
                }
            }
            SystemOp::TransitionTkdMasterStatus {
                target_master_key_id,
                ..
            } => {
                let rec = self
                    .tkd_masters
                    .get(target_master_key_id.as_ref())
                    .ok_or("UNKNOWN_TKD_MASTER")?;
                let threshold = tkd_committee
                    .map(|(_, t)| t)
                    .unwrap_or(self.tkd_mpk.threshold)
                    .max(1);
                if rec.status == MasterLifecycleStatus::Active {
                    self.check_beacon_route_change(rec.purpose)?;
                }
                BeaconOpPreflightKind::TransitionTkdMasterStatus {
                    chain_height: self.height,
                    current_status: rec.status,
                    has_open_orders: self.has_tkd_open_orders(&rec.master_key_id),
                    threshold,
                    auth_pks,
                }
            }
            SystemOp::CompleteTkdBatchHandover { .. } => {
                let threshold = tkd_committee
                    .map(|(_, t)| t)
                    .unwrap_or(self.tkd_mpk.threshold)
                    .max(1);
                let live_masters: BTreeMap<Hash256, u64> = self
                    .tkd_masters
                    .iter()
                    .filter(|(_, m)| !matches!(m.status, MasterLifecycleStatus::Retired { .. }))
                    .map(|(&k, m)| (k, m.activated_epoch))
                    .collect();
                BeaconOpPreflightKind::CompleteTkdBatchHandover {
                    roster_ids: self.committee_epochs.get(&ThresholdKeySlot::Tkd).ok_or("MISSING_TKD_COMMITTEE")?.members.keys().copied().collect(),
                    checks: self.handover_checks()?,
                    roster_root: self.tkd_handover_roster_root()?,
                    target_committee_epoch: tkd_committee.map(|(ep, _)| ep),
                    threshold,
                    auth_pks,
                    all_member_auth_pks,
                    live_masters,
                }
            }
            SystemOp::ReplenishTkdMasterPool {
                target_master_key_id,
                ..
            } => {
                let rec = self
                    .tkd_masters
                    .get(target_master_key_id.as_ref())
                    .ok_or("UNKNOWN_TKD_MASTER")?;
                let threshold = tkd_committee
                    .map(|(_, t)| t)
                    .unwrap_or(self.tkd_mpk.threshold)
                    .max(1);
                BeaconOpPreflightKind::ReplenishTkdMasterPool {
                    roster_ids: self
                        .committee_epochs
                        .get(&ThresholdKeySlot::Tkd)
                        .ok_or("MISSING_TKD_COMMITTEE")?
                        .members
                        .keys()
                        .copied()
                        .collect(),
                    active_committee_epoch: tkd_committee.map(|(ep, _)| ep),
                    master_activated_epoch: rec.activated_epoch,
                    master_status: rec.status,
                    current_pool_capacity: rec.pool_capacity(),
                    current_anchors: rec.anchor_commitments.clone(),
                    threshold,
                    auth_pks,
                    all_member_auth_pks,
                }
            }
            SystemOp::PlanTkdMaster {
                purpose,
                target_generation,
                ..
            } => {
                let plan_key =
                    crate::state_delta::tkd_plan_state_key(*purpose, *target_generation);
                let duplicate = self.beacon_entries.contains_key(&plan_key);
                let threshold = tkd_committee
                    .map(|(_, t)| t)
                    .unwrap_or(self.tkd_mpk.threshold)
                    .max(1);
                let existing_masters = self
                    .tkd_masters
                    .values()
                    .map(|rec| (rec.generation, rec.purpose, rec.status, rec.budget.clone()))
                    .collect();
                BeaconOpPreflightKind::PlanTkdMaster {
                    chain_height: self.height,
                    duplicate,
                    threshold,
                    auth_pks,
                    existing_masters,
                }
            }
            SystemOp::ReplenishLegacyTkdPool { target_epoch, .. } => {
                let state = self
                    .committee_epochs
                    .get(&ThresholdKeySlot::Tkd)
                    .ok_or("MISSING_TKD_COMMITTEE")?;
                let threshold = state.threshold.max(1);
                let current_share_commitments = state
                    .share_commitments
                    .iter()
                    .map(|(&id, com)| (id, ByteArray::new(**com)))
                    .collect();
                BeaconOpPreflightKind::ReplenishLegacyTkdPool {
                    roster_ids: state.members.keys().copied().collect(),
                    active_committee_epoch: Some(state.epoch),
                    current_pool_capacity: self
                        .threshold_accounting
                        .tkd_epoch_pool_capacity(*target_epoch),
                    current_share_commitments,
                    threshold,
                    auth_pks,
                    all_member_auth_pks,
                }
            }
            SystemOp::SubmitTkdDisputeProof {
                delivery_anchor,
                contribution,
                ..
            } => {
                let next_height = self.height.checked_add(1).ok_or("block height overflow")?;
                let rec = self
                    .threshold_history
                    .get(delivery_anchor)
                    .filter(|r| next_height <= r.until)
                    .ok_or("UNKNOWN_OR_EXPIRED_TKD_DELIVERY_ANCHOR")?;
                let crate::threshold_history::EvidenceRecord::TkdDelivery {
                    derivation_anchor,
                    output_digests,
                    response_deadline_height,
                    response_deadline_unix_ms,
                    proven_signers,
                    resolved,
                    ..
                } = &rec.body
                else {
                    return Err("INVALID_TKD_DELIVERY_ANCHOR_TYPE".into());
                };
                if *resolved || *response_deadline_height == 0 {
                    return Err("TKD_DELIVERY_CHALLENGE_NOT_OPEN".into());
                }
                let expired = if self.genesis_unix_ms > 0 && *response_deadline_unix_ms > 0 {
                    self.last_block_timestamp_ms >= *response_deadline_unix_ms
                } else {
                    next_height > *response_deadline_height
                };
                if expired {
                    return Err("TKD_DELIVERY_RESPONSE_WINDOW_EXPIRED".into());
                }
                if proven_signers.contains(&contribution.node) {
                    return Err("TKD_SIGNER_ALREADY_PROVEN".into());
                }
                BeaconOpPreflightKind::SubmitTkdDisputeProof {
                    next_height,
                    derivation_anchor: *derivation_anchor,
                    expected_output_digest: output_digests.get(&contribution.node).copied(),
                    history: self.threshold_history.clone(),
                }
            }
            _ => return Err("unsupported beacon system op".into()),
        };
        Ok(BeaconOpPreflight { chain_id, kind })
    }

    fn compute_planned_identity_generation(&self) -> Option<u64> {
        use crate::pq_tkd::lifecycle::MasterLifecycleStatus;
        let max_identity_gen = self
            .tkd_masters
            .values()
            .filter(|rec| rec.purpose.is_identity())
            .map(|rec| rec.generation)
            .max()
            .unwrap_or(0);
        let auto_planned = self.tkd_masters.values().find_map(|rec| {
            (rec.purpose.is_identity()
                && rec.status == MasterLifecycleStatus::Active
                && rec.budget.plan_identity_successor() == Ok(true))
            .then(|| rec.generation.max(max_identity_gen).saturating_add(1))
        });
        let explicit_planned = self
            .beacon_entries
            .values()
            .filter_map(|e| match e {
                BeaconNamespaceEntry::PlannedTkdMaster {
                    purpose,
                    target_generation,
                    ..
                } if purpose.is_identity() && *target_generation > max_identity_gen => {
                    Some(*target_generation)
                }
                _ => None,
            })
            .max();
        match (auto_planned, explicit_planned) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        }
    }

    pub(super) fn sync_auto_planned_identity_in_directory(
        &mut self,
        dirty: &mut DirtyStateTracker,
    ) {
        if self.tkd_directory.is_none() {
            return;
        }
        let next_plan = self.compute_planned_identity_generation();
        if self
            .tkd_directory
            .as_ref()
            .and_then(|d| d.planned_identity_generation)
            != next_plan
        {
            self.rebuild_tkd_directory_summary();
            dirty.tkd_directory_dirty = true;
        }
    }

    fn rebuild_tkd_directory_summary(&mut self) {
        let next_ver = self
            .tkd_directory
            .as_ref()
            .map(|d| d.version)
            .unwrap_or(0)
            .saturating_add(1);
        let mut active_identity_key = None;
        let mut active_sharded_identity_keys = BTreeMap::new();
        let mut entries = Vec::new();
        for rec in self.tkd_masters.values() {
            if matches!(
                rec.status,
                crate::pq_tkd::lifecycle::MasterLifecycleStatus::Retired { .. }
            ) {
                continue;
            }
            if rec.status == crate::pq_tkd::lifecycle::MasterLifecycleStatus::Active {
                match rec.purpose {
                    crate::pq_tkd::lifecycle::Purpose::Identity => {
                        active_identity_key = Some(rec.master_key_id);
                    }
                    crate::pq_tkd::lifecycle::Purpose::IdentitySharded {
                        shard_prefix_bits,
                        shard_id,
                    } => {
                        active_sharded_identity_keys
                            .insert((shard_prefix_bits, shard_id), rec.master_key_id);
                    }
                    _ => {}
                }
            }
            entries.push(TkdDirectoryEntry {
                master_key_id: rec.master_key_id,
                generation: rec.generation,
                purpose: rec.purpose,
                status: rec.status,
                mpk_digest: rec.mpk.mpk_digest,
                activated_epoch: rec.activated_epoch,
            });
        }
        entries.sort_by_key(|e| (e.generation, *e.master_key_id));
        let planned_identity_generation = self.compute_planned_identity_generation();
        self.tkd_directory = Some(TkdDirectorySummary {
            version: next_ver,
            rho_a: self.tkd_mpk.rho_a,
            active_identity_key,
            entries,
            planned_identity_generation,
            active_sharded_identity_keys,
        });
    }

    fn ensure_tkd_handover_complete(&self) -> Result<(), String> {
        use crate::pq_tkd::lifecycle::MasterLifecycleStatus;
        let active = self
            .committee_epochs
            .get(&ThresholdKeySlot::Tkd)
            .ok_or("MISSING_TKD_COMMITTEE")?;
        if self.tkd_masters.values().any(|m| {
            !matches!(m.status, MasterLifecycleStatus::Retired { .. })
                && m.activated_epoch != active.epoch
        }) {
            return Err("TKD_PREVIOUS_HANDOVER_INCOMPLETE".into());
        }
        Ok(())
    }

    /// Registers a committee-attested `PQ-TKD` master key into the bounded on-chain multi-master
    /// directory (`<= MAX_ACTIVE_TKD_MASTERS = 16`, shared `rho_a`, non-overlapping scope ranges).
    pub(crate) fn register_tkd_master_on_chain(
        &mut self,
        mut rec: TkdMasterRecord,
        readiness_signatures: &BTreeMap<NodeId, ByteBuf>,
        mut dirty: Option<&mut DirtyStateTracker>,
    ) -> Result<(), String> {
        use crate::pq_tkd::lifecycle::{MasterBudget, MasterLifecycleStatus, Purpose};
        self.ensure_tkd_handover_complete()?;
        self.check_beacon_route_change(rec.purpose)?;
        if rec.generation == 0 || rec.status != MasterLifecycleStatus::Active {
            return Err("INVALID_TKD_MASTER_REGISTRATION_STATE".into());
        }
        if rec.activated_height == 0 || rec.activated_height > self.height.saturating_add(1) {
            return Err("INVALID_TKD_ACTIVATION_HEIGHT".into());
        }
        if rec.authority.is_some()
            || !rec.epoch_slots_used.is_empty()
            || !rec.prior_anchor_generations.is_empty()
            || rec.retired_effective_height.is_some()
            || rec.epoch_pool_capacity.len() != 1
            || !(1..=crate::threshold::MASTER_LIMIT).contains(&rec.pool_capacity())
        {
            return Err("INVALID_INITIAL_TKD_EPOCH_SLOTS".into());
        }
        let state_snapshot = self
            .committee_epochs
            .get(&ThresholdKeySlot::Tkd)
            .ok_or("MISSING_TKD_COMMITTEE")?;
        let minimum = state_snapshot.threshold.max(1);
        let roster_ids: Vec<NodeId> = state_snapshot.members.keys().copied().collect();
        let digest = Self::tkd_master_readiness_digest(&self.chain_id, &rec)?;
        Self::verify_all_member_anchor_consent_with(
            minimum,
            &self.l2_committee_auth_pks(),
            &self.l2_all_committee_member_auth_pks(),
            &roster_ids,
            &digest,
            b"RTA-TKD-MASTER-READY-SIG-V1",
            readiness_signatures,
        )?;
        rec.mpk.validate()?;
        let computed_id = rec.mpk.master_key_id()?;
        if computed_id == self.tkd_mpk.master_key_id()? {
            return Err("CANNOT_REGISTER_LEGACY_K0_AS_MULTI_MASTER".into());
        }
        if computed_id != *rec.master_key_id
            || *rec.budget.key_id != computed_id
            || *rec.mpk.rho_a != *self.tkd_mpk.rho_a
        {
            return Err("TKD_MASTER_KEY_OR_RHO_MISMATCH".into());
        }
        TkdMasterRecord::validate_pair_roots(&rec.pair_commitments, &rec.anchor_commitments)?;
        let expected_budget = MasterBudget::prepare(rec.master_key_id, rec.purpose)?;
        if rec.budget != expected_budget {
            return Err("INVALID_INITIAL_TKD_BUDGET".into());
        }
        let state = self.committee_epochs.get(&ThresholdKeySlot::Tkd).ok_or("MISSING_TKD_COMMITTEE")?;
        if rec.activated_epoch != state.epoch {
            return Err(format!("TKD_MASTER_EPOCH_MISMATCH: record={} active={}",rec.activated_epoch,state.epoch));
        }
        TkdMasterRecord::validate_anchor_commitments(
            &rec.anchor_commitments,
            state.members.keys().copied(),
        )?;
        rec.purpose.range()?;
        if self.tkd_masters.contains_key(&computed_id) {
            return Err("DUPLICATE_TKD_MASTER_KEY".into());
        }
        let live_count = self
            .tkd_masters
            .values()
            .filter(|m| !matches!(m.status, MasterLifecycleStatus::Retired { .. }))
            .count();
        if live_count >= MAX_TKD_DIRECTORY_MASTERS {
            return Err(format!(
                "TKD_ACTIVE_MASTER_CAP_EXCEEDED: max {MAX_TKD_DIRECTORY_MASTERS} directory masters"
            ));
        }
        let scoped_live_count = self
            .tkd_masters
            .values()
            .filter(|m| {
                !matches!(m.status, MasterLifecycleStatus::Retired { .. })
                    && if rec.purpose.is_identity_sharded() {
                        rec.purpose.identity_shard_overlaps(m.purpose)
                    } else {
                        !m.purpose.is_identity_sharded()
                    }
            })
            .count();
        if scoped_live_count >= MAX_ACTIVE_TKD_MASTERS {
            return Err(format!(
                "TKD_ACTIVE_MASTER_CAP_EXCEEDED: max {MAX_ACTIVE_TKD_MASTERS} live masters"
            ));
        }

        // Enforce range non-overlap & identity switch rules (including per-shard and split rotations).
        let mut prior_overlapping_identities: Vec<(Hash256, Purpose)> = Vec::new();
        for (existing_id, existing) in &self.tkd_masters {
            rec.purpose
                .follows(rec.generation, existing.purpose, existing.generation)?;
            if rec.purpose.is_identity()
                && existing.purpose.is_identity()
                && rec.purpose.identity_shard_overlaps(existing.purpose)
                && existing.status == MasterLifecycleStatus::Active
            {
                if !existing.budget.should_switch_identity()? {
                    return Err("PREMATURE_IDENTITY_MASTER_SWITCH".into());
                }
                prior_overlapping_identities.push((*existing_id, existing.purpose));
            }
        }

        let new_purpose = rec.purpose;
        let sunset = rec.activated_height.saturating_add(43_200 * 365 * 3); // ~3y extract-only grace
        let prefix_bucket_range = |p: Purpose| -> Option<std::ops::Range<usize>> {
            match p {
                Purpose::Identity => {
                    Some(0..(1usize << crate::pq_tkd::lifecycle::MAX_TKD_SHARD_PREFIX_BITS))
                }
                Purpose::IdentitySharded {
                    shard_prefix_bits,
                    shard_id,
                } => {
                    let shift =
                        (crate::pq_tkd::lifecycle::MAX_TKD_SHARD_PREFIX_BITS - shard_prefix_bits)
                            as usize;
                    let start = (shard_id as usize) << shift;
                    let end = ((shard_id as usize) + 1) << shift;
                    Some(start..end)
                }
                _ => None,
            }
        };
        let is_strictly_finer_than = |candidate: Purpose, parent: Purpose| -> bool {
            match (parent, candidate) {
                (Purpose::Identity, Purpose::IdentitySharded { .. }) => true,
                (
                    Purpose::IdentitySharded {
                        shard_prefix_bits: ob,
                        ..
                    },
                    Purpose::IdentitySharded {
                        shard_prefix_bits: nb,
                        ..
                    },
                ) => nb > ob,
                _ => false,
            }
        };
        for (old_id, old_purpose) in prior_overlapping_identities {
            // Same-depth shard / global rotation transitions immediately; any symmetric,
            // asymmetric, or multi-depth finer split transitions `old_purpose` once every one of
            // its 8-bit prefix buckets (`0..256`) is covered by strictly finer active shards.
            let fully_covered = match (old_purpose, new_purpose) {
                (Purpose::Identity, Purpose::Identity) => true,
                (
                    Purpose::IdentitySharded {
                        shard_prefix_bits: ob,
                        shard_id: os,
                    },
                    Purpose::IdentitySharded {
                        shard_prefix_bits: nb,
                        shard_id: ns,
                    },
                ) if ob == nb && os == ns => true,
                _ if is_strictly_finer_than(new_purpose, old_purpose) => {
                    if let Some(old_range) = prefix_bucket_range(old_purpose) {
                        let mut covered =
                            [false; 1usize << crate::pq_tkd::lifecycle::MAX_TKD_SHARD_PREFIX_BITS];
                        if let Some(nr) = prefix_bucket_range(new_purpose) {
                            for slot in &mut covered[nr] {
                                *slot = true;
                            }
                        }
                        for m in self.tkd_masters.values() {
                            if m.status == MasterLifecycleStatus::Active
                                && is_strictly_finer_than(m.purpose, old_purpose)
                            {
                                if let Some(mr) = prefix_bucket_range(m.purpose) {
                                    for slot in &mut covered[mr] {
                                        *slot = true;
                                    }
                                }
                            }
                        }
                        old_range.into_iter().all(|b| covered[b])
                    } else {
                        false
                    }
                }
                _ => false,
            };
            if fully_covered {
                if let Some(old) = self.tkd_masters.get_mut(&old_id) {
                    old.status = MasterLifecycleStatus::ExtractOnly {
                        sunset_height: sunset,
                    };
                }
                if let Some(d) = dirty.as_deref_mut() {
                    d.tkd_masters.insert(old_id);
                }
            }
        }

        rec.authority = Some(self.current_master_authority()?);
        self.tkd_masters.insert(computed_id, rec);
        self.rebuild_tkd_directory_summary();
        if let Some(d) = dirty.as_deref_mut() {
            d.tkd_masters.insert(computed_id);
            d.tkd_directory_dirty = true;
        }
        Ok(())
    }

    /// Canonical committee signing digest for `SystemOp::TransitionTkdMasterStatus` (`Phase 5`).
    pub fn tkd_master_status_transition_digest(
        chain_id: &str,
        target_master_key_id: &Hash256,
        new_status: crate::pq_tkd::lifecycle::MasterLifecycleStatus,
        height: u64,
    ) -> Result<Hash256, String> {
        use sha3::Digest;
        let status_raw = cbor2::to_canonical_vec(&new_status)
            .map_err(|e| format!("TKD_STATUS_TRANSITION_CBOR: {e}"))?;
        let mut h = Sha3_256::new();
        h.update(b"RTA-TKD-MASTER-STATUS-V1|");
        h.update((chain_id.len() as u32).to_be_bytes());
        h.update(chain_id.as_bytes());
        h.update(target_master_key_id);
        h.update(height.to_be_bytes());
        h.update(&status_raw);
        Ok(h.finalize().into())
    }

    fn has_tkd_open_orders(&self, key: &Hash256) -> bool {
        // A fifth authorized attempt still needs its original master to deliver.
        self.tkd_masters[key].budget.pending != 0 || self.pending_syscalls.iter()
            .filter_map(QueuedThresholdSyscall::execution)
            .any(|e| e.registered_hold.is_some() && *e.context.key_id == *key)
    }

    /// Transitions a registered master through its signed lifecycle.
    /// `signed_height` is the committee-signed anchor height; `executing_height` must lie within
    /// `[signed_height, signed_height + TKD_MASTER_OP_HEIGHT_WINDOW_BLOCKS]`.
    pub(crate) fn transition_tkd_master_status(
        &mut self,
        key_id: &Hash256,
        new_status: crate::pq_tkd::lifecycle::MasterLifecycleStatus,
        signed_height: u64,
        executing_height: u64,
        readiness_signatures: &BTreeMap<NodeId, ByteBuf>,
        mut dirty: Option<&mut DirtyStateTracker>,
    ) -> Result<(), String> {
        use crate::pq_tkd::lifecycle::MasterLifecycleStatus;
        if signed_height == 0
            || executing_height < signed_height
            || executing_height > signed_height.saturating_add(TKD_MASTER_OP_HEIGHT_WINDOW_BLOCKS)
        {
            return Err("INVALID_TRANSITION_HEIGHT".into());
        }
        let record = self
            .tkd_masters
            .get(key_id)
            .ok_or("UNKNOWN_TKD_MASTER")?;
        let current_status = record.status;
        if current_status == MasterLifecycleStatus::Active {
            self.check_beacon_route_change(record.purpose)?;
        }
        let has_open_orders = self.has_tkd_open_orders(key_id);
        match (current_status, new_status) {
            (MasterLifecycleStatus::Active, MasterLifecycleStatus::ExtractOnly { sunset_height }) => {
                if sunset_height <= executing_height || sunset_height <= signed_height {
                    return Err("INVALID_TKD_SUNSET_HEIGHT".into());
                }
            }
            (
                MasterLifecycleStatus::ExtractOnly { sunset_height },
                MasterLifecycleStatus::Retired { retired_height },
            ) => {
                if retired_height < sunset_height
                    || signed_height < sunset_height
                    || retired_height != signed_height
                    || executing_height < sunset_height
                {
                    return Err("TKD_MASTER_BEFORE_SUNSET".into());
                }
                if has_open_orders {
                    return Err("TKD_MASTER_HAS_PENDING_HOLDS".into());
                }
            }
            _ => return Err("INVALID_TKD_STATUS_TRANSITION".into()),
        }
        let digest = Self::tkd_master_status_transition_digest(
            &self.chain_id,
            key_id,
            new_status,
            signed_height,
        )?;
        self.verify_tkd_committee_quorum_sigs(
            &digest,
            b"RTA-TKD-MASTER-STATUS-SIG-V1",
            readiness_signatures,
        )?;
        if matches!(new_status, MasterLifecycleStatus::Retired { .. }) {
            let owners: Vec<AccountId> = self
                .tkd_master_reservations
                .range((*key_id, AccountId::MIN)..=(*key_id, AccountId::MAX))
                .map(|&(_, owner)| owner)
                .collect();
            for owner in owners {
                let rk = crate::state_delta::tkd_reservation_state_key(key_id, &owner);
                let old = self.beacon_entries.remove(&rk);
                self.sync_tkd_limit_entry(old.as_ref(), None);
                if let Some(d) = dirty.as_deref_mut() {
                    d.beacon_entries.insert(rk);
                }
            }
        }
        let rec = self.tkd_masters.get_mut(key_id).unwrap();
        rec.status = new_status;
        if matches!(new_status, MasterLifecycleStatus::Retired { .. }) {
            // `P1-8` & `P2-12`: Preserve the immutable `172.8 KiB` read-only `rec.mpk` so
            // historical timelock verifiers without a pre-cached MPK can still fetch and verify
            // `GET /pki/tkd/keys/{K}` after retirement, while clearing mutable per-epoch maps,
            // purging any remaining idle reservations, and recording `retired_effective_height`.
            rec.retired_effective_height = Some(executing_height);
            rec.anchor_commitments.clear();
            rec.pair_commitments.clear();
            rec.epoch_slots_used.clear();
            rec.epoch_pool_capacity.clear();
            rec.authority = None;
            rec.prior_anchor_generations.clear();
            rec.budget.clear_targeted_on_retire();
        }
        self.rebuild_tkd_directory_summary();
        if let Some(d) = dirty.as_deref_mut() {
            d.tkd_masters.insert(*key_id);
            d.tkd_directory_dirty = true;
        }
        Ok(())
    }

    /// Replenishes intra-epoch perturbation pool slots for a live registered multi-master key.
    pub(crate) fn replenish_tkd_master_pool(
        &mut self,
        key_id: &Hash256,
        target_epoch: u64,
        new_pool_slots: u64,
        anchor_commitments: &BTreeMap<NodeId, ByteArray<32>>,
        readiness_signatures: &BTreeMap<NodeId, ByteBuf>,
        mut dirty: Option<&mut DirtyStateTracker>,
    ) -> Result<(), String> {
        use crate::pq_tkd::lifecycle::MasterLifecycleStatus;
        let state = self
            .committee_epochs
            .get(&ThresholdKeySlot::Tkd)
            .ok_or("MISSING_TKD_COMMITTEE")?;
        if target_epoch == 0 || target_epoch != state.epoch {
            return Err(format!(
                "TKD_MASTER_EPOCH_MISMATCH: target={target_epoch} active={}",
                state.epoch
            ));
        }
        let rec = self
            .tkd_masters
            .get(key_id)
            .ok_or("UNKNOWN_TKD_MASTER")?;
        if matches!(rec.status, MasterLifecycleStatus::Retired { .. }) {
            return Err("TKD_MASTER_RETIRED".into());
        }
        if rec.activated_epoch != target_epoch {
            return Err(format!(
                "TKD_MASTER_EPOCH_MISMATCH: master_epoch={} target={target_epoch}",
                rec.activated_epoch
            ));
        }
        let cur_cap = rec.pool_capacity();
        if new_pool_slots <= cur_cap || new_pool_slots > crate::threshold::MASTER_LIMIT {
            return Err(format!(
                "TKD_POOL_REPLENISH_INVALID_CAPACITY: new={new_pool_slots} current={cur_cap}"
            ));
        }
        TkdMasterRecord::validate_anchor_commitments(
            anchor_commitments,
            state.members.keys().copied(),
        )?;
        let digest = Self::tkd_master_pool_replenish_digest(
            &self.chain_id,
            key_id,
            target_epoch,
            new_pool_slots,
            anchor_commitments,
        )?;
        let minimum = state.threshold.max(1);
        let current_anchors = rec.anchor_commitments.clone();
        Self::verify_changed_anchor_consent_with(
            minimum,
            &self.l2_committee_auth_pks(),
            &self.l2_all_committee_member_auth_pks(),
            &current_anchors,
            anchor_commitments,
            &digest,
            b"RTA-TKD-MASTER-REPLENISH-SIG-V1",
            readiness_signatures,
        )?;
        let min_inflight_slot = self
            .pending_syscalls
            .iter()
            .filter_map(QueuedThresholdSyscall::execution)
            .filter(|e| e.registered_hold.is_some() && *e.context.key_id == *key_id)
            .filter_map(|e| e.derivation.as_ref())
            .filter(|d| d.attempt.exec_epoch == target_epoch)
            .map(|d| d.slot_id)
            .min();
        let rec = self.tkd_masters.get_mut(key_id).unwrap();
        let used_cutoff = rec
            .epoch_slots_used
            .get(&target_epoch)
            .copied()
            .unwrap_or(0);
        if let Some(min_slot) = min_inflight_slot {
            rec.prior_anchor_generations
                .retain(|&cutoff, _| min_slot < cutoff);
            if min_slot < used_cutoff {
                rec.prior_anchor_generations
                    .entry(used_cutoff)
                    .or_insert_with(|| rec.anchor_commitments.clone());
            }
        } else {
            rec.prior_anchor_generations.clear();
        }
        rec.epoch_pool_capacity.insert(target_epoch, new_pool_slots);
        rec.anchor_commitments = anchor_commitments.clone();
        if let Some(d) = dirty.as_deref_mut() {
            d.tkd_masters.insert(*key_id);
        }
        Ok(())
    }

    /// Atomically completes a cross-epoch batch handover across ALL live (`Active` + `ExtractOnly`)
    /// `PQ-TKD` masters (`Phase 5`), updating each master's `activated_epoch` and attested
    /// per-member `anchor_commitments` under a single quorum readiness certificate.
    pub(crate) fn complete_tkd_batch_handover(
        &mut self,
        target_epoch: u64,
        master_anchors: &BTreeMap<ByteArray<32>, BTreeMap<NodeId, ByteArray<32>>>,
        master_pairs: &BTreeMap<ByteArray<32>, crate::state_delta::TkdPairRoots>,
        master_capacities: &BTreeMap<ByteArray<32>, u64>,
        outgoing_signatures: &BTreeMap<NodeId, ByteBuf>,
        test_keys: &BTreeMap<ByteArray<32>, crate::pq_tkd::PackedTkdIdentityKeyV3>,
        readiness_signatures: &BTreeMap<NodeId, ByteBuf>,
        mut dirty: Option<&mut DirtyStateTracker>,
    ) -> Result<(), String> {
        use crate::pq_tkd::lifecycle::MasterLifecycleStatus;
        if self
            .committee_epochs
            .get(&ThresholdKeySlot::Tkd)
            .map(|st| st.epoch)
            != Some(target_epoch)
        {
            return Err("INVALID_HANDOVER_EPOCH".into());
        }
        let live_ids: Vec<Hash256> = self
            .tkd_masters
            .iter()
            .filter(|(_, m)| !matches!(m.status, MasterLifecycleStatus::Retired { .. }))
            .map(|(k, _)| *k)
            .collect();
        if live_ids.is_empty() {
            return Err("NO_LIVE_TKD_MASTERS_FOR_HANDOVER".into());
        }
        if master_anchors.len() != live_ids.len() || !master_pairs.keys().eq(master_anchors.keys())
            || !master_capacities.keys().eq(master_anchors.keys())
            || master_capacities
                .values()
                .any(|n| !(1..=crate::threshold::MASTER_LIMIT).contains(n))
        {
            return Err("INCOMPLETE_TKD_BATCH_HANDOVER".into());
        }
        let target = &self.committee_epochs[&ThresholdKeySlot::Tkd];
        for id in &live_ids {
            let rec = &self.tkd_masters[id];
            if rec.activated_epoch.checked_add(1) != Some(target_epoch) {
                return Err("STALE_TKD_BATCH_HANDOVER_EPOCH".into());
            }
            let Some(anchors) = master_anchors.get(&ByteArray::new(*id)) else {
                return Err("MISSING_MASTER_IN_BATCH_HANDOVER".into());
            };
            TkdMasterRecord::validate_pair_roots(&master_pairs[&rec.master_key_id], anchors)?;
            if !anchors.keys().eq(target.members.keys())
                || anchors
                    .values()
                    .any(|c| rta_zk::poseidon::bytes_to_digest(c).is_err())
            {
                return Err("INVALID_HANDOVER_ANCHORS".into());
            }
        }
        let minimum = target.threshold.max(1);
        let roster_ids: Vec<NodeId> = target.members.keys().copied().collect();
        let digest = Self::tkd_batch_handover_digest(
            &self.chain_id,
            target_epoch,
            master_anchors,
            master_pairs,
            master_capacities,
            &self.tkd_handover_roster_root()?,
        )?;
        self.handover_checks()?.verify(
            &self.chain_id,
            target_epoch,
            &digest,
            outgoing_signatures,
            test_keys,
        )?;
        Self::verify_all_member_anchor_consent_with(
            minimum,
            &self.l2_committee_auth_pks(),
            &self.l2_all_committee_member_auth_pks(),
            &roster_ids,
            &Self::tkd_handover_readiness_digest(&digest, test_keys)?,
            b"RTA-TKD-BATCH-HANDOVER-SIG-V2",
            readiness_signatures,
        )?;
        let next_authority = self.current_master_authority()?;
        for id in live_ids {
            let anchors = master_anchors[&ByteArray::new(id)].clone();
            if let Some(rec) = self.tkd_masters.get_mut(&id) {
                rec.pair_commitments
                    .clone_from(&master_pairs[&rec.master_key_id]);
                rec.epoch_pool_capacity
                    .retain(|epoch, _| rec.epoch_slots_used.contains_key(epoch));
                rec.epoch_pool_capacity
                    .insert(target_epoch, master_capacities[&rec.master_key_id]);
                rec.authority = Some(next_authority.clone());
                // Domain-bound handover self-test extraction: required whenever maintenance and
                // lifetime capacity remain; only exhausted masters may omit `test_keys`.
                if test_keys.contains_key(&rec.master_key_id) {
                    rec.budget.maintenance -= 1;
                    rec.budget.used += 1;
                }
                rec.activated_epoch = target_epoch;
                rec.anchor_commitments = anchors;
                rec.prior_anchor_generations.clear();
            }
            if let Some(d) = dirty.as_deref_mut() {
                d.tkd_masters.insert(id);
            }
        }
        self.rebuild_tkd_directory_summary();
        if let Some(d) = dirty.as_deref_mut() {
            d.tkd_directory_dirty = true;
        }
        Ok(())
    }

    /// Records a committee-signed successor generation plan (`SystemOp::PlanTkdMaster`).
    pub(crate) fn plan_tkd_master_on_chain(
        &mut self,
        purpose: crate::pq_tkd::lifecycle::Purpose,
        target_generation: u64,
        signed_height: u64,
        executing_height: u64,
        readiness_signatures: &BTreeMap<NodeId, ByteBuf>,
        mut dirty: Option<&mut DirtyStateTracker>,
    ) -> Result<(), String> {
        use crate::pq_tkd::lifecycle::MasterLifecycleStatus;
        if signed_height == 0
            || executing_height < signed_height
            || executing_height > signed_height.saturating_add(TKD_MASTER_OP_HEIGHT_WINDOW_BLOCKS)
        {
            return Err("INVALID_PLAN_HEIGHT".into());
        }
        if target_generation == 0 {
            return Err("INVALID_TKD_PLAN_GENERATION".into());
        }
        purpose.range()?;
        let plan_key = crate::state_delta::tkd_plan_state_key(purpose, target_generation);
        if self.beacon_entries.contains_key(&plan_key) {
            return Err("DUPLICATE_TKD_MASTER_PLAN".into());
        }
        for existing in self.tkd_masters.values() {
            purpose.follows(target_generation, existing.purpose, existing.generation)?;
            if purpose.is_identity()
                && existing.purpose.is_identity()
                && purpose.identity_shard_overlaps(existing.purpose)
                && existing.status == MasterLifecycleStatus::Active
                && !existing.budget.plan_identity_successor()?
            {
                return Err("PREMATURE_IDENTITY_MASTER_PLAN".into());
            }
        }
        let digest = Self::tkd_master_plan_digest(
            &self.chain_id,
            purpose,
            target_generation,
            signed_height,
        )?;
        self.verify_tkd_committee_quorum_sigs(
            &digest,
            b"RTA-TKD-MASTER-PLAN-SIG-V1",
            readiness_signatures,
        )?;
        self.beacon_entries.insert(
            plan_key,
            BeaconNamespaceEntry::PlannedTkdMaster {
                purpose,
                target_generation,
                registered_height: executing_height,
            },
        );
        if self.tkd_directory.is_some() || purpose.is_identity() {
            self.rebuild_tkd_directory_summary();
        }
        if let Some(d) = dirty.as_deref_mut() {
            d.beacon_entries.insert(plan_key);
            if self.tkd_directory.is_some() {
                d.tkd_directory_dirty = true;
            }
        }
        Ok(())
    }

    /// Autonomous committee-signed replenishment of the genesis/legacy `K_0` perturbation pool.
    pub(crate) fn replenish_legacy_tkd_pool(
        &mut self,
        target_epoch: u64,
        new_pool_slots: u64,
        anchor_commitments: &BTreeMap<NodeId, ByteArray<32>>,
        readiness_signatures: &BTreeMap<NodeId, ByteBuf>,
        mut dirty: Option<&mut DirtyStateTracker>,
    ) -> Result<(), String> {
        let state = self
            .committee_epochs
            .get(&ThresholdKeySlot::Tkd)
            .ok_or("MISSING_TKD_COMMITTEE")?;
        if target_epoch == 0 || target_epoch != state.epoch {
            return Err(format!(
                "TKD_POOL_REPLENISH_EPOCH_MISMATCH: got {target_epoch}, active {}",
                state.epoch
            ));
        }
        let cur_cap = self
            .threshold_accounting
            .tkd_epoch_pool_capacity(target_epoch);
        if new_pool_slots <= cur_cap || new_pool_slots > crate::threshold::MASTER_LIMIT {
            return Err(format!(
                "TKD_POOL_REPLENISH_INVALID_CAPACITY: new={new_pool_slots} current={cur_cap}"
            ));
        }
        TkdMasterRecord::validate_anchor_commitments(
            anchor_commitments,
            state.members.keys().copied(),
        )?;
        let digest = rta_zk::threshold::hash(
            "ReplenishTkdPool",
            &(
                &self.chain_id,
                target_epoch,
                new_pool_slots,
                anchor_commitments,
            ),
        )?;
        let minimum = state.threshold.max(1);
        let current_anchors: BTreeMap<NodeId, ByteArray<32>> = state
            .share_commitments
            .iter()
            .map(|(&id, com)| (id, ByteArray::new(**com)))
            .collect();
        Self::verify_changed_legacy_pool_votes_with(
            minimum,
            &self.l2_committee_auth_pks(),
            &self.l2_all_committee_member_auth_pks(),
            &current_anchors,
            anchor_commitments,
            &digest,
            readiness_signatures,
        )?;
        let new_headers: BTreeMap<NodeId, crate::threshold::Id> = anchor_commitments
            .iter()
            .map(|(&id, com)| (id, crate::threshold::Id::new(**com)))
            .collect();
        if let Some(st) = self.committee_epochs.get_mut(&ThresholdKeySlot::Tkd) {
            st.share_commitments = new_headers;
        }
        self.threshold_accounting
            .tkd_epoch_capacity
            .insert(target_epoch, new_pool_slots);
        if let Some(d) = dirty.as_deref_mut() {
            d.committee_epochs.insert(ThresholdKeySlot::Tkd);
        }
        Ok(())
    }

    /// Stage-0 preflight check for `SystemOp::SubmitTkdDisputeProof` prior to Stage-1 overlay
    /// settlement inside `execute_tx_block_stage123_inner`.
    pub(crate) fn preflight_tkd_dispute_system_op(
        &self,
        delivery_anchor: crate::threshold::Id,
        share_input: &crate::pq_tkd::protocol::ShareInput,
        contribution: &crate::pq_tkd::protocol::Contribution,
    ) -> Result<(), String> {
        let next_height = self.height.checked_add(1).ok_or("block height overflow")?;
        let rec = self
            .threshold_history
            .get(&delivery_anchor)
            .filter(|r| next_height <= r.until)
            .ok_or("UNKNOWN_OR_EXPIRED_TKD_DELIVERY_ANCHOR")?;
        let crate::threshold_history::EvidenceRecord::TkdDelivery {
            derivation_anchor,
            output_digests,
            response_deadline_height,
            response_deadline_unix_ms,
            proven_signers,
            resolved,
            ..
        } = &rec.body
        else {
            return Err("INVALID_TKD_DELIVERY_ANCHOR_TYPE".into());
        };
        if *resolved || *response_deadline_height == 0 {
            return Err("TKD_DELIVERY_CHALLENGE_NOT_OPEN".into());
        }
        let expired = if self.genesis_unix_ms > 0 && *response_deadline_unix_ms > 0 {
            self.last_block_timestamp_ms >= *response_deadline_unix_ms
        } else {
            next_height > *response_deadline_height
        };
        if expired {
            return Err("TKD_DELIVERY_RESPONSE_WINDOW_EXPIRED".into());
        }
        if proven_signers.contains(&contribution.node) {
            return Err("TKD_SIGNER_ALREADY_PROVEN".into());
        }
        for pending in &self.pending_system_ops {
            if let SystemOp::SubmitTkdDisputeProof {
                delivery_anchor: a,
                contribution: c,
                ..
            } = pending
            {
                if *a == delivery_anchor {
                    if c.node == contribution.node {
                        return Err("TKD_SIGNER_ALREADY_PROVEN".into());
                    }
                    // Any proof may slash (digest or STARK mismatch), which resolves the challenge
                    // and would make a later op fail the whole block at settlement: one per block.
                    return Err("DEFER_TKD_DISPUTE_CONFLICT".into());
                }
            }
        }
        crate::threshold_history::evaluate_tkd_challenge_proof(
            &self.chain_id,
            next_height,
            &self.threshold_history,
            *derivation_anchor,
            output_digests.get(&contribution.node),
            share_input,
            contribution,
        )?;
        Ok(())
    }

    /// Active horizontally sharded `Purpose::IdentitySharded` shard count (`0` when unsharded).
    #[inline]
    pub fn active_tkd_shard_count(&self) -> usize {
        self.tkd_directory
            .as_ref()
            .map_or(0, |d| d.active_sharded_identity_keys.len())
    }

    /// Deterministically resolves the active on-chain multi-master [`TkdMasterRecord`] for a
    /// [`TkdIdentityScope`] (or `None` to fall back to genesis `K0`).
    pub fn select_tkd_master_for_scope(
        &self,
        scope: &TkdIdentityScope,
    ) -> Option<&TkdMasterRecord> {
        use crate::pq_tkd::lifecycle::MasterLifecycleStatus;
        if let Some(dir) = &self.tkd_directory {
            if let Some(key) = dir.active_identity_key_for_scope(scope) {
                if let Some(rec) = self.tkd_masters.get(key.as_ref()) {
                    if rec.status == MasterLifecycleStatus::Active
                        && rec.purpose.check_scope(scope).is_ok()
                    {
                        return Some(rec);
                    }
                }
            }
        }
        for rec in self.tkd_masters.values() {
            if rec.status != MasterLifecycleStatus::Active {
                continue;
            }
            if rec.purpose.check_scope(scope).is_ok() {
                if rec.purpose.is_identity()
                    && !self
                        .tkd_directory
                        .as_ref()
                        .is_some_and(|d| d.is_active_identity_master(rec))
                {
                    continue;
                }
                return Some(rec);
            }
        }
        None
    }

    /// Resolves a specific on-chain multi-master [`TkdMasterRecord`] for extraction (permits
    /// both `Active` and `ExtractOnly` masters so historical ciphertexts remain decryptable during
    /// the sunset grace window, while blocking `Retired` masters).
    pub fn resolve_tkd_master_for_extraction(
        &self,
        master_key_id: &Hash256,
        scope: &TkdIdentityScope,
    ) -> Result<&TkdMasterRecord, String> {
        let rec = self
            .tkd_masters
            .get(master_key_id)
            .ok_or("UNKNOWN_TKD_MASTER")?;
        Self::validate_extraction(rec, scope, self.height)
    }

    pub(super) fn validate_extraction<'a>(
        rec: &'a TkdMasterRecord,
        scope: &TkdIdentityScope,
        height: u64,
    ) -> Result<&'a TkdMasterRecord, String> {
        use crate::pq_tkd::lifecycle::MasterLifecycleStatus;
        if matches!(rec.status, MasterLifecycleStatus::Retired { .. }) {
            return Err("TKD_MASTER_RETIRED".into());
        }
        if matches!(rec.status, MasterLifecycleStatus::ExtractOnly { sunset_height } if height.checked_add(1).is_none_or(|h| h >= sunset_height))
        {
            return Err("TKD_MASTER_SUNSET".into());
        }
        rec.purpose.check_scope(scope)?;
        Ok(rec)
    }
}
