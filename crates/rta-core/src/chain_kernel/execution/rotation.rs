use super::*;

pub(super) struct Plan {
    rotation_id: Option<ByteArray<32>>,
    verified_deal_proof_digest: Option<[u8; 32]>,
    verified_complaint_replay: Option<bool>,
}

impl Chain {
    pub(super) fn plan_rotation(
        &self,
        ctx: &TxContext<'_>,
        tx: &SignedPasskeyTx,
        staged: &ExecutionOverlay<'_>,
    ) -> Result<Plan, String> {
        let BlockContext {
            new_height,
            timestamp_unix_ms,
            simplex,
            ..
        } = *ctx.block;

        let verifier = Plonky3ReshareProofVerifier;
        let mut rotation_id: Option<ByteArray<32>> = None;
        let mut verified_deal_proof_digest: Option<[u8; 32]> = None;
        let mut verified_complaint_replay: Option<bool> = None;
        match &tx.payload {
            SystemPrimitivePayload::RegisterL2Signer {
                auth_pk,
                kem_ek,
                endpoint_hint,
            } => {
                let min_l2_bond = Self::min_l2_signer_bond_for_records(staged.records);
                let acct = &staged.maps.accounts[&tx.sender];
                if acct.signer_bond() < min_l2_bond {
                    return Err(format!(
                        "L2_SIGNER_BOND_REQUIRED: need >= {} uRTA signer bond, have {}",
                        min_l2_bond,
                        acct.signer_bond()
                    ));
                }
                if let Some(existing) = staged.maps.l2_signers.get(&tx.sender) {
                    if !existing.active {
                        return Err(
                            "L2_SIGNER_JAILED_AFTER_SLASH: slashed L2 signer cannot self-reactivate"
                                .into(),
                        );
                    }
                    // Complaint replay re-encapsulates to the registered `kem_ek`, and signed
                    // shares / disputes / delayed fraud proofs verify under `auth_pk`: both
                    // stay fixed while serving, joining a reshare, participating in an open
                    // signing dispute, or within the 28-day post-departure / unbonding window.
                    let keys_changed = existing.auth_pk != *auth_pk || existing.kem_ek != *kem_ek;
                    let serving_or_disputed = staged.maps.committee_epochs.values().any(|st| {
                        st.members.values().any(|a| *a == tx.sender)
                            || st
                                .pending_reshare
                                .as_ref()
                                .is_some_and(|s| s.target_members.values().any(|a| *a == tx.sender))
                            || st
                                .active_signing_disputes
                                .values()
                                .any(|d| d.signer_accounts.values().any(|a| *a == tx.sender))
                    });
                    let (cooling, deadline_h, deadline_ms) = acct.signer_cooldown();
                    let unbond_still_locked = if self.genesis_unix_ms > 0 {
                        timestamp_unix_ms < deadline_ms
                    } else {
                        new_height < deadline_h
                    };
                    let key_lock_active = if self.genesis_unix_ms > 0 && acct.l2_key_lock_until_unix_ms() > 0 {
                        timestamp_unix_ms < acct.l2_key_lock_until_unix_ms()
                    } else {
                        new_height < existing.key_lock_until_height
                    };
                    let cooldown_locked = key_lock_active
                        || (cooling > 0 && unbond_still_locked);
                    let handover_locked = staged
                        .maps
                        .masters
                        .values()
                        .any(|m| Self::master_requires_authority(m, tx.sender))
                        && (acct.signer_bond() >= MIN_L2_SIGNER_BOND_URTA
                            || Self::handover_reserve(
                                acct,
                                true,
                                self.genesis_unix_ms > 0,
                                timestamp_unix_ms,
                                new_height,
                            ) > 0);
                    if keys_changed && (serving_or_disputed || cooldown_locked || handover_locked) {
                        return Err(
                            "L2_SIGNER_KEYS_LOCKED: auth_pk / kem_ek cannot change while serving, pending handover, in an active dispute, or during the post-exit cooldown"
                                .into(),
                        );
                    }
                }
                ml_dsa_65::PublicKey::try_from_bytes(**auth_pk)
                    .map_err(|_| "INVALID_L2_AUTH_PK: malformed ML-DSA-65 public key")?;
                validate_ml_kem_768_ek(kem_ek)?;
                validate_endpoint_hint(endpoint_hint)?;
            }
            SystemPrimitivePayload::ProposeCommitteeRotation {
                consent,
                key_slot,
                target_members,
                new_threshold,
            } => {
                let state = staged
                    .maps
                    .committee_epochs
                    .get(key_slot)
                    .ok_or("COMMITTEE_SLOT_NOT_INITIALIZED")?;
                staged.accounting.require_active(Some(state), *key_slot)?;
                if state.pending_reshare.is_some() {
                    return Err("RESHARE_ALREADY_IN_PROGRESS".into());
                }
                if !state.members.values().any(|&a| a == tx.sender)
                    || !staged
                        .maps
                        .l2_signers
                        .get(&tx.sender)
                        .is_some_and(|r| r.active)
                    || staged
                        .maps
                        .accounts
                        .get(&tx.sender)
                        .is_none_or(|a| a.signer_bond() < MIN_L2_SIGNER_BOND_URTA)
                {
                    return Err(
                        "UNAUTHORIZED_ROTATION: caller is not an active member of this committee"
                            .into(),
                    );
                }
                state
                    .epoch
                    .checked_add(1)
                    .ok_or("committee epoch overflow")?;
                validate_committee_membership_for_slot(*key_slot, target_members, *new_threshold)?;
                if let Some(c) = consent {
                    let seq = staged
                        .accounting
                        .rotation_seq
                        .get(key_slot)
                        .copied()
                        .unwrap_or(0)
                        .checked_add(1)
                        .ok_or("rotation sequence overflow")?;
                    let eligible = stake_checked_members(
                        state.members.values().chain(target_members.values()),
                        &staged.maps.l2_signers,
                        &staged.maps.accounts,
                    );
                    let r = crate::threshold::Roster {
                        state,
                        registrations: &eligible,
                    };
                    rotation_id =
                        Some(c.verify(&self.chain_id, seq, &r, target_members, *new_threshold)?);
                } else if staged.accounting.signed_genesis
                    || staged.records.and_then(|q| q.g2_at(new_height)).is_some()
                    || (*key_slot == ThresholdKeySlot::Tkd
                        && (simplex || !state.pairwise_seed_commitments.is_empty()))
                {
                    return Err("rotation quorum and joining votes required".into());
                } else {
                    let seq = staged
                        .accounting
                        .rotation_seq
                        .get(key_slot)
                        .copied()
                        .unwrap_or(0)
                        .checked_add(1)
                        .ok_or("rotation sequence overflow")?;
                    rotation_id = Some(state.simulation_rotation_id(
                        &self.chain_id,
                        seq,
                        target_members,
                        *new_threshold,
                    )?);
                }
                let min_l2_bond = Self::min_l2_signer_bond_for_records(staged.records);
                for &member_acct in target_members.values() {
                    let reg = staged.maps.l2_signers.get(&member_acct).ok_or_else(|| {
                        format!("TARGET_NOT_L2_SIGNER: {} is not registered", member_acct)
                    })?;
                    if !reg.active {
                        return Err(format!(
                            "TARGET_L2_SIGNER_INACTIVE: {} was ejected/slashed",
                            member_acct
                        ));
                    }
                    let acct = staged
                        .maps
                        .accounts
                        .get(&member_acct)
                        .ok_or("target L2 signer account missing")?;
                    if acct.signer_bond() < min_l2_bond {
                        return Err(format!(
                            "TARGET_L2_BOND_TOO_LOW: {} has {} < {} uRTA",
                            member_acct,
                            acct.signer_bond(),
                            min_l2_bond
                        ));
                    }
                }
            }
            SystemPrimitivePayload::SubmitReshareDealing {
                rotation_id: rid,
                key_slot,
                target_epoch,
                dealer_id,
                subshare_commitments,
                ciphertext_digests,
                deal_proof,
            } => {
                let state = staged
                    .maps
                    .committee_epochs
                    .get(key_slot)
                    .ok_or("COMMITTEE_SLOT_NOT_INITIALIZED")?;
                let session = state
                    .pending_reshare
                    .as_ref()
                    .ok_or("NO_ACTIVE_RESHARE_SESSION")?;
                if session.rotation_id != Some(*rid) {
                    return Err("RESHARE_ROTATION_MISMATCH".into());
                }
                if session.target_epoch != *target_epoch {
                    return Err("RESHARE_EPOCH_MISMATCH".into());
                }
                let CommitteeEpochPhase::Dealing { deadline_height } = session.phase else {
                    return Err("RESHARE_WRONG_PHASE: expected Dealing".into());
                };
                let dealing_expired =
                    if self.genesis_unix_ms > 0 && session.phase_deadline_unix_ms > 0 {
                        timestamp_unix_ms > session.phase_deadline_unix_ms
                    } else {
                        new_height > deadline_height
                    };
                if dealing_expired {
                    return Err("RESHARE_DEALING_DEADLINE_EXPIRED".into());
                }
                let expected_acct = state
                    .members
                    .get(dealer_id)
                    .ok_or("UNKNOWN_RESHARE_DEALER")?;
                if *expected_acct != tx.sender
                    || !staged
                        .maps
                        .l2_signers
                        .get(&tx.sender)
                        .is_some_and(|r| r.active)
                    || staged
                        .maps
                        .accounts
                        .get(&tx.sender)
                        .is_none_or(|a| a.signer_bond() < MIN_L2_SIGNER_BOND_URTA)
                {
                    return Err("UNAUTHORIZED_DEALER: sender does not own dealer_id".into());
                }
                if session.dealings.contains_key(dealer_id) {
                    return Err("DUPLICATE_RESHARE_DEALING".into());
                }
                let old_comm = state
                    .share_commitments
                    .get(dealer_id)
                    .ok_or("MISSING_OLD_SHARE_COMMITMENT")?;
                let digest = verifier.verify_deal_proof(
                    rid,
                    *key_slot,
                    state.epoch,
                    session.target_epoch,
                    *dealer_id,
                    old_comm,
                    session.target_threshold,
                    &session.target_members,
                    subshare_commitments,
                    ciphertext_digests,
                    &state.public_key_bytes,
                    deal_proof,
                )?;
                verified_deal_proof_digest = Some(digest);
            }
            SystemPrimitivePayload::FileReshareComplaint {
                rotation_id: rid,
                key_slot,
                target_epoch,
                dealer_id,
                receiver_id,
            } => {
                let state = staged
                    .maps
                    .committee_epochs
                    .get(key_slot)
                    .ok_or("COMMITTEE_SLOT_NOT_INITIALIZED")?;
                let session = state
                    .pending_reshare
                    .as_ref()
                    .ok_or("NO_ACTIVE_RESHARE_SESSION")?;
                if session.rotation_id != Some(*rid) {
                    return Err("RESHARE_ROTATION_MISMATCH".into());
                }
                if session.target_epoch != *target_epoch {
                    return Err("RESHARE_EPOCH_MISMATCH".into());
                }
                let CommitteeEpochPhase::ComplaintWindow { deadline_height } = session.phase else {
                    return Err("RESHARE_WRONG_PHASE: expected ComplaintWindow".into());
                };
                let cw_expired = if self.genesis_unix_ms > 0 && session.phase_deadline_unix_ms > 0 {
                    timestamp_unix_ms > session.phase_deadline_unix_ms
                } else {
                    new_height > deadline_height
                };
                if cw_expired {
                    return Err("RESHARE_COMPLAINT_WINDOW_EXPIRED".into());
                }
                let expected_receiver = session
                    .target_members
                    .get(receiver_id)
                    .ok_or("UNKNOWN_RESHARE_RECEIVER")?;
                if staged
                    .maps
                    .l2_signers
                    .get(&tx.sender)
                    .is_none_or(|r| !r.active)
                    || staged
                        .maps
                        .accounts
                        .get(&tx.sender)
                        .is_none_or(|a| a.signer_bond() < MIN_L2_SIGNER_BOND_URTA)
                {
                    return Err("ineligible reshare receiver".into());
                }
                if *expected_receiver != tx.sender {
                    return Err("UNAUTHORIZED_COMPLAINANT: sender does not own receiver_id".into());
                }
                if !session.qualified_dealers.contains(dealer_id) {
                    return Err("DEALER_NOT_QUALIFIED".into());
                }
                if session
                    .complaints
                    .iter()
                    .any(|c| c.dealer_id == *dealer_id && c.receiver_id == *receiver_id)
                {
                    return Err("DUPLICATE_RESHARE_COMPLAINT".into());
                }
            }
            SystemPrimitivePayload::RespondReshareComplaint {
                rotation_id: rid,
                key_slot,
                target_epoch,
                receiver_id,
                kem_seed_m,
                ciphertext_bytes,
            } => {
                let state = staged
                    .maps
                    .committee_epochs
                    .get(key_slot)
                    .ok_or("COMMITTEE_SLOT_NOT_INITIALIZED")?;
                let session = state
                    .pending_reshare
                    .as_ref()
                    .ok_or("NO_ACTIVE_RESHARE_SESSION")?;
                if session.rotation_id != Some(*rid) {
                    return Err("RESHARE_ROTATION_MISMATCH".into());
                }
                if session.target_epoch != *target_epoch {
                    return Err("RESHARE_EPOCH_MISMATCH".into());
                }
                if !matches!(session.phase, CommitteeEpochPhase::ComplaintWindow { .. }) {
                    return Err("RESHARE_WRONG_PHASE: expected ComplaintWindow".into());
                }
                let dealer_id = state
                    .members
                    .iter()
                    .find_map(|(&id, &acct)| (acct == tx.sender).then_some(id))
                    .ok_or("UNAUTHORIZED_DEALER_RESPONSE: sender not in old committee")?;
                let complaint = session
                    .complaints
                    .iter()
                    .find(|c| {
                        c.dealer_id == dealer_id && c.receiver_id == *receiver_id && !c.resolved
                    })
                    .ok_or("NO_OPEN_COMPLAINT_FOR_DEALER_AND_RECEIVER")?;
                let resp_expired =
                    if self.genesis_unix_ms > 0 && complaint.response_deadline_unix_ms > 0 {
                        timestamp_unix_ms > complaint.response_deadline_unix_ms
                    } else {
                        new_height > complaint.response_deadline_height
                    };
                if resp_expired {
                    return Err("COMPLAINT_RESPONSE_DEADLINE_EXPIRED".into());
                }
                let dealing = session
                    .dealings
                    .get(&dealer_id)
                    .ok_or("DEALING_MISSING_FOR_COMPLAINT")?;
                let committed_d = dealing
                    .subshare_commitments
                    .get(receiver_id)
                    .ok_or("MISSING_SUBSHARE_COMMITMENT")?;
                let committed_ct = dealing
                    .ciphertext_digests
                    .get(receiver_id)
                    .ok_or("MISSING_CIPHERTEXT_DIGEST")?;
                let receiver_acct = session
                    .target_members
                    .get(receiver_id)
                    .ok_or("MISSING_RECEIVER_ACCOUNT")?;
                let receiver_reg = staged
                    .maps
                    .l2_signers
                    .get(receiver_acct)
                    .ok_or("RECEIVER_L2_REGISTRATION_MISSING")?;
                // Deterministically replay FIPS 203 ML-KEM-768.Encaps_internal + AEAD + Poseidon2.
                let replay_valid = verifier.replay_kem_complaint(
                    rid,
                    *key_slot,
                    session.target_epoch,
                    dealer_id,
                    *receiver_id,
                    committed_d,
                    committed_ct,
                    session
                        .transport_keys
                        .get(receiver_id)
                        .unwrap_or(&receiver_reg.kem_ek),
                    kem_seed_m,
                    ciphertext_bytes,
                )?;
                verified_complaint_replay = Some(replay_valid);
            }
            SystemPrimitivePayload::AdvanceResharePhase {
                rotation_id: rid,
                key_slot,
            } => {
                let state = staged
                    .maps
                    .committee_epochs
                    .get(key_slot)
                    .ok_or("COMMITTEE_SLOT_NOT_INITIALIZED")?;
                let session = state
                    .pending_reshare
                    .as_ref()
                    .ok_or("NO_ACTIVE_RESHARE_SESSION")?;
                if session.rotation_id != Some(*rid) {
                    return Err("RESHARE_ROTATION_MISMATCH".into());
                }
                let clocked = self.genesis_unix_ms > 0;
                let transition_due = match session.phase {
                    CommitteeEpochPhase::Dealing { deadline_height }
                    | CommitteeEpochPhase::Accumulating { deadline_height } => {
                        if clocked && session.phase_deadline_unix_ms > 0 {
                            timestamp_unix_ms > session.phase_deadline_unix_ms
                        } else {
                            new_height > deadline_height
                        }
                    }
                    CommitteeEpochPhase::SelfTest { deadline_height } => {
                        new_height > deadline_height
                    }
                    CommitteeEpochPhase::ComplaintWindow { deadline_height } => {
                        let overdue_complaint = session.complaints.iter().any(|c| {
                            !c.resolved
                                && if clocked && c.response_deadline_unix_ms > 0 {
                                    timestamp_unix_ms > c.response_deadline_unix_ms
                                } else {
                                    new_height > c.response_deadline_height
                                }
                        });
                        let cw_done = if clocked && session.phase_deadline_unix_ms > 0 {
                            timestamp_unix_ms > session.phase_deadline_unix_ms
                        } else {
                            new_height > deadline_height
                        };
                        let window_closed_clean =
                            cw_done && session.complaints.iter().all(|c| c.resolved);
                        overdue_complaint || window_closed_clean
                    }
                };
                if !transition_due {
                    return Err("RESHARE_PHASE_NOT_DUE: deadline has not elapsed yet".into());
                }
            }
            SystemPrimitivePayload::CommitResharedEpoch {
                rotation_id: rid,
                key_slot,
                target_epoch,
                receiver_id,
                new_share_commitment,
                acc_proof,
            } => {
                let state = staged
                    .maps
                    .committee_epochs
                    .get(key_slot)
                    .ok_or("COMMITTEE_SLOT_NOT_INITIALIZED")?;
                let session = state
                    .pending_reshare
                    .as_ref()
                    .ok_or("NO_ACTIVE_RESHARE_SESSION")?;
                if session.rotation_id != Some(*rid) {
                    return Err("RESHARE_ROTATION_MISMATCH".into());
                }
                if session.target_epoch != *target_epoch {
                    return Err("RESHARE_EPOCH_MISMATCH".into());
                }
                let CommitteeEpochPhase::Accumulating { deadline_height } = session.phase else {
                    return Err("RESHARE_WRONG_PHASE: expected Accumulating".into());
                };
                let acc_expired = if self.genesis_unix_ms > 0 && session.phase_deadline_unix_ms > 0
                {
                    timestamp_unix_ms > session.phase_deadline_unix_ms
                } else {
                    new_height > deadline_height
                };
                if acc_expired {
                    return Err("RESHARE_ACCUMULATE_DEADLINE_EXPIRED".into());
                }
                let expected_receiver = session
                    .target_members
                    .get(receiver_id)
                    .ok_or("UNKNOWN_RESHARE_RECEIVER")?;
                if staged
                    .maps
                    .l2_signers
                    .get(&tx.sender)
                    .is_none_or(|r| !r.active)
                    || staged
                        .maps
                        .accounts
                        .get(&tx.sender)
                        .is_none_or(|a| a.signer_bond() < MIN_L2_SIGNER_BOND_URTA)
                {
                    return Err("ineligible reshare receiver".into());
                }
                if *expected_receiver != tx.sender {
                    return Err("UNAUTHORIZED_ACCUMULATOR: sender does not own receiver_id".into());
                }
                if session.new_share_commitments.contains_key(receiver_id) {
                    return Err("DUPLICATE_RESHARE_COMMITMENT".into());
                }
                let mut qualified_d = BTreeMap::new();
                for &d_id in &session.qualified_dealers {
                    let d_rec = session
                        .dealings
                        .get(&d_id)
                        .ok_or("MISSING_QUALIFIED_DEALING")?;
                    let d_val = d_rec
                        .subshare_commitments
                        .get(receiver_id)
                        .ok_or("MISSING_QUALIFIED_SUBSHARE")?;
                    qualified_d.insert(d_id, **d_val);
                }
                let target_regs = member_registrations_raw(
                    session.target_members.values(),
                    &staged.maps.l2_signers,
                );
                verifier.verify_accumulate_proof(
                    rid,
                    *key_slot,
                    session.target_epoch,
                    session.target_threshold,
                    &session.target_members,
                    &target_regs,
                    *receiver_id,
                    &qualified_d,
                    new_share_commitment,
                    &state.public_key_bytes,
                    acc_proof,
                )?;
            }
            SystemPrimitivePayload::ActivateResharedEpoch {
                rotation_id: rid,
                key_slot,
                target_epoch,
                test_msg_sig,
            } => {
                let state = staged
                    .maps
                    .committee_epochs
                    .get(key_slot)
                    .ok_or("COMMITTEE_SLOT_NOT_INITIALIZED")?;
                if *key_slot == ThresholdKeySlot::Tkd
                    && staged.maps.masters.values().any(|m| {
                        !matches!(
                            m.status,
                            crate::pq_tkd::lifecycle::MasterLifecycleStatus::Retired { .. }
                        ) && m.activated_epoch != state.epoch
                    })
                {
                    return Err("TKD_PREVIOUS_HANDOVER_INCOMPLETE".into());
                }
                let session = state
                    .pending_reshare
                    .as_ref()
                    .ok_or("NO_ACTIVE_RESHARE_SESSION")?;
                if session.rotation_id != Some(*rid) {
                    return Err("RESHARE_ROTATION_MISMATCH".into());
                }
                if session.target_epoch != *target_epoch {
                    return Err("RESHARE_EPOCH_MISMATCH".into());
                }
                let CommitteeEpochPhase::SelfTest { deadline_height } = session.phase else {
                    return Err("RESHARE_WRONG_PHASE: expected SelfTest".into());
                };
                if new_height > deadline_height {
                    return Err("RESHARE_SELFTEST_DEADLINE_EXPIRED".into());
                }
                for account in session.target_members.values() {
                    if staged
                        .maps
                        .l2_signers
                        .get(account)
                        .is_none_or(|r| !r.active)
                        || staged
                            .maps
                            .accounts
                            .get(account)
                            .is_none_or(|a| a.signer_bond() < MIN_L2_SIGNER_BOND_URTA)
                    {
                        return Err("candidate ineligible at activation".into());
                    }
                }
                if *key_slot == ThresholdKeySlot::Tkd
                    && (simplex || !state.pairwise_seed_commitments.is_empty())
                {
                    let next = crate::threshold::candidate(state, session.rotation_id, new_height)?;
                    crate::threshold::pair_version_root(&next)?;
                }
                let committee_regs = member_registrations_raw(
                    state
                        .members
                        .values()
                        .chain(session.target_members.values()),
                    &staged.maps.l2_signers,
                );
                if staged.accounting.signed_genesis {
                    crate::threshold::TestTarget::check_pass(
                        &self.chain_id,
                        &staged.accounting,
                        state,
                        &committee_regs,
                        new_height,
                        test_msg_sig,
                    )?;
                } else {
                    verifier.verify_selftest_signature(
                        *key_slot,
                        session.target_epoch,
                        session.target_threshold,
                        &session.target_members,
                        &committee_regs,
                        &state.public_key_bytes,
                        &session.test_message_digest,
                        test_msg_sig,
                    )?;
                }
            }
            _ => return Err("invalid rotation action".into()),
        }
        Ok(Plan {
            rotation_id,
            verified_deal_proof_digest,
            verified_complaint_replay,
        })
    }

    pub(super) fn settle_rotation(
        &self,
        ctx: &TxContext<'_>,
        tx: SignedPasskeyTx,
        staged: &mut ExecutionOverlay<'_>,
        tx_dirty: &mut DirtyStateTracker,
        plan: Plan,
    ) -> Result<(), String> {
        let BlockContext {
            stake_time,
            new_height,
            timestamp_unix_ms,
            block_entropy,
            ..
        } = *ctx.block;
        let TxContext { tx_index, .. } = *ctx;
        let staged_latest_strong_beacon = ctx.beacon.latest;

        let Plan {
            rotation_id,
            verified_deal_proof_digest,
            verified_complaint_replay,
        } = plan;
        match tx.payload {
            SystemPrimitivePayload::RegisterL2Signer {
                auth_pk,
                kem_ek,
                endpoint_hint,
            } => {
                tx_dirty.l2_signers.insert(tx.sender);
                let (registered_height, key_lock_until_height) = staged
                    .maps
                    .l2_signers
                    .get(&tx.sender)
                    .map(|r| (r.registered_height, r.key_lock_until_height))
                    .unwrap_or((new_height, 0));
                staged.maps.l2_signers.insert(
                    tx.sender,
                    L2SignerRegistration {
                        account: tx.sender,
                        auth_pk,
                        kem_ek,
                        endpoint_hint,
                        registered_height,
                        active: true,
                        key_lock_until_height,
                    },
                );
                // Heartbeat clears any prior inactivity suspension and restores committee workload units.
                if staged
                    .maps
                    .accounts
                    .get(&tx.sender)
                    .is_some_and(|a| a.l2_missed_duties() > 0)
                {
                    let bond_cap = Self::min_l2_signer_bond_for_records(staged.records)
                        .saturating_mul(MAX_L2_REWARD_BOND_MULTIPLIER);
                    let units = crate::stake::active_committee_workload_units(
                        tx.sender,
                        &staged.maps.committee_epochs,
                        &staged.maps.l2_signers,
                        0,
                    );
                    let acct = staged.maps.accounts.get_mut(&tx.sender).unwrap();
                    acct.set_l2_workload_on_staged(&staged.maps.rewards.header, units, bond_cap)?;
                    if let Some(s) = acct.stake.as_mut() {
                        s.l2_missed_duties = 0;
                    }
                    tx_dirty.accounts.insert(tx.sender);
                }
            }
            SystemPrimitivePayload::ProposeCommitteeRotation {
                consent,
                key_slot,
                target_members,
                new_threshold,
            } => {
                tx_dirty.committee_epochs.insert(key_slot);
                let state = staged.maps.committee_epochs.get_mut(&key_slot).unwrap();
                if let Some(g) = staged.records.and_then(|q| q.g2_at(new_height)) {
                    crate::records::transition_mandate(
                        g,
                        &mut staged.maps.apps,
                        crate::records::Position {
                            height: new_height,
                            ordinal: tx_index.try_into().map_err(|_| "ordinal overflow")?,
                            timestamp_ms: timestamp_unix_ms,
                        },
                        key_slot,
                        state.epoch,
                        &target_members,
                        new_threshold,
                        rotation_id.ok_or("rotation consent required")?,
                        false,
                    )?;
                }
                let target_epoch = state.epoch + 1;
                let deadline_height = new_height
                    .checked_add(RESHARE_DEALING_WINDOW_BLOCKS)
                    .ok_or("reshare deadline overflow")?;
                let phase_deadline_unix_ms = if self.genesis_unix_ms > 0 {
                    timestamp_unix_ms.saturating_add(
                        RESHARE_DEALING_WINDOW_BLOCKS.saturating_mul(crate::clock::SLOT_MS),
                    )
                } else {
                    0
                };
                let seq = staged.accounting.rotation_seq.entry(key_slot).or_default();
                *seq = seq.checked_add(1).ok_or("rotation sequence overflow")?;
                state.pending_reshare = Some(ReshareSession {
                    rotation_id,
                    transport_keys: consent
                        .as_ref()
                        .map(|c| c.transport.clone())
                        .unwrap_or_default(),
                    target_pair_versions: consent
                        .as_ref()
                        .map(|c| c.pair_versions.clone())
                        .unwrap_or_default(),
                    target_pairs: consent.map(|c| c.pairs).unwrap_or_default(),
                    target_epoch,
                    attempt: u32::try_from(*seq).map_err(|_| "rotation sequence exhausted")?,
                    target_threshold: new_threshold,
                    target_members,
                    phase: CommitteeEpochPhase::Dealing { deadline_height },
                    dealings: BTreeMap::new(),
                    qualified_dealers: Vec::new(),
                    complaints: Vec::new(),
                    new_share_commitments: BTreeMap::new(),
                    test_message_digest: ByteArray::new([0u8; 32]),
                    phase_deadline_unix_ms,
                });
            }
            SystemPrimitivePayload::SubmitReshareDealing {
                key_slot,
                dealer_id,
                subshare_commitments,
                ciphertext_digests,
                ..
            } => {
                tx_dirty.committee_epochs.insert(key_slot);
                let state = staged.maps.committee_epochs.get_mut(&key_slot).unwrap();
                let old_threshold = state.threshold;
                let session = state.pending_reshare.as_mut().unwrap();
                let deal_proof_digest = verified_deal_proof_digest
                    .expect("SubmitReshareDealing proof verified in pre-validation pass");
                session.dealings.insert(
                    dealer_id,
                    ReshareDealingRecord {
                        dealer_id,
                        dealer_account: tx.sender,
                        subshare_commitments,
                        ciphertext_digests,
                        deal_proof_digest: ByteArray::new(deal_proof_digest),
                        submitted_height: new_height,
                    },
                );
                if session.dealings.len() >= old_threshold {
                    session.qualified_dealers = session.dealings.keys().copied().collect();
                    let deadline_height = new_height
                        .checked_add(RESHARE_COMPLAINT_WINDOW_BLOCKS)
                        .ok_or("complaint window overflow")?;
                    session.phase = CommitteeEpochPhase::ComplaintWindow { deadline_height };
                    session.phase_deadline_unix_ms = if self.genesis_unix_ms > 0 {
                        timestamp_unix_ms.saturating_add(
                            RESHARE_COMPLAINT_WINDOW_BLOCKS.saturating_mul(crate::clock::SLOT_MS),
                        )
                    } else {
                        0
                    };
                }
            }
            SystemPrimitivePayload::FileReshareComplaint {
                key_slot,
                dealer_id,
                receiver_id,
                ..
            } => {
                tx_dirty.committee_epochs.insert(key_slot);
                let state = staged.maps.committee_epochs.get_mut(&key_slot).unwrap();
                let session = state.pending_reshare.as_mut().unwrap();
                let response_deadline_height = new_height
                    .checked_add(RESHARE_COMPLAINT_RESPONSE_BLOCKS)
                    .ok_or("complaint response deadline overflow")?;
                let response_deadline_unix_ms = if self.genesis_unix_ms > 0 {
                    timestamp_unix_ms.saturating_add(
                        RESHARE_COMPLAINT_RESPONSE_BLOCKS.saturating_mul(crate::clock::SLOT_MS),
                    )
                } else {
                    0
                };
                session.complaints.push(ReshareComplaintRecord {
                    dealer_id,
                    receiver_id,
                    complainant_account: tx.sender,
                    filed_height: new_height,
                    response_deadline_height,
                    resolved: false,
                    response_deadline_unix_ms,
                });
            }
            SystemPrimitivePayload::RespondReshareComplaint { key_slot, .. } => {
                tx_dirty.committee_epochs.insert(key_slot);
                let state = staged.maps.committee_epochs.get_mut(&key_slot).unwrap();
                // A valid later opening cannot establish earlier delivery.
                // Retire the exposed polynomial in either case, without
                // penalizing a receiver for a missing delivery.
                if !verified_complaint_replay.ok_or("missing complaint verdict")? {
                    let culprit_acct = tx.sender;
                    Self::slash_account_on_staged(
                        &mut staged.maps.rewards.header,
                        &mut staged.maps.stake,
                        stake_time,
                        true,
                        &mut staged.maps.accounts,
                        &mut staged.maps.l2_signers,
                        self.insurance_pool_account,
                        culprit_acct,
                        SLASH_BPS_COMPLAINT_FAULT,
                        &mut staged.amounts.slashed_urta,
                        &mut staged.amounts.slash_burned_urta,
                    )?;
                    tx_dirty.accounts.insert(culprit_acct);
                    tx_dirty.accounts.insert(self.insurance_pool_account);
                    if staged.maps.l2_signers.contains_key(&culprit_acct) {
                        tx_dirty.l2_signers.insert(culprit_acct);
                    }
                }
                // Abort the compromised resharing attempt so fresh polynomials are used after
                // ejecting the slashed party (preserving zero-leakage mobile-adversary secrecy).
                let aborted = state.pending_reshare.take();
                if let (Some(g), Some(rotation)) = (
                    staged.records.and_then(|q| q.g2_at(new_height)),
                    aborted.and_then(|s| s.rotation_id),
                ) {
                    crate::records::abort_mandate(
                        g,
                        &mut staged.maps.apps,
                        crate::records::Position {
                            height: new_height,
                            ordinal: tx_index.try_into().map_err(|_| "ordinal overflow")?,
                            timestamp_ms: timestamp_unix_ms,
                        },
                        key_slot,
                        rotation,
                    )?;
                }
                if let Some(c) = staged.accounting.ceremonies.get_mut(&key_slot) {
                    c.passed_rotation = None;
                }
            }
            SystemPrimitivePayload::AdvanceResharePhase { key_slot, .. } => {
                tx_dirty.committee_epochs.insert(key_slot);
                let state = staged.maps.committee_epochs.get_mut(&key_slot).unwrap();
                let session = state.pending_reshare.as_mut().unwrap();
                // A deadline proves neither delivery nor intent. Only a cleanly
                // completed complaint window advances to accumulation.
                if matches!(session.phase, CommitteeEpochPhase::ComplaintWindow { .. })
                    && session.complaints.iter().all(|c| c.resolved)
                {
                    session.phase = CommitteeEpochPhase::Accumulating {
                        deadline_height: new_height
                            .checked_add(RESHARE_ACCUMULATE_WINDOW_BLOCKS)
                            .ok_or("accumulate window overflow")?,
                    };
                    session.phase_deadline_unix_ms = if self.genesis_unix_ms > 0 {
                        timestamp_unix_ms.saturating_add(
                            RESHARE_ACCUMULATE_WINDOW_BLOCKS.saturating_mul(crate::clock::SLOT_MS),
                        )
                    } else {
                        0
                    };
                } else {
                    let old_members = state.members.clone();
                    let aborted = state.pending_reshare.take();
                    let mut silent_signers = BTreeSet::new();
                    if let Some(ref s) = aborted {
                        match s.phase {
                            CommitteeEpochPhase::ComplaintWindow { .. } => {
                                for c in &s.complaints {
                                    if !c.resolved {
                                        if let Some(&acct) = old_members.get(&c.dealer_id) {
                                            silent_signers.insert(acct);
                                        }
                                    }
                                }
                            }
                            CommitteeEpochPhase::Accumulating { .. } => {
                                for (nid, &acct) in &s.target_members {
                                    if !s.new_share_commitments.contains_key(nid) {
                                        silent_signers.insert(acct);
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                    let bond_cap = Self::min_l2_signer_bond_for_records(staged.records)
                        .saturating_mul(MAX_L2_REWARD_BOND_MULTIPLIER);
                    for acct_id in silent_signers {
                        let next_missed = staged
                            .maps
                            .accounts
                            .get(&acct_id)
                            .map_or(0, |a| a.l2_missed_duties())
                            .saturating_add(1);
                        let units = crate::stake::active_committee_workload_units(
                            acct_id,
                            &staged.maps.committee_epochs,
                            &staged.maps.l2_signers,
                            next_missed,
                        );
                        if let Some(acct) = staged.maps.accounts.get_mut(&acct_id) {
                            acct.set_l2_workload_on_staged(
                                &staged.maps.rewards.header,
                                units,
                                bond_cap,
                            )?;
                            if let Some(st) = acct.stake.as_mut() {
                                st.l2_missed_duties = next_missed;
                            }
                            tx_dirty.accounts.insert(acct_id);
                        }
                    }
                    if let (Some(g), Some(rotation)) = (
                        staged.records.and_then(|q| q.g2_at(new_height)),
                        aborted.and_then(|s| s.rotation_id),
                    ) {
                        crate::records::abort_mandate(
                            g,
                            &mut staged.maps.apps,
                            crate::records::Position {
                                height: new_height,
                                ordinal: tx_index.try_into().map_err(|_| "ordinal overflow")?,
                                timestamp_ms: timestamp_unix_ms,
                            },
                            key_slot,
                            rotation,
                        )?;
                    }
                    if let Some(c) = staged.accounting.ceremonies.get_mut(&key_slot) {
                        c.passed_rotation = None;
                    }
                }
            }
            SystemPrimitivePayload::CommitResharedEpoch {
                key_slot,
                receiver_id,
                new_share_commitment,
                ..
            } => {
                tx_dirty.committee_epochs.insert(key_slot);
                let state = staged.maps.committee_epochs.get_mut(&key_slot).unwrap();
                let session = state.pending_reshare.as_mut().unwrap();
                session
                    .new_share_commitments
                    .insert(receiver_id, new_share_commitment);
                if session.new_share_commitments.len() == session.target_members.len() {
                    session.test_message_digest = ByteArray::new(compute_reshare_selftest_digest(
                        &self.chain_id,
                        key_slot,
                        session.target_epoch,
                        session.attempt,
                        &block_entropy,
                        &staged_latest_strong_beacon,
                    ));
                    if let Some(rotation) = session.rotation_id {
                        session.test_message_digest = ByteArray::new(rta_zk::threshold::hash(
                            "RotationSelfTest",
                            &(
                                rotation,
                                session.test_message_digest,
                                &session.new_share_commitments,
                                &session.target_pairs,
                            ),
                        )?);
                    }
                    let deadline_height = new_height
                        .checked_add(RESHARE_SELFTEST_WINDOW_BLOCKS)
                        .ok_or("selftest window overflow")?;
                    session.phase = CommitteeEpochPhase::SelfTest { deadline_height };
                    session.phase_deadline_unix_ms = 0;
                }
            }
            SystemPrimitivePayload::ActivateResharedEpoch { key_slot, .. } => {
                tx_dirty.committee_epochs.insert(key_slot);
                let state = staged.maps.committee_epochs.get_mut(&key_slot).unwrap();
                let archived = Record::committee(new_height, state, &staged.maps.l2_signers)?;
                tx_dirty.threshold_history.insert(archived.id);
                staged.history.put(archived);
                let session = state.pending_reshare.take().unwrap();
                if let Some(g) = staged.records.and_then(|q| q.g2_at(new_height)) {
                    crate::records::transition_mandate(
                        g,
                        &mut staged.maps.apps,
                        crate::records::Position {
                            height: new_height,
                            ordinal: tx_index.try_into().map_err(|_| "ordinal overflow")?,
                            timestamp_ms: timestamp_unix_ms,
                        },
                        key_slot,
                        state.epoch,
                        &session.target_members,
                        session.target_threshold,
                        session.rotation_id.ok_or("missing mandate rotation")?,
                        true,
                    )?;
                }
                let old_members: BTreeSet<AccountId> =
                    state.members.values().copied().collect();
                let next_members: BTreeSet<AccountId> =
                    session.target_members.values().copied().collect();
                let lock_until = new_height.saturating_add(L2_SIGNER_UNBOND_COOLDOWN_BLOCKS);
                let lock_until_ms = if self.genesis_unix_ms > 0 {
                    timestamp_unix_ms.saturating_add(L2_SIGNER_UNBOND_COOLDOWN_MS)
                } else {
                    0
                };
                for old_acct in &old_members {
                    if !next_members.contains(old_acct) {
                        if let Some(reg) = staged.maps.l2_signers.get_mut(old_acct) {
                            reg.key_lock_until_height = reg.key_lock_until_height.max(lock_until);
                            tx_dirty.l2_signers.insert(*old_acct);
                        }
                        if lock_until_ms > 0 {
                            if let Some(acct) = staged.maps.accounts.get_mut(old_acct) {
                                let s = acct.ensure_stake(&staged.maps.rewards.header);
                                s.l2_key_lock_until_unix_ms =
                                    s.l2_key_lock_until_unix_ms.max(lock_until_ms);
                                tx_dirty.accounts.insert(*old_acct);
                            }
                        }
                    }
                }
                state.transport_keys = session.transport_keys;
                state.pairwise_seed_commitments = session.target_pairs;
                state.pair_versions = session.target_pair_versions;
                if staged.accounting.signed_genesis {
                    let test = staged
                        .accounting
                        .ceremonies
                        .get_mut(&key_slot)
                        .ok_or("missing rotation test")?;
                    test.active_epoch = session.target_epoch;
                    test.passed_rotation = None;
                }
                state.epoch = session.target_epoch;
                state.threshold = session.target_threshold;
                state.members = session.target_members;
                state.share_commitments = session.new_share_commitments;

                let bond_cap = Self::min_l2_signer_bond_for_records(staged.records)
                    .saturating_mul(MAX_L2_REWARD_BOND_MULTIPLIER);
                for member_acct in old_members.union(&next_members).copied() {
                    let missed = staged
                        .maps
                        .accounts
                        .get(&member_acct)
                        .map_or(0, AccountState::l2_missed_duties);
                    let units = crate::stake::active_committee_workload_units(
                        member_acct,
                        &staged.maps.committee_epochs,
                        &staged.maps.l2_signers,
                        missed,
                    );
                    let active = units > 0;
                    if staged.maps.accounts.get(&member_acct).is_some_and(|acct| {
                        acct.l2_reward_active() != active || acct.l2_workload_units() != units
                    }) {
                        let acct = staged.maps.accounts.get_mut(&member_acct).unwrap();
                        acct.set_l2_workload_on_staged(
                            &staged.maps.rewards.header,
                            units,
                            bond_cap,
                        )?;
                        tx_dirty.accounts.insert(member_acct);
                    }
                }
            }
            _ => return Err("invalid rotation action".into()),
        }
        Ok(())
    }
}
