use super::*;

pub(super) struct Plan {
    verified_open_dispute: Option<SigningDisputeSession>,
    is_l1_equivocation: bool,
    verified_fraud_proof_key: Option<(ThresholdKeySlot, u64, u32, AccountId)>,
}

impl Chain {
    pub(super) fn plan_disputes(
        &self,
        ctx: &TxContext<'_>,
        tx: &SignedPasskeyTx,
        staged: &ExecutionOverlay<'_>,
    ) -> Result<Plan, String> {
        let BlockContext { new_height, .. } = *ctx.block;

        let mut verified_open_dispute: Option<SigningDisputeSession> = None;
        let mut is_l1_equivocation: bool = false;
        let mut verified_fraud_proof_key: Option<(ThresholdKeySlot, u64, u32, AccountId)> = None;
        match &tx.payload {
            SystemPrimitivePayload::SubmitSigningFraudProof {
                key_slot,
                bundle_id,
                slot_idx,
                culprit_account,
                evidence,
            } => {
                if culprit_account.is_system_reserved() {
                    return Err(
                        "ACCOUNT_ID_SYSTEM_RESERVED: cannot slash a system pool account".into(),
                    );
                }
                let key = fraud_proof_replay_key(
                    *key_slot,
                    *bundle_id,
                    *slot_idx,
                    *culprit_account,
                    evidence,
                )?;
                if staged.maps.processed_fraud_proofs.contains(&key) {
                    return Err("DUPLICATE_FRAUD_PROOF: already processed".into());
                }
                verified_fraud_proof_key = Some(key);
                let acct = staged
                    .maps
                    .accounts
                    .get(culprit_account)
                    .ok_or("culprit account missing")?;
                let proof: crate::committee::SigningFraudEvidence =
                    cbor2::from_slice(evidence).map_err(|_| "invalid fraud evidence")?;
                is_l1_equivocation = matches!(
                    proof,
                    crate::committee::SigningFraudEvidence::L1ConsensusEquivocation { .. }
                );
                let (_, slashable) = acct.slashable(!is_l1_equivocation)?;
                if slashable == 0 {
                    return Err(
                        "NO_SLASHABLE_STAKE: culprit has zero bonded/unbonding stake".into(),
                    );
                }
                let committee_state = staged.maps.committee_epochs.get(key_slot);
                let lookup_fn = |a: &AccountId| staged.maps.l2_signers.get(a);
                if let Some(reg) = staged.maps.l2_signers.get(culprit_account) {
                    verify_signing_fraud_evidence_full(
                        *key_slot,
                        *bundle_id,
                        *slot_idx,
                        Some(*culprit_account),
                        &reg.auth_pk,
                        committee_state,
                        Some(&lookup_fn),
                        evidence,
                    )?;
                } else {
                    // L1-only validators without an L2 signer registration can still be
                    // slashed for attributable ML-DSA-65 evidence under any active ML-DSA-65
                    // credential bound to `culprit_account`.
                    let mut verified_any = false;
                    let mut last_err = "UNKNOWN_L2_SIGNER: culprit is not registered".to_string();
                    for cred in acct.credentials.values() {
                        if cred.alg == CosePasskeyAlg::MlDsa65PostQuantum {
                            if let Ok(pk_arr) =
                                <[u8; PK_BYTES]>::try_from(cred.public_key_bytes.as_ref())
                            {
                                match verify_signing_fraud_evidence_full(
                                    *key_slot,
                                    *bundle_id,
                                    *slot_idx,
                                    Some(*culprit_account),
                                    &pk_arr,
                                    committee_state,
                                    Some(&lookup_fn),
                                    evidence,
                                ) {
                                    Ok(()) => {
                                        verified_any = true;
                                        break;
                                    }
                                    Err(e) => last_err = e,
                                }
                            }
                        }
                    }
                    if !verified_any {
                        return Err(last_err);
                    }
                }
            }
            SystemPrimitivePayload::OpenSigningDispute {
                key_slot,
                bundle_id,
                slot_idx,
                signer_set,
                tbs_der,
                w1_encoded,
                nonce_commitments,
                signed_bundles,
            } => {
                if matches!(key_slot, ThresholdKeySlot::Tkd) {
                    return Err(
                        "SIGNING_DISPUTE_REJECTED: SignDisputeAir applies only to ML-DSA-65 slots"
                            .into(),
                    );
                }
                let state = staged
                    .maps
                    .committee_epochs
                    .get(key_slot)
                    .ok_or("COMMITTEE_NOT_INITIALIZED: unknown key_slot")?;
                if state
                    .active_signing_disputes
                    .contains_key(&(*bundle_id, *slot_idx))
                {
                    return Err("SIGNING_DISPUTE_EXISTS: dispute already open for slot".into());
                }
                validate_signer_set(signer_set, state.threshold)?;
                if nonce_commitments.len() != signer_set.len()
                    || signed_bundles.len() != signer_set.len()
                {
                    return Err(
                        "SIGNING_DISPUTE_REJECTED: nonce_commitments/signed_bundles size mismatch"
                            .into(),
                    );
                }
                let pk_arr: [u8; PK_BYTES] = state
                    .public_key_bytes
                    .as_ref()
                    .try_into()
                    .map_err(|_| "INVALID_COMMITTEE_PK: expected 1,952 B ML-DSA-65 PK")?;
                let w1_arr: [u8; W1_BYTES] = w1_encoded
                    .as_ref()
                    .try_into()
                    .map_err(|_| "SIGNING_DISPUTE_REJECTED: w1_encoded must be 768 bytes")?;
                let signed_w1_digest = slot_w1_digest(&w1_arr);
                let expected_manifest_digest =
                    slot_nonce_manifest_digest(*bundle_id, *slot_idx, &w1_arr, nonce_commitments);
                let expected_signers: BTreeSet<NodeId> = signer_set.iter().copied().collect();
                let mut seen = BTreeSet::new();
                let mut z_sum = [Poly::ZERO; L];
                let mut submitted_masked_z: BTreeMap<NodeId, [WirePoly; L]> = BTreeMap::new();
                let mut snap_share_comms: BTreeMap<NodeId, ByteArray<32>> = BTreeMap::new();
                let mut snap_signer_accounts: BTreeMap<NodeId, AccountId> = BTreeMap::new();
                let mut snap_signer_auth_pks: BTreeMap<NodeId, ByteArray<PK_BYTES>> =
                    BTreeMap::new();
                for &id in signer_set {
                    let Some(acct) = state.members.get(&id) else {
                        return Err(format!(
                            "SIGNING_DISPUTE_REJECTED: NodeId {} not in active committee",
                            id
                        ));
                    };
                    let Some(reg) = staged.maps.l2_signers.get(acct) else {
                        return Err(format!(
                            "SIGNING_DISPUTE_REJECTED: NodeId {} missing L2 registration",
                            id
                        ));
                    };
                    if !reg.active {
                        return Err(format!(
                            "SIGNING_DISPUTE_REJECTED: NodeId {} is already inactive/slashed",
                            id
                        ));
                    }
                    let Some(&sh_com) = state.share_commitments.get(&id) else {
                        return Err(format!(
                            "SIGNING_DISPUTE_REJECTED: missing share commitment for NodeId {}",
                            id
                        ));
                    };
                    if !nonce_commitments.contains_key(&id) {
                        return Err(format!(
                            "SIGNING_DISPUTE_REJECTED: missing nonce commitment for NodeId {}",
                            id
                        ));
                    }
                    snap_share_comms.insert(id, sh_com);
                    snap_signer_accounts.insert(id, *acct);
                    snap_signer_auth_pks.insert(id, reg.auth_pk);
                }
                for wb in signed_bundles {
                    if !expected_signers.contains(&wb.node_id) || !seen.insert(wb.node_id) {
                        return Err(
                            "SIGNING_DISPUTE_REJECTED: unexpected or duplicate signed bundle"
                                .into(),
                        );
                    }
                    let acct = state.members[&wb.node_id];
                    let reg = &staged.maps.l2_signers[&acct];
                    wb.verify_signature(wb.node_id, *bundle_id, signer_set, tbs_der, &reg.auth_pk)?;
                    let sidx = *slot_idx as usize;
                    if sidx >= wb.masked_z_shares.len() {
                        return Err("SIGNING_DISPUTE_REJECTED: slot_idx out of bounds".into());
                    }
                    // Every signer in the quorum must agree on `w1`, its own `Y_i^(b,s)`, AND
                    // the full offline nonce-commitment manifest digest (locking every peer's
                    // `Y_j^(b,s)` to the offline preprocessing transcript so neither an accuser
                    // can frame an honest signer nor a malicious signer can forge `Y_i*` online).
                    if wb.slots_w1_digest.get(sidx).map(|d| **d) != Some(signed_w1_digest) {
                        return Err(format!(
                            "SIGNING_DISPUTE_REJECTED: w1_encoded is not the commitment signed by NodeId {}",
                            wb.node_id
                        ));
                    }
                    if wb.slots_nonce_commitment.get(sidx) != nonce_commitments.get(&wb.node_id) {
                        return Err(format!(
                            "SIGNING_DISPUTE_REJECTED: nonce commitment for NodeId {} is not the one it signed",
                            wb.node_id
                        ));
                    }
                    if wb.slots_nonce_manifest_digest.get(sidx).map(|d| **d)
                        != Some(expected_manifest_digest)
                    {
                        return Err(format!(
                            "SIGNING_DISPUTE_REJECTED: offline nonce manifest for NodeId {} does not match quorum commitments",
                            wb.node_id
                        ));
                    }
                    let slot_wire = &wb.masked_z_shares[sidx];
                    for j in 0..L {
                        let p = slot_wire[j].try_to_poly()?;
                        z_sum[j] = z_sum[j].add(&p);
                    }
                    submitted_masked_z.insert(wb.node_id, slot_wire.clone());
                }
                // The reference protocol uses public-key agreement as a dispute
                // filter. It provides no evidence against an individual signer.
                let (rho, t1) = pk_decode(&pk_arr);
                let a_hat = expand_a(&rho);
                let tr = compute_tr(&pk_arr);
                let mu = compute_mu(&tr, tbs_der, b"");
                let c_tilde = compute_c_tilde(&mu, &w1_arr);
                let c_poly = sample_in_ball(&c_tilde);
                let az = mat_vec_mul(&a_hat, &z_sum);
                let t1_shifted: [Poly; K] = core::array::from_fn(|k| {
                    Poly(core::array::from_fn(|n| {
                        mod_q((t1[k].0[n] as i64) << MLDSA_D)
                    }))
                });
                let w_prime: [Poly; K] = core::array::from_fn(|k| {
                    let ct = poly_mul(&c_poly, &t1_shifted[k]);
                    az[k].sub(&ct)
                });
                let r1 = high_bits_vec(&w_prime);
                let expected_w1 = w1_decode(&w1_arr);
                let adjacent = high_bits_adjacent_count(&r1, &expected_w1);
                if adjacent >= HIGH_BITS_ADJACENT_MIN_COEFFS {
                    return Err(format!(
                        "SIGNING_DISPUTE_REJECTED: HighBits adjacent matches {}/1536 within honest envelope",
                        adjacent
                    ));
                }
                let c_tilde_arr: [u8; CTILDE_BYTES] = c_tilde;
                verified_open_dispute = Some(SigningDisputeSession {
                    bundle_id: *bundle_id,
                    slot_idx: *slot_idx,
                    epoch: state.epoch,
                    signer_set: signer_set.clone(),
                    opened_height: new_height,
                    deadline_height: new_height.saturating_add(SIGNING_DISPUTE_WINDOW_BLOCKS),
                    challenge_c_tilde: ByteArray::new(c_tilde_arr),
                    share_commitments: snap_share_comms,
                    nonce_commitments: nonce_commitments.clone(),
                    submitted_masked_z,
                    exonerated: BTreeSet::new(),
                    submitted_openings: BTreeMap::new(),
                    signer_accounts: snap_signer_accounts,
                    signer_auth_pks: snap_signer_auth_pks,
                });
            }
            SystemPrimitivePayload::RespondSigningDispute {
                key_slot,
                bundle_id,
                slot_idx,
                node_id,
                pairwise_opening,
                sign_dispute_proof,
            } => {
                let state = staged
                    .maps
                    .committee_epochs
                    .get(key_slot)
                    .ok_or("COMMITTEE_NOT_INITIALIZED: unknown key_slot")?;
                let dispute = state
                    .active_signing_disputes
                    .get(&(*bundle_id, *slot_idx))
                    .ok_or("NO_ACTIVE_SIGNING_DISPUTE")?;
                if new_height > dispute.deadline_height {
                    return Err("SIGNING_DISPUTE_DEADLINE_PASSED".into());
                }
                if !dispute.signer_set.contains(node_id) {
                    return Err("NOT_A_DISPUTE_SIGNER".into());
                }
                if dispute.exonerated.contains(node_id) {
                    return Err("ALREADY_EXONERATED".into());
                }
                // The account that held `node_id` when the dispute opened (the committee may
                // have rotated since).
                let expected_acct = dispute
                    .signer_account(*node_id, &state.members)
                    .ok_or("SIGNER_NOT_IN_COMMITTEE")?;
                if expected_acct != tx.sender {
                    return Err("SENDER_NOT_SIGNER_ACCOUNT".into());
                }
                let auth_pk = dispute
                    .signer_auth_pk(*node_id, staged.maps.l2_signers.get(&expected_acct))
                    .ok_or("UNKNOWN_L2_SIGNER")?;
                pairwise_opening.verify_signature(
                    *node_id,
                    *bundle_id,
                    *slot_idx,
                    &dispute.signer_set,
                    &auth_pk,
                )?;
                let mask_z = pairwise_opening.sum_mask_z()?;
                let wire_mz = dispute
                    .submitted_masked_z
                    .get(node_id)
                    .ok_or("MISSING_SUBMITTED_MASKED_Z")?;
                let mut masked_z = [Poly::ZERO; L];
                for j in 0..L {
                    masked_z[j] = wire_mz[j].try_to_poly()?;
                }
                let lambdas = lagrange_coefficients(&dispute.signer_set);
                let inv_lam = inv_mod_q(lambdas[node_id]);
                let v_pub: [Poly; L] =
                    core::array::from_fn(|j| masked_z[j].sub(&mask_z[j]).scale(inv_lam));
                let c_poly = sample_in_ball(&dispute.challenge_c_tilde);
                let share_com = dispute
                    .share_commitments
                    .get(node_id)
                    .ok_or("MISSING_SHARE_COMMITMENT")?;
                let nonce_com = dispute
                    .nonce_commitments
                    .get(node_id)
                    .ok_or("MISSING_NONCE_COMMITMENT")?;
                verify_sign_dispute_proof(
                    *key_slot,
                    dispute.epoch,
                    *bundle_id,
                    *node_id,
                    *slot_idx,
                    &c_poly,
                    &v_pub,
                    share_com,
                    nonce_com,
                    sign_dispute_proof,
                )?;
            }
            SystemPrimitivePayload::FinalizeSigningDispute {
                key_slot,
                bundle_id,
                slot_idx,
            } => {
                let state = staged
                    .maps
                    .committee_epochs
                    .get(key_slot)
                    .ok_or("COMMITTEE_NOT_INITIALIZED: unknown key_slot")?;
                let dispute = state
                    .active_signing_disputes
                    .get(&(*bundle_id, *slot_idx))
                    .ok_or("NO_ACTIVE_SIGNING_DISPUTE")?;
                // Responses are accepted up to and including `deadline_height`, so the
                // dispute can only be finalized strictly after it (or once all are exonerated).
                if new_height <= dispute.deadline_height
                    && dispute.exonerated.len() < dispute.signer_set.len()
                {
                    return Err("SIGNING_DISPUTE_STILL_OPEN".into());
                }
            }
            _ => return Err("invalid disputes action".into()),
        }
        Ok(Plan {
            verified_open_dispute,
            is_l1_equivocation,
            verified_fraud_proof_key,
        })
    }

    pub(super) fn settle_disputes(
        &self,
        ctx: &TxContext<'_>,
        tx: SignedPasskeyTx,
        staged: &mut ExecutionOverlay<'_>,
        tx_dirty: &mut DirtyStateTracker,
        plan: Plan,
    ) -> Result<(), String> {
        let BlockContext { stake_time, .. } = *ctx.block;

        let Plan {
            mut verified_open_dispute,
            is_l1_equivocation,
            verified_fraud_proof_key,
        } = plan;
        match tx.payload {
            SystemPrimitivePayload::SubmitSigningFraudProof {
                culprit_account, ..
            } => {
                let fkey = verified_fraud_proof_key
                    .expect("SubmitSigningFraudProof key derived in pre-validation pass");
                if staged.maps.processed_fraud_proofs.insert(fkey) {
                    tx_dirty.new_fraud_slashes.insert(fkey);
                }
                let l2 = !is_l1_equivocation;
                Self::slash_account_on_staged(
                    &mut staged.maps.rewards.header,
                    &mut staged.maps.stake,
                    stake_time,
                    l2,
                    &mut staged.maps.accounts,
                    &mut staged.maps.l2_signers,
                    self.insurance_pool_account,
                    culprit_account,
                    SLASH_BPS_SIGNING_FRAUD,
                    &mut staged.amounts.slashed_urta,
                    &mut staged.amounts.slash_burned_urta,
                )?;
                tx_dirty.accounts.insert(culprit_account);
                tx_dirty.accounts.insert(self.insurance_pool_account);
                if staged.maps.l2_signers.contains_key(&culprit_account) {
                    tx_dirty.l2_signers.insert(culprit_account);
                }
            }
            SystemPrimitivePayload::OpenSigningDispute {
                key_slot,
                bundle_id,
                slot_idx,
                ..
            } => {
                tx_dirty.committee_epochs.insert(key_slot);
                let state = staged.maps.committee_epochs.get_mut(&key_slot).unwrap();
                let session = verified_open_dispute
                    .take()
                    .expect("verified signing dispute session");
                state
                    .active_signing_disputes
                    .insert((bundle_id, slot_idx), session);
            }
            SystemPrimitivePayload::RespondSigningDispute {
                key_slot,
                bundle_id,
                slot_idx,
                node_id,
                pairwise_opening,
                ..
            } => {
                tx_dirty.committee_epochs.insert(key_slot);
                let state = staged.maps.committee_epochs.get_mut(&key_slot).unwrap();
                let dispute = state
                    .active_signing_disputes
                    .get_mut(&(bundle_id, slot_idx))
                    .unwrap();
                dispute.exonerated.insert(node_id);
                dispute.submitted_openings.insert(node_id, pairwise_opening);
            }
            SystemPrimitivePayload::FinalizeSigningDispute {
                key_slot,
                bundle_id,
                slot_idx,
            } => {
                tx_dirty.committee_epochs.insert(key_slot);
                // No cryptographic fraud slash is inferred from silence (`0%` principal loss),
                // but non-responding signers accrue missed-duty strikes suspending `SIGNER_POOL`
                // reward free-riding once `>= L2_MAX_CONSECUTIVE_MISSED_DUTIES`.
                let removed = staged
                    .maps
                    .committee_epochs
                    .get_mut(&key_slot)
                    .unwrap()
                    .active_signing_disputes
                    .remove(&(bundle_id, slot_idx));
                if let Some(dispute) = removed {
                    let bond_cap = Self::min_l2_signer_bond_for_records(staged.records)
                        .saturating_mul(MAX_L2_REWARD_BOND_MULTIPLIER);
                    for (nid, member_acct) in dispute.signer_accounts {
                        let answered = dispute.exonerated.contains(&nid);
                        let Some(cur_missed) = staged
                            .maps
                            .accounts
                            .get(&member_acct)
                            .map(AccountState::l2_missed_duties)
                        else {
                            continue;
                        };
                        let next_missed = if answered {
                            0
                        } else {
                            cur_missed.saturating_add(1)
                        };
                        if next_missed == cur_missed {
                            continue;
                        }
                        let units = crate::stake::active_committee_workload_units(
                            member_acct,
                            &staged.maps.committee_epochs,
                            &staged.maps.l2_signers,
                            next_missed,
                        );
                        if let Some(acct) = staged.maps.accounts.get_mut(&member_acct) {
                            acct.set_l2_workload_on_staged(
                                &staged.maps.rewards.header,
                                units,
                                bond_cap,
                            )?;
                            acct.ensure_stake(&staged.maps.rewards.header)
                                .l2_missed_duties = next_missed;
                            tx_dirty.accounts.insert(member_acct);
                        }
                    }
                }
            }
            _ => return Err("invalid disputes action".into()),
        }
        Ok(())
    }
}
