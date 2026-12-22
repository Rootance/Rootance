use super::*;

impl WorkerNetwork {
    #[allow(clippy::type_complexity)]
    fn confirm_beacon_committee_and_batch<E: Context>(
        &self,
        v: &IsolatedSignerVault<E>,
        params: &rta_core::beacon_pke::BeaconBatchParams,
        expected_active: Option<u64>,
        require_exact_active: bool,
    ) -> Result<
        (
            VerifiedHead,
            BTreeMap<u32, ByteBuf>,
            BTreeMap<u32, [u8; rta_core::ring::PK_BYTES]>,
        ),
        String,
    > {
        params.validate()?;
        let action = action_digest(
            "ConfirmBeaconBatch",
            v.data.node_id,
            &hash(
                "BeaconBatchCeremony",
                &(params.batch_id, params.epoch, &expected_active),
            )?,
        )?;
        let (head, proofs) = self.fresh(v, 0, action)?;
        let DecodedStateEntry::Global(g) = head.lookup(&proofs, global_state_key())? else {
            return Err("missing authenticated beacon head".into());
        };
        if g.height != head.checkpoint().0
            || (require_exact_active && g.active_beacon_batch_id != expected_active)
            || g.active_beacon_batch_id
                .is_some_and(|aid| params.batch_id <= aid)
        {
            return Err("beacon batch is not current at finalized head".into());
        }
        let DecodedStateEntry::CommitteeEpoch(state) =
            head.lookup(&proofs, comm_state_key(Slot::VetKd))?
        else {
            return Err("missing authenticated vetKD committee for beacon batch".into());
        };
        if state.epoch != v.data.epoch
            || params.epoch != state.epoch
            || !params.members.iter().eq(state.members.keys())
            || (params.threshold as usize) != state.threshold.max(2)
        {
            return Err("beacon batch epoch or threshold mismatches finalized committee".into());
        }
        let local_auth_pk =
            *MlDsa65PrivateKey::from_seed_bytes(*v.data.auth_sk_seed).raw_pk_bytes();
        let mut verified_recipients = BTreeMap::new();
        let mut verified_auth_pks = BTreeMap::new();
        for &id in &params.members {
            let who = state
                .members
                .get(&id)
                .ok_or("beacon batch member not in finalized vetKD committee")?;
            let DecodedStateEntry::L2Signer(mut reg) =
                head.lookup(&proofs, signer_state_key(who))?
            else {
                return Err("missing finalized L2Signer proof for beacon batch member".into());
            };
            if let Some(ek) = state.transport_keys.get(&id) {
                reg.kem_ek = ek.clone();
            }
            if !reg.active {
                return Err("inactive L2Signer in beacon batch roster".into());
            }
            if id == v.data.node_id
                && (*reg.auth_pk != local_auth_pk || reg.kem_ek != v.data.kem_ek)
            {
                return Err("local worker identity mismatches finalized committee state".into());
            }
            verified_recipients.insert(id, reg.kem_ek);
            verified_auth_pks.insert(id, *reg.auth_pk);
        }
        head.still_fresh()?;
        Ok((head, verified_recipients, verified_auth_pks))
    }

    pub(super) async fn dispatch<E: Context>(
        &self,
        v: &mut IsolatedSignerVault<E>,
        live: &mut Session,
        staged: &mut Session,
        pass: &[u8],
        job: Job,
    ) -> Result<Reply, String> {
        let chain_id = self.genesis.chain_id.clone();
        match job {
            Job::ProveRetainedDelivery {
                delivery_anchor,
                share_input,
                delta_z_packed,
            } => {
                self.prove_retained(v, delivery_anchor, Some((share_input, delta_z_packed)))
                    .await
            }
            Job::ProveRetainedDeliveryAuto { delivery_anchor } => {
                self.prove_retained(v, delivery_anchor, None).await
            }
            Job::BeaconIdentity => {
                let (auth_pk, kem_ek) = crate::signer_beacon::identity(&v.data)?;
                return Ok(Reply::BeaconIdentity {
                    epoch: v.data.epoch,
                    auth_pk,
                    kem_ek,
                });
            }
            Job::BeaconDeal { params, recipients } => {
                self.beacon_member(v)?;
                let (_initial_head, verified_recipients, verified_auth_pks) =
                    self.confirm_beacon_committee_and_batch(v, &params, None, false)?;
                if !recipients.is_empty() && recipients != verified_recipients {
                    return Err("unauthenticated beacon recipient keys".into());
                }
                let (pk_contributions, dealer_proof, dealer_signature, sealed) =
                    crate::signer_beacon::deal(&chain_id, &v.data, &params, &verified_recipients)?;
                // `P1-2`: Generating `BeaconShortnessAir` STARK chunks across a 64-round batch can
                // exceed the 8-second head challenge window on low-thread workers. Re-authenticate
                // a fresh finalized committee/batch head AFTER proving and verify that neither the
                // epoch/roster nor recipient keys changed before releasing the dealt output.
                let (fresh_head, fresh_recipients, fresh_auth_pks) =
                    self.confirm_beacon_committee_and_batch(v, &params, None, false)?;
                if fresh_recipients != verified_recipients || fresh_auth_pks != verified_auth_pks {
                    return Err("beacon committee changed during dealing".into());
                }
                fresh_head.still_fresh()?;
                return Ok(Reply::BeaconDealt {
                    pk_contributions,
                    sealed,
                    dealer_proof,
                    dealer_signature,
                });
            }
            Job::BeaconAcceptBegin {
                params,
                active_batch_id,
            } => {
                let _dir = self.beacon_member(v)?;
                let (_, _, verified_auth_pks) =
                    self.confirm_beacon_committee_and_batch(v, &params, active_batch_id, true)?;
                live.staged_beacon_accept = Some(StagedBeaconAcceptState::Collecting(
                    crate::signer_beacon::StagedBeaconAccept::begin(
                        &chain_id,
                        v.data.epoch,
                        params,
                        active_batch_id,
                        verified_auth_pks,
                    )?,
                ));
                return Ok(Reply::BeaconAcceptAck {
                    accepted_dealers: 0,
                });
            }
            Job::BeaconAcceptDealer {
                batch_id,
                dealer,
                sealed_share,
                pk_contributions,
                dealer_proof,
                dealer_signature,
            } => {
                let _dir = self.beacon_member(v)?;
                let Some(StagedBeaconAcceptState::Collecting(ref mut staged_accept)) =
                    live.staged_beacon_accept
                else {
                    return Err("no active BeaconAcceptBegin stream".into());
                };
                match staged_accept.accept_dealer(
                    &chain_id,
                    &v.data,
                    batch_id,
                    dealer,
                    &sealed_share,
                    pk_contributions,
                    &dealer_proof,
                    &dealer_signature,
                ) {
                    Ok(accepted_dealers) => {
                        return Ok(Reply::BeaconAcceptAck { accepted_dealers });
                    }
                    Err(e) => {
                        live.staged_beacon_accept = None;
                        return Err(e);
                    }
                }
            }
            Job::BeaconAcceptFinish {
                batch_id,
                finish_params,
                active_batch_id,
            } => {
                let dir = self.beacon_member(v)?;
                return finish_beacon_accept(
                    &mut live.staged_beacon_accept,
                    &chain_id,
                    &v.data,
                    dir,
                    batch_id,
                    finish_params,
                    active_batch_id,
                    |params, active| {
                        let (head, _, keys) =
                            self.confirm_beacon_committee_and_batch(v, params, active, true)?;
                        head.still_fresh()?;
                        Ok(keys)
                    },
                );
            }
            Job::BeaconBind {
                params,
                beacon_manifest,
                acceptance_receipts,
            } => {
                let dir = self.beacon_member(v)?;
                let (head, _, keys) =
                    self.confirm_beacon_committee_and_batch(v, &params, None, false)?;
                let (checks, check_signature) = crate::signer_beacon::bind_member(
                    &chain_id,
                    &v.data,
                    dir,
                    &params,
                    &beacon_manifest,
                    &acceptance_receipts,
                    &keys,
                )?;
                head.still_fresh()?;
                return Ok(Reply::BeaconBound {
                    checks,
                    check_signature,
                });
            }
            Job::BeaconSign {
                params,
                member_images,
                beacon_manifest,
                acceptance_receipts,
            } => {
                let dir = self.beacon_member(v)?;
                let (head, _, keys) =
                    self.confirm_beacon_committee_and_batch(v, &params, None, false)?;
                let signature = crate::signer_beacon::sign(
                    &chain_id,
                    &v.data,
                    dir,
                    &params,
                    &member_images,
                    &beacon_manifest,
                    &acceptance_receipts,
                    &keys,
                )?;
                head.still_fresh()?;
                return Ok(Reply::BeaconSigned {
                    batch_signature: signature,
                });
            }
            Job::BeaconReveal {
                batch_id,
                round,
                frozen_root,
            } => {
                let dir = self.beacon_member(v)?;
                let request = hash("BeaconReveal", &(batch_id, round, frozen_root))?;
                let action = action_digest("BeaconReveal", v.data.node_id, &request)?;
                let (head, proofs) = self.fresh(v, 0, action)?;
                let DecodedStateEntry::Global(g) = head.lookup(&proofs, global_state_key())? else {
                    return Err("missing beacon freeze proof".into());
                };
                g.require_frozen_beacon(head.checkpoint().0, batch_id, round, frozen_root)?;
                let key = rta_core::state_delta::beacon_batch_state_key(batch_id);
                let DecodedStateEntry::BeaconEntry(
                    rta_core::state_delta::BeaconNamespaceEntry::EphemeralBatch { batch },
                ) = head.lookup(&proofs, key)?
                else {
                    return Err("missing beacon batch proof".into());
                };
                if batch.manifest.epoch != v.data.epoch
                    || batch.manifest.batch_id != batch_id
                    || !batch.manifest.contains_round(round)
                {
                    return Err("wrong finalized beacon batch".into());
                }
                let root = batch
                    .manifest
                    .member_share_roots
                    .get(&v.data.node_id)
                    .ok_or("holder absent from finalized beacon batch")?;
                head.still_fresh()?;
                let share =
                    crate::signer_beacon::reveal(&chain_id, &v.data, dir, batch_id, round, root)?;
                head.still_fresh()?;
                return Ok(Reply::BeaconRevealed { share });
            }
            Job::Refill {
                capacity,
                finish,
                master_key_id,
                participants,
            } => {
                if capacity == 0 {
                    live.pool = None;
                    return Ok(Reply::Discarded);
                }
                if live.pool.as_ref().is_some_and(|p| {
                    p.capacity != capacity
                        || p.master_key_id != master_key_id
                        || (!participants.is_empty() && p.participants != participants)
                }) {
                    return Err("different refill in progress".into());
                }
                if finish {
                    let p = live
                        .pool
                        .take()
                        .filter(|p| p.ready())
                        .ok_or("refill not ready")?;
                    let (payload, is_beacon_system_op) = self.finish_pool_raw(v, pass, p).await?;
                    return Ok(Reply::Refilled {
                        payload: ByteBuf::from(payload),
                        is_beacon_system_op,
                    });
                }
                if live.pool.is_none() {
                    live.pool = Some(
                        self.start_pool_for_target_with_participants(
                            v,
                            pass,
                            master_key_id,
                            capacity,
                            participants,
                            true,
                        )
                        .await?,
                    );
                }
                return Ok(Reply::Refilling {
                    pool_ready: live.pool.as_ref().is_some_and(|p| p.ready()),
                });
            }
            Job::WitnessBegin {
                call_id,
                decision,
                total_shares,
                session_digest,
            } => {
                if v.data.key_slot != Slot::VetKd
                    || call_id == 0
                    || !(2..=rta_core::pq_vetkd::MAX_VETKD_THRESHOLD as u32).contains(&total_shares)
                {
                    return Err("invalid WitnessBegin parameters".into());
                }
                live.staged_witness = Some((
                    call_id,
                    decision,
                    total_shares,
                    session_digest,
                    Vec::with_capacity(total_shares as usize),
                ));
                return Ok(Reply::WitnessAck { accepted: 0 });
            }
            Job::WitnessPart {
                call_id,
                decision,
                index,
                share,
            } => {
                let Some((cid, dec, total, _, ref mut collected)) = live.staged_witness else {
                    return Err("no active WitnessBegin stream".into());
                };
                if cid != call_id
                    || dec != decision
                    || index != collected.len() as u32
                    || index >= total
                {
                    live.staged_witness = None;
                    return Err("out-of-order or mismatched WitnessPart".into());
                }
                collected.push(share);
                return Ok(Reply::WitnessAck {
                    accepted: collected.len() as u32,
                });
            }
            Job::WitnessFinish {
                call_id,
                decision,
                session_digest,
            } => {
                let Some((cid, dec, total, exp_digest, collected)) = live.staged_witness.take()
                else {
                    return Err("no active WitnessBegin stream".into());
                };
                if cid != call_id
                    || dec != decision
                    || exp_digest != session_digest
                    || collected.len() != total as usize
                    || witness_session_digest(call_id, decision, &collected)? != session_digest
                {
                    return Err("WitnessFinish digest or share count mismatch".into());
                }
                return self
                    .run(
                        v,
                        live,
                        Job::Witness {
                            call_id,
                            decision,
                            shares: collected,
                        },
                    )
                    .await;
            }
            Job::StageRotation {
                rotation,
                encrypted,
            } => {
                if v.pending_rotation()?.is_some() {
                    return Err("invalid or pending rotation".into());
                }
                let mut incoming = v.decode_transition(&encrypted, pass)?;
                if incoming.auth_sk_seed != v.data.auth_sk_seed
                    || incoming.key_slot != v.data.key_slot
                    || Some(incoming.epoch) != v.data.epoch.checked_add(1)
                {
                    return Err("foreign rotation envelope".into());
                }
                let ek = incoming
                    .kem_ek
                    .as_slice()
                    .try_into()
                    .map_err(|_| "wrong EK length")?;
                let dk = Zeroizing::new(
                    incoming
                        .kem_dk
                        .as_slice()
                        .try_into()
                        .map_err(|_| "wrong DK length")?,
                );
                let prior_epoch = v.data.epoch;
                let joining = v.data.offline.is_none();
                if joining {
                    let transfer = incoming
                        .offline
                        .take()
                        .ok_or("missing sealed committee transcript")?;
                    if incoming.key_slot != Slot::VetKd {
                        transfer.signing_transcript(incoming.key_slot, incoming.epoch)?;
                    }
                    v.data.offline = Some(transfer);
                }
                let result = self
                    .rotate_epoch(
                        v,
                        rotation,
                        std::mem::take(&mut incoming.share_coeffs),
                        incoming.vetkd_mp12_payload.take(),
                        *incoming.share_salt,
                        incoming
                            .pairwise_seeds
                            .iter()
                            .map(|(&i, s)| (i, **s))
                            .collect(),
                        ek,
                        dk,
                        pass,
                    )
                    .await;
                if v.data.epoch != prior_epoch {
                    live.clear_active_sessions();
                    *staged = Session::default();
                } else if joining {
                    v.data.offline = None;
                }
                result?;
                *staged = Session::default();
                self.run(v, live, Job::Status).await
            }
            Job::Sweep if v.staged.is_none() => {
                self.reconcile_pool(v, pass).await?;
                // `P1-6` & `P2-6`: Clear active sessions whenever `erase_superseded` ACTUALLY
                // committed (even if post-commit `flush_pending_dispute_unlinks` returned an error —
                // the pending unlinks remain durably persisted in `vault_meta` for automatic retry).
                let before_custody = (
                    v.data.epoch,
                    v.data.offline.is_some(),
                    v.data.kem_dk.is_empty(),
                    v.data.vetkd_mp12_payload.is_some(),
                    v.imported_mode().then(|| v.installed_master_ids()),
                );
                let res = self.retire_superseded(v, pass).await;
                let after_custody = (
                    v.data.epoch,
                    v.data.offline.is_some(),
                    v.data.kem_dk.is_empty(),
                    v.data.vetkd_mp12_payload.is_some(),
                    v.imported_mode().then(|| v.installed_master_ids()),
                );
                if before_custody.4.as_ref().is_some_and(Result::is_err)
                    || before_custody != after_custody
                    || matches!(res, Ok(ReconcileOutcome::Updated))
                {
                    live.clear_active_sessions();
                }
                let _ = res?;
                self.run(v, live, Job::Sweep).await
            }
            Job::ReconcileRotation => {
                // `P1-5`, `P2-1`, & `P2-6`: Snapshot live custody BEFORE reconciliation so even if
                // post-commit `flush_pending_dispute_unlinks` fails, `live.clear_active_sessions()`
                // still invalidates stale `SampleG`/pool sessions immediately while pending unlinks
                // remain durably persisted in `vault_meta`.
                let before_custody = (
                    v.data.epoch,
                    v.data.offline.is_some(),
                    v.data.kem_dk.is_empty(),
                    v.data.vetkd_mp12_payload.is_some(),
                    v.imported_mode().then(|| v.installed_master_ids()),
                );
                let res = self.reconcile_rotation_with_summary(v, pass).await;
                let after_custody = (
                    v.data.epoch,
                    v.data.offline.is_some(),
                    v.data.kem_dk.is_empty(),
                    v.data.vetkd_mp12_payload.is_some(),
                    v.imported_mode().then(|| v.installed_master_ids()),
                );
                if before_custody.4.as_ref().is_some_and(Result::is_err)
                    || before_custody != after_custody
                    || matches!(
                        res,
                        Ok(lifecycle::ScopedLifecycleSummary {
                            outcome: ReconcileOutcome::Updated,
                            ..
                        })
                    )
                {
                    live.clear_active_sessions();
                }
                let summary = res?;
                match summary.outcome {
                    ReconcileOutcome::DeferredForBeacon => {
                        return Err("OUTGOING_BEACON_ROUND_IN_FLIGHT".into());
                    }
                    ReconcileOutcome::Updated | ReconcileOutcome::Unchanged => {}
                }
                self.reconcile_pool(v, pass).await?;
                if v.pending_rotation()?.is_none() {
                    *staged = Session::default();
                }
                if v.imported_mode() && !v.data.kem_dk.is_empty() {
                    let missing = match summary.ready_check {
                        Some(precomputed) => precomputed?,
                        None => self.confirm_scoped_ready(v)?,
                    };
                    if let Some(missing_masters) = missing {
                        return Ok(Reply::ScopedMaintenance {
                            node: v.data.node_id,
                            epoch: v.data.epoch,
                            missing_masters,
                        });
                    }
                }
                self.run(v, live, Job::Status).await
            }
            Job::Candidate { rotation, request } => {
                if v.pending_rotation()? != Some(rotation) {
                    return Err("wrong staged rotation".into());
                }
                let job = decode_worker_job(&request)?;
                v.swap_staged()?;
                let result = Box::pin(self.run(v, staged, job)).await;
                staged.reap(v);
                v.swap_staged()?;
                result
            }
            Job::WithProofBundle {
                proof_bundle,
                request,
            } => {
                if proof_bundle.len() > MAX_BUNDLE {
                    return Err("oversized driver proof bundle".into());
                }
                let inner = decode_worker_job(&request)?;
                if matches!(inner, Job::WithProofBundle { .. }) {
                    return Err("nested WithProofBundle forbidden".into());
                }
                *self.hint_bundle.lock().unwrap() = Some(proof_bundle);
                let result = Box::pin(self.dispatch(v, live, staged, pass, inner)).await;
                *self.hint_bundle.lock().unwrap() = None;
                result
            }
            other => self.run(v, live, other).await,
        }
    }
}
