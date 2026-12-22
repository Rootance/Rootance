use super::*;

impl WorkerNetwork {
    pub(super) async fn run<E: Context>(
        &self,
        v: &mut IsolatedSignerVault<E>,
        live: &mut Session,
        job: Job,
    ) -> Result<Reply, String> {
        let node = v.data.node_id;
        live.reap(v);
        match job {
            Job::PrepareSampleG {
                signers,
                seq,
                batch,
            } => return self.prepare_sample_g(v, live, signers, seq, batch),
            Job::VetKdSampleGStep {
                call_id,
                decision,
                incoming,
            } => {
                let key = (call_id, decision);
                let Some((last, deadline, mpk_digest, st)) = live.vetkd_sample_g.get_mut(&key)
                else {
                    return Err("no active VetKdSampleGBegin session for order".into());
                };
                if v.data.epoch != st.epoch
                    || v.data.key_slot != Slot::VetKd
                    || v.verified_checkpoint()?
                        .is_none_or(|(h, _, _, _)| h > *deadline)
                {
                    live.cancel_vetkd(key);
                    return Err("expired SampleG session".into());
                }
                // `reap` drops idle sessions only; an advancing relay stays live.
                *last = std::time::Instant::now();
                let session_id = st.session_id;
                let slot_id = st.slot_id;
                return match st.step(incoming) {
                    Ok(ObliviousSampleGStepOut::NextRound(msg)) => Ok(Reply::VetKdSampleGRound {
                        node,
                        mpk_digest: *mpk_digest,
                        epoch: v.data.epoch,
                        session_id,
                        slot_id,
                        msg,
                    }),
                    Ok(ObliviousSampleGStepOut::Done {
                        delta_z_packed,
                        delta_z_digest,
                        final_transcript_digest,
                    }) => {
                        live.vetkd_sample_g.remove(&key);
                        if live.vetkd_ready_slots.len() >= 16 {
                            if let Some(oldest) = live.vetkd_ready_slots.keys().next().copied() {
                                live.vetkd_ready_slots.remove(&oldest);
                            }
                        }
                        live.vetkd_ready_slots
                            .insert(key, (delta_z_digest, final_transcript_digest));
                        Ok(Reply::VetKdSampleGDone {
                            node,
                            delta_z_packed: ByteBuf::from(delta_z_packed),
                            delta_z_digest: Id::new(delta_z_digest),
                            final_transcript_digest: Id::new(final_transcript_digest),
                        })
                    }
                    Err(e) => {
                        live.vetkd_sample_g.remove(&key);
                        Err(e)
                    }
                };
            }
            Job::CancelVetKd { call_id, decision } => {
                live.cancel_vetkd((call_id, decision));
                return Ok(Reply::Discarded);
            }
            Job::CloseVetKd { call_id, decision } if v.data.key_slot == Slot::VetKd => {
                let reply = self.close_vote(v, live, call_id, decision).await?;
                live.cancel_vetkd((call_id, decision));
                return Ok(reply);
            }
            Job::Prepare {
                manifest,
                batch,
                participants,
            } => return self.prepare(v, live, &manifest, batch, &participants).await,
            Job::Signing {
                call_id,
                decision,
                evidence,
                step,
            } => {
                return self
                    .signing(v, live, call_id, decision, &evidence, step)
                    .await
            }
            Job::Discard => {
                live.clear_active_sessions();
                return Ok(Reply::Discarded);
            }
            _ => {}
        }
        let (call_id, decision, stage) = match &job {
            Job::Status | Job::Sweep => {
                if matches!(job, Job::Sweep) {
                    v.flush_pending_dispute_unlinks().await?;
                    let previous = v.verified_checkpoint()?.map(|c| c.3);
                    let erased_vault = v.data.offline.is_none()
                        && v.data.vetkd_mp12_payload.is_none()
                        && v.data.kem_dk.is_empty();
                    let bound_previous = previous
                        .filter(|s| *s != IsolatedSignerVault::<E>::UNBOUND_VAULT_SCOPE);
                    // A spare holder may never have signed an order. Its
                    // pinned issuer (or first imported master) identifies the initial sweep challenge.
                    let challenge_binding = if let Some(b) = bound_previous
                        .or_else(|| v.data.offline.as_ref().map(|k| *k.key_id))
                        .or_else(|| v.imported_mode().then(|| v.first_imported_master_id()).flatten())
                    {
                        Some(b)
                    } else if previous.is_some() {
                        let auth = MlDsa65PrivateKey::from_seed_bytes(*v.data.auth_sk_seed);
                        Some(hash(
                            "VaultScope",
                            &(
                                21u8,
                                &self.genesis.chain_id,
                                v.data.key_slot.tag_byte(),
                                node,
                                ByteArray::new(*auth.raw_pk_bytes()),
                            ),
                        )?)
                    } else {
                        None
                    };
                    if let Some(binding) = challenge_binding {
                        // Fixture holders may have no offline transcript. Bind
                        // them to this chain via the verified local identity below.
                        if v.data
                            .offline
                            .as_ref()
                            .is_some_and(|key| key.chain != self.genesis.chain_id)
                        {
                            return Err("wrong chain".into());
                        }
                        let (head, proofs) =
                            self.fresh(v, 0, action_digest("Sweep", node, &binding)?)?;
                        let (height, digest) = head.checkpoint();
                        let DecodedStateEntry::Global(g) =
                            head.lookup(&proofs, global_state_key())?
                        else {
                            return Err("missing accounting".into());
                        };
                        g.threshold_accounting
                            .validate(self.genesis.vetkd_mpk.master_key_id()?)?;
                        if !g.threshold_accounting.signed_genesis || g.height != height {
                            return Err("invalid sweep checkpoint".into());
                        }
                        let scoped_sweep = v.imported_mode();
                        let scope = if erased_vault {
                            // Departed/erased vaults are no longer in `state.members`; advance
                            // their rollback floor & expire retained disputes under their stored
                            // scope (either canonical 6-tuple or `UNBOUND_VAULT_SCOPE`).
                            previous.unwrap_or(IsolatedSignerVault::<E>::UNBOUND_VAULT_SCOPE)
                        } else if scoped_sweep && bound_previous.is_some() {
                            binding
                        } else if scoped_sweep {
                            let DecodedStateEntry::CommitteeEpoch(state) =
                                head.lookup(&proofs, comm_state_key(Slot::VetKd))?
                            else {
                                return Err("missing sweep committee".into());
                            };
                            let who = state.members.get(&node).ok_or("missing sweep member")?;
                            let DecodedStateEntry::L2Signer(mut m) =
                                head.lookup(&proofs, signer_state_key(who))?
                            else {
                                return Err("missing signer".into());
                            };
                            if let Some(ek) = state.transport_keys.get(&node) {
                                m.kem_ek = ek.clone();
                            }
                            let target_state =
                                if Id::new(binding) == g.threshold_accounting.master.master_key_id {
                                    state
                                } else {
                                    let DecodedStateEntry::VetKdMaster(master_rec) =
                                        head.lookup(&proofs, vetkd_master_state_key(&binding))?
                                    else {
                                        return Err("missing authenticated imported master".into());
                                    };
                                    master_rec.order_committee(&state)?
                                };
                            v.local_identity(
                                &self.genesis.chain_id,
                                Id::new(binding),
                                &target_state,
                                &m,
                            )?
                            .0
                        } else if bound_previous.is_none() || v.data.offline.is_none() {
                            let slot = v.data.key_slot;
                            let DecodedStateEntry::CommitteeEpoch(state) =
                                head.lookup(&proofs, comm_state_key(slot))?
                            else {
                                return Err("missing sweep committee".into());
                            };
                            let who = state.members.get(&node).ok_or("missing sweep member")?;
                            let DecodedStateEntry::L2Signer(mut m) =
                                head.lookup(&proofs, signer_state_key(who))?
                            else {
                                return Err("missing signer".into());
                            };
                            if let Some(ek) = state.transport_keys.get(&node) {
                                m.kem_ek = ek.clone();
                            }
                            let key = if slot == Slot::VetKd {
                                g.threshold_accounting.master.master_key_id
                            } else {
                                Id::new(hash("IssuerKey", &state.public_key_bytes)?)
                            };
                            let checked =
                                v.local_identity(&self.genesis.chain_id, key, &state, &m)?.0;
                            if bound_previous.is_some_and(|s| s != checked) {
                                return Err("wrong sweep scope".into());
                            }
                            checked
                        } else {
                            binding
                        };
                        head.still_fresh()?;
                        v.checkpoint_accounting(height, digest, &g.threshold_accounting, scope)
                            .await?;
                        if scoped_sweep {
                            let dir_key = vetkd_directory_state_key();
                            if proofs.contains_key(&dir_key) {
                                if let Some(entry) = head.lookup_optional(&proofs, dir_key)? {
                                    let DecodedStateEntry::VetKdDirectory(dir) = entry else {
                                        return Err("invalid vetKD directory proof".into());
                                    };
                                    for entry in &dir.entries {
                                        if !matches!(
                                            entry.status,
                                            rta_core::pq_vetkd::lifecycle::MasterLifecycleStatus::Retired { .. }
                                        ) && v.has_imported_master(&entry.master_key_id)?
                                        {
                                            let DecodedStateEntry::VetKdMaster(rec) = head.lookup(
                                                &proofs,
                                                vetkd_master_state_key(&entry.master_key_id),
                                            )?
                                            else {
                                                return Err("missing imported master proof".into());
                                            };
                                            if rec.activated_epoch == v.data.epoch {
                                                if let Some(exp) = rec.anchor_commitments.get(&node)
                                                {
                                                    v.accept_staged_master_pool(
                                                        v.data.epoch,
                                                        &entry.master_key_id,
                                                        exp,
                                                    )
                                                    .await?;
                                                }
                                            }
                                            let slots_used = rec
                                                .epoch_slots_used
                                                .get(&v.data.epoch)
                                                .copied()
                                                .unwrap_or(0);
                                            v.checkpoint_master(
                                                height,
                                                digest,
                                                rec.budget.used,
                                                slots_used,
                                                scope,
                                                entry.master_key_id,
                                            )
                                            .await?;
                                        }
                                    }
                                }
                            }
                        }
                        if let Some(local) = &v.data.offline {
                            let issuer = (v.data.key_slot.tag_byte(), local.key_id, v.data.epoch);
                            if let Some(ranges) = g.threshold_accounting.spent_bundles.get(&issuer)
                            {
                                v.sweep_spent_stock(ranges).await?;
                            }
                        }
                    }
                }
                return Ok(Reply::Status {
                    node,
                    height: v.verified_checkpoint()?.map_or(0, |c| c.0),
                    consumed: v.consumed_vetkd_count() as u64,
                });
            }
            Job::ApproveTest { .. } | Job::ApproveDerivation { .. } => {
                return self.approve(v, &job).await
            }
            Job::VetKdSampleGBegin { call_id, decision }
            | Job::RunVetKdSampleG {
                call_id, decision, ..
            } => (*call_id, *decision, "VetKdSampleGBegin"),
            Job::Derive {
                call_id, decision, ..
            } => (*call_id, *decision, "DeriveAndWitness"),
            Job::ProveDisputedDerivation {
                call_id, decision, ..
            } => (*call_id, *decision, "ProveDisputedDerivation"),
            Job::Witness {
                call_id,
                decision,
                shares,
            } if (2..=rta_core::pq_vetkd::MAX_VETKD_THRESHOLD).contains(&shares.len()) => {
                (*call_id, *decision, "DeriveAndWitness")
            }
            _ => return Err("invalid job".into()),
        };
        if v.data.key_slot != Slot::VetKd || call_id == 0 {
            return Err("wrong holder or order".into());
        }
        let cached = if matches!(job, Job::Witness { .. }) {
            let checkpoint = v.verified_checkpoint()?;
            live.vetkd_witness
                .take()
                .filter(|(id, digest, auth)| {
                    (*id, *digest) == (call_id, decision)
                        && auth.call().is_ok_and(|c| c.app_derivation(&self.genesis.chain_id).is_ok_and(|a| a.is_none()))
                        && checkpoint
                            .is_some_and(|(h, d, _, _)| h == auth.height && d == auth.head())
                })
                .map(|(_, _, auth)| auth)
        } else {
            None
        };
        let action = action_digest(stage, node, &decision)?;
        let cp_at_fetch = v.verified_checkpoint()?.map(|c| (c.0, c.1));
        let auth_fetched_at = std::time::Instant::now();
        let auth = match cached {
            Some(auth) => auth,
            None if matches!(job, Job::Witness { .. }) => {
                let (head, proofs) = self.fresh(v, call_id, action)?;
                head.verify_order(
                    action,
                    call_id,
                    &self.genesis.ica_transcript.pk_bytes,
                    &[],
                    &proofs,
                    *decision,
                    false,
                    None,
                    crate::authorization::VetKdAuthStage::PostWalSettlementWitness,
                )?
            }
            None => self.authorize_vetkd(v, call_id, decision, action)?,
        };
        let base_mpk = auth
            .registered_mpk
            .as_ref()
            .unwrap_or(&self.genesis.vetkd_mpk)
            .clone();
        let master = base_mpk.for_epoch(&auth.state)?;
        match job {
            Job::RunVetKdSampleG { prepared, .. } => {
                if live.vetkd_sample_g.len() >= MAX_CONCURRENT_SAMPLE_G_SESSIONS {
                    return Err("WORKER_VETKD_BUSY".into());
                }
                let prepared = match prepared {
                    Some(digest) => Some(sample_g::Preparation::take_matching(
                        &mut live.preparations,
                        digest,
                        v.data.epoch,
                    )?),
                    None => None,
                };
                let (mut mesh, session) = self.sample_g_mesh(v, &auth, decision)?;
                let (state, _, _, msg) = v
                    .vetkd_sample_g_begin(&auth, &master, true, prepared)
                    .await?;
                let (delta, binding) = sample_g::run(&mut mesh, session, state, msg)?;
                let action = action_digest("DeriveAndWitness", node, &decision)?;
                let can_reuse_auth = auth
                    .call()
                    .is_ok_and(|c| c.app_derivation(&self.genesis.chain_id).is_ok_and(|a| a.is_none()))
                    && reuse_signing_head(
                        auth_fetched_at.elapsed(),
                        cp_at_fetch,
                        v.verified_checkpoint()?.map(|c| (c.0, c.1)),
                        (auth.height, auth.head()),
                        auth.call().is_ok(),
                    );
                let fresh = if can_reuse_auth {
                    auth.rebind_action(action)?
                } else {
                    self.authorize_vetkd(v, call_id, decision, action)?
                };
                let fresh_master = fresh
                    .registered_mpk
                    .as_ref()
                    .unwrap_or(&self.genesis.vetkd_mpk)
                    .for_epoch(&fresh.state)?;
                let contribution = v
                    .derive_once(&fresh, &fresh_master, &delta, Some(binding))
                    .await?;
                live.vetkd_witness = Some((call_id, decision, fresh));
                Ok(Reply::Share { contribution })
            }
            Job::VetKdSampleGBegin { .. } => {
                // `V10`: Enforce bounded concurrent SampleG session limit BEFORE writing the WAL tombstone!
                let key = (call_id, decision);
                if live.vetkd_sample_g.contains_key(&key) {
                    return Err("VETKD_SAMPLEG_SESSION_ALREADY_ACTIVE".into());
                }
                if live.vetkd_sample_g.len() >= MAX_CONCURRENT_SAMPLE_G_SESSIONS {
                    return Err(
                        "WORKER_VETKD_BUSY: concurrent SampleG session limit reached".into(),
                    );
                }
                let (state, session_id, slot_id, msg) =
                    v.vetkd_sample_g_begin(&auth, &master, false, None).await?;
                let e = auth.call()?.execution().ok_or("missing execution")?;
                let deadline = e
                    .attempt_deadline
                    .min(e.context.expires_at_height)
                    .min(e.valid_through);
                live.vetkd_sample_g.insert(
                    key,
                    (
                        std::time::Instant::now(),
                        deadline,
                        master.mpk_digest,
                        state,
                    ),
                );
                live.vetkd_ready_slots.remove(&key);
                Ok(Reply::VetKdSampleGRound {
                    node,
                    mpk_digest: master.mpk_digest,
                    epoch: v.data.epoch,
                    session_id,
                    slot_id,
                    msg,
                })
            }
            Job::Derive { delta_z_packed, .. } => {
                let ready_binding = live.vetkd_ready_slots.remove(&(call_id, decision));
                let contribution = v
                    .derive_once(&auth, &master, &delta_z_packed, ready_binding)
                    .await?;
                live.vetkd_witness = Some((call_id, decision, auth));
                Ok(Reply::Share { contribution })
            }
            Job::ProveDisputedDerivation { delta_z_packed, .. } => {
                let contribution = v
                    .prove_disputed_derivation(auth, &master, &delta_z_packed)
                    .await?;
                // Proving can outlive the initial head challenge.
                let (head, proofs) = self.fresh(v, call_id, action)?;
                let auth = head.authorize(
                    action,
                    call_id,
                    &self.genesis.ica_transcript.pk_bytes,
                    &[],
                    &proofs,
                    *decision,
                    false,
                )?;
                v.pin(&auth, stage).await?;
                auth.call()?;
                Ok(Reply::Share { contribution })
            }
            Job::Witness { shares, .. } => Ok(Reply::Witness {
                receipt: v.witness_derivation(auth, &master, &shares).await?,
            }),
            _ => Err("invalid stage".into()),
        }
    }
}
