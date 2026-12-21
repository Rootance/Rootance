use super::*;

impl WorkerNetwork {
    // Only operator-pinned endpoints may receive authenticated connections.
    // The ledger and DKG must independently agree on the corresponding keys.
    pub(super) fn group<E: Context>(
        &self,
        v: &IsolatedSignerVault<E>,
        m: &Manifest,
        batch: u32,
        ids: &[u32],
        auth: Option<&VerifiedOrder>,
    ) -> Result<(Network, Hash), String> {
        let key = v
            .data
            .offline
            .as_ref()
            .ok_or("missing local DKG transcript")?;
        if key.chain != self.genesis.chain_id
            || v.data.key_slot == Slot::VetKd
            || ids.iter().any(|i| !m.holders.contains(i))
            || m.width == 0
        {
            return Err("unavailable signing group".into());
        }
        let mut peers = BTreeMap::new();
        for &id in ids {
            let peer = [&self.peers, &self.successor_peers]
                .into_iter()
                .filter_map(|p| p.get(&id))
                .find(|peer| {
                    hash("OfflinePeer", &(id, &peer.auth, &peer.transport))
                        .ok()
                        .map(Id::new)
                        .as_ref()
                        == key.roster.get(&id)
                })
                .ok_or("MPC endpoint not locally pinned")?;
            let tag = Id::new(hash("OfflinePeer", &(id, &peer.auth, &peer.transport))?);
            if key.roster.get(&id) != Some(&tag)
                || auth.is_some_and(|a| {
                    a.members.get(&id).is_none_or(|reg| {
                        !reg.active || reg.auth_pk != peer.auth || reg.kem_ek != peer.transport
                    })
                })
            {
                return Err("wrong MPC member".into());
            }
            peers.insert(id, peer.clone());
        }
        let plan = Plan {
            chain: key.chain.clone(),
            slot: v.data.key_slot,
            epoch: v.data.epoch,
            number: m.bundle_id,
            key: key.key_id,
            participants: ids.to_vec(),
            roster_root: Network::root(&peers)?,
            width: m.width,
            proving_parallelism: 1,
        };
        let network = Network { plan, peers };
        // Bind the codec before opening the mesh, including speculative
        // first-batch preparation. No fallback to a different wire format.
        let digest = hash(
            "Inventory",
            &(
                rta_mpc::active::FQ6_WIRE_DOMAIN,
                Id::new(network.validate(&v.data)?),
                m,
                batch,
            ),
        )?;
        Ok((network, digest))
    }

    pub(super) async fn prepare<E: Context>(
        &self,
        v: &mut IsolatedSignerVault<E>,
        live: &mut Session,
        m: &Manifest,
        batch: u32,
        ids: &[u32],
    ) -> Result<Reply, String> {
        let resumed = if v.is_bundle_consumed(m.bundle_id) {
            let (_, id, previous, expected, evidence) =
                live.rejected.as_ref().ok_or("missing local rejection")?;
            let stage = "PrepareNextBatch";
            let action = action_digest(stage, v.data.node_id, expected)?;
            let (head, proofs) = self.fresh(v, *id, action)?;
            let DecodedStateEntry::PendingSyscall(call) =
                head.lookup(&proofs, syscall_state_key(*id))?
            else {
                return Err("no pending continuation".into());
            };
            let e = call.execution().ok_or("no signing order")?;
            let s = e.signing.as_ref().ok_or("no active batch")?;
            if s.lock.is_some()
                || s.participants != ids
                || s.manifest != *m
                || s.batch.batch_idx != batch
                || e.previous != *previous
            {
                return Err("unconfirmed rejection or changed MPC group".into());
            }
            let auth = head.authorize(
                action,
                *id,
                &self.genesis.ica_transcript.pk_bytes,
                evidence,
                &proofs,
                **expected,
                false,
            )?;
            v.pin(&auth, stage).await?;
            auth.call()?;
            Some(auth)
        } else {
            None
        };
        let (network, digest) = self.group(v, m, batch, ids, resumed.as_ref())?;
        let plan = &network.plan;
        let slots = rta_zk::threshold::batch_slots(plan.slot.tag_byte(), m.width, batch)?;
        // Allow one four-slot wave or several narrower test batches.
        // The same total bound applies to all precomputed local test inventory.
        if self.dev
            && live
                .prep
                .values()
                .map(|(_, _, width, _)| width)
                .sum::<usize>()
                + slots.len()
                > 4
        {
            return Err("local test workers permit at most four prepared slots".into());
        }
        if live.prep.len() >= rta_zk::threshold::SLOTS
            || live.prep.keys().any(|k| k.0 != m.bundle_id)
            || live.inbox.is_some()
            || live.winner.is_some()
        {
            return Err("another inventory is live".into());
        }
        v.check_preparation(*plan.key, m, batch)?;
        let io = SealedDelivery::for_network(&network, &v.data)?;
        let mesh = Mesh::connect_online(&network, &v.data, &io, digest)?;
        if let Some(auth) = &resumed {
            auth.call()?;
        }
        v.record_authorized(ConsumedNonceFrame {
            kind: Kind::Prepare,
            key_slot: plan.slot,
            epoch: plan.epoch,
            primary_id: m.bundle_id,
            sub_slot: batch,
            bitmap: 0,
            key_id: *plan.key,
            request_digest: *m.prep_id,
            binding_digest: digest,
        })
        .await?;
        let required = v
            .data
            .offline
            .as_ref()
            .ok_or("missing offline roster")?
            .threshold();
        let f = required.checked_sub(1).ok_or("missing threshold")? / 2;
        let sk = MlDsa65PrivateKey::from_seed_bytes(*v.data.auth_sk_seed);
        let keys = network.peers.iter().map(|(&i, p)| (i, *p.auth)).collect();
        let actor = LocalMpcParticipant::new(
            v.data.node_id,
            f,
            digest,
            keys,
            Zeroizing::new(*sk.raw_sk_bytes()),
            mesh,
        )?;
        let (prep, mesh) = Prepared::make_with_transport(actor, slots.len())?;
        let root = Id::new(prep.root());
        live.prep
            .insert((m.bundle_id, batch), (digest, prep, slots.len(), mesh));
        Ok(Reply::Prepared { digest: root })
    }

    pub(super) async fn signing<E: Context>(
        &self,
        v: &mut IsolatedSignerVault<E>,
        live: &mut Session,
        id: u64,
        decision: Id,
        evidence: &[Attestation],
        step: SigningStep,
    ) -> Result<Reply, String> {
        let node = v.data.node_id;
        if id == 0 || v.data.key_slot == Slot::VetKd {
            return Err("not a signing holder".into());
        }
        let stage = match &step {
            SigningStep::Allocate { .. } => "BeginSigningAttempt",
            SigningStep::Send { .. } => "SendBatch",
            SigningStep::Receive { .. } => "ReceiveBatch",
            SigningStep::ApproveLock { .. } => "ApproveLock",
            SigningStep::Evaluate => "EnterMpc",
            SigningStep::Release { .. } => "OpenWinner",
            SigningStep::Answer { .. } => "AnswerDelivery",
            SigningStep::Close => return self.close_vote(v, live, id, decision).await,
        };
        let action = action_digest(stage, node, &decision)?;
        if let SigningStep::Answer {
            header,
            delivery,
            complaint,
        } = step
        {
            // decision identifies the immutable Batch history entry, even
            // after rejection, close, order delivery or committee rotation.
            let (head, proofs) = self.fresh_with_history(v, 0, action, Some(decision))?;
            let (signing, state, regs) = head.historical_batch(&proofs, decision)?;
            let order = &signing.batch.attempt.order;
            if order.call_id != id || state.key_slot != v.data.key_slot {
                return Err("wrong historical order".into());
            }
            let DecodedStateEntry::Global(g) = head.lookup(&proofs, global_state_key())? else {
                return Err("missing accounting".into());
            };
            let (h, d) = head.checkpoint();
            if g.height != h || !g.threshold_accounting.signed_genesis {
                return Err("wrong historical head".into());
            }
            g.threshold_accounting
                .validate(self.genesis.vetkd_mpk.master_key_id()?)?;
            let (_, _, _, scope) = v
                .verified_checkpoint()?
                .ok_or("missing signer checkpoint")?;
            v.checkpoint(h, d, g.threshold_accounting.master.used, scope)
                .await?;
            let replay = v.answer_delivery(&signing, &regs, header, delivery, complaint)?;
            head.still_fresh()?;
            let defense = if live
                .deferred
                .as_ref()
                .is_some_and(|(_, p)| p.original() == header)
            {
                let (_, pending) = live.deferred.take().ok_or("missing dispute witness")?;
                let key = MlDsa65PrivateKey::from_seed_bytes(*v.data.auth_sk_seed);
                // A failed optional proof must not suppress a signed replay.
                pending.prove(key.raw_sk_bytes()).ok()
            } else {
                // After restart only the encrypted, recipient-specific Replay
                // seed survives. Never reconstruct a spent nonce to prove it.
                None
            };
            return Ok(Reply::Answer {
                replay,
                defense,
                historical_shares: state.share_commitments,
            });
        }
        let proposal = if let SigningStep::Allocate { manifest } = &step {
            Some(manifest)
        } else {
            None
        };
        let locked = matches!(&step, SigningStep::Evaluate | SigningStep::Release { .. });
        // One RPC, one call, one validator-signed action. A pinned head may
        // be reused only within its original freshness window, never across
        // decisions or epochs. Pinning this same head is an expected advance.
        let mut cache: Option<(
            std::time::Instant,
            Option<(u64, Hash)>,
            VerifiedHead,
            Proofs,
        )> = None;
        let mut authorize = |vault: &IsolatedSignerVault<E>, proposal: Option<&Manifest>| {
            let checkpoint = vault.verified_checkpoint()?.map(|(h, d, _, _)| (h, d));
            if cache.as_ref().is_none_or(|(start, at_fetch, head, _)| {
                !reuse_signing_head(
                    start.elapsed(),
                    *at_fetch,
                    checkpoint,
                    head.checkpoint(),
                    head.still_fresh().is_ok(),
                )
            }) {
                let now = std::time::Instant::now();
                let (head, proofs) = self.fresh(vault, id, action)?;
                cache = Some((now, checkpoint, head, proofs));
            }
            let (_, _, head, proofs) = cache.as_ref().ok_or("missing certified signing head")?;
            head.verify_order(
                action,
                id,
                &self.genesis.ica_transcript.pk_bytes,
                evidence,
                proofs,
                *decision,
                locked,
                proposal,
                crate::authorization::VetKdAuthStage::PreReleaseLiveGuard,
            )
        };
        let auth = authorize(v, proposal)?;
        let e = auth.call()?.execution().ok_or("no signing order")?;
        if e.context.key_slot != v.data.key_slot {
            return Err("wrong holder slot".into());
        }
        let vote = |digest, signature| Reply::Vote {
            node,
            digest: Id::new(digest),
            signature,
        };
        match step {
            SigningStep::Allocate { manifest } => {
                let key = v.pin(&auth, stage).await?;
                v.check_bundle(*e.context.key_id, &manifest)?;
                v.assign_bundle(manifest.bundle_id, &e.context, *decision)
                    .await?;
                auth.call()?;
                Ok(vote(
                    *decision,
                    sign_threshold_vote(node, stage, &decision, key.raw_sk_bytes())?,
                ))
            }
            SigningStep::Send { input } => {
                let s = e.signing.as_ref().ok_or("missing signing authorization")?;
                if s.participants.contains(&node) {
                    let (_, expected) = self.group(
                        v,
                        &s.manifest,
                        s.batch.batch_idx,
                        &s.participants,
                        Some(&auth),
                    )?;
                    if live
                        .prep
                        .get(&(s.batch.bundle_id, s.batch.batch_idx))
                        .is_none_or(|(d, _, _, _)| *d != expected)
                    {
                        return Err("prepare the finalized successor before sending".into());
                    }
                }
                let (header, deliveries, deferred) = v
                    .build_batch(&auth, &input.leaves, &input.paths, &input.entries())
                    .await?;
                let renewed = authorize(v, None)?;
                v.pin(&renewed, stage).await?;
                if renewed
                    .call()?
                    .execution()
                    .and_then(|e| e.signing.as_ref())
                    .is_none_or(|s| s.lock.is_some())
                {
                    return Err("signing batch already locked".into());
                }
                live.deferred = Some((s.batch.bundle_id, deferred));
                Ok(Reply::Outbox { header, deliveries })
            }
            SigningStep::Receive { input, messages } => {
                if live.inbox.as_ref().is_some_and(|(b, _, _)| {
                    e.signing.as_ref().is_none_or(|s| s.batch.bundle_id != *b)
                }) || live.winner.is_some()
                {
                    return Err("worker busy".into());
                }
                let signing = e.signing.as_ref().ok_or("missing signing attempt")?;
                let entries = input.entries();
                // Retain the public FIPS message representative with the inbox.
                // The later evaluation job has no CRL entries to reconstruct it.
                let call = auth.call()?;
                let rta_core::chain_kernel::QueuedThresholdSyscall::ThresholdX509Sign {
                    tbs_der,
                    ..
                } = call
                else {
                    return Err("wrong signing purpose".into());
                };
                let crl = e
                    .crl
                    .as_ref()
                    .map(|c| c.reconstruct(&entries))
                    .transpose()?;
                let pk = auth
                    .state
                    .public_key_bytes
                    .as_slice()
                    .try_into()
                    .map_err(|_| "invalid issuer")?;
                let mu = ByteArray::new(rta_core::ring::compute_mu(
                    &rta_core::ring::compute_tr(pk),
                    crl.as_deref().unwrap_or(tbs_der.as_slice()),
                    call.signing_context(),
                ));
                let context = Box::new(DefenseContext {
                    signing: signing.clone(),
                    mu,
                    shares: auth.state.share_commitments.clone(),
                });
                let result = v
                    .receive_batch(auth, &input.leaves, &input.paths, &messages, &entries)
                    .await?;
                match result {
                    DeliveryResult::Ready(inbox, ready) => {
                        live.inbox = Some((context.signing.batch.bundle_id, inbox, mu));
                        Ok(Reply::Ready { node, ready })
                    }
                    DeliveryResult::Complaint {
                        anchor,
                        sender,
                        header,
                        complaint,
                    } => Ok(Reply::Complaint {
                        anchor,
                        sender,
                        original: header,
                        complaint,
                        context,
                    }),
                }
            }
            SigningStep::ApproveLock { headers, ready } => {
                let s = e.signing.as_ref().ok_or("no signing attempt")?;
                let digest = s.selection_digest(&headers, &ready)?;
                let ids: Vec<_> = ready.keys().copied().collect();
                let (_, material) =
                    self.group(v, &s.manifest, s.batch.batch_idx, &ids, Some(&auth))?;
                if live
                    .prep
                    .get(&(s.batch.bundle_id, s.batch.batch_idx))
                    .is_none_or(|(d, _, _, _)| d != &material)
                {
                    return Err("no preprocessing for selected participants".into());
                }
                let sig = v
                    .approve_lock(
                        auth,
                        &live.inbox.as_ref().ok_or("empty inbox")?.1,
                        &headers,
                        &ready,
                    )
                    .await?;
                Ok(vote(digest, sig))
            }
            SigningStep::Answer { .. } => unreachable!(),
            SigningStep::Evaluate => {
                let s = e.signing.as_ref().ok_or("no signing attempt")?;
                let position = (s.batch.bundle_id, s.batch.batch_idx);
                let (_, material) = self.group(
                    v,
                    &s.manifest,
                    s.batch.batch_idx,
                    &s.participants,
                    Some(&auth),
                )?;
                if live
                    .prep
                    .get(&position)
                    .is_none_or(|(d, _, _, _)| *d != material)
                    || live.inbox.as_ref().is_none_or(|(b, _, _)| *b != position.0)
                {
                    return Err("no matching inventory or inbox".into());
                }
                let tr = v
                    .data
                    .offline
                    .as_ref()
                    .ok_or("missing local key")?
                    .verified_transcript(&auth.state)?;
                let (_, prep, _, mesh) =
                    live.prep.remove(&position).ok_or("missing preprocessing")?;
                let mesh = mesh.into_evaluation(material, *decision)?;
                let current = authorize(v, None)?;
                let (_, inbox, mu) = live.inbox.take().ok_or("empty inbox")?;
                let anchor = inbox.anchor(&current)?;
                let pending = live.deferred.take().filter(|(bundle, p)| {
                    *bundle == position.0
                        && s.lock.as_ref().and_then(|l| l.headers.get(&node)) == Some(&p.original())
                });
                let mut batch = v.enter_mpc(current, inbox, mesh).await?;
                let log = batch.participant.record_broadcasts();
                let checked = match v.evaluate_prepared(batch, &tr, prep, material) {
                    Ok(result) => result,
                    Err(reason) => {
                        let response = if reason == "CARRY_ENVELOPE_VIOLATION_POISONED_SHARE" {
                            let key = MlDsa65PrivateKey::from_seed_bytes(*v.data.auth_sk_seed);
                            // Keep the independently recorded frames even if
                            // the one-shot witness cannot satisfy the relation.
                            pending.and_then(|(_, p)| {
                                let h = p.header.clone();
                                p.prove(key.raw_sk_bytes()).ok().map(|proof| (h, proof))
                            })
                        } else {
                            None
                        };
                        eprintln!("[worker] evaluation aborted: {reason}");
                        return Ok(Reply::MpcFault {
                            anchor,
                            frames: log.take(),
                            response,
                            context: Box::new(DefenseContext {
                                signing: s.clone(),
                                mu,
                                shares: auth.state.share_commitments.clone(),
                            }),
                            peer_error: reason.starts_with("mpc peer ").then_some(reason),
                        });
                    }
                };
                drop(pending);
                drop(log.take());
                let renewed = authorize(v, None)?;
                v.pin(&renewed, stage).await?;
                renewed.call()?;
                let (slot, checks_root, signature) = match checked {
                    CheckedBatch::Rejected { checks_root, vote } => {
                        let lock = s.lock.as_ref().ok_or("missing lock")?;
                        let previous = Id::new(hash("BatchRejected", &(lock, checks_root))?);
                        live.rejected = if s.batch.is_last() {
                            None
                        } else {
                            let expected = Id::new(hash("BatchContext", &s.next_batch(previous)?)?);
                            Some((position.0, id, previous, expected, evidence.to_vec()))
                        };
                        (None, checks_root, vote)
                    }
                    CheckedBatch::Accepted {
                        winner,
                        slot,
                        checks_root,
                        vote,
                    } => {
                        live.winner = Some((position.0, winner));
                        (Some(slot), checks_root, vote)
                    }
                };
                Ok(Reply::Evaluated {
                    node,
                    slot,
                    checks_root,
                    signature,
                })
            }
            SigningStep::Release { votes } => {
                let tr = v
                    .data
                    .offline
                    .as_ref()
                    .ok_or("missing local key")?
                    .verified_transcript(&auth.state)?;
                let bundle = e
                    .signing
                    .as_ref()
                    .ok_or("missing signing attempt")?
                    .batch
                    .bundle_id;
                if live.winner.as_ref().is_none_or(|(id, _)| *id != bundle) {
                    return Err("no winner for bundle".into());
                }
                v.validate_winner(
                    &auth,
                    &live.winner.as_ref().ok_or("missing winner")?.1,
                    &tr,
                    &votes,
                )?;
                let (_, checked) = live.winner.take().ok_or("no checked winner")?;
                let (result, ack) = v.release_checked(auth, checked, &tr, &votes).await?;
                live.retire(bundle);
                Ok(Reply::Released {
                    node,
                    signature: result.signature.to_vec().into(),
                    ack,
                })
            }
            SigningStep::Close => unreachable!(),
        }
    }
}
