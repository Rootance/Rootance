use super::*;

impl WorkerNetwork {
    pub(super) async fn approve<E: Context>(
        &self,
        v: &mut IsolatedSignerVault<E>,
        job: &Job,
    ) -> Result<Reply, String> {
        let node = v.data.node_id;
        let slot = v.data.key_slot;
        let (id, stage, proposed) = match job {
            Job::ApproveTest { grant } if grant.votes.is_empty() && grant.target.slot == slot => {
                (0, "AuthorizeCommitteeSelfTest", grant.digest()?)
            }
            Job::ApproveDerivation { call_id, signers }
                if *call_id > 0
                    && slot == Slot::VetKd
                    && (2..=qtn_core::pq_vetkd::MAX_VETKD_THRESHOLD).contains(&signers.len())
                    && signers.windows(2).all(|w| w[0] < w[1])
                    && signers.contains(&node) =>
            {
                (
                    *call_id,
                    "AuthorizeVetKdAttempt",
                    hash("DerivationSelection", &(call_id, signers))?,
                )
            }
            _ => return Err("invalid approval request".into()),
        };
        let (head, proofs) = self.fresh(v, id, action_digest(stage, node, &proposed)?)?;
        let (height, digest) = head.checkpoint();
        let read = |key| head.lookup(&proofs, key);
        let DecodedStateEntry::Global(g) = read(global_state_key())? else {
            return Err("missing accounting".into());
        };
        let usage = &g.threshold_accounting;
        let master = &self.genesis.vetkd_mpk;
        usage.validate(master.master_key_id()?)?;
        if !usage.signed_genesis || g.height != height {
            return Err("untrusted head".into());
        }
        let DecodedStateEntry::CommitteeEpoch(current) = read(comm_state_key(slot))? else {
            return Err("missing committee".into());
        };
        let chain = &self.genesis.chain_id;
        let call = if id == 0 {
            None
        } else {
            let DecodedStateEntry::PendingSyscall(call) = read(syscall_state_key(id))? else {
                return Err("missing order".into());
            };
            Some(call)
        };
        let registered = call
            .as_ref()
            .map(|c| head.registered_master(&proofs, c, usage))
            .transpose()?
            .flatten();
        let projected = registered.as_ref().map(|r| r.order_accounting(usage));
        let usage = projected.as_ref().unwrap_or(usage);
        let master = registered.as_ref().map_or(master.as_ref(), |r| &r.mpk);
        let current = match (&registered, &call) {
            (Some(r), Some(c)) => r.order_committee_for_call(&current, c)?,
            (Some(r), None) => r.order_committee(&current)?,
            (None, _) => current,
        };
        if let Some(c) = &call {
            c.validate_pending(chain, usage, &self.genesis.ica_transcript.pk_bytes)?;
            head.check_app_release(c, &g, registered.as_ref(), &proofs)?;
        }
        let test = match job {
            Job::ApproveTest { grant } => Some(&grant.target),
            _ => call
                .as_ref()
                .and_then(|c| c.execution())
                .and_then(|e| e.self_test.as_ref()),
        };
        let target = if let Some(t) = test {
            candidate(&current, t.rotation, height)?
        } else {
            usage.require_active(Some(&current), slot)?;
            current.clone()
        };
        let mut regs = BTreeMap::new();
        for account in target.members.values() {
            let DecodedStateEntry::L2Signer(mut reg) = read(signer_state_key(account))? else {
                return Err("missing member".into());
            };
            let DecodedStateEntry::Account(a) = read(acct_state_key(account))? else {
                return Err("missing bond".into());
            };
            reg.active &= a.is_l2_signer && a.signer_bond() >= MIN_L2_SIGNER_BOND_UQTN;
            regs.insert(*account, reg);
        }
        let (key_id, binding, check_next_slot) = match job {
            Job::ApproveTest { grant } => {
                let t = &grant.target;
                if t != &TestTarget::next(chain, usage, &current, &regs, height)? {
                    return Err("wrong self-test grant".into());
                }
                grant.verify_inputs(master)?;
                (t.key_id, proposed, None)
            }
            Job::ApproveDerivation { signers, .. } => {
                let e = call
                    .as_ref()
                    .and_then(|v| v.execution())
                    .ok_or("missing order")?;
                if e.context.key_slot != Slot::VetKd
                    || e.context.call_id != id
                    || e.current().is_some()
                    || height >= e.context.expires_at_height
                    || height >= e.valid_through
                    || e.next_attempt >= 5
                    || usage.master.retired
                    || usage.master.used >= usage.master.limit
                    || usage.vetkd_epoch_remaining_slots(target.epoch) == 0
                    || signers.iter().any(|i| {
                        target
                            .members
                            .get(i)
                            .and_then(|a| regs.get(a))
                            .is_none_or(|m| !m.active)
                    })
                {
                    return Err("derivation not authorized".into());
                }
                let next_slot_id = *usage.vetkd_epoch_used.get(&target.epoch).unwrap_or(&0);
                if let Some(t) = test {
                    t.resolve(chain, usage, &current, &regs, height)?;
                }
                let roster = Roster {
                    state: &target,
                    registrations: &regs,
                };
                let a = e.authorization(&roster, &(signers, roster.pair_root()?))?;
                (e.context.key_id, *a.authorization_id, Some(next_slot_id))
            }
            _ => return Err("unexpected job".into()),
        };
        if v.using_staged && test.and_then(|t| t.rotation) != v.pending_rotation()? {
            return Err("not a candidate self-test".into());
        }
        let mut member = local_member(node, &target, &regs)?;
        if let Some(k) = target.transport_keys.get(&node) {
            member.kem_ek = k.clone();
        }
        let (scope, key) = v.local_identity(chain, key_id, &target, &member)?;
        // These are competing public proposals. Only a finalized
        // authorization can consume a session or release a share.
        head.still_fresh()?;
        if v.imported_mode() {
            if let Some(exp) = target.share_commitments.get(&node) {
                v.accept_staged_master_pool(target.epoch, &key_id, exp)
                    .await?;
            }
        }
        // `V04` & `P2-2`: Verify local perturbation slot availability AFTER promoting any
        // L1-finalized staged replenishment so the first order using a newly replenished slot
        // sees the promoted `HEADER` / `SLOT_INDEX` immediately!
        if let Some(next_slot_id) = check_next_slot {
            let local_rep =
                v.load_cached_vetkd_share(target.epoch, master.for_epoch(&target)?.as_ref())?;
            if !local_rep.has_available_slot(next_slot_id)
                || (v.imported_mode() && !v.has_scoped_slot(target.epoch, next_slot_id, &key_id))
            {
                return Err(format!(
                    "VETKD_PERTURBATION_POOL_EXHAUSTED: local vault missing slot_id={next_slot_id}"
                ));
            }
        }
        v.checkpoint_accounting(height, digest, usage, scope)
            .await?;
        let signature = sign_threshold_vote(node, stage, &binding, key.raw_sk_bytes())?;
        Ok(Reply::Vote {
            node,
            digest: Id::new(binding),
            signature,
        })
    }
    // Close signs only a retirement digest. The worker must be eligible,
    // but it need not authorize the failed order or any other participant.
    pub(super) async fn close_vote<E: Context>(
        &self,
        v: &mut IsolatedSignerVault<E>,
        live: &mut Session,
        id: u64,
        expected: Id,
    ) -> Result<Reply, String> {
        let node = v.data.node_id;
        let stage = "CloseThresholdAttempt";
        if id == 0 {
            return Err("missing call".into());
        }
        let (head, proofs) = self.fresh(v, id, action_digest(stage, node, &expected)?)?;
        let read = |k| head.lookup(&proofs, k);
        let DecodedStateEntry::Global(g) = read(global_state_key())? else {
            return Err("missing global".into());
        };
        let DecodedStateEntry::PendingSyscall(call) = read(syscall_state_key(id))? else {
            return Err("missing order".into());
        };
        let usage = &g.threshold_accounting;
        let (h, d) = head.checkpoint();
        usage.validate(self.genesis.vetkd_mpk.master_key_id()?)?;
        let registered = head.registered_master(&proofs, &call, usage)?;
        let projected = registered.as_ref().map(|r| r.order_accounting(usage));
        let usage = projected.as_ref().unwrap_or(usage);
        call.validate_pending(
            &self.genesis.chain_id,
            usage,
            &self.genesis.ica_transcript.pk_bytes,
        )?;
        let e = call.execution().ok_or("missing execution")?;
        let attempt = e.current().ok_or("no attempt")?;
        let slot = e.context.key_slot;
        let digest = hash(stage, e)?;
        let bound = if let Some(s) = &e.signing {
            hash("BatchContext", &s.batch)?
        } else {
            hash(
                "VetKdDecision",
                e.derivation.as_ref().ok_or("missing decision")?,
            )?
        };
        if slot != v.data.key_slot
            || call.call_id() != id
            || !usage.signed_genesis
            || g.height != h
            || *expected != bound
            || v.using_staged
                && e.self_test.as_ref().and_then(|t| t.rotation) != v.pending_rotation()?
        {
            return Err("wrong close context".into());
        }
        let DecodedStateEntry::CommitteeEpoch(state) = read(comm_state_key(slot))? else {
            return Err("missing committee".into());
        };
        let state = match &registered {
            Some(r) => r.order_committee_for_call(&state, &call)?,
            None => state,
        };
        let target = if let Some(t) = &e.self_test {
            candidate(&state, t.rotation, h)?
        } else {
            usage.require_active(Some(&state), slot)?;
            state
        };
        if attempt.exec_epoch != target.epoch {
            return Err("wrong close epoch".into());
        }
        let who = target.members.get(&node).ok_or("not a member")?;
        let DecodedStateEntry::L2Signer(mut m) = read(signer_state_key(who))? else {
            return Err("no member".into());
        };
        let DecodedStateEntry::Account(a) = read(acct_state_key(who))? else {
            return Err("no bond".into());
        };
        if !a.is_l2_signer || a.signer_bond() < MIN_L2_SIGNER_BOND_UQTN {
            return Err("insufficient bond".into());
        }
        if let Some(ek) = target.transport_keys.get(&node) {
            m.kem_ek = ek.clone();
        }
        let (scope, key) =
            v.local_identity(&self.genesis.chain_id, e.context.key_id, &target, &m)?;
        head.still_fresh()?;
        v.checkpoint_accounting(h, d, usage, scope).await?;
        if let Some(s) = &e.signing {
            if s.manifest.holders.contains(&node) {
                v.close_bundle(
                    s.batch.bundle_id,
                    *e.context.key_id,
                    *e.context.request_digest,
                )
                .await?;
                live.retire(s.batch.bundle_id);
            }
        }
        head.still_fresh()?;
        Ok(Reply::Vote {
            node,
            digest: Id::new(digest),
            signature: sign_threshold_vote(node, stage, &digest, key.raw_sk_bytes())?,
        })
    }
}
