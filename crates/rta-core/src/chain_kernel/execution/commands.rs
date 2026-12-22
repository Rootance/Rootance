//! Advance pending threshold calls and reserve capacity for newly accepted orders.
use super::*;

pub(super) struct ReadyCalls {
    pub(super) calls: Vec<QueuedThresholdSyscall>,
    pub(super) outcomes: BTreeMap<u64, Result<ThresholdSyscallReceipt, String>>,
}

impl Chain {
    pub(super) fn advance_commands(
        &self,
        block: &BlockContext<'_>,
        staged: &mut ExecutionOverlay<'_>,
        tx_dirty: &mut DirtyStateTracker,
        stage1_new_vetkd_count: u64,
        mut filter_ctx: Option<&mut Stage12FilterContext>,
        system_ops: &mut Vec<SystemOp>,
    ) -> Result<ReadyCalls, String> {
        let BlockContext {
            new_height,
            timestamp_unix_ms,
            block_time_utc,
            simplex,
            witness_free_replay,
            ..
        } = *block;
        // STAGE 2. Simplex executes only proposal-supplied commands. The isolated
        // single-host simulator may use its own local threshold cluster.
        let mut outcomes = BTreeMap::new();
        let mut ready_syscalls = Vec::new();
        if simplex {
            use crate::threshold::*;
            let mut commands: BTreeMap<(u64, u8), crate::threshold::Command> = BTreeMap::new();
            if let Some(ref mut fc) = filter_ctx {
                for cmd in std::mem::take(&mut fc.candidate_threshold_cmds) {
                    let key = cmd.pool_key();
                    if (cmd.call_id == 0)
                        != matches!(cmd.action, Action::AuthorizeCommitteeSelfTest { .. })
                    {
                        fc.stale_threshold_keys.push(key);
                        continue;
                    }
                    match commands.get(&key) {
                        Some(existing) if existing.priority() >= cmd.priority() => {}
                        _ => {
                            commands.insert(key, cmd);
                        }
                    }
                }
            } else {
                for op in system_ops.iter() {
                    if let SystemOp::Threshold { command } = op {
                        if commands
                            .insert(command.pool_key(), command.clone())
                            .is_some()
                        {
                            return Err("duplicate threshold command".into());
                        }
                    }
                }
            }
            let mut pending = self.pending_syscalls.clone();
            pending.sort_by_key(QueuedThresholdSyscall::call_id);
            let mut projected_master_committees: BTreeMap<
                (Hash256, Option<u64>),
                Option<CommitteeEpochState>,
            > = BTreeMap::new();
            for mut call in pending {
                if call
                    .execution()
                    .is_some_and(|e| new_height > e.context.expires_at_height)
                {
                    continue;
                }
                let id = call.call_id();
                let mut e = call.execution().ok_or("missing execution")?.clone();
                let initial_attempt = e.next_attempt;
                let registered_key = e.registered_hold.map(|_| *e.context.key_id);
                let record = registered_key
                    .map(|key| staged.maps.masters.get(&key).ok_or("UNKNOWN_VETKD_MASTER"))
                    .transpose()?;
                let order_mpk = record.map_or(&self.vetkd_mpk, |rec| &rec.mpk);
                let mut projected = record.map(|rec| rec.order_accounting(&staged.accounting));
                let accounting = projected.as_mut().unwrap_or(&mut staged.accounting);
                call.validate_pending(&self.chain_id, accounting, &self.ica_transcript.pk_bytes)?;
                let mut cmd_obj = commands.remove(&(id, 0));
                let until = e.context.expires_at_height;
                let slot = e.context.key_slot;
                let current = staged.maps.committee_epochs.get(&slot);
                let current = if let Some(rec) = record {
                    let gen_cutoff = rec.anchor_generation_cutoff_for_call(&call);
                    let cache_key = (*rec.master_key_id, gen_cutoff);
                    if !projected_master_committees.contains_key(&cache_key) {
                        let built = current
                            .and_then(|st| rec.order_committee_for_generation(st, gen_cutoff).ok());
                        projected_master_committees.insert(cache_key, built);
                    }
                    projected_master_committees
                        .get(&cache_key)
                        .and_then(Option::as_ref)
                } else {
                    current
                };
                let candidate = e.self_test.as_ref().and_then(|test| {
                    current.and_then(|state| {
                        let proposed =
                            crate::threshold::candidate(state, test.rotation, new_height).ok()?;
                        let regs = stake_checked_members(
                            proposed.members.values(),
                            &staged.maps.l2_signers,
                            &staged.maps.accounts,
                        );
                        test.resolve(&self.chain_id, &accounting, state, &regs, new_height)
                            .ok()
                    })
                });
                let committee = if e.self_test.is_some() {
                    candidate.as_ref()
                } else {
                    current
                };
                let mut crl_tbs = None;
                let invalid = new_height > e.valid_through
                    || e.spec.as_ref().is_some_and(|s| {
                        timestamp_unix_ms / 1000 > s.caa_valid_through_secs
                            || !s.identities_valid(call.caller_account(), &staged.maps.identities)
                            || s.recheck_org(
                                call.caller_account(),
                                new_height,
                                timestamp_unix_ms,
                                |key| {
                                    staged
                                        .maps
                                        .apps
                                        .get(key)
                                        .cloned()
                                        .ok_or_else(|| "missing organization evidence".into())
                                },
                            )
                            .is_err()
                    })
                    || if e.self_test.is_some() {
                        committee.is_none()
                            || (slot == ThresholdKeySlot::VetKd && accounting.master.retired)
                    } else if let Some(crl) = &e.crl {
                        crl_tbs = staged
                            .maps
                            .smt
                            .frozen_crl_tbs(crl, e.context.enqueued_height)?;
                        crl_tbs.is_none()
                            || committee.is_none_or(|c| {
                                rta_zk::threshold::hash("IssuerKey", &c.public_key_bytes).ok()
                                    != Some(*e.context.key_id)
                            })
                            || timestamp_unix_ms / 1000
                                >= crl
                                    .this_update
                                    .saturating_add(crate::orders::CRL_LIFETIME / 2)
                    } else {
                        match &call {
                            QueuedThresholdSyscall::ThresholdX509Sign { serial_be, .. } => {
                                let key = cert_smt_key(&self.ica_ski, serial_be);
                                staged.maps.smt.records.get(&key).is_none_or(|r| {
                                    r.status
                                        != (CertLifecycleStatus::PendingIssuance { call_id: id })
                                })
                            }
                            QueuedThresholdSyscall::VetKdDerive { .. } => {
                                // Only genuine master retirement (or missing master) invalidates an
                                // in-flight order; during the 1-block epoch gap between
                                // `ActivateResharedEpoch` and `CompleteVetKdBatchHandover`,
                                // `committee` is temporarily `None` so any open attempt closes
                                // below while preserving the order and its reserved hold.
                                accounting.master.retired
                                    || registered_key.is_some_and(|_| record.is_none())
                            }
                        }
                    };
                if let Some(ref mut fc) = filter_ctx {
                    if (new_height > until || invalid) && cmd_obj.is_some() {
                        if let Some(dropped) = cmd_obj.take() {
                            fc.stale_threshold_keys.push(dropped.pool_key());
                        }
                    }
                }
                let mut result = None;
                if new_height > until {
                    result = Some(Err("ORDER_EXPIRED".to_string()));
                } else if invalid {
                    result = Some(Err("ORDER_AUTHORIZATION_LOST".to_string()));
                } else {
                    if e.current().is_some_and(|a| {
                        committee.is_none_or(|s| s.epoch != a.exec_epoch)
                            || new_height > e.attempt_deadline
                    }) {
                        if cmd_obj.is_some() {
                            if let Some(ref mut fc) = filter_ctx {
                                if let Some(dropped) = cmd_obj.take() {
                                    fc.stale_threshold_keys.push(dropped.pool_key());
                                }
                            } else {
                                return Err("stale attempt must close before reassignment".into());
                            }
                        }
                        e.close()?;
                    }
                    if let Some(full_cmd) = cmd_obj.as_ref() {
                        let action = &full_cmd.action;
                        let is_filtering_cmd = filter_ctx.is_some();
                        let saved_cmd_state = is_filtering_cmd.then(|| {
                            staged.maps.smt.begin_savepoint();
                            staged.maps.identities.begin_savepoint();
                            (e.clone(), accounting.clone(), staged.history.clone())
                        });
                        let mut cmd_dirty = DirtyStateTracker::default();
                        let cmd_res: Result<
                            Option<Result<ThresholdSyscallReceipt, String>>,
                            String,
                        > = (|| {
                            let state = match committee {
                                Some(st) => st,
                                None if is_filtering_cmd && registered_key.is_some() => {
                                    return Err("DEFER:VETKD_MASTER_COMMITTEE_NOT_READY".into());
                                }
                                None => return Err("committee not active".into()),
                            };
                            let eligible = stake_checked_members(
                                state.members.values(),
                                &staged.maps.l2_signers,
                                &staged.maps.accounts,
                            );
                            let roster = Roster {
                                state,
                                registrations: &eligible,
                            };
                            if eligible.values().filter(|r| r.active).count() < state.threshold {
                                return Err("insufficient eligible signers".into());
                            }
                            // A new release requires the live overlay. Receipt settlement
                            // attests to a previously authorized, durably bound output.
                            if matches!(
                                action,
                                crate::threshold::Action::AuthorizeVetKdAttempt { .. }
                            ) {
                                if staged
                                    .qvsp
                                    .is_some_and(|q| q.derivations_paused(new_height))
                                {
                                    return Err("G2_DERIVATIONS_PAUSED".into());
                                }
                                if let Some(app) = call.app_derivation(&self.chain_id)? {
                                    app.check_route(
                                        staged.qvsp,
                                        new_height,
                                        record,
                                        accounting.vetkd_active(),
                                    )?;
                                    app.check_overlay(
                                        staged.qvsp,
                                        record.is_some(),
                                        new_height,
                                        timestamp_unix_ms,
                                        &staged.maps.apps,
                                        &staged.maps.identities,
                                        &staged.maps.smt.records,
                                    )?;
                                }
                            }
                            let mut cmd_result = None;
                            if let Some(rec) = e.advance_with_mode(
                                new_height,
                                &call,
                                &roster,
                                accounting,
                                action,
                                crl_tbs.as_deref(),
                                witness_free_replay,
                            )? {
                                if is_filtering_cmd
                                    && registered_key.is_none()
                                    && stage1_new_vetkd_count > 0
                                    && (accounting.master.retired
                                        || accounting
                                            .master
                                            .used
                                            .saturating_add(stage1_new_vetkd_count)
                                            > accounting.master.limit)
                                {
                                    return Err("DEFER:MASTER_HEADROOM_RESERVED".into());
                                }
                                if let Some(spec) = &e.spec {
                                    let key = cert_smt_key(
                                        &self.ica_ski,
                                        &spec.registration.serial_bytes,
                                    );
                                    for uri in &spec.uri_sans {
                                        if let Some(old) = supersede_identity_record_key(
                                            &mut staged.maps.smt,
                                            &staged.maps.identities,
                                            uri,
                                            block_time_utc,
                                            new_height,
                                        )? {
                                            cmd_dirty.certs.insert(old);
                                            cmd_dirty
                                                .ct_events
                                                .push(staged.maps.smt.records[&old].clone());
                                        }
                                        bind_identity(
                                            &mut staged.maps.identities,
                                            uri,
                                            call.caller_account(),
                                            key,
                                            new_height,
                                        );
                                        cmd_dirty.identities.insert(uri.clone());
                                    }
                                }
                                if let (
                                    Action::DeliverVetKdReceipt { derivation: x },
                                    Some(d),
                                    None,
                                ) = (action, e.derivation.as_ref(), &e.self_test)
                                {
                                    let members = Record::committee(
                                        new_height,
                                        roster.state,
                                        &staged.maps.l2_signers,
                                    )?;
                                    let input =
                                        crate::pq_vetkd::protocol::ShareInput::from_call(&call, d)?;
                                    let input_digest = input.digest()?;
                                    let deriv_rec = Record::new(
                                        new_height,
                                        EvidenceRecord::Derivation {
                                            derivation: d.clone(),
                                            input_digest,
                                            roster: members.id,
                                        },
                                    )?;
                                    let is_public_tpk = e.beacon_round.is_some()
                                        || parse_chain_timelock_utc_scope(&self.chain_id, &input.scope)
                                            .is_some_and(|_| {
                                                (input.identity.is_empty()
                                                    || input.identity
                                                        == crate::pq_vetkd::DEFAULT_PUBLIC_TIMELOCK_IDENTITY)
                                                    && input.tpk
                                                        == crate::pq_vetkd::derive_public_transport_keypair(
                                                            &self.chain_id,
                                                            &input.scope,
                                                            &input.identity,
                                                        )
                                                        .0
                                            });
                                    let aggregate_digest = crate::threshold::Id::new(
                                        rta_zk::threshold::hash("VetKdAggregate", &x.aggregate)?,
                                    );
                                    let delivery_rec = Record::new(
                                        new_height,
                                        EvidenceRecord::VetKdDelivery {
                                            derivation_anchor: deriv_rec.id,
                                            call_id: id,
                                            contributions_root: x.contributions_root,
                                            requester: call.caller_account(),
                                            paid_gas: call.paid_gas(),
                                            delivered_height: new_height,
                                            challenge_until_height: new_height.saturating_add(
                                                crate::threshold_history::VETKD_DISPUTE_CHALLENGE_WINDOW_BLOCKS,
                                            ),
                                            response_deadline_height: 0,
                                            proven_signers: Vec::new(),
                                            resolved: false,
                                            debited_account: Some(e.debited_account),
                                            output_digests: x.output_digests.clone(),
                                            aggregate_digest,
                                            public_tpk_verified: is_public_tpk,
                                            enqueued_height: call.enqueued_height(),
                                        },
                                    )?;
                                    for entry in [members, deriv_rec, delivery_rec] {
                                        cmd_dirty.threshold_history.insert(entry.id);
                                        staged.history.put(entry);
                                    }
                                }
                                let rec = if let Some(t) = &e.self_test {
                                    let master = if slot == ThresholdKeySlot::VetKd {
                                        self.vetkd_mpk.for_epoch(state)?
                                    } else {
                                        std::borrow::Cow::Borrowed(&self.vetkd_mpk)
                                    };
                                    call.finish_test(t, accounting, &master, new_height, action)?
                                } else {
                                    rec
                                };
                                if is_filtering_cmd {
                                    if let (
                                        QueuedThresholdSyscall::VetKdDerive {
                                            enforced_scope,
                                            identity,
                                            tpk,
                                            ..
                                        },
                                        ThresholdSyscallReceipt::VetKdDerived {
                                            aggregated_share,
                                            ..
                                        },
                                    ) = (&call, &rec)
                                    {
                                        let master = order_mpk.for_epoch(
                                            staged
                                                .maps
                                                .committee_epochs
                                                .get(&ThresholdKeySlot::VetKd)
                                                .ok_or("missing vetKD epoch")?,
                                        )?;
                                        let b_round = e.beacon_round.or_else(|| {
                                            (identity
                                                == crate::pq_vetkd::DEFAULT_STRONG_BEACON_IDENTITY)
                                                .then(|| {
                                                    parse_chain_beacon_round_scope(
                                                        &self.chain_id,
                                                        enforced_scope,
                                                    )
                                                })
                                                .flatten()
                                        });
                                        if let Some(round) = b_round {
                                            if staged.submitted_rounds.contains(&round) {
                                                return Err("DEFER:BEACON_SEED_IN_DELIVERY_BLOCK".into());
                                            }
                                            let (expected_tpk, pub_tsk) =
                                                crate::pq_vetkd::derive_public_transport_keypair(
                                                    &self.chain_id,
                                                    enforced_scope,
                                                    identity,
                                                );
                                            if *tpk != expected_tpk {
                                                return Err("STRONG_BEACON_TPK_MISMATCH".into());
                                            }
                                            crate::pq_vetkd::client_recover_and_verify_identity_key(
                                                &master,
                                                &pub_tsk,
                                                enforced_scope,
                                                identity,
                                                aggregated_share,
                                            )?;
                                        } else if parse_chain_timelock_utc_scope(
                                            &self.chain_id,
                                            enforced_scope,
                                        )
                                        .is_some()
                                            && (identity.is_empty()
                                                || identity
                                                    == crate::pq_vetkd::DEFAULT_PUBLIC_TIMELOCK_IDENTITY)
                                        {
                                            let (pub_tpk, pub_tsk) =
                                                crate::pq_vetkd::derive_public_transport_keypair(
                                                    &self.chain_id,
                                                    enforced_scope,
                                                    identity,
                                                );
                                            if *tpk == pub_tpk {
                                                let sk_tl = crate::pq_vetkd::client_recover_and_verify_identity_key(
                                                    &master,
                                                    &pub_tsk,
                                                    enforced_scope,
                                                    identity,
                                                    aggregated_share,
                                                )?;
                                                sk_tl.to_compact_cbor_bytes()?;
                                            }
                                        }
                                    }
                                }
                                cmd_result = Some(Ok(rec));
                            } else {
                                if is_filtering_cmd
                                    && registered_key.is_none()
                                    && stage1_new_vetkd_count > 0
                                    && (accounting.master.retired
                                        || accounting
                                            .master
                                            .used
                                            .saturating_add(stage1_new_vetkd_count)
                                            > accounting.master.limit)
                                {
                                    return Err("DEFER:MASTER_HEADROOM_RESERVED".into());
                                }
                                // Retain the finalized participant lock as the only valid
                                // anchor for signed MPC broadcast conflicts.
                                if e.current().is_some() {
                                    let members = Record::committee(
                                        new_height,
                                        roster.state,
                                        &staged.maps.l2_signers,
                                    )?;
                                    let roster = members.id;
                                    let body = if let Some(s) = &e.signing {
                                        let QueuedThresholdSyscall::ThresholdX509Sign {
                                            tbs_der,
                                            ..
                                        } = &call
                                        else {
                                            return Err("wrong batch type".into());
                                        };
                                        let tbs = crl_tbs.as_deref().unwrap_or(tbs_der.as_slice());
                                        let pk: &[u8; PK_BYTES] = committee
                                            .ok_or("missing committee")?
                                            .public_key_bytes
                                            .as_slice()
                                            .try_into()
                                            .map_err(|_| "bad signing key")?;
                                        let mu = ByteArray::new(compute_mu(
                                            &compute_tr(pk),
                                            tbs,
                                            call.signing_context(),
                                        ));
                                        EvidenceRecord::Batch {
                                            signing: s.clone(),
                                            roster,
                                            mu,
                                        }
                                    } else {
                                        let derivation =
                                            e.derivation.clone().ok_or("missing decision")?;
                                        let input_digest =
                                            crate::pq_vetkd::protocol::ShareInput::from_call(
                                                &call,
                                                &derivation,
                                            )?
                                            .digest()?;
                                        EvidenceRecord::Derivation {
                                            derivation,
                                            input_digest,
                                            roster,
                                        }
                                    };
                                    for entry in [members, Record::new(new_height, body)?] {
                                        cmd_dirty.threshold_history.insert(entry.id);
                                        staged.history.put(entry);
                                    }
                                }
                            }
                            Ok(cmd_result)
                        })();
                        match cmd_res {
                            Ok(r_opt) => {
                                if is_filtering_cmd {
                                    staged.maps.smt.commit_savepoint();
                                    staged.maps.identities.commit_savepoint();
                                    system_ops.push(SystemOp::Threshold {
                                        command: cmd_obj.take().unwrap(),
                                    });
                                }
                                tx_dirty.extend(cmd_dirty);
                                result = r_opt;
                            }
                            Err(err) => {
                                if let Some((prev_e, prev_acc, prev_hist)) = saved_cmd_state {
                                    staged.maps.smt.rollback_savepoint();
                                    staged.maps.identities.rollback_savepoint();
                                    e = prev_e;
                                    *accounting = prev_acc;
                                    staged.history = prev_hist;
                                    let dropped = cmd_obj.take().unwrap();
                                    if let Some(ref mut fc) = filter_ctx {
                                        if err.starts_with("DEFER:") {
                                            fc.deferred_threshold_keys.push(dropped.pool_key());
                                        } else {
                                            fc.stale_threshold_keys.push(dropped.pool_key());
                                        }
                                    }
                                } else {
                                    return Err(err);
                                }
                            }
                        }
                    }
                    if e.current().is_some() && new_height >= e.attempt_deadline && result.is_none()
                    {
                        e.close()?;
                    }
                    if result.is_none() && new_height == until {
                        result = Some(Err("ORDER_EXPIRED".to_string()));
                    } else if result.is_none()
                        && slot == ThresholdKeySlot::VetKd
                        && e.derivation.is_none()
                        && accounting.master.used >= accounting.master.limit
                    {
                        result = Some(Err("MASTER_EXHAUSTED".to_string()));
                    }
                }
                if invalid && cmd_obj.is_some() || new_height > until && cmd_obj.is_some() {
                    return Err("command for stale or revoked order".into());
                }
                if let Some(key) = registered_key {
                    if e.next_attempt != initial_attempt || result.is_some() {
                        if e.next_attempt != initial_attempt {
                            let master = staged
                                .maps
                                .masters
                                .get_mut(&key)
                                .ok_or("UNKNOWN_VETKD_MASTER")?;
                            master.record_attempt(&e)?;
                        }
                        if result.is_some() {
                            let (now_coord, _) =
                                crate::pq_vetkd::lifecycle::vetkd_limit_coordinate(
                                    block.stake_time.clocked,
                                    new_height,
                                    timestamp_unix_ms,
                                );
                            let slot_expired = staged.maps.settle_reservation_slot_for_order(
                                &call,
                                &e,
                                now_coord,
                                &mut tx_dirty.beacon_entries,
                            );
                            let master = staged
                                .maps
                                .masters
                                .get_mut(&key)
                                .ok_or("UNKNOWN_VETKD_MASTER")?;
                            master.settle_order(&e, slot_expired)?;
                        }
                        if result.as_ref().is_some_and(Result::is_err) {
                            if let Some(marker) = spent_scheduled_pulse(&call, &e) {
                                let key = marker.state_key();
                                staged.maps.beacon_entries.insert(key, marker);
                                tx_dirty.beacon_entries.insert(key);
                            }
                        }
                        tx_dirty.vetkd_masters.insert(key);
                    }
                }
                if let Some(rec) = result {
                    if registered_key.is_none() {
                        accounting.settle_vetkd(&e)?;
                    }
                    tx_dirty.syscalls.insert(id);
                    outcomes.insert(id, rec);
                    *call.execution_mut() = Some(e);
                    ready_syscalls.push(call);
                } else {
                    if call.execution() != Some(&e) {
                        tx_dirty.syscalls.insert(id);
                    }
                    *call.execution_mut() = Some(e);
                    staged.queued.push(call);
                }
            }
            for tag in 1..=3 {
                let Some(full_cmd) = commands.remove(&(0, tag)) else {
                    continue;
                };
                let is_filtering_cmd = filter_ctx.is_some();
                let prev_grant_state = is_filtering_cmd.then(|| {
                    (
                        staged.next_call_id,
                        staged.accounting.clone(),
                        staged.queued.len(),
                    )
                });
                let grant_res: Result<u64, String> = (|| {
                    let Action::AuthorizeCommitteeSelfTest { grant } = &full_cmd.action else {
                        return Err("invalid self-test command".into());
                    };
                    let slot = grant.target.slot;
                    if self.pending_syscalls.iter().any(|q| {
                        q.execution()
                            .filter(|e| new_height <= e.context.expires_at_height)
                            .and_then(|e| e.self_test.as_ref())
                            .is_some_and(|t| t.slot == slot)
                    }) {
                        return Err("test already pending".into());
                    }
                    let state = staged
                        .maps
                        .committee_epochs
                        .get(&slot)
                        .ok_or("missing self-test slot")?;
                    if self.committee_epochs.get(&slot) != Some(state) {
                        return Err("test target must be finalized".into());
                    }
                    let target =
                        crate::threshold::candidate(state, grant.target.rotation, new_height)?;
                    if target.members.values().any(|a| {
                        staged
                            .maps
                            .accounts
                            .get(a)
                            .is_none_or(|x| x.signer_bond() < MIN_L2_SIGNER_BOND_UQTN)
                    }) {
                        return Err("ineligible self-test committee".into());
                    }
                    let test_regs = member_registrations_raw(
                        state.members.values().chain(target.members.values()),
                        &staged.maps.l2_signers,
                    );
                    grant.verify_with_mode(
                        &self.chain_id,
                        new_height,
                        &staged.accounting,
                        state,
                        &test_regs,
                        &self.vetkd_mpk,
                        witness_free_replay,
                    )?;
                    let id = allocate_call_id(&mut staged.next_call_id)?;
                    staged.queued.push(grant.enqueue(
                        &self.chain_id,
                        new_height,
                        id,
                        &mut staged.accounting,
                    )?);
                    if is_filtering_cmd
                        && stage1_new_vetkd_count > 0
                        && (staged.accounting.master.retired
                            || staged
                                .accounting
                                .master
                                .used
                                .saturating_add(stage1_new_vetkd_count)
                                > staged.accounting.master.limit)
                    {
                        return Err("DEFER:MASTER_HEADROOM_RESERVED".into());
                    }
                    Ok(id)
                })();
                match grant_res {
                    Ok(id) => {
                        tx_dirty.syscalls.insert(id);
                        if is_filtering_cmd {
                            system_ops.push(SystemOp::Threshold { command: full_cmd });
                        }
                    }
                    Err(err) => {
                        if let Some((prev_id, prev_acc, prev_len)) = prev_grant_state {
                            staged.next_call_id = prev_id;
                            staged.accounting = prev_acc;
                            staged.queued.truncate(prev_len);
                            if let Some(ref mut fc) = filter_ctx {
                                if err.starts_with("DEFER:") {
                                    fc.deferred_threshold_keys.push(full_cmd.pool_key());
                                } else {
                                    fc.stale_threshold_keys.push(full_cmd.pool_key());
                                }
                            }
                        } else {
                            return Err(err);
                        }
                    }
                }
            }
            staged
                .accounting
                .spent_bundles
                .retain(|(tag, _, epoch), _| {
                    staged
                        .maps
                        .committee_epochs
                        .values()
                        .any(|s| s.key_slot.tag_byte() == *tag && *epoch >= s.epoch)
                });
            if !commands.is_empty() {
                if let Some(ref mut fc) = filter_ctx {
                    for (k, _) in commands {
                        fc.stale_threshold_keys.push(k);
                    }
                } else {
                    return Err("unknown, terminal or unfinalized order".into());
                }
            }
            if staged
                .queued
                .iter()
                .filter(|q| {
                    q.execution().is_none_or(|e| {
                        e.crl.is_none() && e.self_test.is_none() && e.beacon_round.is_none()
                    })
                })
                .count()
                > MAX_PENDING
            {
                return Err("threshold backlog full".into());
            }
            for call in &mut staged.queued {
                if call.enqueued_height() != new_height || call.execution().is_some() {
                    continue;
                }
                let (spec, valid) = match staged.specs.remove(&call.call_id()) {
                    Some((spec, valid)) => (Some(spec), valid),
                    None => (None, u64::MAX),
                };
                let fee = staged
                    .payers
                    .remove(&call.call_id())
                    .ok_or("missing order fee")?;
                let keyed = staged.keyed_orders.remove(&call.call_id());
                let scoped = keyed.map(|(key, _)| {
                    staged
                        .maps
                        .masters
                        .get(&key)
                        .unwrap()
                        .order_accounting(&staged.accounting)
                });
                call.enqueue(
                    &self.chain_id,
                    scoped.as_ref().unwrap_or(&staged.accounting),
                    &self.ica_transcript.pk_bytes,
                    spec,
                    valid,
                    fee,
                )?;
                call.execution_mut().as_mut().unwrap().registered_hold =
                    keyed.map(|(_, hold)| hold);
            }
            // A caller can keep only one derivation order in flight, including
            // paid-by-another-account requests and the gaps between attempts.
            let mut callers = BTreeSet::new();
            for call in &staged.queued {
                if matches!(call, QueuedThresholdSyscall::VetKdDerive { .. })
                    && call
                        .execution()
                        .is_none_or(|e| e.self_test.is_none() && e.beacon_round.is_none())
                    && !callers.insert(call.caller_account())
                {
                    return Err("vetKD order already pending for caller".into());
                }
            }
        } else {
            if self
                .pending_syscalls
                .iter()
                .any(|c| c.execution().is_some())
            {
                return Err("Simplex orders cannot use direct signing".into());
            }
            ready_syscalls.clone_from(&self.pending_syscalls);
            tx_dirty
                .syscalls
                .extend(ready_syscalls.iter().map(QueuedThresholdSyscall::call_id));
        }

        Ok(ReadyCalls {
            calls: ready_syscalls,
            outcomes,
        })
    }
}
