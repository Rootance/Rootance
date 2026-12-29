use super::*;

impl ConsensusState {
    /// Returns a read-only summary of all currently pending threshold syscalls and active TKD
    /// perturbation-pool headroom for autonomous restartable order drivers (`B12`).
    pub fn pending_threshold_orders_summary(&self) -> serde_json::Value {
        let tkd_epoch = self
            .canonical_chain
            .committee_epochs
            .get(&rta_core::committee::ThresholdKeySlot::Tkd)
            .map(|s| s.epoch)
            .unwrap_or(1);
        let tkd_threshold = self
            .canonical_chain
            .committee_epochs
            .get(&rta_core::committee::ThresholdKeySlot::Tkd)
            .map(|s| s.threshold)
            .unwrap_or(self.canonical_chain.tkd_mpk.threshold);
        let remaining_slots = self
            .canonical_chain
            .threshold_accounting
            .tkd_epoch_remaining_slots(tkd_epoch);
        let usage = &self.canonical_chain.threshold_accounting;
        let budget = usage.tkd_budget().ok().flatten().map(|b| {
            serde_json::json!({
                "master_key_id": hex::encode(*b.key_id), "used": b.used, "scheduled": b.scheduled,
                "targeted": b.targeted, "pending": b.pending, "maintenance": b.maintenance,
                "recovery": b.recovery, "free": b.free().ok(), "used_new": b.used_new,
                "state_key": hex::encode(rta_core::state_delta::tkd_budget_state_key(&b.key_id)),
            })
        });
        let orders: Vec<serde_json::Value> = self
            .canonical_chain
            .pending_syscalls
            .iter()
            .map(|call| {
                let exec = call.execution();
                let (kind, scope, identity) = match call {
                    rta_core::chain_kernel::QueuedThresholdSyscall::TkdDerive {
                        enforced_scope,
                        identity,
                        ..
                    } => ("tkd_derive", Some(enforced_scope.as_str()), Some(identity.as_str())),
                    rta_core::chain_kernel::QueuedThresholdSyscall::ThresholdX509Sign { .. } => {
                        ("x509_sign", None, None)
                    }
                };
                let (
                    expires_at_height,
                    beacon_round,
                    attempt,
                    attempt_deadline,
                    active_authorization_id_hex,
                    active_signers,
                ) = match exec {
                    Some(e) => (
                        e.context.expires_at_height,
                        e.beacon_round,
                        e.next_attempt,
                        e.attempt_deadline,
                        e.derivation
                            .as_ref()
                            .map(|d| hex::encode(*d.attempt.authorization_id)),
                        e.derivation.as_ref().map(|d| d.signers.clone()),
                    ),
                    None => (0, None, 0, 0, None, None),
                };
                serde_json::json!({
                    "call_id": call.call_id(),
                    "kind": kind,
                    "signing_purpose": exec.and_then(|e| (kind == "x509_sign").then_some(
                        if e.crl.is_some() { "crl" } else if e.self_test.is_some() { "self_test" } else { "leaf" }
                    )),
                    "key_slot": exec.map(|e| e.context.key_slot.tag_byte()),
                    "key_id": exec.map(|e| hex::encode(*e.context.key_id)),
                    "pool_capacity": exec.filter(|e| e.registered_hold.is_some())
                        .and_then(|e| self.canonical_chain.tkd_masters.get(&*e.context.key_id))
                        .map_or(
                            self.canonical_chain.threshold_accounting.tkd_epoch_pool_capacity(tkd_epoch),
                            |rec| rec.pool_capacity(),
                        ),
                    "remaining_slots": exec.filter(|e| e.registered_hold.is_some())
                        .and_then(|e| self.canonical_chain.tkd_masters.get(&*e.context.key_id))
                        .map_or(remaining_slots, |rec| rec.pool_capacity().saturating_sub(rec.epoch_slots_used.get(&tkd_epoch).copied().unwrap_or(0))),
                    "issuer_threshold": exec.filter(|_| kind == "x509_sign")
                        .and_then(|e| self.canonical_chain.committee_epochs.get(&e.context.key_slot)).map(|s| s.threshold),
                    "signing_batch": exec.and_then(|e| e.signing.as_ref()).map(|s| serde_json::json!({
                        "bundle_id": s.manifest.bundle_id,
                        "batch": s.batch.batch_idx,
                        "context_hex": rta_zk::threshold::hash("BatchContext", &s.batch).ok().map(hex::encode),
                        "lock_hex": s.lock.as_ref().and_then(|l| rta_zk::threshold::hash("SigningDecision", l).ok()).map(hex::encode)
                    })),
                    "enqueued_height": call.enqueued_height(),
                    "expires_at_height": expires_at_height,
                    "beacon_round": beacon_round,
                    "enforced_scope": scope,
                    "identity": identity,
                    "next_attempt": attempt,
                    "attempt_deadline": attempt_deadline,
                    "active_authorization_id_hex": active_authorization_id_hex,
                    "active_decision_hex": exec.and_then(|e| e.derivation.as_ref())
                        .and_then(|d| rta_zk::threshold::hash("TkdDecision", d).ok()).map(hex::encode),
                    "active_signers": active_signers,
                })
            })
            .collect();
        let cur_h = self.canonical_chain.height;
        let open_challenges: Vec<serde_json::Value> = self
            .canonical_chain
            .threshold_history
            .open_tkd_challenge_ids()
            .filter_map(|anchor_id| {
                let rec = self.canonical_chain.threshold_history.get(anchor_id)?;
                if cur_h > rec.until {
                    return None;
                }
                let rta_core::threshold_history::EvidenceRecord::TkdDelivery {
                    derivation_anchor,
                    response_deadline_height,
                    response_deadline_unix_ms,
                    proven_signers,
                    resolved,
                    ..
                } = &rec.body
                else {
                    return None;
                };
                let expired = if self.canonical_chain.genesis_unix_ms > 0
                    && *response_deadline_unix_ms > 0
                {
                    self.canonical_chain.last_block_timestamp_ms >= *response_deadline_unix_ms
                } else {
                    cur_h > *response_deadline_height
                };
                if *resolved || *response_deadline_height == 0 || expired {
                    return None;
                }
                let signers = self
                    .canonical_chain
                    .threshold_history
                    .get(derivation_anchor)
                    .and_then(|drec| match &drec.body {
                        rta_core::threshold_history::EvidenceRecord::Derivation {
                            derivation,
                            ..
                        } => Some(derivation.signers.clone()),
                        _ => None,
                    })?;
                Some(serde_json::json!({
                    "delivery_anchor_hex": hex::encode(**anchor_id),
                    "response_deadline_height": response_deadline_height,
                    "response_deadline_unix_ms": response_deadline_unix_ms,
                    "signers": signers,
                    "proven_signers": proven_signers,
                }))
            })
            .collect();
        let tkd_masters: Vec<serde_json::Value> = self
            .canonical_chain
            .tkd_masters
            .values()
            .map(|rec| {
                let cap = rec.pool_capacity();
                let used = rec
                    .epoch_slots_used
                    .get(&tkd_epoch)
                    .copied()
                    .unwrap_or(0);
                let is_retired = matches!(
                    rec.status,
                    rta_core::pq_tkd::lifecycle::MasterLifecycleStatus::Retired { .. }
                );
                serde_json::json!({
                    "key_id": hex::encode(*rec.master_key_id),
                    "activated_epoch": rec.activated_epoch,
                    "pool_capacity": cap,
                    "remaining_slots": cap.saturating_sub(used),
                    "retired": is_retired,
                    "status": format!("{:?}", rec.status),
                })
            })
            .collect();
        serde_json::json!({
            "chain_id": self.canonical_chain.chain_id,
            "height": self.canonical_chain.height,
            "tkd_epoch": tkd_epoch,
            "tkd_master_retired": self.canonical_chain.threshold_accounting.master.retired,
            "tkd_budget": budget,
            "tkd_capacity": self.canonical_chain.threshold_accounting.tkd_epoch_pool_capacity(tkd_epoch),
            "tkd_threshold": tkd_threshold,
            "tkd_members": self.canonical_chain.committee_epochs
                .get(&rta_core::committee::ThresholdKeySlot::Tkd)
                .map(|st| st.members.keys().copied().collect::<Vec<_>>()),
            "tkd_epoch_remaining_slots": remaining_slots,
            "tkd_masters": tkd_masters,
            "pending_orders": orders,
            "open_tkd_challenges": open_challenges,
        })
    }

    /// A relay may forward signatures but cannot authorize a transition.
    /// Verify outside the consensus mutex and admit only against that exact tip.
    pub fn submit_threshold(
        state: &Mutex<Self>,
        cmd: rta_core::threshold::Command,
    ) -> Result<bool, String> {
        enum PreflightContext {
            SelfTest {
                chain_id: String,
                height: u64,
                accounting: rta_core::threshold::Accounting,
                committee: rta_core::committee::CommitteeEpochState,
                regs: BTreeMap<AccountId, rta_core::committee::L2SignerRegistration>,
            },
            Order {
                height: u64,
                call: rta_core::chain_kernel::QueuedThresholdSyscall,
                committee: rta_core::committee::CommitteeEpochState,
                registrations: BTreeMap<AccountId, rta_core::committee::L2SignerRegistration>,
                accounting: rta_core::threshold::Accounting,
                order_master: Option<rta_core::pq_tkd::PqTkdMasterPublicKey>,
                tbs: Option<Vec<u8>>,
            },
        }

        let (expected_tip, master, preflight_ctx) = {
            let st = state.lock().map_err(|_| "consensus unavailable")?;
            if !st.may_enqueue(&cmd)? {
                return Ok(false);
            }
            let c = &st.canonical_chain;
            let height = c.height.checked_add(1).ok_or("height overflow")?;
            let eligible_reg = |id: AccountId, mut reg: rta_core::committee::L2SignerRegistration| {
                let bonded = c
                    .accounts
                    .get(&id)
                    .is_some_and(|a| a.signer_bond() >= rta_core::chain_kernel::MIN_L2_SIGNER_BOND_URTA);
                reg.active &= bonded;
                (id, reg)
            };

            let ctx = if let rta_core::threshold::Action::AuthorizeCommitteeSelfTest { grant } =
                &cmd.action
            {
                let slot = grant.target.slot;
                if cmd.call_id != 0
                    || c.pending_syscalls.iter().any(|q| {
                        q.execution()
                            .and_then(|e| e.self_test.as_ref())
                            .is_some_and(|t| t.slot == slot)
                    })
                {
                    return Err("invalid or duplicate ceremony grant".into());
                }
                let committee = c
                    .committee_epochs
                    .get(&slot)
                    .cloned()
                    .ok_or("missing committee")?;
                let regs = c
                    .l2_signers
                    .iter()
                    .map(|(&id, r)| eligible_reg(id, r.clone()))
                    .collect();
                PreflightContext::SelfTest {
                    chain_id: c.chain_id.clone(),
                    height,
                    accounting: c.threshold_accounting.clone(),
                    committee,
                    regs,
                }
            } else {
                let call = c
                    .pending_syscalls
                    .iter()
                    .find(|q| q.call_id() == cmd.call_id)
                    .cloned()
                    .ok_or("unknown threshold order")?;
                let e = call.execution().ok_or("inactive threshold order")?;
                let slot = e.context.key_slot;
                let base_comm = c
                    .committee_epochs
                    .get(&slot)
                    .ok_or("inactive committee")?;
                let projected = e
                    .self_test
                    .as_ref()
                    .map(|test| rta_core::threshold::candidate(base_comm, test.rotation, height))
                    .transpose()?;
                let registered = e
                    .registered_hold
                    .map(|_| {
                        c.tkd_masters
                            .get(&*e.context.key_id)
                            .ok_or("UNKNOWN_TKD_MASTER")
                    })
                    .transpose()?;
                let committee = match registered {
                    Some(rec) => rec.order_committee_for_call(base_comm, &call)?,
                    None => projected.unwrap_or_else(|| base_comm.clone()),
                };
                let accounting = registered.map_or_else(
                    || c.threshold_accounting.clone(),
                    |rec| rec.order_accounting(&c.threshold_accounting),
                );
                let order_master = registered.map(|rec| rec.mpk.clone());
                let members: BTreeSet<_> = committee.members.values().copied().collect();
                let registrations = c
                    .l2_signers
                    .iter()
                    .filter(|(k, _)| members.contains(k))
                    .map(|(&id, r)| eligible_reg(id, r.clone()))
                    .collect();
                let mut tbs = None;
                if let (Some(crl), rta_core::threshold::Action::DeliverSigningReceipt { .. }) =
                    (&e.crl, &cmd.action)
                {
                    let entries = rta_core::orders::CrlOrder::entries_at(
                        &c.cert_registry,
                        &crl.issuer_ski,
                        e.context.enqueued_height,
                    )?;
                    tbs = Some(crl.reconstruct(&entries)?);
                }
                PreflightContext::Order {
                    height,
                    call,
                    committee,
                    registrations,
                    accounting,
                    order_master,
                    tbs,
                }
            };
            (
                st.tip_digest,
                Arc::clone(&st.template.tkd_mpk),
                ctx,
            )
        };

        match preflight_ctx {
            PreflightContext::SelfTest {
                chain_id,
                height,
                accounting,
                committee,
                regs,
            } => {
                if let rta_core::threshold::Action::AuthorizeCommitteeSelfTest { grant } =
                    &cmd.action
                {
                    grant.verify(
                        &chain_id,
                        height,
                        &accounting,
                        &committee,
                        &regs,
                        &master,
                    )?;
                }
            }
            PreflightContext::Order {
                height,
                call,
                committee,
                registrations,
                accounting,
                order_master,
                tbs,
            } => {
                let roster = rta_core::threshold::Roster {
                    state: &committee,
                    registrations: &registrations,
                };
                cmd.preflight(
                    height,
                    &call,
                    &roster,
                    &accounting,
                    tbs.as_deref(),
                    order_master.as_ref().unwrap_or(&master),
                )?;
            }
        }

        let mut st = state.lock().map_err(|_| "consensus unavailable")?;
        if st.tip_digest != expected_tip {
            return Err("head advanced, retry against new order".into());
        }
        if !st.may_enqueue(&cmd)? {
            return Ok(false);
        }
        st.threshold_pool.insert(cmd.pool_key(), cmd);
        st.threshold_revision = st.threshold_revision.wrapping_add(1);
        st.wake_proposer();
        Ok(true)
    }

    fn may_enqueue(&self, cmd: &rta_core::threshold::Command) -> Result<bool, String> {
        if let Some(current) = self.threshold_pool.get(&cmd.pool_key()) {
            if current == cmd {
                return Ok(false);
            }
            if current.priority() >= cmd.priority() {
                return Err("equal or higher priority action already queued".into());
            }
        } else if self.threshold_pool.len() >= MAX_THRESHOLD_POOL_CMDS {
            return Err("threshold queue full".into());
        }
        Ok(true)
    }

    pub(super) fn check_order_capacity(
        &self,
        order: &rta_core::threshold::GatewayOrder,
    ) -> Result<(), String> {
        for tx in std::iter::once(&order.request).chain(&order.fee) {
            if self.order_pool.values().any(|other| {
                std::iter::once(&other.request)
                    .chain(&other.fee)
                    .any(|t| t.sender == tx.sender && t.nonce == tx.nonce)
            }) {
                return Err("conflicting queued order nonce".into());
            }
        }
        if self.order_pool.len() >= MAX_GATEWAY_ORDER_POOL {
            return Err("gateway queue full".into());
        }
        Ok(())
    }

    pub fn submit_gateway_order(
        state: &Mutex<Self>,
        order: rta_core::threshold::GatewayOrder,
    ) -> Result<bool, String> {
        Self::submit_gateway_order_with_archive(state, None, order)
    }

    pub fn submit_gateway_order_with_archive(
        state: &Mutex<Self>,
        archive: Option<&ArchiveSender>,
        order: rta_core::threshold::GatewayOrder,
    ) -> Result<bool, String> {
        let id = order.request.signing_digest();
        let (
            expected_tip,
            chain_id,
            mut sender_accts,
            q4,
            proposer,
            view,
            fallback_entropy,
            next_ts,
            is_paged,
        ) = {
            let st = state.lock().map_err(|_| "consensus unavailable")?;
            if st.order_pool.contains_key(&id) {
                return Ok(false);
            }
            st.check_order_capacity(&order)?;
            let pk = st
                .scheme
                .signing_key()
                .ok_or("observer cannot propose")?
                .public_key();
            let view = st.tip_view.saturating_add(1);
            let mut sender_accts = BTreeMap::new();
            for tx in std::iter::once(&order.request).chain(order.fee.as_ref()) {
                if let Some(acct) = st.canonical_chain.accounts.get(&tx.sender) {
                    sender_accts.insert(tx.sender, acct.clone());
                }
            }
            (
                st.tip_digest,
                st.canonical_chain.chain_id.clone(),
                sender_accts,
                st.canonical_chain
                    .records_economics()
                    .and_then(|q| q.q4_at(st.canonical_chain.height.saturating_add(1))),
                st.proposer_account_for(&pk),
                view,
                st.fallback_proposal_entropy(st.tip_epoch, view, &st.tip_digest),
                st.next_proposal_timestamp_ms(st.canonical_chain.last_block_timestamp_ms),
                st.canonical_chain.is_paged_mode(),
            )
        };
        let prefetch = if is_paged {
            Some(
                Self::build_paged_block_prefetch_blocking(
                    state,
                    archive,
                    expected_tip,
                    proposer,
                    next_ts,
                    &[],
                    std::slice::from_ref(&order),
                )
                .ok_or("paged state prefetch unavailable, retry against new head")?,
            )
        } else {
            None
        };
        for tx in std::iter::once(&order.request).chain(order.fee.as_ref()) {
            if let std::collections::btree_map::Entry::Vacant(entry) = sender_accts.entry(tx.sender)
            {
                let acct = prefetch
                    .as_ref()
                    .and_then(|pf| pf.accounts.get_borrowed(&tx.sender))
                    .ok_or("unknown order sender")?;
                entry.insert(acct.clone());
            }
            Chain::verify_auth_at(&chain_id, &sender_accts, tx, q4)?;
        }
        let mut st = state.lock().map_err(|_| "consensus unavailable")?;
        if st.tip_digest != expected_tip {
            return Err("head advanced, retry against new order".into());
        }
        if st.order_pool.contains_key(&id) {
            return Ok(false);
        }
        st.check_order_capacity(&order)?;
        let next_h = st
            .canonical_chain
            .height
            .checked_add(1)
            .ok_or("height overflow")?;
        let randao_pair = st.canonical_chain.accounts.get(&proposer).map(|acct| {
            rta_core::chain_kernel::derive_randao_step(
                &st.randao_master_seed,
                &st.canonical_chain.chain_id,
                proposer,
                acct.randao_nonce(),
            )
        });
        let _ = st
            .canonical_chain
            .prepare_simplex_block_speculative_with_randao_mode_hints_and_prefetch(
                proposer,
                next_h,
                next_ts,
                view,
                fallback_entropy,
                randao_pair,
                vec![SystemOp::EnqueueGatewayOrder {
                    order: order.clone(),
                }],
                vec![],
                None,
                prefetch.as_ref(),
                false,
                false,
                None,
            )?;
        st.order_pool.insert(id, order);
        st.order_revision = st.order_revision.wrapping_add(1);
        st.wake_proposer();
        Ok(true)
    }

    fn build_paged_block_prefetch_blocking(
        state: &Mutex<Self>,
        archive: Option<&ArchiveSender>,
        parent_digest: Sha256Digest,
        proposer_account: AccountId,
        timestamp_unix_ms: u64,
        candidate_txs: &[SignedPasskeyTx],
        candidate_orders: &[rta_core::threshold::GatewayOrder],
    ) -> Option<rta_core::chain_kernel::paged_cache::BlockPrefetchContext> {
        use rta_core::chain_kernel::paged_cache::{
            collect_block_prefetch_round2, collect_recovery_execution_round2_keys,
            BlockPrefetchContext,
        };
        use rta_core::mtc_plants::PrefetchedBacking;
        use rta_core::state_delta::{decode_state_db_entry, DecodedStateEntry};

        let (
            tip_height_at_plan,
            mut plan,
            mut acct_map,
            mut app_map,
            mut stake_map,
            mut beacon_map,
            missing_accts,
            missing_apps,
            missing_stakes,
            missing_beacons,
            tot_accts,
            tot_apps,
            tot_stakes,
            tot_beacons,
            strict,
            panic_miss,
        ) = {
            let mut st = state.lock().ok()?;
            st.plan_paged_prefetch_round1(
                parent_digest,
                proposer_account,
                timestamp_unix_ms,
                candidate_txs,
                candidate_orders,
                &[],
            )?
        };

        let mut cold_fetched_accts = Vec::new();
        let mut cold_fetched_apps = Vec::new();
        let mut cold_fetched_stakes = Vec::new();
        let mut cold_fetched_beacons = Vec::new();
        let mut r1_fetch_keys = Vec::with_capacity(
            missing_accts.len()
                + missing_apps.len()
                + missing_stakes.len()
                + missing_beacons.len(),
        );
        r1_fetch_keys.extend(missing_accts.iter().map(|(_, k)| *k));
        r1_fetch_keys.extend_from_slice(&missing_apps);
        r1_fetch_keys.extend(missing_stakes.iter().map(|(_, k)| *k));
        r1_fetch_keys.extend_from_slice(&missing_beacons);
        if !r1_fetch_keys.is_empty() {
            let fetched = query_archive_blocking(archive, |tx| {
                ArchiveRequest::PrefetchRawStates(r1_fetch_keys, tx)
            })?;
            let (acct_part, rest) = fetched.split_at(missing_accts.len());
            let (app_part, rest) = rest.split_at(missing_apps.len());
            let (stake_part, beacon_part) = rest.split_at(missing_stakes.len());
            for ((aid, k), (_, raw_opt)) in missing_accts.iter().zip(acct_part) {
                let decoded = match raw_opt {
                    Some(raw) => match decode_state_db_entry(k, raw).ok()? {
                        DecodedStateEntry::Account(a) => Some(a),
                        _ => None,
                    },
                    None => None,
                };
                cold_fetched_accts.push((*aid, decoded.clone()));
                acct_map.insert(*aid, decoded);
            }
            for (k, raw_opt) in app_part {
                let decoded = match raw_opt {
                    Some(raw) => match decode_state_db_entry(k, raw).ok()? {
                        DecodedStateEntry::App(v) => Some(v),
                        _ => None,
                    },
                    None => None,
                };
                cold_fetched_apps.push((*k, decoded.clone()));
                app_map.insert(*k, decoded);
            }
            for ((sk, _), (_, raw_opt)) in missing_stakes.iter().zip(stake_part) {
                let decoded = match raw_opt {
                    Some(raw) => match decode_state_db_entry(&sk.state_key(), raw).ok()? {
                        DecodedStateEntry::Stake(r) => Some(r),
                        _ => None,
                    },
                    None => None,
                };
                cold_fetched_stakes.push((*sk, decoded.clone()));
                stake_map.insert(*sk, decoded);
            }
            for (bk, raw_opt) in beacon_part {
                let decoded = match raw_opt {
                    Some(raw) => match decode_state_db_entry(bk, raw).ok()? {
                        DecodedStateEntry::BeaconEntry(e) => Some(e),
                        _ => None,
                    },
                    None => None,
                };
                cold_fetched_beacons.push((*bk, decoded.clone()));
                beacon_map.insert(*bk, decoded);
            }
        }

        for _ in 0..2 {
            let (mut extra_apps, mut raw_extra_accts) = collect_block_prefetch_round2(
                app_map
                    .iter()
                    .filter_map(|(k, opt)| opt.as_ref().map(|v| (k, v))),
                candidate_txs,
                candidate_orders,
                &plan.app_keys,
            );
            let (rec_apps, rec_accts) = collect_recovery_execution_round2_keys(
                acct_map
                    .iter()
                    .filter_map(|(id, opt)| opt.as_ref().map(|a| (id, a))),
                candidate_txs,
                &plan.app_keys,
                &plan.account_ids,
            );
            extra_apps.extend(rec_apps);
            raw_extra_accts.extend(rec_accts);
            let extra_accts: BTreeSet<AccountId> = raw_extra_accts
                .into_iter()
                .filter(|id| !plan.account_ids.contains(id))
                .collect();
            if extra_apps.is_empty() && extra_accts.is_empty() {
                break;
            }
            for &ek in &extra_apps {
                plan.app_keys.insert(ek);
            }
            for &aid in &extra_accts {
                plan.account_ids.insert(aid);
            }
            let (hits, misses, acct_hits, acct_misses) = {
                let mut st = state.lock().ok()?;
                st.resolve_paged_prefetch_round2_keys(parent_digest, &extra_apps, &extra_accts)?
            };
            app_map.extend(hits);
            acct_map.extend(acct_hits);
            if !misses.is_empty() || !acct_misses.is_empty() {
                let mut r2_keys = Vec::with_capacity(misses.len() + acct_misses.len());
                r2_keys.extend_from_slice(&misses);
                r2_keys.extend(acct_misses.iter().map(|(_, k)| *k));
                let fetched = query_archive_blocking(archive, |tx| {
                    ArchiveRequest::PrefetchRawStates(r2_keys, tx)
                })?;
                let (app_r2, acct_r2) = fetched.split_at(misses.len());
                for (k, raw_opt) in app_r2 {
                    let decoded = match raw_opt {
                        Some(raw) => match decode_state_db_entry(k, raw).ok()? {
                            DecodedStateEntry::App(v) => Some(v),
                            _ => None,
                        },
                        None => None,
                    };
                    cold_fetched_apps.push((*k, decoded.clone()));
                    app_map.insert(*k, decoded);
                }
                for ((aid, k), (_, raw_opt)) in acct_misses.iter().zip(acct_r2) {
                    let decoded = match raw_opt {
                        Some(raw) => match decode_state_db_entry(k, raw).ok()? {
                            DecodedStateEntry::Account(a) => Some(a),
                            _ => None,
                        },
                        None => None,
                    };
                    cold_fetched_accts.push((*aid, decoded.clone()));
                    acct_map.insert(*aid, decoded);
                }
            }
        }

        if !cold_fetched_accts.is_empty()
            || !cold_fetched_apps.is_empty()
            || !cold_fetched_stakes.is_empty()
            || !cold_fetched_beacons.is_empty()
        {
            if let Ok(mut st) = state.lock() {
                st.warm_paged_cache_from_prefetched(
                    tip_height_at_plan,
                    &cold_fetched_accts,
                    &cold_fetched_apps,
                    &cold_fetched_stakes,
                    &cold_fetched_beacons,
                );
            }
        }

        Some(BlockPrefetchContext {
            accounts: PrefetchedBacking::new(acct_map, tot_accts, strict, panic_miss),
            apps: PrefetchedBacking::new(app_map, tot_apps, strict, panic_miss),
            stake: PrefetchedBacking::new(stake_map, tot_stakes, strict, panic_miss),
            beacon: PrefetchedBacking::new_explicit_paged_audit(
                beacon_map,
                tot_beacons,
                strict,
                panic_miss,
            ),
            expired_checkpoints: plan.expired_checkpoints,
        })
    }

    pub fn head_report(
        &self,
        challenge: [u8; 32],
        action: [u8; 32],
    ) -> Result<crate::authorization::HeadReport, String> {
        let key = self.scheme.signing_key().ok_or("missing validator key")?;
        let mut report = crate::authorization::HeadReport {
            chain_id: self.template.chain_id.clone(),
            height: self.canonical_chain.height,
            digest: ByteArray::new(digest_bytes(&self.tip_digest)),
            challenge: ByteArray::new(challenge),
            action: ByteArray::new(action),
            validator: ByteArray::new(*key.raw_pk_bytes()),
            signature: ByteBuf::new(),
        };
        report.signature = ByteBuf::from(
            key.sign_deterministic(crate::authorization::HEAD_DOMAIN, &report.message()?)
                .as_array()
                .to_vec(),
        );
        Ok(report)
    }
}
