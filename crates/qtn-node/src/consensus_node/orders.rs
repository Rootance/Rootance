use super::*;

impl QtnConsensusState {
    /// Returns a read-only summary of all currently pending threshold syscalls and active vetKD
    /// perturbation-pool headroom for autonomous restartable order drivers (`B12`).
    pub fn pending_threshold_orders_summary(&self) -> serde_json::Value {
        let vetkd_epoch = self
            .canonical_chain
            .committee_epochs
            .get(&qtn_core::committee::ThresholdKeySlot::VetKd)
            .map(|s| s.epoch)
            .unwrap_or(1);
        let vetkd_threshold = self
            .canonical_chain
            .committee_epochs
            .get(&qtn_core::committee::ThresholdKeySlot::VetKd)
            .map(|s| s.threshold)
            .unwrap_or(self.canonical_chain.vetkd_mpk.threshold);
        let remaining_slots = self
            .canonical_chain
            .threshold_accounting
            .vetkd_epoch_remaining_slots(vetkd_epoch);
        let usage = &self.canonical_chain.threshold_accounting;
        let budget = usage.vetkd_budget().ok().flatten().map(|b| {
            serde_json::json!({
                "master_key_id": hex::encode(*b.key_id), "used": b.used, "scheduled": b.scheduled,
                "targeted": b.targeted, "pending": b.pending, "maintenance": b.maintenance,
                "recovery": b.recovery, "free": b.free().ok(), "used_new": b.used_new,
                "state_key": hex::encode(qtn_core::state_delta::vetkd_budget_state_key(&b.key_id)),
            })
        });
        let orders: Vec<serde_json::Value> = self
            .canonical_chain
            .pending_syscalls
            .iter()
            .map(|call| {
                let exec = call.execution();
                let (kind, scope, identity) = match call {
                    qtn_core::chain_kernel::QueuedThresholdSyscall::VetKdDerive {
                        enforced_scope,
                        identity,
                        ..
                    } => ("vetkd_derive", Some(enforced_scope.as_str()), Some(identity.as_str())),
                    qtn_core::chain_kernel::QueuedThresholdSyscall::ThresholdX509Sign { .. } => {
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
                        .and_then(|e| self.canonical_chain.vetkd_masters.get(&*e.context.key_id))
                        .map_or(
                            self.canonical_chain.threshold_accounting.vetkd_epoch_pool_capacity(vetkd_epoch),
                            |rec| rec.pool_capacity(),
                        ),
                    "remaining_slots": exec.filter(|e| e.registered_hold.is_some())
                        .and_then(|e| self.canonical_chain.vetkd_masters.get(&*e.context.key_id))
                        .map_or(remaining_slots, |rec| rec.pool_capacity().saturating_sub(rec.epoch_slots_used.get(&vetkd_epoch).copied().unwrap_or(0))),
                    "issuer_threshold": exec.filter(|_| kind == "x509_sign")
                        .and_then(|e| self.canonical_chain.committee_epochs.get(&e.context.key_slot)).map(|s| s.threshold),
                    "signing_batch": exec.and_then(|e| e.signing.as_ref()).map(|s| serde_json::json!({
                        "bundle_id": s.manifest.bundle_id,
                        "batch": s.batch.batch_idx,
                        "context_hex": qtn_zk::threshold::hash("BatchContext", &s.batch).ok().map(hex::encode),
                        "lock_hex": s.lock.as_ref().and_then(|l| qtn_zk::threshold::hash("SigningDecision", l).ok()).map(hex::encode)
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
                        .and_then(|d| qtn_zk::threshold::hash("VetKdDecision", d).ok()).map(hex::encode),
                    "active_signers": active_signers,
                })
            })
            .collect();
        let cur_h = self.canonical_chain.height;
        let open_challenges: Vec<serde_json::Value> = self
            .canonical_chain
            .threshold_history
            .open_vetkd_challenge_ids()
            .filter_map(|anchor_id| {
                let rec = self.canonical_chain.threshold_history.get(anchor_id)?;
                if cur_h > rec.until {
                    return None;
                }
                let qtn_core::threshold_history::EvidenceRecord::VetKdDelivery {
                    derivation_anchor,
                    response_deadline_height,
                    proven_signers,
                    resolved,
                    ..
                } = &rec.body
                else {
                    return None;
                };
                if *resolved
                    || *response_deadline_height == 0
                    || cur_h > *response_deadline_height
                {
                    return None;
                }
                let signers = self
                    .canonical_chain
                    .threshold_history
                    .get(derivation_anchor)
                    .and_then(|drec| match &drec.body {
                        qtn_core::threshold_history::EvidenceRecord::Derivation {
                            derivation,
                            ..
                        } => Some(derivation.signers.clone()),
                        _ => None,
                    })?;
                Some(serde_json::json!({
                    "delivery_anchor_hex": hex::encode(**anchor_id),
                    "response_deadline_height": response_deadline_height,
                    "signers": signers,
                    "proven_signers": proven_signers,
                }))
            })
            .collect();
        let vetkd_masters: Vec<serde_json::Value> = self
            .canonical_chain
            .vetkd_masters
            .values()
            .map(|rec| {
                let cap = rec.pool_capacity();
                let used = rec
                    .epoch_slots_used
                    .get(&vetkd_epoch)
                    .copied()
                    .unwrap_or(0);
                let is_retired = matches!(
                    rec.status,
                    qtn_core::pq_vetkd::lifecycle::MasterLifecycleStatus::Retired { .. }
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
            "vetkd_epoch": vetkd_epoch,
            "vetkd_master_retired": self.canonical_chain.threshold_accounting.master.retired,
            "vetkd_budget": budget,
            "vetkd_capacity": self.canonical_chain.threshold_accounting.vetkd_epoch_pool_capacity(vetkd_epoch),
            "vetkd_threshold": vetkd_threshold,
            "vetkd_members": self.canonical_chain.committee_epochs
                .get(&qtn_core::committee::ThresholdKeySlot::VetKd)
                .map(|st| st.members.keys().copied().collect::<Vec<_>>()),
            "vetkd_epoch_remaining_slots": remaining_slots,
            "vetkd_masters": vetkd_masters,
            "pending_orders": orders,
            "open_vetkd_challenges": open_challenges,
        })
    }

    /// A relay may forward signatures but cannot authorize a transition.
    /// Verify outside the consensus mutex and admit only against that exact tip.
    pub fn submit_threshold(
        state: &Mutex<Self>,
        cmd: qtn_core::threshold::Command,
    ) -> Result<bool, String> {
        enum PreflightContext {
            SelfTest {
                chain_id: String,
                height: u64,
                accounting: qtn_core::threshold::Accounting,
                committee: qtn_core::committee::CommitteeEpochState,
                regs: BTreeMap<AccountId, qtn_core::committee::L2SignerRegistration>,
            },
            Order {
                height: u64,
                call: qtn_core::chain_kernel::QueuedThresholdSyscall,
                committee: qtn_core::committee::CommitteeEpochState,
                registrations: BTreeMap<AccountId, qtn_core::committee::L2SignerRegistration>,
                accounting: qtn_core::threshold::Accounting,
                order_master: Option<qtn_core::pq_vetkd::PqVetKdMasterPublicKey>,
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
            let eligible_reg = |id: AccountId, mut reg: qtn_core::committee::L2SignerRegistration| {
                let bonded = c
                    .accounts
                    .get(&id)
                    .is_some_and(|a| a.signer_bond() >= qtn_core::chain_kernel::MIN_L2_SIGNER_BOND_UQTN);
                reg.active &= bonded;
                (id, reg)
            };

            let ctx = if let qtn_core::threshold::Action::AuthorizeCommitteeSelfTest { grant } =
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
                    .map(|test| qtn_core::threshold::candidate(base_comm, test.rotation, height))
                    .transpose()?;
                let registered = e
                    .registered_hold
                    .map(|_| {
                        c.vetkd_masters
                            .get(&*e.context.key_id)
                            .ok_or("UNKNOWN_VETKD_MASTER")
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
                if let (Some(crl), qtn_core::threshold::Action::DeliverSigningReceipt { .. }) =
                    (&e.crl, &cmd.action)
                {
                    let entries = qtn_core::orders::CrlOrder::entries_at(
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
                Arc::clone(&st.template.vetkd_mpk),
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
                if let qtn_core::threshold::Action::AuthorizeCommitteeSelfTest { grant } =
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
                let roster = qtn_core::threshold::Roster {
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

    fn may_enqueue(&self, cmd: &qtn_core::threshold::Command) -> Result<bool, String> {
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
        order: &qtn_core::threshold::GatewayOrder,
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
        order: qtn_core::threshold::GatewayOrder,
    ) -> Result<bool, String> {
        let id = order.request.signing_digest();
        let (expected_tip, chain_id, sender_accts, q4, proposer, view, fallback_entropy) = {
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
                let acct = st
                    .canonical_chain
                    .accounts
                    .get(&tx.sender)
                    .cloned()
                    .ok_or("unknown order sender")?;
                sender_accts.insert(tx.sender, acct);
            }
            (
                st.tip_digest,
                st.canonical_chain.chain_id.clone(),
                sender_accts,
                st.canonical_chain
                    .qvsp_economics()
                    .and_then(|q| q.q4_at(st.canonical_chain.height.saturating_add(1))),
                st.proposer_account_for(&pk),
                view,
                st.fallback_proposal_entropy(st.tip_epoch, view, &st.tip_digest),
            )
        };
        for tx in std::iter::once(&order.request).chain(order.fee.as_ref()) {
            QuantumTrustChain::verify_auth_at(&chain_id, &sender_accts, tx, q4)?;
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
        let next_ts = st.next_proposal_timestamp_ms(st.canonical_chain.last_block_timestamp_ms);
        let randao_pair = st.canonical_chain.accounts.get(&proposer).map(|acct| {
            qtn_core::chain_kernel::derive_randao_step(
                &st.randao_master_seed,
                &st.canonical_chain.chain_id,
                proposer,
                acct.randao_nonce,
            )
        });
        let _ = st
            .canonical_chain
            .prepare_simplex_block_speculative_with_randao(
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
                false,
            )?;
        st.order_pool.insert(id, order);
        st.order_revision = st.order_revision.wrapping_add(1);
        st.wake_proposer();
        Ok(true)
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
