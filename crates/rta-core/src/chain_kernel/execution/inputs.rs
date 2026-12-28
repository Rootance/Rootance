//! Authenticate and execute candidates in order. Only accepted inputs advance the ordinal.
use super::*;

enum ActionPlan {
    Qvsp(crate::qvsp::ExecutionPlan),
    Fraud(crate::threshold_history::Verdict),
    Credentials(credentials::Plan),
    Transfers(transfers::Plan),
    Staking(staking::Plan),
    Certificates(certificates::Plan),
    Rotation(rotation::Plan),
    Disputes(disputes::Plan),
    Derivation(derivation::Plan),
    Beacon(beacon::Plan),
}

impl Chain {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn execute_candidates(
        &self,
        block: &BlockContext<'_>,
        beacon: &BeaconProgress,
        staged: &mut ExecutionOverlay<'_>,
        block_dirty: &mut DirtyStateTracker,
        candidate_txs: Vec<SignedPasskeyTx>,
        tx_auth_hints: Option<&[Option<PreverifiedTxAuth>]>,
        mut filter_ctx: Option<&mut Stage12FilterContext>,
        system_ops: &mut Vec<SystemOp>,
    ) -> Result<(Vec<SignedPasskeyTx>, u64), String> {
        let BlockContext {
            proposer_account,
            stake_time,
            new_height,
            timestamp_unix_ms,
            effective_slot,
            simplex,
            witness_free_replay,
            active_rate,
            ..
        } = *block;
        let mut applied_txs: Vec<SignedPasskeyTx> = Vec::with_capacity(candidate_txs.len());

        let user_count = candidate_txs.len();
        let mut inputs: Vec<_> = candidate_txs.into_iter().map(|tx| (tx, None)).collect();
        for op in system_ops.iter() {
            match op {
                SystemOp::EnqueueGatewayOrder { order } => {
                    if !simplex
                        || !matches!(
                            order.request.payload,
                            SystemPrimitivePayload::CallAppVaultDerive { .. }
                                | SystemPrimitivePayload::CallTimelockDerive { .. }
                                | SystemPrimitivePayload::DeriveTkdIdentityKey { .. }
                                | SystemPrimitivePayload::DeriveTkdByKey { .. }
                                | SystemPrimitivePayload::RequestThresholdX509Cert { .. }
                        )
                    {
                        return Err("invalid gateway order".into());
                    }
                    inputs.push((order.request.clone(), order.fee.clone()));
                }
                SystemOp::SubmitBeaconSeed { round, account, .. }
                | SystemOp::SubmitEphemeralBeaconSeed { round, account, .. } => {
                    if simplex && *account != proposer_account {
                        return Err(format!(
                            "BEACON_SEED_ACCOUNT_MUST_MATCH_PROPOSER: seed contributor {} != block proposer {}",
                            account, proposer_account
                        ));
                    }
                    // `R2-TB-01`: Enforce frozen collection window against the EXACT executing
                    // `(new_height, effective_slot)` on proposer system ops as well!
                    if self.is_beacon_round_frozen_at(*round, new_height, effective_slot) {
                        return Err(format!(
                            "BEACON_ROUND_COLLECTION_FROZEN: proposer beacon seed for round {} submitted at/after trigger height {} / slot {}",
                            round, new_height, effective_slot
                        ));
                    }
                    staged.submitted_rounds.insert(*round);
                }
                _ => {}
            }
        }
        // Orders already in the journal are inputs too, but must never be appended again.
        let candidate_order_start = inputs.len();
        if let Some(fc) = &mut filter_ctx {
            inputs.extend(
                std::mem::take(&mut fc.candidate_gateway_orders)
                    .into_iter()
                    .map(|order| (order.request, order.fee)),
            );
        }

        let q4 = staged.qvsp.and_then(|q| q.q4_at(new_height));
        let preverified_inputs = (!witness_free_replay
            && (inputs.len() >= 2
                || tx_auth_hints.is_some()
                || inputs.iter().any(|(tx, _)| tx.qvsp_witness.is_some())))
        .then(|| {
            self.preverify_stage1_inputs_parallel(
                &inputs,
                &staged.maps.accounts,
                tx_auth_hints,
                q4,
            )
        });
        let mut mutated_cred_accounts: BTreeSet<AccountId> = BTreeSet::new();
        let mut accepted_ordinal: usize = 0;
        let mut background_count = 0usize;
        let mut reveal_count = 0usize;
        let mut block_total_threshold_orders = 0usize;
        let mut block_x509_admissions = 0usize;
        let mut block_tkd_admissions_by_bucket: BTreeMap<[u8; 32], usize> = BTreeMap::new();
        let q1_active = self.qvsp.is_some_and(|q| q.q1_active(new_height));
        let mut stage1_new_tkd_count: u64 = 0;
        let (mut filter_active_user_syscalls, mut filter_active_tkd_callers) =
            if filter_ctx.is_some() {
                let mut cnt = 0usize;
                let mut callers = BTreeSet::new();
                for q in &self.pending_syscalls {
                    let Some(e) = q.execution() else { continue };
                    if new_height > e.context.expires_at_height {
                        continue;
                    }
                    if e.crl.is_none() && e.self_test.is_none() && e.beacon_round.is_none() {
                        cnt += 1;
                        if matches!(q, QueuedThresholdSyscall::TkdDerive { .. }) {
                            callers.insert(q.caller_account());
                        }
                    }
                }
                (cnt, callers)
            } else {
                (0, BTreeSet::new())
            };
        let mut filter_pending_refunds_by_payer: BTreeMap<AccountId, u64> = BTreeMap::new();
        let mut filter_pending_refund_total: u64 = 0;
        if filter_ctx.is_some() {
            for q in &self.pending_syscalls {
                let Some(e) = q.execution() else { continue };
                if new_height > e.context.expires_at_height || q.paid_gas() == 0 {
                    continue;
                }
                if let Ok(r) = q.refundable_gas() {
                    if r > 0 {
                        let entry = filter_pending_refunds_by_payer
                            .entry(e.debited_account)
                            .or_insert(0);
                        *entry = entry.saturating_add(r);
                        filter_pending_refund_total = filter_pending_refund_total.saturating_add(r);
                    }
                }
            }
        }

        for (input_idx, (tx, fee)) in inputs.into_iter().enumerate() {
            let pv = preverified_inputs.as_ref().map(|v| &v[input_idx]);
            let is_filtering = filter_ctx.is_some();
            let is_user_tx = input_idx < user_count;
            let is_candidate = is_user_tx || input_idx >= candidate_order_start;
            let filterable = is_filtering && is_candidate;
            let expected_nonce_at_attempt = staged
                .maps
                .accounts
                .get(&tx.sender)
                .map_or(0, |a| a.tx_nonce)
                .saturating_add(1);
            let tx_digest_cached = pv
                .map(|p| p.tx_digest)
                .unwrap_or_else(|| tx.signing_digest());

            let tx_for_record = is_candidate.then(|| tx.clone());
            let cred_mutated_accounts: Vec<AccountId> = match &tx.payload {
                SystemPrimitivePayload::RotateOrAddPasskey { .. }
                | SystemPrimitivePayload::SetGuardianRecovery { .. }
                | SystemPrimitivePayload::RevokePasskey { .. } => vec![tx.sender],
                SystemPrimitivePayload::Qvsp { request }
                    if request.rotation_keys().is_some()
                        || matches!(
                            &request.action,
                            crate::qvsp::QvspAction::GovernanceV1 { command }
                                if matches!(
                                    command.as_ref(),
                                    crate::qvsp::GovernanceCommand::ExecuteGovernanceProposal { .. }
                                )
                        ) =>
                {
                    request.target.ns_owner.account().ok().into_iter().collect()
                }
                SystemPrimitivePayload::ExecuteAccountRecovery {
                    recovery_target, ..
                } => vec![*recovery_target],
                SystemPrimitivePayload::RegisterAccount { new_account_id, .. } => {
                    vec![tx.sender, *new_account_id]
                }
                SystemPrimitivePayload::BatchRegisterAccounts { reg_items, .. } => {
                    let mut out = Vec::with_capacity(1 + reg_items.len());
                    out.push(tx.sender);
                    out.extend(reg_items.iter().map(|i| i.new_account_id));
                    out
                }
                _ => Vec::new(),
            };
            let pulse = tx.payload.governance_pulse();
            let reveal = tx.payload.is_governance_reveal();
            let syscall_kind = match &tx.payload {
                _ if pulse.is_some() => Some(true),
                SystemPrimitivePayload::CallAppVaultDerive { .. }
                | SystemPrimitivePayload::CallTimelockDerive { .. }
                | SystemPrimitivePayload::DeriveTkdIdentityKey { .. }
                | SystemPrimitivePayload::DeriveTkdByKey { .. } => Some(true),
                SystemPrimitivePayload::RequestThresholdX509Cert { .. } => Some(false),
                _ => None,
            };
            let registered_key = match &tx.payload {
                _ if pulse.is_some() => pulse.map(|r| *r.master),
                SystemPrimitivePayload::DeriveTkdByKey { master_key_id, .. }
                    if *master_key_id != staged.accounting.master.master_key_id =>
                {
                    Some(**master_key_id)
                }
                _ => None,
            };
            let mut registered_hold = None;
            let tx_sender = tx.sender;
            let tx_nonce = tx.nonce;
            let tx_index = accepted_ordinal;
            let background = q1_active && tx.payload.is_background_maintenance();

            let prev_newly_queued_len = staged.queued.len();
            let step_res =
                staged.attempt(filterable, tx, |staged, mut tx| {
                    let mut tx_dirty = DirtyStateTracker::default();
                    // A parent signature cache is not evidence under a newly delivered roster.
                    if syscall_kind == Some(true)
                        && staged
                            .qvsp
                            .is_some_and(|q| q.derivations_paused(new_height))
                    {
                        return Err("G2_DERIVATIONS_PAUSED".into());
                    }
                    if tx.payload.requires_g0() && staged.maps.rewards.g0.is_none() {
                        return Err("G0 inactive".into());
                    }
                    // Only successful transactions consume an ordinal. Filtering
                    // rolls the header and every checkpoint back on rejection.
                    if let (Some(h), Some(plan)) = (&mut staged.maps.rewards.g0, &self.g0_cutover) {
                        for o in &plan.mapping.observations {
                            if o.created_height == new_height
                                && o.created_tx_idx as usize == accepted_ordinal
                                && h.checkpoint_capacity(o.id.instance)
                            {
                                h.open(*o, stake_time)?;
                            }
                        }
                    }
                    if !is_user_tx
                        && (!simplex
                            || !matches!(
                                tx.payload,
                                SystemPrimitivePayload::CallAppVaultDerive { .. }
                                    | SystemPrimitivePayload::CallTimelockDerive { .. }
                                    | SystemPrimitivePayload::DeriveTkdIdentityKey { .. }
                                    | SystemPrimitivePayload::DeriveTkdByKey { .. }
                                    | SystemPrimitivePayload::RequestThresholdX509Cert { .. }
                            ))
                    {
                        return Err("invalid gateway order".into());
                    }
                    if is_filtering && simplex {
                        if let Some(is_tkd) = syscall_kind {
                            new_height
                                .checked_add(crate::threshold::TTL)
                                .ok_or("threshold deadline overflow")?;
                            if filter_active_user_syscalls + 1 > crate::threshold::MAX_PENDING {
                                return Err("threshold backlog full".into());
                            }
                            if is_tkd {
                                if registered_key.is_none()
                                    && (staged.accounting.master.retired
                                        || staged
                                            .accounting
                                            .master
                                            .used
                                            .saturating_add(stage1_new_tkd_count)
                                            >= staged.accounting.master.limit)
                                {
                                    return Err("MASTER_EXHAUSTED".into());
                                }
                                if filter_active_tkd_callers.contains(&tx.sender) {
                                    return Err("TKD order already pending for caller".into());
                                }
                            }
                        }
                    }
                    if reveal
                        && (reveal_count >= crate::qvsp::MAX_REVEALS_PER_BLOCK
                            || cbor2::serialized_size(&tx).map_err(|e| e.to_string())? as u64
                                > crate::qvsp::MAX_REVEAL_BYTES)
                    {
                        return Err("G3_REVEAL_LIMIT".into());
                    }
                    if background && background_count >= crate::qvsp::MAX_BACKGROUND_TXS {
                        return Err("QVSP_BACKGROUND_LIMIT".into());
                    }
                    let sender_alg = Self::verify_passkey_auth_stage1(
                        &self.chain_id,
                        &staged.maps.accounts,
                        &mutated_cred_accounts,
                        &tx,
                        &tx_digest_cached,
                        pv.and_then(|p| p.tx_sig_ok),
                        pv.and_then(|p| p.qvsp_witness_ok.as_deref()),
                        q4,
                        witness_free_replay,
                    )?;

                    let co_is_pq =
                        |accounts: &OverlayMap<'_, AccountId, PasskeyAccountState>,
                         claim: &crate::qvsp::AccountCoSignerClaim| {
                            accounts
                                .get(&claim.account)
                                .and_then(|a| a.credentials.get(&claim.cred_id))
                                .is_some_and(|c| c.alg.is_pq())
                        };

                    let mut qvsp_plan =
                        if let SystemPrimitivePayload::Qvsp { request } = &tx.payload {
                            let position = crate::qvsp::Position {
                                height: new_height,
                                ordinal: u32::try_from(tx_index)
                                    .map_err(|_| "QVSP ordinal overflow")?,
                                timestamp_ms: timestamp_unix_ms,
                            };
                            use crate::state_delta as db;
                            let mut budget = crate::qvsp::Budget::default();
                            if let Some(pulse) = pulse {
                                budget.reserve_pulse(
                                    pulse,
                                    staged.next_call_id,
                                    &staged.maps.masters,
                                    &staged.maps.beacon_entries,
                                    &staged.maps.committee_epochs,
                                )?;
                            }
                            if request.requires_g3() {
                                budget.read(db::tkd_directory_state_key(), || {
                                    self.tkd_directory
                                        .as_ref()
                                        .map_or(Ok(0), db::tkd_directory_wire_len)
                                });
                            }
                            let owns_identity = |uri: &str, id: AccountId| {
                                let reg = staged.maps.identities.get(uri);
                                budget.read(db::ident_state_key(uri), || {
                                    reg.map_or(Ok(0), |r| db::ident_wire_len(uri, r))
                                });
                                reg.and_then(|reg| {
                                    let key = &*reg.record_key;
                                    let cert = staged.maps.smt.records.get(key);
                                    budget.read(db::cert_state_key(key), || {
                                        cert.map_or(Ok(0), |r| {
                                            db::encode_cert_value(
                                                key,
                                                &PersistedCertState {
                                                    owner: staged
                                                        .maps
                                                        .cert_owners
                                                        .get(r.serial_bytes.as_slice())
                                                        .copied(),
                                                    record: r.clone(),
                                                    revocation_date: staged
                                                        .maps
                                                        .smt
                                                        .revocation_dates
                                                        .get(key)
                                                        .cloned(),
                                                },
                                            )
                                            .map(|b| b.len())
                                        })
                                    });
                                    let cert = cert?;
                                    crate::qvsp::active_identity_owner(
                                        reg,
                                        cert,
                                        new_height,
                                        timestamp_unix_ms,
                                    )
                                }) == Some(id)
                            };
                            let plan = request.plan(
                                tx.sender,
                                sender_alg,
                                &staged.maps.apps,
                                &budget,
                                staged.qvsp,
                                position,
                                &|c| co_is_pq(&staged.maps.accounts, c),
                                &owns_identity,
                                Some(crate::qvsp::GovernanceContext {
                                    chain: &self.chain_id,
                                    directory: self.tkd_directory.as_ref(),
                                    masters: budget.map(
                                        &staged.maps.masters,
                                        db::tkd_master_state_key,
                                        db::tkd_master_wire_len,
                                    ),
                                    beacon: budget.map(
                                        &staged.maps.beacon_entries,
                                        |k| *k,
                                        db::beacon_entry_wire_len,
                                    ),
                                    accounts: budget.map(
                                        &staged.maps.accounts,
                                        db::acct_state_key,
                                        db::acct_wire_len,
                                    ),
                                    stake: budget.map(
                                        &staged.maps.stake,
                                        |k| k.state_key(),
                                        StakeRow::wire_len,
                                    ),
                                    header: staged.maps.rewards.g0.as_deref_mut(),
                                    cutover: self.g0_cutover.as_deref(),
                                    committees: budget.map(
                                        &staged.maps.committee_epochs,
                                        |k| db::comm_state_key(*k),
                                        db::comm_wire_len,
                                    ),
                                    registrations: budget.map(
                                        &staged.maps.l2_signers,
                                        db::signer_state_key,
                                        db::signer_wire_len,
                                    ),
                                    gas_target: staged.gas_rate.target_gas_per_window,
                                    beacon_busy: staged.maps.beacon_buffer.iter().next().is_some()
                                        || self.frozen_ephemeral_beacon().is_some()
                                        || self.pending_syscalls.iter().any(|x| {
                                            x.execution().is_some_and(|e| e.beacon_round.is_some())
                                        }),
                                }),
                            )?;
                            let mut global = self.export_global_economics_state();
                            global.height = new_height;
                            global.last_block_timestamp_ms = timestamp_unix_ms;
                            global.total_gas_supply = staged.total_gas_supply;
                            global.qvsp = staged.qvsp;
                            if let Some(roster) = &staged.next_beacon {
                                global.beacon_l1_validators = roster.iter().copied().collect();
                            }
                            global.g0 = staged.maps.rewards.g0.clone();
                            plan.check_budget(request, &budget, &staged.maps.accounts, global)?;
                            Some(plan)
                        } else {
                            None
                        };
                    if let Some(r) = pulse {
                        if !simplex
                            || fee.is_some()
                            || r.master == staged.accounting.master.master_key_id
                        {
                            return Err("G3 requires an ordinary named public order".into());
                        }
                        qvsp_plan.take().ok_or("missing G3 funding plan")?.settle(
                            &mut staged.maps.accounts,
                            &mut tx_dirty.accounts,
                            &mut staged.maps.apps,
                            &mut staged.qvsp,
                        )?;
                        tx.payload = SystemPrimitivePayload::DeriveTkdByKey {
                            master_key_id: r.master,
                            scope: r.scope(),
                            app_read_deps: vec![],
                            transport: crate::pq_tkd::TransportKeyRef::PublicDeterministic,
                            sub_identity: crate::pq_tkd::DEFAULT_PUBLIC_TIMELOCK_IDENTITY.into(),
                        };
                    }
                    // Preserve the compact signed payload in tx_for_record and the
                    // fee receipt. Expand only the local, authenticated execution copy.
                    if let SystemPrimitivePayload::DeriveTkdByKey {
                        app_read_deps,
                        scope,
                        sub_identity,
                        transport,
                        ..
                    } = &tx.payload
                    {
                        if !simplex
                            || (registered_key.is_none() && !staged.accounting.tkd_active())
                        {
                            return Err("MASTER_NOT_READY".into());
                        }
                        let (now_coord, _) =
                            crate::pq_tkd::lifecycle::tkd_limit_coordinate(
                                stake_time.clocked,
                                new_height,
                                timestamp_unix_ms,
                            );
                        let tpk = transport.resolve_with(
                            &self.chain_id,
                            scope,
                            sub_identity,
                            |tpk_id| match staged
                                .maps
                                .beacon_entries
                                .get(&crate::state_delta::registered_tpk_state_key(tpk_id))
                            {
                                Some(
                                    crate::state_delta::BeaconNamespaceEntry::RegisteredTransportKey {
                                        tpk,
                                        expires_at_unix_ms,
                                        ..
                                    },
                                ) if *expires_at_unix_ms > now_coord => Some(tpk.as_ref().clone()),
                                _ => None,
                            },
                        )?;
                        if let Some(key) = registered_key {
                            let rec = Self::validate_extraction(
                                staged.maps.masters.get(&key).ok_or("UNKNOWN_MASTER")?,
                                scope,
                                self.height,
                            )?;
                            let committee = staged
                                .maps
                                .committee_epochs
                                .get(&ThresholdKeySlot::Tkd)
                                .ok_or("missing TKD epoch")?;
                            if rec.pair_commitments.is_empty()
                                || rec.activated_epoch != committee.epoch
                                || !rec.anchor_commitments.keys().eq(committee.members.keys())
                            {
                                return Err("TKD_MASTER_COMMITTEE_NOT_READY".into());
                            }
                            let (tag, identity) =
                                scope.extraction_input(&self.chain_id, sub_identity)?;
                            let public =
                                matches!(scope, TkdIdentityScope::TimeLockUnixSec { .. })
                                    && identity
                                        == crate::pq_tkd::DEFAULT_PUBLIC_TIMELOCK_IDENTITY
                                    && tpk
                                        == crate::pq_tkd::derive_public_transport_keypair(
                                            &self.chain_id,
                                            &tag,
                                            identity,
                                        )
                                        .0;
                            let first_pulse = match scope {
                                TkdIdentityScope::TimeLockUnixSec { unlock_unix_secs } => !staged
                                    .maps
                                    .beacon_entries
                                    .contains_key(&crate::state_delta::spent_pulse_state_key(
                                        &key,
                                        *unlock_unix_secs,
                                    )),
                                _ => true,
                            };
                            let res_key =
                                crate::state_delta::tkd_reservation_state_key(&key, &tx.sender);
                            let chosen_slot = if !public {
                                match staged.maps.beacon_entries.get(&res_key) {
                                    Some(
                                        crate::state_delta::BeaconNamespaceEntry::TkdUseReservation {
                                            slots,
                                            ..
                                        },
                                    ) => slots
                                        .iter()
                                        .copied()
                                        .filter(|s| !s.in_use && s.expires_at_unix_ms > now_coord)
                                        .min_by_key(|s| (s.expires_at_unix_ms, s.slot_id))
                                        .map(|s| (s, slots.clone())),
                                    _ => None,
                                }
                            } else {
                                None
                            };
                            if let Some((chosen, mut next_slots)) = chosen_slot {
                                rec.purpose.check_scope(scope)?;
                                if let Some(slot_mut) =
                                    next_slots.iter_mut().find(|s| s.slot_id == chosen.slot_id)
                                {
                                    slot_mut.in_use = true;
                                }
                                staged.maps.put_tkd_limit_entry(
                                    res_key,
                                    Some(
                                        crate::state_delta::BeaconNamespaceEntry::TkdUseReservation {
                                            master_key_id: ByteArray::new(key),
                                            owner: tx.sender,
                                            slots: next_slots,
                                        },
                                    ),
                                );
                                tx_dirty.beacon_entries.insert(res_key);
                                registered_hold = Some(crate::threshold::RegisteredHold::Targeted {
                                    slot: chosen.slot_id,
                                    from_recovery: chosen.from_recovery,
                                });
                            } else {
                                registered_hold = Some(rec.funding(scope, public && first_pulse)?);
                            }
                        }
                        tx.payload = SystemPrimitivePayload::DeriveTkdIdentityKey {
                            app_read_deps: app_read_deps.clone(),
                            scope: scope.clone(),
                            sub_identity: sub_identity.clone(),
                            tpk,
                            dacme_attestations: Vec::new(),
                        };
                    }
                    let gas_cost = fees::FeePlan::quote(
                        &tx.payload,
                        qvsp_plan.as_ref().map(|p| p.gas),
                        staged,
                        block,
                    )?;
                    let next_block_gas = staged
                        .amounts
                        .gas_consumed
                        .checked_add(gas_cost)
                        .ok_or("block gas overflow")?;
                    if next_block_gas > MAX_BLOCK_GAS {
                        return Err(format!(
                            "BLOCK_GAS_LIMIT_EXCEEDED: block gas {} exceeds max {}",
                            next_block_gas, MAX_BLOCK_GAS
                        ));
                    }
                    // Dual-bucket physical resource isolation (`RFC-005` §7.1 Bucket 2):
                    // decouples lightweight L1 state capacity (`32,000 Gas`) from L2 MPC order rate.
                    if let Some(is_tkd) = syscall_kind {
                        if block_total_threshold_orders >= MAX_BLOCK_TOTAL_THRESHOLD_ORDERS {
                            return Err(format!(
                                "BLOCK_THRESHOLD_BUCKET_EXCEEDED: total block threshold orders {} >= {}",
                                block_total_threshold_orders, MAX_BLOCK_TOTAL_THRESHOLD_ORDERS
                            ));
                        }
                        if is_tkd {
                            let bucket_key = registered_key
                                .unwrap_or(*staged.accounting.master.master_key_id);
                            let used_in_bucket = block_tkd_admissions_by_bucket
                                .get(&bucket_key)
                                .copied()
                                .unwrap_or(0);
                            if used_in_bucket >= MAX_BLOCK_TKD_ADMISSIONS_PER_SHARD {
                                return Err(format!(
                                    "BLOCK_THRESHOLD_BUCKET_EXCEEDED: shard/master TKD orders {} >= {}",
                                    used_in_bucket, MAX_BLOCK_TKD_ADMISSIONS_PER_SHARD
                                ));
                            }
                        } else if block_x509_admissions >= MAX_BLOCK_X509_ADMISSIONS {
                            return Err(format!(
                                "BLOCK_THRESHOLD_BUCKET_EXCEEDED: block X.509 threshold orders {} >= {}",
                                block_x509_admissions, MAX_BLOCK_X509_ADMISSIONS
                            ));
                        }
                    }

                    if staged.accounting.signed_genesis {
                        match &tx.payload {
                            SystemPrimitivePayload::CallAppVaultDerive { .. }
                            | SystemPrimitivePayload::CallTimelockDerive { .. }
                            | SystemPrimitivePayload::DeriveTkdIdentityKey { .. } => {
                                staged.accounting.require_active(
                                    staged.maps.committee_epochs.get(&ThresholdKeySlot::Tkd),
                                    ThresholdKeySlot::Tkd,
                                )?;
                            }
                            SystemPrimitivePayload::RequestThresholdX509Cert { .. } => {
                                staged.accounting.require_active(
                                    staged.maps.committee_epochs.get(&ThresholdKeySlot::Ica),
                                    ThresholdKeySlot::Ica,
                                )?;
                            }
                            SystemPrimitivePayload::OpenSigningDispute { .. }
                            | SystemPrimitivePayload::RespondSigningDispute { .. }
                            | SystemPrimitivePayload::FinalizeSigningDispute { .. } => {
                                return Err("legacy dispute disabled".into())
                            }
                            SystemPrimitivePayload::SubmitSigningFraudProof {
                                evidence, ..
                            } => {
                                let proof: crate::committee::SigningFraudEvidence =
                                    rta_zk::threshold::decode(
                                        evidence,
                                        crate::committee::MAX_SIGNING_FRAUD_EVIDENCE_BYTES,
                                    )?;
                                if !matches!(
                            proof,
                            crate::committee::SigningFraudEvidence::L1ConsensusEquivocation { .. }
                        ) {
                                    return Err("use epoch-bound threshold evidence".into());
                                }
                            }
                            _ => {}
                        }
                    }
                    let fee_digest_cached = match (&fee, pv.and_then(|p| p.fee_preverified)) {
                        (_, Some((fd, _))) => Some(fd),
                        (Some(f), None) => Some(f.signing_digest()),
                        (None, None) => None,
                    };
                    let payer = if let Some(proof) = &fee {
                        let fd = fee_digest_cached.unwrap();
                        Self::verify_passkey_auth_stage1(
                            &self.chain_id,
                            &staged.maps.accounts,
                            &mutated_cred_accounts,
                            proof,
                            &fd,
                            pv.and_then(|p| p.fee_preverified.and_then(|(_, s)| s)),
                            None,
                            q4,
                            witness_free_replay,
                        )?;
                        let SystemPrimitivePayload::AuthorizeThresholdFee {
                            order_digest,
                            max_gas,
                            valid_until,
                        } = &proof.payload
                        else {
                            return Err("invalid threshold payer authorization".into());
                        };
                        if proof.sender == tx.sender
                            || **order_digest != tx_digest_cached
                            || *max_gas < gas_cost
                            || *valid_until < new_height
                        {
                            return Err("invalid or expired fee consent".into());
                        }
                        proof.sender
                    } else {
                        tx.sender
                    };
                    if simplex
                        && matches!(
                            tx.payload,
                            SystemPrimitivePayload::CallAppVaultDerive { .. }
                                | SystemPrimitivePayload::CallTimelockDerive { .. }
                                | SystemPrimitivePayload::DeriveTkdIdentityKey { .. }
                                | SystemPrimitivePayload::RequestThresholdX509Cert { .. }
                        )
                    {
                        let fee_digest_opt = fee_digest_cached.map(ByteArray::new);
                        let receipt = rta_zk::threshold::hash(
                            "FeeReceipt",
                            &(
                                payer,
                                gas_cost,
                                new_height,
                                new_height / GAS_RATE_WINDOW_BLOCKS,
                                ByteArray::new(tx_digest_cached),
                                fee_digest_opt,
                            ),
                        )?;
                        staged
                            .payers
                            .insert(staged.next_call_id, (payer, ByteArray::new(receipt)));
                    }
                    let ctx = TxContext {
                        block,
                        beacon,
                        q4,
                        pv,
                        sender_alg,
                        tx_index,
                        user_ordinal: applied_txs.len(),
                        registered_key,
                        gas_cost,
                    };

                    let plan = self.plan_action(&ctx, &tx, staged, &mut tx_dirty, qvsp_plan)?;
                    fees::FeePlan {
                        payer,
                        gas_cost,
                        next_block_gas,
                        active_rate,
                        active_tkd_shards: block.active_tkd_shards,
                    }
                    .settle(staged, &tx, &mut tx_dirty)?;

                    self.settle_action(&ctx, tx, staged, &mut tx_dirty, plan)?;
                    if is_filtering {
                        let mut added_refund = 0u64;
                        if let Some(last_call) = staged.queued.get(prev_newly_queued_len..) {
                            for c in last_call {
                                if c.paid_gas() > 0 {
                                    let r = c.refundable_gas()?;
                                    added_refund = added_refund
                                        .checked_add(r)
                                        .ok_or("insufficient refund headroom")?;
                                }
                            }
                        }
                        let next_refund_total = filter_pending_refund_total
                            .checked_add(added_refund)
                            .ok_or("insufficient refund headroom")?;
                        staged
                            .total_gas_supply
                            .checked_add(next_refund_total)
                            .ok_or("gas supply overflow")?;
                        if added_refund > 0 {
                            let cur_payer_bal = staged
                                .maps
                                .accounts
                                .get(&payer)
                                .map(|a| a.total_gas())
                                .ok_or("missing refund payer")?;
                            let cur_reserved = filter_pending_refunds_by_payer
                                .get(&payer)
                                .copied()
                                .unwrap_or(0)
                                .checked_add(added_refund)
                                .ok_or("insufficient refund headroom")?;
                            cur_payer_bal
                                .checked_add(cur_reserved)
                                .ok_or("insufficient refund headroom")?;
                        }
                        for reserved_payer in staged.maps.accounts.savepoint_touched_keys() {
                            if let Some(&reserved_amt) =
                                filter_pending_refunds_by_payer.get(reserved_payer)
                            {
                                if reserved_amt > 0 {
                                    let bal = staged
                                        .maps
                                        .accounts
                                        .get(reserved_payer)
                                        .map(|a| a.total_gas())
                                        .ok_or("missing refund payer")?;
                                    let extra = if *reserved_payer == payer {
                                        added_refund
                                    } else {
                                        0
                                    };
                                    bal.checked_add(reserved_amt)
                                        .and_then(|v| v.checked_add(extra))
                                        .ok_or("insufficient refund headroom")?;
                                }
                            }
                        }
                    }
                    // Reservations and order IDs share the transaction savepoint.
                    if let (Some(key), Some(hold)) = (registered_key, registered_hold) {
                        let call = staged.queued.last().ok_or("missing registered order")?;
                        let master = staged
                            .maps
                            .masters
                            .get_mut(&key)
                            .ok_or("UNKNOWN_TKD_MASTER")?;
                        if let Err(err) = hold.hold(&mut master.budget) {
                            // Probe the actual release destinations, including this block's prior holds.
                            if is_filtering && master.budget.pending > 0 {
                                let (now_coord, _) =
                                    crate::pq_tkd::lifecycle::tkd_limit_coordinate(
                                        stake_time.clocked,
                                        new_height,
                                        timestamp_unix_ms,
                                    );
                                let mut released = master.budget.clone();
                                for call in &self.pending_syscalls {
                                    let Some(e) = call.execution() else {
                                        continue;
                                    };
                                    let Some(prior_hold) = e.registered_hold else {
                                        continue;
                                    };
                                    if *e.context.key_id != key
                                        || new_height > e.context.expires_at_height
                                    {
                                        continue;
                                    }
                                    let slot_expired = match prior_hold {
                                        crate::threshold::RegisteredHold::Targeted {
                                            slot, ..
                                        } => {
                                            let rk =
                                                crate::state_delta::tkd_reservation_state_key(
                                                    &key,
                                                    &call.caller_account(),
                                                );
                                            match staged.maps.beacon_entries.get(&rk) {
                                                Some(
                                                    crate::state_delta::BeaconNamespaceEntry::TkdUseReservation {
                                                        slots,
                                                        ..
                                                    },
                                                ) => slots
                                                    .iter()
                                                    .find(|s| s.slot_id == slot)
                                                    .is_none_or(|s| {
                                                        s.expires_at_unix_ms <= now_coord
                                                    }),
                                                _ => true,
                                            }
                                        }
                                        _ => false,
                                    };
                                    prior_hold.probe_release(
                                        &mut released,
                                        master.purpose,
                                        master.status,
                                        e.remaining()?,
                                        slot_expired,
                                        hold,
                                    )?;
                                }
                                for &(k, prior) in staged.keyed_orders.values() {
                                    if k == key {
                                        prior.probe_release(
                                            &mut released,
                                            master.purpose,
                                            master.status,
                                            crate::pq_tkd::lifecycle::ATTEMPTS,
                                            false,
                                            hold,
                                        )?;
                                    }
                                }
                                if hold.hold(&mut released).is_ok() {
                                    return Err("TKD_MASTER_CAPACITY_BUSY".into());
                                }
                            }
                            return Err(err);
                        }
                        staged.keyed_orders.insert(call.call_id(), (key, hold));
                        tx_dirty.tkd_masters.insert(key);
                    } else if simplex && syscall_kind == Some(true) {
                        if let Err(err) = staged.accounting.hold_tkd(new_height, false) {
                            if is_filtering
                                && err == "NO_UNRESERVED_CAPACITY"
                                && staged.accounting.legacy_capacity_busy(
                                    new_height,
                                    &self.pending_syscalls,
                                    stage1_new_tkd_count,
                                )?
                            {
                                return Err("TKD_MASTER_CAPACITY_BUSY".into());
                            }
                            return Err(err);
                        }
                    }
                    Ok((tx_dirty, payer, gas_cost))
                });

            match step_res {
                Ok((item_dirty, payer_id, paid_gas_cost)) => {
                    block_dirty.extend(item_dirty);
                    for id in cred_mutated_accounts {
                        mutated_cred_accounts.insert(id);
                    }
                    if let Some(is_tkd) = syscall_kind {
                        block_total_threshold_orders += 1;
                        if is_tkd {
                            let bucket_key = registered_key
                                .unwrap_or(*staged.accounting.master.master_key_id);
                            *block_tkd_admissions_by_bucket.entry(bucket_key).or_insert(0) += 1;
                        } else {
                            block_x509_admissions += 1;
                        }
                        if is_filtering && simplex {
                            filter_active_user_syscalls += 1;
                            if is_tkd {
                                stage1_new_tkd_count += u64::from(registered_key.is_none());
                                filter_active_tkd_callers.insert(tx_sender);
                            }
                            if paid_gas_cost > 0 {
                                if let Some(last_call) = staged.queued.last() {
                                    if let Ok(r) = last_call.refundable_gas() {
                                        if r > 0 {
                                            *filter_pending_refunds_by_payer
                                                .entry(payer_id)
                                                .or_insert(0) += r;
                                            filter_pending_refund_total += r;
                                        }
                                    }
                                }
                            }
                        }
                    }
                    background_count += usize::from(background);
                    reveal_count += usize::from(reveal);
                    accepted_ordinal += 1;
                    if let Some(request) = tx_for_record {
                        if is_user_tx {
                            applied_txs.push(request);
                        } else {
                            system_ops.push(SystemOp::EnqueueGatewayOrder {
                                order: crate::threshold::GatewayOrder { request, fee },
                            });
                        }
                    }
                }
                Err(err) => {
                    if !filterable {
                        return Err(err);
                    }
                    if let Some(ref mut fc) = filter_ctx {
                        if is_user_tx {
                            fc.rejected_txs.push((
                                tx_digest_cached,
                                tx_sender,
                                tx_nonce,
                                expected_nonce_at_attempt,
                                err,
                            ));
                        } else {
                            fc.rejected_order_digests.push((tx_digest_cached, err));
                        }
                    }
                }
            }
        }

        Ok((applied_txs, stage1_new_tkd_count))
    }
}

impl Chain {
    // The signed payload is authenticated before planning. Validate witnesses
    // here, after the domain checks and before charging either payer.
    fn plan_action(
        &self,
        ctx: &TxContext<'_>,
        tx: &SignedPasskeyTx,
        staged: &mut ExecutionOverlay<'_>,
        tx_dirty: &mut DirtyStateTracker,
        qvsp_plan: Option<crate::qvsp::ExecutionPlan>,
    ) -> Result<ActionPlan, String> {
        let new_height = ctx.block.new_height;
        let plan = match &tx.payload {
            SystemPrimitivePayload::Qvsp { .. } => {
                ActionPlan::Qvsp(qvsp_plan.ok_or("missing QVSP plan")?)
            }
            SystemPrimitivePayload::DeriveTkdByKey { .. } => {
                return Err("unresolved TKD input".into())
            }
            SystemPrimitivePayload::ReportThresholdFraud { header_evidence } => {
                ActionPlan::Fraud(crate::threshold_history::FraudEvidence::verify(
                    &self.chain_id,
                    new_height,
                    &staged.history,
                    header_evidence,
                )?)
            }
            SystemPrimitivePayload::AuthorizeThresholdFee { .. } => {
                return Err("detached payer authorization".into())
            }
            SystemPrimitivePayload::RotateOrAddPasskey { .. }
            | SystemPrimitivePayload::RevokePasskey { .. }
            | SystemPrimitivePayload::StageAccountRecovery { .. }
            | SystemPrimitivePayload::VetoAccountRecovery { .. }
            | SystemPrimitivePayload::ExecuteAccountRecovery { .. }
            | SystemPrimitivePayload::SetGuardianRecovery { .. }
            | SystemPrimitivePayload::RegisterAccount { .. }
            | SystemPrimitivePayload::SetInlinePqAuthAnchor { .. }
            | SystemPrimitivePayload::BatchRegisterAccounts { .. } => {
                ActionPlan::Credentials(self.plan_credentials(ctx, tx, staged)?)
            }
            SystemPrimitivePayload::BurnQtnForGas { .. }
            | SystemPrimitivePayload::TransferGas { .. }
            | SystemPrimitivePayload::SetReserveGasRateVote { .. }
            | SystemPrimitivePayload::TransferQtn { .. } => {
                ActionPlan::Transfers(self.plan_transfers(tx, staged)?)
            }
            SystemPrimitivePayload::RedelegateStake { .. }
            | SystemPrimitivePayload::InitiateL2Unbond { .. }
            | SystemPrimitivePayload::BondL2SignerStake { .. }
            | SystemPrimitivePayload::BondStake { .. }
            | SystemPrimitivePayload::DelegateStake { .. }
            | SystemPrimitivePayload::UndelegateStake { .. }
            | SystemPrimitivePayload::InitiateUnbond { .. }
            | SystemPrimitivePayload::ClaimStakingRewards
            | SystemPrimitivePayload::ClaimUnbonded => {
                ActionPlan::Staking(self.plan_staking(ctx, tx, staged)?)
            }
            SystemPrimitivePayload::RevokeCert { .. }
            | SystemPrimitivePayload::RequestThresholdX509Cert { .. }
            | SystemPrimitivePayload::RegisterMtcCert { .. } => {
                ActionPlan::Certificates(self.plan_certificates(ctx, tx, staged, tx_dirty)?)
            }
            SystemPrimitivePayload::RegisterL2Signer { .. }
            | SystemPrimitivePayload::ProposeCommitteeRotation { .. }
            | SystemPrimitivePayload::SubmitReshareDealing { .. }
            | SystemPrimitivePayload::FileReshareComplaint { .. }
            | SystemPrimitivePayload::RespondReshareComplaint { .. }
            | SystemPrimitivePayload::AdvanceResharePhase { .. }
            | SystemPrimitivePayload::CommitResharedEpoch { .. }
            | SystemPrimitivePayload::ActivateResharedEpoch { .. } => {
                ActionPlan::Rotation(self.plan_rotation(ctx, tx, staged)?)
            }
            SystemPrimitivePayload::SubmitSigningFraudProof { .. }
            | SystemPrimitivePayload::OpenSigningDispute { .. }
            | SystemPrimitivePayload::RespondSigningDispute { .. }
            | SystemPrimitivePayload::FinalizeSigningDispute { .. } => {
                ActionPlan::Disputes(self.plan_disputes(ctx, tx, staged)?)
            }
            SystemPrimitivePayload::CallAppVaultDerive { .. }
            | SystemPrimitivePayload::CallTimelockDerive { .. }
            | SystemPrimitivePayload::DeriveTkdIdentityKey { .. } => {
                ActionPlan::Derivation(self.plan_derivation(ctx, tx, staged, tx_dirty)?)
            }
            SystemPrimitivePayload::SubmitBeaconSeed { .. }
            | SystemPrimitivePayload::AnchorTimestampDigest { .. }
            | SystemPrimitivePayload::RegisterTkdTransportKey { .. }
            | SystemPrimitivePayload::ReserveTkdUse { .. }
            | SystemPrimitivePayload::ReplenishTkdPerturbationPool { .. }
            | SystemPrimitivePayload::ChallengeDeliveredTkd { .. }
            | SystemPrimitivePayload::SubmitTkdDisputeProof { .. }
            | SystemPrimitivePayload::FinalizeTkdChallenge { .. } => {
                ActionPlan::Beacon(self.plan_beacon(ctx, tx, staged)?)
            }
        };

        // Preserve the per-domain quorum errors above, then check the entire list,
        // including any surplus attestations, before committing the transaction.
        if let SystemPrimitivePayload::DeriveTkdIdentityKey {
            dacme_attestations, ..
        }
        | SystemPrimitivePayload::RequestThresholdX509Cert {
            dacme_attestations, ..
        }
        | SystemPrimitivePayload::RegisterMtcCert {
            dacme_attestations, ..
        } = &tx.payload
        {
            Self::validate_dacme_witnesses(
                staged
                    .next_dacme
                    .as_deref()
                    .unwrap_or(&self.dacme_attestor_pks),
                dacme_attestations,
            )?;
        }

        Ok(plan)
    }

    fn settle_action(
        &self,
        ctx: &TxContext<'_>,
        tx: SignedPasskeyTx,
        staged: &mut ExecutionOverlay<'_>,
        tx_dirty: &mut DirtyStateTracker,
        plan: ActionPlan,
    ) -> Result<(), String> {
        let BlockContext {
            stake_time,
            new_height,
            ..
        } = *ctx.block;
        // Accounts whose credentials must satisfy the invariants after this transaction.
        let touched_accounts = match &tx.payload {
            SystemPrimitivePayload::ExecuteAccountRecovery {
                recovery_target, ..
            } => {
                vec![tx.sender, *recovery_target]
            }
            SystemPrimitivePayload::RegisterAccount { new_account_id, .. } => {
                vec![tx.sender, *new_account_id]
            }
            SystemPrimitivePayload::BatchRegisterAccounts { reg_items, .. } => {
                let mut out = Vec::with_capacity(1 + reg_items.len());
                out.push(tx.sender);
                out.extend(reg_items.iter().map(|i| i.new_account_id));
                out
            }
            _ => vec![tx.sender],
        };

        tx_dirty.accounts.insert(tx.sender);
        // Apply state transition onto staged snapshot
        match plan {
            ActionPlan::Qvsp(mut plan) => {
                let changes = plan.take_protocol();
                if let Some(target) = changes.target_gas {
                    staged.gas_rate.target_gas_per_window = target;
                }
                if let Some(d) = changes.dacme {
                    staged.next_dacme = Some(Arc::new(d));
                }
                if let Some(v) = changes.beacon {
                    staged.next_beacon = Some(Arc::new(v));
                }
                if let Some(n) = changes.window {
                    staged.next_window = n;
                }
                // A NoWithVeto forfeiture spends previously escrowed Gas,
                // never a second charge to the person closing the proposal.
                let burned = plan.burned();
                if burned != 0 {
                    staged.amounts.gas_consumed = staged
                        .amounts
                        .gas_consumed
                        .checked_add(burned)
                        .filter(|n| *n <= MAX_BLOCK_GAS)
                        .ok_or("BLOCK_GAS_LIMIT_EXCEEDED: forfeiture")?;
                    staged.total_gas_supply = staged
                        .total_gas_supply
                        .checked_sub(burned)
                        .ok_or("governance burn underflow")?;
                    staged.gas_rate.window_gas_consumed = staged
                        .gas_rate
                        .window_gas_consumed
                        .checked_add(burned)
                        .ok_or("window gas overflow")?;
                }
                plan.settle(
                    &mut staged.maps.accounts,
                    &mut tx_dirty.accounts,
                    &mut staged.maps.apps,
                    &mut staged.qvsp,
                )?;
            }
            ActionPlan::Fraud(v) => {
                let event = Record::new(new_height, EvidenceRecord::Slash { event: v.id })?;
                Self::slash_account_on_staged(
                    staged.maps.rewards.g0.as_deref_mut(),
                    &mut staged.maps.stake,
                    stake_time,
                    true,
                    &mut staged.maps.accounts,
                    &mut staged.maps.l2_signers,
                    self.insurance_pool_account,
                    v.culprit,
                    v.bps,
                    &mut staged.amounts.slashed_uqtn,
                    &mut staged.amounts.slash_burned_uqtn,
                )?;
                tx_dirty
                    .accounts
                    .extend([v.culprit, self.insurance_pool_account]);
                tx_dirty.l2_signers.insert(v.culprit);
                tx_dirty.threshold_history.insert(event.id);
                staged.history.put(event);
            }
            ActionPlan::Credentials(plan) => {
                self.settle_credentials(ctx, tx, staged, tx_dirty, plan)?
            }
            ActionPlan::Transfers(plan) => {
                self.settle_transfers(ctx, tx, staged, tx_dirty, plan)?
            }
            ActionPlan::Staking(plan) => self.settle_staking(ctx, tx, staged, tx_dirty, plan)?,
            ActionPlan::Certificates(plan) => {
                self.settle_certificates(ctx, tx, staged, tx_dirty, plan)?
            }
            ActionPlan::Rotation(plan) => self.settle_rotation(ctx, tx, staged, tx_dirty, plan)?,
            ActionPlan::Disputes(plan) => self.settle_disputes(ctx, tx, staged, tx_dirty, plan)?,
            ActionPlan::Derivation(plan) => {
                self.settle_derivation(ctx, tx, staged, tx_dirty, plan)?
            }
            ActionPlan::Beacon(plan) => self.settle_beacon(ctx, tx, staged, tx_dirty, plan)?,
        }
        for id in &touched_accounts {
            let acct = staged
                .maps
                .accounts
                .get(id)
                .ok_or("internal: touched account missing")?;
            check_credential_invariants(acct)?;
        }

        Ok(())
    }
}
