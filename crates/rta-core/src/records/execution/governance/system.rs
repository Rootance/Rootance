//! G2 protocol domain. A team cannot select this dispatcher by setting
//! permissions. It requires the scheduled system descriptor and exact role.
use super::*;
use crate::chain_kernel::{MIN_ACTIVE_L1_VALIDATOR_BOND_URTA, MIN_L2_SIGNER_BOND_URTA};
use crate::committee::{validate_committee_membership_for_slot, ThresholdKeySlot as Slot};
use crate::records::governance::decode;
use crate::stake::DAY_MS;

impl GovernanceContext<'_, '_> {
    fn eligible(&self, id: &AccountId, min_bond: u64) -> bool {
        self.registrations.get(id).is_some_and(|r| r.active)
            && self
                .accounts
                .get(id)
                .is_some_and(|a| a.signer_bond() >= min_bond)
    }
    fn seats(&self, min_bond: u64) -> Result<Vec<AccountId>, String> {
        let seats: BTreeSet<_> = self
            .committees
            .values()
            .flat_map(|s| s.members.values().copied())
            .filter(|id| self.eligible(id, min_bond))
            .collect();
        if !(1..=64).contains(&seats.len()) {
            return Err("empty or oversized eligible L2 chamber".into());
        }
        Ok(seats.into_iter().collect())
    }
}
impl Execution<'_, '_> {
    pub(super) fn security(
        &self,
        g: G2Schedule,
        ctx: &GovernanceContext<'_, '_>,
    ) -> Result<(), String> {
        let spec = collection(self.rows, &g.table(COUNCIL)?)?;
        let council: [AccountId; 5] = decode(&stored(self.rows, spec, CONFIG_KEY)?.body)?;
        let signers: BTreeSet<_> = std::iter::once(self.sender)
            .chain(self.request.projection.co_signers.iter().map(|c| c.account))
            .collect();
        if !council.contains(&self.sender)
            || !self.alg.is_pq()
            || council
                .iter()
                .filter(|id| {
                    signers.contains(*id) && ctx.accounts.get(id).is_some_and(|a| a.pq_lock)
                })
                .count()
                < 3
        {
            return Err("three distinct PQ council approvals required".into());
        }
        Ok(())
    }
    fn system_write(
        &self,
        g: G2Schedule,
        name: &str,
        key: &[u8],
        body: &impl serde::Serialize,
        writes: &mut Writes,
    ) -> Result<(), String> {
        let mut s = collection(self.rows, &g.table(name)?)?.clone();
        let seq = add(get(self.rows, &s, key)?.map_or(0, |r| r.record.seq_no), 1)?;
        let v = system_row(&s, key, seq, encode(body)?, self.pos)?;
        self.change(writes, &mut s, key, Some(v))?;
        descriptor(writes, s)
    }
    fn authority_write(
        &self,
        q: RecordsEconomics,
        ctx: &GovernanceContext<'_, '_>,
        r: &CollectionRef,
        value: &RecordInput,
        writes: &mut Writes,
    ) -> Result<(), String> {
        if !q.q3_active(self.pos.height)
            || r != &accreditation_ref()
            || value.expected_seq_no != 0
            || value.expires_at_unix_ms <= self.pos.timestamp_ms
        {
            return Err("only new exact Q3 accreditations may be admitted".into());
        }
        let mut s = collection(self.rows, r)?.clone();
        let key = value.record_key.as_slice();
        let slug = std::str::from_utf8(key).map_err(|_| "invalid RA name")?;
        let Some(ScalarAttr::Account { id }) = value.attrs.first() else {
            return Err("missing RA operator".into());
        };
        if !ctx.accounts.get(id).is_some_and(|a| a.pq_lock) {
            return Err("RA operator requires PQ lock".into());
        }
        self.record(
            &RecordAction::PutAppRecord {
                value: value.clone(),
            },
            &mut s,
            writes,
            true,
        )?;
        let Some(Some(AppValue::Record(row))) = writes.get(&row_key(&s, key)?) else {
            return Err("missing RA row".into());
        };
        RaGrant::from_record(row, slug, *id, self.pos.timestamp_ms)?;
        // A fixed operator index prevents duplicate dynamic admissions.
        let index = authority_index(*id);
        let g = q.g2.ok_or("missing G2 schedule")?;
        let registry = collection(self.rows, &g.table(COUNCIL)?)?;
        if get(self.rows, registry, &index)?.is_some() {
            return Err("already accredited operator".into());
        }
        self.system_write(g, COUNCIL, &index, &slug, writes)?;
        descriptor(writes, s)
    }
    fn restrict(
        &self,
        q: RecordsEconomics,
        ctx: &GovernanceContext<'_, '_>,
        g: G2Schedule,
        action: &SecurityAction,
        writes: &mut Writes,
        runtime: &mut ProtocolRuntime,
    ) -> Result<(), String> {
        self.security(g, ctx)?;
        match action {
            SecurityAction::PauseDerivations { reason_digest } => {
                if **reason_digest == [0; 32] || runtime.paused {
                    return Err("invalid emergency pause".into());
                }
                runtime.paused = true;
            }
            SecurityAction::RevokeAuthority {
                slug,
                expected_seq_no,
            } => {
                if !q.q3_active(self.pos.height) {
                    return Err("RA registry inactive".into());
                }
                let mut s = collection(self.rows, &accreditation_ref())?.clone();
                self.record(
                    &RecordAction::RevokeAppRecord {
                        record_key: slug.as_bytes().to_vec().into(),
                        expected_seq_no: *expected_seq_no,
                        reason_code: 1,
                    },
                    &mut s,
                    writes,
                    true,
                )?;
                descriptor(writes, s)?;
            }
        }
        Ok(())
    }

    fn dispatch_system(
        &self,
        g: G2Schedule,
        q: &mut RecordsEconomics,
        ctx: &GovernanceContext<'_, '_>,
        config: &mut AppCollectionSpec,
        p: &GovernanceProposal,
        writes: &mut Writes,
        effects: &mut Effects,
        preview: bool,
    ) -> Result<(), String> {
        use SystemGovAction::*;
        let mut rt = q.protocol.ok_or("missing protocol state")?;
        let now = self.pos.timestamp_ms;
        match p.system_action()? {
            UpdateProtocolParams {
                target_gas_per_window,
                storage_bond_bytes_per_gas,
                beacon_window_slots,
                treasury_pool_bps,
                min_l2_signer_bond_urta,
                max_l2_unit_reward_per_slot_urta,
                min_l1_validator_bond_urta,
            } => {
                if target_gas_per_window.is_none()
                    && storage_bond_bytes_per_gas.is_none()
                    && beacon_window_slots.is_none()
                    && treasury_pool_bps.is_none()
                    && min_l2_signer_bond_urta.is_none()
                    && max_l2_unit_reward_per_slot_urta.is_none()
                    && min_l1_validator_bond_urta.is_none()
                {
                    return Err("empty parameter change".into());
                }
                if let Some(n) = *target_gas_per_window {
                    if n == 0
                        || u128::from(n) * 2 < u128::from(ctx.gas_target)
                        || u128::from(n) > u128::from(ctx.gas_target) * 2
                    {
                        return Err("Gas target adjustment outside [50%, 200%] envelope".into());
                    }
                    effects.protocol.target_gas = Some(n);
                }
                if let Some(n) = *storage_bond_bytes_per_gas {
                    if !(32..=1024).contains(&n) {
                        return Err("invalid storage price".into());
                    }
                    rt.storage_bytes_per_gas = n;
                }
                if let Some(n) = *beacon_window_slots {
                    if !(1..=43_200).contains(&n) || ctx.beacon_busy {
                        return Err("invalid or busy beacon window".into());
                    }
                    effects.protocol.window = Some(n);
                }
                if let Some(bps) = *treasury_pool_bps {
                    if u64::from(bps) > crate::chain_kernel::TREASURY_POOL_MAX_BPS {
                        return Err("treasury share exceeds TREASURY_POOL_MAX_BPS (1000)".into());
                    }
                    rt.treasury_pool_bps = Some(bps);
                }
                if let Some(min_bond) = *min_l2_signer_bond_urta {
                    if !(crate::chain_kernel::MIN_L2_SIGNER_BOND_URTA
                        ..=crate::chain_kernel::MAX_GOVERNED_L2_SIGNER_BOND_URTA)
                        .contains(&min_bond)
                    {
                        return Err("invalid governed L2 minimum signer bond".into());
                    }
                    rt.min_l2_signer_bond_urta = min_bond;
                }
                if let Some(min_bond) = *min_l1_validator_bond_urta {
                    if !(MIN_ACTIVE_L1_VALIDATOR_BOND_URTA
                        ..=crate::chain_kernel::MAX_GOVERNED_L1_VALIDATOR_BOND_URTA)
                        .contains(&min_bond)
                    {
                        return Err("invalid governed L1 minimum validator bond".into());
                    }
                    rt.min_l1_validator_bond_urta = min_bond;
                }
                if let Some(unit_cap) = *max_l2_unit_reward_per_slot_urta {
                    if !(crate::chain_kernel::MIN_GOVERNED_L2_UNIT_REWARD_PER_SLOT_URTA
                        ..=crate::chain_kernel::MAX_GOVERNED_L2_UNIT_REWARD_PER_SLOT_URTA)
                        .contains(&unit_cap)
                    {
                        return Err("invalid governed L2 unit reward cap".into());
                    }
                    rt.max_l2_unit_reward_per_slot_urta = unit_cap;
                }
            }
            DisburseSystemPool {
                source_pool,
                recipient,
                amount_urta,
                audit_or_claim_report_sha3,
            } => {
                let source = match source_pool {
                    1 => AccountId::TREASURY_POOL,
                    2 => AccountId::INSURANCE_POOL,
                    3 => AccountId::ARCHIVE_POOL,
                    _ => return Err("unauthorized system pool".into()),
                };
                if recipient.is_system_reserved()
                    || *amount_urta == 0
                    || **audit_or_claim_report_sha3 == [0; 32]
                    || ctx
                        .accounts
                        .get(recipient)
                        .is_none_or(|a| a.is_unactivated_counterfactual())
                    || ctx
                        .accounts
                        .get(&source)
                        .is_none_or(|a| a.liquid_urta < *amount_urta)
                {
                    return Err("invalid or unfunded disbursement".into());
                }
                effects.payment = Some((source, *recipient, *amount_urta, self.pos.timestamp_ms));
            }
            AuthorizeCommitteeMandate {
                key_slot,
                target_members,
                new_threshold,
                mandate_ttl_ms,
                source_epoch,
            } => {
                let state = ctx.committees.get(key_slot).ok_or("unknown committee")?;
                let min_l2_bond = rt.min_l2_signer_bond_urta.max(MIN_L2_SIGNER_BOND_URTA);
                if state.epoch != *source_epoch
                    || state.pending_reshare.is_some()
                    || !(DAY_MS..=14 * DAY_MS).contains(mandate_ttl_ms)
                    || target_members.values().any(|id| !ctx.eligible(id, min_l2_bond))
                {
                    return Err("invalid committee mandate".into());
                }
                validate_committee_membership_for_slot(*key_slot, target_members, *new_threshold)?;
                let s = collection(self.rows, &g.table(MANDATES)?)?;
                let key = [key_slot.tag_byte()];
                if let Some(r) = get(self.rows, s, &key)? {
                    let old: ActiveCommitteeMandate = decode(&r.record.body)?;
                    if !old.consumed && now < old.expires_ms {
                        return Err("mandate still active".into());
                    }
                }
                let m = ActiveCommitteeMandate {
                    config_instance: g.first_instance,
                    proposal_id: p.id,
                    slot: *key_slot,
                    source_epoch: *source_epoch,
                    target_digest: governance_digest(&(target_members, new_threshold))?,
                    expires_ms: add(now, *mandate_ttl_ms)?,
                    rotation: [0; 32].into(),
                    consumed: false,
                    endorsed: *key_slot != Slot::Tkd,
                };
                self.system_write(g, MANDATES, &key, &m, writes)?;
            }
            UpdateDacmeOrBeaconRoster {
                next_dacme_attestor_pks_digest: digest,
                next_beacon_l1_validators: beacon,
                roster_grant_ttl_ms: ttl,
            } => {
                if digest.is_none() && beacon.is_none()
                    || digest.is_some_and(|d| *d == [0; 32])
                    || (digest.is_some() && !(DAY_MS..=7 * DAY_MS).contains(ttl))
                    || digest.is_none() && *ttl != 0
                    || p.control.as_ref().is_none_or(|c| c.revision != rt.revision)
                {
                    return Err("invalid or stale roster grant".into());
                }
                if let Some(ids) = beacon {
                    let min_l1_bond = rt
                        .min_l1_validator_bond_urta
                        .max(MIN_ACTIVE_L1_VALIDATOR_BOND_URTA);
                    if ctx.beacon_busy
                        || !(1..=64).contains(&ids.len())
                        || ids.windows(2).any(|w| w[0] >= w[1])
                        || ids.iter().any(|id| {
                            id.is_system_reserved() || ctx.accounts.get(id).is_none_or(|a| {
                                a.validator_bond() < min_l1_bond
                                    || a.inbound_delegated().div_ceil(
                                        crate::chain_kernel::MAX_VALIDATOR_DELEGATION_MULTIPLIER,
                                    ) > a.validator_bond()
                            })
                        })
                    {
                        return Err("invalid or busy beacon roster".into());
                    }
                    effects.protocol.beacon = Some(ids.iter().copied().collect());
                }
                rt.revision = add(rt.revision, 1)?;
            }
            UpdateAuthorityRecord { target, value } => {
                if preview && value.expires_at_unix_ms <= p.executable_after_unix_ms {
                    return Err("accreditation expires before execution".into());
                }
                self.authority_write(*q, ctx, target, value, writes)?;
            }
            RotateSecurityCouncil { members } => {
                if q.g3
                    .is_some_and(|cfg| cfg.mirrors.iter().any(|m| members.contains(m)))
                    || members.contains(&g.reviewer)
                    || members.windows(2).any(|p| p[0] >= p[1])
                    || members.iter().any(|id| {
                        id.is_system_reserved() || ctx.accounts.get(id).is_none_or(|a| !a.pq_lock)
                    })
                {
                    return Err("invalid security council".into());
                }
                self.system_write(g, COUNCIL, CONFIG_KEY, members, writes)?;
            }
            ManageSystemCollection { target, policy } => {
                if !target.ns_owner.is_gov() || target.collection_slug != BULLETINS {
                    return Err("system collection outside allowlist".into());
                }
                let k = target.key()?;
                if let Some(policy) = policy {
                    if policy.veto.is_some() || policy.tkd_read_guard.is_some() {
                        return Err("invalid bulletin policy".into());
                    }
                    let old_bond = match self.rows.get(&k) {
                        Some(AppValue::Collection(c)) => c.spec.total_bond()?,
                        None => 0,
                        _ => return Err("invalid bulletin descriptor".into()),
                    };
                    let mut s = if target.expected_instance_id == 0
                        && target.expected_policy_seq == 0
                        && !self.rows.contains_key(&k)
                    {
                        let mut s = table(
                            g.sponsor,
                            BULLETINS.into(),
                            q.next_collection_instance_id,
                            None,
                            None,
                            0,
                            q.storage_rate(),
                        );
                        s.ns_owner = NamespaceOwner::gov();
                        q.next_collection_instance_id = add(q.next_collection_instance_id, 1)?;
                        s
                    } else {
                        let mut s = collection(self.rows, target)?.clone();
                        if s.active_record_count != 0 {
                            return Err("nonempty authority table".into());
                        }
                        s.policy_seq = add(s.policy_seq, 1)?;
                        s
                    };
                    s.write_guard = policy.write.clone();
                    s.revoke_or_delete_guard = policy.revoke_or_delete.clone();
                    let value = AppValue::Collection(AppCollectionValueWire::new(s)).priced()?;
                    let AppValue::Collection(priced) = &value else {
                        unreachable!()
                    };
                    let new_bond = priced.spec.total_bond()?;
                    if new_bond > old_bond {
                        let need = new_bond - old_bond;
                        config.vault_bond_gas = config
                            .vault_bond_gas
                            .checked_sub(need)
                            .ok_or("insufficient system config vault for bulletin descriptor")?;
                    } else if old_bond > new_bond {
                        config.vault_bond_gas = add(config.vault_bond_gas, old_bond - new_bond)?;
                    }
                    if writes.insert(k, Some(value)).is_some() {
                        return Err("conflicting module descriptors".into());
                    }
                } else {
                    let s = collection(self.rows, target)?;
                    if s.active_record_count != 0
                        || s.vault_bond_gas != 0
                        || s.allocated_record_bond_gas != 0
                    {
                        return Err("nonempty authority table".into());
                    }
                    config.vault_bond_gas = add(config.vault_bond_gas, s.total_bond()?)?;
                    writes.insert(k, None);
                }
            }
            ResumeDerivations { reason_digest } => {
                if **reason_digest == [0; 32] || !rt.paused {
                    return Err("no active restriction".into());
                }
                rt.paused = false;
            }
            UpdatePortalOrigins {
                extra_portal_origins,
            } => {
                let q4 = q.q4.ok_or("Q4 portal schedule inactive")?;
                let refs: Vec<&str> = extra_portal_origins.iter().map(String::as_str).collect();
                let next_fed = if refs.is_empty() {
                    // Explicit empty list clears governed extra origins (even overriding genesis extras).
                    PortalFederatedOrigins::default()
                } else {
                    PortalFederatedOrigins::from_origins(&q4.origin_sha256, &refs)?
                        .expect("non-empty validated federated origins")
                };
                if rt.portal_federated_origins == Some(next_fed) {
                    return Err("redundant portal origins update".into());
                }
                rt.portal_federated_origins = Some(next_fed);
            }
            ScheduleProtocolUpgrade { spec, hotfix } => {
                if rt.pending.is_some()
                    || spec.upgrade_id <= rt.last_upgrade_id
                    || rt
                        .active
                        .is_some_and(|a| a.version >= spec.target_protocol_version)
                {
                    return Err("stale or pending upgrade".into());
                }
                let time = if preview {
                    p.executable_after_unix_ms
                } else {
                    now
                };
                // Voting cannot close in the submission block.
                let height = add(self.pos.height, u64::from(preview))?;
                let boundary = spec.boundary(height, time, *hotfix)?;
                let plan = UpgradePlan {
                    spec: spec.clone(),
                    proposal_id: p.id,
                    executed_height: height,
                    executed_ms: time,
                    hotfix: *hotfix,
                    cancelled: false,
                };
                self.system_write(g, UPGRADE, CONFIG_KEY, &plan, writes)?;
                rt.pending = Some(boundary);
                rt.last_upgrade_id = spec.upgrade_id;
            }
        }
        q.protocol = Some(rt);
        Ok(())
    }
}

impl Execution<'_, '_> {
    fn submit_protocol(
        &self,
        g: G2Schedule,
        q: RecordsEconomics,
        ctx: &mut GovernanceContext<'_, '_>,
        state: &mut GovernanceState,
        id: u64,
        action: &GovernanceAction,
        deposit: u64,
        effects: &mut Effects,
    ) -> Result<GovernanceProposal, String> {
        let GovernanceAction::System { system_action } = action else {
            return Err("expected system proposal".into());
        };
        let class = system_action.class();
        let (required, period, delay) = class.terms();
        if id != state.next_proposal_id || deposit != required || !self.alg.is_pq() {
            return Err("invalid protocol proposal or deposit".into());
        }
        if class == ProtocolClass::Hotfix {
            self.security(g, ctx)?;
        }
        let now = self.pos.timestamp_ms;
        let deadline = add(now, period)?;
        let unlock = add(deadline, delay)?;
        let mut p = GovernanceProposal {
            sealed: None,
            grant_veto: None,
            id,
            config_instance: g.first_instance,
            config_version: 1,
            proposer: self.sender,
            action: action.clone(),
            created_height: self.pos.height,
            created_tx_idx: self.pos.ordinal,
            start_ms: now,
            deadline_ms: deadline,
            executable_after_unix_ms: unlock,
            expires_ms: add(unlock, GOV_EXECUTION_WINDOW_MS)?,
            deposit_gas: deposit,
            status: GOV_VOTING,
            ballot_rows: 0,
            burned: false,
            native: true,
            tally: GovernanceTallyState {
                snapshot_gov_day: gov_day(now)?,
                ..Default::default()
            },
            control: Some(ProposalControl {
                seats: if class == ProtocolClass::Upgrade {
                    let min_l2_bond = q
                        .protocol
                        .map_or(0, |rt| rt.min_l2_signer_bond_urta)
                        .max(MIN_L2_SIGNER_BOND_URTA);
                    ctx.seats(min_l2_bond)?
                } else {
                    vec![]
                },
                revision: q.protocol.ok_or("missing protocol state")?.revision,
                ..Default::default()
            }),
        };
        self.prepare_seal(q, ctx, &mut p, false)?;
        let mut preview = q;
        let mut preview_config = collection(self.rows, &g.config())?.clone();
        let mut writes = Writes::new();
        self.dispatch_system(
            g,
            &mut preview,
            ctx,
            &mut preview_config,
            &p,
            &mut writes,
            &mut Effects::default(),
            true,
        )?;
        for v in writes.values().flatten() {
            if let AppValue::Collection(c) = v {
                c.spec.check_rp_guards(q.q4_at(self.pos.height))?;
            }
        }
        ctx.open(&mut p, true)?;
        if p.tally.quorum_denominator == 0 {
            return Err("no mature protocol electorate".into());
        }
        state.next_proposal_id = add(id, 1)?;
        state.open_proposals = add(state.open_proposals, 1)?;
        effects.lock = deposit;
        Ok(p)
    }

    fn execute_protocol(
        &self,
        g: G2Schedule,
        q: &mut RecordsEconomics,
        ctx: &GovernanceContext<'_, '_>,
        config: &mut AppCollectionSpec,
        state: &mut GovernanceState,
        p: &mut GovernanceProposal,
        writes: &mut Writes,
        effects: &mut Effects,
    ) -> Result<(), String> {
        let now = self.pos.timestamp_ms;
        if p.pending_handover() {
            if now < p.control.as_ref().unwrap().handover_until {
                return Err("dACME handover pending".into());
            }
            p.status = GOV_CANCELLED;
            state.open_proposals = adjust(state.open_proposals, 1, 0)?;
            return Ok(());
        }
        if p.terminal() || now < p.deadline_ms {
            return Err("closed or still voting".into());
        }
        let a = p.system_action()?;
        let ctrl = p.control.as_ref().ok_or("no protocol controls")?;
        let (pass, burn) = a.class().outcome(&p.tally, ctrl)?;
        if !pass || ctrl.review == ComplianceReview::Vetoed {
            p.status = GOV_REJECTED;
        } else if now >= p.expires_ms {
            p.status = GOV_CANCELLED
        } else if now < p.executable_after_unix_ms {
            if p.status == GOV_TIMELOCK {
                return Err("still locked".into());
            }
            p.status = GOV_TIMELOCK;
            return Ok(());
        } else if a.needs_endorsement() && ctrl.review != ComplianceReview::Endorsed {
            p.status = GOV_REJECTED;
        } else {
            self.dispatch_system(g, q, ctx, config, p, writes, effects, false)?;
            if let SystemGovAction::UpdateDacmeOrBeaconRoster {
                next_dacme_attestor_pks_digest: Some(_),
                roster_grant_ttl_ms,
                ..
            } = a
            {
                let until = add(now, *roster_grant_ttl_ms)?;
                let ctrl = p.control.as_mut().unwrap();
                ctrl.handover_until = until;
                ctrl.revision = q.protocol.unwrap().revision;
            }
            p.status = GOV_EXECUTED;
        }
        effects.release = Some((p.proposer, p.deposit_gas, burn));
        p.burned = burn;
        if !p.pending_handover() {
            state.open_proposals = adjust(state.open_proposals, 1, 0)?;
        }
        Ok(())
    }
    pub(super) fn protocol_command(
        &self,
        cmd: &Cmd,
        mut ctx: GovernanceContext<'_, '_>,
        q: &mut RecordsEconomics,
        writes: &mut Writes,
        effects: &mut Effects,
    ) -> Result<(), String> {
        let g = q.g2_at(self.pos.height).ok_or("G2 inactive")?;
        if self.request.target != g.config() {
            return Err("wrong protocol generation".into());
        }
        let mut config = collection(self.rows, &g.config())?.clone();
        let b = config.module.clone().ok_or("unbound system config")?;
        let mut state = GovernanceState::decode(&stored(self.rows, &config, CONFIG_KEY)?)?;
        let mut proposals = self.related(&b, Role::Proposals)?;
        let now = self.pos.timestamp_ms;
        let mut was_reserved = false;
        let p = match cmd {
            Cmd::EmergencyRestriction { restriction } => {
                let mut rt = q.protocol.ok_or("inactive protocol")?;
                self.restrict(*q, &ctx, g, restriction, writes, &mut rt)?;
                q.protocol = Some(rt);
                return Ok(());
            }
            Cmd::SubmitSealedGovernanceProposal {
                proposal_id,
                action,
                deposit_gas,
                ..
            }
            | Cmd::SubmitGovernanceProposal {
                proposal_id,
                action,
                deposit_gas,
            } => self.submit_protocol(
                g,
                *q,
                &mut ctx,
                &mut state,
                *proposal_id,
                action,
                *deposit_gas,
                effects,
            )?,
            Cmd::PruneGovernanceProposal {
                proposal_id,
                ballot_keys,
            } => {
                let mut p = GovernanceProposal::decode(&stored(
                    self.rows,
                    &proposals,
                    &proposal_id.to_be_bytes(),
                )?)?;
                if matches!(p.action,GovernanceAction::System{ref system_action} if matches!(system_action.as_ref(),SystemGovAction::ScheduleProtocolUpgrade{spec,..} if q.protocol.and_then(|s|s.pending).is_some_and(|v|v.id==spec.upgrade_id)))
                {
                    return Err("pending upgrade needs cancellation reference".into());
                }
                self.prune(&mut proposals, &b, &mut p, ballot_keys, writes)?;
                return descriptor(writes, proposals);
            }
            Cmd::SubmitTrackAComplianceReview { proposal, .. }
            | Cmd::CastSealedGovernanceVote { proposal, .. }
            | Cmd::RevealGovernanceVote { proposal, .. }
            | Cmd::RequestGovernancePulse { proposal, .. }
            | Cmd::ReportGovernanceMirrorOutage { proposal, .. }
            | Cmd::CastGovernanceVote { proposal, .. }
            | Cmd::ExecuteGovernanceProposal { proposal }
            | Cmd::VetoOrCancelGovernanceProposal { proposal }
            | Cmd::CompleteDacmeRosterUpdate { proposal, .. } => {
                let mut p = GovernanceProposal::decode(&stored(
                    self.rows,
                    &proposals,
                    &proposal.proposal_id.to_be_bytes(),
                )?)?;
                if p.reference()? != *proposal
                    || p.config_instance != g.first_instance
                    || p.config_version != 1
                {
                    return Err("wrong protocol reference".into());
                }
                was_reserved = p.reserves_capacity();
                if !self.sealed_command(cmd, &ctx, q, &mut state, &b, &mut p, writes, effects)? {
                    match cmd {
                        Cmd::CastGovernanceVote {
                            role: VoteRole::L2Seat,
                            choice,
                            ..
                        } => {
                            if p.status != GOV_VOTING
                                || now >= p.deadline_ms
                                || p.system_action()?.class() != ProtocolClass::Upgrade
                            {
                                return Err("L2 chamber closed".into());
                            }
                            let c = p.control.as_mut().ok_or("no frozen seats")?;
                            if c.seats.binary_search(&self.sender).is_err() {
                                return Err("no frozen L2 seat".into());
                            }
                            let mut s = self.related(&b, Role::Ballots)?;
                            let ballot = GovernanceBallot::Vote {
                                voter: self.sender,
                                role: VoteRole::L2Seat,
                                choice: *choice,
                                weight: 1,
                            };
                            let key = ballot.key(p.id);
                            if get(self.rows, &s, &key)?.is_some() {
                                return Err("duplicate L2 vote".into());
                            }
                            let bucket = match choice {
                                VoteChoice::Yes => &mut c.yes,
                                VoteChoice::No => &mut c.no,
                                _ => return Err("expected L2 yes or no".into()),
                            };
                            *bucket = bucket.checked_add(1).ok_or("seat overflow")?;
                            p.ballot_rows = add(p.ballot_rows, 1)?;
                            self.put(writes, &mut s, &key, vec![], encode(&ballot)?, None)?;
                            descriptor(writes, s)?;
                        }
                        Cmd::CastGovernanceVote { role, choice, .. } => {
                            self.vote(&ctx, &state, &b, &mut p, *role, *choice, None, writes)?
                        }
                        Cmd::SubmitTrackAComplianceReview { endorsed, .. } => {
                            if self.sender != g.reviewer
                                || !self.alg.is_pq()
                                || !p.system_action()?.needs_endorsement()
                                || p.terminal()
                                || now >= p.executable_after_unix_ms
                            {
                                return Err("review not authorized or too late".into());
                            }
                            let c = p.control.as_mut().ok_or("missing review control")?;
                            if c.review != ComplianceReview::Pending {
                                return Err("review already recorded".into());
                            }
                            c.review = if *endorsed {
                                ComplianceReview::Endorsed
                            } else {
                                ComplianceReview::Vetoed
                            };
                        }
                        Cmd::ExecuteGovernanceProposal { .. } => self.execute_protocol(
                            g,
                            q,
                            &ctx,
                            &mut config,
                            &mut state,
                            &mut p,
                            writes,
                            effects,
                        )?,
                        Cmd::CompleteDacmeRosterUpdate { roster_pks, .. } => {
                            let SystemGovAction::UpdateDacmeOrBeaconRoster {
                                next_dacme_attestor_pks_digest: Some(d),
                                ..
                            } = p.system_action()?
                            else {
                                return Err("not a dACME proposal".into());
                            };
                            let rt = q.protocol.as_mut().ok_or("inactive protocol")?;
                            if !p.pending_handover()
                                || p.control.as_ref().is_none_or(|c| {
                                    now >= c.handover_until || c.revision != rt.revision
                                })
                                || dacme_commitment(roster_pks)? != *d
                            {
                                return Err("invalid, superseded or expired dACME ticket".into());
                            }
                            rt.dacme_digest = Some(*d);
                            rt.revision = add(rt.revision, 1)?;
                            effects.protocol.dacme = Some(dacme_map(roster_pks));
                            p.control.as_mut().unwrap().delivered = true;
                            state.open_proposals = adjust(state.open_proposals, 1, 0)?;
                        }
                        Cmd::VetoOrCancelGovernanceProposal { .. } => {
                            self.security(g, &ctx)?;
                            let SystemGovAction::ScheduleProtocolUpgrade { spec, .. } =
                                p.system_action()?
                            else {
                                return Err("not an upgrade".into());
                            };
                            let rt = q.protocol.as_mut().ok_or("inactive protocol")?;
                            if p.status != GOV_EXECUTED
                                || rt.pending.is_none_or(|v| {
                                    v.id != spec.upgrade_id || v.due(self.pos.height, now)
                                })
                            {
                                return Err("upgrade cancellation too late".into());
                            }
                            let s = collection(self.rows, &g.table(UPGRADE)?)?;
                            let mut plan: UpgradePlan =
                                decode(&stored(self.rows, s, CONFIG_KEY)?.body)?;
                            if plan.proposal_id != p.id || plan.spec != *spec || plan.cancelled {
                                return Err("stale upgrade".into());
                            }
                            plan.cancelled = true;
                            self.system_write(g, UPGRADE, CONFIG_KEY, &plan, writes)?;
                            rt.pending = None;
                            p.status = GOV_CANCELLED;
                        }
                        _ => return Err("unsupported protocol command".into()),
                    }
                }
                p
            }
            _ => return Err("team command cannot address system tables".into()),
        };
        self.put(
            writes,
            &mut proposals,
            &p.id.to_be_bytes(),
            p.attrs()?,
            encode(&p)?,
            Some(p.proposer),
        )?;
        descriptor(writes, proposals)?;
        self.settle_seal(q, &mut state, &p, was_reserved, true, effects)?;
        if matches!(
            cmd,
            Cmd::SubmitGovernanceProposal { .. }
                | Cmd::SubmitSealedGovernanceProposal { .. }
                | Cmd::ReportGovernanceMirrorOutage { .. }
                | Cmd::ExecuteGovernanceProposal { .. }
                | Cmd::CompleteDacmeRosterUpdate { .. }
        ) {
            self.put(
                writes,
                &mut config,
                CONFIG_KEY,
                vec![],
                encode(&state)?,
                None,
            )?;
            descriptor(writes, config)?;
        }
        Ok(())
    }
}
