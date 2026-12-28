//! Governance writes use the same overlay, price checks and sponsor accounting
//! as ordinary Q1 records. There is no generic "act as owner" payload.
use super::*;
use crate::chain_kernel::PasskeyCredential;
use crate::committee::{CommitteeEpochState, L2SignerRegistration, ThresholdKeySlot};
use crate::records::governance::member_weight;
use crate::stake::{gov_day, G0Header, StakeCutover, StakeKey, StakeObject, StakeRow, StakeTime};
use GovernanceCommand as Cmd;
mod sealed;
mod system;
use ModuleRole as Role;

pub(crate) struct GovernanceContext<'a, 'b> {
    pub accounts: Metered<'a, 'b, AccountId, AccountState>,
    pub stake: Metered<'a, 'b, StakeKey, StakeRow>,
    pub header: Option<&'a mut G0Header>,
    pub cutover: Option<&'a StakeCutover>,
    pub committees: Metered<'a, 'b, ThresholdKeySlot, CommitteeEpochState>,
    pub registrations: Metered<'a, 'b, AccountId, L2SignerRegistration>,
    pub gas_target: u64,
    pub beacon_busy: bool,
    pub chain: &'a str,
    pub directory: Option<&'a crate::state_delta::TkdDirectorySummary>,
    pub masters: Metered<'a, 'b, Hash256, crate::state_delta::TkdMasterRecord>,
    pub beacon: Metered<'a, 'b, Hash256, crate::state_delta::BeaconNamespaceEntry>,
}

#[derive(Default)]
pub(super) struct Effects {
    pub(super) lock: u64,
    release: Option<(AccountId, u64, bool)>,
    refund_pulse: Option<AccountId>,
    payment: Option<(AccountId, AccountId, u64)>,
    credentials: Option<(AccountId, Vec<PasskeyCredential>, bool)>,
    pub(super) protocol: ProtocolChanges,
}
impl Effects {
    pub(super) fn affected_accounts(&self) -> BTreeSet<AccountId> {
        let mut ids = BTreeSet::new();
        if let Some((id, _, _)) = self.release {
            ids.insert(id);
        }
        if let Some(id) = self.refund_pulse {
            ids.insert(id);
        }
        if let Some((from, to, _)) = self.payment {
            ids.extend([from, to]);
        }
        if let Some((id, _, _)) = self.credentials {
            ids.insert(id);
        }
        ids
    }
    pub(super) fn credential_growth(&self, id: AccountId) -> Result<usize, String> {
        if let Some((owner, keys, _)) = &self.credentials {
            if *owner == id {
                let map: BTreeMap<_, _> = keys.iter().map(|k| (&k.cred_id, k)).collect();
                return Ok(encode(&map)?.len());
            }
        }
        Ok(0)
    }
    pub(super) fn release_amount(&self) -> Result<u64, String> {
        add(
            self.release.map_or(0, |(_, n, _)| n),
            if self.refund_pulse.is_some() {
                PULSE_FEE
            } else {
                0
            },
        )
    }
    pub(super) fn burned(&self) -> u64 {
        self.release.filter(|r| r.2).map_or(0, |r| r.1)
    }
    pub(super) fn settle(
        self,
        sender: AccountId,
        accounts: &mut OverlayMap<'_, AccountId, AccountState>,
        dirty: &mut BTreeSet<AccountId>,
    ) -> Result<(), String> {
        if let Some((id, keys, pq)) = self.credentials {
            let a = accounts.get_mut(&id).ok_or("missing team account")?;
            a.credentials = keys.into_iter().map(|c| (c.cred_id.clone(), c)).collect();
            a.pq_lock |= pq;
            a.key_epoch = add(a.key_epoch, 1)?;
            a.pending_recovery = None;
            crate::chain_kernel::check_credential_invariants(a)?;
            dirty.insert(id);
        }
        if self.lock != 0 {
            let a = accounts
                .get_mut(&sender)
                .ok_or("unknown governance payer")?;
            a.consume_gas(self.lock)?;
            a.locked_governance_gas = add(a.locked_governance_gas, self.lock)?;
            dirty.insert(sender);
        }
        if let Some((id, n, burn)) = self.release {
            let a = accounts.get_mut(&id).ok_or("missing deposit owner")?;
            a.locked_governance_gas = adjust(a.locked_governance_gas, n, 0)?;
            if !burn {
                a.received_gas = add(a.received_gas, n)?;
            }
            dirty.insert(id);
        }
        if let Some(id) = self.refund_pulse {
            let a = accounts.get_mut(&id).ok_or("missing G3 payer")?;
            a.locked_governance_gas = adjust(a.locked_governance_gas, PULSE_FEE, 0)?;
            a.received_gas = add(a.received_gas, PULSE_FEE)?;
            dirty.insert(id);
        }
        if let Some((owner, recipient, amount)) = self.payment {
            let a = accounts.get_mut(&owner).ok_or("missing team treasury")?;
            a.liquid_uqtn = a
                .liquid_uqtn
                .checked_sub(amount)
                .ok_or("insufficient treasury")?;
            let b = accounts
                .get_mut(&recipient)
                .ok_or("unknown treasury recipient")?;
            b.liquid_uqtn = add(b.liquid_uqtn, amount)?;
            dirty.extend([owner, recipient]);
        }
        Ok(())
    }
}

impl GovernanceContext<'_, '_> {
    fn open(&mut self, p: &mut GovernanceProposal, is_protocol: bool) -> Result<(), String> {
        let o = p.observation()?;
        if self
            .cutover
            .is_some_and(|c| c.mapping.observations.iter().any(|x| x.id == o.id))
        {
            return Err("reserved G0 observation".into());
        }
        let h = self
            .header
            .as_deref_mut()
            .ok_or("native governance requires G0")?;
        h.open_scoped(
            o,
            StakeTime {
                height: p.created_height,
                timestamp_ms: p.start_ms,
                clocked: true,
            },
            is_protocol,
        )?;
        p.tally.quorum_denominator = h.global.mature(p.tally.snapshot_gov_day)?;
        Ok(())
    }
    fn mature(&self, p: &GovernanceProposal, object: StakeObject) -> Result<u64, String> {
        let o = p.observation()?;
        let h = self.header.as_deref().ok_or("G0 inactive")?;
        let window = h
            .windows
            .iter()
            .find(|w| {
                w.observation == o
                    && w.denominator == p.tally.quorum_denominator
                    && w.end_ms == p.deadline_ms
                    && w.started_ms == p.start_ms
            })
            .ok_or("missing governance window")?;
        Ok(h.snapshot_balance(
            window,
            object,
            |id| self.accounts.get(id),
            |key| self.stake.get(key),
        )?
        .mature)
    }
}
fn table(
    owner: AccountId,
    slug: String,
    id: u64,
    module: Option<ModuleBinding>,
    slot: Option<u8>,
    vault: u64,
    rate: u16,
) -> AppCollectionSpec {
    let role = module.as_ref().map(|m| m.role);
    AppCollectionSpec {
        storage_bytes_per_gas: rate,
        version: 1,
        ns_owner: NamespaceOwner::Account {
            owner_account: owner,
        },
        collection_slug: slug,
        mutation_mode: if role == Some(Role::Ballots) {
            MutationMode::ImmutableOnce
        } else {
            MutationMode::MonotonicSeq
        },
        bond_mode: if role == Some(Role::Proposals) {
            BondAccountingMode::RecordCreatorPayer
        } else {
            BondAccountingMode::CollectionVault
        },
        vault_bond_gas: vault,
        vault_sponsor: owner,
        max_record_bytes: MAX_APP_RECORD_WIRE_BYTES as u16,
        write_guard: VerifyGuard::owner(owner),
        revoke_or_delete_guard: None,
        veto_guard: None,
        tkd_read_guard: None,
        spec_locked_bond_gas: 0,
        active_record_count: 0,
        instance_id: id,
        policy_seq: 1,
        allocated_record_bond_gas: 0,
        fixed_template_id: None,
        module,
        bound_weight_slot: slot,
        total_active_weight: 0,
    }
}
fn descriptor(writes: &mut Writes, s: AppCollectionSpec) -> Result<(), String> {
    let value = AppValue::Collection(AppCollectionValueWire::new(s)).priced()?;
    if writes.insert(value.key()?, Some(value)).is_some() {
        return Err("conflicting module descriptors".into());
    }
    Ok(())
}
fn row_key(s: &AppCollectionSpec, key: &[u8]) -> Result<Hash256, String> {
    app_record_state_key(&s.ns_owner, &s.collection_slug, FORMAL_SLOT, key)
}
fn get<'a>(
    rows: &'a Rows<'_, '_>,
    s: &AppCollectionSpec,
    key: &[u8],
) -> Result<Option<&'a AppRecordValueWire>, String> {
    match rows.get(&row_key(s, key)?) {
        None => Ok(None),
        Some(AppValue::Record(r)) if r.instance_id == s.instance_id => Ok(Some(r)),
        _ => Err("invalid governance row".into()),
    }
}
fn stored(
    rows: &Rows<'_, '_>,
    s: &AppCollectionSpec,
    key: &[u8],
) -> Result<AppStateRecord, String> {
    get(rows, s, key)?
        .map(|r| r.record.clone())
        .ok_or_else(|| "missing governance row".into())
}
fn record(
    pos: Position,
    s: &AppCollectionSpec,
    key: &[u8],
    seq_no: u64,
    attrs: Vec<ScalarAttr>,
    body: Vec<u8>,
    payer: Option<AccountId>,
) -> Result<AppValue, String> {
    let role = s.module.as_ref().ok_or("missing module binding")?.role;
    let schema = match role {
        Role::Config => GOV_CONFIG_SCHEMA,
        Role::Proposals => GOV_PROPOSAL_SCHEMA,
        Role::Ballots => GOV_BALLOT_SCHEMA,
        Role::Members => GOV_MEMBER_SCHEMA,
    };
    let v = AppValue::Record(AppRecordValueWire {
        ns_owner: s.ns_owner.clone(),
        collection_slug: s.collection_slug.clone(),
        slot_kind: FORMAL_SLOT,
        record_key: key.to_vec().into(),
        instance_id: s.instance_id,
        cache: AppWireCache::default(),
        record: AppStateRecord {
            storage_bytes_per_gas: s.storage_bytes_per_gas,
            schema_id: schema.into(),
            seq_no,
            status: RecordLifecycleStatus::Active,
            updated_at_height: pos.height,
            updated_at_tx_idx: pos.ordinal,
            updated_at_unix_ms: pos.timestamp_ms,
            expires_at_unix_ms: 0,
            attrs,
            body: body.into(),
            locked_bond_gas: 0,
            bond_payer: payer,
            revocable: false,
            module_role: (role != Role::Members).then_some(role),
        },
    })
    .priced()
    .map_err(|e| format!("G1 {role:?} row: {e}"))?;
    s.check_size(&v)?;
    Ok(v)
}

impl Execution<'_, '_> {
    /// Each record key is written at most once in a plan. Charge the vault
    /// only for net growth and keep creator-funded proposals at their reserve.
    fn change(
        &self,
        writes: &mut Writes,
        s: &mut AppCollectionSpec,
        key: &[u8],
        next: Option<AppValue>,
    ) -> Result<(), String> {
        let k = row_key(s, key)?;
        let old = self.rows.get(&k);
        let before = old.map_or(0, AppValue::bond);
        let after = next.as_ref().map_or(0, AppValue::bond);
        s.active_record_count = adjust(
            s.active_record_count,
            old.is_some() as u64,
            next.is_some() as u64,
        )?;
        if s.bond_mode == BondAccountingMode::CollectionVault {
            s.vault_bond_gas = add(s.vault_bond_gas, before)?
                .checked_sub(after)
                .ok_or("insufficient governance vault")?;
            s.allocated_record_bond_gas = adjust(s.allocated_record_bond_gas, before, after)?;
        } else if old.is_some() && next.is_some() && before != after {
            return Err("governance reserve mismatch".into());
        }
        if writes.insert(k, next).is_some() {
            return Err("duplicate governance write".into());
        }
        Ok(())
    }
    fn put(
        &self,
        writes: &mut Writes,
        s: &mut AppCollectionSpec,
        key: &[u8],
        attrs: Vec<ScalarAttr>,
        body: Vec<u8>,
        payer: Option<AccountId>,
    ) -> Result<(), String> {
        let prior = get(self.rows, s, key)?;
        let seq = add(prior.map_or(0, |r| r.record.seq_no), 1)?;
        let v = record(self.pos, s, key, seq, attrs, body, payer)?;
        self.change(writes, s, key, Some(v))
    }
    fn related(&self, b: &ModuleBinding, role: ModuleRole) -> Result<AppCollectionSpec, String> {
        let target = CollectionRef {
            ns_owner: self.request.target.ns_owner.clone(),
            collection_slug: ModuleBinding { role, ..b.clone() }
                .slug(&self.request.target.ns_owner)?,
            expected_instance_id: add(b.config_instance, role.offset())?,
            expected_policy_seq: 1,
        };
        let s = collection(self.rows, &target)?;
        if s.module.as_ref() != Some(&ModuleBinding { role, ..b.clone() }) {
            return Err("wrong module role".into());
        }
        Ok(s.clone())
    }
    fn roster(
        &self,
        state: &GovernanceState,
        b: &ModuleBinding,
    ) -> Result<AppCollectionSpec, String> {
        let VoteWeightSource::AppMemberCollection {
            collection: r,
            weight_attr_slot,
        } = &state.config.weight_source
        else {
            return Err("no member table".into());
        };
        let s = collection(self.rows, r)?;
        if s.module.as_ref()
            != Some(&ModuleBinding {
                role: Role::Members,
                ..b.clone()
            })
            || s.bound_weight_slot != Some(*weight_attr_slot)
        {
            return Err("stale member binding".into());
        }
        Ok(s.clone())
    }
    fn check_config(
        &self,
        ctx: &GovernanceContext<'_, '_>,
        state: &GovernanceState,
        c: &GovernanceModuleConfig,
        spec: &AppCollectionSpec,
        next: RecordsEconomics,
    ) -> Result<(), String> {
        state.validate(&spec.ns_owner, c)?;
        if c.allow_sealed_ballots
            && (next.g3_at(self.pos.height).is_none() || !state.config.allow_sealed_ballots)
        {
            return Err("G3 requires explicit installation consent".into());
        }
        if c.permissions_mask & GOV_ROTATE != 0
            && (next.g2_at(self.pos.height).is_none() || next.q4_at(self.pos.height).is_none())
        {
            return Err("credential delegation requires G2 and Q4".into());
        }
        // Check the whole lifetime even for an installation or a config vote.
        let end = add(self.pos.timestamp_ms, c.voting_period_ms)?;
        add(add(end, c.timelock_delay_ms)?, GOV_EXECUTION_WINDOW_MS)?;
        let mut guards = spec.clone();
        guards.write_guard = c.proposer_guard.clone();
        guards.veto_guard = c.security_veto_guard.clone();
        guards.check_rp_guards(next.q4_at(self.pos.height))?;
        match &c.weight_source {
            VoteWeightSource::FixedAccountWeights { weights } => {
                if weights.keys().any(|id| !ctx.accounts.contains_key(id)) {
                    return Err("missing fixed voter".into());
                }
            }
            VoteWeightSource::NativeL1MatureStake if ctx.header.is_none() => {
                return Err("native governance requires G0".into())
            }
            _ => {}
        }
        for r in &c.allowed_target_collections {
            self.business_table(r)?;
        }
        Ok(())
    }
    fn business_table(&self, r: &CollectionRef) -> Result<AppCollectionSpec, String> {
        let s = collection(self.rows, r)?;
        if r.ns_owner != self.request.target.ns_owner
            || s.module.is_some()
            || s.fixed_template_id.is_some()
            || s.bound_weight_slot.is_some()
            || s.vault_sponsor != r.ns_owner.account()?
        {
            return Err("invalid governance business target".into());
        }
        Ok(s.clone())
    }
    /// Free ballot and config funds back live proposals. Keep them available
    /// until closure. The sponsor can always replenish a depleted vault.
    pub(super) fn check_vault_release(&self, s: &AppCollectionSpec) -> Result<(), String> {
        let Some(b) = &s.module else { return Ok(()) };
        if !matches!(b.role, Role::Ballots | Role::Config) {
            return Ok(());
        }
        let key = app_collection_state_key(&s.ns_owner, &Role::Config.slug(&b.instance_slug)?)?;
        let Some(AppValue::Collection(config)) = self.rows.get(&key) else {
            return Err("missing governance config".into());
        };
        if config.spec.instance_id != b.config_instance
            || GovernanceState::decode(&stored(self.rows, &config.spec, CONFIG_KEY)?)?
                .open_proposals
                != 0
        {
            return Err("governance vault backs outstanding proposals".into());
        }
        Ok(())
    }

    fn install_governance(
        &self,
        ctx: &GovernanceContext<'_, '_>,
        next: &mut RecordsEconomics,
        writes: &mut Writes,
        c: &GovernanceModuleConfig,
        vault: u64,
    ) -> Result<(), String> {
        let owner = self.request.target.ns_owner.account()?;
        if owner != self.sender {
            return Err("only owner can install governance".into());
        }
        let name = self
            .request
            .target
            .collection_slug
            .strip_suffix("-config")
            .ok_or("invalid governance name")?;
        let id = next.next_collection_instance_id;
        next.next_collection_instance_id = add(id, 3)?;
        let b = ModuleBinding {
            instance_slug: name.to_owned(),
            config_instance: id,
            role: Role::Config,
        };
        let create = |role: ModuleRole, funding| -> Result<AppCollectionSpec, String> {
            let slug = role.slug(name)?;
            if self.rows.contains_key(&app_collection_state_key(
                &self.request.target.ns_owner,
                &slug,
            )?) {
                return Err("module collection already exists".into());
            }
            Ok(table(
                owner,
                slug,
                add(id, role.offset())?,
                Some(ModuleBinding { role, ..b.clone() }),
                None,
                funding,
                next.storage_rate(),
            ))
        };
        let mut config = create(Role::Config, 0)?;
        let proposals = create(Role::Proposals, 0)?;
        let ballots = create(Role::Ballots, vault)?;
        let state = GovernanceState::initial(c.clone());
        self.check_config(ctx, &state, c, &config, *next)?;
        if let VoteWeightSource::AppMemberCollection {
            collection: r,
            weight_attr_slot,
        } = &c.weight_source
        {
            let mut s = collection(self.rows, r)?.clone();
            if s.module.is_some()
                || s.active_record_count != 0
                || s.bound_weight_slot != Some(*weight_attr_slot)
            {
                return Err("roster must be empty and unbound".into());
            }
            s.module = Some(ModuleBinding {
                role: Role::Members,
                ..b
            });
            descriptor(writes, s)?;
        }
        let v = record(
            self.pos,
            &config,
            CONFIG_KEY,
            1,
            vec![],
            encode(&state)?,
            None,
        )?;
        config.vault_bond_gas = v.bond();
        self.change(writes, &mut config, CONFIG_KEY, Some(v))?;
        for s in [config, proposals, ballots] {
            descriptor(writes, s)?;
        }
        Ok(())
    }
}

impl Execution<'_, '_> {
    fn set_member(
        &self,
        state: &GovernanceState,
        b: &ModuleBinding,
        ctx: &GovernanceContext<'_, '_>,
        writes: &mut Writes,
        member: AccountId,
        weight: Option<u64>,
        expected: u64,
    ) -> Result<(), String> {
        if self.sender != self.request.target.ns_owner.account()?
            || member.is_system_reserved()
            || !ctx.accounts.contains_key(&member)
            || self.pos.timestamp_ms < state.roster_locked_until_ms
        {
            return Err("unauthorized or frozen governance roster".into());
        }
        let mut s = self.roster(state, b)?;
        let k = member.as_bytes();
        let old = get(self.rows, &s, k)?;
        let prior = old.map(|r| member_weight(&s, r)).transpose()?;
        if prior == weight || weight == Some(0) || expected != old.map_or(0, |r| r.record.seq_no) {
            return Err("empty or stale membership update".into());
        }
        s.total_active_weight = adjust(
            s.total_active_weight,
            prior.unwrap_or(0),
            weight.unwrap_or(0),
        )?;
        if let Some(val) = weight {
            let mut attrs =
                vec![ScalarAttr::Uint64 { val: 0 }; s.bound_weight_slot.unwrap() as usize];
            attrs.push(ScalarAttr::Uint64 { val });
            self.put(writes, &mut s, k, attrs, vec![], None)?;
        } else {
            self.change(writes, &mut s, k, None)?;
        }
        descriptor(writes, s)
    }
    fn vote(
        &self,
        ctx: &GovernanceContext<'_, '_>,
        state: &GovernanceState,
        b: &ModuleBinding,
        p: &mut GovernanceProposal,
        role: VoteRole,
        choice: VoteChoice,
        ticket: Option<&MirrorTicket>,
        writes: &mut Writes,
    ) -> Result<(), String> {
        if p.status != GOV_VOTING || self.pos.timestamp_ms >= p.deadline_ms {
            return Err("voting closed".into());
        }
        let voter = self.sender;
        let mut s = self.related(b, Role::Ballots)?;
        let key = governance_ballot_key(p.id, voter, role);
        if get(self.rows, &s, &key)?.is_some() {
            return Err("duplicate governance vote".into());
        }
        // The proxy algorithm runs on a scratch tally before opening.
        // Abstain here marks a committed proxy, never a counted option.
        let mut scratch = GovernanceTallyState {
            quorum_denominator: p.tally.quorum_denominator,
            ..Default::default()
        };
        let credit = |p: &mut GovernanceProposal, w| {
            if ticket.is_some() {
                Ok(())
            } else {
                p.tally.credit(choice, w)
            }
        };
        let weight = match (&state.config.weight_source, role) {
            (VoteWeightSource::FixedAccountWeights { weights }, VoteRole::Member) => {
                let w = *weights.get(&voter).ok_or("unlisted fixed voter")?;
                credit(p, w)?;
                w
            }
            (VoteWeightSource::AppMemberCollection { .. }, VoteRole::Member) => {
                let roster = self.roster(state, b)?;
                let r = get(self.rows, &roster, voter.as_bytes())?.ok_or("not a member")?;
                if (r.record.updated_at_height, r.record.updated_at_tx_idx)
                    >= (p.created_height, p.created_tx_idx)
                    || roster.total_active_weight != p.tally.quorum_denominator
                {
                    return Err("member outside voting snapshot".into());
                }
                let w = member_weight(&roster, r)?;
                credit(p, w)?;
                w
            }
            (
                VoteWeightSource::NativeL1MatureStake,
                VoteRole::Validator | VoteRole::Delegator { .. },
            ) => {
                let validator = if let VoteRole::Delegator { validator } = role {
                    validator
                } else {
                    voter
                };
                if validator.is_system_reserved() {
                    return Err("invalid snapshot validator".into());
                }
                let slot_key = governance_proxy_key(p.id, validator);
                let mut slot = match get(self.rows, &s, &slot_key)? {
                    None => {
                        p.ballot_rows = add(p.ballot_rows, 1)?;
                        ValidatorProposalSlot::default()
                    }
                    Some(r) => match GovernanceBallot::decode(&r.record)? {
                        GovernanceBallot::Proxy { slot, validator: v } if v == validator => slot,
                        _ => return Err("invalid governance proxy".into()),
                    },
                };
                let w = if role == VoteRole::Validator {
                    let own = ctx.mature(p, StakeObject::SelfBond { account: voter })?;
                    let inbound = ctx.mature(p, StakeObject::Inbound { account: voter })?;
                    slot.vote(
                        if ticket.is_some() {
                            &mut scratch
                        } else {
                            &mut p.tally
                        },
                        choice,
                        own,
                        inbound,
                    )?
                } else {
                    let w = ctx.mature(
                        p,
                        StakeObject::Edge {
                            owner: voter,
                            validator,
                        },
                    )?;
                    scratch.abstain = slot.effective_counted_uqtn;
                    slot.take_edge(
                        if ticket.is_some() {
                            &mut scratch
                        } else {
                            &mut p.tally
                        },
                        choice,
                        w,
                    )?;
                    w
                };
                self.put(
                    writes,
                    &mut s,
                    &slot_key,
                    vec![],
                    encode(&GovernanceBallot::Proxy { slot, validator })?,
                    None,
                )?;
                w
            }
            (_, VoteRole::L2Seat)
                if ticket.is_some()
                    && p.control
                        .as_ref()
                        .is_some_and(|c| c.seats.binary_search(&voter).is_ok()) =>
            {
                1
            }
            _ => return Err("role does not match voting source".into()),
        };
        let vote = if let Some(ticket) = ticket {
            GovernanceBallot::Sealed {
                voter,
                role,
                weight,
                ticket: ticket.clone(),
                opening: None,
            }
        } else {
            GovernanceBallot::Vote {
                voter,
                role,
                choice,
                weight,
            }
        };
        self.put(writes, &mut s, &key, vec![], encode(&vote)?, None)?;
        p.ballot_rows = add(p.ballot_rows, 1)?;
        descriptor(writes, s)
    }

    // Use the actual proposal slots for the Q1 guard. At submission
    // TargetCurrent is absent. At veto it is the live, pre-cancel APPR.
    fn proposal_guard(
        &self,
        s: &AppCollectionSpec,
        guard: &VerifyGuard,
        role: GuardRole,
        p: &GovernanceProposal,
    ) -> Result<(), String> {
        let k = p.id.to_be_bytes();
        let current = if role == GuardRole::Veto {
            let binding = s.module.as_ref().ok_or("missing config binding")?;
            let proposals = self.related(binding, Role::Proposals)?;
            Some(stored(self.rows, &proposals, &k)?)
        } else {
            None
        };
        let proposed = RecordInput {
            record_key: k.to_vec().into(),
            expected_seq_no: current.as_ref().map_or(0, |r| r.seq_no),
            schema_id: GOV_PROPOSAL_SCHEMA.into(),
            expires_at_unix_ms: 0,
            attrs: p.attrs()?,
            body: encode(p)?.into(),
        };
        if !self.evaluate_guard(guard, &s.ns_owner, role, current.as_ref(), Some(&proposed))? {
            return Err("governance authorization denied".into());
        }
        Ok(())
    }
    /// Validate a scoped dispatch twice. At submission use disposable writes
    /// and project the target out to its largest possible execution position.
    fn dispatch(
        &self,
        ctx: &GovernanceContext<'_, '_>,
        next: RecordsEconomics,
        state: &GovernanceState,
        spec: &AppCollectionSpec,
        action: &GovernanceAction,
        writes: &mut Writes,
        effects: &mut Effects,
        preview_at: Option<u64>,
    ) -> Result<(), String> {
        use GovernanceAction::*;
        state.permits(&spec.ns_owner, action)?;
        match action {
            System { .. } => Err("system action outside sys:gov".into()),
            SignalingOrDecryptGrant {
                authorized_subject, ..
            } => {
                if next.g2_at(self.pos.height).is_none()
                    || !next.q2_active(self.pos.height)
                    || !ctx.accounts.contains_key(authorized_subject)
                    || state.config.security_veto_guard.is_none()
                {
                    return Err(
                        "scoped grant requires G2, Q2, a registered subject and a veto guard"
                            .into(),
                    );
                }
                Ok(())
            }
            AccountRotateCredentials { grant_ttl_ms, .. } => {
                if next.g2_at(self.pos.height).is_none() || next.q4_at(self.pos.height).is_none() {
                    return Err("credential grant requires G2 and Q4".into());
                }
                add(self.pos.timestamp_ms, *grant_ttl_ms)?;
                Ok(())
            }
            Signaling { .. } => Ok(()),
            AccountTreasurySpend {
                recipient,
                amount_uqtn,
                ..
            } => {
                let owner = spec.ns_owner.account()?;
                if !ctx.accounts.contains_key(recipient)
                    || ctx
                        .accounts
                        .get(&owner)
                        .is_none_or(|a| a.liquid_uqtn < *amount_uqtn)
                {
                    return Err("unknown recipient or insufficient treasury".into());
                }
                effects.payment = Some((owner, *recipient, *amount_uqtn));
                Ok(())
            }
            UpdateGovernanceModuleConfig { next_config } => {
                self.check_config(ctx, state, next_config, spec, next)?;
                let mut updated = state.clone();
                updated.config = next_config.as_ref().clone();
                let v = record(
                    self.pos,
                    spec,
                    CONFIG_KEY,
                    u64::MAX,
                    vec![],
                    encode(&updated)?,
                    None,
                )?;
                let budget = add(spec.vault_bond_gas, spec.allocated_record_bond_gas)?;
                if v.bond() > budget {
                    return Err("fund config vault before update".into());
                }
                Ok(())
            }
            _ => {
                let r = action.target().ok_or("missing target")?;
                let mut t = self.business_table(r)?;
                let op = match action {
                    AppPutRecord { value, .. } => RecordAction::PutAppRecord {
                        value: value.clone(),
                    },
                    AppStageRecord { value, .. } => RecordAction::StageAppRecord {
                        value: value.clone(),
                    },
                    AppRevokeOrDeleteRecord {
                        record_key,
                        expected_seq_no,
                        is_physical_delete,
                        reason_code,
                        ..
                    } => {
                        if *is_physical_delete {
                            RecordAction::DeleteOrSweepAppRecord {
                                record_key: record_key.clone(),
                                expected_seq_no: *expected_seq_no,
                            }
                        } else {
                            RecordAction::RevokeAppRecord {
                                record_key: record_key.clone(),
                                expected_seq_no: *expected_seq_no,
                                reason_code: *reason_code,
                            }
                        }
                    }
                    AppUpdateGuard { policy, .. } => {
                        let allows_nonempty = matches!(
                            t.mutation_mode,
                            MutationMode::MonotonicSeq | MutationMode::RevocableClaim
                        );
                        if (!allows_nonempty && t.active_record_count != 0)
                            || (!next.q2_active(self.pos.height)
                                && policy.tkd_read_guard.is_some())
                        {
                            return Err("policy needs compatible target and active features".into());
                        }
                        // Bonds already allocated to records stay where they are.
                        let total = add(t.spec_locked_bond_gas, t.vault_bond_gas)?;
                        t.write_guard = policy.write.clone();
                        t.revoke_or_delete_guard = policy.revoke_or_delete.clone();
                        t.veto_guard = policy.veto.clone();
                        t.tkd_read_guard = policy.tkd_read_guard.clone();
                        t.policy_seq = add(t.policy_seq, 1)?;
                        t.check_rp_guards(next.q4_at(self.pos.height))?;
                        let price =
                            AppValue::Collection(AppCollectionValueWire::new(t.clone()))
                                .required_bond()?;
                        if t.bond_mode == BondAccountingMode::CollectionVault {
                            t.vault_bond_gas = total
                                .checked_sub(price)
                                .ok_or("insufficient target policy vault")?;
                        } else if price > total {
                            return Err("target policy would debit owner".into());
                        }
                        return descriptor(writes, t);
                    }
                    _ => return Err("unsupported G1 action".into()),
                };
                if let Some(dispatch_ms) = preview_at {
                    // Reject a TTL that cannot survive even the earliest dispatch.
                    if let RecordAction::PutAppRecord { value }
                    | RecordAction::StageAppRecord { value } = &op
                    {
                        let delay = match t.mutation_mode {
                            MutationMode::TimelockStaged { delay_ms } => delay_ms,
                            _ => 0,
                        };
                        let earliest = add(dispatch_ms, delay)?;
                        if value.expires_at_unix_ms != 0 && value.expires_at_unix_ms <= earliest {
                            return Err("target expires before governance dispatch".into());
                        }
                    }
                }
                self.record(&op, &mut t, writes, true)?;
                if preview_at.is_some() {
                    for v in writes.values().flatten() {
                        let mut wide = v.clone();
                        match &mut wide {
                            AppValue::Record(r) => {
                                r.record.updated_at_height = u64::MAX;
                                r.record.updated_at_tx_idx = u32::MAX;
                                r.record.updated_at_unix_ms = u64::MAX;
                                if let RecordLifecycleStatus::Revoked {
                                    revoked_at_unix_ms, ..
                                } = &mut r.record.status
                                {
                                    *revoked_at_unix_ms = u64::MAX;
                                }
                            }
                            AppValue::Staged(r) => {
                                r.candidate.candidate_id = u64::MAX;
                                r.candidate.executable_after_unix_ms = u64::MAX;
                            }
                            _ => {}
                        }
                        t.check_size(&wide.priced()?)?;
                    }
                }
                descriptor(writes, t)
            }
        }
    }

    fn submit(
        &self,
        ctx: &mut GovernanceContext<'_, '_>,
        next: RecordsEconomics,
        state: &mut GovernanceState,
        spec: &AppCollectionSpec,
        b: &ModuleBinding,
        id: u64,
        action: &GovernanceAction,
        deposit: u64,
        effects: &mut Effects,
    ) -> Result<GovernanceProposal, String> {
        let c = &state.config;
        if state.config_pending
            || (action.config_change() && state.open_proposals != 0)
            || id != state.next_proposal_id
            || deposit < c.min_proposal_deposit_gas
            || (deposit != c.min_proposal_deposit_gas
                && next
                    .protocol
                    .and_then(|p| p.active)
                    .is_some_and(|a| a.exact_team_deposit))
            || deposit > crate::chain_kernel::MAX_BLOCK_GAS - 5
        {
            return Err("bad proposal id, deposit or pending configuration".into());
        }
        let start = self.pos.timestamp_ms;
        let deadline = add(start, c.voting_period_ms)?;
        let after = add(deadline, c.timelock_delay_ms)?;
        let mut p = GovernanceProposal {
            sealed: None,
            grant_veto: if matches!(action, GovernanceAction::SignalingOrDecryptGrant { .. }) {
                c.security_veto_guard.clone()
            } else {
                None
            },
            id,
            config_instance: spec.instance_id,
            config_version: spec.policy_seq,
            proposer: self.sender,
            action: action.clone(),
            created_height: self.pos.height,
            created_tx_idx: self.pos.ordinal,
            start_ms: start,
            deadline_ms: deadline,
            executable_after_unix_ms: after,
            expires_ms: add(after, GOV_EXECUTION_WINDOW_MS)?,
            deposit_gas: deposit,
            status: GOV_VOTING,
            ballot_rows: 0,
            tally: GovernanceTallyState {
                snapshot_gov_day: gov_day(start)?,
                ..Default::default()
            },
            burned: false,
            native: matches!(c.weight_source, VoteWeightSource::NativeL1MatureStake),
            control: if matches!(action, GovernanceAction::AccountRotateCredentials { .. }) {
                Some(ProposalControl {
                    source_key_epoch: ctx
                        .accounts
                        .get(&spec.ns_owner.account()?)
                        .ok_or("missing team")?
                        .key_epoch,
                    ..Default::default()
                })
            } else {
                None
            },
        };
        self.prepare_seal(next, ctx, &mut p, c.allow_sealed_ballots)?;
        if p.sealed.is_some() && state.sealed_pending {
            return Err("team sealed proposal already pending".into());
        }
        let earliest = match p.sealed.as_deref() {
            Some(seal) => seal.window(p.deadline_ms)?.1,
            None => p.executable_after_unix_ms,
        };
        self.dispatch(
            ctx,
            next,
            state,
            spec,
            action,
            &mut Writes::new(),
            &mut Effects::default(),
            Some(earliest),
        )?;
        match &c.weight_source {
            VoteWeightSource::FixedAccountWeights { weights } => {
                p.tally.quorum_denominator = weights.values().try_fold(0, |n, w| add(n, *w))?
            }
            VoteWeightSource::AppMemberCollection { .. } => {
                p.tally.quorum_denominator = self.roster(state, b)?.total_active_weight;
                state.roster_locked_until_ms = state.roster_locked_until_ms.max(p.deadline_ms);
            }
            VoteWeightSource::NativeL1MatureStake => ctx.open(&mut p, false)?,
        }
        if p.tally.quorum_denominator == 0 {
            return Err("empty governance electorate".into());
        }
        self.proposal_guard(spec, &c.proposer_guard, GuardRole::Write, &p)?;
        state.next_proposal_id = add(id, 1)?;
        state.open_proposals = add(state.open_proposals, 1)?;
        state.config_pending = action.config_change();
        effects.lock = deposit;
        Ok(p)
    }
}

impl Execution<'_, '_> {
    fn prune(
        &self,
        proposals: &mut AppCollectionSpec,
        b: &ModuleBinding,
        p: &mut GovernanceProposal,
        keys: &[ByteBuf],
        writes: &mut Writes,
    ) -> Result<(), String> {
        if !p.terminal()
            || p.pending_handover()
            || self.pos.timestamp_ms < p.deadline_ms
            || keys.len() > 16
            || keys.is_empty() && p.ballot_rows != 0
        {
            return Err("governance retention or cleanup limit".into());
        }
        // The first cleanup cannot sever the link to a pending business
        // candidate. Its ID is the exact accepted coordinate of execution.
        // A later unrelated candidate on the same key never pins the module.
        if p.status == GOV_EXECUTED {
            if let GovernanceAction::AppStageRecord {
                target_collection,
                value,
            } = &p.action
            {
                let k = target_collection.record_key(STAGED_SLOT, &value.record_key)?;
                if let Some(AppValue::Staged(candidate)) = self.rows.get(&k) {
                    let receipt = stored(self.rows, proposals, &p.id.to_be_bytes())?;
                    let id = candidate.candidate.candidate_id;
                    if candidate.instance_id == target_collection.expected_instance_id
                        && (id >> 16, (id & 0xffff) as u32)
                            == (receipt.updated_at_height, receipt.updated_at_tx_idx)
                    {
                        return Err("settle the governed candidate before pruning".into());
                    }
                }
            }
        }
        if !keys.is_empty() {
            let mut s = self.related(b, Role::Ballots)?;
            for key in keys {
                let r = stored(self.rows, &s, key)?;
                if GovernanceBallot::decode(&r)?.key(p.id) != key.as_ref() {
                    return Err("foreign ballot cleanup".into());
                }
                self.change(writes, &mut s, key, None)?;
                p.ballot_rows = adjust(p.ballot_rows, 1, 0)?;
            }
            descriptor(writes, s)?;
        }
        let k = p.id.to_be_bytes();
        if p.live_grant() && keys.is_empty() {
            return Err("cancel grant before removing proposal".into());
        }
        if p.ballot_rows == 0 && !p.live_grant() {
            self.change(writes, proposals, &k, None)
        } else {
            self.put(
                writes,
                proposals,
                &k,
                p.attrs()?,
                encode(p)?,
                Some(p.proposer),
            )
        }
    }
    fn uninstall(
        &self,
        config: &AppCollectionSpec,
        b: &ModuleBinding,
        state: &GovernanceState,
        writes: &mut Writes,
    ) -> Result<(), String> {
        if self.sender != config.ns_owner.account()?
            || state.open_proposals != 0
            || state.config_pending
            || state.sealed_pending
            || self.pos.timestamp_ms < state.roster_locked_until_ms
            || config.active_record_count != 1
            || config.vault_bond_gas != 0
        {
            return Err("unauthorized or busy governance instance".into());
        }
        for role in [Role::Proposals, Role::Ballots] {
            let s = self.related(b, role)?;
            if s.active_record_count != 0
                || s.vault_bond_gas != 0
                || s.allocated_record_bond_gas != 0
            {
                return Err("drain and prune governance tables first".into());
            }
            writes.insert(
                app_collection_state_key(&s.ns_owner, &s.collection_slug)?,
                None,
            );
        }
        if matches!(
            state.config.weight_source,
            VoteWeightSource::AppMemberCollection { .. }
        ) {
            let mut s = self.roster(state, b)?;
            if s.active_record_count != 0 || s.total_active_weight != 0 {
                return Err("empty roster before uninstall".into());
            }
            s.module = None;
            descriptor(writes, s)?;
        }
        writes.insert(row_key(config, CONFIG_KEY)?, None);
        writes.insert(self.request.target.key()?, None);
        Ok(())
    }
    fn close(
        &self,
        ctx: &GovernanceContext<'_, '_>,
        next: RecordsEconomics,
        state: &mut GovernanceState,
        spec: &mut AppCollectionSpec,
        p: &mut GovernanceProposal,
        veto: bool,
        writes: &mut Writes,
        effects: &mut Effects,
    ) -> Result<(), String> {
        let now = self.pos.timestamp_ms;
        let (passed, mut burn) = p.tally.outcome(&state.config)?;
        if veto {
            if now >= p.executable_after_unix_ms {
                return Err("governance veto window closed".into());
            }
            // Early cancellation before voting or sealed reveal has completed never burns deposit (`C-04`).
            let voting_unfinished = now < p.deadline_ms
                || p.sealed
                    .as_ref()
                    .is_some_and(|s| s.opened_ms == 0 || s.window(s.opened_ms).is_ok_and(|(close, _)| now < close));
            if voting_unfinished {
                burn = false;
            }
            p.status = GOV_CANCELLED;
            p.burned = burn;
            self.proposal_guard(
                spec,
                state
                    .config
                    .security_veto_guard
                    .as_ref()
                    .ok_or("no team veto guard")?,
                GuardRole::Veto,
                p,
            )?;
        } else if now < p.deadline_ms {
            return Err("governance voting still active".into());
        } else if !passed {
            p.status = GOV_REJECTED;
        } else if now >= p.expires_ms {
            p.status = GOV_CANCELLED;
        } else if now < p.executable_after_unix_ms {
            if p.status == GOV_TIMELOCK {
                return Err("governance timelock".into());
            }
            p.status = GOV_TIMELOCK;
            return Ok(());
        } else {
            self.dispatch(ctx, next, state, spec, &p.action, writes, effects, None)?;
            if let GovernanceAction::UpdateGovernanceModuleConfig { next_config } = &p.action {
                if state.open_proposals != 1 || !state.config_pending {
                    return Err("busy governance instance".into());
                }
                state.config = next_config.as_ref().clone();
                spec.policy_seq = add(spec.policy_seq, 1)?;
            }
            p.status = GOV_EXECUTED;
        }
        p.burned = burn;
        effects.release = Some((p.proposer, p.deposit_gas, burn));
        if p.status == GOV_EXECUTED {
            if let GovernanceAction::AccountRotateCredentials { grant_ttl_ms, .. } = &p.action {
                let c = p.control.as_mut().ok_or("missing key grant")?;
                if ctx
                    .accounts
                    .get(&spec.ns_owner.account()?)
                    .is_none_or(|a| a.key_epoch != c.source_key_epoch)
                {
                    return Err("stale team credentials".into());
                }
                c.handover_until = add(now, *grant_ttl_ms)?;
            }
        }
        if !p.pending_handover() {
            state.open_proposals = adjust(state.open_proposals, 1, 0)?;
        }
        if p.action.config_change() {
            state.config_pending = false;
        }
        Ok(())
    }
    pub(super) fn govern(
        &self,
        cmd: &Cmd,
        mut ctx: GovernanceContext<'_, '_>,
        next: &mut RecordsEconomics,
        writes: &mut Writes,
        effects: &mut Effects,
    ) -> Result<(), String> {
        let target = &self.request.target;
        if target.ns_owner.is_gov() {
            return self.protocol_command(cmd, ctx, next, writes, effects);
        }
        let owner = target.ns_owner.account()?;
        if !matches!(
            cmd,
            Cmd::SubmitGovernanceProposal { .. }
                | Cmd::SubmitSealedGovernanceProposal { .. }
                | Cmd::VetoOrCancelGovernanceProposal { .. }
        ) {
            self.require_active_deps()?;
        }
        match cmd {
            Cmd::CreateMemberCollection {
                weight_attr_slot,
                vault_bond_gas,
            } => {
                if self.sender != owner
                    || self.rows.contains_key(&target.key()?)
                    || *weight_attr_slot >= 8
                {
                    return Err("cannot create member table".into());
                }
                let id = next.next_collection_instance_id;
                next.next_collection_instance_id = add(id, 1)?;
                return descriptor(
                    writes,
                    table(
                        owner,
                        target.collection_slug.clone(),
                        id,
                        None,
                        Some(*weight_attr_slot),
                        *vault_bond_gas,
                        next.storage_rate(),
                    ),
                );
            }
            Cmd::InstallAppModule {
                config,
                vault_bond_gas,
            } => return self.install_governance(&ctx, next, writes, config, *vault_bond_gas),
            _ => {}
        }
        let mut config = collection(self.rows, target)?.clone();
        let b = config
            .module
            .clone()
            .filter(|m| m.role == Role::Config)
            .ok_or("expected GovernanceV1 config")?;
        let mut state = GovernanceState::decode(&stored(self.rows, &config, CONFIG_KEY)?)?;
        match cmd {
            Cmd::UninstallAppModule => return self.uninstall(&config, &b, &state, writes),
            Cmd::SetGovernanceMember {
                member,
                weight,
                expected_seq_no,
            } => {
                return self.set_member(
                    &state,
                    &b,
                    &ctx,
                    writes,
                    *member,
                    *weight,
                    *expected_seq_no,
                )
            }
            _ => {}
        }
        let mut proposals = self.related(&b, Role::Proposals)?;
        let mut was_reserved = false;
        let p = match cmd {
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
            } => {
                if get(self.rows, &proposals, &proposal_id.to_be_bytes())?.is_some() {
                    return Err("proposal exists".into());
                }
                self.submit(
                    &mut ctx,
                    *next,
                    &mut state,
                    &config,
                    &b,
                    *proposal_id,
                    action,
                    *deposit_gas,
                    effects,
                )?
            }
            Cmd::PruneGovernanceProposal {
                proposal_id,
                ballot_keys,
            } => {
                let mut p = GovernanceProposal::decode(&stored(
                    self.rows,
                    &proposals,
                    &proposal_id.to_be_bytes(),
                )?)?;
                self.prune(&mut proposals, &b, &mut p, ballot_keys, writes)?;
                return descriptor(writes, proposals);
            }
            Cmd::CompleteGovCredentialRotation { proposal, .. }
            | Cmd::CastSealedGovernanceVote { proposal, .. }
            | Cmd::RevealGovernanceVote { proposal, .. }
            | Cmd::RequestGovernancePulse { proposal, .. }
            | Cmd::ReportGovernanceMirrorOutage { proposal, .. }
            | Cmd::CastGovernanceVote { proposal, .. }
            | Cmd::ExecuteGovernanceProposal { proposal }
            | Cmd::VetoOrCancelGovernanceProposal { proposal } => {
                let mut p = GovernanceProposal::decode(&stored(
                    self.rows,
                    &proposals,
                    &proposal.proposal_id.to_be_bytes(),
                )?)?;
                let cancel_grant =
                    p.live_grant() && matches!(cmd, Cmd::VetoOrCancelGovernanceProposal { .. });
                if p.reference()? != *proposal
                    || p.config_instance != config.instance_id
                    || (!cancel_grant && p.config_version != config.policy_seq)
                {
                    return Err("terminal or stale proposal".into());
                }
                was_reserved = p.reserves_capacity();
                if self.sealed_command(cmd, &ctx, next, &mut state, &b, &mut p, writes, effects)? {
                    // Fully handled by G3.
                } else if p.pending_handover() {
                    let GovernanceAction::AccountRotateCredentials {
                        next_credentials_digest,
                        enable_pq_lock,
                        ..
                    } = &p.action
                    else {
                        return Err("wrong handover kind".into());
                    };
                    let ctrl = p.control.as_mut().ok_or("missing handover control")?;
                    let epoch_superseded = ctx
                        .accounts
                        .get(&owner)
                        .is_none_or(|t| t.key_epoch != ctrl.source_key_epoch);
                    if self.pos.timestamp_ms >= ctrl.handover_until || epoch_superseded {
                        if matches!(cmd, Cmd::VetoOrCancelGovernanceProposal { .. }) {
                            p.status = GOV_CANCELLED;
                            self.proposal_guard(
                                &config,
                                state
                                    .config
                                    .security_veto_guard
                                    .as_ref()
                                    .ok_or("no team veto guard")?,
                                GuardRole::Veto,
                                &p,
                            )?;
                        } else if matches!(cmd, Cmd::ExecuteGovernanceProposal { .. }) {
                            p.status = GOV_CANCELLED;
                        } else {
                            return Err(if epoch_superseded {
                                "stale or mismatched credential grant".into()
                            } else {
                                "expired key grant".into()
                            });
                        }
                    } else {
                        let Cmd::CompleteGovCredentialRotation { credentials, .. } = cmd else {
                            return Err("credential ticket outstanding".into());
                        };
                        let team = ctx.accounts.get(&owner).ok_or("missing team")?;
                        if team.key_epoch != ctrl.source_key_epoch
                            || credential_commitment(credentials)? != *next_credentials_digest
                        {
                            return Err("stale or mismatched credential grant".into());
                        }
                        let pq = team.pq_lock || *enable_pq_lock;
                        crate::records::replacement(
                            credentials,
                            pq,
                            team.inline_pq_auth_anchor.is_some(),
                            next.q4_at(self.pos.height),
                        )?;
                        if credentials.iter().flat_map(|c| c.subkeys()).any(|part| {
                            team.credentials
                                .values()
                                .flat_map(|c| c.subkeys())
                                .any(|old| old == part)
                        }) {
                            return Err("rotation must replace every old key component".into());
                        }
                        effects.credentials = Some((owner, credentials.clone(), pq));
                        ctrl.delivered = true;
                    }
                    state.open_proposals = adjust(state.open_proposals, 1, 0)?;
                } else if cancel_grant {
                    p.status = GOV_CANCELLED;
                    self.proposal_guard(
                        &config,
                        p.grant_veto.as_ref().ok_or("missing veto guard")?,
                        GuardRole::Veto,
                        &p,
                    )?;
                } else if p.terminal() || matches!(cmd, Cmd::CompleteGovCredentialRotation { .. }) {
                    return Err("terminal or missing credential grant".into());
                } else if let Cmd::CastGovernanceVote { role, choice, .. } = cmd {
                    self.vote(&ctx, &state, &b, &mut p, *role, *choice, None, writes)?;
                } else {
                    self.close(
                        &ctx,
                        *next,
                        &mut state,
                        &mut config,
                        &mut p,
                        matches!(cmd, Cmd::VetoOrCancelGovernanceProposal { .. }),
                        writes,
                        effects,
                    )?;
                }
                p
            }
            _ => return Err("invalid governance operation".into()),
        };
        self.put(
            writes,
            &mut proposals,
            &p.id.to_be_bytes(),
            p.attrs()?,
            encode(&p)?,
            Some(p.proposer),
        )?;
        self.settle_seal(next, &mut state, &p, was_reserved, false, effects)?;
        if !matches!(
            cmd,
            Cmd::CastGovernanceVote { .. }
                | Cmd::CastSealedGovernanceVote { .. }
                | Cmd::RevealGovernanceVote { .. }
                | Cmd::RequestGovernancePulse { .. }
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
        descriptor(writes, proposals)
    }
}
