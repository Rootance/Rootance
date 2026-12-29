//! Plan the entire signed operation before changing the transaction savepoint.
use super::*;
mod governance;
use governance::Effects;
pub(crate) use governance::GovernanceContext;

mod budget;
pub(crate) use budget::Budget;
use budget::Metered;
type Rows<'a, 'b> = Metered<'a, 'b, Hash256, AppValue>;
type Writes = BTreeMap<Hash256, Option<AppValue>>;

#[derive(Clone, Copy)]
pub(crate) struct Position {
    pub height: u64,
    pub ordinal: u32,
    pub timestamp_ms: u64,
}
pub(crate) struct Plan {
    pub gas: u64,
    effects: Effects,
    next: RecordsEconomics,
    sender: AccountId,
    transfer: bool,
    changes: BTreeMap<AccountId, (u64, u64)>,
    writes: Writes,
}

fn adjust(current: u64, old: u64, new: u64) -> Result<u64, String> {
    current
        .checked_sub(old)
        .and_then(|x| x.checked_add(new))
        .ok_or_else(|| "invalid record balance".into())
}
fn add(a: u64, b: u64) -> Result<u64, String> {
    a.checked_add(b).ok_or_else(|| "record overflow".into())
}

fn liability(value: &AppValue) -> Result<Option<(AccountId, u64)>, String> {
    Ok(match value {
        AppValue::Collection(v) => Some((v.spec.vault_sponsor, v.spec.total_bond()?)),
        AppValue::Record(v) => v.record.bond_payer.map(|payer| (payer, value.bond())),
        AppValue::Staged(v) => v
            .candidate
            .staged_bond_payer
            .map(|payer| (payer, value.bond())),
    })
}

impl Plan {
    fn new(
        request: &RecordRequest,
        sender: AccountId,
        gas: u64,
        mut next: RecordsEconomics,
        rows: &Rows<'_, '_>,
        writes: Writes,
        effects: Effects,
    ) -> Result<Self, String> {
        // Reconcile only the objects touched by this operation. Sponsor replacement
        // changes the descriptor's liability without walking the record set.
        let mut changes = BTreeMap::<AccountId, (u64, u64)>::new();
        for (k, new) in &writes {
            if let Some(before) = rows.get(k) {
                if let Some((id, n)) = liability(before)? {
                    let account = changes.entry(id).or_default();
                    account.0 = add(account.0, n)?;
                }
            }
            if let Some(after) = new {
                if let Some((id, n)) = liability(after)? {
                    let account = changes.entry(id).or_default();
                    account.1 = add(account.1, n)?;
                }
            }
        }
        let mut debit = add(gas, effects.lock)?;
        next.locked_governance_gas_supply = adjust(
            next.locked_governance_gas_supply,
            effects.release_amount()?,
            effects.lock,
        )?;
        let mut old = 0;
        let mut new = 0;
        for (&id, &(a, b)) in &changes {
            old = add(old, a)?;
            new = add(new, b)?;
            if b > a {
                if sender == id {
                    debit = add(debit, b - a)?;
                } else if !matches!(request.action,RecordAction::ReplaceSponsor{new_sponsor,expected_total,..} if new_sponsor==id && expected_total==b-a)
                {
                    return Err("unauthorized record storage debit".into());
                }
            }
        }
        if debit > request.max_debit_gas {
            return Err("record signed debit limit exceeded".into());
        }
        next.locked_storage_gas_supply = adjust(next.locked_storage_gas_supply, old, new)?;
        Ok(Self {
            effects,
            gas,
            next,
            sender,
            transfer: matches!(request.action, RecordAction::ReplaceSponsor { .. }),
            changes,
            writes,
        })
    }
    pub(crate) fn take_protocol(&mut self) -> ProtocolChanges {
        std::mem::take(&mut self.effects.protocol)
    }
    pub(crate) fn burned(&self) -> u64 {
        self.effects.burned()
    }
    pub(crate) fn settle(
        self,
        accounts: &mut OverlayMap<'_, AccountId, AccountState>,
        dirty: &mut BTreeSet<AccountId>,
        rows: &mut OverlayMap<'_, Hash256, AppValue>,
        economics: &mut Option<RecordsEconomics>,
    ) -> Result<(), String> {
        self.effects.settle(self.sender, accounts, dirty)?;
        for (id, (old, new)) in self.changes {
            if new == old {
                continue;
            }
            let a = accounts.get_mut(&id).ok_or("missing record payer")?;
            if new > old {
                if !self.transfer && self.sender == id {
                    a.consume_gas(new - old)?;
                } else {
                    a.minted_gas = a
                        .minted_gas
                        .checked_sub(new - old)
                        .ok_or("insufficient transferable sponsor Gas")?;
                }
            } else {
                a.received_gas = add(a.received_gas, old - new)?;
            }
            a.locked_storage_gas = adjust(a.locked_storage_gas, old, new)?;
            dirty.insert(id);
        }
        *economics = Some(self.next);
        for (k, v) in self.writes {
            if let Some(v) = v {
                rows.insert(k, v);
            } else {
                rows.remove(&k);
            }
        }
        Ok(())
    }
}

fn collection<'a>(
    rows: &'a Rows<'_, '_>,
    target: &CollectionRef,
) -> Result<&'a AppCollectionSpec, String> {
    let Some(AppValue::Collection(v)) = rows.get(&target.key()?) else {
        return Err("unknown record collection".into());
    };
    if v.spec.instance_id != target.expected_instance_id
        || v.spec.policy_seq != target.expected_policy_seq
    {
        return Err("stale record reference".into());
    }
    Ok(&v.spec)
}

struct Execution<'a, 'b> {
    sender: AccountId,
    alg: CosePasskeyAlg,
    q1: bool,
    storage_rate: u16,
    request: &'a RecordRequest,
    rows: &'a Rows<'a, 'b>,
    deps: Vec<ReadSlot<'a>>,
    pos: Position,
    co_is_pq: &'a dyn Fn(&AccountCoSignerClaim) -> bool,
    identity: &'a dyn Fn(&str, AccountId) -> bool,
}

impl RecordRequest {
    pub(crate) fn plan(
        &self,
        sender: AccountId,
        alg: CosePasskeyAlg,
        rows: &OverlayMap<'_, Hash256, AppValue>,
        budget: &Budget,
        economics: Option<RecordsEconomics>,
        pos: Position,
        co_is_pq: &dyn Fn(&AccountCoSignerClaim) -> bool,
        identity: &dyn Fn(&str, AccountId) -> bool,
        context: Option<GovernanceContext<'_, '_>>,
    ) -> Result<Plan, String> {
        use RecordAction::*;
        let rows = &budget.map(rows, |k| *k, AppValue::wire_len);
        let mut next = economics
            .filter(|e| pos.height >= e.activation_height)
            .ok_or("records inactive")?;
        let q1 = next.q1_active(pos.height);
        if self.requires_g2() && next.g2_at(pos.height).is_none() {
            return Err("records G2 inactive".into());
        }
        let owner = if self.target.ns_owner.is_gov() {
            self.check_protocol_action()?;
            sender
        } else if self.target.ns_owner.is_portal() {
            self.check_portal_action()?;
            if next
                .q4_at(pos.height)
                .is_none_or(|c| c.releases() != self.target)
            {
                return Err("Q4 portal inactive or stale".into());
            }
            sender
        } else if self.target.ns_owner.is_ra() {
            if !(matches!(self.action, RevokeAppRecord { .. })
                || next.g2_at(pos.height).is_some()
                    && matches!(
                        self.action,
                        ManageCollectionBond {
                            withdraw: false,
                            ..
                        }
                    ))
                || !next.q3_active(pos.height)
            {
                return Err("immutable RA registry".into());
            }
            sender
        } else {
            self.target.ns_owner.account()?
        };
        if (self.action.requires_q3() || self.read_collections.iter().any(|r| r.ns_owner.is_ra()))
            && !next.q3_active(pos.height)
        {
            return Err("records Q3 inactive".into());
        }
        if !q1 && (self.action.requires_q1() || sender != owner) {
            return Err("records Q1 inactive".into());
        }
        if self.action.requires_q2() && !next.q2_active(pos.height) {
            return Err("records Q2 inactive".into());
        }
        let mut deps = Vec::new();
        for (key, col) in self.projection.read_deps.iter().zip(&self.read_collections) {
            let s = collection(rows, col)?;
            let record = match rows.get(&**key) {
                Some(AppValue::Record(r))
                    if r.instance_id == s.instance_id
                        && r.ns_owner == s.ns_owner
                        && r.collection_slug == s.collection_slug =>
                {
                    Some(r)
                }
                None => None,
                _ => return Err("invalid record dependency".into()),
            };
            deps.push(ReadSlot {
                key: **key,
                collection: col,
                record,
            });
        }
        let exec = Execution {
            sender,
            alg,
            q1,
            storage_rate: next.storage_rate(),
            request: self,
            rows,
            deps,
            pos,
            co_is_pq,
            identity,
        };
        let mut writes = Writes::new();
        let key = self.target.key()?;
        let mut effects = Effects::default();
        let gas = match &self.action {
            GovernanceV1 { command } => {
                if self.requires_g3() && next.g3_at(pos.height).is_none() {
                    return Err("G3 inactive".into());
                }
                if !next.g1_active(pos.height) {
                    return Err("records G1 inactive".into());
                }
                exec.govern(
                    command,
                    context.ok_or("missing governance context")?,
                    &mut next,
                    &mut writes,
                    &mut effects,
                )?;
                command.gas()
            }
            ApplyAppBlueprint { blueprint } => exec.install(blueprint, &mut next, &mut writes)?,
            CreateAppCollection {
                mutation_mode,
                bond_mode,
                vault_bond_gas,
                org_template,
            } => {
                let policy = if let Some(t) = org_template {
                    if self.target.collection_slug != ORG_CLAIMS
                        || *mutation_mode != MutationMode::RevocableClaim
                        || *bond_mode != BondAccountingMode::CollectionVault
                    {
                        return Err("wrong organization collection or mode".into());
                    }
                    t.check_grant(owner, &exec.deps, pos.timestamp_ms)?;
                    t.policy(owner)?
                } else {
                    CollectionPolicy {
                        tkd_read_guard: None,
                        write: VerifyGuard::owner(sender),
                        revoke_or_delete: (*mutation_mode == MutationMode::RevocableClaim)
                            .then(|| VerifyGuard::owner(sender)),
                        veto: None,
                    }
                };
                let draft = CollectionDraft {
                    slug: self.target.collection_slug.clone(),
                    mutation_mode: mutation_mode.clone(),
                    bond_mode: *bond_mode,
                    initial_vault_gas: *vault_bond_gas,
                    max_record_bytes: MAX_APP_RECORD_WIRE_BYTES as u16,
                    policy,
                };
                exec.install(
                    &AppBlueprint {
                        collections: vec![draft],
                        initial_records: vec![],
                    },
                    &mut next,
                    &mut writes,
                )?
            }
            action => {
                let mut s = collection(rows, &self.target)?.clone();
                if (s.module.is_some() || s.bound_weight_slot.is_some())
                    && !matches!(action, ManageCollectionBond { .. })
                    && !(s.module.is_none() && matches!(action, DeleteAppCollection))
                {
                    return Err("GovernanceV1 controls this collection".into());
                }
                if s.fixed_template_id.is_some() {
                    if !next.q3_active(pos.height) || matches!(action, UpdateAppPolicy { .. }) {
                        return Err("immutable organization template".into());
                    }
                    if let PutAppRecord { value } = action {
                        let template = s.org_template()?;
                        let ra = template.check_grant(owner, &exec.deps, pos.timestamp_ms)?;
                        let (_, tier, dn) =
                            decode_claim(&value.attrs, &value.body, value.schema_id, owner)?;
                        ra.permits(tier, &dn)?;
                    }
                }
                if !matches!(
                    action,
                    PutAppRecord { .. }
                        | StageAppRecord { .. }
                        | RevokeAppRecord { .. }
                        | VetoStagedAppRecord { .. }
                        | SweepStagedAppRecord { .. }
                        | DeleteOrSweepAppRecord { .. }
                ) {
                    exec.require_active_deps()?;
                }
                let gas = match action {
                    DeleteAppCollection => {
                        if sender != owner
                            || s.active_record_count != 0
                            || s.vault_bond_gas != 0
                            || s.allocated_record_bond_gas != 0
                        {
                            return Err("unauthorized or nonempty record collection".into());
                        }
                        writes.insert(key, None);
                        return Plan::new(self, sender, 0, next, rows, writes, effects);
                    }
                    ManageCollectionBond { amount, withdraw } => {
                        if s.bond_mode != BondAccountingMode::CollectionVault
                            || sender != s.vault_sponsor
                            || *amount == 0
                        {
                            return Err("invalid record vault operation".into());
                        }
                        s.vault_bond_gas = if *withdraw {
                            if s.ns_owner.is_gov() && s.collection_slug != BULLETINS {
                                return Err("system vault is deposit-only".into());
                            }
                            exec.check_vault_release(&s)?;
                            adjust(s.vault_bond_gas, *amount, 0)?
                        } else {
                            add(s.vault_bond_gas, *amount)?
                        };
                        1
                    }
                    ReplaceSponsor {
                        current_sponsor,
                        new_sponsor,
                        expected_total,
                    } => {
                        if sender != owner
                            || s.bond_mode != BondAccountingMode::CollectionVault
                            || s.vault_sponsor != *current_sponsor
                            || s.total_bond()? != *expected_total
                            || (*new_sponsor != sender
                                && !self
                                    .projection
                                    .co_signers
                                    .iter()
                                    .any(|c| c.account == *new_sponsor))
                        {
                            return Err("invalid record sponsor authorization".into());
                        }
                        s.vault_sponsor = *new_sponsor;
                        1
                    }
                    UpdateAppPolicy { policy } => {
                        let allows_nonempty = matches!(
                            s.mutation_mode,
                            MutationMode::MonotonicSeq | MutationMode::RevocableClaim
                        );
                        if sender != owner
                            || sender != s.vault_sponsor
                            || (!allows_nonempty && s.active_record_count != 0)
                        {
                            return Err(
                                "record policy change requires an owner-funded compatible collection"
                                    .into(),
                            );
                        }
                        s.policy_seq = add(s.policy_seq, 1)?;
                        s.write_guard = policy.write.clone();
                        s.revoke_or_delete_guard = policy.revoke_or_delete.clone();
                        s.veto_guard = policy.veto.clone();
                        s.tkd_read_guard = policy.tkd_read_guard.clone();
                        1
                    }
                    _ => exec.record(action, &mut s, &mut writes, false)?,
                };
                let v = AppValue::Collection(AppCollectionValueWire::new(s)).priced()?;
                writes.insert(key, Some(v));
                gas
            }
        };
        for v in writes.values().flatten() {
            if let AppValue::Collection(c) = v {
                c.spec.check_rp_guards(next.q4_at(pos.height))?;
            }
        }
        Plan::new(self, sender, gas, next, rows, writes, effects)
    }
}

const DAY_MS: u64 = 86_400_000;
impl Execution<'_, '_> {
    fn require_active_deps(&self) -> Result<(), String> {
        if self.deps.iter().any(|d| {
            !d.record
                .is_some_and(|r| r.record.active_at(self.pos.timestamp_ms))
        }) {
            return Err("inactive record dependency".into());
        }
        Ok(())
    }
    fn install(
        &self,
        bp: &AppBlueprint,
        next: &mut RecordsEconomics,
        writes: &mut Writes,
    ) -> Result<u64, String> {
        let owner = &self.request.target.ns_owner;
        if owner.account()? != self.sender {
            return Err("not record namespace owner".into());
        }
        if bp.initial_records.is_empty() {
            self.require_active_deps()?;
        }
        let first = next.next_collection_instance_id;
        next.next_collection_instance_id = add(first, bp.collections.len() as u64)?;
        let mut fee = 0;
        let mut specs = Vec::with_capacity(bp.collections.len());
        for (i, d) in bp.collections.iter().enumerate() {
            let k = app_collection_state_key(owner, &d.slug)?;
            if self.rows.get(&k).is_some() {
                return Err("record collection exists".into());
            }
            let policy = bp.resolve(d.policy.clone(), first, owner)?;
            let fixed_template_id = match &self.request.action {
                RecordAction::CreateAppCollection {
                    org_template: Some(t),
                    ..
                } => Some(t.id(self.sender)?),
                _ => None,
            };
            let spec = AppCollectionSpec {
                storage_bytes_per_gas: next.storage_rate(),
                module: None,
                bound_weight_slot: None,
                total_active_weight: 0,
                fixed_template_id,
                version: 1,
                ns_owner: owner.clone(),
                collection_slug: d.slug.clone(),
                mutation_mode: d.mutation_mode.clone(),
                bond_mode: d.bond_mode,
                vault_bond_gas: d.initial_vault_gas,
                vault_sponsor: self.sender,
                max_record_bytes: d.max_record_bytes,
                write_guard: policy.write,
                revoke_or_delete_guard: policy.revoke_or_delete,
                veto_guard: policy.veto,
                tkd_read_guard: policy.tkd_read_guard,
                spec_locked_bond_gas: 0,
                active_record_count: 0,
                instance_id: add(first, i as u64)?,
                policy_seq: 1,
                allocated_record_bond_gas: 0,
            };
            AppValue::Collection(AppCollectionValueWire::new(spec.clone())).priced()?;
            specs.push((k, spec));
            fee = add(fee, 5)?;
        }
        for r in &bp.initial_records {
            let (_, s) = specs
                .get_mut(r.collection_index as usize)
                .ok_or("invalid initial index")?;
            let action = if matches!(s.mutation_mode, MutationMode::TimelockStaged { .. }) {
                RecordAction::StageAppRecord {
                    value: r.value.clone(),
                }
            } else {
                RecordAction::PutAppRecord {
                    value: r.value.clone(),
                }
            };
            fee = add(fee, self.record(&action, s, writes, false)?)?;
        }
        for (k, spec) in specs {
            writes.insert(
                k,
                Some(AppValue::Collection(AppCollectionValueWire::new(spec)).priced()?),
            );
        }
        Ok(fee)
    }

    fn authorized(
        &self,
        s: &AppCollectionSpec,
        role: GuardRole,
        current: Option<&AppStateRecord>,
        proposed: Option<&RecordInput>,
    ) -> Result<bool, String> {
        let guard = match role {
            GuardRole::TkdRead => return Err("read guard cannot authorize mutation".into()),
            GuardRole::Write => Some(&s.write_guard),
            GuardRole::RevokeOrDelete => s.revoke_or_delete_guard.as_ref(),
            GuardRole::Veto => s.veto_guard.as_ref(),
        };
        let Some(g) = guard else {
            return Ok(role == GuardRole::Veto && self.sender == s.ns_owner.account()?);
        };
        self.evaluate_guard(g, &s.ns_owner, role, current, proposed)
    }

    fn evaluate_guard(
        &self,
        g: &VerifyGuard,
        owner: &NamespaceOwner,
        role: GuardRole,
        current: Option<&AppStateRecord>,
        proposed: Option<&RecordInput>,
    ) -> Result<bool, String> {
        // Declarations without a matching predicate retain Q0's mandatory-active meaning.
        for (idx, d) in self.deps.iter().enumerate() {
            if !g.nodes.iter().any(
                |n| matches!(n,GuardNode::DepRecordActive{dep_idx,..} if *dep_idx as usize==idx),
            ) && !d
                .record
                .is_some_and(|r| r.record.active_at(self.pos.timestamp_ms))
            {
                return Err("inactive record dependency".into());
            }
        }
        g.evaluate(
            role,
            &GuardContext {
                sender: self.sender,
                sender_alg: self.alg,
                co_is_pq: self.co_is_pq,
                projection: &self.request.projection,
                owner,
                timestamp_ms: self.pos.timestamp_ms,
                current,
                proposed,
                deps: &self.deps,
                owns_identity: self.identity,
            },
        )
    }

    fn record(
        &self,
        action: &RecordAction,
        s: &mut AppCollectionSpec,
        writes: &mut Writes,
        governed: bool,
    ) -> Result<u64, String> {
        use RecordAction::*;
        let key = match action {
            PutAppRecord { value } | StageAppRecord { value } => &value.record_key,
            ActivateStagedAppRecord { record_key, .. }
            | VetoStagedAppRecord { record_key, .. }
            | SweepStagedAppRecord { record_key, .. }
            | RevokeAppRecord { record_key, .. }
            | DeleteOrSweepAppRecord { record_key, .. } => record_key,
            _ => return Err("expected record action".into()),
        };
        let f = app_record_state_key(&s.ns_owner, &s.collection_slug, FORMAL_SLOT, key)?;
        let c = app_record_state_key(&s.ns_owner, &s.collection_slug, STAGED_SLOT, key)?;
        let formal = match self.rows.get(&f) {
            Some(AppValue::Record(r)) if r.instance_id == s.instance_id => Some(r),
            None => None,
            _ => return Err("invalid record formal slot".into()),
        };
        let staged = match self.rows.get(&c) {
            Some(AppValue::Staged(r)) if r.instance_id == s.instance_id => Some(r),
            None => None,
            _ => return Err("invalid record staged slot".into()),
        };
        let current = formal.map(|r| &r.record);
        let seq = current.map_or(0, |r| r.seq_no);
        let pos = self.pos;
        let now = pos.timestamp_ms;
        let mut updates = Writes::new();
        let fee = match action {
            PutAppRecord { value: v } | StageAppRecord { value: v } => {
                if seq != v.expected_seq_no
                    || staged.is_some()
                    || (s.mutation_mode == MutationMode::ImmutableOnce && seq != 0)
                    || current
                        .is_some_and(|r| matches!(r.status, RecordLifecycleStatus::Revoked { .. }))
                {
                    return Err("record write conflict".into());
                }
                let stage = matches!(action, StageAppRecord { .. });
                let delay = match s.mutation_mode {
                    MutationMode::TimelockStaged { delay_ms } if stage => delay_ms,
                    MutationMode::MonotonicSeq
                    | MutationMode::ImmutableOnce
                    | MutationMode::RevocableClaim
                        if !stage =>
                    {
                        0
                    }
                    _ => return Err("record mutation mode mismatch".into()),
                };
                let after = add(now, delay)?;
                if v.expires_at_unix_ms != 0 && v.expires_at_unix_ms <= after {
                    return Err("invalid record expiration".into());
                }
                if stage && (pos.height > u64::MAX >> 16 || pos.ordinal > u16::MAX as u32) {
                    return Err("candidate ID overflow".into());
                }
                if !governed && !self.authorized(s, GuardRole::Write, current, Some(v))? {
                    return Err("record write denied".into());
                }
                let live_storage_rate =
                    if (s.ns_owner.is_gov() && s.collection_slug != BULLETINS)
                        || s.ns_owner.is_ra()
                        || s.ns_owner.is_portal()
                    {
                        s.storage_bytes_per_gas
                    } else {
                        self.storage_rate
                    };
                let row = AppStagedValueWire {
                    ns_owner: s.ns_owner.clone(),
                    collection_slug: s.collection_slug.clone(),
                    slot_kind: STAGED_SLOT,
                    record_key: key.clone(),
                    instance_id: s.instance_id,
                    cache: AppWireCache::default(),
                    candidate: StagedRecordCandidate {
                        storage_bytes_per_gas: live_storage_rate,
                        candidate_id: (pos.height << 16) | u64::from(pos.ordinal),
                        base_seq_no: seq,
                        next_schema_id: v.schema_id,
                        next_expires_at_unix_ms: v.expires_at_unix_ms,
                        next_attrs: v.attrs.clone(),
                        next_body: v.body.clone(),
                        executable_after_unix_ms: after,
                        proposer: self.sender,
                        staged_bond_gas: 0,
                        staged_bond_payer: (s.bond_mode == BondAccountingMode::RecordCreatorPayer)
                            .then_some(self.sender),
                        base_policy_seq: s.policy_seq,
                    },
                };
                let value = if stage {
                    AppValue::Staged(row).priced()?
                } else {
                    row.activate(
                        pos.height,
                        pos.ordinal,
                        now,
                        s.mutation_mode == MutationMode::RevocableClaim,
                    )?
                };
                let fee = add(
                    add(2, value.payload_bytes()?.div_ceil(1024))?,
                    self.deps.len() as u64,
                )?;
                updates.insert(if stage { c } else { f }, Some(value));
                fee
            }
            RevokeAppRecord {
                expected_seq_no,
                reason_code,
                ..
            } => {
                let r = formal.ok_or("absent formal record")?;
                if s.mutation_mode != MutationMode::RevocableClaim
                    || seq != *expected_seq_no
                    || !r.record.active_at(now)
                    || (!governed
                        && !self.authorized(s, GuardRole::RevokeOrDelete, current, None)?)
                {
                    return Err("record revocation denied".into());
                }
                let tomb = r.tombstone(pos.height, pos.ordinal, now, *reason_code)?;
                if tomb.bond() > r.record.locked_bond_gas {
                    return Err("insufficient tombstone reserve".into());
                }
                updates.insert(f, Some(tomb));
                0
            }
            DeleteOrSweepAppRecord {
                expected_seq_no, ..
            } => {
                let r = current.ok_or("missing record")?;
                if staged.is_some() || seq != *expected_seq_no {
                    return Err("record deletion conflict".into());
                }
                let earliest = match r.status {
                    RecordLifecycleStatus::Revoked {
                        revoked_at_unix_ms, ..
                    } => Some(add(revoked_at_unix_ms, 30 * DAY_MS)?.max(r.expires_at_unix_ms)),
                    RecordLifecycleStatus::Active if !r.active_at(now) => {
                        Some(add(r.expires_at_unix_ms, 1)?)
                    }
                    _ => None,
                };
                let payer = r.bond_payer.unwrap_or(s.vault_sponsor);
                let allowed = if let Some(t) = earliest {
                    now >= t
                        && (governed
                            || self.sender == payer
                            || now - t >= 7 * DAY_MS
                            || self.authorized(s, GuardRole::RevokeOrDelete, current, None)?)
                } else {
                    s.mutation_mode != MutationMode::RevocableClaim
                        && (governed
                            || self.authorized(s, GuardRole::RevokeOrDelete, current, None)?)
                };
                if !allowed {
                    return Err("record deletion denied".into());
                }
                updates.insert(f, None);
                0
            }

            ActivateStagedAppRecord { candidate_id, .. }
            | SweepStagedAppRecord { candidate_id, .. }
            | VetoStagedAppRecord { candidate_id, .. } => {
                let row = staged.ok_or("record candidate absent")?;
                let v = &row.candidate;
                if *candidate_id != v.candidate_id || v.base_policy_seq != s.policy_seq {
                    return Err("stale record candidate".into());
                }
                let expired = v.next_expires_at_unix_ms != 0 && now > v.next_expires_at_unix_ms;
                updates.insert(c, None);
                if matches!(
                    action,
                    VetoStagedAppRecord { .. } | SweepStagedAppRecord { .. }
                ) {
                    let cleanup = expired || seq != v.base_seq_no;
                    if self.q1 && cleanup != matches!(action, SweepStagedAppRecord { .. }) {
                        return Err("record sweep and veto have distinct windows".into());
                    }
                    let proposed = RecordInput {
                        record_key: key.clone(),
                        expected_seq_no: seq,
                        schema_id: v.next_schema_id,
                        expires_at_unix_ms: v.next_expires_at_unix_ms,
                        attrs: v.next_attrs.clone(),
                        body: v.next_body.clone(),
                    };
                    let authorized =
                        || self.authorized(s, GuardRole::Veto, current, Some(&proposed));
                    if cleanup {
                        let public = expired && now - v.next_expires_at_unix_ms > 7 * DAY_MS;
                        if !public
                            && self.sender != v.staged_bond_payer.unwrap_or(s.vault_sponsor)
                            && !authorized()?
                        {
                            return Err("record candidate cleanup grace period".into());
                        }
                    } else if now >= v.executable_after_unix_ms || !authorized()? {
                        return Err("record veto denied".into());
                    }
                    0
                } else {
                    if expired || now < v.executable_after_unix_ms || seq != v.base_seq_no {
                        return Err("record activation denied".into());
                    }
                    updates.insert(f, Some(row.activate(pos.height, pos.ordinal, now, false)?));
                    1
                }
            }
            _ => unreachable!(),
        };
        let mut old = 0;
        let mut new = 0;
        for (k, replacement) in updates {
            if let Some(r) = self.rows.get(&k) {
                old = add(old, r.bond())?;
                s.active_record_count = adjust(s.active_record_count, 1, 0)?;
            }
            if let Some(r) = &replacement {
                s.check_size(r)?;
                new = add(new, r.bond())?;
                s.active_record_count = add(s.active_record_count, 1)?;
            }
            if writes.insert(k, replacement).is_some() {
                return Err("duplicate record manifest write".into());
            }
        }
        if s.bond_mode == BondAccountingMode::CollectionVault {
            s.vault_bond_gas = add(s.vault_bond_gas, old)?
                .checked_sub(new)
                .ok_or("insufficient record vault")?;
            s.allocated_record_bond_gas = adjust(s.allocated_record_bond_gas, old, new)?;
        }
        Ok(fee)
    }
}

/// Simulate a new owner-paid collection and subsequent inserts against the
/// same pricing and wire limits used by consensus. No fees or credit are assumed.
#[derive(Debug)]
pub struct CreationQuote {
    pub execution_gas: u64,
    pub locked_gas: u64,
    pub rows: Vec<RowPrice>,
}
#[derive(Debug)]
pub struct RowPrice {
    pub key: Hash256,
    pub wire_bytes: usize,
    pub priced_bytes: u64,
    pub bond_gas: u64,
}
pub fn quote_owner_inserts(
    owner: AccountId,
    instance: u64,
    height: u64,
    timestamp_ms: u64,
    requests: &[RecordRequest],
) -> Result<CreationQuote, String> {
    quote_owner_inserts_at_rate(owner, instance, height, timestamp_ms, requests, 0)
}

/// Quote initial records at the storage parameter in the authenticated parent.
/// The signed max debit remains authoritative if another transaction changes it.
pub fn quote_owner_inserts_at_rate(
    owner: AccountId,
    instance: u64,
    height: u64,
    timestamp_ms: u64,
    requests: &[RecordRequest],
    bytes_per_gas: u16,
) -> Result<CreationQuote, String> {
    let mut rows = BTreeMap::new();
    let mut economics = RecordsEconomics::at_height(1);
    economics.q1_activation_height = Some(1);
    if bytes_per_gas != 0 {
        economics.protocol = Some(ProtocolRuntime {
            storage_bytes_per_gas: bytes_per_gas,
            ..Default::default()
        });
    }
    economics.next_collection_instance_id = instance;
    let mut execution_gas = 0;
    if requests.is_empty() || instance == 0 {
        return Err("expected initial collection".into());
    }
    for (i, req) in requests.iter().enumerate() {
        match &req.action {
            RecordAction::CreateAppCollection {
                bond_mode: BondAccountingMode::RecordCreatorPayer,
                org_template: None,
                ..
            } if i == 0 => {}
            RecordAction::PutAppRecord { value } if i != 0 && value.expected_seq_no == 0 => {}
            _ => return Err("expected owner-funded inserts".into()),
        }
        req.access_set(owner)?;
        let p = req.plan(
            owner,
            CosePasskeyAlg::MlDsa65PostQuantum,
            &OverlayMap::new(&rows),
            &Budget::default(),
            Some(economics),
            Position {
                height,
                ordinal: i.try_into().map_err(|_| "too many records")?,
                timestamp_ms,
            },
            &|_| false,
            &|_, _| false,
            None,
        )?;
        execution_gas = add(execution_gas, p.gas)?;
        economics = p.next;
        for (k, v) in p.writes {
            rows.insert(k, v.ok_or("unexpected deletion")?);
        }
    }
    let rows = rows
        .into_iter()
        .map(|(key, v)| {
            Ok(RowPrice {
                key,
                wire_bytes: v.encode()?.len(),
                priced_bytes: v.payload_bytes()?,
                bond_gas: v.bond(),
            })
        })
        .collect::<Result<_, String>>()?;
    Ok(CreationQuote {
        execution_gas,
        locked_gas: economics.locked_storage_gas_supply,
        rows,
    })
}
