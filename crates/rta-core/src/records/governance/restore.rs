//! Validate the cross-table invariants before installing restored rows.
use super::*;
use crate::chain_kernel::ChainLedgerSnapshot;
use crate::stake::{StakeKey, StakeObject, StakeRow};

pub(crate) fn reconcile_governance(
    s: &ChainLedgerSnapshot,
    rows: &BTreeMap<Hash256, AppValue>,
    stake: &BTreeMap<StakeKey, StakeRow>,
) -> Result<(), String> {
    let Some(e) = s.records else { return Ok(()) };
    let enabled = e.g1_active(s.height);
    let mut capacity = RevealCapacity::default();
    let mut archives = BTreeMap::new();
    if let Some(g) = e.g3 {
        if s.genesis_unix_ms == 0
            || g.mirrors
                .iter()
                .any(|id| !s.accounts.iter().any(|a| a.account_id == *id && a.pq_lock))
        {
            return Err("missing G3 clock or mirror".into());
        }
        if e.g3_at(s.height).is_some()
            && e.reveal_capacity.is_none_or(|c| {
                c.interval != s.last_block_timestamp_ms / (crate::stake::DAY_MS / 2)
                    || c.blocks == 0
            })
        {
            return Err("G3 service interval mismatch".into());
        }
        for v in &s.beacon_entries {
            if let crate::state_delta::BeaconNamespaceEntry::PublicTimelockKey { timelock_key: r } =
                v
            {
                if r.master_key_id.is_some() {
                    archives.insert(v.state_key(), r);
                }
            }
        }
    }
    let mut configs = BTreeMap::new();
    let mut roles = BTreeSet::new();
    let mut totals = BTreeMap::<u64, u64>::new();
    let mut open = BTreeMap::<u64, u64>::new();
    let mut changing = BTreeSet::new();
    let mut sealed_open = BTreeSet::new();
    let mut deposits = BTreeMap::<AccountId, u64>::new();
    let mut proposals = BTreeMap::new();
    let mut ballots = BTreeMap::<WindowId, Vec<GovernanceBallot>>::new();
    let accounts: BTreeMap<_, _> = s.accounts.iter().map(|a| (a.account_id, a)).collect();
    let now = s.last_block_timestamp_ms;
    if let Some(g) = e.g2 {
        g.validate_registry(s, rows)?;
    }
    for v in rows.values() {
        let AppValue::Collection(v) = v else { continue };
        let spec = &v.spec;
        if !enabled
            && !spec.ns_owner.is_gov()
            && (spec.module.is_some() || spec.bound_weight_slot.is_some())
        {
            return Err("module before G1".into());
        }
        let Some(b) = &spec.module else { continue };
        if !roles.insert((b.config_instance, b.role as u8)) {
            return Err("duplicate governance role".into());
        }
        if b.role == ModuleRole::Config {
            let key = app_record_state_key(
                &spec.ns_owner,
                &spec.collection_slug,
                FORMAL_SLOT,
                CONFIG_KEY,
            )?;
            let Some(AppValue::Record(r)) = rows.get(&key) else {
                return Err("missing governance config".into());
            };
            let state = GovernanceState::decode(&r.record)?;
            if spec.ns_owner.is_gov() {
                let mut expected = GovernanceState::initial(e.g2.ok_or("missing G2")?.rules());
                expected.next_proposal_id = state.next_proposal_id;
                expected.open_proposals = state.open_proposals;
                if state != expected || state.next_proposal_id == 0 {
                    return Err("altered system governance rules".into());
                }
            } else {
                state.validate(&spec.ns_owner, &state.config)?;
                if state.config.allow_sealed_ballots && e.g3_at(s.height).is_none() {
                    return Err("sealed team before G3".into());
                }
                if state.immutable_max_permissions_mask & GOV_ROTATE != 0
                    && (e.g2_at(s.height).is_none() || e.q4_at(s.height).is_none())
                {
                    return Err("unsupported credential grant".into());
                }
            }
            if spec.active_record_count != 1 || state.config_pending && state.open_proposals != 1 {
                return Err("bad governance config".into());
            }
            match &state.config.weight_source {
                VoteWeightSource::FixedAccountWeights { weights }
                    if weights.keys().any(|id| !accounts.contains_key(id)) =>
                {
                    return Err("missing voter".into())
                }
                VoteWeightSource::NativeL1MatureStake
                    if !spec.ns_owner.is_gov() && s.staking_rewards.g0.is_none() =>
                {
                    return Err("native electorate without G0".into())
                }
                _ => {}
            }
            configs.insert(b.config_instance, (spec, state));
        }
    }
    for v in rows.values() {
        let r = match v {
            AppValue::Collection(v) => {
                let spec = &v.spec;
                if let Some(b) = &spec.module {
                    let (config, state) = configs
                        .get(&b.config_instance)
                        .ok_or("orphan module table")?;
                    if spec.ns_owner != config.ns_owner
                        || config
                            .module
                            .as_ref()
                            .is_none_or(|binding| binding.instance_slug != b.instance_slug)
                    {
                        return Err("governance namespace mismatch".into());
                    }
                    if b.role == ModuleRole::Members {
                        let VoteWeightSource::AppMemberCollection {
                            collection: r,
                            weight_attr_slot,
                        } = &state.config.weight_source
                        else {
                            return Err("unexpected roster binding".into());
                        };
                        if r.collection_slug != spec.collection_slug
                            || r.expected_instance_id != spec.instance_id
                            || r.expected_policy_seq != spec.policy_seq
                            || Some(*weight_attr_slot) != spec.bound_weight_slot
                        {
                            return Err("wrong roster binding".into());
                        }
                    }
                }
                continue;
            }
            AppValue::Staged(_) => continue,
            AppValue::Record(r) => r,
        };
        let Some(AppValue::Collection(v)) =
            rows.get(&app_collection_state_key(&r.ns_owner, &r.collection_slug)?)
        else {
            return Err("orphan governance record".into());
        };
        let Some(b) = &v.spec.module else {
            if r.record.module_role.is_some() {
                return Err("module row outside module".into());
            }
            continue;
        };
        let inst = b.config_instance;
        let (spec, state) = configs.get(&inst).ok_or("orphan governance row")?;
        if (!e.g1_active(r.record.updated_at_height)
            && !(spec.ns_owner.is_gov()
                && b.role == ModuleRole::Config
                && r.record.updated_at_height == 0))
            || r.record.expires_at_unix_ms != 0
            || r.record.status != RecordLifecycleStatus::Active
            || r.record.module_role != (b.role != ModuleRole::Members).then_some(b.role)
        {
            return Err("invalid governance row".into());
        }
        match b.role {
            ModuleRole::Config => {}
            ModuleRole::Members => {
                let total = totals.entry(inst).or_default();
                *total = sum(*total, member_weight(&v.spec, r)?)?;
                let id = AccountId::from_u128(u128::from_be_bytes(
                    r.record_key.as_ref().try_into().map_err(|_| "bad member")?,
                ));
                if !accounts.contains_key(&id) {
                    return Err("missing roster account".into());
                }
            }
            ModuleRole::Proposals => {
                let p = GovernanceProposal::decode(&r.record)?;
                let id = p.observation()?.id;
                if p.id == 0
                    || p.id >= state.next_proposal_id
                    || p.config_instance != inst
                    || p.config_version == 0
                    || p.config_version > spec.policy_seq
                    || p.id.to_be_bytes() != r.record_key.as_ref()
                    || p.proposer.is_system_reserved()
                    || r.record.bond_payer != Some(p.proposer)
                    || p.start_ms > now
                    || p.start_ms > r.record.updated_at_unix_ms
                    || (p.created_height, p.created_tx_idx)
                        > (r.record.updated_at_height, r.record.updated_at_tx_idx)
                    || !e.g1_active(p.created_height)
                    || p.tally.snapshot_gov_day != crate::stake::gov_day(p.start_ms)?
                    || p.tally.quorum_denominator == 0
                    || p.tally.turnout()? > p.tally.quorum_denominator
                    || p.deadline_ms <= p.start_ms
                    || p.executable_after_unix_ms < p.deadline_ms
                    || p.expires_ms != sum(p.executable_after_unix_ms, GOV_EXECUTION_WINDOW_MS)?
                    || (p.deposit_gas == 0 && !spec.ns_owner.is_gov())
                    || p.deposit_gas > crate::chain_kernel::MAX_BLOCK_GAS - 5
                    || p.burned && !matches!(p.status, GOV_REJECTED | GOV_CANCELLED)
                {
                    return Err("invalid governance proposal".into());
                }
                let grant = matches!(p.action, GovernanceAction::SignalingOrDecryptGrant { .. });
                if grant != p.grant_veto.is_some()
                    || (grant
                        && p.config_version == spec.policy_seq
                        && p.grant_veto != state.config.security_veto_guard)
                {
                    return Err("invalid grant veto snapshot".into());
                }
                if let Some(guard) = &p.grant_veto {
                    guard.validate(GuardRole::Veto)?;
                }
                if spec.ns_owner.is_gov() {
                    p.validate_protocol(e)?;
                } else {
                    if matches!(p.action, GovernanceAction::System { .. }) {
                        return Err("system action outside sys:gov".into());
                    }
                    let key_grant =
                        matches!(p.action, GovernanceAction::AccountRotateCredentials { .. });
                    if key_grant != p.control.is_some()
                        || (key_grant
                            || matches!(p.action, GovernanceAction::SignalingOrDecryptGrant { .. }))
                            && e.g2_at(p.created_height).is_none()
                    {
                        return Err("invalid G2 team proposal".into());
                    }
                    if !p.terminal() || p.pending_handover() {
                        let c = &state.config;
                        if p.deposit_gas < c.min_proposal_deposit_gas
                            || p.sealed.is_none()
                                && (p.deadline_ms != sum(p.start_ms, c.voting_period_ms)?
                                    || p.executable_after_unix_ms
                                        != sum(p.deadline_ms, c.timelock_delay_ms)?)
                            || p.native
                                != matches!(c.weight_source, VoteWeightSource::NativeL1MatureStake)
                            || p.status == GOV_TIMELOCK
                                && (now < p.deadline_ms || !p.tally.outcome(c)?.0)
                        {
                            return Err("invalid team voting terms".into());
                        }
                        state.permits(&spec.ns_owner, &p.action)?;
                    }
                }
                if let Some(seal) = p.sealed.as_ref() {
                    let g = e
                        .g3_at(p.created_height)
                        .ok_or("sealed proposal before G3")?;
                    let master = s
                        .tkd_masters
                        .iter()
                        .find(|m| m.master_key_id == seal.request.master)
                        .ok_or("unknown G3 master")?;
                    let (period, delay) = if spec.ns_owner.is_gov() {
                        let class = p.system_action()?.class();
                        if !matches!(class, ProtocolClass::Authority | ProtocolClass::Upgrade) {
                            return Err("invalid sealed class".into());
                        }
                        let (_, period, delay) = class.terms();
                        (period, delay)
                    } else if p.config_version == spec.policy_seq {
                        if !state.config.allow_sealed_ballots {
                            return Err("missing G3 consent".into());
                        }
                        (
                            state.config.voting_period_ms,
                            state.config.timelock_delay_ms,
                        )
                    } else {
                        (p.deadline_ms - p.start_ms, seal.delay_ms)
                    };
                    let end = seal.request.check_deadline(
                        p.start_ms,
                        period,
                        p.native,
                        master.purpose,
                    )?;
                    let latest = sum(end, crate::stake::DAY_MS)?;
                    let open = if seal.opened_ms == 0 {
                        latest
                    } else {
                        let r = archives
                            .get(&seal.request.archive_key())
                            .ok_or("missing G3 archive")?;
                        if seal.archive_open(r, s.height, now)? != Some(seal.opened_ms) {
                            return Err("wrong G3 archive".into());
                        }
                        seal.opened_ms
                    };
                    if seal.mirrors != g.mirrors
                        || seal.chain != s.chain_id
                        || seal.mpk_digest != master.mpk.mpk_digest
                        || end != p.deadline_ms
                        || delay != seal.delay_ms
                        || seal.committed > seal.request.slots
                        || p.executable_after_unix_ms != seal.window(open)?.1
                        || seal.retain_until_ms
                            != sum(seal.window(latest)?.1, GOV_EXECUTION_WINDOW_MS)?
                        || seal.failure.is_some() && (p.status != GOV_CANCELLED || p.burned)
                        || seal.pulse_paid && now < end
                        || matches!(
                            p.status,
                            GOV_REVEAL | GOV_TIMELOCK | GOV_EXECUTED | GOV_REJECTED
                        ) && seal.opened_ms == 0
                        || matches!(p.status, GOV_TIMELOCK | GOV_EXECUTED | GOV_REJECTED)
                            && now < seal.window(open)?.0
                    {
                        return Err("inconsistent G3 proposal".into());
                    }
                    if p.reserves_capacity() {
                        capacity.book_scoped(seal.request.slots, false, spec.ns_owner.is_gov())?;
                        if !spec.ns_owner.is_gov() && !sealed_open.insert(inst) {
                            return Err("multiple concurrent team sealed proposals".into());
                        }
                        if !seal.pulse_paid {
                            let a = deposits.entry(p.proposer).or_default();
                            *a = sum(*a, PULSE_FEE)?;
                        }
                    }
                } else if p.status == GOV_REVEAL {
                    return Err("unexpected G3 phase".into());
                }
                if !p.terminal() || p.pending_handover() {
                    if p.config_version != spec.policy_seq
                        || (!p.pending_handover()
                            && !matches!(p.status, GOV_VOTING | GOV_TIMELOCK | GOV_REVEAL))
                    {
                        return Err("invalid open proposal".into());
                    }
                    if p.action.config_change() {
                        changing.insert(inst);
                    }
                    let n = open.entry(inst).or_default();
                    *n = sum(*n, 1)?;
                    if !p.terminal() {
                        let amount = deposits.entry(p.proposer).or_default();
                        *amount = sum(*amount, p.deposit_gas)?;
                    }
                }
                proposals.insert(id, p);
            }
            ModuleRole::Ballots => {
                let id = u64::from_be_bytes(
                    r.record_key
                        .get(..8)
                        .ok_or("short ballot key")?
                        .try_into()
                        .unwrap(),
                );
                let ballot = GovernanceBallot::decode(&r.record)?;
                if ballot.key(id) != r.record_key.as_ref()
                    || matches!(ballot, GovernanceBallot::Vote { .. } if r.record.seq_no != 1)
                    || matches!(&ballot,GovernanceBallot::Sealed{opening,..} if r.record.seq_no!=1+u64::from(opening.is_some()))
                {
                    return Err("invalid ballot key or version".into());
                }
                ballots
                    .entry(WindowId {
                        instance: inst,
                        proposal: id,
                    })
                    .or_default()
                    .push(ballot);
            }
        }
    }
    for (&id, (spec, c)) in &configs {
        let required = [
            ModuleRole::Config,
            ModuleRole::Proposals,
            ModuleRole::Ballots,
        ];
        let roster = matches!(
            c.config.weight_source,
            VoteWeightSource::AppMemberCollection { .. }
        );
        if required
            .iter()
            .any(|role| !roles.contains(&(id, *role as u8)))
            || roster != roles.contains(&(id, ModuleRole::Members as u8))
            || c.open_proposals != open.get(&id).copied().unwrap_or(0)
            || c.config_pending != changing.contains(&id)
            || c.sealed_pending != (!spec.ns_owner.is_gov() && sealed_open.contains(&id))
        {
            return Err("inconsistent governance tables".into());
        }
        if let VoteWeightSource::AppMemberCollection { collection, .. } = &c.config.weight_source {
            let Some(AppValue::Collection(v)) = rows.get(&collection.key()?) else {
                return Err("missing roster".into());
            };
            if v.spec.total_active_weight != totals.get(&id).copied().unwrap_or(0) {
                return Err("roster total mismatch".into());
            }
        }
    }
    let windows = s
        .staking_rewards
        .g0
        .as_ref()
        .map(|h| h.windows.as_slice())
        .unwrap_or_default();
    for w in windows {
        if s.g0_cutover
            .as_ref()
            .is_some_and(|c| c.mapping.observations.contains(&w.observation))
        {
            continue;
        }
        if w.end_ms > now {
            let p = proposals
                .get(&w.observation.id)
                .ok_or("orphan voting window")?;
            if !p.native
                || w.observation != p.observation()?
                || w.started_ms != p.start_ms
                || w.denominator != p.tally.quorum_denominator
            {
                return Err("voting window mismatch".into());
            }
        }
    }
    if e.reveal_capacity.is_some_and(|c| {
        c.slots != capacity.slots
            || c.team_slots != capacity.team_slots
            || c.bytes != capacity.bytes
    }) {
        return Err("G3 reservation mismatch".into());
    }
    for (id, p) in proposals {
        let entries = ballots.remove(&id).unwrap_or_default();
        if p.ballot_rows != entries.len() as u64 {
            return Err("ballot count mismatch".into());
        }
        let mut committed = 0u32;
        for ballot in &entries {
            match ballot {
                GovernanceBallot::Sealed {
                    voter,
                    role,
                    ticket,
                    opening,
                    ..
                } => {
                    let seal = p.seal()?;
                    ticket.check(seal, *voter)?;
                    if let Some(o) = opening {
                        if seal.opened_ms == 0
                            || o.role != *role
                            || o.voter != *voter
                            || p.opening_digest(&configs[&id.instance].0.ns_owner, o)?
                                != ticket.commitment
                        {
                            return Err("bad persisted G3 opening".into());
                        }
                    }
                    committed = committed.checked_add(1).ok_or("G3 count overflow")?;
                }
                GovernanceBallot::Vote { .. } if p.sealed.is_some() => {
                    return Err("transparent vote on sealed proposal".into())
                }
                _ => {}
            }
        }
        if p.sealed
            .as_ref()
            .is_some_and(|v| committed > v.committed || !p.terminal() && committed != v.committed)
        {
            return Err("G3 count mismatch".into());
        }
        if p.native && now < p.deadline_ms {
            let h = s
                .staking_rewards
                .g0
                .as_deref()
                .ok_or("missing native stake ledger")?;
            let w = windows
                .iter()
                .find(|w| w.observation.id == id)
                .ok_or("missing native checkpoint window")?;
            if p.observation()? != w.observation
                || w.started_ms != p.start_ms
                || w.denominator != p.tally.quorum_denominator
                || s.g0_cutover
                    .as_ref()
                    .is_some_and(|c| c.mapping.observations.contains(&w.observation))
            {
                return Err("wrong native checkpoint coordinates".into());
            }
            let mature = |obj| {
                h.snapshot_balance(w, obj, |id| accounts.get(id).copied(), |k| stake.get(k))
                    .map(|x| x.mature)
            };
            for entry in &entries {
                if let GovernanceBallot::Sealed {
                    voter,
                    role,
                    weight,
                    ..
                }
                | GovernanceBallot::Vote {
                    voter,
                    role,
                    weight,
                    ..
                } = *entry
                {
                    let n = match role {
                        VoteRole::L2Seat => continue,
                        VoteRole::Member => return Err("non-native vote".into()),
                        VoteRole::Delegator { validator } => mature(StakeObject::Edge {
                            owner: voter,
                            validator,
                        })?,
                        VoteRole::Validator => sum(
                            mature(StakeObject::SelfBond { account: voter })?,
                            mature(StakeObject::Inbound { account: voter })?,
                        )?,
                    };
                    if n == 0 || weight != n {
                        return Err("native weight does not match checkpoint".into());
                    }
                }
            }
        }
        if !p.terminal() {
            let state = &configs[&id.instance].1;
            check_votes(&p, state, &entries, rows, now)?;
        }
    }
    if !ballots.is_empty() {
        return Err("orphan ballot".into());
    }
    let mut total = 0;
    for a in &s.accounts {
        if deposits.remove(&a.account_id).unwrap_or(0) != a.locked_governance_gas {
            return Err("governance account escrow mismatch".into());
        }
        total = sum(total, a.locked_governance_gas)?;
    }
    if !deposits.is_empty() || total != e.locked_governance_gas_supply {
        return Err("governance escrow mismatch".into());
    }
    Ok(())
}

fn check_votes(
    p: &GovernanceProposal,
    state: &GovernanceState,
    entries: &[GovernanceBallot],
    rows: &BTreeMap<Hash256, AppValue>,
    now: u64,
) -> Result<(), String> {
    let mut tally = GovernanceTallyState {
        quorum_denominator: p.tally.quorum_denominator,
        snapshot_gov_day: p.tally.snapshot_gov_day,
        ..Default::default()
    };
    let mut proxies = BTreeMap::<AccountId, ValidatorProposalSlot>::new();
    let mut recorded = BTreeMap::new();
    let mut validators = BTreeMap::new();
    let source = &state.config.weight_source;
    if let VoteWeightSource::FixedAccountWeights { weights } = source {
        if weights.values().copied().try_fold(0, sum)? != tally.quorum_denominator {
            return Err("fixed denominator mismatch".into());
        }
    }
    if let VoteWeightSource::AppMemberCollection { collection, .. } = source {
        let Some(AppValue::Collection(s)) = rows.get(&collection.key()?) else {
            return Err("missing member table".into());
        };
        if state.roster_locked_until_ms < p.deadline_ms
            || now < p.deadline_ms && s.spec.total_active_weight != tally.quorum_denominator
        {
            return Err("invalid roster freeze".into());
        }
    }
    let mut seats = [0u32; 2];
    for entry in entries {
        let (voter, role, weight, choice) = match *entry {
            GovernanceBallot::Vote {
                voter,
                role,
                weight,
                choice,
            } => (voter, role, weight, Some(choice)),
            GovernanceBallot::Sealed {
                voter,
                role,
                weight,
                opening,
                ..
            } => (voter, role, weight, opening.map(|o| o.choice)),
            GovernanceBallot::Proxy { validator, slot } if p.native => {
                recorded.insert(validator, slot);
                continue;
            }
            _ => return Err("invalid ballot".into()),
        };
        if voter.is_system_reserved() || weight == 0 {
            return Err("invalid voter or weight".into());
        }
        match role {
            VoteRole::L2Seat if p.native && weight == 1 => {
                let c = p.control.as_ref().ok_or("missing L2 chamber")?;
                if c.seats.binary_search(&voter).is_err() {
                    return Err("ineligible L2 vote".into());
                }
                let Some(choice) = choice else { continue };
                let i = match choice {
                    VoteChoice::Yes => 0,
                    VoteChoice::No => 1,
                    _ => return Err("invalid L2 choice".into()),
                };
                seats[i] = seats[i].checked_add(1).ok_or("L2 overflow")?;
            }
            VoteRole::Validator if p.native => {
                validators.insert(voter, (choice, weight));
            }
            VoteRole::Delegator { validator } if p.native => {
                let slot = proxies.entry(validator).or_default();
                slot.overridden_delegated_uqtn = sum(slot.overridden_delegated_uqtn, weight)?;
                if let Some(c) = choice {
                    tally.credit(c, weight)?;
                }
            }
            VoteRole::Member if !p.native => {
                match source {
                    VoteWeightSource::FixedAccountWeights { weights }
                        if weights.get(&voter) != Some(&weight) =>
                    {
                        return Err("bad fixed vote".into())
                    }
                    VoteWeightSource::AppMemberCollection {
                        collection,
                        weight_attr_slot,
                    } if now < p.deadline_ms => {
                        let Some(AppValue::Record(r)) =
                            rows.get(&collection.record_key(FORMAL_SLOT, voter.as_bytes())?)
                        else {
                            return Err("missing voter".into());
                        };
                        if r.record.attrs.get(*weight_attr_slot as usize)
                            != Some(&ScalarAttr::Uint64 { val: weight })
                            || (r.record.updated_at_height, r.record.updated_at_tx_idx)
                                >= (p.created_height, p.created_tx_idx)
                        {
                            return Err("wrong roster vote".into());
                        }
                    }
                    _ => {}
                }
                if let Some(c) = choice {
                    tally.credit(c, weight)?;
                }
            }
            _ => return Err("invalid vote role".into()),
        }
    }
    for (v, (choice, w)) in validators {
        let slot = proxies.entry(v).or_default();
        if p.sealed.is_some() {
            let mut scratch = GovernanceTallyState {
                quorum_denominator: tally.quorum_denominator,
                ..Default::default()
            };
            slot.vote(&mut scratch, VoteChoice::Abstain, 0, w)?;
            if let Some(c) = choice {
                tally.credit(c, slot.effective_counted_uqtn)?;
            }
        } else {
            slot.vote(
                &mut tally,
                choice.ok_or("missing transparent choice")?,
                0,
                w,
            )?;
        }
    }
    if p.control.as_ref().is_some_and(|c| [c.yes, c.no] != seats)
        || proxies != recorded
        || tally != p.tally
    {
        return Err("governance tally mismatch".into());
    }
    Ok(())
}
