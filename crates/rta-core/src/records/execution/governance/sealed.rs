//! Common sealed transitions for team and protocol proposals.
use super::*;
use crate::pq_tkd::lifecycle::MasterLifecycleStatus;
use crate::stake::DAY_MS;
use crate::state_delta::BeaconNamespaceEntry;

impl Execution<'_, '_> {
    pub(super) fn prepare_seal(
        &self,
        q: RecordsEconomics,
        ctx: &GovernanceContext<'_, '_>,
        p: &mut GovernanceProposal,
        team_allowed: bool,
    ) -> Result<(), String> {
        let RecordAction::GovernanceV1 { command } = &self.request.action else {
            return Err("missing governance request".into());
        };
        let Cmd::SubmitSealedGovernanceProposal { reservation: r, .. } = command.as_ref() else {
            return Ok(());
        };
        let schedule = q.g3_at(self.pos.height).ok_or("G3 inactive")?;
        if self.request.target.ns_owner.is_gov() {
            if !matches!(
                p.system_action()?.class(),
                ProtocolClass::Authority | ProtocolClass::Upgrade
            ) {
                return Err("G3 requires Class 2 or 3".into());
            }
        } else if !team_allowed {
            return Err("team has not opted into sealed voting".into());
        } else {
            if r.slots > MAX_TEAM_SEALED_PROPOSAL_VOTES {
                return Err("G3_REVEAL_CAPACITY".into());
            }
            if p.deadline_ms.saturating_sub(p.start_ms) > MAX_TEAM_SEALED_VOTING_MS {
                return Err("team sealed voting period exceeds 7 days".into());
            }
        }
        let master = ctx.masters.get(&*r.master).ok_or("missing G3 UTC master")?;
        let entry = ctx
            .directory
            .and_then(|dir| dir.entries.iter().find(|e| e.master_key_id == r.master))
            .ok_or("G3 master outside directory")?;
        let committee = ctx
            .committees
            .get(&ThresholdKeySlot::Tkd)
            .ok_or("G3 requires a serving UTC committee")?;
        if master.activated_epoch != committee.epoch
            || master.pair_commitments.is_empty()
            || !master
                .anchor_commitments
                .keys()
                .eq(committee.members.keys())
            || master
                .epoch_slots_used
                .get(&committee.epoch)
                .copied()
                .unwrap_or(0)
                >= master.pool_capacity()
            || master.master_key_id != r.master
            || entry.generation != master.generation
            || master.mpk.mpk_digest != entry.mpk_digest
            || !matches!(entry.status, MasterLifecycleStatus::Active)
            || entry.status != master.status
            || entry.purpose != master.purpose
            || master.activated_height > self.pos.height
            || entry.activated_epoch != master.activated_epoch
            || *r.master == [0; 32]
            || ctx.beacon.contains_paged_key(&r.archive_key())?
            || q.derivations_paused(self.pos.height)
        {
            return Err("G3 pulse unavailable".into());
        }
        // Check that a public hold is feasible today. Actual holds, including
        // deduplication across proposals, belong to the normal extraction path.
        let mut budget = master.budget.clone();
        master.funding(&r.scope(), true)?.hold(&mut budget)?;
        let delay_ms = p.executable_after_unix_ms - p.deadline_ms;
        p.deadline_ms = r.check_deadline(
            p.start_ms,
            p.deadline_ms - p.start_ms,
            p.native,
            master.purpose,
        )?;
        // Until an archive is observed, quote the latest possible unlock and retention.
        p.executable_after_unix_ms = add(
            add(add(p.deadline_ms, DAY_MS)?, r.reveal_period_ms)?,
            delay_ms,
        )?;
        p.expires_ms = add(p.executable_after_unix_ms, GOV_EXECUTION_WINDOW_MS)?;
        p.sealed = Some(Box::new(SealedProposal {
            request: *r,
            chain: ctx.chain.into(),
            mpk_digest: entry.mpk_digest,
            mirrors: schedule.mirrors,
            delay_ms,
            retain_until_ms: p.expires_ms,
            pulse_paid: false,
            committed: 0,
            opened_ms: 0,
            failure: None,
        }));
        p.seal()?.window(p.deadline_ms)?;
        Ok(())
    }

    fn sealed_vote(
        &self,
        ctx: &GovernanceContext<'_, '_>,
        state: &GovernanceState,
        b: &ModuleBinding,
        p: &mut GovernanceProposal,
        role: VoteRole,
        ticket: &MirrorTicket,
        writes: &mut Writes,
    ) -> Result<(), String> {
        let s = p.sealed.as_mut().ok_or("transparent proposal")?;
        if p.status != GOV_VOTING
            || self.pos.timestamp_ms >= p.deadline_ms
            || s.committed >= s.request.slots
        {
            return Err("G3 voting closed or full".into());
        }
        ticket.check(s, self.sender)?;
        let projection = &self.request.projection;
        if !projection
            .co_signers
            .iter()
            .map(|c| c.account)
            .eq(ticket.mirrors)
            || projection.co_signers.iter().any(|c| {
                !(self.co_is_pq)(c) || !ctx.accounts.get(&c.account).is_some_and(|a| a.pq_lock)
            })
            || !projection.raw_signers.is_empty()
            || !projection.read_deps.is_empty()
        {
            return Err("G3 requires two independent PQ mirror receipts".into());
        }
        s.committed += 1;
        self.vote(
            ctx,
            state,
            b,
            p,
            role,
            VoteChoice::Abstain,
            Some(ticket),
            writes,
        )
    }

    fn reveal(
        &self,
        b: &ModuleBinding,
        p: &mut GovernanceProposal,
        opening: &BallotOpening,
        writes: &mut Writes,
    ) -> Result<(), String> {
        let mut table = self.related(b, Role::Ballots)?;
        let key = governance_ballot_key(p.id, opening.voter, opening.role);
        let mut ballot = GovernanceBallot::decode(&stored(self.rows, &table, &key)?)?;
        let GovernanceBallot::Sealed {
            weight,
            opening: prior,
            ..
        } = &mut ballot
        else {
            return Err("not a sealed vote".into());
        };
        let raw = *weight;
        if prior.is_some() {
            return Err("G3 vote already opened".into());
        }
        let digest = p.opening_digest(&self.request.target.ns_owner, opening)?;
        if !matches!(&ballot,GovernanceBallot::Sealed{voter,role,ticket,..} if *voter==opening.voter&&*role==opening.role&&ticket.commitment==digest)
        {
            return Err("G3 opening mismatch".into());
        }
        match opening.role {
            VoteRole::Validator => {
                let slot_key = governance_proxy_key(p.id, opening.voter);
                let GovernanceBallot::Proxy { validator, slot } =
                    GovernanceBallot::decode(&stored(self.rows, &table, &slot_key)?)?
                else {
                    return Err("missing G3 proxy".into());
                };
                if validator != opening.voter
                    || slot.choice != Some(VoteChoice::Abstain)
                    || add(slot.raw_unoverridden_urta, slot.overridden_delegated_urta)? != raw
                {
                    return Err("inconsistent G3 proxy".into());
                }
                p.tally
                    .credit(opening.choice, slot.effective_counted_urta)?;
            }
            VoteRole::L2Seat => {
                let c = p.control.as_mut().ok_or("no L2 chamber")?;
                let bucket = match opening.choice {
                    VoteChoice::Yes => &mut c.yes,
                    VoteChoice::No => &mut c.no,
                    _ => return Err("invalid L2 response".into()),
                };
                *bucket = bucket.checked_add(1).ok_or("seat overflow")?;
            }
            _ => p.tally.credit(opening.choice, raw)?,
        }
        if let GovernanceBallot::Sealed { opening: o, .. } = &mut ballot {
            *o = Some(*opening);
        }
        self.put(writes, &mut table, &key, vec![], encode(&ballot)?, None)?;
        descriptor(writes, table)
    }

    // Return true when this transition fully handles the command. Successful
    // settlement otherwise continues through the original G1/G2 dispatcher.
    pub(super) fn sealed_command(
        &self,
        cmd: &Cmd,
        ctx: &GovernanceContext<'_, '_>,
        q: &mut RecordsEconomics,
        state: &mut GovernanceState,
        b: &ModuleBinding,
        p: &mut GovernanceProposal,
        writes: &mut Writes,
        effects: &mut Effects,
    ) -> Result<bool, String> {
        if p.sealed.is_none() {
            if cmd.sealed_only() {
                return Err("expected sealed proposal".into());
            }
            return Ok(false);
        }
        let g = q.g2_at(self.pos.height).ok_or("G2 inactive")?;
        if q.g3_at(self.pos.height).is_none() {
            return Err("G3 inactive".into());
        }
        if matches!(cmd, Cmd::CastGovernanceVote { .. }) {
            return Err("transparent vote on sealed proposal".into());
        }
        if !p.reserves_capacity() {
            if cmd.sealed_only() {
                return Err("G3 closed".into());
            }
            return Ok(false);
        }
        if let Cmd::CastSealedGovernanceVote { ticket, role, .. } = cmd {
            self.sealed_vote(ctx, state, b, p, *role, ticket, writes)?;
            return Ok(true);
        }
        let now = self.pos.timestamp_ms;
        let mut failure = None;
        let s = p.sealed.as_mut().unwrap();
        let archive = match ctx.beacon.get_paged(&s.request.archive_key())? {
            Some(BeaconNamespaceEntry::PublicTimelockKey { timelock_key }) => {
                s.archive_open(timelock_key, self.pos.height, now)?
            }
            None => None,
            _ => return Err("invalid G3 archive entry".into()),
        };
        if let Cmd::RequestGovernancePulse { reservation, .. } = cmd {
            if *reservation != s.request
                || self.sender != p.proposer
                || s.pulse_paid
                || now < p.deadline_ms
                || now >= add(p.deadline_ms, DAY_MS)?
                || archive.is_some()
            {
                return Err("G3 pulse is early, expired, funded or already archived".into());
            }
            s.pulse_paid = true;
            // The caller receives exactly the reserved amount and the ordinary named
            // derivation consumes it in the very same transaction savepoint.
            effects.release = Some((p.proposer, PULSE_FEE, false));
            return Ok(true);
        }
        if let Some(open) = archive {
            let (close, unlock) = s.window(open)?;
            s.opened_ms = open;
            p.executable_after_unix_ms = unlock;
            p.expires_ms = add(unlock, GOV_EXECUTION_WINDOW_MS)?;
            if let Cmd::RevealGovernanceVote { opening, .. } = cmd {
                if now >= close || self.request.projection != RecordTxProjection::default() {
                    return Err("G3 reveal closed or extraneous projection".into());
                }
                p.status = GOV_REVEAL;
                self.reveal(b, p, opening, writes)?;
                return Ok(true);
            }
            if matches!(cmd, Cmd::ExecuteGovernanceProposal { .. }) {
                if now < close {
                    if p.status == GOV_REVEAL {
                        return Err("G3 reveal still open".into());
                    }
                    p.status = GOV_REVEAL;
                    return Ok(true);
                }
                match q
                    .reveal_capacity
                    .ok_or("G3 capacity unavailable")?
                    .covered(open)
                {
                    Some(false) => failure = Some(SealFailure::Capacity),
                    None if now < p.expires_ms => return Err("missing G3 capacity history".into()),
                    _ => {}
                }
            }
        } else if matches!(cmd, Cmd::ExecuteGovernanceProposal { .. }) {
            if now < add(p.deadline_ms, DAY_MS)? {
                return Err("G3 awaiting archive".into());
            }
            failure = Some(SealFailure::ArchiveTimeout);
        } else if matches!(cmd, Cmd::RevealGovernanceVote { .. }) {
            return Err("no timely G3 archive".into());
        }
        if let Cmd::ReportGovernanceMirrorOutage { evidence, .. } = cmd {
            let deadline = if let Some(t) = archive {
                s.window(t)?.0
            } else {
                add(p.deadline_ms, DAY_MS)?
            };
            if now >= deadline
                || **evidence == [0; 32]
                || !s.mirrors.iter().all(|m| {
                    self.request
                        .projection
                        .co_signers
                        .iter()
                        .any(|c| c.account == *m && (self.co_is_pq)(c))
                })
            {
                return Err("G3 requires all mirrors to attest a proposal-wide outage".into());
            }
            self.security(g, ctx)?;
            failure = Some(SealFailure::MirrorOutage {
                evidence: *evidence,
            });
        }
        if let Some(reason) = failure {
            s.failure = Some(reason);
            p.status = GOV_CANCELLED;
            state.open_proposals = adjust(state.open_proposals, 1, 0)?;
            if p.action.config_change() {
                state.config_pending = false;
            }
            effects.release = Some((p.proposer, p.deposit_gas, false));
            return Ok(true);
        }
        Ok(false)
    }

    pub(super) fn settle_seal(
        &self,
        q: &mut RecordsEconomics,
        state: &mut GovernanceState,
        p: &GovernanceProposal,
        was_reserved: bool,
        is_gov: bool,
        effects: &mut Effects,
    ) -> Result<(), String> {
        let Some(s) = p.sealed.as_ref() else {
            return Ok(());
        };
        if was_reserved == p.reserves_capacity() {
            return Ok(());
        }
        let cap = q.reveal_capacity.as_mut().ok_or("missing G3 budget")?;
        cap.book_scoped(s.request.slots, was_reserved, is_gov)?;
        if !is_gov {
            state.sealed_pending = !was_reserved;
        }
        if was_reserved {
            if !s.pulse_paid {
                effects.refund_pulse = Some(p.proposer);
            }
        } else {
            effects.lock = add(effects.lock, PULSE_FEE)?;
        }
        Ok(())
    }
}
