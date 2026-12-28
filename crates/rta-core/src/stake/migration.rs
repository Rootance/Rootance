//! Explicit G0 cutover from a pinned finalized parent. No live transaction
//! can install a mapping, infer an old deposit day or opt a network in.
use super::*;
use sha3::{Digest, Sha3_256};

#[derive(Clone, Debug, Default, PartialEq, Eq, Cbor)]
pub struct StakeSources {
    #[cbor(key = 1)]
    pub l1_self: u64,
    #[cbor(key = 2)]
    pub l2_self: u64,
    #[cbor(key = 3)]
    pub l1_history: WarmupRing16,
    #[cbor(key = 4)]
    pub unbonding: Vec<UnbondTranche>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Cbor)]
pub struct StakeMapping {
    #[cbor(key = 1)]
    pub accounts: BTreeMap<AccountId, StakeSources>,
    #[cbor(key = 2)]
    pub edge_history: BTreeMap<(AccountId, AccountId), WarmupRing16>,
    #[cbor(key = 3)]
    pub observations: Vec<Observation>,
}
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct StakeCutover {
    #[cbor(key = 1)]
    pub height: u64,
    #[cbor(key = 2)]
    pub parent: ByteArray<32>,
    #[cbor(key = 3)]
    pub mapping: StakeMapping,
    #[cbor(key = 4)]
    pub digest: ByteArray<32>,
}
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct StakeAccountAudit {
    #[cbor(key = 1)]
    pub before_principal: u64,
    #[cbor(key = 2)]
    pub after_principal: u64,
    #[cbor(key = 3)]
    pub old_weights: [u64; 2],
    #[cbor(key = 4)]
    pub new_weights: [u64; 2],
    #[cbor(key = 5)]
    pub signer: bool,
    #[cbor(key = 6)]
    pub outbound: u64,
    #[cbor(key = 7)]
    pub cooling: u64,
    #[cbor(key = 8)]
    pub unlock_height: u64,
    #[cbor(key = 9)]
    pub unlock_ms: u64,
    #[cbor(key = 10)]
    pub pending: StakingRewardBalance,
    #[cbor(key = 11)]
    pub inbound: u64,
}
#[derive(Clone, Debug, Default, PartialEq, Eq, Cbor)]
pub struct StakeAudit {
    #[cbor(key = 1)]
    pub accounts: BTreeMap<AccountId, StakeAccountAudit>,
    #[cbor(key = 2)]
    pub principal: u64,
    #[cbor(key = 3)]
    pub old_weights: [u64; 2],
    #[cbor(key = 4)]
    pub new_weights: [u64; 2],
    #[cbor(key = 5)]
    pub pool_balances: [u64; 2],
    #[cbor(key = 6)]
    pub pending: [u64; 2],
    #[cbor(key = 7)]
    pub carry: [u64; 2],
    #[cbor(key = 8)]
    pub digest: ByteArray<32>,
    #[cbor(key = 9)]
    pub cooling: u64,
}
/// Borrow only the stake inputs. A cutover never copies the certificate
/// registry, archives, committee material or pending threshold orders.
struct Parent<'a> {
    chain_id: &'a str,
    height: u64,
    last_block_header_hash: ByteArray<32>,
    last_block_timestamp_ms: u64,
    genesis_unix_ms: u64,
    total_liquid_and_locked_supply_uqtn: u64,
    staking_rewards: &'a crate::rewards::StakingRewardLedger,
    accounts: BTreeMap<AccountId, &'a AccountState>,
    active_signers: BTreeSet<AccountId>,
    delegations: Vec<(AccountId, AccountId, u64)>,
}
struct Opening {
    audit: StakeAudit,
    sheets: BTreeMap<AccountId, StakeSheet>,
    edges: BTreeMap<StakeKey, StakeRow>,
    header: G0Header,
}
fn principal(a: &AccountState) -> Result<u64, String> {
    add(add(a.locked_bond_uqtn, a.delegated_uqtn)?, a.unbonding_uqtn)
}
fn validate_tranches(
    sheet: &StakeSheet,
    accounts: &BTreeMap<AccountId, &AccountState>,
    clocked: bool,
) -> Result<(), String> {
    if sheet.unbonding.len() > MAX_UNBOND_TRANCHES {
        return Err("too many unbond tranches".into());
    }
    let mut seen = BTreeSet::new();
    for t in &sheet.unbonding {
        if t.amount_uqtn == 0
            || t.unlock_height == 0
            || (clocked && t.unlock_unix_ms == 0)
            || !seen.insert((t.source, t.previous))
        {
            return Err("invalid unbond tranche".into());
        }
        if let UnbondSource::Delegated { validator } = t.source {
            if validator.is_system_reserved() || !accounts.contains_key(&validator) {
                return Err("invalid unbond validator".into());
            }
            if let Some(p) = t.previous {
                if p.validator == validator
                    || !accounts.contains_key(&p.validator)
                    || p.validator.is_system_reserved()
                    || p.until_height != add(p.moved_height, UNBOND_COOLDOWN_BLOCKS)?
                    || p.until_height > t.unlock_height
                    || (clocked && (p.until_unix_ms == 0 || p.until_unix_ms > t.unlock_unix_ms))
                {
                    return Err("invalid former validator".into());
                }
            }
        } else if t.previous.is_some() {
            return Err("invalid self liability".into());
        }
    }
    Ok(())
}
/// Out-of-band, quorum-approved cutover for an existing validator ledger.
/// Signatures use the one-based ordering of the pinned genesis validators.
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct G0Approval {
    #[cbor(key = 1)]
    pub genesis: ByteArray<32>,
    #[cbor(key = 2)]
    pub plan: StakeCutover,
    #[cbor(key = 3)]
    pub votes: BTreeMap<u32, serde_bytes::ByteBuf>,
}

impl G0Approval {
    pub const PURPOSE: &'static str = "G0Cutover";
    pub fn digest(&self) -> Result<[u8; 32], String> {
        let mut h = Sha3_256::new();
        h.update(b"QTN-G0-APPROVAL-V1|");
        h.update(*self.genesis);
        h.update(*self.plan.commitment()?);
        Ok(h.finalize().into())
    }
    pub fn verify(
        bytes: &[u8],
        genesis: [u8; 32],
        validators: &[[u8; crate::ring::PK_BYTES]],
    ) -> Result<Self, String> {
        if bytes.len() > 1024 * 1024
            || validators.is_empty()
            || validators.len() > 64
            || validators.windows(2).any(|pair| pair[0] >= pair[1])
        {
            return Err("invalid G0 envelope or validator set".into());
        }
        let v: Self = cbor2::from_slice(bytes).map_err(|e| e.to_string())?;
        if *v.genesis != genesis
            || v.plan.height < 2
            || *v.plan.parent == [0; 32]
            || v.votes.len() < crate::chain_kernel::bft_quorum(validators.len())
            || encode(&v.plan)?.len() > 256 * 1024
            || encode(&v)? != bytes
        {
            return Err("untrusted or noncanonical G0 cutover".into());
        }
        let digest = v.digest()?;
        for (&id, signature) in &v.votes {
            let pk = validators
                .get(id.checked_sub(1).ok_or("invalid voter")? as usize)
                .ok_or("unknown G0 voter")?;
            crate::p2p_node::verify_threshold_vote(id, Self::PURPOSE, &digest, signature, pk)?;
        }
        Ok(v)
    }
}

impl StakeCutover {
    pub(crate) fn commitment(&self) -> Result<ByteArray<32>, String> {
        let mut h = Sha3_256::new();
        h.update(b"QTN-G0-PLAN-V1|");
        h.update(encode(self)?);
        Ok(ByteArray::new(h.finalize().into()))
    }
    pub(crate) fn opening_weights(&self, a: &AccountState) -> Result<[u64; 2], String> {
        let Some(s) = self.mapping.accounts.get(&a.account_id) else {
            if a.locked_bond_uqtn != 0 {
                return Err("missing G0 source".into());
            }
            return Ok([a.delegated_uqtn, 0]);
        };
        Ok([
            add(s.l1_self, a.delegated_uqtn)?,
            if a.is_l2_signer { s.l2_self } else { 0 },
        ])
    }
    fn open(&self, snap: &ChainLedgerSnapshot) -> Result<Opening, String> {
        let accounts = snap
            .accounts
            .iter()
            .map(|a| (a.account_id, a))
            .collect::<BTreeMap<_, _>>();
        if !snap.pending_system_ops.is_empty()
            || !snap.stake_rows.is_empty()
            || accounts.len() != snap.accounts.len()
        {
            return Err("G0 requires a clean finalized snapshot".into());
        }
        self.reconcile(Parent {
            accounts,
            chain_id: &snap.chain_id,
            height: snap.height,
            last_block_header_hash: snap.last_block_header_hash,
            genesis_unix_ms: snap.genesis_unix_ms,
            last_block_timestamp_ms: snap.last_block_timestamp_ms,
            total_liquid_and_locked_supply_uqtn: snap.total_liquid_and_locked_supply_uqtn,
            staking_rewards: &snap.staking_rewards,
            active_signers: snap
                .l2_signers
                .iter()
                .filter_map(|(id, r)| r.active.then_some(*id))
                .collect(),
            delegations: snap.delegations.clone(),
        })
    }
    fn reconcile(&self, snap: Parent<'_>) -> Result<Opening, String> {
        if snap.height.checked_add(1) != Some(self.height)
            || self.parent != snap.last_block_header_hash
            || (snap.height != 0 && *self.parent == [0; 32])
            || snap.staking_rewards.g0.is_some()
            || encode(self)?.len() > 256 * 1024
        {
            return Err("G0 requires a finalized H-1 snapshot or initial genesis".into());
        }
        let day = gov_day(snap.last_block_timestamp_ms)?;
        let mut observations = BTreeSet::new();
        if self.mapping.observations.len() > MAX_STAKE_WINDOWS
            || self.mapping.observations.iter().any(|o| {
                o.id.instance == 0
                    || o.id.proposal == 0
                    || !observations.insert(o.id)
                    || o.created_height < self.height
                    || !(1..=MAX_WINDOW_MS).contains(&o.period_ms)
            })
        {
            return Err("invalid G0 observation schedule".into());
        }
        let accounts = snap.accounts;
        if self
            .mapping
            .accounts
            .keys()
            .any(|id| id.is_system_reserved() || !accounts.contains_key(id))
            || snap
                .staking_rewards
                .pending
                .keys()
                .any(|id| id.is_system_reserved() || !accounts.contains_key(id))
        {
            return Err("invalid G0 owner".into());
        }
        let balance = |id| {
            accounts
                .get(&id)
                .map(|a| a.liquid_uqtn)
                .ok_or("missing reward pool")
        };
        let ledger = snap.staking_rewards;
        let (v, s) = ledger.checked_pending_totals().ok_or("pending overflow")?;
        let mut audit = StakeAudit {
            pool_balances: [
                balance(AccountId::VALIDATOR_POOL)?,
                balance(AccountId::SIGNER_POOL)?,
            ],
            pending: [v, s],
            carry: [ledger.validator_carry_uqtn, ledger.signer_carry_uqtn],
            ..Default::default()
        };
        let mut header = G0Header {
            activation_height: self.height,
            ..Default::default()
        };
        let mut sheets = BTreeMap::new();
        let mut edges = BTreeMap::new();
        let mut supply = 0;
        for (&id, &a) in &accounts {
            let old = principal(a)?;
            supply = add(supply, add(a.liquid_uqtn, old)?)?;
            if a.stake_sheet.is_some() {
                return Err("already migrated".into());
            }
            if id.is_system_reserved() {
                if old != 0 {
                    return Err("reserved system principal".into());
                }
                continue;
            }
            let source = self.mapping.accounts.get(&id);
            if source.is_none() && (a.locked_bond_uqtn != 0 || a.unbonding_uqtn != 0) {
                return Err(format!(
                    "G0 requires explicit bond and unbond sources for {id}"
                ));
            }
            let m = source.cloned().unwrap_or_default();
            if add(m.l1_self, m.l2_self)? != a.locked_bond_uqtn
                || m.unbonding.iter().any(|t| {
                    t.unlock_height != a.unbond_unlock_height
                        || t.unlock_unix_ms != a.unbond_unlock_unix_ms
                        || t.previous.is_some()
                })
            {
                return Err("G0 source sum or legacy deadline mismatch".into());
            }
            m.l1_history.validate(m.l1_self, day)?;
            let sheet = StakeSheet {
                l1_self_bond_uqtn: m.l1_self,
                l2_signer_bond_uqtn: m.l2_self,
                l1_self_warmup: m.l1_history,
                unbonding: m.unbonding,
                ..Default::default()
            };
            validate_tranches(&sheet, &accounts, snap.genesis_unix_ms != 0)?;
            header
                .global
                .adjust(m.l1_self, &sheet.l1_self_warmup, day, true)?;
            sheets.insert(id, sheet);
        }
        if supply != snap.total_liquid_and_locked_supply_uqtn {
            return Err("G0 legacy supply mismatch".into());
        }
        for &(owner, validator, amount) in &snap.delegations {
            let warmup = self
                .mapping
                .edge_history
                .get(&(owner, validator))
                .ok_or("missing delegation history")?
                .clone();
            warmup.validate(amount, day)?;
            let a = sheets.get_mut(&owner).ok_or("unknown delegator")?;
            a.outbound_delegated_uqtn = add(a.outbound_delegated_uqtn, amount)?;
            let to = sheets
                .get_mut(&validator)
                .ok_or("unknown delegation target")?;
            to.inbound_delegated_uqtn = add(to.inbound_delegated_uqtn, amount)?;
            to.inbound_warmup.apply(&warmup, day, true)?;
            header.global.adjust(amount, &warmup, day, true)?;
            let stake = DelegatedStake {
                lots: vec![StakeLot {
                    amount_uqtn: amount,
                    warmup,
                    previous: None,
                }],
            };
            let edge = StakeRow::Delegation {
                owner,
                validator,
                stake,
            };
            if amount == 0 || edges.insert(edge.key(), edge).is_some() {
                return Err("invalid duplicate legacy edge".into());
            }
        }
        if edges.len() != self.mapping.edge_history.len() {
            return Err("extra delegation history".into());
        }
        for (&id, sheet) in &sheets {
            let a = accounts[&id];
            let [bond, out, cooling, height, ms] = sheet.projection()?;
            if [bond, out, cooling, height, ms]
                != [
                    a.locked_bond_uqtn,
                    a.delegated_uqtn,
                    a.unbonding_uqtn,
                    a.unbond_unlock_height,
                    a.unbond_unlock_unix_ms,
                ]
            {
                return Err("G0 account reconciliation failed".into());
            }
            let old_weights = [add(bond, out)?, if a.is_l2_signer { bond } else { 0 }];
            let new_weights = sheet.weights(a.is_l2_signer)?;
            header.reweight([0, 0], new_weights)?;
            audit.accounts.insert(
                id,
                StakeAccountAudit {
                    before_principal: principal(a)?,
                    after_principal: add(add(bond, out)?, cooling)?,
                    old_weights,
                    new_weights,
                    signer: a.is_l2_signer,
                    outbound: out,
                    cooling,
                    unlock_height: height,
                    unlock_ms: ms,
                    pending: ledger.pending.get(&id).copied().unwrap_or_default(),
                    inbound: sheet.inbound_delegated_uqtn,
                },
            );
            audit.principal = add(audit.principal, principal(a)?)?;
            audit.cooling = add(audit.cooling, cooling)?;
            for i in 0..2 {
                audit.old_weights[i] = add(audit.old_weights[i], old_weights[i])?;
                audit.new_weights[i] = add(audit.new_weights[i], new_weights[i])?;
            }
        }
        if snap.active_signers.iter().any(|id| {
            !accounts.get(id).is_some_and(|a| a.is_l2_signer)
                || sheets.get(id).is_none_or(|s| {
                    s.l2_signer_bond_uqtn < crate::chain_kernel::MIN_L2_SIGNER_BOND_UQTN
                })
        }) {
            return Err("insufficient mapped active L2 bond".into());
        }
        for i in 0..2 {
            if add(audit.pending[i], audit.carry[i])? != audit.pool_balances[i] {
                return Err("G0 insolvent pool".into());
            }
        }
        if header.validator.weight != header.global.principal {
            return Err("G0 global weights mismatch".into());
        }
        let mut h = Sha3_256::new();
        h.update(b"QTN-G0-CUTOVER-V1|");
        let mut edge_list = snap.delegations;
        edge_list.sort();
        h.update(encode(&edge_list)?);
        h.update(encode(&(
            &snap.chain_id,
            self.height,
            self.parent,
            snap.last_block_timestamp_ms,
            snap.genesis_unix_ms,
            &self.mapping,
            &snap.active_signers,
            &audit,
        ))?);
        audit.digest = ByteArray::new(h.finalize().into());
        header.migration_digest = self.commitment()?;
        Ok(Opening {
            audit,
            header,
            sheets,
            edges,
        })
    }
}

impl ChainLedgerSnapshot {
    pub fn review_g0(&self, height: u64, mapping: &StakeMapping) -> Result<StakeAudit, String> {
        if self.g0_cutover.is_some() {
            return Err("G0 already scheduled".into());
        }
        Ok(StakeCutover {
            height,
            parent: self.last_block_header_hash,
            mapping: mapping.clone(),
            digest: [0; 32].into(),
        }
        .open(self)?
        .audit)
    }
    /// Pin an independently reviewed checklist. This leaves H-1 ledger bytes
    /// untouched. The plan is a trusted upgrade input like the genesis anchor.
    pub fn schedule_g0(
        &mut self,
        height: u64,
        mapping: StakeMapping,
        accepted: [u8; 32],
    ) -> Result<(), String> {
        let audit = self.review_g0(height, &mapping)?;
        if *audit.digest != accepted {
            return Err("G0 audit digest mismatch".into());
        }
        self.g0_cutover = Some(Box::new(StakeCutover {
            height,
            parent: self.last_block_header_hash,
            mapping,
            digest: audit.digest,
        }));
        Ok(())
    }
}
impl Chain {
    pub(crate) fn activate_g0(
        &self,
        height: u64,
        accounts: &mut OverlayMap<'_, AccountId, AccountState>,
        legacy: &mut OverlayMap<'_, (AccountId, AccountId), u64>,
        rows: &mut StakeRows<'_>,
        rewards: &mut crate::mtc_plants::RewardLedgerOverlay<'_>,
        dirty: &mut crate::chain_kernel::DirtyStateTracker,
    ) -> Result<(), String> {
        let Some(plan) = &self.g0_cutover else {
            return Ok(());
        };
        if rewards.g0.is_some() {
            return Ok(());
        }
        if height != plan.height {
            return Err("missed G0 activation height".into());
        }
        let opened = plan.reconcile(Parent {
            accounts: self.accounts.iter().map(|(k, v)| (*k, v)).collect(),
            chain_id: &self.chain_id,
            height: self.height,
            last_block_header_hash: self.last_block_header_hash.into(),
            genesis_unix_ms: self.genesis_unix_ms,
            last_block_timestamp_ms: self.last_block_timestamp_ms,
            total_liquid_and_locked_supply_uqtn: self.total_liquid_and_locked_supply_uqtn,
            staking_rewards: &self.staking_rewards,
            active_signers: self
                .l2_signers
                .iter()
                .filter_map(|(id, r)| r.active.then_some(*id))
                .collect(),
            delegations: self
                .delegations
                .iter()
                .map(|(&(d, v), &n)| (d, v, n))
                .collect(),
        })?;
        if opened.audit.digest != plan.digest {
            return Err("G0 cutover state changed".into());
        }
        for (id, s) in opened.sheets {
            accounts
                .get_mut(&id)
                .ok_or("missing cutover account")?
                .stake_sheet = Some(Box::new(s));
            dirty.accounts.insert(id);
        }
        for pair in self.delegations.keys() {
            legacy.remove(pair);
            dirty.delegations.insert(*pair);
        }
        for (k, v) in opened.edges {
            rows.insert(k, v);
        }
        rewards.g0 = Some(Box::new(opened.header));
        Ok(())
    }
}

impl ChainLedgerSnapshot {
    /// Rebuild indices independently from ACCT and DELEG and prove that both
    /// F1 reserves equal realized credit + unpaid entitlement + division dust.
    #[cfg(test)]
    pub(crate) fn validate_g0(&self) -> Result<BTreeMap<StakeKey, StakeRow>, String> {
        self.validate_g0_with_predecoded(None)
    }

    pub(crate) fn validate_g0_with_predecoded(
        &self,
        predecoded: Option<Vec<StakeRow>>,
    ) -> Result<BTreeMap<StakeKey, StakeRow>, String> {
        let has_rows =
            !self.stake_rows.is_empty() || predecoded.as_ref().is_some_and(|p| !p.is_empty());
        let Some(h) = &self.staking_rewards.g0 else {
            if self.accounts.iter().any(|a| a.stake_sheet.is_some()) || has_rows {
                return Err("G0 rows before cutover".into());
            }
            if let Some(plan) = &self.g0_cutover {
                if plan.open(self)?.audit.digest != plan.digest {
                    return Err("unreviewed G0 mapping".into());
                }
            }
            return Ok(BTreeMap::new());
        };
        let plan = self.g0_cutover.as_ref().ok_or("missing pinned G0 plan")?;
        if h.activation_height != plan.height
            || h.migration_digest != plan.commitment()?
            || !self.delegations.is_empty()
        {
            return Err("G0 anchor or legacy edge mismatch".into());
        }
        h.validate(self.height, self.last_block_timestamp_ms)?;
        let day = gov_day(self.last_block_timestamp_ms)?;
        let accounts = self
            .accounts
            .iter()
            .map(|a| (a.account_id, a))
            .collect::<BTreeMap<_, _>>();
        let mut totals = G0Header::default();
        let mut debts = [
            h.validator.division_remainder as u128,
            h.signer.division_remainder as u128,
        ];
        let mut incoming = BTreeMap::<AccountId, StakeWeight>::new();
        let mut outbound = BTreeMap::<AccountId, u64>::new();
        let mut counts = BTreeMap::<WindowId, u64>::new();
        let mut rows = BTreeMap::new();
        let mut supply = 0;
        let decoded_iter: Box<dyn Iterator<Item = Result<StakeRow, String>> + '_> =
            match predecoded {
                Some(list) => Box::new(list.into_iter().map(Ok)),
                None => Box::new(self.stake_rows.iter().map(|raw| StakeRow::decode(raw))),
            };
        for item in decoded_iter {
            let row = item?;
            match &row {
                StakeRow::Delegation {
                    owner,
                    validator,
                    stake,
                } => {
                    if !accounts.contains_key(owner) || !accounts.contains_key(validator) {
                        return Err("orphan stake edge".into());
                    }
                    for lot in &stake.lots {
                        if let Some(p) = lot.previous {
                            if p.validator == *validator
                                || p.validator.is_system_reserved()
                                || !accounts.contains_key(&p.validator)
                                || p.moved_height > self.height
                                || p.until_height != add(p.moved_height, UNBOND_COOLDOWN_BLOCKS)?
                                || p.until_unix_ms < UNBOND_COOLDOWN_MS
                                || p.until_unix_ms - UNBOND_COOLDOWN_MS
                                    > self.last_block_timestamp_ms
                            {
                                return Err("bad redelegation liability".into());
                            }
                        }
                    }
                    let w = stake.weight(day)?;
                    let amount = outbound.entry(*owner).or_default();
                    *amount = add(*amount, w.principal)?;
                    incoming.entry(*validator).or_default().adjust(
                        w.principal,
                        &w.warmup,
                        day,
                        true,
                    )?;
                    totals.global.adjust(w.principal, &w.warmup, day, true)?;
                }
                StakeRow::Checkpoint { window, .. } => {
                    let n = counts.entry(*window).or_default();
                    *n = add(*n, 1)?;
                }
            }
            if rows.insert(row.key(), row).is_some() {
                return Err("duplicate G0 row".into());
            }
        }
        for (&id, &a) in &accounts {
            a.check_projection()?;
            supply = add(supply, add(principal(a)?, a.liquid_uqtn)?)?;
            if id.is_system_reserved() {
                if principal(a)? != 0 {
                    return Err("reserved stake".into());
                }
                continue;
            }
            let s = a.stake_sheet.as_ref().ok_or("G0 account without sheet")?;
            validate_tranches(s, &accounts, self.genesis_unix_ms != 0)?;
            let mut i = s.incoming();
            i.warmup.validate(i.principal, day)?;
            i.warmup.roll(day);
            if i != incoming.remove(&id).unwrap_or_default()
                || s.outbound_delegated_uqtn != outbound.remove(&id).unwrap_or_default()
            {
                return Err("G0 edge sums mismatch".into());
            }
            s.l1_self_warmup.validate(s.l1_self_bond_uqtn, day)?;
            if let Some(pending) = s.pending_system {
                let today = s
                    .l1_self_warmup
                    .slots
                    .last()
                    .filter(|(d, _)| *d == day)
                    .map_or(0, |(_, n)| *n);
                if pending.new_bond > today
                    || pending.parent_l1 < s.outbound_delegated_uqtn
                    || self.pending_system_ops.is_empty()
                {
                    return Err("invalid pending G0 weight change".into());
                }
            }
            totals
                .global
                .adjust(s.l1_self_bond_uqtn, &s.l1_self_warmup, day, true)?;
            let weights = s.weights(a.is_l2_signer)?;
            totals.reweight([0, 0], weights)?;
            for (j, (mut cursor, pool)) in [(s.validator, &h.validator), (s.signer, &h.signer)]
                .into_iter()
                .enumerate()
            {
                cursor.settle(pool, weights[j])?;
                debts[j] = debts[j]
                    .checked_add(((cursor.earned_uqtn as u128) << 64) | cursor.fraction as u128)
                    .ok_or("F1 outstanding overflow")?;
            }
        }
        let mut global = h.global.clone();
        global.warmup.roll(day);
        if totals.global != global
            || supply != self.total_liquid_and_locked_supply_uqtn
            || self
                .staking_rewards
                .pending
                .keys()
                .any(|id| !accounts.contains_key(id) || id.is_system_reserved())
        {
            return Err("G0 global reconciliation failed".into());
        }
        for (j, (expected, pool)) in [(totals.validator, h.validator), (totals.signer, h.signer)]
            .into_iter()
            .enumerate()
        {
            if expected.weight != pool.weight
                || expected.holders != pool.holders
                || debts[j] != (pool.outstanding_uqtn as u128) << 64
            {
                return Err("G0 reward pool reconciliation failed".into());
            }
        }
        for w in &h.windows {
            if (!plan.mapping.observations.contains(&w.observation)
                && !self
                    .records
                    .is_some_and(|q| q.g1_active(w.observation.created_height)))
                || counts.remove(&w.observation.id).unwrap_or(0) != w.rows
            {
                return Err("invalid checkpoint index".into());
            }
            let frozen = rows.get(&StakeKey::Checkpoint(w.observation.id, StakeObject::Global));
            if self.last_block_timestamp_ms < w.end_ms {
                let n = match frozen {
                    Some(StakeRow::Checkpoint { balance, .. }) => balance.mature,
                    _ => h.global.mature(w.snapshot_gov_day)?,
                };
                if w.denominator != n {
                    return Err("checkpoint denominator mismatch".into());
                }
            }
        }
        if !counts.is_empty() {
            return Err("orphan stake checkpoint".into());
        }
        Ok(rows)
    }
}
