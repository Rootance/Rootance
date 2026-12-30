//! G3 is opt-in. A mirror signs a content address in the ordinary verifiable-record
//! projection. Only the opening, never the large named envelope, enters APPR.
use super::*;
use crate::{
    chain_kernel::{ChainLedgerSnapshot, GAS_COST_PQ_TKD},
    pq_tkd::{
        lifecycle::Purpose, PackedTkdIdentityKeyV3, ValidatedTkdMpk, TkdEnvelope,
        TkdIdentityScope, DEFAULT_PUBLIC_TIMELOCK_IDENTITY, TKD_CT_KEM_PACKED_BYTES,
    },
    stake::DAY_MS,
    state_delta::{
        timelock_utc_key_scoped_state_key, BeaconNamespaceEntry, PublicTimelockKeyRecord,
    },
};
use sha3::{Digest, Sha3_256};

pub const GOV_REVEAL: u8 = 2;
pub const MAX_REVEALS_PER_BLOCK: usize = MAX_BACKGROUND_TXS - 8;
pub const MAX_REVEAL_BYTES: u64 = 8192;
/// Length-prefix the canonical opening and pad inside the AEAD. In
/// particular, Yes and NoWithVeto must have the same public wire length.
pub const SEALED_PLAINTEXT_BYTES: usize = 256;
pub const MAX_ENVELOPE_BYTES: usize = 42_000;
pub const MAX_RESERVED_REVEALS: u32 = 4096;
pub const PROTOCOL_RESERVED_REVEALS: u32 = 1024;
pub const MAX_TEAM_SEALED_PROPOSAL_VOTES: u32 = 512;
pub const MAX_TEAM_SEALED_VOTING_MS: u64 = 7 * DAY_MS;
const MAX_RESERVED_BYTES: u64 = 32 * 1024 * 1024;
const BUCKET: u64 = DAY_MS / 2;
pub const PULSE_FEE: u64 = GAS_COST_PQ_TKD;

fn zero_u32(x: &u32) -> bool {
    *x == 0
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Cbor)]
pub struct G3Schedule {
    #[cbor(key = 1)]
    pub activation_height: u64,
    #[cbor(key = 2)]
    pub mirrors: [AccountId; 3],
}
/// Global reservation and a rolling history of completed 12-hour service
/// intervals. One full interval lies inside every valid reveal window.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Cbor)]
pub struct RevealCapacity {
    #[cbor(key = 1)]
    pub slots: u32,
    #[cbor(key = 2)]
    pub bytes: u64,
    #[cbor(key = 3)]
    pub interval: u64,
    #[cbor(key = 4)]
    pub blocks: u32,
    #[cbor(key = 5)]
    pub served: u64,
    #[cbor(key = 6)]
    #[serde(default, skip_serializing_if = "zero")]
    pub older_served: u64,
    #[cbor(key = 7)]
    #[serde(default, skip_serializing_if = "zero_u32")]
    pub team_slots: u32,
}
impl RevealCapacity {
    const MIN_BLOCKS: u32 = MAX_RESERVED_REVEALS.div_ceil(MAX_REVEALS_PER_BLOCK as u32);
    pub(super) fn advance(&mut self, ms: u64) -> Result<(), String> {
        let i = ms / BUCKET;
        let jump = i.checked_sub(self.interval).ok_or("G3 time regression")?;
        if jump != 0 {
            let enough = u128::from(self.blocks >= Self::MIN_BLOCKS);
            let history = if jump > 128 {
                0
            } else {
                ((self.history() << 1) | enough) << (jump - 1)
            };
            self.served = history as u64;
            self.older_served = (history >> 64) as u64;
            self.interval = i;
            self.blocks = 0;
        }
        self.blocks = self.blocks.saturating_add(1).min(Self::MIN_BLOCKS);
        Ok(())
    }
    fn history(&self) -> u128 {
        (u128::from(self.older_served) << 64) | u128::from(self.served)
    }
    // None is expired evidence, never proof of a missed service interval.
    pub(super) fn covered(&self, open: u64) -> Option<bool> {
        let age = self.interval.checked_sub(open / BUCKET + 2)?;
        (age < 128).then(|| (self.history() >> age) & 1 != 0)
    }
    pub(super) fn book_scoped(
        &mut self,
        n: u32,
        release: bool,
        is_gov: bool,
    ) -> Result<(), String> {
        if n == 0 || (!is_gov && n > MAX_TEAM_SEALED_PROPOSAL_VOTES) {
            return Err("G3_REVEAL_CAPACITY".into());
        }
        let slots = if release {
            self.slots.checked_sub(n)
        } else {
            self.slots.checked_add(n)
        }
        .ok_or("G3 capacity overflow")?;
        let team_slots = if is_gov {
            self.team_slots
        } else if release {
            self.team_slots.checked_sub(n).ok_or("G3 capacity overflow")?
        } else {
            self.team_slots.checked_add(n).ok_or("G3 capacity overflow")?
        };
        let bytes = u64::from(slots) * MAX_REVEAL_BYTES;
        if slots > MAX_RESERVED_REVEALS
            || team_slots > MAX_RESERVED_REVEALS - PROTOCOL_RESERVED_REVEALS
            || team_slots > slots
            || bytes > MAX_RESERVED_BYTES
        {
            return Err("G3_REVEAL_CAPACITY".into());
        }
        self.slots = slots;
        self.team_slots = team_slots;
        self.bytes = bytes;
        Ok(())
    }
}
impl RecordsEconomics {
    pub fn g3_at(self, h: u64) -> Option<G3Schedule> {
        self.g3
            .filter(|g| h >= g.activation_height && self.g2_at(h).is_some())
    }
    pub(super) fn validate_g3(self, height: u64) -> Result<(), String> {
        match (self.g3, self.reveal_capacity) {
            (None, None) => Ok(()),
            (Some(g), Some(c)) => {
                let base = self.g2_at(g.activation_height).ok_or("G3 requires G2")?;
                if g.mirrors.windows(2).any(|w| w[0] >= w[1])
                    || g.mirrors.iter().any(|a| {
                        a.is_system_reserved() || base.council.contains(a) || base.reviewer == *a
                    })
                    || c.slots > MAX_RESERVED_REVEALS
                    || c.team_slots > c.slots
                    || c.team_slots > MAX_RESERVED_REVEALS - PROTOCOL_RESERVED_REVEALS
                    || c.bytes != u64::from(c.slots) * MAX_REVEAL_BYTES
                    || c.blocks > RevealCapacity::MIN_BLOCKS
                    || (height < g.activation_height && c != RevealCapacity::default())
                {
                    return Err("invalid G3 configuration or budget".into());
                }
                Ok(())
            }
            _ => Err("incomplete G3 configuration".into()),
        }
    }
}
impl ChainLedgerSnapshot {
    pub fn schedule_records_g3(
        &mut self,
        height: u64,
        mut mirrors: [AccountId; 3],
    ) -> Result<(), String> {
        if !self.unsealed_head() || self.height != 0 || height == 0 || self.genesis_unix_ms == 0 {
            return Err("G3 requires unsealed clocked genesis".into());
        }
        let mut q = self.records.ok_or("schedule G2 before G3")?;
        mirrors.sort();
        if q.g3.is_some()
            || mirrors.iter().any(|id| {
                !self
                    .accounts
                    .iter()
                    .any(|a| a.account_id == *id && a.pq_lock)
            })
        {
            return Err("G3 requires three registered PQ mirrors".into());
        }
        q.g3 = Some(G3Schedule {
            activation_height: height,
            mirrors,
        });
        q.reveal_capacity = Some(RevealCapacity::default());
        q.validate(0, self.total_gas_supply)?;
        self.records = Some(q);
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Cbor)]
pub struct SealRequest {
    #[cbor(key = 1)]
    pub master: ByteArray<32>,
    #[cbor(key = 2)]
    pub end_secs: u64,
    #[cbor(key = 3)]
    pub slots: u32,
    #[cbor(key = 4)]
    pub reveal_period_ms: u64,
}
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct SealedProposal {
    #[cbor(key = 1)]
    pub request: SealRequest,
    #[cbor(key = 2)]
    pub chain: String,
    #[cbor(key = 3)]
    pub mpk_digest: ByteArray<32>,
    #[cbor(key = 4)]
    pub mirrors: [AccountId; 3],
    #[cbor(key = 5)]
    pub delay_ms: u64,
    #[cbor(key = 6)]
    pub retain_until_ms: u64,
    #[cbor(key = 7)]
    pub pulse_paid: bool,
    #[cbor(key = 8)]
    pub committed: u32,
    #[cbor(key = 9)]
    pub opened_ms: u64,
    #[cbor(key = 10)]
    pub failure: Option<SealFailure>,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Cbor)]
pub enum SealFailure {
    ArchiveTimeout,
    Capacity,
    MirrorOutage {
        #[cbor(key = 1)]
        evidence: ByteArray<32>,
    },
}
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct MirrorTicket {
    #[cbor(key = 1)]
    pub commitment: ByteArray<32>,
    #[cbor(key = 2)]
    pub envelope_digest: ByteArray<32>,
    #[cbor(key = 3)]
    pub envelope_len: u32,
    #[cbor(key = 4)]
    pub mirrors: [AccountId; 2],
    #[cbor(key = 5)]
    pub retain_until_ms: u64,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Cbor)]
pub struct BallotOpening {
    #[cbor(key = 1)]
    pub voter: AccountId,
    #[cbor(key = 2)]
    pub role: VoteRole,
    #[cbor(key = 3)]
    pub choice: VoteChoice,
    #[cbor(key = 4)]
    pub salt: ByteArray<32>,
}
impl SealRequest {
    pub fn scope(self) -> TkdIdentityScope {
        TkdIdentityScope::TimeLockUnixSec {
            unlock_unix_secs: self.end_secs,
        }
    }
    pub fn archive_key(self) -> Hash256 {
        timelock_utc_key_scoped_state_key(&self.master, self.end_secs)
    }
    pub fn end_ms(self) -> Result<u64, String> {
        self.end_secs
            .checked_mul(1000)
            .ok_or_else(|| "invalid G3 UTC second".into())
    }
    pub fn check_deadline(
        self,
        start: u64,
        period: u64,
        native: bool,
        purpose: Purpose,
    ) -> Result<u64, String> {
        let end = self.end_ms()?;
        let duration = end.checked_sub(start).ok_or("G3 pulse before start")?;
        purpose.check_scope(&self.scope())?;
        if self.end_secs % 600 != 0
            || purpose.align_public_pulse(self.end_secs)? != self.end_secs
            || duration < if native { 1 } else { 3_600_000 }
            || duration > period
            || purpose.align_public_pulse(self.end_secs + 1)?
                <= start.checked_add(period).ok_or("G3 time overflow")? / 1000
            || !(DAY_MS..=2 * DAY_MS).contains(&self.reveal_period_ms)
            || !(1..=MAX_RESERVED_REVEALS).contains(&self.slots)
        {
            return Err("invalid G3 pulse, window or seat budget".into());
        }
        Ok(end)
    }
}
impl SealedProposal {
    pub fn archive_open(
        &self,
        r: &PublicTimelockKeyRecord,
        height: u64,
        now: u64,
    ) -> Result<Option<u64>, String> {
        let end = self.request.end_ms()?;
        if r.master_key_id != Some(self.request.master)
            || r.unlock_unix_secs != self.request.end_secs
            || r.mpk_digest != self.mpk_digest
            || r.resolved_height == 0
            || r.resolved_height > height
            || r.resolved_timestamp_unix_ms > now
            || r.resolved_timestamp_unix_ms < end
            || r.packed_sk_cbor.is_empty()
        {
            return Err("G3 archive binding mismatch".into());
        }
        Ok(
            (r.resolved_timestamp_unix_ms < end.checked_add(DAY_MS).ok_or("G3 wait overflow")?)
                .then_some(r.resolved_timestamp_unix_ms),
        )
    }
    pub fn window(&self, open: u64) -> Result<(u64, u64), String> {
        // Every permitted *first* close through the execution deadline
        // must be able to check the completed interval after opening.
        if self
            .delay_ms
            .checked_add(self.request.reveal_period_ms)
            .is_none_or(|duration| duration > 128 * BUCKET - GOV_EXECUTION_WINDOW_MS)
        {
            return Err("sealed execution window exceeds G3 capacity history".into());
        }
        let end = open
            .checked_add(self.request.reveal_period_ms)
            .ok_or("G3 reveal overflow")?;
        let unlock = end.checked_add(self.delay_ms).ok_or("G3 unlock overflow")?;
        Ok((end, unlock))
    }
    pub fn unspent(&self) -> u64 {
        if self.pulse_paid {
            0
        } else {
            PULSE_FEE
        }
    }
}
impl GovernanceProposal {
    pub fn seal(&self) -> Result<&SealedProposal, String> {
        self.sealed
            .as_deref()
            .ok_or_else(|| "transparent proposal".into())
    }
    pub fn reserves_capacity(&self) -> bool {
        self.sealed.is_some() && matches!(self.status, GOV_VOTING | GOV_REVEAL)
    }
    pub fn opening_digest(
        &self,
        ns: &NamespaceOwner,
        opening: &BallotOpening,
    ) -> Result<ByteArray<32>, String> {
        let seal = self.seal()?;
        if opening.voter.is_system_reserved()
            || *opening.salt == [0; 32]
            || opening.role == VoteRole::L2Seat
                && !matches!(opening.choice, VoteChoice::Yes | VoteChoice::No)
        {
            return Err("invalid G3 opening".into());
        }
        let key = ByteBuf::from(governance_ballot_key(self.id, opening.voter, opening.role));
        let preimage = zeroize::Zeroizing::new(encode(&(
            "RTA-GOV-BALLOT-V1",
            &seal.chain,
            ns,
            self.config_instance,
            self.config_version,
            self.reference()?,
            seal.request.master,
            seal.request.end_secs,
            key,
            opening,
        ))?);
        Ok(ByteArray::new(Sha3_256::digest(&preimage[..]).into()))
    }
    pub fn encrypt_vote(
        &self,
        ns: &NamespaceOwner,
        opening: &BallotOpening,
        mpk: &ValidatedTkdMpk,
        mirrors: [AccountId; 2],
    ) -> Result<(MirrorTicket, Vec<u8>), String> {
        let s = self.seal()?;
        if mpk.master_key_id() != *s.request.master || mpk.mpk_digest() != &*s.mpk_digest {
            return Err("G3 wrong MPK".into());
        }
        let commitment = self.opening_digest(ns, opening)?;
        let raw = zeroize::Zeroizing::new(encode(opening)?);
        if raw.len() > SEALED_PLAINTEXT_BYTES - 2 {
            return Err("G3 opening too large".into());
        }
        let mut plain = zeroize::Zeroizing::new([0u8; SEALED_PLAINTEXT_BYTES]);
        plain[..2].copy_from_slice(&(raw.len() as u16).to_be_bytes());
        plain[2..2 + raw.len()].copy_from_slice(&raw);
        let env = mpk.seal(
            &s.chain,
            s.request.scope(),
            DEFAULT_PUBLIC_TIMELOCK_IDENTITY,
            &plain[..],
            &mut crate::ring::os_seeded_rng(),
        )?;
        let bytes = encode(&env)?;
        let t = MirrorTicket {
            commitment,
            envelope_digest: ByteArray::new(Sha3_256::digest(&bytes).into()),
            envelope_len: bytes.len().try_into().map_err(|_| "G3 envelope overflow")?,
            mirrors,
            retain_until_ms: s.retain_until_ms,
        };
        t.check(s, opening.voter)?;
        Ok((t, bytes))
    }
}
impl MirrorTicket {
    pub fn locator(&self) -> String {
        format!("{}.cbor", hex::encode(*self.envelope_digest))
    }
    pub fn check(&self, s: &SealedProposal, voter: AccountId) -> Result<(), String> {
        let header = TkdEnvelope {
            format: crate::pq_tkd::ENVELOPE_FORMAT,
            suite: crate::pq_tkd::EXACT_SUITE,
            chain_id: s.chain.clone(),
            master_key_id: s.request.master,
            scope: s.request.scope(),
            identity: DEFAULT_PUBLIC_TIMELOCK_IDENTITY.into(),
            kem_packed: ByteBuf::new(),
            encrypted_payload: ByteBuf::new(),
            aead_tag: [0; 16].into(),
        };
        // Both empty bstr headers grow from one to three bytes.
        let expected =
            encode(&header)?.len() + TKD_CT_KEM_PACKED_BYTES + SEALED_PLAINTEXT_BYTES + 4;
        if self.mirrors[0] >= self.mirrors[1]
            || self
                .mirrors
                .iter()
                .any(|a| !s.mirrors.contains(a) || *a == voter)
            || self.retain_until_ms != s.retain_until_ms
            || expected > MAX_ENVELOPE_BYTES
            || self.envelope_len as usize != expected
            || *self.commitment == [0; 32]
            || *self.envelope_digest == [0; 32]
        {
            return Err("G3 invalid mirror ticket".into());
        }
        Ok(())
    }
    pub fn envelope(
        &self,
        bytes: &[u8],
        chain: &str,
        req: SealRequest,
    ) -> Result<TkdEnvelope, String> {
        if bytes.len() != self.envelope_len as usize
            || bytes.len() > MAX_ENVELOPE_BYTES
            || Sha3_256::digest(bytes).as_slice() != self.envelope_digest.as_slice()
        {
            return Err("G3 missing or mismatched envelope".into());
        }
        let e = TkdEnvelope::from_canonical_bytes(bytes)?;
        if e.chain_id != chain
            || e.master_key_id != req.master
            || e.scope != req.scope()
            || e.identity != DEFAULT_PUBLIC_TIMELOCK_IDENTITY
            || e.encrypted_payload.len() != SEALED_PLAINTEXT_BYTES
        {
            return Err("G3 envelope context mismatch".into());
        }
        Ok(e)
    }
    pub fn open(
        &self,
        ns: &NamespaceOwner,
        p: &GovernanceProposal,
        mpk: &ValidatedTkdMpk,
        record: &PublicTimelockKeyRecord,
        bytes: &[u8],
    ) -> Result<BallotOpening, String> {
        let s = p.seal()?;
        if s.archive_open(
            record,
            record.resolved_height,
            record.resolved_timestamp_unix_ms,
        )?
        .is_none()
        {
            return Err("late G3 archive".into());
        }
        let e = self.envelope(bytes, &s.chain, s.request)?;
        let packed: PackedTkdIdentityKeyV3 = governance::decode(&record.packed_sk_cbor)?;
        let key = packed.into_verified_key(mpk.raw_mpk())?;
        let plain = zeroize::Zeroizing::new(mpk.open(&s.chain, &key, e)?);
        if plain.len() != SEALED_PLAINTEXT_BYTES {
            return Err("bad G3 plaintext length".into());
        }
        let end = 2 + usize::from(u16::from_be_bytes([plain[0], plain[1]]));
        if end > plain.len() || plain[end..].iter().any(|&b| b != 0) {
            return Err("bad G3 padding".into());
        }
        let opening: BallotOpening = governance::decode(&plain[2..end])?;
        if self.commitment != p.opening_digest(ns, &opening)? {
            return Err("G3 commitment mismatch".into());
        }
        Ok(opening)
    }
}

impl GovernanceCommand {
    pub(crate) fn sealed_only(&self) -> bool {
        use GovernanceCommand::*;
        matches!(
            self,
            SubmitSealedGovernanceProposal { .. }
                | CastSealedGovernanceVote { .. }
                | RequestGovernancePulse { .. }
                | RevealGovernanceVote { .. }
                | ReportGovernanceMirrorOutage { .. }
        )
    }
}
impl RecordRequest {
    pub(crate) fn requires_g3(&self) -> bool {
        let RecordAction::GovernanceV1 { command } = &self.action else {
            return false;
        };
        command.sealed_only()
            || matches!(command.as_ref(),GovernanceCommand::InstallAppModule{config,..} if config.allow_sealed_ballots)
    }
}
/// A compact persistent admission index. Do not retain packed timelock keys
/// or copy the full application state into the credential snapshot.
#[derive(Debug, Clone, Default)]
pub(crate) struct RevealIndex {
    now: u64,
    rows: rpds::RedBlackTreeMapSync<Hash256, std::sync::Arc<AppRecordValueWire>>,
    by_proposal: rpds::RedBlackTreeMapSync<Hash256, rpds::RedBlackTreeSetSync<Hash256>>,
    archives: rpds::RedBlackTreeMapSync<Hash256, (u64, u64, ByteArray<32>)>,
}
impl RevealIndex {
    pub(crate) fn apply<'a>(
        &mut self,
        now: u64,
        apps: impl Iterator<Item = (&'a Hash256, Option<&'a AppValue>)>,
        entries: impl Iterator<Item = (&'a Hash256, Option<&'a BeaconNamespaceEntry>)>,
    ) {
        self.now = now;
        for (key, value) in apps {
            if let Some(prev) = self.rows.get(key).cloned() {
                if prev.record.module_role == Some(ModuleRole::Ballots) {
                    let prev_app = AppValue::Record((*prev).clone());
                    if let Some((p_key, _)) =
                        crate::chain_kernel::paged_cache::sealed_ballot_target_proposal(&prev_app)
                    {
                        if let Some(mut set) = self.by_proposal.get(&p_key).cloned() {
                            set.remove_mut(key);
                            if set.is_empty() {
                                self.by_proposal.remove_mut(&p_key);
                            } else {
                                self.by_proposal.insert_mut(p_key, set);
                            }
                        }
                    }
                }
            }
            let mut ballot_parent = None;
            let keep = match value {
                Some(v @ AppValue::Record(w)) => match w.record.module_role {
                    Some(ModuleRole::Proposals) => {
                        GovernanceProposal::decode(&w.record).is_ok_and(|p| p.reserves_capacity())
                    }
                    Some(ModuleRole::Ballots) => {
                        match crate::chain_kernel::paged_cache::sealed_ballot_target_proposal(v) {
                            Some((p_key, true)) => {
                                ballot_parent = Some(p_key);
                                true
                            }
                            _ => false,
                        }
                    }
                    _ => false,
                },
                _ => false,
            };
            if let Some(AppValue::Record(v)) = value.filter(|_| keep) {
                self.rows.insert_mut(*key, std::sync::Arc::new(v.clone()));
                if let Some(p_key) = ballot_parent {
                    let mut set = self
                        .by_proposal
                        .get(&p_key)
                        .cloned()
                        .unwrap_or_else(rpds::RedBlackTreeSetSync::new_sync);
                    set.insert_mut(*key);
                    self.by_proposal.insert_mut(p_key, set);
                }
            } else {
                self.rows.remove_mut(key);
            }
        }
        let tracked_props: Vec<Hash256> = self.by_proposal.keys().copied().collect();
        for p_key in tracked_props {
            let valid_prop_inst = self
                .rows
                .get(&p_key)
                .filter(|r| r.record.module_role == Some(ModuleRole::Proposals))
                .map(|r| r.instance_id);
            let Some(b_set) = self.by_proposal.get(&p_key).cloned() else {
                continue;
            };
            if let Some(p_inst) = valid_prop_inst {
                let mut next_set = b_set.clone();
                let mut changed = false;
                for bk in b_set.iter() {
                    let ok = self
                        .rows
                        .get(bk)
                        .is_some_and(|br| p_inst.checked_add(1) == Some(br.instance_id));
                    if !ok {
                        self.rows.remove_mut(bk);
                        next_set.remove_mut(bk);
                        changed = true;
                    }
                }
                if changed {
                    if next_set.is_empty() {
                        self.by_proposal.remove_mut(&p_key);
                    } else {
                        self.by_proposal.insert_mut(p_key, next_set);
                    }
                }
            } else {
                self.by_proposal.remove_mut(&p_key);
                for bk in b_set.iter() {
                    self.rows.remove_mut(bk);
                }
            }
        }
        for (k, entry) in entries {
            if let Some(BeaconNamespaceEntry::PublicTimelockKey { timelock_key: r }) = entry {
                if r.master_key_id.is_some() {
                    self.archives.insert_mut(
                        *k,
                        (
                            r.unlock_unix_secs,
                            r.resolved_timestamp_unix_ms,
                            r.mpk_digest,
                        ),
                    );
                }
            } else {
                self.archives.remove_mut(k);
            }
        }
    }
    pub(crate) fn check(&self, req: &RecordRequest, chain: &str) -> Result<(), String> {
        let RecordAction::GovernanceV1 { command } = &req.action else {
            return Ok(());
        };
        let GovernanceCommand::RevealGovernanceVote { proposal, opening } = command.as_ref() else {
            return Ok(());
        };
        if req.projection != RecordTxProjection::default() {
            return Err("G3 unexpected reveal projection".into());
        }
        let t = &req.target;
        let (props, ballots) = if t.ns_owner.is_gov() {
            if t.collection_slug != "config" {
                return Err("invalid G3 system reference".into());
            }
            ("proposals".into(), "ballots".into())
        } else {
            let name = t
                .collection_slug
                .strip_suffix("-config")
                .ok_or("missing G3 config")?;
            (
                ModuleRole::Proposals.slug(name)?,
                ModuleRole::Ballots.slug(name)?,
            )
        };
        let row = |slug: &str, key: &[u8], offset: u64| {
            let k = app_record_state_key(&t.ns_owner, slug, 0, key)?;
            self.rows
                .get(&k)
                .filter(|v| v.instance_id.checked_sub(offset) == Some(t.expected_instance_id))
                .ok_or_else(|| "G3 missing active proposal or pending ballot".to_owned())
        };
        let p = GovernanceProposal::decode(
            &row(&props, &proposal.proposal_id.to_be_bytes(), 1)?.record,
        )?;
        let s = p.seal()?;
        let (sec, open, mpk) = self
            .archives
            .get(&s.request.archive_key())
            .ok_or("G3 no finalized archive")?;
        let key = governance_ballot_key(p.id, opening.voter, opening.role);
        let ballot = GovernanceBallot::decode(&row(&ballots, &key, 2)?.record)?;
        let digest = p.opening_digest(&t.ns_owner, opening)?;
        if p.reference()? != *proposal
            || p.config_instance != t.expected_instance_id
            || p.config_version != t.expected_policy_seq
            || s.chain != chain
            || *sec != s.request.end_secs
            || *mpk != s.mpk_digest
            || *open < p.deadline_ms
            || *open >= p.deadline_ms.checked_add(DAY_MS).ok_or("time overflow")?
            || self.now < *open
            || self.now >= s.window(*open)?.0
            || !matches!(ballot,GovernanceBallot::Sealed{ticket,opening:None,..}if ticket.commitment==digest)
        {
            return Err("G3 invalid or stale reveal".into());
        }
        Ok(())
    }
}

#[cfg(test)]
mod history_tests {
    use super::*;

    #[test]
    fn records_g3_history_keeps_both_limbs_and_distinguishes_expiry() {
        for distance in [1, 63, 64, 65, 127, 128, 129] {
            let mut cap = RevealCapacity {
                interval: 1,
                blocks: RevealCapacity::MIN_BLOCKS,
                ..Default::default()
            };
            cap.advance((1 + distance) * BUCKET).unwrap();
            assert_eq!(cap.covered(0), (distance <= 128).then_some(true));
            if distance > 1 && distance <= 128 {
                assert_eq!(cap.covered(BUCKET), Some(false));
            }
        }
    }
}
