//! G1. Namespace-scoped transparent governance on authenticated Q1 rows.
//! G2 extensions require an independent schedule and explicit authority.
use super::*;
use crate::stake::{Observation, WindowId, DAY_MS, MAX_WINDOW_MS};
use sha3::{Digest, Sha3_256};

mod restore;
pub(crate) use restore::reconcile_governance;

pub const GOV_SIGNAL: u32 = 1;
pub const GOV_RECORDS: u32 = 2;
pub const GOV_POLICY: u32 = 4;
pub const GOV_SPEND: u32 = 8;
pub const MIN_TEAM_NATIVE_STAKE_DEPOSIT_GAS: u64 = 16;
pub const GOV_EXECUTION_WINDOW_MS: u64 = 7 * DAY_MS;

fn is_false_ref(b: &bool) -> bool {
    !*b
}
pub const GOV_PROPOSAL_SCHEMA: [u8; 32] = *b"RTA-GOV-PROPOSAL-V1.............";
pub const GOV_CONFIG_SCHEMA: [u8; 32] = *b"RTA-GOV-CONFIG-V1...............";
pub const GOV_BALLOT_SCHEMA: [u8; 32] = *b"RTA-GOV-BALLOT-V1...............";
pub const GOV_MEMBER_SCHEMA: [u8; 32] = *b"RTA-GOV-MEMBER-V1...............";
pub const CONFIG_KEY: &[u8] = b"active";
pub const GOV_VOTING: u8 = 1;
pub const GOV_TIMELOCK: u8 = 3;
pub const GOV_EXECUTED: u8 = 4;
pub const GOV_REJECTED: u8 = 5;
pub const GOV_CANCELLED: u8 = 6;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Cbor)]
pub enum ModuleRole {
    Config,
    Proposals,
    Ballots,
    Members,
}
impl ModuleRole {
    pub fn slug(self, name: &str) -> Result<String, String> {
        let suffix = match self {
            Self::Config => "config",
            Self::Proposals => "proposals",
            Self::Ballots => "ballots",
            Self::Members => return Err("use exact member reference".into()),
        };
        let slug = format!("{name}-{suffix}");
        push_slug(&mut vec![], name)?;
        push_slug(&mut vec![], &slug)?;
        Ok(slug)
    }
    pub(super) fn offset(self) -> u64 {
        match self {
            Self::Config => 0,
            Self::Proposals => 1,
            Self::Ballots => 2,
            Self::Members => 0,
        }
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Hash, Cbor)]
pub struct ModuleBinding {
    #[cbor(key = 1)]
    pub instance_slug: String,
    #[cbor(key = 2)]
    pub config_instance: u64,
    #[cbor(key = 3)]
    pub role: ModuleRole,
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub enum VoteWeightSource {
    NativeL1MatureStake,
    AppMemberCollection {
        #[cbor(key = 1)]
        collection: CollectionRef,
        #[cbor(key = 2)]
        weight_attr_slot: u8,
    },
    FixedAccountWeights {
        #[cbor(key = 3)]
        weights: BTreeMap<AccountId, u64>,
    },
}
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct GovernanceModuleConfig {
    #[cbor(key = 2)]
    pub weight_source: VoteWeightSource,
    #[cbor(key = 3)]
    pub permissions_mask: u32,
    #[cbor(key = 4)]
    pub allowed_target_collections: Vec<CollectionRef>,
    #[cbor(key = 5)]
    pub max_spend_per_proposal_urta: u64,
    #[cbor(key = 6)]
    pub proposer_guard: VerifyGuard,
    #[cbor(key = 7)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub security_veto_guard: Option<VerifyGuard>,
    #[cbor(key = 8)]
    pub quorum_bps: u16,
    #[cbor(key = 9)]
    pub pass_threshold_bps: u16,
    #[cbor(key = 10)]
    pub veto_threshold_bps: u16,
    #[cbor(key = 11)]
    pub voting_period_ms: u64,
    #[cbor(key = 13)]
    pub timelock_delay_ms: u64,
    #[cbor(key = 14)]
    pub min_proposal_deposit_gas: u64,
    #[cbor(key = 15)]
    pub allow_sealed_ballots: bool,
}
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct GovernanceState {
    #[cbor(key = 1)]
    pub config: GovernanceModuleConfig,
    #[cbor(key = 2)]
    pub immutable_max_permissions_mask: u32,
    #[cbor(key = 3)]
    pub immutable_targets: Vec<CollectionRef>,
    #[cbor(key = 4)]
    pub immutable_max_spend_urta: u64,
    #[cbor(key = 5)]
    pub minimum_delay_ms: u64,
    #[cbor(key = 6)]
    pub next_proposal_id: u64,
    #[cbor(key = 7)]
    pub open_proposals: u64,
    #[cbor(key = 8)]
    pub roster_locked_until_ms: u64,
    #[cbor(key = 9)]
    pub config_pending: bool,
    #[cbor(key = 10)]
    #[serde(default, skip_serializing_if = "is_false_ref")]
    pub sealed_pending: bool,
}
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub enum GovernanceAction {
    System {
        #[cbor(key = 22)]
        system_action: Box<SystemGovAction>,
    },
    SignalingOrDecryptGrant {
        #[cbor(key = 1)]
        memo_digest: ByteArray<32>,
        #[cbor(key = 2)]
        authorized_subject: AccountId,
        #[cbor(key = 3)]
        scope_or_sub_id_prefix: String,
    },
    AccountRotateCredentials {
        #[cbor(key = 18)]
        next_credentials_digest: ByteArray<32>,
        #[cbor(key = 19)]
        enable_pq_lock: bool,
        #[cbor(key = 20)]
        grant_ttl_ms: u64,
    },
    Signaling {
        #[cbor(key = 1)]
        memo_digest: ByteArray<32>,
    },
    AppPutRecord {
        #[cbor(key = 4)]
        target_collection: CollectionRef,
        #[cbor(key = 5)]
        value: RecordInput,
    },
    AppStageRecord {
        #[cbor(key = 4)]
        target_collection: CollectionRef,
        #[cbor(key = 5)]
        value: RecordInput,
    },
    AppRevokeOrDeleteRecord {
        #[cbor(key = 4)]
        target_collection: CollectionRef,
        #[cbor(key = 6)]
        record_key: ByteBuf,
        #[cbor(key = 7)]
        expected_seq_no: u64,
        #[cbor(key = 10)]
        is_physical_delete: bool,
        #[cbor(key = 11)]
        reason_code: u8,
    },
    AppUpdateGuard {
        #[cbor(key = 4)]
        target_collection: CollectionRef,
        #[cbor(key = 12)]
        policy: CollectionPolicy,
    },
    AccountTreasurySpend {
        #[cbor(key = 16)]
        recipient: AccountId,
        #[cbor(key = 17)]
        amount_urta: u64,
        #[cbor(key = 1)]
        memo_digest: ByteArray<32>,
    },
    UpdateGovernanceModuleConfig {
        #[cbor(key = 21)]
        next_config: Box<GovernanceModuleConfig>,
    },
}
impl GovernanceAction {
    pub fn digest(&self) -> Result<Hash256, String> {
        Ok(Sha3_256::digest(encode(self)?).into())
    }
    pub(crate) fn target(&self) -> Option<&CollectionRef> {
        match self {
            Self::AppPutRecord {
                target_collection, ..
            }
            | Self::AppStageRecord {
                target_collection, ..
            }
            | Self::AppRevokeOrDeleteRecord {
                target_collection, ..
            }
            | Self::AppUpdateGuard {
                target_collection, ..
            } => Some(target_collection),
            _ => None,
        }
    }
    pub(super) fn config_change(&self) -> bool {
        matches!(self, Self::UpdateGovernanceModuleConfig { .. })
    }
    fn subject(&self, proposer: AccountId) -> AccountId {
        if let Self::SignalingOrDecryptGrant {
            authorized_subject, ..
        } = self
        {
            *authorized_subject
        } else if let Self::System { system_action } = self {
            if let SystemGovAction::DisburseSystemPool { recipient, .. } = system_action.as_ref() {
                *recipient
            } else {
                proposer
            }
        } else if let Self::AccountTreasurySpend { recipient, .. } = self {
            *recipient
        } else {
            proposer
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Cbor)]
pub enum VoteChoice {
    Yes,
    No,
    Abstain,
    NoWithVeto,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Cbor)]
pub enum VoteRole {
    L2Seat,
    Member,
    Validator,
    Delegator {
        #[cbor(key = 1)]
        validator: AccountId,
    },
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Cbor)]
pub struct ProposalRef {
    #[cbor(key = 1)]
    pub proposal_id: u64,
    #[cbor(key = 2)]
    pub action_digest: ByteArray<32>,
}
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub enum GovernanceCommand {
    SubmitSealedGovernanceProposal {
        #[cbor(key = 156)]
        proposal_id: u64,
        #[cbor(key = 157)]
        action: Box<GovernanceAction>,
        #[cbor(key = 158)]
        deposit_gas: u64,
        #[cbor(key = 167)]
        reservation: SealRequest,
    },
    CastSealedGovernanceVote {
        #[cbor(key = 159)]
        proposal: ProposalRef,
        #[cbor(key = 160)]
        role: VoteRole,
        #[cbor(key = 168)]
        ticket: MirrorTicket,
    },
    RequestGovernancePulse {
        #[cbor(key = 159)]
        proposal: ProposalRef,
        #[cbor(key = 167)]
        reservation: SealRequest,
    },
    RevealGovernanceVote {
        #[cbor(key = 159)]
        proposal: ProposalRef,
        #[cbor(key = 169)]
        opening: BallotOpening,
    },
    ReportGovernanceMirrorOutage {
        #[cbor(key = 159)]
        proposal: ProposalRef,
        #[cbor(key = 170)]
        evidence: ByteArray<32>,
    },
    SubmitTrackAComplianceReview {
        #[cbor(key = 159)]
        proposal: ProposalRef,
        #[cbor(key = 163)]
        endorsed: bool,
    },
    CompleteGovCredentialRotation {
        #[cbor(key = 159)]
        proposal: ProposalRef,
        #[cbor(key = 164)]
        credentials: Vec<crate::chain_kernel::PasskeyCredential>,
    },
    CompleteDacmeRosterUpdate {
        #[cbor(key = 159)]
        proposal: ProposalRef,
        #[cbor(key = 165)]
        roster_pks: DacmeRoster,
    },
    EmergencyRestriction {
        #[cbor(key = 166)]
        restriction: SecurityAction,
    },
    CreateMemberCollection {
        #[cbor(key = 150)]
        weight_attr_slot: u8,
        #[cbor(key = 151)]
        vault_bond_gas: u64,
    },
    InstallAppModule {
        #[cbor(key = 152)]
        config: Box<GovernanceModuleConfig>,
        #[cbor(key = 151)]
        vault_bond_gas: u64,
    },
    SetGovernanceMember {
        #[cbor(key = 153)]
        member: AccountId,
        #[cbor(key = 154)]
        weight: Option<u64>,
        #[cbor(key = 155)]
        expected_seq_no: u64,
    },
    SubmitGovernanceProposal {
        #[cbor(key = 156)]
        proposal_id: u64,
        #[cbor(key = 157)]
        action: Box<GovernanceAction>,
        #[cbor(key = 158)]
        deposit_gas: u64,
    },
    CastGovernanceVote {
        #[cbor(key = 159)]
        proposal: ProposalRef,
        #[cbor(key = 160)]
        role: VoteRole,
        #[cbor(key = 161)]
        choice: VoteChoice,
    },
    ExecuteGovernanceProposal {
        #[cbor(key = 159)]
        proposal: ProposalRef,
    },
    VetoOrCancelGovernanceProposal {
        #[cbor(key = 159)]
        proposal: ProposalRef,
    },
    PruneGovernanceProposal {
        #[cbor(key = 156)]
        proposal_id: u64,
        #[cbor(key = 162)]
        ballot_keys: Vec<ByteBuf>,
    },
    UninstallAppModule,
}
impl GovernanceCommand {
    pub fn gas(&self) -> u64 {
        match self {
            Self::SubmitSealedGovernanceProposal { .. } => 10,
            Self::CastSealedGovernanceVote { .. } => 1,
            Self::RequestGovernancePulse { .. } => PULSE_FEE,
            Self::RevealGovernanceVote { .. } | Self::ReportGovernanceMirrorOutage { .. } => 0,
            Self::SubmitTrackAComplianceReview { .. } => 1,
            Self::CompleteGovCredentialRotation { .. } | Self::CompleteDacmeRosterUpdate { .. } => {
                2
            }
            Self::EmergencyRestriction { .. } => 0,
            Self::CreateMemberCollection { .. } | Self::ExecuteGovernanceProposal { .. } => 5,
            Self::InstallAppModule { .. } | Self::SubmitGovernanceProposal { .. } => 10,
            Self::CastGovernanceVote { .. } | Self::SetGovernanceMember { .. } => 1,
            Self::VetoOrCancelGovernanceProposal { .. }
            | Self::PruneGovernanceProposal { .. }
            | Self::UninstallAppModule => 0,
        }
    }
    pub(super) fn creates(&self) -> bool {
        matches!(
            self,
            Self::CreateMemberCollection { .. } | Self::InstallAppModule { .. }
        )
    }
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Cbor)]
pub struct GovernanceTallyState {
    #[cbor(key = 1)]
    pub yes: u64,
    #[cbor(key = 2)]
    pub no: u64,
    #[cbor(key = 3)]
    pub abstain: u64,
    #[cbor(key = 4)]
    pub veto: u64,
    #[cbor(key = 9)]
    pub quorum_denominator: u64,
    #[cbor(key = 10)]
    pub snapshot_gov_day: u32,
}
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct GovernanceProposal {
    #[cbor(key = 1)]
    pub id: u64,
    #[cbor(key = 2)]
    pub config_instance: u64,
    #[cbor(key = 3)]
    pub config_version: u64,
    #[cbor(key = 4)]
    pub proposer: AccountId,
    #[cbor(key = 5)]
    pub action: GovernanceAction,
    #[cbor(key = 6)]
    pub created_height: u64,
    #[cbor(key = 7)]
    pub created_tx_idx: u32,
    #[cbor(key = 8)]
    pub start_ms: u64,
    #[cbor(key = 9)]
    pub deadline_ms: u64,
    #[cbor(key = 10)]
    pub executable_after_unix_ms: u64,
    #[cbor(key = 11)]
    pub expires_ms: u64,
    #[cbor(key = 12)]
    pub deposit_gas: u64,
    #[cbor(key = 13)]
    pub status: u8,
    #[cbor(key = 14)]
    pub tally: GovernanceTallyState,
    #[cbor(key = 15)]
    pub ballot_rows: u64,
    #[cbor(key = 16)]
    pub burned: bool,
    #[cbor(key = 17)]
    pub native: bool,
    #[cbor(key = 18)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub control: Option<ProposalControl>,
    #[cbor(key = 19)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sealed: Option<Box<SealedProposal>>,
    /// A standing grant outlives config versions and ballot retention.
    #[cbor(key = 20)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant_veto: Option<VerifyGuard>,
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Cbor)]
pub struct ValidatorProposalSlot {
    #[cbor(key = 1)]
    pub choice: Option<VoteChoice>,
    #[cbor(key = 2)]
    pub overridden_delegated_urta: u64,
    #[cbor(key = 3)]
    pub raw_unoverridden_urta: u64,
    #[cbor(key = 4)]
    pub effective_counted_urta: u64,
}
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub enum GovernanceBallot {
    Sealed {
        #[cbor(key = 1)]
        voter: AccountId,
        #[cbor(key = 2)]
        role: VoteRole,
        #[cbor(key = 4)]
        weight: u64,
        #[cbor(key = 7)]
        ticket: MirrorTicket,
        #[cbor(key = 8)]
        opening: Option<BallotOpening>,
    },
    Vote {
        #[cbor(key = 1)]
        voter: AccountId,
        #[cbor(key = 2)]
        role: VoteRole,
        #[cbor(key = 3)]
        choice: VoteChoice,
        #[cbor(key = 4)]
        weight: u64,
    },
    Proxy {
        #[cbor(key = 5)]
        validator: AccountId,
        #[cbor(key = 6)]
        slot: ValidatorProposalSlot,
    },
}

fn sum(a: u64, b: u64) -> Result<u64, String> {
    a.checked_add(b)
        .ok_or_else(|| "governance weight overflow".into())
}
pub(super) fn decode<T: serde::de::DeserializeOwned + serde::Serialize>(
    body: &[u8],
) -> Result<T, String> {
    let value: T = cbor2::from_slice(body).map_err(|e| e.to_string())?;
    if encode(&value)? != body {
        return Err("noncanonical governance body".into());
    }
    Ok(value)
}
impl GovernanceState {
    pub fn decode(row: &AppStateRecord) -> Result<Self, String> {
        if row.module_role != Some(ModuleRole::Config) || *row.schema_id != GOV_CONFIG_SCHEMA {
            return Err("not a governance config".into());
        }
        decode(&row.body)
    }
    pub(super) fn initial(config: GovernanceModuleConfig) -> Self {
        Self {
            immutable_max_permissions_mask: config.permissions_mask,
            immutable_targets: config.allowed_target_collections.clone(),
            immutable_max_spend_urta: config.max_spend_per_proposal_urta,
            minimum_delay_ms: config.timelock_delay_ms,
            config,
            next_proposal_id: 1,
            open_proposals: 0,
            roster_locked_until_ms: 0,
            config_pending: false,
            sealed_pending: false,
        }
    }
    pub(super) fn validate(
        &self,
        owner: &NamespaceOwner,
        c: &GovernanceModuleConfig,
    ) -> Result<(), String> {
        owner.account()?;
        let native_stake = matches!(c.weight_source, VoteWeightSource::NativeL1MatureStake);
        let periods = if native_stake {
            1..=MAX_WINDOW_MS
        } else {
            3_600_000..=30 * DAY_MS
        };
        let min_deposit = if native_stake {
            MIN_TEAM_NATIVE_STAKE_DEPOSIT_GAS
        } else {
            1
        };
        if self.immutable_max_permissions_mask
            & !(GOV_SIGNAL | GOV_RECORDS | GOV_POLICY | GOV_SPEND | GOV_ROTATE)
            != 0
            || c.permissions_mask & !self.immutable_max_permissions_mask != 0
            || c.max_spend_per_proposal_urta > self.immutable_max_spend_urta
            || c.timelock_delay_ms < self.minimum_delay_ms
            || (c.permissions_mask & GOV_SPEND != 0
                && (c.timelock_delay_ms < 2 * DAY_MS || c.max_spend_per_proposal_urta == 0))
            || !periods.contains(&c.voting_period_ms)
            || (c.permissions_mask & GOV_ROTATE != 0 && c.timelock_delay_ms < 3 * DAY_MS)
            || (c.allow_sealed_ballots && c.voting_period_ms < 600_000)
            || !(min_deposit..=crate::chain_kernel::MAX_BLOCK_GAS - 5)
                .contains(&c.min_proposal_deposit_gas)
            || [c.quorum_bps, c.pass_threshold_bps, c.veto_threshold_bps]
                .iter()
                .any(|n| !(1..=10_000).contains(n))
            || self.next_proposal_id == 0
        {
            return Err("invalid G1 permissions, delay, threshold or deposit".into());
        }
        for list in [&self.immutable_targets, &c.allowed_target_collections] {
            let mut ids = BTreeSet::new();
            if list.len() > 16 {
                return Err("too many governance targets".into());
            }
            for r in list {
                if &r.ns_owner != owner
                    || r.expected_instance_id == 0
                    || r.expected_policy_seq == 0
                    || !ids.insert(r.key()?)
                    || !self.immutable_targets.iter().any(|orig| {
                        orig.ns_owner == r.ns_owner
                            && orig.collection_slug == r.collection_slug
                            && orig.expected_instance_id == r.expected_instance_id
                    })
                {
                    return Err("governance target outside installation".into());
                }
            }
        }
        match (&self.config.weight_source, &c.weight_source) {
            (
                VoteWeightSource::FixedAccountWeights { .. },
                VoteWeightSource::FixedAccountWeights { weights },
            ) => {
                if !(1..=64).contains(&weights.len())
                    || weights
                        .iter()
                        .any(|(id, n)| id.is_system_reserved() || *n == 0)
                {
                    return Err("invalid fixed voters".into());
                }
                weights.values().copied().try_fold(0, sum)?;
            }
            (a, b) if a != b => return Err("cannot replace the installed electorate".into()),
            (
                _,
                VoteWeightSource::AppMemberCollection {
                    collection,
                    weight_attr_slot,
                },
            ) => {
                if &collection.ns_owner != owner
                    || *weight_attr_slot >= 8
                    || collection.expected_instance_id == 0
                    || collection.expected_policy_seq == 0
                {
                    return Err("invalid member source".into());
                }
                collection.key()?;
            }
            _ => {}
        }
        c.proposer_guard.validate(GuardRole::Write)?;
        if let Some(g) = &c.security_veto_guard {
            g.validate(GuardRole::Veto)?;
        }
        Ok(())
    }
    pub(super) fn permits(
        &self,
        owner: &NamespaceOwner,
        action: &GovernanceAction,
    ) -> Result<(), String> {
        use GovernanceAction::*;
        let c = &self.config;
        let required = match action {
            System { .. } => return Err("team cannot submit protocol actions".into()),
            AccountRotateCredentials {
                next_credentials_digest,
                grant_ttl_ms,
                ..
            } => {
                if c.timelock_delay_ms < 3 * DAY_MS
                    || !(DAY_MS..=7 * DAY_MS).contains(grant_ttl_ms)
                    || **next_credentials_digest == [0; 32]
                {
                    return Err("invalid credential grant".into());
                }
                GOV_ROTATE
            }
            SignalingOrDecryptGrant {
                authorized_subject,
                scope_or_sub_id_prefix: prefix,
                ..
            } => {
                if authorized_subject.is_system_reserved()
                    || prefix.is_empty()
                    || prefix.len() > 64
                    || !prefix
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
                {
                    return Err("invalid scoped subject".into());
                }
                GOV_SIGNAL
            }
            Signaling { .. } => GOV_SIGNAL,
            AppPutRecord { .. } | AppStageRecord { .. } | AppRevokeOrDeleteRecord { .. } => {
                GOV_RECORDS
            }
            AppUpdateGuard { .. } => GOV_POLICY,
            AccountTreasurySpend {
                recipient,
                amount_urta,
                ..
            } => {
                if recipient.is_system_reserved()
                    || *recipient == owner.account()?
                    || *amount_urta == 0
                    || *amount_urta > c.max_spend_per_proposal_urta
                    || c.timelock_delay_ms < 2 * DAY_MS
                {
                    return Err("invalid G1 treasury payment".into());
                }
                GOV_SPEND
            }
            UpdateGovernanceModuleConfig { next_config } => {
                return self.validate(owner, next_config)
            }
        };
        if c.permissions_mask & required == 0
            || action
                .target()
                .is_some_and(|r| !c.allowed_target_collections.contains(r))
        {
            return Err("G1 action outside grant".into());
        }
        Ok(())
    }
}
impl GovernanceTallyState {
    pub fn turnout(&self) -> Result<u64, String> {
        sum(sum(self.yes, self.no)?, sum(self.abstain, self.veto)?)
    }
    fn bucket(&mut self, c: VoteChoice) -> &mut u64 {
        match c {
            VoteChoice::Yes => &mut self.yes,
            VoteChoice::No => &mut self.no,
            VoteChoice::Abstain => &mut self.abstain,
            VoteChoice::NoWithVeto => &mut self.veto,
        }
    }
    pub(super) fn credit(&mut self, choice: VoteChoice, n: u64) -> Result<(), String> {
        let b = self.bucket(choice);
        *b = sum(*b, n)?;
        if self.turnout()? > self.quorum_denominator {
            return Err("governance turnout exceeds snapshot".into());
        }
        Ok(())
    }
    /// Both operands are bounded by u64, so converting before the cross
    /// multiplication also covers a full u64 denominator without rounding.
    pub fn outcome(&self, c: &GovernanceModuleConfig) -> Result<(bool, bool), String> {
        let all = self.turnout()?;
        let decisive = all.checked_sub(self.abstain).ok_or("invalid tally")?;
        if all > self.quorum_denominator {
            return Err("invalid turnout".into());
        }
        if decisive == 0 || self.quorum_denominator == 0 {
            return Ok((false, false));
        }
        let reaches =
            |n: u64, d: u64, bps: u16| u128::from(n) * 10_000 >= u128::from(d) * u128::from(bps);
        let has_quorum = reaches(all, self.quorum_denominator, c.quorum_bps);
        let burn = has_quorum && reaches(self.veto, decisive, c.veto_threshold_bps);
        Ok((
            !burn && has_quorum && reaches(self.yes, decisive, c.pass_threshold_bps),
            burn,
        ))
    }
    pub fn proxy_cap(&self) -> u64 {
        ((self.quorum_denominator as u128
            * crate::chain_kernel::OPERATOR_REWARD_CAP_BPS as u128)
            / 10_000) as u64
    }
}
impl ValidatorProposalSlot {
    pub(super) fn vote(
        &mut self,
        t: &mut GovernanceTallyState,
        c: VoteChoice,
        own: u64,
        inbound: u64,
    ) -> Result<u64, String> {
        if self.choice.is_some() || sum(own, inbound)? == 0 {
            return Err("duplicate or ineligible proxy".into());
        }
        let raw = sum(own, inbound)?
            .checked_sub(self.overridden_delegated_urta)
            .ok_or("bad proxy override")?;
        self.choice = Some(c);
        self.raw_unoverridden_urta = raw;
        self.effective_counted_urta = raw.min(t.proxy_cap());
        t.credit(c, self.effective_counted_urta)?;
        Ok(sum(own, inbound)?)
    }
    pub(super) fn take_edge(
        &mut self,
        t: &mut GovernanceTallyState,
        c: VoteChoice,
        w: u64,
    ) -> Result<(), String> {
        if w == 0 {
            return Err("no mature historical delegation".into());
        }
        self.overridden_delegated_urta = sum(self.overridden_delegated_urta, w)?;
        if let Some(prior) = self.choice {
            let raw = self
                .raw_unoverridden_urta
                .checked_sub(w)
                .ok_or("proxy override exceeds weight")?;
            let effective = raw.min(t.proxy_cap());
            let delta = self
                .effective_counted_urta
                .checked_sub(effective)
                .ok_or("invalid proxy reduction")?;
            let b = t.bucket(prior);
            *b = b.checked_sub(delta).ok_or("proxy tally underflow")?;
            self.raw_unoverridden_urta = raw;
            self.effective_counted_urta = effective;
        }
        t.credit(c, w)
    }
}
impl GovernanceProposal {
    pub fn decode(row: &AppStateRecord) -> Result<Self, String> {
        if row.module_role != Some(ModuleRole::Proposals) || *row.schema_id != GOV_PROPOSAL_SCHEMA {
            return Err("not a governance proposal".into());
        }
        let p: Self = decode(&row.body)?;
        if row.attrs != p.attrs()? {
            return Err("inconsistent proposal attributes".into());
        }
        Ok(p)
    }
    pub fn reference(&self) -> Result<ProposalRef, String> {
        Ok(ProposalRef {
            proposal_id: self.id,
            action_digest: self.action.digest()?.into(),
        })
    }
    pub fn live_grant(&self) -> bool {
        self.status == GOV_EXECUTED
            && matches!(
                self.action,
                GovernanceAction::SignalingOrDecryptGrant { .. }
            )
    }
    pub fn terminal(&self) -> bool {
        matches!(self.status, GOV_EXECUTED | GOV_REJECTED | GOV_CANCELLED)
    }
    pub fn observation(&self) -> Result<Observation, String> {
        Ok(Observation {
            id: WindowId {
                instance: self.config_instance,
                proposal: self.id,
            },
            created_height: self.created_height,
            created_tx_idx: self.created_tx_idx,
            period_ms: self
                .deadline_ms
                .checked_sub(self.start_ms)
                .ok_or("invalid voting period")?,
        })
    }
    pub(super) fn attrs(&self) -> Result<Vec<ScalarAttr>, String> {
        use ScalarAttr::*;
        Ok(vec![
            Uint64 {
                val: self.status.into(),
            },
            Bytes32 {
                digest: self.action.digest()?.into(),
            },
            Account {
                id: self.action.subject(self.proposer),
            },
            ShortAscii {
                text: match &self.action {
                    GovernanceAction::SignalingOrDecryptGrant {
                        scope_or_sub_id_prefix,
                        ..
                    } => scope_or_sub_id_prefix.clone(),
                    _ => String::new(),
                },
            },
            Uint64 {
                val: self.executable_after_unix_ms,
            },
        ])
    }
}
/// Proposal, chamber (1), role, voter, historical validator. The APPR key
/// already binds the namespace, and the ballot row binds the module generation.
pub fn governance_ballot_key(id: u64, voter: AccountId, role: VoteRole) -> Vec<u8> {
    let (tag, v) = match role {
        VoteRole::L2Seat => (5, voter),
        VoteRole::Member => (1, voter),
        VoteRole::Validator => (2, voter),
        VoteRole::Delegator { validator } => (3, validator),
    };
    ballot_key(id, tag, voter, v)
}
pub fn governance_proxy_key(id: u64, v: AccountId) -> Vec<u8> {
    ballot_key(id, 4, v, v)
}
fn ballot_key(id: u64, tag: u8, voter: AccountId, validator: AccountId) -> Vec<u8> {
    let mut k = id.to_be_bytes().to_vec();
    k.extend([if tag == 5 { 2 } else { 1 }, tag]);
    k.extend(voter.as_bytes());
    k.extend(validator.as_bytes());
    k
}
impl GovernanceBallot {
    pub fn decode(row: &AppStateRecord) -> Result<Self, String> {
        if row.module_role != Some(ModuleRole::Ballots) || *row.schema_id != GOV_BALLOT_SCHEMA {
            return Err("not a governance ballot".into());
        }
        decode(&row.body)
    }
    pub fn key(&self, id: u64) -> Vec<u8> {
        match self {
            Self::Sealed { voter, role, .. } | Self::Vote { voter, role, .. } => {
                governance_ballot_key(id, *voter, *role)
            }
            Self::Proxy { validator, .. } => governance_proxy_key(id, *validator),
        }
    }
}

/// Reserve all future CBOR width changes at the original funding point.
/// Run the same projection when checking authenticated rows after restart.
pub(super) fn reserve(r: &mut AppStateRecord) -> Result<(), String> {
    let Some(role) = r.module_role else {
        return Ok(());
    };
    r.seq_no = u64::MAX;
    r.updated_at_height = u64::MAX;
    r.updated_at_tx_idx = u32::MAX;
    r.updated_at_unix_ms = u64::MAX;
    let bytes = match role {
        ModuleRole::Config => {
            let mut s = GovernanceState::decode(r)?;
            s.next_proposal_id = u64::MAX;
            s.open_proposals = u64::MAX;
            s.roster_locked_until_ms = u64::MAX;
            s.sealed_pending = true;
            encode(&s)?
        }
        ModuleRole::Proposals => {
            let mut p = GovernanceProposal::decode(r)?;
            if let Some(c) = p.control.as_mut() {
                c.handover_until = u64::MAX;
                c.revision = u64::MAX;
                c.review = ComplianceReview::Endorsed;
                c.yes = u32::MAX;
                c.no = u32::MAX;
            }
            if let Some(seal) = p.sealed.as_mut() {
                seal.opened_ms = u64::MAX;
                seal.committed = u32::MAX;
                seal.failure = Some(SealFailure::MirrorOutage {
                    evidence: [1; 32].into(),
                });
                p.executable_after_unix_ms = u64::MAX;
                p.expires_ms = u64::MAX;
                r.attrs = p.attrs()?;
            }
            p.ballot_rows = u64::MAX;
            p.tally.yes = u64::MAX;
            p.tally.no = u64::MAX;
            p.tally.abstain = u64::MAX;
            p.tally.veto = u64::MAX;
            encode(&p)?
        }
        ModuleRole::Ballots => {
            let mut b = GovernanceBallot::decode(r)?;
            if let GovernanceBallot::Sealed {
                voter,
                role,
                opening,
                ..
            } = &mut b
            {
                *opening = Some(BallotOpening {
                    voter: *voter,
                    role: *role,
                    choice: VoteChoice::NoWithVeto,
                    salt: [1; 32].into(),
                });
            }
            if let GovernanceBallot::Proxy { slot, .. } = &mut b {
                slot.choice = Some(VoteChoice::NoWithVeto);
                slot.overridden_delegated_urta = u64::MAX;
                slot.raw_unoverridden_urta = u64::MAX;
                slot.effective_counted_urta = u64::MAX;
            }
            encode(&b)?
        }
        ModuleRole::Members => return Err("unexpected module record kind".into()),
    };
    r.body = bytes.into();
    Ok(())
}

pub(super) fn validate_binding(s: &AppCollectionSpec) -> Result<(), String> {
    if let Some(slot) = s.bound_weight_slot {
        if slot >= 8
            || s.mutation_mode != MutationMode::MonotonicSeq
            || s.bond_mode != BondAccountingMode::CollectionVault
            || s.module
                .as_ref()
                .is_some_and(|m| m.role != ModuleRole::Members)
            || (s.module.is_none() && (s.total_active_weight != 0 || s.active_record_count != 0))
        {
            return Err("invalid permanent member table".into());
        }
    } else if s.total_active_weight != 0 {
        return Err("unexpected member weight".into());
    }
    let Some(m) = &s.module else { return Ok(()) };
    let owner = if s.ns_owner.is_gov() {
        s.vault_sponsor
    } else {
        s.ns_owner.account()?
    };
    let expected = match m.role {
        ModuleRole::Config | ModuleRole::Members => MutationMode::MonotonicSeq,
        ModuleRole::Proposals => MutationMode::MonotonicSeq,
        ModuleRole::Ballots => MutationMode::ImmutableOnce,
    };
    if m.config_instance == 0
        || s.fixed_template_id.is_some()
        || s.vault_sponsor != owner
        || s.mutation_mode != expected
        || s.write_guard != VerifyGuard::owner(owner)
        || s.veto_guard.is_some()
        || s.revoke_or_delete_guard.is_some()
        || s.tkd_read_guard.is_some()
        || (s.bond_mode == BondAccountingMode::RecordCreatorPayer)
            != (m.role == ModuleRole::Proposals)
        || (s.bound_weight_slot.is_some()) != (m.role == ModuleRole::Members)
        || (m.role != ModuleRole::Members
            && (s.collection_slug != m.slug(&s.ns_owner)?
                || s.instance_id != sum(m.config_instance, m.role.offset())?))
        || (m.role != ModuleRole::Config && s.policy_seq != 1)
        || usize::from(s.max_record_bytes) != MAX_APP_RECORD_WIRE_BYTES
    {
        return Err("inconsistent GovernanceV1 binding".into());
    }
    Ok(())
}
pub(super) fn member_weight(s: &AppCollectionSpec, r: &AppRecordValueWire) -> Result<u64, String> {
    let slot = usize::from(s.bound_weight_slot.ok_or("missing weight slot")?);
    let id = AccountId::from_u128(u128::from_be_bytes(
        r.record_key
            .as_ref()
            .try_into()
            .map_err(|_| "invalid member id")?,
    ));
    if id.is_system_reserved()
        || r.record.expires_at_unix_ms != 0
        || r.record.status != RecordLifecycleStatus::Active
        || *r.record.schema_id != GOV_MEMBER_SCHEMA
        || !r.record.body.is_empty()
        || r.record.attrs.len() != slot + 1
        || r.record.attrs[..slot]
            .iter()
            .any(|a| *a != (ScalarAttr::Uint64 { val: 0 }))
    {
        return Err("invalid permanent member".into());
    }
    match r.record.attrs[slot] {
        ScalarAttr::Uint64 { val } if val > 0 => Ok(val),
        _ => Err("invalid member weight".into()),
    }
}

impl GovernanceCommand {
    pub(super) fn access(
        &self,
        target: &CollectionRef,
        sender: AccountId,
        writes: &mut BTreeSet<Hash256>,
    ) -> Result<(), String> {
        if matches!(self, Self::CreateMemberCollection { .. }) {
            return Ok(());
        }
        let name = if target.ns_owner.is_gov() {
            if target.collection_slug != "config" || self.creates() {
                return Err("invalid system target".into());
            }
            "core"
        } else {
            target
                .collection_slug
                .strip_suffix("-config")
                .ok_or("expected module config reference")?
        };
        let mut role = |r: ModuleRole| -> Result<CollectionRef, String> {
            let col = CollectionRef {
                ns_owner: target.ns_owner.clone(),
                collection_slug: if target.ns_owner.is_gov() {
                    G2_TABLES[r.offset() as usize].to_owned()
                } else {
                    r.slug(name)?
                },
                expected_instance_id: sum(target.expected_instance_id, r.offset())?,
                expected_policy_seq: 1,
            };
            writes.insert(col.key()?);
            Ok(col)
        };
        let proposals = role(ModuleRole::Proposals)?;
        let ballots = role(ModuleRole::Ballots)?;
        writes.insert(target.record_key(FORMAL_SLOT, CONFIG_KEY)?);
        let id = match self {
            Self::InstallAppModule { config, .. } => {
                if let VoteWeightSource::AppMemberCollection { collection, .. } =
                    &config.weight_source
                {
                    writes.insert(collection.key()?);
                }
                return Ok(());
            }
            Self::SubmitSealedGovernanceProposal {
                proposal_id,
                action,
                ..
            }
            | Self::SubmitGovernanceProposal {
                proposal_id,
                action,
                ..
            } => {
                if let Some(t) = action.target() {
                    writes.insert(t.key()?);
                }
                *proposal_id
            }
            Self::CastSealedGovernanceVote { proposal, role, .. }
            | Self::CastGovernanceVote { proposal, role, .. } => {
                let id = proposal.proposal_id;
                writes.insert(
                    ballots.record_key(FORMAL_SLOT, &governance_ballot_key(id, sender, *role))?,
                );
                let validator = match role {
                    VoteRole::Validator => Some(sender),
                    VoteRole::Delegator { validator } => Some(*validator),
                    _ => None,
                };
                if let Some(v) = validator {
                    writes.insert(ballots.record_key(FORMAL_SLOT, &governance_proxy_key(id, v))?);
                }
                id
            }
            Self::RevealGovernanceVote { proposal, opening } => {
                writes.insert(ballots.record_key(
                    0,
                    &governance_ballot_key(proposal.proposal_id, opening.voter, opening.role),
                )?);
                proposal.proposal_id
            }
            Self::RequestGovernancePulse { proposal, .. }
            | Self::ReportGovernanceMirrorOutage { proposal, .. }
            | Self::SubmitTrackAComplianceReview { proposal, .. }
            | Self::CompleteDacmeRosterUpdate { proposal, .. }
            | Self::CompleteGovCredentialRotation { proposal, .. }
            | Self::ExecuteGovernanceProposal { proposal }
            | Self::VetoOrCancelGovernanceProposal { proposal } => proposal.proposal_id,
            Self::PruneGovernanceProposal {
                proposal_id,
                ballot_keys,
            } => {
                if ballot_keys.len() > 16 {
                    return Err("governance prune limit".into());
                }
                for k in ballot_keys {
                    if k.len() != 42
                        || !k.starts_with(&proposal_id.to_be_bytes())
                        || !writes.insert(ballots.record_key(FORMAL_SLOT, k)?)
                    {
                        return Err("invalid cleanup key".into());
                    }
                }
                *proposal_id
            }
            _ => return Ok(()),
        };
        if id == 0 {
            return Err("invalid proposal id".into());
        }
        writes.insert(proposals.record_key(FORMAL_SLOT, &id.to_be_bytes())?);
        Ok(())
    }
}
