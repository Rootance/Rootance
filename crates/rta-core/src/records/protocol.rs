//! G2 control plane. Decisions are authenticated Q1 records. Only bounded
//! fields needed on the hot path are mirrored in the global commitment.
use super::*;
use crate::{
    chain_kernel::PasskeyCredential, committee::ThresholdKeySlot as Slot, ring::PK_BYTES,
    stake::DAY_MS,
};
use serde::Serialize;
use sha3::{Digest, Sha3_256};

mod genesis;
mod mandate;
pub use mandate::*;

pub const GOV_ROTATE: u32 = 16;
pub const BULLETINS: &str = "bulletins";
pub const MANDATES: &str = "committee-mandates";
pub const UPGRADE: &str = "upgrade-plan";
pub const COUNCIL: &str = "security-council";
pub const G2_TABLES: [&str; 6] = ["config", "proposals", "ballots", MANDATES, UPGRADE, COUNCIL];
pub const EXACT_TEAM_DEPOSIT: &str = "exact-team-deposit";
pub const UPGRADE_BLOCKS: u64 = 302_400;
pub const UPGRADE_REQUIRED: &str = "G2_UPGRADE_REQUIRED";
pub const GOV_SYSTEM_SCHEMA: [u8; 32] = *b"RTA-GOV-SYSTEM-V1...............";
pub type DacmeMap = BTreeMap<u32, [u8; PK_BYTES]>;
pub type DacmeRoster = BTreeMap<u32, ByteArray<PK_BYTES>>;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Cbor)]
pub struct G2Schedule {
    #[cbor(key = 1)]
    pub activation_height: u64,
    #[cbor(key = 2)]
    pub first_instance: u64,
    #[cbor(key = 3)]
    pub sponsor: AccountId,
    #[cbor(key = 4)]
    pub reviewer: AccountId,
    #[cbor(key = 5)]
    pub council: [AccountId; 5],
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Cbor)]
pub struct UpgradeBoundary {
    #[cbor(key = 1)]
    pub id: u64,
    #[cbor(key = 2)]
    pub version: u32,
    #[cbor(key = 3)]
    pub height: u64,
    #[cbor(key = 4)]
    pub timestamp_ms: u64,
    #[cbor(key = 5)]
    pub halt: bool,
    #[cbor(key = 6)]
    pub digest: ByteArray<32>,
    #[cbor(key = 7)]
    pub exact_team_deposit: bool,
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Cbor)]
pub struct ProtocolRuntime {
    #[cbor(key = 1)]
    pub paused: bool,
    #[cbor(key = 2)]
    pub storage_bytes_per_gas: u16,
    #[cbor(key = 3)]
    pub dacme_digest: Option<ByteArray<32>>,
    #[cbor(key = 4)]
    pub pending: Option<UpgradeBoundary>,
    #[cbor(key = 5)]
    pub active: Option<UpgradeBoundary>,
    #[cbor(key = 6)]
    pub last_upgrade_id: u64,
    #[cbor(key = 7)]
    pub revision: u64,
    #[cbor(key = 8)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub portal_federated_origins: Option<PortalFederatedOrigins>,
    #[cbor(key = 9)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub treasury_pool_bps: Option<u16>,
    #[cbor(key = 10)]
    #[serde(default, skip_serializing_if = "zero")]
    pub min_l2_signer_bond_urta: u64,
    #[cbor(key = 11)]
    #[serde(default, skip_serializing_if = "zero")]
    pub max_l2_unit_reward_per_slot_urta: u64,
    #[cbor(key = 12)]
    #[serde(default, skip_serializing_if = "zero")]
    pub min_l1_validator_bond_urta: u64,
}
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct ProtocolUpgradeSpec {
    #[cbor(key = 1)]
    pub upgrade_id: u64,
    #[cbor(key = 2)]
    pub target_protocol_version: u32,
    #[cbor(key = 3)]
    pub activation_height: u64,
    #[cbor(key = 4)]
    pub mode: u8,
    #[cbor(key = 5)]
    pub min_validator_semver: String,
    #[cbor(key = 6)]
    pub min_signer_semver: String,
    #[cbor(key = 7)]
    pub binary_sha3_256: BTreeMap<String, ByteArray<32>>,
    #[cbor(key = 8)]
    pub source_commit_sha: String,
    #[cbor(key = 9)]
    pub audit_report_sha3_256: ByteArray<32>,
    #[cbor(key = 10)]
    pub feature_flags: Vec<String>,
    #[cbor(key = 11)]
    pub min_activation_unix_ms: u64,
}
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct UpgradePlan {
    #[cbor(key = 1)]
    pub spec: ProtocolUpgradeSpec,
    #[cbor(key = 2)]
    pub proposal_id: u64,
    #[cbor(key = 3)]
    pub executed_height: u64,
    #[cbor(key = 4)]
    pub executed_ms: u64,
    #[cbor(key = 5)]
    pub hotfix: bool,
    #[cbor(key = 6)]
    pub cancelled: bool,
}
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub enum SystemGovAction {
    UpdateProtocolParams {
        #[cbor(key = 1)]
        target_gas_per_window: Option<u64>,
        #[cbor(key = 2)]
        storage_bond_bytes_per_gas: Option<u16>,
        #[cbor(key = 3)]
        beacon_window_slots: Option<u64>,
        #[cbor(key = 28)]
        #[serde(default, skip_serializing_if = "Option::is_none")]
        treasury_pool_bps: Option<u16>,
        #[cbor(key = 29)]
        #[serde(default, skip_serializing_if = "Option::is_none")]
        min_l2_signer_bond_urta: Option<u64>,
        #[cbor(key = 30)]
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_l2_unit_reward_per_slot_urta: Option<u64>,
        #[cbor(key = 31)]
        #[serde(default, skip_serializing_if = "Option::is_none")]
        min_l1_validator_bond_urta: Option<u64>,
    },
    DisburseSystemPool {
        #[cbor(key = 4)]
        source_pool: u8,
        #[cbor(key = 5)]
        recipient: AccountId,
        #[cbor(key = 6)]
        amount_urta: u64,
        #[cbor(key = 7)]
        audit_or_claim_report_sha3: ByteArray<32>,
    },
    AuthorizeCommitteeMandate {
        #[cbor(key = 8)]
        key_slot: Slot,
        #[cbor(key = 9)]
        target_members: BTreeMap<u32, AccountId>,
        #[cbor(key = 10)]
        new_threshold: usize,
        #[cbor(key = 11)]
        mandate_ttl_ms: u64,
        #[cbor(key = 26)]
        source_epoch: u64,
    },
    UpdateDacmeOrBeaconRoster {
        #[cbor(key = 12)]
        next_dacme_attestor_pks_digest: Option<ByteArray<32>>,
        #[cbor(key = 13)]
        next_beacon_l1_validators: Option<Vec<AccountId>>,
        #[cbor(key = 24)]
        roster_grant_ttl_ms: u64,
    },
    UpdateAuthorityRecord {
        #[cbor(key = 14)]
        target: CollectionRef,
        #[cbor(key = 15)]
        value: RecordInput,
    },
    RotateSecurityCouncil {
        #[cbor(key = 16)]
        members: [AccountId; 5],
    },
    ManageSystemCollection {
        #[cbor(key = 14)]
        target: CollectionRef,
        /// Only the optional bulletin table accepts an explicit policy.
        #[cbor(key = 17)]
        policy: Option<CollectionPolicy>,
    },
    ScheduleProtocolUpgrade {
        #[cbor(key = 20)]
        spec: ProtocolUpgradeSpec,
        #[cbor(key = 21)]
        hotfix: bool,
    },
    ResumeDerivations {
        #[cbor(key = 23)]
        reason_digest: ByteArray<32>,
    },
    /// Governed 72-hour timelocked update of federated WebAuthn Related Origins and native
    /// mobile app (`android:apk-key-hash:`, `ios:bundle-id:`) Passkey origins (`RFC-005` §8.1).
    UpdatePortalOrigins {
        #[cbor(key = 27)]
        extra_portal_origins: Vec<String>,
    },
}
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub enum SecurityAction {
    PauseDerivations {
        #[cbor(key = 1)]
        reason_digest: ByteArray<32>,
    },
    RevokeAuthority {
        #[cbor(key = 2)]
        slug: String,
        #[cbor(key = 3)]
        expected_seq_no: u64,
    },
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Cbor)]
pub enum ComplianceReview {
    #[default]
    Pending,
    Endorsed,
    Vetoed,
}
#[derive(Clone, Debug, Default, PartialEq, Eq, Cbor)]
pub struct ProposalControl {
    #[cbor(key = 1)]
    pub review: ComplianceReview,
    #[cbor(key = 2)]
    pub seats: Vec<AccountId>,
    #[cbor(key = 3)]
    pub yes: u32,
    #[cbor(key = 4)]
    pub no: u32,
    #[cbor(key = 5)]
    pub handover_until: u64,
    #[cbor(key = 6)]
    pub delivered: bool,
    #[cbor(key = 7)]
    pub source_key_epoch: u64,
    #[cbor(key = 8)]
    pub revision: u64,
}

pub fn governance_digest(value: &impl Serialize) -> Result<ByteArray<32>, String> {
    Ok(ByteArray::new(Sha3_256::digest(encode(value)?).into()))
}
pub fn credential_commitment(keys: &[PasskeyCredential]) -> Result<ByteArray<32>, String> {
    governance_digest(&keys)
}
pub fn dacme_commitment(keys: &DacmeRoster) -> Result<ByteArray<32>, String> {
    use fips204::{ml_dsa_65, traits::SerDes};
    if !(1..=64).contains(&keys.len())
        || keys.contains_key(&0)
        || keys.values().collect::<BTreeSet<_>>().len() != keys.len()
    {
        return Err("invalid dACME roster size or duplicate".into());
    }
    for pk in keys.values() {
        ml_dsa_65::PublicKey::try_from_bytes(**pk).map_err(|_| "invalid dACME key")?;
    }
    governance_digest(keys)
}
pub fn dacme_map(keys: &DacmeRoster) -> DacmeMap {
    keys.iter().map(|(i, p)| (*i, **p)).collect()
}
pub fn dacme_wire(keys: &DacmeMap) -> DacmeRoster {
    keys.iter().map(|(i, p)| (*i, ByteArray::new(*p))).collect()
}

impl NamespaceOwner {
    pub fn gov() -> Self {
        Self::SystemAuthority {
            authority_slug: "gov".into(),
        }
    }
    pub fn is_gov(&self) -> bool {
        self == &Self::gov()
    }
}
impl RecordsEconomics {
    pub fn g2_at(self, h: u64) -> Option<G2Schedule> {
        self.g2
            .filter(|s| h >= s.activation_height && self.g1_active(h))
    }
    pub fn derivations_paused(self, h: u64) -> bool {
        self.g2_at(h).is_some() && self.protocol.is_some_and(|p| p.paused)
    }
    /// Every possible child of this durable parent must halt. In the gap
    /// between clock ticks a candidate may be refused without stopping the process.
    pub fn required_halt(self, parent_height: u64, parent_ms: u64) -> Option<u64> {
        let h = parent_height.checked_add(1)?;
        let ms = parent_ms.checked_add(1)?;
        self.g2_at(h)?;
        self.protocol?
            .pending
            .filter(|p| p.halt && p.due(h, ms))
            .map(|p| p.id)
    }
    pub fn storage_rate(self) -> u16 {
        self.protocol.map_or(0, |v| v.storage_bytes_per_gas)
    }
    pub(crate) fn validate_g2(self, height: u64) -> Result<(), String> {
        match (self.g2, self.protocol) {
            (None, None) => Ok(()),
            (Some(g), Some(p)) => {
                if !self.g1_active(g.activation_height)
                    || g.first_instance == 0
                    || g.first_instance
                        .checked_add(6)
                        .is_none_or(|n| n > self.next_collection_instance_id)
                    || g.sponsor.is_system_reserved()
                    || g.reviewer.is_system_reserved()
                    || g.council.windows(2).any(|w| w[0] >= w[1])
                    || g.council.iter().any(|id| id.is_system_reserved())
                    // Genesis may pin the minimum bonds before G2 can govern them.
                    || (height < g.activation_height
                        && p != ProtocolRuntime {
                            min_l1_validator_bond_urta: p.min_l1_validator_bond_urta,
                            min_l2_signer_bond_urta: p.min_l2_signer_bond_urta,
                            ..Default::default()
                        })
                    || (p.storage_bytes_per_gas != 0
                        && !(32..=1024).contains(&p.storage_bytes_per_gas))
                    || p.treasury_pool_bps
                        .is_some_and(|b| u64::from(b) > crate::chain_kernel::TREASURY_POOL_MAX_BPS)
                    || (p.min_l2_signer_bond_urta != 0
                        && !(crate::chain_kernel::MIN_L2_SIGNER_BOND_URTA
                            ..=crate::chain_kernel::MAX_GOVERNED_L2_SIGNER_BOND_URTA)
                            .contains(&p.min_l2_signer_bond_urta))
                    || (p.min_l1_validator_bond_urta != 0
                        && !(crate::chain_kernel::MIN_ACTIVE_L1_VALIDATOR_BOND_URTA
                            ..=crate::chain_kernel::MAX_GOVERNED_L1_VALIDATOR_BOND_URTA)
                            .contains(&p.min_l1_validator_bond_urta))
                    || (p.max_l2_unit_reward_per_slot_urta != 0
                        && !(crate::chain_kernel::MIN_GOVERNED_L2_UNIT_REWARD_PER_SLOT_URTA
                            ..=crate::chain_kernel::MAX_GOVERNED_L2_UNIT_REWARD_PER_SLOT_URTA)
                            .contains(&p.max_l2_unit_reward_per_slot_urta))
                {
                    return Err("invalid G2 schedule".into());
                }
                if let Some(ref fed) = p.portal_federated_origins {
                    let q4 = self.q4.ok_or("portal origins without Q4 schedule")?;
                    if fed.count > 0 {
                        fed.validate(Some(&q4.origin_sha256))?;
                    } else if fed
                        .origin_sha256s
                        .iter()
                        .any(|d| **d != [0u8; 32])
                    {
                        return Err("non-zero tail in cleared portal_federated_origins".into());
                    }
                }
                Ok(())
            }
            _ => Err("missing G2 control state".into()),
        }
    }
    pub fn validate_dacme(self, roster: Option<&DacmeRoster>) -> Result<(), String> {
        if self.protocol.and_then(|r| r.dacme_digest) != roster.map(dacme_commitment).transpose()? {
            return Err("dACME roster commitment mismatch".into());
        }
        Ok(())
    }
}
impl G2Schedule {
    pub fn table(self, slug: &str) -> Result<CollectionRef, String> {
        let i = G2_TABLES
            .iter()
            .position(|s| *s == slug)
            .ok_or("unknown G2 table")?;
        Ok(CollectionRef {
            ns_owner: NamespaceOwner::gov(),
            collection_slug: slug.into(),
            expected_instance_id: self
                .first_instance
                .checked_add(i as u64)
                .ok_or("G2 id overflow")?,
            expected_policy_seq: 1,
        })
    }
    pub fn config(self) -> CollectionRef {
        self.table("config").expect("fixed config")
    }
}
impl ProtocolUpgradeSpec {
    pub fn boundary(
        &self,
        executed_height: u64,
        executed_ms: u64,
        hotfix: bool,
    ) -> Result<UpgradeBoundary, String> {
        let valid_version = |s: &str| {
            s.len() <= 32
                && s.split('.').count() == 3
                && s.split('.').all(|c| {
                    !c.is_empty()
                        && c.bytes().all(|b| b.is_ascii_digit())
                        && c.parse::<u32>().is_ok()
                })
        };
        let label = |s: &String| {
            !s.is_empty()
                && s.len() <= 80
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
        };
        let delay = if hotfix { DAY_MS } else { 7 * DAY_MS };
        let blocks = if hotfix { 1 } else { UPGRADE_BLOCKS };
        if self.upgrade_id == 0
            || self.target_protocol_version == 0
            || self.mode > 1
            || !valid_version(&self.min_validator_semver)
            || !valid_version(&self.min_signer_semver)
            || !(1..=12).contains(&self.binary_sha3_256.len())
            || !self.binary_sha3_256.keys().all(label)
            || self.binary_sha3_256.values().any(|h| **h == [0; 32])
            || !matches!(self.source_commit_sha.len(), 40 | 64)
            || !self
                .source_commit_sha
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            || *self.audit_report_sha3_256 == [0; 32]
            || (self.mode == 0
                && self
                    .feature_flags
                    .iter()
                    .any(|flag| flag != EXACT_TEAM_DEPOSIT))
            || self.feature_flags.len() > 16
            || !self.feature_flags.iter().all(label)
            || self.feature_flags.windows(2).any(|w| w[0] >= w[1])
            || self.activation_height
                < executed_height
                    .checked_add(blocks)
                    .ok_or("upgrade height overflow")?
            || self.min_activation_unix_ms
                < executed_ms
                    .checked_add(delay)
                    .ok_or("upgrade time overflow")?
        {
            return Err("invalid upgrade metadata or insufficient preparation".into());
        }
        Ok(UpgradeBoundary {
            id: self.upgrade_id,
            version: self.target_protocol_version,
            height: self.activation_height,
            timestamp_ms: self.min_activation_unix_ms,
            halt: self.mode == 1,
            digest: governance_digest(self)?,
            exact_team_deposit: self
                .feature_flags
                .iter()
                .any(|flag| flag == EXACT_TEAM_DEPOSIT),
        })
    }
}
impl UpgradeBoundary {
    pub fn due(self, height: u64, ms: u64) -> bool {
        height >= self.height && ms >= self.timestamp_ms
    }
}
impl ProtocolRuntime {
    /// Evaluate the certified parent only. Changes in the candidate cannot
    /// suppress a switch at this boundary. Never terminate on a speculative fork.
    pub fn advance(&mut self, height: u64, ms: u64) -> Result<(), String> {
        if let Some(b) = self.pending.filter(|b| b.due(height, ms)) {
            if b.halt {
                return Err(format!("{UPGRADE_REQUIRED}: coordinated upgrade {}", b.id));
            }
            self.active = Some(b);
            self.pending = None;
        }
        Ok(())
    }
}
impl UpgradePlan {
    pub fn verify_binary(
        view: &VerifiedAppView,
        platform: &str,
        bytes: &[u8],
        min_height: u64,
    ) -> Result<Self, String> {
        let spec = view.collection.as_ref().ok_or("no upgrade table")?;
        let row = view.formal.as_ref().ok_or("no upgrade record")?;
        if view.height < min_height
            || !spec.ns_owner.is_gov()
            || spec.collection_slug != UPGRADE
            || spec.policy_seq != 1
            || spec.module.is_some()
            || row.updated_at_height > view.height
            || row.updated_at_unix_ms > view.timestamp_ms
            || row.expires_at_unix_ms != 0
            || view.staged.is_some()
            || !row.active_at(view.timestamp_ms)
            || *row.schema_id != GOV_SYSTEM_SCHEMA
        {
            return Err("untrusted upgrade view".into());
        }
        let p: Self = governance::decode(&row.body)?;
        p.spec
            .boundary(p.executed_height, p.executed_ms, p.hotfix)?;
        let hash: Hash256 = Sha3_256::digest(bytes).into();
        if p.cancelled
            || p.proposal_id == 0
            || p.executed_height == 0
            || p.executed_height != row.updated_at_height
            || p.executed_ms != row.updated_at_unix_ms
            || p.spec
                .binary_sha3_256
                .get(platform)
                .is_none_or(|h| **h != hash)
        {
            return Err("cancelled upgrade or wrong platform digest".into());
        }
        Ok(p)
    }
}

impl ModuleBinding {
    pub(super) fn slug(&self, ns: &NamespaceOwner) -> Result<String, String> {
        if !ns.is_gov() {
            return self.role.slug(&self.instance_slug);
        }
        if self.instance_slug != "core" || self.role == ModuleRole::Members {
            return Err("invalid system binding".into());
        }
        Ok(G2_TABLES[self.role.offset() as usize].into())
    }
}
impl RecordRequest {
    // Only this optional, non-authoritative table can be published via Q1.
    // The six control tables always require a typed G2 transition.
    pub(super) fn check_protocol_action(&self) -> Result<(), String> {
        use RecordAction::*;
        match (&self.action, self.target.collection_slug.as_str()) {
            (GovernanceV1 { .. }, "config")
            | (
                ManageCollectionBond {
                    withdraw: false, ..
                },
                _,
            ) => Ok(()),
            (
                PutAppRecord { .. } | DeleteOrSweepAppRecord { .. } | ManageCollectionBond { .. },
                BULLETINS,
            ) => Ok(()),
            _ => Err("system tables require governance".into()),
        }
    }
    pub(crate) fn rotation_keys(&self) -> Option<&[PasskeyCredential]> {
        if let RecordAction::GovernanceV1 { command } = &self.action {
            if let GovernanceCommand::CompleteGovCredentialRotation { credentials, .. } =
                command.as_ref()
            {
                return Some(credentials);
            }
        }
        None
    }
    pub(crate) fn requires_g2(&self) -> bool {
        if self.target.ns_owner.is_gov() {
            return true;
        }
        let RecordAction::GovernanceV1 { command } = &self.action else {
            return false;
        };
        use GovernanceCommand::*;
        match command.as_ref() {
            SubmitTrackAComplianceReview { .. }
            | CompleteGovCredentialRotation { .. }
            | CompleteDacmeRosterUpdate { .. }
            | EmergencyRestriction { .. }
            | CastGovernanceVote {
                role: VoteRole::L2Seat,
                ..
            } => true,
            InstallAppModule { config, .. } => config.permissions_mask & GOV_ROTATE != 0,
            SubmitGovernanceProposal { action, .. } => matches!(
                action.as_ref(),
                GovernanceAction::System { .. }
                    | GovernanceAction::AccountRotateCredentials { .. }
                    | GovernanceAction::SignalingOrDecryptGrant { .. }
            ),
            _ => false,
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProtocolClass {
    Parameters,
    Authority,
    Upgrade,
    Hotfix,
}
impl SystemGovAction {
    pub fn class(&self) -> ProtocolClass {
        use SystemGovAction::*;
        match self {
            UpdateProtocolParams { .. } | DisburseSystemPool { .. } | ResumeDerivations { .. } => {
                ProtocolClass::Parameters
            }
            ScheduleProtocolUpgrade { hotfix: true, .. } => ProtocolClass::Hotfix,
            ScheduleProtocolUpgrade { .. } => ProtocolClass::Upgrade,
            _ => ProtocolClass::Authority,
        }
    }
    pub fn needs_endorsement(&self) -> bool {
        matches!(
            self,
            Self::AuthorizeCommitteeMandate {
                key_slot: Slot::Root | Slot::Ica,
                ..
            } | Self::UpdateAuthorityRecord { .. }
        )
    }
}
impl ProtocolClass {
    /// Deposit, voting duration, public delay.
    pub fn terms(self) -> (u64, u64, u64) {
        match self {
            Self::Parameters => (200, 5 * DAY_MS, 2 * DAY_MS),
            Self::Authority => (1000, 7 * DAY_MS, 3 * DAY_MS),
            Self::Upgrade => (2000, 7 * DAY_MS, 0),
            Self::Hotfix => (0, DAY_MS, 0),
        }
    }
    pub fn outcome(
        self,
        t: &GovernanceTallyState,
        c: &ProposalControl,
    ) -> Result<(bool, bool), String> {
        let turnout = t.turnout()?;
        if turnout > t.quorum_denominator {
            return Err("invalid protocol turnout".into());
        }
        let decisive = turnout
            .checked_sub(t.abstain)
            .ok_or("invalid abstentions")?;
        if decisive == 0 || t.quorum_denominator == 0 {
            return Ok((false, false));
        }
        let at = |n: u64, d: u64, b: u128| u128::from(n) * 10_000 >= u128::from(d) * b;
        let (quorum, veto) = match self {
            Self::Parameters => (3340, 3340),
            Self::Authority | Self::Hotfix => (4000, 3340),
            Self::Upgrade => (5000, 2500),
        };
        let has_quorum = at(turnout, t.quorum_denominator, quorum);
        let burn = has_quorum && at(t.veto, decisive, veto);
        let yes = if self == Self::Parameters {
            u128::from(t.yes) * 2 > u128::from(decisive)
        } else {
            at(t.yes, decisive, 6670)
        };
        let seats = self != Self::Upgrade
            || (!c.seats.is_empty() && at(c.yes.into(), c.seats.len() as u64, 6670));
        Ok((!burn && has_quorum && yes && seats, burn))
    }
}
impl GovernanceProposal {
    pub fn system_action(&self) -> Result<&SystemGovAction, String> {
        if let GovernanceAction::System { system_action } = &self.action {
            Ok(system_action)
        } else {
            Err("expected protocol action".into())
        }
    }
    pub fn pending_handover(&self) -> bool {
        self.status == GOV_EXECUTED
            && self
                .control
                .as_ref()
                .is_some_and(|c| c.handover_until != 0 && !c.delivered)
    }
}
impl ProtocolRuntime {
    pub fn halt_due(&self, h: u64, ms: u64) -> bool {
        self.pending.is_some_and(|p| p.halt && p.due(h, ms))
    }
}
pub(crate) fn advance(q: &mut Option<RecordsEconomics>, h: u64, ms: u64) -> Result<(), String> {
    if let Some(c) = q
        .as_mut()
        .filter(|q| q.g3_at(h).is_some())
        .and_then(|q| q.reveal_capacity.as_mut())
    {
        c.advance(ms)?;
    }
    if let Some(p) = q.as_mut().and_then(|q| q.protocol.as_mut()) {
        p.advance(h, ms)?;
    }
    Ok(())
}

pub(crate) use genesis::system_row;
#[derive(Default)]
pub(crate) struct ProtocolChanges {
    pub target_gas: Option<u64>,
    pub window: Option<u64>,
    pub beacon: Option<BTreeSet<AccountId>>,
    pub dacme: Option<DacmeMap>,
}

pub(crate) fn check_roster(
    q: Option<RecordsEconomics>,
    roster: Option<&DacmeRoster>,
) -> Result<(), String> {
    if let Some(q) = q {
        q.validate_dacme(roster)
    } else if roster.is_none() {
        Ok(())
    } else {
        Err("unexpected dACME roster".into())
    }
}
pub(crate) fn authority_index(id: AccountId) -> Vec<u8> {
    [b"ra/".as_slice(), id.as_bytes()].concat()
}
