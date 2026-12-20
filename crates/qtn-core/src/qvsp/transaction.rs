//! Signed QVSP actions, read/write boundary and detachable co-signatures.
use super::*;
use crate::ring::{PK_BYTES, SIG_BYTES};
use fips204::{
    ml_dsa_65,
    traits::{SerDes, Verifier},
};
use sha2::{Digest, Sha256};

pub const ACCOUNT_SIGNATURE_CONTEXT: &[u8] = b"QTN-QVSP-ACCOUNT-V1";
pub const RAW_SIGNATURE_CONTEXT: &[u8] = b"QTN-QVSP-RAW-V1";

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct AccountCoSignerClaim {
    #[cbor(key = 1)]
    pub account: AccountId,
    #[cbor(key = 2)]
    pub cred_id: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct RawKeySignerClaim {
    #[cbor(key = 1)]
    pub alg: CosePasskeyAlg,
    #[cbor(key = 2)]
    pub pubkey_sha256: ByteArray<32>,
    #[cbor(key = 3)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rp_id_sha256: Option<ByteArray<32>>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Cbor)]
pub struct QvspTxProjection {
    #[cbor(key = 1)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub read_deps: Vec<ByteArray<32>>,
    #[cbor(key = 2)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub co_signers: Vec<AccountCoSignerClaim>,
    #[cbor(key = 3)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub raw_signers: Vec<RawKeySignerClaim>,
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct RawKeyWitness {
    #[cbor(key = 1)]
    pub public_key: ByteBuf,
    #[cbor(key = 2)]
    pub signature: ByteBuf,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Cbor)]
pub struct QvspAuthWitnessBundle {
    #[cbor(key = 1)]
    pub co_signatures: Vec<ByteBuf>,
    #[cbor(key = 2)]
    pub raw_witnesses: Vec<RawKeyWitness>,
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct RecordInput {
    #[cbor(key = 1)]
    pub record_key: ByteBuf,
    #[cbor(key = 2)]
    pub expected_seq_no: u64,
    #[cbor(key = 3)]
    pub schema_id: ByteArray<32>,
    #[cbor(key = 4)]
    pub expires_at_unix_ms: u64,
    #[cbor(key = 5)]
    pub attrs: Vec<ScalarAttr>,
    #[cbor(key = 6)]
    pub body: ByteBuf,
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub enum QvspAction {
    CreateAppCollection {
        #[cbor(key = 1)]
        mutation_mode: MutationMode,
        #[cbor(key = 2)]
        bond_mode: BondAccountingMode,
        #[cbor(key = 3)]
        vault_bond_gas: u64,
        #[cbor(key = 16)]
        #[serde(default, skip_serializing_if = "Option::is_none")]
        org_template: Option<OrgTemplate>,
    },
    ManageCollectionBond {
        #[cbor(key = 4)]
        amount: u64,
        #[cbor(key = 5)]
        withdraw: bool,
    },
    DeleteAppCollection,
    ApplyAppBlueprint {
        #[cbor(key = 9)]
        blueprint: AppBlueprint,
    },
    ReplaceSponsor {
        #[cbor(key = 10)]
        current_sponsor: AccountId,
        #[cbor(key = 11)]
        new_sponsor: AccountId,
        #[cbor(key = 12)]
        expected_total: u64,
    },
    RevokeAppRecord {
        #[cbor(key = 7)]
        record_key: ByteBuf,
        #[cbor(key = 13)]
        expected_seq_no: u64,
        #[cbor(key = 14)]
        reason_code: u8,
    },
    DeleteOrSweepAppRecord {
        #[cbor(key = 7)]
        record_key: ByteBuf,
        #[cbor(key = 13)]
        expected_seq_no: u64,
    },
    UpdateAppPolicy {
        #[cbor(key = 15)]
        policy: CollectionPolicy,
    },
    PutAppRecord {
        #[cbor(key = 6)]
        value: RecordInput,
    },
    StageAppRecord {
        #[cbor(key = 6)]
        value: RecordInput,
    },
    SweepStagedAppRecord {
        #[cbor(key = 7)]
        record_key: ByteBuf,
        #[cbor(key = 8)]
        candidate_id: u64,
    },
    VetoStagedAppRecord {
        #[cbor(key = 7)]
        record_key: ByteBuf,
        #[cbor(key = 8)]
        candidate_id: u64,
    },
    ActivateStagedAppRecord {
        #[cbor(key = 7)]
        record_key: ByteBuf,
        #[cbor(key = 8)]
        candidate_id: u64,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct QvspRequest {
    #[cbor(key = 1)]
    pub target: CollectionRef,
    #[cbor(key = 2)]
    pub action: QvspAction,
    #[cbor(key = 3)]
    pub projection: QvspTxProjection,
    /// One exact collection reference per declared formal key, in slot order.
    #[cbor(key = 4)]
    pub read_collections: Vec<CollectionRef>,
    /// Maximum execution fee plus additional Gas locked from the signing account.
    #[cbor(key = 5)]
    pub max_debit_gas: u64,
}

/// Explicit state dependencies. Reads include any key subject to a write.
#[derive(Debug, PartialEq, Eq)]
pub struct AccessSet {
    pub reads: BTreeSet<Hash256>,
    pub writes: BTreeSet<Hash256>,
}

impl QvspRequest {
    pub fn access_set(&self, sender: AccountId) -> Result<AccessSet, String> {
        use QvspAction::*;
        let p = &self.projection;
        let create = matches!(
            self.action,
            CreateAppCollection { .. } | ApplyAppBlueprint { .. }
        );
        let owner = if self.target.ns_owner.is_ra() {
            if !matches!(self.action, RevokeAppRecord { .. }) {
                return Err("genesis RA tables only allow revocation".into());
            }
            sender
        } else {
            self.target.ns_owner.account()?
        };
        if sender.is_system_reserved()
            || (create && owner != sender)
            || (create
                && (self.target.expected_instance_id != 0 || self.target.expected_policy_seq != 0))
            || (!create
                && (self.target.expected_instance_id == 0 || self.target.expected_policy_seq == 0))
        {
            return Err("invalid QVSP owner or version".into());
        }
        if p.read_deps.len() > 4
            || p.read_deps.len() != self.read_collections.len()
            || p.co_signers.len() > 8
            || p.raw_signers.len() > 8
            || p.co_signers
                .windows(2)
                .any(|w| w[0].account >= w[1].account)
            || p.raw_signers
                .windows(2)
                .any(|w| w[0].pubkey_sha256 >= w[1].pubkey_sha256)
            || p.co_signers.iter().any(|s| {
                s.account == sender
                    || s.account.is_system_reserved()
                    || !(1..=128).contains(&s.cred_id.len())
            })
            || p.raw_signers
                .iter()
                .any(|s| s.alg != CosePasskeyAlg::MlDsa65PostQuantum || s.rp_id_sha256.is_some())
        {
            return Err("invalid QVSP signer projection".into());
        }
        let mut writes = BTreeSet::from([
            global_state_key(),
            acct_state_key(&sender),
            self.target.key()?,
        ]);
        let mut reads = BTreeSet::new();
        for (key, col) in p.read_deps.iter().zip(&self.read_collections) {
            if col.expected_instance_id == 0 || col.expected_policy_seq == 0 || !reads.insert(**key)
            {
                return Err("invalid QVSP dependency".into());
            }
            reads.insert(col.key()?);
        }
        for c in &p.co_signers {
            reads.insert(acct_state_key(&c.account));
        }
        match &self.action {
            ApplyAppBlueprint { blueprint } => {
                blueprint.check_access(&self.target, &mut reads, &mut writes)?;
            }
            ReplaceSponsor {
                current_sponsor,
                new_sponsor,
                ..
            } => {
                if current_sponsor == new_sponsor
                    || current_sponsor.is_system_reserved()
                    || new_sponsor.is_system_reserved()
                {
                    return Err("invalid QVSP sponsors".into());
                }
                writes.extend([acct_state_key(current_sponsor), acct_state_key(new_sponsor)]);
            }
            RevokeAppRecord { record_key, .. } | DeleteOrSweepAppRecord { record_key, .. } => {
                writes.insert(self.target.record_key(FORMAL_SLOT, record_key)?);
                reads.insert(self.target.record_key(STAGED_SLOT, record_key)?);
            }
            PutAppRecord { value } | StageAppRecord { value } => {
                if value.body.len() > MAX_APP_RECORD_WIRE_BYTES {
                    return Err("QVSP body too large".into());
                }
                super::state::validate_attrs(&value.attrs)?;
                let f = self.target.record_key(FORMAL_SLOT, &value.record_key)?;
                let s = self.target.record_key(STAGED_SLOT, &value.record_key)?;
                reads.extend([f, s]);
                writes.insert(if matches!(self.action, PutAppRecord { .. }) {
                    f
                } else {
                    s
                });
            }
            ActivateStagedAppRecord { record_key, .. }
            | VetoStagedAppRecord { record_key, .. }
            | SweepStagedAppRecord { record_key, .. } => {
                writes.insert(self.target.record_key(STAGED_SLOT, record_key)?);
                reads.insert(self.target.record_key(FORMAL_SLOT, record_key)?);
                if matches!(self.action, ActivateStagedAppRecord { .. }) {
                    writes.insert(self.target.record_key(FORMAL_SLOT, record_key)?);
                }
            }
            _ => {}
        }
        reads.extend(&writes);
        Ok(AccessSet { reads, writes })
    }
}

fn verify_sig(pk: &[u8], signature: &[u8], digest: &Hash256, ctx: &[u8]) -> Result<(), String> {
    let pk: [u8; PK_BYTES] = pk
        .try_into()
        .map_err(|_| "invalid QVSP public key length")?;
    let sig: [u8; SIG_BYTES] = signature
        .try_into()
        .map_err(|_| "invalid QVSP signature length")?;
    if !ml_dsa_65::PublicKey::try_from_bytes(pk)
        .map_err(|_| "invalid QVSP key")?
        .verify(digest, &sig, ctx)
    {
        return Err("invalid QVSP signature".into());
    }
    Ok(())
}

impl QvspAuthWitnessBundle {
    pub(crate) fn decode(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() > 80 * 1024 {
            return Err("oversized QVSP witness".into());
        }
        let bundle = cbor2::from_slice(bytes).map_err(|e| e.to_string())?;
        if encode(&bundle)? != bytes {
            return Err("noncanonical QVSP witness".into());
        }
        Ok(bundle)
    }
}

pub(crate) fn check_bundle(
    payload: &SystemPrimitivePayload,
    witness: Option<&QvspAuthWitnessBundle>,
) -> Result<(), String> {
    let counts = match payload {
        SystemPrimitivePayload::Qvsp { request } => (
            request.projection.co_signers.len(),
            request.projection.raw_signers.len(),
        ),
        _ => (0, 0),
    };
    match witness {
        None if counts == (0, 0) => Ok(()),
        Some(w)
            if counts != (0, 0)
                && counts.0 <= 8
                && counts.1 <= 8
                && counts == (w.co_signatures.len(), w.raw_witnesses.len())
                && w.co_signatures.iter().all(|s| s.len() == SIG_BYTES)
                && w.raw_witnesses
                    .iter()
                    .all(|w| w.public_key.len() == PK_BYTES && w.signature.len() == SIG_BYTES) =>
        {
            Ok(())
        }
        _ => Err("TX_WITNESS_MISMATCH: QVSP authorization".into()),
    }
}

/// Repeat account lookup on the sequential state even after mempool checks.
/// Finalized, pruned replay skips only the detached cryptographic operations.
pub(crate) fn verify_authorization<'a>(
    tx: &SignedPasskeyTx,
    digest: &Hash256,
    replay: bool,
    account: impl Fn(&AccountId) -> Option<&'a AccountState>,
) -> Result<(), String> {
    if !replay {
        check_bundle(&tx.payload, tx.qvsp_witness.as_ref())?;
    }
    let SystemPrimitivePayload::Qvsp { request } = &tx.payload else {
        return Ok(());
    };
    request.access_set(tx.sender)?;
    let witness = if replay {
        None
    } else {
        tx.qvsp_witness.as_ref()
    };
    let mut seen = BTreeSet::new();
    for (i, claim) in request.projection.co_signers.iter().enumerate() {
        let cred = account(&claim.account)
            .and_then(|a| a.credentials.get(&claim.cred_id))
            .ok_or("unbound QVSP co-signer credential")?;
        if cred.alg != CosePasskeyAlg::MlDsa65PostQuantum
            || !seen.insert(<Hash256>::from(Sha256::digest(&cred.public_key_bytes)))
        {
            return Err("invalid QVSP co-signer".into());
        }
        if let Some(w) = witness {
            verify_sig(
                &cred.public_key_bytes,
                &w.co_signatures[i],
                digest,
                ACCOUNT_SIGNATURE_CONTEXT,
            )?;
        }
    }
    for (i, claim) in request.projection.raw_signers.iter().enumerate() {
        if !seen.insert(*claim.pubkey_sha256) {
            return Err("duplicate QVSP signer".into());
        }
        if let Some(w) = witness {
            let raw = &w.raw_witnesses[i];
            if <Hash256>::from(Sha256::digest(&raw.public_key)) != *claim.pubkey_sha256 {
                return Err("QVSP key digest mismatch".into());
            }
            verify_sig(
                &raw.public_key,
                &raw.signature,
                digest,
                RAW_SIGNATURE_CONTEXT,
            )?;
        }
    }
    Ok(())
}

impl QvspAction {
    pub fn requires_q3(&self) -> bool {
        matches!(
            self,
            Self::CreateAppCollection {
                org_template: Some(_),
                ..
            }
        )
    }

    pub fn requires_q2(&self) -> bool {
        match self {
            Self::ApplyAppBlueprint { blueprint } => blueprint
                .collections
                .iter()
                .any(|d| d.policy.vetkd_read_guard.is_some()),
            Self::UpdateAppPolicy { policy } => policy.vetkd_read_guard.is_some(),
            _ => false,
        }
    }
    pub fn requires_q1(&self) -> bool {
        matches!(
            self,
            Self::ApplyAppBlueprint { .. }
                | Self::UpdateAppPolicy { .. }
                | Self::ReplaceSponsor { .. }
                | Self::RevokeAppRecord { .. }
                | Self::DeleteOrSweepAppRecord { .. }
                | Self::SweepStagedAppRecord { .. }
                | Self::CreateAppCollection {
                    mutation_mode: MutationMode::RevocableClaim,
                    ..
                }
        )
    }
}

pub const MAX_BACKGROUND_TXS: usize = 32;
pub const EMERGENCY_RESERVE: usize = 32;

impl SystemPrimitivePayload {
    pub fn is_background_maintenance(&self) -> bool {
        let Self::Qvsp { request } = self else {
            return false;
        };
        matches!(
            request.action,
            QvspAction::DeleteAppCollection
                | QvspAction::DeleteOrSweepAppRecord { .. }
                | QvspAction::SweepStagedAppRecord { .. }
        )
    }
    pub fn is_emergency(&self) -> bool {
        match self {
            Self::RevokeCert { .. } => true,
            Self::Qvsp { request } => matches!(
                request.action,
                QvspAction::RevokeAppRecord { .. } | QvspAction::VetoStagedAppRecord { .. }
            ),
            _ => false,
        }
    }
}
