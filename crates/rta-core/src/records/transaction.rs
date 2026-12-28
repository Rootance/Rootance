//! Signed record actions, read/write boundary and detachable co-signatures.
use super::*;
use crate::ring::{PK_BYTES, SIG_BYTES};
use fips204::traits::Verifier;
use sha2::{Digest, Sha256};

pub const ACCOUNT_SIGNATURE_CONTEXT: &[u8] = b"QTN-RECORDS-ACCOUNT-V1";
pub const RAW_SIGNATURE_CONTEXT: &[u8] = b"QTN-RECORDS-RAW-V1";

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
pub struct RecordTxProjection {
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
pub struct RecordAuthWitnessBundle {
    #[cbor(key = 1)]
    pub co_signatures: Vec<ByteBuf>,
    #[cbor(key = 2)]
    pub raw_witnesses: Vec<RawKeyWitness>,
    #[cbor(key = 3)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub recovery_pops: Vec<ByteBuf>,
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
pub enum RecordAction {
    GovernanceV1 {
        #[cbor(key = 17)]
        command: Box<GovernanceCommand>,
    },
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
pub struct RecordRequest {
    #[cbor(key = 1)]
    pub target: CollectionRef,
    #[cbor(key = 2)]
    pub action: RecordAction,
    #[cbor(key = 3)]
    pub projection: RecordTxProjection,
    /// One exact collection reference per declared formal key, in slot order.
    #[cbor(key = 4)]
    pub read_collections: Vec<CollectionRef>,
    /// Maximum execution fee plus additional Gas locked from the signing account.
    #[cbor(key = 5)]
    pub max_debit_gas: u64,
}

/// Conservative static declaration for admission. Execution unions these
/// keys with overlay reads and the planned effects before settlement.
#[derive(Debug, PartialEq, Eq)]
pub struct AccessSet {
    pub reads: BTreeSet<Hash256>,
    pub writes: BTreeSet<Hash256>,
}

impl RecordRequest {
    pub fn access_set(&self, sender: AccountId) -> Result<AccessSet, String> {
        use RecordAction::*;
        let p = &self.projection;
        let create = matches!(
            self.action,
            CreateAppCollection { .. } | ApplyAppBlueprint { .. }
        );
        let create = create || matches!(&self.action,GovernanceV1{command} if command.creates());
        let owner = if self.target.ns_owner.is_gov() {
            self.check_protocol_action()?;
            sender
        } else if self.target.ns_owner.is_portal() {
            self.check_portal_action()?;
            sender
        } else if self.target.ns_owner.is_ra() {
            if !matches!(
                self.action,
                RevokeAppRecord { .. }
                    | ManageCollectionBond {
                        withdraw: false,
                        ..
                    }
            ) {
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
            return Err("invalid record owner or version".into());
        }
        validate_projection(p, sender, self.read_collections.len())?;
        let mut writes = BTreeSet::from([
            global_state_key(),
            acct_state_key(&sender),
            self.target.key()?,
        ]);
        let mut reads = BTreeSet::new();
        for (key, col) in p.read_deps.iter().zip(&self.read_collections) {
            if col.expected_instance_id == 0 || col.expected_policy_seq == 0 || !reads.insert(**key)
            {
                return Err("invalid record dependency".into());
            }
            reads.insert(col.key()?);
        }
        for c in &p.co_signers {
            reads.insert(acct_state_key(&c.account));
        }
        match &self.action {
            GovernanceV1 { command } => command.access(&self.target, sender, &mut writes)?,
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
                    return Err("invalid record sponsors".into());
                }
                writes.extend([acct_state_key(current_sponsor), acct_state_key(new_sponsor)]);
            }
            RevokeAppRecord { record_key, .. } | DeleteOrSweepAppRecord { record_key, .. } => {
                writes.insert(self.target.record_key(FORMAL_SLOT, record_key)?);
                reads.insert(self.target.record_key(STAGED_SLOT, record_key)?);
            }
            PutAppRecord { value } | StageAppRecord { value } => {
                if value.body.len() > MAX_APP_RECORD_WIRE_BYTES {
                    return Err("record body too large".into());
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

fn validate_projection(
    p: &RecordTxProjection,
    sender: AccountId,
    count: usize,
) -> Result<(), String> {
    if p.read_deps.len() > 4
        || p.read_deps.len() != count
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
            .any(|s| !s.alg.raw_binding(s.rp_id_sha256.is_some()))
    {
        return Err("invalid record signer projection".into());
    }
    Ok(())
}
pub(super) fn verify_sig(
    pk: &[u8],
    signature: &[u8],
    digest: &Hash256,
    ctx: &[u8],
) -> Result<(), String> {
    let pk: [u8; PK_BYTES] = pk
        .try_into()
        .map_err(|_| "invalid record public key length")?;
    let sig: [u8; SIG_BYTES] = signature
        .try_into()
        .map_err(|_| "invalid record signature length")?;
    if !crate::chain_kernel::cached_ml_dsa_65_pk(&pk)
        .map_err(|_| "invalid record key")?
        .verify(digest, &sig, ctx)
    {
        return Err("invalid record signature".into());
    }
    Ok(())
}

/// Verifies a one-shot raw `ML-DSA-65` signature by parsing `pk` once on the stack without
/// inserting into `cached_ml_dsa_65_pk` (`Task 3.1`: prevents cache thrashing and double parsing).
pub(super) fn verify_raw_sig_once(
    pk: &[u8],
    signature: &[u8],
    digest: &Hash256,
    ctx: &[u8],
) -> Result<(), String> {
    use fips204::{ml_dsa_65, traits::SerDes};
    let pk_arr: [u8; PK_BYTES] = pk
        .try_into()
        .map_err(|_| "invalid record public key length")?;
    let sig_arr: [u8; SIG_BYTES] = signature
        .try_into()
        .map_err(|_| "invalid record signature length")?;
    let parsed =
        ml_dsa_65::PublicKey::try_from_bytes(pk_arr).map_err(|_| "invalid record key")?;
    if !parsed.verify(digest, &sig_arr, ctx) {
        return Err("invalid record signature".into());
    }
    Ok(())
}

/// Compact pre-verification evidence for `SignedPasskeyTx.record_witness` & `tx.payload` (`Task 3.2`),
/// binding every byte of the detached witness bundle plus the `(AccountId, key_epoch, pq_lock)`
/// state of every account consulted during `verify_authorization`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PreverifiedRecordWitness {
    pub witness_digest: Hash256,
    pub watched_accounts: Box<[(AccountId, u64, bool)]>,
}

pub(crate) fn compute_record_witness_digest(w: Option<&RecordAuthWitnessBundle>) -> Hash256 {
    let Some(w) = w else {
        return [0u8; 32];
    };
    let mut h = Sha256::new();
    h.update(b"QTN-RECORDS-WITNESS-DIGEST-V1|");
    h.update((w.co_signatures.len() as u32).to_be_bytes());
    for s in &w.co_signatures {
        h.update((s.len() as u32).to_be_bytes());
        h.update(s.as_slice());
    }
    h.update((w.raw_witnesses.len() as u32).to_be_bytes());
    for rw in &w.raw_witnesses {
        h.update((rw.public_key.len() as u32).to_be_bytes());
        h.update(rw.public_key.as_slice());
        h.update((rw.signature.len() as u32).to_be_bytes());
        h.update(rw.signature.as_slice());
    }
    h.update((w.recovery_pops.len() as u32).to_be_bytes());
    for p in &w.recovery_pops {
        h.update((p.len() as u32).to_be_bytes());
        h.update(p.as_slice());
    }
    h.finalize().into()
}

impl RecordAuthWitnessBundle {
    pub(crate) fn decode(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() > 80 * 1024 {
            return Err("oversized record witness".into());
        }
        let bundle = cbor2::from_slice(bytes).map_err(|e| e.to_string())?;
        if encode(&bundle)? != bytes {
            return Err("noncanonical record witness".into());
        }
        Ok(bundle)
    }
}

pub(crate) fn check_bundle(
    payload: &SystemPrimitivePayload,
    witness: Option<&RecordAuthWitnessBundle>,
) -> Result<(), String> {
    let (p, n) = match payload {
        SystemPrimitivePayload::Records { request } => (
            Some(&request.projection),
            request.rotation_keys().map_or(0, |v| v.len()),
        ),
        SystemPrimitivePayload::StageAccountRecovery { recovery } => (
            Some(&recovery.projection),
            recovery.proposed_credentials.len(),
        ),
        SystemPrimitivePayload::RotateOrAddPasskey { new_cred, .. }
            if new_cred.webauthn_rp_id_sha256.is_some() =>
        {
            (None, 1)
        }
        _ => (None, 0),
    };
    let counts = (
        p.map_or(0, |p| p.co_signers.len()),
        p.map_or(0, |p| p.raw_signers.len()),
        n,
    );
    match witness {
        None if counts == (0, 0, 0) => Ok(()),
        Some(w)
            if counts != (0, 0, 0)
                && counts.0 <= 8
                && counts.1 <= 8
                && n <= 4
                && counts
                    == (
                        w.co_signatures.len(),
                        w.raw_witnesses.len(),
                        w.recovery_pops.len(),
                    )
                && w.co_signatures
                    .iter()
                    .chain(&w.recovery_pops)
                    .all(|s| (1..=5120).contains(&s.len()))
                && w.raw_witnesses.iter().all(|w| {
                    matches!(w.public_key.len(), 33 | PK_BYTES | 2017)
                        && (1..=5120).contains(&w.signature.len())
                })
                && encode(w)?.len() <= 80 * 1024 =>
        {
            Ok(())
        }
        _ => Err("TX_WITNESS_MISMATCH: record authorization".into()),
    }
}

/// Always resolve co-signers against the sequential overlay. Finalized replay
/// skips only the detached signatures, keeping role, schedule and key checks.
pub(crate) fn verify_authorization<'a>(
    tx: &SignedPasskeyTx,
    digest: &Hash256,
    replay: bool,
    q4: Option<Q4Schedule>,
    account: impl Fn(&AccountId) -> Option<&'a AccountState>,
) -> Result<(), String> {
    verify_authorization_inner(tx, digest, replay, q4, account, None)
}

pub(crate) fn verify_authorization_with_token<'a>(
    tx: &SignedPasskeyTx,
    digest: &Hash256,
    q4: Option<Q4Schedule>,
    account: impl Fn(&AccountId) -> Option<&'a AccountState>,
) -> Result<PreverifiedRecordWitness, String> {
    let mut watched: Vec<(AccountId, u64, bool)> = Vec::new();
    verify_authorization_inner(tx, digest, false, q4, account, Some(&mut watched))?;
    watched.sort_unstable_by_key(|(id, _, _)| *id);
    watched.dedup_by_key(|(id, _, _)| *id);
    Ok(PreverifiedRecordWitness {
        witness_digest: compute_record_witness_digest(tx.record_witness.as_ref()),
        watched_accounts: watched.into_boxed_slice(),
    })
}

fn verify_authorization_inner<'a>(
    tx: &SignedPasskeyTx,
    digest: &Hash256,
    replay: bool,
    q4: Option<Q4Schedule>,
    raw_account: impl Fn(&AccountId) -> Option<&'a AccountState>,
    mut watched_out: Option<&mut Vec<(AccountId, u64, bool)>>,
) -> Result<(), String> {
    use crate::chain_kernel::{validate_passkey_credential, PasskeyCredential};
    use SystemPrimitivePayload::*;
    let mut account = |id: &AccountId| -> Option<&'a AccountState> {
        let found = raw_account(id);
        if let (Some(a), Some(w)) = (found, watched_out.as_deref_mut()) {
            w.push((*id, a.key_epoch, a.pq_lock));
        }
        found
    };
    if !replay {
        check_bundle(&tx.payload, tx.record_witness.as_ref())?;
    }
    let witness = if replay {
        None
    } else {
        tx.record_witness.as_ref()
    };
    let p = match &tx.payload {
        Records { request } => {
            request.access_set(tx.sender)?;
            if let Some(keys) = request.rotation_keys() {
                let target = account(&request.target.ns_owner.account()?)
                    .ok_or("missing credential owner")?;
                replacement(keys, target.pq_lock, target.inline_pq_auth_anchor.is_some(), q4)?;
                if let Some(w) = witness {
                    for (i, c) in keys.iter().enumerate() {
                        c.verify_pop(q4, digest, i as u8, &w.recovery_pops[i])?;
                    }
                }
            }
            if request.target.ns_owner.is_portal()
                && q4.is_none_or(|c| c.releases() != request.target)
            {
                return Err("inactive portal".into());
            }
            &request.projection
        }
        RotateOrAddPasskey { new_cred, .. } if new_cred.webauthn_rp_id_sha256.is_some() => {
            validate_passkey_credential(new_cred)?;
            new_cred.check_rp(q4)?;
            if let Some(w) = witness {
                new_cred.verify_pop(q4, digest, 0, &w.recovery_pops[0])?;
            }
            return Ok(());
        }
        RegisterAccount { initial_cred, .. } => return initial_cred.check_rp(q4),
        BatchRegisterAccounts { reg_items, .. } => {
            for item in reg_items {
                item.initial_cred.check_rp(q4)?;
            }
            return Ok(());
        }
        StageAccountRecovery { recovery } => {
            validate_projection(&recovery.projection, tx.sender, 0)?;
            let target = account(&recovery.target).ok_or("missing recovery target")?;
            replacement(
                &recovery.proposed_credentials,
                target.pq_lock || recovery.enable_pq_lock,
                target.inline_pq_auth_anchor.is_some(),
                q4,
            )?;
            if let Some(w) = witness {
                for (i, c) in recovery.proposed_credentials.iter().enumerate() {
                    c.verify_pop(q4, digest, i as u8, &w.recovery_pops[i])?;
                }
            }
            &recovery.projection
        }
        SetGuardianRecovery {
            guardian_policy_ref: Some(_),
            ..
        }
        | ExecuteAccountRecovery { .. }
        | VetoAccountRecovery { .. }
            if q4.is_none() =>
        {
            return Err("Q4 inactive".into())
        }
        _ => return Ok(()),
    };
    let mut seen = BTreeSet::new();
    let mut components = BTreeSet::new();
    if let Some(cred) = account(&tx.sender).and_then(|a| a.credentials.get(&tx.cred_id)) {
        seen.insert(Hash256::from(Sha256::digest(&cred.public_key_bytes)));
        for k in cred.subkeys() {
            components.insert(Hash256::from(Sha256::digest(k)));
        }
    }
    for (i, claim) in p.co_signers.iter().enumerate() {
        let a = account(&claim.account).ok_or("unbound record co-signer account")?;
        let cred = a
            .credentials
            .get(&claim.cred_id)
            .ok_or("unbound record co-signer credential")?;
        cred.check_rp(q4)?;
        if (!cred.alg.is_pq() && (a.pq_lock || cred.webauthn_rp_id_sha256.is_none()))
            || !seen.insert(Hash256::from(Sha256::digest(&cred.public_key_bytes)))
            || cred
                .subkeys()
                .any(|k| !components.insert(Hash256::from(Sha256::digest(k))))
        {
            return Err("invalid record co-signer".into());
        }
        if let Some(w) = witness {
            if cred.webauthn_rp_id_sha256.is_some() {
                cred.verify_assertion(
                    q4,
                    ACCOUNT_SIGNATURE_CONTEXT,
                    digest,
                    i as u8,
                    &w.co_signatures[i],
                )?;
            } else {
                verify_sig(
                    &cred.public_key_bytes,
                    &w.co_signatures[i],
                    digest,
                    ACCOUNT_SIGNATURE_CONTEXT,
                )?;
            }
        }
    }
    for (i, claim) in p.raw_signers.iter().enumerate() {
        if !seen.insert(*claim.pubkey_sha256)
            || claim
                .rp_id_sha256
                .is_some_and(|rp| q4.is_none_or(|c| c.rp_id_sha256 != rp))
        {
            return Err("duplicate record signer or unregistered RP".into());
        }
        if let Some(w) = witness {
            let raw = &w.raw_witnesses[i];
            if Hash256::from(Sha256::digest(&raw.public_key)) != *claim.pubkey_sha256 {
                return Err("record key digest mismatch".into());
            }
            if claim.alg == CosePasskeyAlg::MlDsa65PostQuantum && claim.rp_id_sha256.is_none() {
                if !components.insert(*claim.pubkey_sha256) {
                    return Err("duplicate record subkey".into());
                }
                verify_raw_sig_once(
                    &raw.public_key,
                    &raw.signature,
                    digest,
                    RAW_SIGNATURE_CONTEXT,
                )?;
            } else {
                let cred = PasskeyCredential {
                    cred_id: "raw".into(),
                    alg: claim.alg,
                    public_key_bytes: raw.public_key.clone(),
                    webauthn_rp_id_sha256: claim.rp_id_sha256,
                };
                if !claim.alg.raw_binding(claim.rp_id_sha256.is_some()) {
                    return Err("invalid raw record signer binding".into());
                }
                if cred
                    .subkeys()
                    .any(|k| !components.insert(Hash256::from(Sha256::digest(k))))
                {
                    return Err("duplicate record subkey".into());
                }
                cred.verify_assertion_once(
                    q4,
                    RAW_SIGNATURE_CONTEXT,
                    digest,
                    i as u8,
                    &raw.signature,
                )?;
            }
        }
    }
    Ok(())
}

impl RecordAction {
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
                .any(|d| d.policy.tkd_read_guard.is_some()),
            Self::UpdateAppPolicy { policy } => policy.tkd_read_guard.is_some(),
            _ => false,
        }
    }
    pub fn requires_q1(&self) -> bool {
        matches!(
            self,
            Self::GovernanceV1 { .. }
                | Self::ApplyAppBlueprint { .. }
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
    pub fn is_governance_reveal(&self) -> bool {
        matches!(self,Self::Records{request} if matches!(&request.action,RecordAction::GovernanceV1{command} if matches!(command.as_ref(), GovernanceCommand::RevealGovernanceVote{..})))
    }
    /// Unique `(ballot_appr_state_key, config_instance_id)` for a `RevealGovernanceVote` (`S-03`),
    /// allowing mempools and block schedulers to deduplicate repeated openings of the same ballot.
    pub fn governance_reveal_ballot_id(&self) -> Option<(Hash256, u64)> {
        let Self::Records { request } = self else {
            return None;
        };
        let RecordAction::GovernanceV1 { command } = &request.action else {
            return None;
        };
        let GovernanceCommand::RevealGovernanceVote { proposal, opening } = command.as_ref() else {
            return None;
        };
        let t = &request.target;
        let ballots_slug = if t.ns_owner.is_gov() {
            if t.collection_slug != "config" {
                return None;
            }
            "ballots".to_owned()
        } else {
            let name = t.collection_slug.strip_suffix("-config")?;
            ModuleRole::Ballots.slug(name).ok()?
        };
        let key = governance_ballot_key(proposal.proposal_id, opening.voter, opening.role);
        let state_key =
            app_record_state_key(&t.ns_owner, &ballots_slug, FORMAL_SLOT, &key).ok()?;
        Some((state_key, t.expected_instance_id))
    }
    pub fn is_zero_gas(&self) -> bool {
        self.is_emergency() || self.is_background_maintenance()
    }
    pub fn governance_pulse_master(&self) -> Option<[u8; 32]> {
        self.governance_pulse().map(|r| *r.master)
    }
    pub(crate) fn governance_pulse(&self) -> Option<SealRequest> {
        if let Self::Records { request } = self {
            if let RecordAction::GovernanceV1 { command } = &request.action {
                if let GovernanceCommand::RequestGovernancePulse { reservation, .. } =
                    command.as_ref()
                {
                    return Some(*reservation);
                }
            }
        }
        None
    }
    pub fn is_background_maintenance(&self) -> bool {
        let Self::Records { request } = self else {
            return false;
        };
        if let RecordAction::GovernanceV1 { command } = &request.action {
            return matches!(
                **command,
                GovernanceCommand::RevealGovernanceVote { .. }
                    | GovernanceCommand::PruneGovernanceProposal { .. }
                    | GovernanceCommand::UninstallAppModule
            );
        }
        matches!(
            request.action,
            RecordAction::DeleteAppCollection
                | RecordAction::DeleteOrSweepAppRecord { .. }
                | RecordAction::SweepStagedAppRecord { .. }
        )
    }
    pub fn is_emergency(&self) -> bool {
        match self {
            Self::RevokeCert { .. } | Self::VetoAccountRecovery { .. } => true,
            Self::Records { request } if matches!(&request.action,RecordAction::GovernanceV1{command} if matches!(**command,GovernanceCommand::VetoOrCancelGovernanceProposal{..}|GovernanceCommand::EmergencyRestriction{..}|GovernanceCommand::ReportGovernanceMirrorOutage{..})) => {
                true
            }
            Self::Records { request } => matches!(
                request.action,
                RecordAction::RevokeAppRecord { .. } | RecordAction::VetoStagedAppRecord { .. }
            ),
            _ => false,
        }
    }
}
