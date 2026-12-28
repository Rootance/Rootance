//! dMsg's two-table profile. The chain never interprets these bodies.
use super::*;
use cbor2::Cbor;
use serde_bytes::{ByteArray, ByteBuf};
use sha2::{Digest, Sha256};

pub type Xid = ByteArray<12>;

fn schema(label: &[u8]) -> ByteArray<32> {
    ByteArray::new(Sha256::digest(label).into())
}
fn account(subject: SubjectRef) -> GuardNode {
    GuardNode::AccountSigned {
        subject,
        require_pq: true,
    }
}
fn owner(source: RecordSource) -> GuardNode {
    account(SubjectRef::RecordAttrAccount {
        source,
        attr_slot: 0,
    })
}
fn draft(
    slug: &str,
    mode: MutationMode,
    gas: u64,
    write: Vec<GuardNode>,
    revoke: Option<VerifyGuard>,
) -> CollectionDraft {
    CollectionDraft {
        slug: slug.into(),
        mutation_mode: mode,
        bond_mode: BondAccountingMode::CollectionVault,
        initial_vault_gas: gas,
        max_record_bytes: MAX_APP_RECORD_WIRE_BYTES as u16,
        policy: CollectionPolicy {
            tkd_read_guard: None,
            write: VerifyGuard::new(write),
            revoke_or_delete: revoke,
            veto: None,
        },
    }
}

pub fn blueprint(app: AccountId, handle_gas: u64, device_gas: u64, limit: u64) -> RecordRequest {
    use GuardNode::*;
    use RecordSource::*;
    let team = account(SubjectRef::PinnedAccount { account: app });
    let handles = draft(
        "handles",
        MutationMode::MonotonicSeq,
        handle_gas,
        vec![
            TargetExists,
            Not { child: 0 },
            team.clone(),
            owner(TargetNew),
            owner(TargetCurrent),
            AllOf {
                children: vec![1, 2, 3],
            },
            AllOf {
                children: vec![0, 4, 3],
            },
            AnyOf {
                children: vec![5, 6],
            },
            EnforceSchema {
                schema_id: schema(b"HANDLE_V1"),
                required_attr_kinds: vec![2, 3],
            },
            MaxRecordTtlMs { max_ttl_ms: 0 },
            AllOf {
                children: vec![7, 8, 9],
            },
        ],
        None,
    );
    let devices = draft(
        "devices",
        MutationMode::RevocableClaim,
        device_gas,
        vec![
            TargetExists,
            Not { child: 0 },
            team,
            owner(TargetNew),
            RawKeySigned {
                alg: rta_core::chain_kernel::CosePasskeyAlg::MlDsa65PostQuantum,
                key_source: RawKeySource::RecordAttrDigest {
                    source: TargetNew,
                    attr_slot: 4,
                },
                require_webauthn_rp_id: None,
            },
            EnforceSchema {
                schema_id: schema(b"DEVICE_V1"),
                required_attr_kinds: vec![2, 1, 1, 4, 3],
            },
            AllOf {
                children: vec![1, 2, 3, 4, 5],
            },
        ],
        Some(VerifyGuard::new(vec![
            TargetExists,
            owner(TargetCurrent),
            AllOf {
                children: vec![0, 1],
            },
        ])),
    );
    request(
        reference(app, "handles", 0, 0),
        RecordAction::ApplyAppBlueprint {
            blueprint: AppBlueprint {
                collections: vec![handles, devices],
                initial_records: vec![],
            },
        },
        limit,
    )
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct Handle {
    #[cbor(key = 1)]
    pub display: String,
    #[cbor(key = 2)]
    pub xid: Xid,
    #[cbor(key = 3)]
    pub owner: AccountId,
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct Device {
    #[cbor(key = 1)]
    pub xid: Xid,
    #[cbor(key = 2)]
    pub device_id: ByteArray<32>,
    #[cbor(key = 3)]
    pub owner: AccountId,
    #[cbor(key = 4)]
    pub capabilities: u64,
    #[cbor(key = 5)]
    pub role: u64,
    #[cbor(key = 6)]
    pub pq_signing: ByteBuf,
    #[cbor(key = 7)]
    pub xwing: ByteBuf,
    #[cbor(key = 8)]
    pub ed25519: ByteArray<32>,
    #[cbor(key = 9)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_key: Option<ByteArray<33>>,
    #[cbor(key = 10)]
    pub metadata: ByteBuf,
}

impl Handle {
    pub fn input(&self, seq: u64) -> Result<RecordInput, String> {
        if self.owner.is_system_reserved()
            || !(1..=128).contains(&self.display.len())
            || !self
                .display
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            return Err("invalid handle".into());
        }
        let mut padded = [0; 32];
        padded[..12].copy_from_slice(&*self.xid);
        Ok(RecordInput {
            record_key: self.display.to_ascii_lowercase().into_bytes().into(),
            expected_seq_no: seq,
            schema_id: schema(b"HANDLE_V1"),
            expires_at_unix_ms: 0,
            attrs: vec![
                ScalarAttr::Account { id: self.owner },
                ScalarAttr::Bytes32 {
                    digest: padded.into(),
                },
            ],
            body: cbor2::to_canonical_vec(self)
                .map_err(|e| e.to_string())?
                .into(),
        })
    }
}
impl Device {
    pub fn input(&self, expiry: u64) -> Result<RecordInput, String> {
        self.input_with_seq(0, expiry)
    }
    pub fn input_with_seq(&self, seq: u64, expiry: u64) -> Result<RecordInput, String> {
        if self.owner.is_system_reserved()
            || self.pq_signing.len() != 1952
            || self.xwing.len() != 1216
            || self.metadata.len() > 150
        {
            return Err("invalid device key length, owner or metadata".into());
        }
        let mut key = self.xid.to_vec();
        key.extend_from_slice(&*self.device_id);
        Ok(RecordInput {
            record_key: key.into(),
            expected_seq_no: seq,
            schema_id: schema(b"DEVICE_V1"),
            expires_at_unix_ms: expiry,
            attrs: vec![
                ScalarAttr::Account { id: self.owner },
                ScalarAttr::Uint64 {
                    val: self.capabilities,
                },
                ScalarAttr::Uint64 { val: self.role },
                ScalarAttr::ShortAscii {
                    text: hex::encode(&self.xid[..6]),
                },
                ScalarAttr::Bytes32 {
                    digest: schema(&self.pq_signing),
                },
            ],
            body: cbor2::to_canonical_vec(self)
                .map_err(|e| e.to_string())?
                .into(),
        })
    }
    pub fn raw_claim(&self) -> RawKeySignerClaim {
        RawKeySignerClaim {
            alg: rta_core::chain_kernel::CosePasskeyAlg::MlDsa65PostQuantum,
            pubkey_sha256: schema(&self.pq_signing),
            rp_id_sha256: None,
        }
    }
}

/// Validate the complete body both before co-signing and after authenticated lookup.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Entry {
    Handle(Handle),
    Device(Device),
}
pub fn validate(slug: &str, input: &RecordInput) -> Result<Entry, String> {
    let (rebuilt, value) = match slug {
        "handles" => {
            let h: Handle = cbor2::from_slice(&input.body).map_err(|e| e.to_string())?;
            (h.input(input.expected_seq_no)?, Entry::Handle(h))
        }
        "devices" => {
            let d: Device = cbor2::from_slice(&input.body).map_err(|e| e.to_string())?;
            (
                d.input_with_seq(input.expected_seq_no, input.expires_at_unix_ms)?,
                Entry::Device(d),
            )
        }
        _ => return Err("unknown dMsg collection".into()),
    };
    if rebuilt != *input {
        return Err("inconsistent dMsg body, key, attributes or schema".into());
    }
    Ok(value)
}

pub fn check_for_cosign(expected: &CollectionRef, r: &RecordRequest) -> Result<Entry, String> {
    if &r.target != expected
        || expected.expected_instance_id == 0
        || expected.expected_policy_seq == 0
    {
        return Err("wrong dMsg reference".into());
    }
    let RecordAction::PutAppRecord { value } = &r.action else {
        return Err("expected dMsg write".into());
    };
    let entry = validate(&expected.collection_slug, value)?;
    if let Entry::Device(d) = &entry {
        if !r.projection.raw_signers.contains(&d.raw_claim()) {
            return Err("missing device key claim".into());
        }
    }
    Ok(entry)
}

pub fn read(
    client: &LocalClient<'_>,
    expected: &CollectionRef,
    key: &[u8],
    min_height: u64,
) -> Result<Entry, String> {
    let query = AppQuery {
        owner: expected.ns_owner.clone(),
        slug: expected.collection_slug.clone(),
        key: Some(key.to_vec().into()),
    };
    let view = client.read(&query, min_height)?;
    let s = view.collection.ok_or("missing dMsg collection")?;
    if s.instance_id != expected.expected_instance_id
        || s.policy_seq != expected.expected_policy_seq
        || view.state != Some(AppRecordState::Active)
    {
        return Err("inactive or rebound dMsg record".into());
    }
    let r = view.formal.ok_or("missing dMsg record")?;
    let expected_seq_no = r.seq_no.checked_sub(1).ok_or("invalid zero dMsg seq_no")?;
    validate(
        &expected.collection_slug,
        &RecordInput {
            record_key: key.to_vec().into(),
            expected_seq_no,
            schema_id: r.schema_id,
            expires_at_unix_ms: r.expires_at_unix_ms,
            attrs: r.attrs,
            body: r.body,
        },
    )
}

/// Read-only comparison during an isolated migration rehearsal. The caller supplies
/// an independently authenticated legacy reader. No backend is silently promoted.
pub fn compare_with_legacy(
    client: &LocalClient<'_>,
    expected: &CollectionRef,
    key: &[u8],
    min_height: u64,
    legacy: impl FnOnce(&str, &[u8]) -> Result<Entry, String>,
) -> Result<Entry, String> {
    let original = legacy(&expected.collection_slug, key)?;
    let verified = read(client, expected, key, min_height)?;
    if original != verified {
        return Err("dMsg backend mismatch".into());
    }
    Ok(verified)
}
