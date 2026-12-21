//! Fixed organization policy for explicitly configured Simplex test networks.
//! Ordinary templates and blueprints have no way to opt an existing table in.
use super::*;
use sha3::{Digest, Sha3_256};

pub const TIER_OV_TLS: u64 = 1;
pub const TIER_EV_TLS: u64 = 2;
pub const TIER_OV_CODE_SIGNING: u64 = 4;
pub const TIER_VLEI_AGENT: u64 = 8;
pub const ORG_MAX_TTL_MS: u64 = 397 * 86_400_000;
pub const ORG_CLAIMS: &str = "org-claims";
pub const ACCREDITATIONS: &str = "accreditations";
pub const AUDIT_ACCESS: &str = "audit-access";
pub const SCHEMA_RA_ACCRED_V1: Hash256 = [
    0xc7, 0x35, 0xa9, 0x63, 0xaf, 0xad, 0xbb, 0x40, 0x6f, 0x96, 0x8a, 0x58, 0x41, 0xf1, 0x2a, 0xa8,
    0xdc, 0xbe, 0x18, 0xe1, 0x34, 0x89, 0x15, 0xb5, 0x8a, 0xbd, 0x31, 0x8e, 0x38, 0xec, 0xcf, 0xb7,
];
pub const SCHEMA_ORG_CLAIM_V1: Hash256 = [
    0x82, 0x59, 0xd9, 0x82, 0xb9, 0x27, 0x8a, 0x09, 0x01, 0xb4, 0xb5, 0x9c, 0xaa, 0xa4, 0x90, 0x0a,
    0x7e, 0xc3, 0x71, 0x9c, 0x0f, 0xd4, 0xb1, 0xac, 0x58, 0xd0, 0x8c, 0x53, 0x97, 0x53, 0x96, 0x26,
];
pub const SCHEMA_AUDIT_ACCESS_V1: Hash256 = [
    0x59, 0x32, 0x6a, 0xd9, 0xa2, 0xd8, 0x05, 0x2a, 0x02, 0xab, 0xdd, 0x87, 0xf0, 0x72, 0xb6, 0x19,
    0x69, 0x9f, 0x33, 0x3c, 0xcf, 0x67, 0x78, 0x2a, 0xd6, 0x6e, 0x97, 0x41, 0xa9, 0xb1, 0x4c, 0xd1,
];

pub(super) fn canonical_body<T: serde::de::DeserializeOwned + serde::Serialize>(
    raw: &[u8],
) -> Result<T, String> {
    let v = cbor2::from_slice(raw).map_err(|e| e.to_string())?;
    if encode(&v)? != raw {
        return Err("noncanonical organization body".into());
    }
    Ok(v)
}

pub(super) fn valid_label(text: &str, max: usize) -> bool {
    !text.trim().is_empty() && text.chars().count() <= max && !text.chars().any(char::is_control)
}
pub(super) fn valid_ra_slug(s: &str) -> bool {
    (3..=32).contains(&s.len())
        && !s.starts_with('-')
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct VerifiedOrgSubjectDn {
    #[cbor(key = 1)]
    pub organization_name: String,
    #[cbor(key = 2)]
    pub country_iso2: ByteArray<2>,
    #[cbor(key = 3)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state_or_province: Option<String>,
    #[cbor(key = 4)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub locality_name: Option<String>,
    #[cbor(key = 5)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registration_number: Option<String>,
    #[cbor(key = 6)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub business_category: Option<String>,
    #[cbor(key = 7)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jurisdiction_country_iso2: Option<ByteArray<2>>,
    #[cbor(key = 8)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jurisdiction_state_or_province: Option<String>,
    #[cbor(key = 9)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jurisdiction_locality_name: Option<String>,
    #[cbor(key = 10)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lei: Option<ByteArray<20>>,
}

impl VerifiedOrgSubjectDn {
    pub fn validate(&self, tier: u64) -> Result<(), String> {
        let country = |c: &ByteArray<2>| c.iter().all(u8::is_ascii_uppercase);
        if !valid_label(&self.organization_name, 64)
            || !country(&self.country_iso2)
            || self
                .jurisdiction_country_iso2
                .as_ref()
                .is_some_and(|c| !country(c))
            || self.state_or_province.is_none() && self.locality_name.is_none()
            || [
                &self.state_or_province,
                &self.locality_name,
                &self.jurisdiction_state_or_province,
                &self.jurisdiction_locality_name,
            ]
            .into_iter()
            .flatten()
            .any(|s| !valid_label(s, 128))
            || self.registration_number.as_ref().is_some_and(|s| {
                !valid_label(s, 64) || !crate::x509::is_valid_rfc5280_printable_string(s)
            })
            || self.business_category.as_deref().is_some_and(|s| {
                !matches!(
                    s,
                    "Private Organization"
                        | "Government Entity"
                        | "Business Entity"
                        | "Non-Commercial Entity"
                )
            })
        {
            return Err("invalid organization subject".into());
        }
        let jurisdiction = self.jurisdiction_country_iso2.is_some();
        if !jurisdiction
            && (self.jurisdiction_state_or_province.is_some()
                || self.jurisdiction_locality_name.is_some())
        {
            return Err("missing jurisdiction country".into());
        }
        match tier {
            TIER_OV_TLS | TIER_OV_CODE_SIGNING
                if !jurisdiction && self.business_category.is_none() => {}
            TIER_EV_TLS
                if jurisdiction
                    && self.registration_number.is_some()
                    && self.business_category.is_some() => {}
            TIER_VLEI_AGENT if self.lei.is_some() => {}
            _ => return Err("organization tier or required subject fields mismatch".into()),
        }
        if let Some(lei) = &self.lei {
            crate::x509::validate_iso17442_lei(lei)?;
        }
        Ok(())
    }

    pub fn claim(
        &self,
        key: ByteBuf,
        expected_seq_no: u64,
        subscriber: AccountId,
        tier: u64,
        dossier: Hash256,
        expires_at_unix_ms: u64,
    ) -> Result<RecordInput, String> {
        self.validate(tier)?;
        if subscriber.is_system_reserved()
            || !(1..=128).contains(&key.len())
            || expires_at_unix_ms == 0
            || dossier == [0; 32]
        {
            return Err("invalid organization claim".into());
        }
        Ok(RecordInput {
            record_key: key,
            expected_seq_no,
            schema_id: SCHEMA_ORG_CLAIM_V1.into(),
            expires_at_unix_ms,
            attrs: vec![
                ScalarAttr::Account { id: subscriber },
                ScalarAttr::Uint64 { val: tier },
                ScalarAttr::ShortAscii {
                    text: String::from_utf8(self.country_iso2.to_vec())
                        .map_err(|e| e.to_string())?,
                },
                ScalarAttr::Bytes32 {
                    digest: dossier.into(),
                },
            ],
            body: encode(self)?.into(),
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct OrgTemplate {
    #[cbor(key = 1)]
    pub ra_slug: String,
    #[cbor(key = 2)]
    pub accreditation_ref: CollectionRef,
}

impl OrgTemplate {
    pub fn new(ra_slug: String) -> Self {
        Self {
            ra_slug,
            accreditation_ref: accreditation_ref(),
        }
    }
    pub fn ra_key(&self) -> Result<Hash256, String> {
        if !valid_ra_slug(&self.ra_slug) || self.accreditation_ref != accreditation_ref() {
            return Err("invalid genesis accreditation reference".into());
        }
        self.accreditation_ref
            .record_key(FORMAL_SLOT, self.ra_slug.as_bytes())
    }

    pub fn policy(&self, operator: AccountId) -> Result<CollectionPolicy, String> {
        use GuardNode::*;
        self.ra_key()?;
        let ra = SubjectRef::PinnedAccount { account: operator };
        let subscriber = |source| SubjectRef::RecordAttrAccount {
            source,
            attr_slot: 0,
        };
        let dep = |attr_slot| AttrOperand::RecordAttr {
            source: RecordSource::ReadDep { dep_idx: 0 },
            attr_slot,
        };
        let a = &self.accreditation_ref;
        Ok(CollectionPolicy {
            write: VerifyGuard {
                nodes: vec![
                    AccountSigned {
                        subject: ra,
                        require_pq: true,
                    },
                    AccountSigned {
                        subject: subscriber(RecordSource::TargetNew),
                        require_pq: false,
                    },
                    DepRecordActive {
                        dep_idx: 0,
                        expected_ns_owner: Some(a.ns_owner.clone()),
                        expected_collection_slug: a.collection_slug.clone(),
                        expected_instance_id: a.expected_instance_id,
                        expected_policy_seq: a.expected_policy_seq,
                        pinned_record_key: Some(self.ra_slug.as_bytes().to_vec().into()),
                        expected_schema_id: Some(SCHEMA_RA_ACCRED_V1.into()),
                    },
                    AttrCompare {
                        lhs: dep(0),
                        op: CompareOp::Eq,
                        rhs: AttrOperand::Literal {
                            value: ScalarAttr::Account { id: operator },
                        },
                    },
                    AttrCompare {
                        lhs: dep(1),
                        op: CompareOp::BitMaskAll,
                        rhs: AttrOperand::RecordAttr {
                            source: RecordSource::TargetNew,
                            attr_slot: 1,
                        },
                    },
                    MaxRecordTtlMs {
                        max_ttl_ms: ORG_MAX_TTL_MS,
                    },
                    EnforceSchema {
                        schema_id: SCHEMA_ORG_CLAIM_V1.into(),
                        required_attr_kinds: vec![2, 1, 4, 3],
                    },
                    AllOf {
                        children: (0..7).collect(),
                    },
                ],
            },
            revoke_or_delete: Some(VerifyGuard {
                nodes: vec![
                    AccountSigned {
                        subject: ra,
                        require_pq: false,
                    },
                    AccountSigned {
                        subject: subscriber(RecordSource::TargetCurrent),
                        require_pq: false,
                    },
                    AnyOf {
                        children: vec![0, 1],
                    },
                ],
            }),
            veto: None,
            vetkd_read_guard: None,
        })
    }

    pub fn id(&self, operator: AccountId) -> Result<ByteArray<32>, String> {
        let mut hash = Sha3_256::new();
        hash.update(b"QTN-ORG-CLAIMS-TEMPLATE-V1|");
        hash.update(encode(&(
            1u8,
            operator,
            self,
            ORG_CLAIMS,
            MutationMode::RevocableClaim,
            BondAccountingMode::CollectionVault,
            self.policy(operator)?,
            ByteArray::new(SCHEMA_ORG_CLAIM_V1),
        ))?);
        Ok(ByteArray::new(hash.finalize().into()))
    }

    pub(super) fn check_grant(
        &self,
        operator: AccountId,
        deps: &[ReadSlot<'_>],
        now: u64,
    ) -> Result<RaGrant, String> {
        let [slot] = deps else {
            return Err("expected one RA dependency".into());
        };
        if slot.collection != &self.accreditation_ref || slot.key != self.ra_key()? {
            return Err("wrong RA dependency".into());
        }
        RaGrant::from_record(
            slot.record.ok_or("missing RA grant")?,
            &self.ra_slug,
            operator,
            now,
        )
    }
}

impl AppCollectionSpec {
    pub fn org_template(&self) -> Result<OrgTemplate, String> {
        let operator = self.ns_owner.account()?;
        let Some(GuardNode::DepRecordActive {
            pinned_record_key: Some(key),
            ..
        }) = self.write_guard.nodes.get(2)
        else {
            return Err("expected fixed organization template".into());
        };
        let template =
            OrgTemplate::new(String::from_utf8(key.to_vec()).map_err(|e| e.to_string())?);
        let policy = template.policy(operator)?;
        if self.collection_slug != ORG_CLAIMS
            || self.policy_seq != 1
            || self.instance_id <= 2
            || self.mutation_mode != MutationMode::RevocableClaim
            || self.bond_mode != BondAccountingMode::CollectionVault
            || self.max_record_bytes as usize != MAX_APP_RECORD_WIRE_BYTES
            || self.fixed_template_id != Some(template.id(operator)?)
            || self.write_guard != policy.write
            || self.revoke_or_delete_guard != policy.revoke_or_delete
            || self.veto_guard.is_some()
            || self.vetkd_read_guard.is_some()
        {
            return Err("noncanonical organization template".into());
        }
        Ok(template)
    }

    pub(super) fn validate_fixed_template(&self) -> Result<(), String> {
        if self.ns_owner.is_ra() {
            if self.fixed_template_id.is_some()
                || !matches!(self.collection_slug.as_str(), ACCREDITATIONS | AUDIT_ACCESS)
            {
                return Err("unregistered system template".into());
            }
        } else if self.fixed_template_id.is_some() {
            self.org_template()?;
        }
        Ok(())
    }
}

pub(super) fn decode_claim(
    attrs: &[ScalarAttr],
    body: &[u8],
    schema: ByteArray<32>,
    ra: AccountId,
) -> Result<(AccountId, u64, VerifiedOrgSubjectDn), String> {
    let [ScalarAttr::Account { id }, ScalarAttr::Uint64 { val: tier }, ScalarAttr::ShortAscii { text }, ScalarAttr::Bytes32 { digest }] =
        attrs
    else {
        return Err("invalid claim attributes".into());
    };
    let dn: VerifiedOrgSubjectDn = canonical_body(body)?;
    dn.validate(*tier)?;
    if *schema != SCHEMA_ORG_CLAIM_V1
        || text.as_bytes() != dn.country_iso2.as_slice()
        || *id == ra
        || id.is_system_reserved()
        || **digest == [0; 32]
    {
        return Err("organization subscriber, country, dossier or schema mismatch".into());
    }
    Ok((*id, *tier, dn))
}
