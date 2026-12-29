//! Resolve the same three leaves on the ledger overlay and on the signer's
//! certified Current root. The two system references are genesis constants.
use super::*;
use crate::x509::CertProfile;
use sha3::{Digest, Sha3_256};

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct OrgClaimInputRef {
    #[cbor(key = 1)]
    pub ra_slug: String,
    #[cbor(key = 2)]
    pub org_claims: CollectionRef,
    #[cbor(key = 3)]
    pub accreditation_ref: CollectionRef,
    #[cbor(key = 4)]
    pub claim_key: ByteBuf,
    #[cbor(key = 5)]
    pub claim_seq_no: u64,
    #[cbor(key = 6)]
    pub tier_code: u64,
    /// A swept key can start again at sequence one within the same instance.
    #[cbor(key = 7)]
    pub claim_digest: ByteArray<32>,
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct OrgClaimOrderRef {
    #[cbor(key = 1)]
    pub ra_slug: String,
    #[cbor(key = 2)]
    pub ra_account: AccountId,
    #[cbor(key = 3)]
    pub claim_key: ByteBuf,
    #[cbor(key = 4)]
    pub tier_code: u64,
    #[cbor(key = 5)]
    pub claim_expires_at_unix_ms: u64,
    #[cbor(key = 6)]
    pub verified_dn: VerifiedOrgSubjectDn,
    #[cbor(key = 7)]
    pub org_claims_instance_id: u64,
    #[cbor(key = 8)]
    pub org_claims_policy_seq: u64,
    #[cbor(key = 9)]
    pub template_id: ByteArray<32>,
    #[cbor(key = 10)]
    pub accreditation_ref: CollectionRef,
    #[cbor(key = 11)]
    pub claim_seq_no: u64,
    #[cbor(key = 12)]
    pub claim_digest: ByteArray<32>,
}

pub fn claim_digest(record: &AppStateRecord) -> Result<ByteArray<32>, String> {
    let mut h = Sha3_256::new();
    h.update(b"RTA-ORG-CLAIM-V1|");
    h.update(encode(record)?);
    Ok(ByteArray::new(h.finalize().into()))
}

impl OrgClaimInputRef {
    pub fn state_keys(&self) -> Result<[Hash256; 3], String> {
        let c = &self.org_claims;
        c.ns_owner.account()?;
        if !valid_ra_slug(&self.ra_slug)
            || self.accreditation_ref != accreditation_ref()
            || c.collection_slug != ORG_CLAIMS
            || c.expected_instance_id <= 2
            || c.expected_policy_seq != 1
            || self.claim_seq_no == 0
            || !matches!(self.tier_code, 1 | 2 | 4 | 8)
        {
            return Err("invalid organization claim reference".into());
        }
        Ok([
            self.accreditation_ref
                .record_key(FORMAL_SLOT, self.ra_slug.as_bytes())?,
            c.key()?,
            c.record_key(FORMAL_SLOT, &self.claim_key)?,
        ])
    }

    pub fn resolve(
        &self,
        caller: AccountId,
        height: u64,
        now: u64,
        mut lookup: impl FnMut(&Hash256) -> Result<AppValue, String>,
    ) -> Result<OrgClaimOrderRef, String> {
        let [ra, descriptor, claim] = self.state_keys()?;
        let operator = self.org_claims.ns_owner.account()?;
        let AppValue::Record(ra) = lookup(&ra)? else {
            return Err("missing accreditation record".into());
        };
        if ra.record.updated_at_height > height {
            return Err("future accreditation".into());
        }
        let grant = RaGrant::from_record(&ra, &self.ra_slug, operator, now)?;
        let AppValue::Collection(collection) = lookup(&descriptor)? else {
            return Err("missing organization descriptor".into());
        };
        let s = collection.spec;
        let template = s.org_template()?;
        if s.ns_owner != self.org_claims.ns_owner
            || s.instance_id != self.org_claims.expected_instance_id
            || s.policy_seq != self.org_claims.expected_policy_seq
            || template.ra_slug != self.ra_slug
            || s.active_record_count == 0
        {
            return Err("stale organization collection".into());
        }
        let AppValue::Record(row) = lookup(&claim)? else {
            return Err("missing organization claim".into());
        };
        let r = &row.record;
        if row.ns_owner != s.ns_owner
            || row.collection_slug != s.collection_slug
            || row.slot_kind != FORMAL_SLOT
            || row.instance_id != s.instance_id
            || row.record_key != self.claim_key
            || !r.revocable
            || r.bond_payer.is_some()
            || r.seq_no != self.claim_seq_no
            || r.updated_at_height == 0
            || r.updated_at_height > height
            || r.updated_at_unix_ms > now
            || !r.active_at(now)
            || !(1..=ORG_MAX_TTL_MS)
                .contains(&r.expires_at_unix_ms.saturating_sub(r.updated_at_unix_ms))
            || claim_digest(r)? != self.claim_digest
        {
            return Err("stale, expired or revoked organization claim".into());
        }
        let (subscriber, tier, verified_dn) =
            decode_claim(&r.attrs, &r.body, r.schema_id, operator)?;
        if subscriber != caller || tier != self.tier_code {
            return Err("organization subscriber or tier mismatch".into());
        }
        grant.permits(tier, &verified_dn)?;
        Ok(OrgClaimOrderRef {
            ra_slug: self.ra_slug.clone(),
            ra_account: operator,
            claim_key: self.claim_key.clone(),
            tier_code: tier,
            claim_expires_at_unix_ms: r.expires_at_unix_ms,
            verified_dn,
            org_claims_instance_id: s.instance_id,
            org_claims_policy_seq: s.policy_seq,
            template_id: template.id(operator)?,
            accreditation_ref: self.accreditation_ref.clone(),
            claim_seq_no: r.seq_no,
            claim_digest: self.claim_digest,
        })
    }
}

impl OrgClaimOrderRef {
    pub fn input(&self) -> OrgClaimInputRef {
        OrgClaimInputRef {
            ra_slug: self.ra_slug.clone(),
            org_claims: CollectionRef {
                ns_owner: NamespaceOwner::Account {
                    owner_account: self.ra_account,
                },
                collection_slug: ORG_CLAIMS.into(),
                expected_instance_id: self.org_claims_instance_id,
                expected_policy_seq: self.org_claims_policy_seq,
            },
            accreditation_ref: self.accreditation_ref.clone(),
            claim_key: self.claim_key.clone(),
            claim_seq_no: self.claim_seq_no,
            tier_code: self.tier_code,
            claim_digest: self.claim_digest,
        }
    }
    pub fn recheck(
        &self,
        caller: AccountId,
        height: u64,
        now: u64,
        lookup: impl FnMut(&Hash256) -> Result<AppValue, String>,
    ) -> Result<(), String> {
        if self.input().resolve(caller, height, now, lookup)? != *self {
            return Err("organization order changed".into());
        }
        Ok(())
    }
    pub fn validate_profile(&self, profile: CertProfile) -> Result<(), String> {
        use CertProfile::*;
        self.input().state_keys()?;
        self.verified_dn.validate(self.tier_code)?;
        if self.template_id != OrgTemplate::new(self.ra_slug.clone()).id(self.ra_account)?
            || !matches!(
                (self.tier_code, profile),
                (TIER_OV_TLS, EndEntityTlsServer | EndEntityMtlsDual)
                    | (TIER_EV_TLS, EndEntityTlsServer)
                    | (TIER_OV_CODE_SIGNING, EndEntityCodeSigning)
                    | (TIER_VLEI_AGENT, EndEntityTlsClient | EndEntityMtlsDual)
            )
        {
            return Err("invalid organization template or certificate profile".into());
        }
        Ok(())
    }

    pub fn check_sans(
        &self,
        caller: AccountId,
        profile: CertProfile,
        dns: &[String],
        uris: &[String],
    ) -> Result<(), String> {
        self.validate_profile(profile)?;
        if caller == self.ra_account || caller.is_system_reserved() {
            return Err("invalid subscriber".into());
        }
        let lei = self
            .verified_dn
            .lei
            .map(|l| format!("urn:lei:{}", String::from_utf8_lossy(l.as_slice())));
        for uri in uris {
            let is_lei = lei.as_ref() == Some(uri);
            if uri.to_ascii_lowercase().starts_with("urn:lei:") && !is_lei {
                return Err("unverified LEI URI".into());
            }
            if dns.is_empty()
                && !is_lei
                && !uri.split_once("://").is_some_and(|(scheme, rest)| {
                    crate::identity::is_account_scheme(scheme)
                        && rest.split('/').next() == Some(caller.to_base64url().as_str())
                })
            {
                return Err("organization URI does not belong to subscriber".into());
            }
        }
        if dns.is_empty()
            && (uris.is_empty()
                || !matches!(self.tier_code, TIER_OV_CODE_SIGNING | TIER_VLEI_AGENT))
        {
            return Err("missing authorized organization SAN".into());
        }
        Ok(())
    }
}

/// The optional override is reserved for pinned organization requests.
pub fn certificate_days(
    short: bool,
    days: Option<u16>,
    org: Option<&OrgClaimInputRef>,
    profile: CertProfile,
) -> Result<u64, String> {
    if let Some(r) = org {
        r.state_keys()?;
    } else if days.is_some() || profile == CertProfile::EndEntityCodeSigning {
        return Err("organization request required".into());
    }
    let days = days.unwrap_or(if short { 7 } else { 90 });
    if !matches!(days, 7 | 45 | 90) || short != (days <= 45) {
        return Err("ambiguous certificate validity".into());
    }
    Ok(days.into())
}

pub fn certificate_gas(days: u64) -> Result<u64, String> {
    use crate::chain_kernel::{GAS_COST_THRESHOLD_X509, GAS_COST_THRESHOLD_X509_SHORTLIVED};
    match days {
        7 | 45 => Ok(GAS_COST_THRESHOLD_X509_SHORTLIVED),
        90 => Ok(GAS_COST_THRESHOLD_X509),
        _ => Err("invalid validity tier".into()),
    }
}

/// `true` iff `paid_gas` is a price the congestion surge can charge for this validity tier
/// (`1x..=X509_MAX_SURGE_MULTIPLIER` of the base fee). The exact quote was enforced at admission.
pub fn certificate_gas_in_range(days: u64, paid_gas: u64) -> Result<bool, String> {
    let base = certificate_gas(days)?;
    Ok((base..=base * crate::chain_kernel::X509_MAX_SURGE_MULTIPLIER).contains(&paid_gas))
}

/// Named test profiles for a signed Simplex order. An ACME adapter must
/// finish domain validation before supplying the bound attestations.
pub fn organization_profile(name: &str) -> Result<(u64, CertProfile, u16), String> {
    use CertProfile::*;
    Ok(match name {
        "ov-tls-7d" => (TIER_OV_TLS, EndEntityTlsServer, 7),
        "ov-tls-45d" => (TIER_OV_TLS, EndEntityTlsServer, 45),
        "ov-tls-90d" => (TIER_OV_TLS, EndEntityTlsServer, 90),
        "ev-tls-7d" => (TIER_EV_TLS, EndEntityTlsServer, 7),
        "ev-tls-45d" => (TIER_EV_TLS, EndEntityTlsServer, 45),
        "ov-code-signing" => (TIER_OV_CODE_SIGNING, EndEntityCodeSigning, 90),
        "vlei-agent-mtls" => (TIER_VLEI_AGENT, EndEntityMtlsDual, 45),
        _ => return Err("unknown organization test profile".into()),
    })
}

/// Whether a named profile is priced as a short-lived certificate (`<= 45` days).
pub fn organization_shortlived(name: &str) -> Result<bool, String> {
    Ok(organization_profile(name)?.2 <= 45)
}

/// The CSR proves possession of its public key. Organization fields never
/// enter the request from the CSR, even if the applicant signed them.
///
/// `max_gas` is the most the applicant agrees to pay: take it from the live quote
/// ([`crate::wire_codec::GasQuoteView`]), not from the congestion ceiling.
pub fn organization_request_from_csr(
    name: &str,
    claim: OrgClaimInputRef,
    csr_der: &[u8],
    dacme_attestations: Vec<crate::pki_chain::DAcmeReplicaAttestation>,
    max_gas: u64,
) -> Result<SystemPrimitivePayload, String> {
    let (tier, profile, days) = organization_profile(name)?;
    if !certificate_gas_in_range(u64::from(days), max_gas)? {
        return Err(format!(
            "max_gas {max_gas} is not a price {name} can have (1x to {}x of the base fee)",
            crate::chain_kernel::X509_MAX_SURGE_MULTIPLIER
        ));
    }
    if claim.tier_code != tier {
        return Err("wrong organization tier".into());
    }
    claim.state_keys()?;
    let mut csr = crate::csr::parse_and_verify_mldsa65_csr(csr_der)?;
    crate::orders::canonical_sans(&mut csr.dns_sans, &mut csr.email_sans, &mut csr.uri_sans)?;
    crate::orders::required_order_domains(
        profile,
        &csr.dns_sans,
        &csr.email_sans,
        &csr.uri_sans,
        true,
    )?;
    let common_name =
        crate::orders::subject_common_name(&csr.subject.common_name, &csr.dns_sans, &csr.uri_sans)?;
    Ok(SystemPrimitivePayload::RequestThresholdX509Cert {
        org_claim_ref: Some(claim),
        validity_days_override: Some(days),
        shortlived: days <= 45,
        profile,
        uri_sans: csr.uri_sans,
        email_sans: csr.email_sans,
        common_name,
        dns_sans: csr.dns_sans,
        subject_pk: csr.subject_pk.into(),
        dacme_attestations,
        max_gas,
    })
}

/// Verify the two public record responses against one pinned Simplex head.
/// The holder RPC needs only the three membership paths selected by state_keys.
pub fn verify_organization_claim(
    chain: &str,
    trust: &crate::light_client::SimplexVerifierTrust<'_>,
    min_height: u64,
    input: &OrgClaimInputRef,
    subscriber: AccountId,
    accreditation: &AppProof,
    claims: &AppProof,
) -> Result<OrgClaimOrderRef, String> {
    let keys = input.state_keys()?;
    let (AppAnchor::Simplex { header: a, .. }, AppAnchor::Simplex { header: b, .. }) =
        (&accreditation.anchor, &claims.anchor)
    else {
        return Err("expected signed Simplex application proofs".into());
    };
    if a != b || a.height < min_height || trust.allow_unpinned {
        return Err("missing pin, stale or mixed application proofs".into());
    }
    let mut rows = BTreeMap::new();
    for (reference, key, proof) in [
        (
            &input.accreditation_ref,
            input.ra_slug.as_bytes(),
            accreditation,
        ),
        (&input.org_claims, input.claim_key.as_slice(), claims),
    ] {
        let query = AppQuery {
            owner: reference.ns_owner.clone(),
            slug: reference.collection_slug.clone(),
            key: Some(key.to_vec().into()),
        };
        let v = proof.verify(&query, chain, trust)?;
        let spec = v.collection.ok_or("missing descriptor")?;
        if spec.policy_seq != reference.expected_policy_seq
            || spec.instance_id != reference.expected_instance_id
        {
            return Err("wrong collection version".into());
        }
        let row = AppRecordValueWire {
            ns_owner: query.owner,
            collection_slug: query.slug,
            slot_kind: FORMAL_SLOT,
            record_key: key.to_vec().into(),
            record: v.formal.ok_or("missing claim or authority")?,
            instance_id: spec.instance_id,
            cache: AppWireCache::default(),
        };
        rows.insert(
            reference.key()?,
            AppValue::Collection(AppCollectionValueWire::new(spec)),
        );
        rows.insert(
            reference.record_key(FORMAL_SLOT, key)?,
            AppValue::Record(row),
        );
    }
    input.resolve(subscriber, a.height, a.timestamp_unix_ms, |k| {
        if !keys.contains(k) {
            return Err("unexpected organization proof key".into());
        }
        rows.remove(k)
            .ok_or_else(|| "missing organization evidence".into())
    })
}
