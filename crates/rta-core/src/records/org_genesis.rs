//! Q3 test registry. Its two well-known descriptors exist at genesis, even
//! when application transactions are scheduled for a later block.
use super::*;

impl NamespaceOwner {
    pub fn is_ra(&self) -> bool {
        matches!(self,Self::SystemAuthority{authority_slug} if authority_slug=="ra")
    }
}

pub fn accreditation_ref() -> CollectionRef {
    system_ref(ACCREDITATIONS, 1)
}
pub fn audit_access_ref() -> CollectionRef {
    system_ref(AUDIT_ACCESS, 2)
}
fn system_ref(slug: &str, id: u64) -> CollectionRef {
    CollectionRef {
        ns_owner: NamespaceOwner::SystemAuthority {
            authority_slug: "ra".into(),
        },
        collection_slug: slug.into(),
        expected_instance_id: id,
        expected_policy_seq: 1,
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct RaAccreditationBody {
    #[cbor(key = 1)]
    pub accredited_countries_iso2: Vec<ByteArray<2>>,
    #[cbor(key = 2)]
    pub audit_framework_label: String,
    #[cbor(key = 3)]
    pub cps_document_sha256: ByteArray<32>,
    #[cbor(key = 4)]
    pub audit_seal_sha256: ByteArray<32>,
}

#[derive(Clone, Debug)]
pub struct RaGrant {
    pub slug: String,
    pub operator: AccountId,
    pub tier_mask: u64,
    pub global: bool,
    pub expires_at_unix_ms: u64,
    pub body: RaAccreditationBody,
}

#[derive(Clone, Debug)]
pub struct AuditGrant {
    pub ra_slug: String,
    pub auditor: AccountId,
    pub expires_at_unix_ms: u64,
}

impl RaGrant {
    fn validate(&self) -> Result<(), String> {
        let countries = &self.body.accredited_countries_iso2;
        if !valid_ra_slug(&self.slug)
            || self.operator.is_system_reserved()
            || !(1..=15).contains(&self.tier_mask)
            || self.global != countries.is_empty()
            || countries.windows(2).any(|w| w[0] >= w[1])
            || countries
                .iter()
                .any(|c| !c.iter().all(u8::is_ascii_uppercase))
            || !valid_label(&self.body.audit_framework_label, 128)
            || (self.tier_mask & TIER_VLEI_AGENT != 0
                && self.body.audit_framework_label != "GLEIF-QVI-2.0")
        {
            return Err("invalid RA accreditation".into());
        }
        Ok(())
    }
    pub(super) fn from_record(
        row: &AppRecordValueWire,
        slug: &str,
        operator: AccountId,
        now: u64,
    ) -> Result<Self, String> {
        let r = &row.record;
        let [ScalarAttr::Account { id }, ScalarAttr::Uint64 { val: mask }, ScalarAttr::Uint64 { val: global }] =
            r.attrs.as_slice()
        else {
            return Err("invalid RA attributes".into());
        };
        if row.ns_owner != accreditation_ref().ns_owner
            || row.collection_slug != ACCREDITATIONS
            || row.instance_id != 1
            || row.slot_kind != FORMAL_SLOT
            || row.record_key.as_slice() != slug.as_bytes()
            || *id != operator
            || *global > 1
            || *r.schema_id != SCHEMA_RA_ACCRED_V1
            || !r.revocable
            || r.seq_no != 1
            || r.updated_at_unix_ms > now
            || !r.active_at(now)
        {
            return Err("mismatched or inactive RA accreditation".into());
        }
        let grant = Self {
            slug: slug.into(),
            operator,
            tier_mask: *mask,
            global: *global == 1,
            expires_at_unix_ms: r.expires_at_unix_ms,
            body: canonical_body(&r.body)?,
        };
        grant.validate()?;
        Ok(grant)
    }
    pub(super) fn permits(&self, tier: u64, dn: &VerifiedOrgSubjectDn) -> Result<(), String> {
        if self.tier_mask & tier != tier
            || !self.global
                && std::iter::once(&dn.country_iso2)
                    .chain(dn.jurisdiction_country_iso2.iter())
                    .any(|c| {
                        self.body
                            .accredited_countries_iso2
                            .binary_search(c)
                            .is_err()
                    })
        {
            return Err("RA tier or jurisdiction denied".into());
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Cbor)]
pub struct OrgTestSchedule {
    #[cbor(key = 1)]
    pub activation_height: u64,
    #[cbor(key = 2)]
    pub sponsor: AccountId,
    #[cbor(key = 3)]
    pub revokers: [AccountId; 5],
    #[cbor(key = 4)]
    pub registry_digest: ByteArray<32>,
}

impl OrgTestSchedule {
    pub(super) fn validate(&self, q: RecordsEconomics) -> Result<(), String> {
        if !q.q2_active(self.activation_height)
            || q.next_collection_instance_id < 3
            || self.sponsor.is_system_reserved()
            || self.revokers.iter().any(|a| a.is_system_reserved())
            || self.revokers.windows(2).any(|w| w[0] >= w[1])
        {
            return Err("invalid organization test schedule".into());
        }
        Ok(())
    }
    fn table(&self, reference: CollectionRef) -> AppCollectionSpec {
        use GuardNode::*;
        let mut nodes = self
            .revokers
            .iter()
            .map(|account| AccountSigned {
                subject: SubjectRef::PinnedAccount { account: *account },
                require_pq: true,
            })
            .collect::<Vec<_>>();
        nodes.push(ThresholdKOfN {
            k: 3,
            children: (0..5).collect(),
        });
        let audit = reference.collection_slug == AUDIT_ACCESS;
        let schema_id = ByteArray::new(if audit {
            SCHEMA_AUDIT_ACCESS_V1
        } else {
            SCHEMA_RA_ACCRED_V1
        });
        let read = audit.then(|| {
            VerifyGuard::new(vec![
                DepRecordActive {
                    dep_idx: 0,
                    expected_ns_owner: None,
                    expected_collection_slug: AUDIT_ACCESS.into(),
                    expected_instance_id: reference.expected_instance_id,
                    expected_policy_seq: 1,
                    pinned_record_key: None,
                    expected_schema_id: Some(schema_id),
                },
                CallerMatches {
                    subject: SubjectRef::RecordAttrAccount {
                        source: RecordSource::ReadDep { dep_idx: 0 },
                        attr_slot: 0,
                    },
                },
                TkdSubIdPrefixAttr {
                    dep_idx: 0,
                    attr_slot: 1,
                    delimiter: b'/',
                },
                AllOf {
                    children: vec![0, 1, 2],
                },
            ])
        });
        AppCollectionSpec {
            storage_bytes_per_gas: 0,
            version: 1,
            ns_owner: reference.ns_owner,
            collection_slug: reference.collection_slug,
            mutation_mode: MutationMode::RevocableClaim,
            bond_mode: BondAccountingMode::CollectionVault,
            vault_bond_gas: 0,
            vault_sponsor: self.sponsor,
            max_record_bytes: MAX_APP_RECORD_WIRE_BYTES as u16,
            write_guard: VerifyGuard::new(vec![EnforceSchema {
                schema_id,
                required_attr_kinds: if audit { vec![2, 4] } else { vec![2, 1, 1] },
            }]),
            revoke_or_delete_guard: Some(VerifyGuard::new(nodes)),
            veto_guard: None,
            tkd_read_guard: read,
            spec_locked_bond_gas: 0,
            active_record_count: 0,
            instance_id: reference.expected_instance_id,
            policy_seq: 1,
            allocated_record_bond_gas: 0,
            module: None,
            bound_weight_slot: None,
            total_active_weight: 0,
            fixed_template_id: None,
        }
    }

    pub(super) fn check_table(&self, s: &AppCollectionSpec) -> Result<(), String> {
        let mut expected = self.table(if s.collection_slug == ACCREDITATIONS {
            accreditation_ref()
        } else {
            audit_access_ref()
        });
        expected.spec_locked_bond_gas = s.spec_locked_bond_gas;
        expected.vault_bond_gas = s.vault_bond_gas;
        expected.active_record_count = s.active_record_count;
        expected.allocated_record_bond_gas = s.allocated_record_bond_gas;
        if expected != *s {
            return Err("modified genesis RA descriptor".into());
        }
        Ok(())
    }

    pub(super) fn validate_rows(
        &self,
        rows: &BTreeMap<Hash256, AppValue>,
        accounts: &[AccountState],
        height: u64,
        g2: Option<G2Schedule>,
    ) -> Result<(), String> {
        let pq = accounts
            .iter()
            .filter_map(|a| a.pq_lock.then_some(a.account_id))
            .collect::<BTreeSet<_>>();
        if self.revokers.iter().any(|id| !pq.contains(id)) {
            return Err("missing PQ-locked revoker".into());
        }
        for r in [accreditation_ref(), audit_access_ref()] {
            if !matches!(rows.get(&r.key()?), Some(AppValue::Collection(_))) {
                return Err("missing genesis RA descriptor".into());
            }
        }
        let mut operators = BTreeSet::new();
        let mut auditors = Vec::new();
        for v in rows.values() {
            match v {
                AppValue::Record(row) if row.ns_owner.is_ra() => {
                    let r = &row.record;
                    if let RecordLifecycleStatus::Revoked { .. } = r.status {
                        if r.updated_at_height < self.activation_height || r.seq_no != 2 {
                            return Err("invalid RA revocation".into());
                        }
                        continue;
                    }
                    if (r.updated_at_height != 0
                        && g2.is_none_or(|cfg| r.updated_at_height < cfg.activation_height))
                        || r.seq_no != 1
                    {
                        return Err("RA writes require genesis".into());
                    }
                    if row.collection_slug == ACCREDITATIONS {
                        let Some(ScalarAttr::Account { id }) = r.attrs.first() else {
                            return Err("missing RA operator".into());
                        };
                        let slug =
                            std::str::from_utf8(&row.record_key).map_err(|e| e.to_string())?;
                        RaGrant::from_record(row, slug, *id, r.updated_at_unix_ms)?;
                        if !pq.contains(id) || !operators.insert(*id) {
                            return Err("duplicate or unlocked RA".into());
                        }
                    } else {
                        let [ScalarAttr::Account { id }, ScalarAttr::ShortAscii { text }] =
                            r.attrs.as_slice()
                        else {
                            return Err("invalid audit attributes".into());
                        };
                        if !r.body.is_empty()
                            || *r.schema_id != SCHEMA_AUDIT_ACCESS_V1
                            || !pq.contains(id)
                            || !valid_ra_slug(text)
                            || row.record_key.as_slice() != format!("{text}:{id}").as_bytes()
                        {
                            return Err("invalid audit grant".into());
                        }
                        auditors.push(text);
                    }
                }
                AppValue::Collection(c) if c.spec.fixed_template_id.is_some() => {
                    let t = c.spec.org_template()?;
                    let Some(AppValue::Record(ra)) = rows.get(&t.ra_key()?) else {
                        return Err("unknown template operator".into());
                    };
                    if ra.record.attrs.first()
                        != Some(&ScalarAttr::Account {
                            id: c.spec.ns_owner.account()?,
                        })
                    {
                        return Err("wrong template operator".into());
                    }
                }
                AppValue::Record(row)
                    if !row.ns_owner.is_ra()
                        && matches!(rows.get(&app_collection_state_key(&row.ns_owner,&row.collection_slug)?),Some(AppValue::Collection(c)) if c.spec.fixed_template_id.is_some()) =>
                {
                    let r = &row.record;
                    if r.updated_at_height < self.activation_height {
                        return Err("premature organization claim".into());
                    }
                    if matches!(r.status, RecordLifecycleStatus::Active) {
                        decode_claim(&r.attrs, &r.body, r.schema_id, row.ns_owner.account()?)?;
                        if !(1..=ORG_MAX_TTL_MS)
                            .contains(&r.expires_at_unix_ms.saturating_sub(r.updated_at_unix_ms))
                        {
                            return Err("invalid claim TTL".into());
                        }
                    }
                }
                _ => {}
            }
        }
        for slug in auditors {
            if !rows.contains_key(&OrgTemplate::new(slug.clone()).ra_key()?) {
                return Err("unknown audit authority".into());
            }
        }
        if height == 0 && (operators.is_empty() || registry_digest(rows)? != self.registry_digest) {
            return Err("wrong organization genesis rows".into());
        }
        Ok(())
    }
}

fn registry_digest(rows: &BTreeMap<Hash256, AppValue>) -> Result<ByteArray<32>, String> {
    use sha3::{Digest, Sha3_256};
    let mut h = Sha3_256::new();
    h.update(b"RTA-ORG-TEST-GENESIS-V1|");
    for v in rows.values() {
        if matches!(v,AppValue::Collection(r) if r.spec.ns_owner.is_portal()||r.spec.ns_owner.is_gov())
            || matches!(v,AppValue::Record(r) if r.ns_owner.is_gov())
        {
            continue;
        }
        let bytes = v.encode()?;
        h.update((bytes.len() as u64).to_be_bytes());
        h.update(bytes);
    }
    Ok(ByteArray::new(h.finalize().into()))
}

impl crate::chain_kernel::ChainLedgerSnapshot {
    /// Install the signed test registry before sealing height zero. Lock
    /// existing sponsor Gas for all descriptors and rows atomically.
    pub fn schedule_records_q3(
        &mut self,
        activation_height: u64,
        sponsor: AccountId,
        mut revokers: [AccountId; 5],
        authorities: &[RaGrant],
        auditors: &[AuditGrant],
    ) -> Result<(), String> {
        let mut q = self.records.ok_or("schedule Q2 first")?;
        if !self.is_unsealed_genesis()
            || self.height != 0
            || q.q3.is_some()
            || q.next_collection_instance_id != 1
            || !q.q2_active(activation_height)
            || authorities.is_empty()
        {
            return Err("Q3 requires an unsealed test genesis after Q2".into());
        }
        revokers.sort();
        let mut schedule = OrgTestSchedule {
            activation_height,
            sponsor,
            revokers,
            registry_digest: [0; 32].into(),
        };
        let mut rows = BTreeMap::new();
        let mut locked = 0u64;
        for reference in [accreditation_ref(), audit_access_ref()] {
            let mut spec = schedule.table(reference.clone());
            let mut add = |key: Vec<u8>,
                           schema: Hash256,
                           attrs: Vec<ScalarAttr>,
                           body: Vec<u8>,
                           expiry: u64|
             -> Result<(), String> {
                if expiry != 0 && expiry <= self.last_block_timestamp_ms {
                    return Err("expired genesis grant".into());
                }
                let row = AppValue::Record(AppRecordValueWire {
                    ns_owner: reference.ns_owner.clone(),
                    collection_slug: reference.collection_slug.clone(),
                    instance_id: reference.expected_instance_id,
                    slot_kind: FORMAL_SLOT,
                    record_key: key.into(),
                    cache: AppWireCache::default(),
                    record: AppStateRecord {
                        storage_bytes_per_gas: 0,
                        schema_id: schema.into(),
                        seq_no: 1,
                        status: RecordLifecycleStatus::Active,
                        updated_at_unix_ms: self.last_block_timestamp_ms,
                        updated_at_height: 0,
                        updated_at_tx_idx: 0,
                        expires_at_unix_ms: expiry,
                        attrs,
                        body: body.into(),
                        locked_bond_gas: 0,
                        bond_payer: None,
                        module_role: None,
                        revocable: true,
                    },
                })
                .priced()?;
                spec.check_size(&row)?;
                spec.active_record_count = spec
                    .active_record_count
                    .checked_add(1)
                    .ok_or("row count overflow")?;
                spec.allocated_record_bond_gas = spec
                    .allocated_record_bond_gas
                    .checked_add(row.bond())
                    .ok_or("grant bond overflow")?;
                if rows.insert(row.key()?, row).is_some() {
                    return Err("duplicate genesis grant".into());
                }
                Ok(())
            };
            if reference.collection_slug == ACCREDITATIONS {
                for a in authorities {
                    a.validate()?;
                    add(
                        a.slug.as_bytes().to_vec(),
                        SCHEMA_RA_ACCRED_V1,
                        vec![
                            ScalarAttr::Account { id: a.operator },
                            ScalarAttr::Uint64 { val: a.tier_mask },
                            ScalarAttr::Uint64 {
                                val: u64::from(a.global),
                            },
                        ],
                        encode(&a.body)?,
                        a.expires_at_unix_ms,
                    )?;
                }
            } else {
                for a in auditors {
                    add(
                        format!("{}:{}", a.ra_slug, a.auditor).into_bytes(),
                        SCHEMA_AUDIT_ACCESS_V1,
                        vec![
                            ScalarAttr::Account { id: a.auditor },
                            ScalarAttr::ShortAscii {
                                text: a.ra_slug.clone(),
                            },
                        ],
                        vec![],
                        a.expires_at_unix_ms,
                    )?;
                }
            }
            let desc = AppValue::Collection(AppCollectionValueWire::new(spec)).priced()?;
            let AppValue::Collection(v) = &desc else {
                unreachable!()
            };
            locked = locked
                .checked_add(v.spec.total_bond()?)
                .ok_or("registry bond overflow")?;
            rows.insert(desc.key()?, desc);
        }
        schedule.registry_digest = registry_digest(&rows)?;
        q.q3 = Some(schedule);
        q.next_collection_instance_id = 3;
        q.locked_storage_gas_supply = locked;
        q.validate(0, self.total_gas_supply)?;
        schedule.validate_rows(&rows, &self.accounts, 0, None)?;
        let bytes = rows
            .values()
            .map(|v| v.encode().map(ByteBuf::from))
            .collect::<Result<Vec<_>, _>>()?;
        let payer = self
            .accounts
            .iter_mut()
            .find(|a| a.account_id == sponsor)
            .ok_or("missing registry sponsor")?;
        payer.consume_gas(locked)?;
        payer.locked_storage_gas = locked;
        self.app_rows = bytes;
        self.records = Some(q);
        Ok(())
    }
}
