//! Explicitly funded test-genesis release log. A verifier must pin the
//! schedule and a fresh finality anchor independently of the downloaded UI.
use super::*;
use sha2::{Digest, Sha256};
pub const PORTAL_SLUG: &str = "releases";
pub const PORTAL_DELAY_MS: u64 = 86_400_000;
/// Maximum additional federated Related Origins + native mobile app Passkey origins (`RFC-005` §8.1).
pub const MAX_FEDERATED_PORTAL_ORIGINS: usize = 8;

/// Copyable fixed-capacity set of authorized federated WebAuthn Related Origins and native
/// mobile app Passkey origin SHA-256 digests (`RFC-005` §8.1).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Cbor)]
pub struct PortalFederatedOrigins {
    #[cbor(key = 1)]
    pub count: u8,
    #[cbor(key = 2)]
    pub origin_sha256s: [ByteArray<32>; MAX_FEDERATED_PORTAL_ORIGINS],
}

impl PortalFederatedOrigins {
    pub fn from_origins(primary_origin_sha256: &Hash256, origins: &[&str]) -> Result<Option<Self>, String> {
        if origins.is_empty() {
            return Ok(None);
        }
        if origins.len() > MAX_FEDERATED_PORTAL_ORIGINS {
            return Err(format!(
                "too many federated portal origins: {} > {}",
                origins.len(),
                MAX_FEDERATED_PORTAL_ORIGINS
            ));
        }
        let mut hashes = Vec::with_capacity(origins.len());
        for &orig in origins {
            let _ = validate_authorized_passkey_origin(orig)?;
            let h: Hash256 = Sha256::digest(orig.as_bytes()).into();
            if &h == primary_origin_sha256 {
                return Err("duplicate primary portal origin in federated list".into());
            }
            hashes.push(h);
        }
        hashes.sort_unstable();
        if hashes.windows(2).any(|w| w[0] == w[1]) {
            return Err("duplicate federated portal origin".into());
        }
        let mut arr = [ByteArray::new([0u8; 32]); MAX_FEDERATED_PORTAL_ORIGINS];
        for (i, h) in hashes.iter().enumerate() {
            arr[i] = ByteArray::new(*h);
        }
        Ok(Some(Self {
            count: hashes.len() as u8,
            origin_sha256s: arr,
        }))
    }

    pub fn validate(&self, primary_origin_sha256: Option<&Hash256>) -> Result<(), String> {
        let n = self.count as usize;
        if n == 0 || n > MAX_FEDERATED_PORTAL_ORIGINS {
            return Err("invalid PortalFederatedOrigins count".into());
        }
        for i in 0..n {
            let cur = &*self.origin_sha256s[i];
            if *cur == [0u8; 32] || primary_origin_sha256.is_some_and(|p| p == cur) {
                return Err("zero or duplicate primary digest in PortalFederatedOrigins".into());
            }
            if i > 0 && *self.origin_sha256s[i - 1] >= *cur {
                return Err("unsorted or duplicate PortalFederatedOrigins".into());
            }
        }
        for i in n..MAX_FEDERATED_PORTAL_ORIGINS {
            if *self.origin_sha256s[i] != [0u8; 32] {
                return Err("non-zero tail in PortalFederatedOrigins".into());
            }
        }
        Ok(())
    }

    #[inline]
    pub fn contains(&self, digest: &Hash256) -> bool {
        let n = (self.count as usize).min(MAX_FEDERATED_PORTAL_ORIGINS);
        self.origin_sha256s[..n]
            .binary_search_by(|probe| (**probe).cmp(digest))
            .is_ok()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Cbor)]
pub struct Q4Schedule {
    #[cbor(key = 1)]
    pub activation_height: u64,
    #[cbor(key = 2)]
    pub rp_id_sha256: ByteArray<32>,
    #[cbor(key = 3)]
    pub origin_sha256: ByteArray<32>,
    #[cbor(key = 4)]
    pub publishers: [AccountId; 5],
    #[cbor(key = 5)]
    pub sponsor: AccountId,
    #[cbor(key = 6)]
    pub instance_id: u64,
    #[cbor(key = 7)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub federated_origins: Option<PortalFederatedOrigins>,
}

impl NamespaceOwner {
    pub fn portal() -> Self {
        Self::SystemAuthority {
            authority_slug: "auth-portal".into(),
        }
    }
    pub fn is_portal(&self) -> bool {
        matches!(self,Self::SystemAuthority{authority_slug} if authority_slug=="auth-portal")
    }
}

impl Q4Schedule {
    pub fn releases(self) -> CollectionRef {
        CollectionRef {
            ns_owner: NamespaceOwner::portal(),
            collection_slug: PORTAL_SLUG.into(),
            expected_instance_id: self.instance_id,
            expected_policy_seq: 1,
        }
    }
    #[inline]
    pub fn allows_extra_origin(&self, digest: &Hash256) -> bool {
        self.federated_origins
            .as_ref()
            .is_some_and(|f| f.contains(digest))
    }

    pub(super) fn validate(self, q: RecordsEconomics) -> Result<(), String> {
        if !q.q2_active(self.activation_height)
            || self.instance_id != if q.q3.is_some() { 3 } else { 1 }
            || self.instance_id >= q.next_collection_instance_id
            || self.sponsor.is_system_reserved()
            || self.publishers.iter().any(|id| id.is_system_reserved())
            || self.publishers.windows(2).any(|w| w[0] >= w[1])
            || *self.rp_id_sha256 == [0; 32]
            || *self.origin_sha256 == [0; 32]
        {
            return Err("invalid Q4 test genesis".into());
        }
        if let Some(ref fed) = self.federated_origins {
            fed.validate(Some(&self.origin_sha256))?;
        }
        Ok(())
    }
    fn table(self) -> AppCollectionSpec {
        let guard = |k| {
            let mut nodes = self
                .publishers
                .iter()
                .map(|&account| GuardNode::AccountSigned {
                    subject: SubjectRef::PinnedAccount { account },
                    require_pq: true,
                })
                .collect::<Vec<_>>();
            nodes.push(GuardNode::ThresholdKOfN {
                children: (0..5).collect(),
                k,
            });
            VerifyGuard::new(nodes)
        };
        AppCollectionSpec {
            storage_bytes_per_gas: 0,
            version: 1,
            ns_owner: NamespaceOwner::portal(),
            collection_slug: PORTAL_SLUG.into(),
            mutation_mode: MutationMode::TimelockStaged {
                delay_ms: PORTAL_DELAY_MS,
            },
            bond_mode: BondAccountingMode::CollectionVault,
            vault_bond_gas: 128,
            vault_sponsor: self.sponsor,
            max_record_bytes: MAX_APP_RECORD_WIRE_BYTES as u16,
            write_guard: guard(3),
            veto_guard: Some(guard(1)),
            revoke_or_delete_guard: None,
            tkd_read_guard: None,
            spec_locked_bond_gas: 0,
            active_record_count: 0,
            instance_id: self.instance_id,
            policy_seq: 1,
            allocated_record_bond_gas: 0,
            module: None,
            bound_weight_slot: None,
            total_active_weight: 0,
            fixed_template_id: None,
        }
    }
    pub(super) fn check_table(self, s: &AppCollectionSpec) -> Result<(), String> {
        let mut expected = self.table();
        expected.spec_locked_bond_gas = s.spec_locked_bond_gas;
        expected.active_record_count = s.active_record_count;
        expected.vault_bond_gas = expected
            .vault_bond_gas
            .checked_sub(s.allocated_record_bond_gas)
            .ok_or("invalid portal reserve")?;
        expected.allocated_record_bond_gas = s.allocated_record_bond_gas;
        if &expected != s {
            return Err("incorrect portal descriptor".into());
        }
        Ok(())
    }
    pub(super) fn check_accounts(self, accounts: &[AccountState]) -> Result<(), String> {
        if self
            .publishers
            .iter()
            .any(|id| !accounts.iter().any(|a| a.account_id == *id && a.pq_lock))
        {
            return Err("portal publishers must be PQ-locked".into());
        }
        Ok(())
    }
    pub fn verify_release(
        self,
        proof: &AppProof,
        chain: &str,
        trust: &crate::light_client::SimplexVerifierTrust<'_>,
        min_height: u64,
        min_sequence: u64,
        assets: &BTreeMap<String, Vec<u8>>,
    ) -> Result<PortalRelease, String> {
        if trust.allow_unpinned {
            return Err("pinned release proof required".into());
        }
        let view = proof.verify(
            &AppQuery {
                owner: NamespaceOwner::portal(),
                slug: PORTAL_SLUG.into(),
                key: Some(ByteBuf::from(b"current".to_vec())),
            },
            chain,
            trust,
        )?;
        self.check_table(
            view.collection
                .as_ref()
                .ok_or("missing release descriptor")?,
        )?;
        let record = view.formal.as_ref().ok_or("missing formal release")?;
        if view.height < min_height.max(self.activation_height)
            || view.state != Some(AppRecordState::Active)
            || record.seq_no < min_sequence
            || !record.active_at(view.timestamp_ms)
        {
            return Err("stale or inactive portal release".into());
        }
        let manifest =
            PortalRelease::decode(record.seq_no, record.schema_id, &record.attrs, &record.body)?;
        if manifest.assets.len() != assets.len()
            || manifest.assets.iter().any(|a| {
                assets
                    .get(&a.path)
                    .is_none_or(|b| Hash256::from(Sha256::digest(b)) != *a.sha256)
            })
        {
            return Err("portal resource mismatch".into());
        }
        Ok(manifest)
    }
}

impl crate::chain_kernel::ChainLedgerSnapshot {
    pub fn schedule_records_q4(
        &mut self,
        activation_height: u64,
        sponsor: AccountId,
        publishers: [AccountId; 5],
        origin: &str,
    ) -> Result<(), String> {
        self.schedule_records_q4_federated(activation_height, sponsor, publishers, origin, &[])
    }

    pub fn schedule_records_q4_federated(
        &mut self,
        activation_height: u64,
        sponsor: AccountId,
        mut publishers: [AccountId; 5],
        origin: &str,
        extra_origins: &[&str],
    ) -> Result<(), String> {
        let mut q = self.records.ok_or("schedule Q2 first")?;
        if !self.unsealed_head()
            || self.height != 0
            || q.q4.is_some()
            || (q.q3.is_none() && !self.is_unsealed_genesis())
        {
            return Err("Q4 requires unsealed test genesis".into());
        }
        publishers.sort();
        let origin_hash: Hash256 = Sha256::digest(origin.as_bytes()).into();
        let federated_origins = PortalFederatedOrigins::from_origins(&origin_hash, extra_origins)?;
        let config = Q4Schedule {
            activation_height,
            sponsor,
            publishers,
            instance_id: q.next_collection_instance_id,
            rp_id_sha256: Hash256::from(Sha256::digest(https_host(origin)?.as_bytes())).into(),
            origin_sha256: origin_hash.into(),
            federated_origins,
        };
        config.check_accounts(&self.accounts)?;
        let value = AppValue::Collection(AppCollectionValueWire::new(config.table()))
        .priced()?;
        let AppValue::Collection(row) = &value else {
            unreachable!()
        };
        let bond = row.spec.total_bond()?;
        let bytes = value.encode()?;
        q.q4 = Some(config);
        q.next_collection_instance_id = q
            .next_collection_instance_id
            .checked_add(1)
            .ok_or("instance overflow")?;
        q.locked_storage_gas_supply = q
            .locked_storage_gas_supply
            .checked_add(bond)
            .ok_or("portal gas overflow")?;
        q.validate(0, self.total_gas_supply)?;
        let payer = self
            .accounts
            .iter_mut()
            .find(|a| a.account_id == sponsor)
            .ok_or("missing portal sponsor")?;
        let locked = payer
            .locked_storage_gas
            .checked_add(bond)
            .ok_or("sponsor overflow")?;
        payer.consume_gas(bond)?;
        payer.locked_storage_gas = locked;
        self.app_rows.push(bytes.into());
        self.records = Some(q);
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct PortalAsset {
    #[cbor(key = 1)]
    pub path: String,
    #[cbor(key = 2)]
    pub sha256: ByteArray<32>,
}
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct PortalRelease {
    #[cbor(key = 1)]
    pub sequence: u64,
    #[cbor(key = 2)]
    pub assets: Vec<PortalAsset>,
}
impl PortalRelease {
    pub fn schema() -> ByteArray<32> {
        Hash256::from(Sha256::digest(b"QTN-PQAUTH-PORTAL-V1")).into()
    }
    pub fn record(&self, expires_at_unix_ms: u64) -> Result<RecordInput, String> {
        let body = encode(self)?;
        Self::decode(self.sequence, Self::schema(), &[], &body)?;
        Ok(RecordInput {
            record_key: b"current".to_vec().into(),
            expected_seq_no: self.sequence - 1,
            schema_id: Self::schema(),
            expires_at_unix_ms,
            attrs: vec![],
            body: body.into(),
        })
    }
    pub(super) fn decode(
        seq: u64,
        schema: ByteArray<32>,
        attrs: &[ScalarAttr],
        body: &[u8],
    ) -> Result<Self, String> {
        let r: Self = cbor2::from_slice(body).map_err(|_| "bad asset manifest")?;
        if schema != Self::schema()
            || !attrs.is_empty()
            || seq == 0
            || r.sequence != seq
            || r.assets.is_empty()
            || r.assets.windows(2).any(|w| w[0].path >= w[1].path)
            || encode(&r)? != body
            || r.assets.iter().any(|a| {
                !a.path.starts_with('/')
                    || a.path[1..].split('/').any(|s| {
                        s.is_empty()
                            || s == "."
                            || s == ".."
                            || !s.bytes().all(|b| {
                                b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_')
                            })
                    })
            })
        {
            return Err("invalid portal release sequence or assets".into());
        }
        Ok(r)
    }
}

impl RecordRequest {
    pub(super) fn check_portal_action(&self) -> Result<(), String> {
        use RecordAction::*;
        let k = match &self.action {
            StageAppRecord { value } => {
                PortalRelease::decode(
                    value
                        .expected_seq_no
                        .checked_add(1)
                        .ok_or("portal sequence overflow")?,
                    value.schema_id,
                    &value.attrs,
                    &value.body,
                )?;
                &value.record_key
            }
            ActivateStagedAppRecord { record_key, .. }
            | VetoStagedAppRecord { record_key, .. }
            | SweepStagedAppRecord { record_key, .. } => record_key,
            _ => return Err("fixed portal table".into()),
        };
        if k.as_ref() != b"current"
            || self.target.collection_slug != PORTAL_SLUG
            || !self.read_collections.is_empty()
        {
            return Err("invalid portal target".into());
        }
        Ok(())
    }
}
