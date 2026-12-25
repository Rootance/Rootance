//! One authenticated anchor for the descriptor and both record slots.
use super::*;
use crate::light_client::{
    verify_qmdb_verifiable_state_proof_cbor, SimplexProofAuthCbor, SimplexVerifierTrust,
};
use crate::state_delta::{verify_standalone_v8_state_proof, V8StateProof};
use serde_json::{json, Value};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppQuery {
    pub owner: NamespaceOwner,
    pub slug: String,
    pub key: Option<ByteBuf>,
}
pub const MAX_APP_BATCH: usize = 17;

impl AppQuery {
    /// Canonical list of ordinary relative proof paths. APPCs shared by
    /// several records are transmitted once, in first-use order.
    pub fn batch_path(queries: &[Self]) -> Result<String, String> {
        Self::batch_keys(queries)?;
        let parts = queries
            .iter()
            .map(|q| q.path().map(|s| s["/chain/app/".len()..].to_owned()))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(format!("/chain/app/batch/{}", parts.join(",")))
    }

    pub fn proof_keys(path: &str) -> Result<Vec<Hash256>, String> {
        let Some(batch) = path.strip_prefix("batch/") else {
            return Self::parse(path)?.state_keys();
        };
        let queries = batch
            .split(',')
            .take(MAX_APP_BATCH + 1)
            .map(Self::parse)
            .collect::<Result<Vec<_>, _>>()?;
        Self::batch_keys(&queries)
    }

    fn batch_keys(queries: &[Self]) -> Result<Vec<Hash256>, String> {
        if !(1..=MAX_APP_BATCH).contains(&queries.len()) {
            return Err("invalid QVSP batch size".into());
        }
        let mut seen = BTreeSet::new();
        let mut requested = BTreeSet::new();
        let mut keys = vec![];
        for q in queries {
            let row = q.state_keys()?;
            if !requested.insert(*row.last().unwrap()) {
                return Err("duplicate QVSP batch query".into());
            }
            keys.extend(row.into_iter().filter(|k| seen.insert(*k)));
        }
        Ok(keys)
    }

    /// Parse the path after /chain/app/ or /rpc/app/. No ambiguous case folding.
    pub fn parse(path: &str) -> Result<Self, String> {
        let segments: Vec<_> = path.split('/').collect();
        let (who, slug, key) = match segments.as_slice() {
            ["collection", who, slug, "proof"] => (*who, *slug, None),
            ["record", who, slug, key, "proof"]
                if (2..=256).contains(&key.len())
                    && !key.bytes().any(|b| b.is_ascii_uppercase()) =>
            {
                (
                    *who,
                    *slug,
                    Some(ByteBuf::from(
                        hex::decode(key).map_err(|_| "invalid QVSP record hex")?,
                    )),
                )
            }
            _ => return Err("invalid QVSP query".into()),
        };
        let owner = if who == "sys:gov" {
            NamespaceOwner::gov()
        } else if who == "sys:ii-portal" {
            NamespaceOwner::portal()
        } else if who == "sys:ra" {
            accreditation_ref().ns_owner
        } else {
            NamespaceOwner::Account {
                owner_account: AccountId::from_base64url(
                    who.strip_prefix("self:").ok_or("invalid QVSP namespace")?,
                )
                .map_err(|e| e.to_string())?,
            }
        };
        let q = Self {
            owner,
            slug: slug.into(),
            key,
        };
        q.state_keys()?;
        Ok(q)
    }
    pub fn path(&self) -> Result<String, String> {
        self.state_keys()?;
        let owner = if self.owner.is_gov() {
            "sys:gov".into()
        } else if self.owner.is_portal() {
            "sys:ii-portal".into()
        } else if self.owner.is_ra() {
            "sys:ra".into()
        } else {
            format!("self:{}", self.owner.account()?)
        };
        Ok(match &self.key {
            Some(key) => format!(
                "/chain/app/record/{owner}/{}/{}/proof",
                self.slug,
                hex::encode(key)
            ),
            None => format!("/chain/app/collection/{owner}/{}/proof", self.slug),
        })
    }
    pub fn state_keys(&self) -> Result<Vec<Hash256>, String> {
        if self.owner.is_gov() {
            if !G2_TABLES.contains(&self.slug.as_str()) && self.slug != BULLETINS {
                return Err("unknown G2 table".into());
            }
        } else if self.owner.is_portal() {
            if self.slug != PORTAL_SLUG
                || self.key.as_ref().is_some_and(|k| k.as_ref() != b"current")
            {
                return Err("invalid portal query".into());
            }
        } else if !self.owner.is_ra() {
            self.owner.account()?;
        } else if !matches!(self.slug.as_str(), ACCREDITATIONS | AUDIT_ACCESS) {
            return Err("unknown RA table".into());
        }
        let mut keys = vec![app_collection_state_key(&self.owner, &self.slug)?];
        if let Some(k) = &self.key {
            for slot in [FORMAL_SLOT, STAGED_SLOT] {
                keys.push(app_record_state_key(&self.owner, &self.slug, slot, k)?)
            }
        }
        Ok(keys)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub enum AppAnchor {
    Simplex {
        #[cbor(key = 1)]
        header: Box<crate::block::SimplexHeader>,
        #[cbor(key = 2)]
        auth: Box<SimplexProofAuthCbor>,
    },
    Standalone {
        #[cbor(key = 3)]
        block_json: ByteBuf,
        #[cbor(key = 4)]
        public_key: ByteBuf,
        #[cbor(key = 5)]
        signature: ByteBuf,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct AppProof {
    #[cbor(key = 1)]
    pub anchor: AppAnchor,
    /// Ordered APPC, then formal and staged APPR. The queried keys are computed locally.
    #[cbor(key = 2)]
    pub paths: Vec<ByteBuf>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AppRecordState {
    AbsentAtHeight,
    StagedOnly,
    Active,
    Expired,
    Revoked,
}

#[derive(Debug, PartialEq, Eq)]
pub struct VerifiedAppView {
    pub height: u64,
    pub timestamp_ms: u64,
    pub state_root: Hash256,
    pub collection: Option<AppCollectionSpec>,
    pub formal: Option<AppStateRecord>,
    pub staged: Option<StagedRecordCandidate>,
    pub state: Option<AppRecordState>,
}

impl AppAnchor {
    /// Cryptographically verifies `self` against `chain` and `trust`, returning
    /// `(height, timestamp_unix_ms, state_root)` (`Task 4.3`).
    pub fn verify_anchor(
        &self,
        chain: &str,
        trust: &SimplexVerifierTrust<'_>,
    ) -> Result<(u64, u64, Hash256), String> {
        match self {
            AppAnchor::Simplex { header, auth } => {
                if header.chain_id != chain || !auth.verify_header(header, trust)?.2 {
                    return Err("untrusted QVSP finality".into());
                }
                Ok((header.height, header.timestamp_unix_ms, *header.state_root))
            }
            AppAnchor::Standalone {
                block_json,
                public_key,
                signature,
            } => {
                let pin = trust
                    .pinned_validator_set_digest
                    .ok_or("missing QVSP consensus pin")?;
                let block: Value =
                    serde_json::from_slice(block_json).map_err(|e| e.to_string())?;
                let proof = json!({"block":block,"consensusPublicKeyCborHex":hex::encode(public_key),"finalitySignatureCborHex":hex::encode(signature)});
                let (id, h, t, root, _, _, _) =
                    crate::light_client::verify_v8_block_and_finality(&proof, Some(pin))?;
                if id != chain || h == 0 {
                    return Err("wrong QVSP chain or height".into());
                }
                Ok((h, t, root))
            }
        }
    }
}

impl AppProof {
    /// Reconstruct ordinary proof bundles. Each still requires verification
    /// against the original query, chain and locally pinned trust.
    pub fn split_batch(self, queries: &[AppQuery]) -> Result<Vec<Self>, String> {
        let keys = AppQuery::batch_keys(queries)?;
        if keys.len() != self.paths.len() {
            return Err("incomplete QVSP batch".into());
        }
        let paths: BTreeMap<_, _> = keys.into_iter().zip(self.paths).collect();
        queries
            .iter()
            .map(|q| {
                Ok(Self {
                    anchor: self.anchor.clone(),
                    paths: q
                        .state_keys()?
                        .into_iter()
                        .map(|k| paths[&k].clone())
                        .collect(),
                })
            })
            .collect()
    }
    pub fn response(&self, cbor: bool) -> Result<Vec<u8>, String> {
        if cbor {
            return encode(self);
        }
        let paths = self.paths.iter().map(hex::encode).collect::<Vec<_>>();
        serde_json::to_vec(
            &json!({"anchorCborHex":hex::encode(encode(&self.anchor)?),"proofsCborHex":paths}),
        )
        .map_err(|e| e.to_string())
    }
    pub fn from_json(value: &Value) -> Result<Self, String> {
        let bytes = |v: &Value| {
            hex::decode(v.as_str().ok_or("missing QVSP proof")?).map_err(|e| e.to_string())
        };
        let anchor =
            cbor2::from_slice(&bytes(&value["anchorCborHex"])?).map_err(|e| e.to_string())?;
        let paths = value["proofsCborHex"]
            .as_array()
            .ok_or("missing QVSP paths")?
            .iter()
            .map(|v| bytes(v).map(ByteBuf::from))
            .collect::<Result<_, _>>()?;
        Ok(Self { anchor, paths })
    }
    /// Always require a trusted pin, including for exclusions. All time comes from the header.
    pub fn verify(
        &self,
        query: &AppQuery,
        chain: &str,
        trust: &SimplexVerifierTrust<'_>,
    ) -> Result<VerifiedAppView, String> {
        self.verify_batch(std::slice::from_ref(query), chain, trust)?
            .pop()
            .ok_or_else(|| "missing QVSP view".into())
    }

    /// Verify finality once and authenticate each distinct path once.
    pub fn verify_batch(
        &self,
        queries: &[AppQuery],
        chain: &str,
        trust: &SimplexVerifierTrust<'_>,
    ) -> Result<Vec<VerifiedAppView>, String> {
        let keys = AppQuery::batch_keys(queries)?;
        if self.paths.len() != keys.len() {
            return Err("incomplete QVSP proof".into());
        }
        let meta = self.anchor.verify_anchor(chain, trust)?;
        self.verify_batch_with_keys_at_anchor(queries, &keys, meta)
    }

    /// Authenticates `queries` against an [`AppAnchor`] whose finality metadata `(height, now, root)`
    /// was already cryptographically verified under the caller's exact `(chain, trust)` (`Task 4.3`).
    pub fn verify_batch_at_verified_anchor(
        &self,
        queries: &[AppQuery],
        anchor_meta: (u64, u64, Hash256),
    ) -> Result<Vec<VerifiedAppView>, String> {
        let keys = AppQuery::batch_keys(queries)?;
        if self.paths.len() != keys.len() {
            return Err("incomplete QVSP proof".into());
        }
        self.verify_batch_with_keys_at_anchor(queries, &keys, anchor_meta)
    }

    fn verify_batch_with_keys_at_anchor(
        &self,
        queries: &[AppQuery],
        keys: &[Hash256],
        (height, now, root): (u64, u64, Hash256),
    ) -> Result<Vec<VerifiedAppView>, String> {
        let mut rows = BTreeMap::new();
        for (key, bytes) in keys.iter().zip(&self.paths) {
            let raw = match self.anchor {
                AppAnchor::Simplex { .. } => {
                    verify_qmdb_verifiable_state_proof_cbor(key, &root, bytes)?
                }
                AppAnchor::Standalone { .. } => {
                    let path: V8StateProof = cbor2::from_slice(bytes).map_err(|e| e.to_string())?;
                    verify_standalone_v8_state_proof(&path, key, &root)?.map(<[u8]>::to_vec)
                }
            };
            let row = raw.as_deref().map(AppValue::decode).transpose()?;
            if let Some(v) = &row {
                if v.key()? != *key {
                    return Err("wrong QVSP preimage".into());
                }
            }
            rows.insert(*key, row);
        }
        queries
            .iter()
            .map(|q| {
                let selected = q
                    .state_keys()?
                    .into_iter()
                    .map(|k| rows[&k].clone())
                    .collect();
                view(selected, height, now, root)
            })
            .collect()
    }
}

fn view(
    rows: Vec<Option<AppValue>>,
    height: u64,
    now: u64,
    root: Hash256,
) -> Result<VerifiedAppView, String> {
    let record_query = rows.len() == 3;
    let mut it = rows.into_iter();
    let collection = match it.next().flatten() {
        Some(AppValue::Collection(v)) => Some(v.spec),
        None => None,
        _ => return Err("expected APPC".into()),
    };
    let formal = match it.next().flatten() {
        Some(AppValue::Record(v)) => {
            let s = collection.as_ref().ok_or("orphan formal slot")?;
            let r = &v.record;
            if v.instance_id != s.instance_id
                || !s.permits_record_version(r)
                || r.updated_at_height > height
                || r.updated_at_unix_ms > now
                || r.revocable != (s.mutation_mode == MutationMode::RevocableClaim)
                || r.bond_payer.is_some() != (s.bond_mode == BondAccountingMode::RecordCreatorPayer)
            {
                return Err("invalid QVSP formal reference".into());
            }
            s.check_size(&AppValue::Record(v.clone()))?;
            Some(v.record)
        }
        None => None,
        _ => return Err("expected formal APPR".into()),
    };
    let staged = match it.next().flatten() {
        Some(AppValue::Staged(v)) => {
            let s = collection.as_ref().ok_or("orphan candidate")?;
            let MutationMode::TimelockStaged { delay_ms } = s.mutation_mode else {
                return Err("unexpected QVSP candidate".into());
            };
            let c = &v.candidate;
            if v.instance_id != s.instance_id
                || c.base_policy_seq != s.policy_seq
                || (c.candidate_id >> 16) > height
                || c.base_seq_no != formal.as_ref().map_or(0, |r| r.seq_no)
                || c.executable_after_unix_ms
                    .checked_sub(delay_ms)
                    .is_none_or(|t| t > now)
                || (c.next_expires_at_unix_ms != 0
                    && c.next_expires_at_unix_ms <= c.executable_after_unix_ms)
                || c.staged_bond_payer.is_some()
                    != (s.bond_mode == BondAccountingMode::RecordCreatorPayer)
                || c.staged_bond_payer.is_some_and(|a| a != c.proposer)
            {
                return Err("invalid QVSP candidate reference".into());
            }
            s.check_size(&AppValue::Staged(v.clone()))?;
            Some(v.candidate)
        }
        None => None,
        _ => return Err("expected staged APPR".into()),
    };
    if collection.as_ref().is_some_and(|s| {
        s.active_record_count < u64::from(formal.is_some()) + u64::from(staged.is_some())
    }) {
        return Err("invalid QVSP occupied slots".into());
    }
    use AppRecordState::*;
    let state = record_query.then(|| match &formal {
        None if staged.is_some() => StagedOnly,
        None => AbsentAtHeight,
        Some(r) if matches!(r.status, RecordLifecycleStatus::Revoked { .. }) => Revoked,
        Some(r) if r.active_at(now) => Active,
        Some(_) => Expired,
    });
    Ok(VerifiedAppView {
        height,
        timestamp_ms: now,
        state_root: root,
        collection,
        formal,
        staged,
        state,
    })
}
