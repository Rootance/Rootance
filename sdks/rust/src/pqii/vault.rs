use super::*;
use rta_core::{
    chain_kernel::{GAS_COST_LIGHT_STATE, GAS_COST_PQ_VETKD},
    pq_vetkd::{
        generate_transport_keypair, PqTransportSecretKey, ValidatedVetKdMpk,
        VetKdDerivedIdentityKeyV3, ENVELOPE_FORMAT, EXACT_SUITE, VETKD_CT_KEM_PACKED_BYTES,
    },
    ring::os_seeded_rng,
};
use rand::RngExt;
use sha3::{Digest, Sha3_256};

pub const VAULT: &str = "pq-ii-vault";
pub const CHUNKS: usize = 16;
pub const CHUNK_SIZE: usize = (VETKD_CT_KEM_PACKED_BYTES + 96 + 16) / CHUNKS;
const _: () = assert!(VETKD_CT_KEM_PACKED_BYTES + 96 + 16 == CHUNKS * CHUNK_SIZE);

pub fn fresh_root(previous: Option<&[u8; 96]>) -> Zeroizing<[u8; 96]> {
    let mut bytes = Zeroizing::new([0; 96]);
    os_seeded_rng().fill(&mut bytes[..]);
    if let Some(old) = previous {
        bytes[64..].copy_from_slice(&old[64..]);
    }
    bytes
}
pub fn fresh_site() -> Zeroizing<[u8; 32]> {
    let mut bytes = Zeroizing::new([0; 32]);
    os_seeded_rng().fill(&mut bytes[..]);
    bytes
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct VaultEnvelopeRef {
    #[cbor(key = 1)]
    pub format: u8,
    #[cbor(key = 2)]
    pub suite: u8,
    #[cbor(key = 3)]
    pub master_key_id: ByteArray<32>,
    #[cbor(key = 4)]
    pub chain_id: String,
    #[cbor(key = 5)]
    pub scope: VetKdIdentityScope,
    #[cbor(key = 6)]
    pub identity: String,
}
impl From<&VetKdEnvelope> for VaultEnvelopeRef {
    fn from(e: &VetKdEnvelope) -> Self {
        Self {
            format: e.format,
            suite: e.suite,
            master_key_id: e.master_key_id,
            chain_id: e.chain_id.clone(),
            scope: e.scope.clone(),
            identity: e.identity.clone(),
        }
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct PqIiVaultManifest {
    #[cbor(key = 1)]
    pub active_gen: u64,
    #[cbor(key = 2)]
    pub master_ibe_ct_sha3: ByteArray<32>,
    #[cbor(key = 3)]
    pub storage_mode: u8,
    #[cbor(key = 4)]
    pub chunk_count: u8,
    #[cbor(key = 5)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mirror_hints: Vec<String>,
    #[cbor(key = 6)]
    pub envelope: VaultEnvelopeRef,
}
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct PqIiSiteVaultAnchor {
    #[cbor(key = 1)]
    pub active_gen: u64,
    #[cbor(key = 2)]
    pub site_ibe_ct_sha3: ByteArray<32>,
    #[cbor(key = 3)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mirror_hints: Vec<String>,
    #[cbor(key = 4)]
    pub envelope: VaultEnvelopeRef,
}

/// A pinned vault instance. Each new copy has its own digest, independent
/// of the account's application generation and the directory master epoch.
#[derive(Clone, Copy)]
pub struct Vault<'a> {
    pub chain: &'a str,
    pub owner: AccountId,
    pub instance: u64,
    pub generation: u64,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Object {
    Root,
    Site([u8; 32]),
}
impl Object {
    fn key(self, g: u64) -> String {
        match self {
            Self::Root => "manifest".into(),
            Self::Site(tag) => format!("site:g{g}:{}", hex::encode(tag)),
        }
    }
    fn identity(self, g: u64) -> String {
        match self {
            Self::Root => format!("pq-ii/vault-v1/g{g}"),
            Self::Site(tag) => format!("pq-ii/site/g{g}/{}", hex::encode(tag)),
        }
    }
    fn len(self) -> usize {
        match self {
            Self::Root => 96,
            Self::Site(_) => 32,
        }
    }
}
fn hash(b: &[u8]) -> ByteArray<32> {
    <[u8; 32]>::from(Sha3_256::digest(b)).into()
}
fn hints(v: &[String]) -> Result<(), String> {
    if v.len() > 2 || v.iter().any(|s| s.is_empty() || s.len() > 128) {
        return Err("invalid mirror hints".into());
    }
    Ok(())
}

pub struct Publication {
    pub chunks: Vec<RecordInput>,
    pub anchor: RecordInput,
}
#[derive(Debug)]
pub struct VaultQuote {
    pub inserts: CreationQuote,
    pub registration_gas: u64,
    pub extraction_gas: u64,
    pub required: u64,
    pub shortfall: u64,
}
impl Vault<'_> {
    fn reference(self) -> CollectionRef {
        reference(self.owner, VAULT, self.instance, 1)
    }
    pub fn create(self, max_debit: u64) -> QvspRequest {
        request(
            reference(self.owner, VAULT, 0, 0),
            QvspAction::CreateAppCollection {
                mutation_mode: MutationMode::MonotonicSeq,
                bond_mode: BondAccountingMode::RecordCreatorPayer,
                vault_bond_gas: 0,
                org_template: None,
            },
            max_debit,
        )
    }
    pub fn put(self, value: RecordInput, max_debit: u64) -> QvspRequest {
        request(
            self.reference(),
            QvspAction::PutAppRecord { value },
            max_debit,
        )
    }
    pub fn quote(
        self,
        records: &[RecordInput],
        height: u64,
        now: u64,
        liquid: u64,
        register: bool,
        extractions: u64,
    ) -> Result<VaultQuote, String> {
        self.quote_at_rate(records, height, now, liquid, register, extractions, 0)
    }

    /// Use the verified G2 storage parameter when quoting a new vault.
    pub fn quote_at_rate(
        self,
        records: &[RecordInput],
        height: u64,
        now: u64,
        liquid: u64,
        register: bool,
        extractions: u64,
        bytes_per_gas: u16,
    ) -> Result<VaultQuote, String> {
        let mut txs = vec![self.create(u64::MAX)];
        txs.extend(records.iter().cloned().map(|v| self.put(v, u64::MAX)));
        let inserts = quote_owner_inserts_at_rate(
            self.owner,
            self.instance,
            height,
            now,
            &txs,
            bytes_per_gas,
        )?;
        let registration_gas = if register { GAS_COST_LIGHT_STATE } else { 0 };
        let extraction_gas = extractions
            .checked_mul(GAS_COST_PQ_VETKD)
            .ok_or("fee overflow")?;
        let required = [
            inserts.execution_gas,
            inserts.locked_gas,
            registration_gas,
            extraction_gas,
        ]
        .into_iter()
        .try_fold(0u64, u64::checked_add)
        .ok_or("fee overflow")?;
        Ok(VaultQuote {
            inserts,
            registration_gas,
            extraction_gas,
            required,
            shortfall: required.saturating_sub(liquid),
        })
    }
    fn check(self, obj: Object, r: &VaultEnvelopeRef) -> Result<(), String> {
        if self.owner.is_system_reserved()
            || self.instance == 0
            || self.generation == 0
            || r.format != ENVELOPE_FORMAT
            || r.suite != EXACT_SUITE
            || r.chain_id != self.chain
            || r.scope != (VetKdIdentityScope::AccountPrivate { owner: self.owner })
            || r.identity != obj.identity(self.generation)
            || r.identity.len() > 128
            || *r.master_key_id == [0; 32]
        {
            return Err("wrong PQ-II vault binding".into());
        }
        r.scope.extraction_input(self.chain, &r.identity)?;
        Ok(())
    }
    /// Offline with a previously authenticated active identity master.
    pub fn seal(
        self,
        obj: Object,
        active: &ValidatedVetKdMpk,
        secret: &[u8],
    ) -> Result<Vec<u8>, String> {
        if secret.len() != obj.len() {
            return Err("wrong secret length".into());
        }
        let e = active.seal(
            self.chain,
            VetKdIdentityScope::AccountPrivate { owner: self.owner },
            &obj.identity(self.generation),
            secret,
            &mut os_seeded_rng(),
        )?;
        self.check(obj, &(&e).into())?;
        encode(&e)
    }
    /// All chunks are immutable-by-convention first writes, keyed by the
    /// full new envelope digest. A failed refresh cannot overwrite the old set.
    pub fn publish(
        self,
        obj: Object,
        wire: &[u8],
        mirror_hints: Vec<String>,
        on_chain: bool,
        expected_seq_no: u64,
    ) -> Result<Publication, String> {
        hints(&mirror_hints)?;
        let e = VetKdEnvelope::from_canonical_bytes(wire)?;
        let envelope = VaultEnvelopeRef::from(&e);
        self.check(obj, &envelope)?;
        let g = self.generation;
        if (on_chain && obj != Object::Root) || e.encrypted_payload.len() != obj.len() {
            return Err("invalid PQ-II storage mode or length".into());
        }
        let digest = hash(wire);
        let mut chunks = vec![];
        if on_chain {
            let data = [
                e.kem_packed.as_ref(),
                e.encrypted_payload.as_ref(),
                e.aead_tag.as_ref(),
            ]
            .concat();
            for (i, b) in data.chunks_exact(CHUNK_SIZE).enumerate() {
                chunks.push(RecordInput {
                    record_key: chunk_key(g, digest, i),
                    expected_seq_no: 0,
                    schema_id: hash(b"QTN-PQII-CHUNK-V1"),
                    expires_at_unix_ms: 0,
                    attrs: vec![
                        ScalarAttr::Uint64 { val: g },
                        ScalarAttr::Uint64 { val: i as u64 },
                    ],
                    body: b.to_vec().into(),
                });
            }
        }
        let (schema_id, body) = match obj {
            Object::Root => (
                hash(b"QTN-PQII-MANIFEST-V1"),
                encode(&PqIiVaultManifest {
                    active_gen: g,
                    master_ibe_ct_sha3: digest,
                    storage_mode: u8::from(on_chain),
                    chunk_count: chunks.len() as u8,
                    mirror_hints,
                    envelope,
                })?,
            ),
            Object::Site(_) => (
                hash(b"QTN-PQII-SITE-V1"),
                encode(&PqIiSiteVaultAnchor {
                    active_gen: g,
                    site_ibe_ct_sha3: digest,
                    mirror_hints,
                    envelope,
                })?,
            ),
        };
        let anchor = RecordInput {
            record_key: obj.key(g).into_bytes().into(),
            expected_seq_no,
            schema_id,
            expires_at_unix_ms: 0,
            attrs: vec![
                ScalarAttr::Uint64 { val: g },
                ScalarAttr::Bytes32 { digest },
            ],
            body: body.into(),
        };
        Ok(Publication { chunks, anchor })
    }
    fn row(self, view: VerifiedAppView) -> Result<AppStateRecord, String> {
        let s = view.collection.ok_or("missing vault")?;
        let r = view.formal.ok_or("missing vault record")?;
        if s.ns_owner != self.reference().ns_owner
            || s.collection_slug != VAULT
            || s.instance_id != self.instance
            || s.policy_seq != 1
            || s.mutation_mode != MutationMode::MonotonicSeq
            || s.bond_mode != BondAccountingMode::RecordCreatorPayer
            || s.write_guard != VerifyGuard::owner(self.owner)
            || s.vault_sponsor != self.owner
            || r.bond_payer != Some(self.owner)
            || r.expires_at_unix_ms != 0
            || view.state != Some(AppRecordState::Active)
            || view.staged.is_some()
        {
            return Err("invalid vault proof context".into());
        }
        Ok(r)
    }
    /// The caller supplies authenticated records for the exact queried keys.
    /// The LocalClient adapter verifies QMDB proofs before this step.
    pub fn resolve(
        self,
        obj: Object,
        min_seq: u64,
        mut read: impl FnMut(ByteBuf) -> Result<VerifiedAppView, String>,
        mut fetch: impl FnMut(&str) -> Result<Vec<u8>, String>,
    ) -> Result<VerifiedEnvelope, String> {
        let g = self.generation;
        let view = read(obj.key(g).into_bytes().into())?;
        let head = (view.height, view.state_root);
        let r = self.row(view)?;
        if r.seq_no < min_seq.max(1) {
            return Err("stale PQ-II anchor".into());
        }
        let (header, digest, locations, chunks) = match obj {
            Object::Root => {
                let m: PqIiVaultManifest =
                    cbor2::from_slice(&r.body).map_err(|_| "bad PQ-II manifest")?;
                if m.active_gen != g
                    || !matches!((m.storage_mode, m.chunk_count), (0, 0) | (1, 16))
                    || encode(&m)? != r.body.as_ref()
                    || r.schema_id != hash(b"QTN-PQII-MANIFEST-V1")
                {
                    return Err("invalid manifest".into());
                }
                (
                    m.envelope,
                    m.master_ibe_ct_sha3,
                    m.mirror_hints,
                    m.chunk_count,
                )
            }
            Object::Site(_) => {
                let a: PqIiSiteVaultAnchor =
                    cbor2::from_slice(&r.body).map_err(|_| "bad PQ-II site anchor")?;
                if a.active_gen != g
                    || encode(&a)? != r.body.as_ref()
                    || r.schema_id != hash(b"QTN-PQII-SITE-V1")
                {
                    return Err("invalid site anchor".into());
                }
                (a.envelope, a.site_ibe_ct_sha3, a.mirror_hints, 0)
            }
        };
        hints(&locations)?;
        self.check(obj, &header)?;
        if r.attrs
            != [
                ScalarAttr::Uint64 { val: g },
                ScalarAttr::Bytes32 { digest },
            ]
        {
            return Err("anchor projection mismatch".into());
        }
        let verify = |bytes: &[u8]| {
            if hash(bytes) != digest {
                return Err("wrong PQ-II envelope digest".to_owned());
            }
            let e = VetKdEnvelope::from_canonical_bytes(bytes)?;
            if e.encrypted_payload.len() != obj.len() || VaultEnvelopeRef::from(&e) != header {
                return Err("PQ-II header mismatch".into());
            }
            Ok(VerifiedEnvelope {
                envelope: e,
                height: head.0,
            })
        };
        if chunks == 0 {
            // Empty hint denotes the independent local backup. Hints are opaque,
            // never URLs to fetch automatically.
            for name in locations
                .iter()
                .map(String::as_str)
                .chain(std::iter::once(""))
            {
                if let Ok(w) = fetch(name) {
                    if let Ok(e) = verify(&w) {
                        return Ok(e);
                    }
                }
            }
            return Err("no intact PQ-II copy".into());
        }
        let mut data = Vec::with_capacity(CHUNKS * CHUNK_SIZE);
        for i in 0..CHUNKS {
            let v = read(chunk_key(g, digest, i))?;
            if (v.height, v.state_root) != head {
                return Err("vault head changed".into());
            }
            let c = self.row(v)?;
            if c.seq_no != 1
                || c.schema_id != hash(b"QTN-PQII-CHUNK-V1")
                || c.body.len() != CHUNK_SIZE
                || c.attrs
                    != [
                        ScalarAttr::Uint64 { val: g },
                        ScalarAttr::Uint64 { val: i as u64 },
                    ]
            {
                return Err("wrong PQ-II chunk".into());
            }
            data.extend_from_slice(&c.body);
        }
        let n = VETKD_CT_KEM_PACKED_BYTES;
        verify(&encode(&VetKdEnvelope {
            format: header.format,
            suite: header.suite,
            scope: header.scope.clone(),
            chain_id: header.chain_id.clone(),
            identity: header.identity.clone(),
            master_key_id: header.master_key_id,
            kem_packed: data[..n].to_vec().into(),
            encrypted_payload: data[n..n + 96].to_vec().into(),
            aead_tag: ByteArray::new(data[n + 96..].try_into().map_err(|_| "invalid PQ-II tag")?),
        })?)
    }
}
fn chunk_key(g: u64, digest: ByteArray<32>, i: usize) -> ByteBuf {
    format!("chunk:g{g}:{}:{i:02}", hex::encode(*digest))
        .into_bytes()
        .into()
}

pub struct VerifiedEnvelope {
    envelope: VetKdEnvelope,
    height: u64,
}
impl VerifiedEnvelope {
    pub fn header(&self) -> VaultEnvelopeRef {
        (&self.envelope).into()
    }
    pub fn open(
        self,
        original: &ValidatedVetKdMpk,
        key: &VetKdDerivedIdentityKeyV3,
    ) -> Result<Zeroizing<Vec<u8>>, String> {
        let chain = self.envelope.chain_id.clone();
        original
            .open(&chain, key, self.envelope)
            .map(Zeroizing::new)
    }
}

impl LocalClient<'_> {
    pub fn seal_vault(
        &self,
        vault: Vault,
        obj: Object,
        master: [u8; 32],
        min_height: u64,
        secret: &[u8],
    ) -> Result<Vec<u8>, String> {
        if vault.chain != self.chain_id {
            return Err("vault chain mismatch".into());
        }
        let (_, _, mpk) = self.app_master(&master, min_height, AppMasterUse::Encrypt)?;
        vault.seal(obj, &mpk, secret)
    }
    pub fn read_vault(
        &self,
        vault: Vault,
        obj: Object,
        min_height: u64,
        min_seq: u64,
        fetch: impl FnMut(&str) -> Result<Vec<u8>, String>,
    ) -> Result<VerifiedEnvelope, String> {
        if self.trust.allow_unpinned || vault.chain != self.chain_id {
            return Err("pinned vault chain required".into());
        }
        let query = |key| AppQuery {
            owner: vault.reference().ns_owner,
            slug: VAULT.into(),
            key: Some(key),
        };
        let anchor = query(obj.key(vault.generation).into_bytes().into());
        let mut head = self.read(&anchor, min_height)?;
        // The first read discovers content-addressed chunk keys only. Use
        // the re-read manifest in the same batch as all sixteen chunks.
        for _ in 0..3 {
            let manifest = if matches!(obj, Object::Root) {
                head.formal
                    .as_ref()
                    .map(|r| cbor2::from_slice::<PqIiVaultManifest>(&r.body))
                    .transpose()
                    .map_err(|_| "bad PQ-II manifest")?
            } else {
                None
            };
            let Some(m) = manifest.filter(|m| m.storage_mode == 1) else {
                let mut one = Some(head);
                return vault.resolve(
                    obj,
                    min_seq,
                    |_| one.take().ok_or_else(|| "missing PQ-II chunk".into()),
                    fetch,
                );
            };
            let mut queries = vec![anchor.clone()];
            queries.extend(
                (0..CHUNKS).map(|i| query(chunk_key(vault.generation, m.master_ibe_ct_sha3, i))),
            );
            let views = self.read_many(&queries, head.height)?;
            if views[0].formal != head.formal {
                head = views.into_iter().next().unwrap();
                continue;
            }
            let mut rows = queries.into_iter().zip(views);
            return vault.resolve(
                obj,
                min_seq,
                |key| {
                    rows.next()
                        .filter(|(q, _)| q.key.as_ref() == Some(&key))
                        .map(|(_, v)| v)
                        .ok_or_else(|| "wrong PQ-II batch order".into())
                },
                fetch,
            );
        }
        Err("PQ-II manifest changed during three reads".into())
    }
    pub fn vault_order(
        &self,
        verified: &VerifiedEnvelope,
        min_height: u64,
    ) -> Result<
        (
            SystemPrimitivePayload,
            PqTransportSecretKey,
            ValidatedVetKdMpk,
        ),
        String,
    > {
        let e = &verified.envelope;
        if e.chain_id != self.chain_id {
            return Err("vault chain mismatch".into());
        }
        let (_, _, mpk) = self.app_master(
            &e.master_key_id,
            min_height.max(verified.height),
            AppMasterUse::Extract,
        )?;
        let (tpk, tsk) = generate_transport_keypair(&mut os_seeded_rng());
        Ok((
            SystemPrimitivePayload::DeriveVetKdByKey {
                master_key_id: e.master_key_id,
                scope: e.scope.clone(),
                sub_identity: e.identity.clone(),
                transport: TransportKeyRef::Inline { tpk },
                app_read_deps: vec![],
            },
            tsk,
            mpk,
        ))
    }
}

/// Explicit legacy import. There is no attempt to decode old bytes if a typed
/// envelope fails verification. Both pins must come from a trusted old backup.
pub struct LegacyImport {
    chain: String,
    scope: VetKdIdentityScope,
    k0: [u8; 32],
    ciphertext: rta_core::pq_vetkd::VetKdIbeCiphertextV3,
}

impl Vault<'_> {
    pub fn legacy_import(
        self,
        obj: Object,
        k0: [u8; 32],
        expected_sha3: [u8; 32],
        wire: &[u8],
    ) -> Result<LegacyImport, String> {
        if k0 == [0; 32]
            || self.owner.is_system_reserved()
            || self.generation == 0
            || *hash(wire) != expected_sha3
        {
            return Err("legacy vault pin mismatch".into());
        }
        let ciphertext: rta_core::pq_vetkd::VetKdIbeCiphertextV3 =
            cbor2::from_slice(wire).map_err(|_| "invalid K0 ciphertext")?;
        let scope = VetKdIdentityScope::AccountPrivate { owner: self.owner };
        let suffix = obj.identity(self.generation);
        let (tag, identity) = scope.extraction_input(self.chain, &suffix)?;
        ciphertext.validate_structure(&tag, identity)?;
        if ciphertext.encrypted_payload.len() != obj.len() || encode(&ciphertext)? != wire {
            return Err("wrong K0 payload".into());
        }
        Ok(LegacyImport {
            chain: self.chain.into(),
            scope,
            k0,
            ciphertext,
        })
    }
}
impl LegacyImport {
    pub fn open(
        self,
        original: &ValidatedVetKdMpk,
        key: &VetKdDerivedIdentityKeyV3,
    ) -> Result<Zeroizing<Vec<u8>>, String> {
        if original.master_key_id() != self.k0 {
            return Err("K0 master mismatch".into());
        }
        original.decrypt(key, &self.ciphertext).map(Zeroizing::new)
    }
}
impl LocalClient<'_> {
    pub fn legacy_vault_order(
        &self,
        import: &LegacyImport,
        min_height: u64,
    ) -> Result<
        (
            SystemPrimitivePayload,
            PqTransportSecretKey,
            ValidatedVetKdMpk,
        ),
        String,
    > {
        if self.trust.allow_unpinned || import.chain != self.chain_id {
            return Err("pinned K0 chain required".into());
        }
        let path = format!("/pki/vetkd/keys/{}", hex::encode(import.k0));
        let bundle = serde_json::from_slice(&self.exchange(&path, None, false)?)
            .map_err(|e| e.to_string())?;
        let (_, retired, mpk) =
            rta_core::light_client::verify_vetkd_legacy_key_status_json_with_trust(
                &bundle,
                self.chain_id,
                min_height,
                &self.trust,
                &import.k0,
            )?;
        if retired {
            return Err("K0 retired".into());
        }
        let (tpk, tsk) = generate_transport_keypair(&mut os_seeded_rng());
        Ok((
            SystemPrimitivePayload::DeriveVetKdIdentityKey {
                scope: import.scope.clone(),
                sub_identity: import.ciphertext.identity.clone(),
                tpk,
                app_read_deps: vec![],
                dacme_attestations: vec![],
            },
            tsk,
            mpk,
        ))
    }
}
