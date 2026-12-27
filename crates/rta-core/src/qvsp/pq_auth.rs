//! PQ-Auth client-side derivation. No secret input belongs in a transaction,
//! public record, log, or command-line argument.
use super::*;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use fips204::{
    ml_dsa_65,
    traits::{KeyGen, SerDes},
};
use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256, Sha512};
use zeroize::Zeroizing;

pub struct SiteContext<'a> {
    pub chain: &'a str,
    pub account: AccountId,
    pub generation: u64,
    pub origin: &'a str,
    pub persona: u32,
    pub site_epoch: u64,
}

pub struct SiteKeys {
    pub public_key: ml_dsa_65::PublicKey,
    pub private_key: ml_dsa_65::PrivateKey,
}

fn mac(key: &[u8], data: &[u8]) -> Hash256 {
    let mut h = Hmac::<Sha256>::new_from_slice(key).expect("HMAC accepts fixed 32-byte keys");
    h.update(data);
    h.finalize().into_bytes().into()
}

impl SiteContext<'_> {
    fn check(&self) -> Result<(), String> {
        https_host(self.origin)?;
        if self.chain.is_empty()
            || self.chain.len() > 128
            || self.chain.contains('|')
            || self.account.is_system_reserved()
            || self.generation == 0
        {
            return Err("invalid PQ-Auth context".into());
        }
        Ok(())
    }
    fn site_info(&self, prefix: &[u8]) -> Vec<u8> {
        [
            prefix,
            self.origin.as_bytes(),
            b"|",
            &self.persona.to_be_bytes(),
            b"|",
            &self.site_epoch.to_be_bytes(),
        ]
        .concat()
    }
    pub fn blind_tag(&self, root: &[u8; 96]) -> Result<Hash256, String> {
        self.check()?;
        Ok(mac(&root[32..64], &self.site_info(b"QTN-PQAUTH-BLIND-V1|")))
    }
    pub fn subject(&self, root: &[u8; 96]) -> Result<String, String> {
        self.check()?;
        let msg = [
            b"QTN-PQAUTH-SUB-V2|".as_slice(),
            self.origin.as_bytes(),
            b"|",
            &self.persona.to_be_bytes(),
        ]
        .concat();
        Ok(URL_SAFE_NO_PAD.encode(mac(&root[64..], &msg)))
    }
    fn seed(&self, material: SiteMaterial<'_>) -> Result<Zeroizing<Hash256>, String> {
        self.check()?;
        let (ikm, salt, info) = match material {
            SiteMaterial::Level1(root) => (
                &root[..32],
                [
                    b"QTN-PQAUTH-L1-SALT-V1|".as_slice(),
                    self.chain.as_bytes(),
                    b"|",
                    self.account.as_bytes(),
                    &self.generation.to_be_bytes(),
                ]
                .concat(),
                self.site_info(b"QTN-PQAUTH-SITE-L1-V1|"),
            ),
            SiteMaterial::Level2(site) => (
                site.as_slice(),
                [b"QTN-PQAUTH-L2-SALT-V1|".as_slice(), self.chain.as_bytes()].concat(),
                [b"QTN-PQAUTH-SITE-L2-V1|".as_slice(), self.origin.as_bytes()].concat(),
            ),
        };
        let mut out = Zeroizing::new([0; 32]);
        Hkdf::<Sha512>::new(Some(&salt), ikm)
            .expand(&info, &mut out[..])
            .map_err(|_| "site HKDF")?;
        Ok(out)
    }
    pub fn keys(&self, material: SiteMaterial<'_>) -> Result<SiteKeys, String> {
        let (public_key, private_key) = ml_dsa_65::KG::keygen_from_seed(&*self.seed(material)?);
        Ok(SiteKeys {
            public_key,
            private_key,
        })
    }
}
pub enum SiteMaterial<'a> {
    Level1(&'a [u8; 96]),
    Level2(&'a [u8; 32]),
}

pub const MAX_INLINE_MIRROR_HINTS: usize = 2;
pub const MAX_INLINE_MIRROR_HINT_BYTES: usize = 96;

/// Compact inline PQ-Auth root ciphertext anchor stored directly on `PasskeyAccountState`
/// (CBOR key `33`, `RFC-005` §5.2), collapsing per-user state from 3 keys (`ACCT + APPC + APPR`)
/// down to 1 key (`ACCT`).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct InlinePqAuthAnchor {
    #[cbor(key = 1)]
    pub active_gen: u64,
    #[cbor(key = 2)]
    pub master_ibe_ct_sha3: ByteArray<32>,
    #[cbor(key = 3)]
    pub master_key_id: ByteArray<32>,
    /// Packed `(format << 8) | suite` (`ENVELOPE_FORMAT = 1`, `EXACT_SUITE = 1` -> `0x0101`).
    #[cbor(key = 4)]
    pub format_and_suite: u16,
    #[cbor(key = 5)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mirror_hints: Vec<String>,
}

impl InlinePqAuthAnchor {
    pub fn new(
        active_gen: u64,
        master_ibe_ct_sha3: [u8; 32],
        master_key_id: [u8; 32],
        format: u8,
        suite: u8,
        mirror_hints: Vec<String>,
    ) -> Result<Self, String> {
        let anchor = Self {
            active_gen,
            master_ibe_ct_sha3: ByteArray::new(master_ibe_ct_sha3),
            master_key_id: ByteArray::new(master_key_id),
            format_and_suite: (u16::from(format) << 8) | u16::from(suite),
            mirror_hints,
        };
        anchor.validate()?;
        Ok(anchor)
    }

    #[inline]
    pub const fn format(&self) -> u8 {
        (self.format_and_suite >> 8) as u8
    }

    #[inline]
    pub const fn suite(&self) -> u8 {
        (self.format_and_suite & 0xff) as u8
    }

    pub fn sub_identity(&self) -> String {
        format!("pq-auth/vault-v1/g{}", self.active_gen)
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.active_gen == 0 {
            return Err("INLINE_PQ_AUTH_INVALID_GEN: active_gen must be >= 1".into());
        }
        if self.format() != crate::pq_tkd::ENVELOPE_FORMAT
            || self.suite() != crate::pq_tkd::EXACT_SUITE
        {
            return Err("INLINE_PQ_AUTH_INVALID_SUITE: unsupported envelope format or suite".into());
        }
        if *self.master_key_id == [0u8; 32] || *self.master_ibe_ct_sha3 == [0u8; 32] {
            return Err("INLINE_PQ_AUTH_ZERO_DIGEST: master_key_id and master_ibe_ct_sha3 must be non-zero".into());
        }
        if self.mirror_hints.len() > MAX_INLINE_MIRROR_HINTS
            || self.mirror_hints.iter().any(|h| {
                h.is_empty()
                    || h.len() > MAX_INLINE_MIRROR_HINT_BYTES
                    || !h.bytes().all(|b| (0x21..=0x7e).contains(&b))
            })
        {
            return Err("INLINE_PQ_AUTH_INVALID_HINTS: at most 2 printable ASCII hints <= 96 B".into());
        }
        Ok(())
    }

    /// Validates monotonic generation / master re-sealing transition from an existing anchor.
    pub fn validate_transition_from(&self, prev: Option<&Self>) -> Result<(), String> {
        self.validate()?;
        if let Some(old) = prev {
            if self.active_gen < old.active_gen {
                return Err(format!(
                    "INLINE_PQ_AUTH_GEN_ROLLBACK: new active_gen {} < current {}",
                    self.active_gen, old.active_gen
                ));
            }
            if self.active_gen == old.active_gen && self.master_key_id == old.master_key_id {
                return Err(
                    "INLINE_PQ_AUTH_DUPLICATE_GEN: same-generation update is reserved for master_key_id re-sealing"
                        .into(),
                );
            }
        }
        Ok(())
    }
}

/// Public interoperability fixture only. The CLI never reads private inputs.
pub fn pq_auth_vectors() -> Result<serde_json::Value, String> {
    let site = SiteContext {
        chain: "qtn-test",
        account: AccountId::from_bytes(std::array::from_fn(|i| i as u8)),
        generation: 7,
        origin: "https://app.example.test",
        persona: 0x01020304,
        site_epoch: 0x0102030405060708,
    };
    let root = std::array::from_fn(|i| i as u8);
    let independent = std::array::from_fn(|i| 96 + i as u8);
    let l1 = site.seed(SiteMaterial::Level1(&root))?;
    let l2 = site.seed(SiteMaterial::Level2(&independent))?;
    let pk = |seed: &Hash256| {
        hex::encode(Sha256::digest(
            ml_dsa_65::KG::keygen_from_seed(seed).0.into_bytes(),
        ))
    };
    Ok(serde_json::json!({
        "blind":hex::encode(site.blind_tag(&root)?),"sub":site.subject(&root)?,
        "l1":hex::encode(*l1),"l2":hex::encode(*l2),"pk1_sha256":pk(&l1),"pk2_sha256":pk(&l2)
    }))
}

// =============================================================================
// RFC-005 §6.1: `PQ-CTAP-Sync` Near-Field Device-to-Device Root Sync Protocol
// =============================================================================

/// Wire version of the 81-byte out-of-band physical QR proximity payload.
pub const PQ_CTAP_SYNC_QR_VERSION: u8 = 1;
/// Wire version of the encrypted `PqCtapSyncBundle` plaintext.
pub const PQ_CTAP_SYNC_BUNDLE_VERSION: u8 = 1;
/// Compact QR URI scheme scanned physically by the logged-in responder device.
pub const PQ_CTAP_SYNC_URI_PREFIX: &str = "rta-pqsync://v1/";
/// Exact binary length of a serialized QR proximity payload (`1 + 16 + 32 + 32 = 81 B`).
pub const PQ_CTAP_SYNC_QR_BYTES: usize = 81;
/// Exact FIPS 203 `ML-KEM-768` encapsulation key length (`1,184 B`).
pub const PQ_CTAP_SYNC_MLKEM768_EK_BYTES: usize = fips203::ml_kem_768::EK_LEN;
/// Exact FIPS 203 `ML-KEM-768` decapsulation key length (`2,400 B`).
pub const PQ_CTAP_SYNC_MLKEM768_DK_BYTES: usize = fips203::ml_kem_768::DK_LEN;
/// Exact FIPS 203 `ML-KEM-768` ciphertext length (`1,088 B`).
pub const PQ_CTAP_SYNC_MLKEM768_CT_BYTES: usize = fips203::ml_kem_768::CT_LEN;
/// Maximum independent Level-2 site seeds transferred in a single near-field sync bundle.
pub const MAX_PQ_CTAP_SYNC_L2_SITES: usize = 256;

/// Out-of-band physical QR payload displayed on the new device's screen (`RFC-005` §6.1).
///
/// Combines `SHA-256(ek)` (authenticating the ephemeral `ML-KEM-768` key sent over untrusted
/// BLE/WebRTC) with a `256-bit` physical proximity secret `qr_secret` (`s_qr`) that never
/// traverses the network relay.
#[derive(Clone)]
pub struct PqCtapSyncQrPayload {
    pub session_id: [u8; 16],
    pub ek_sha256: [u8; 32],
    pub qr_secret: Zeroizing<[u8; 32]>,
}

impl PqCtapSyncQrPayload {
    pub fn to_bytes(&self) -> Zeroizing<[u8; PQ_CTAP_SYNC_QR_BYTES]> {
        let mut out = Zeroizing::new([0u8; PQ_CTAP_SYNC_QR_BYTES]);
        out[0] = PQ_CTAP_SYNC_QR_VERSION;
        out[1..17].copy_from_slice(&self.session_id);
        out[17..49].copy_from_slice(&self.ek_sha256);
        out[49..81].copy_from_slice(&*self.qr_secret);
        out
    }

    pub fn from_bytes(raw: &[u8]) -> Result<Self, String> {
        if raw.len() != PQ_CTAP_SYNC_QR_BYTES || raw[0] != PQ_CTAP_SYNC_QR_VERSION {
            return Err("PQ_CTAP_SYNC_INVALID_QR: expected 81-byte v1 QR payload".into());
        }
        let session_id: [u8; 16] = raw[1..17].try_into().unwrap();
        let ek_sha256: [u8; 32] = raw[17..49].try_into().unwrap();
        let mut qr_secret = Zeroizing::new([0u8; 32]);
        qr_secret.copy_from_slice(&raw[49..81]);
        if session_id == [0u8; 16] || ek_sha256 == [0u8; 32] || *qr_secret == [0u8; 32] {
            return Err("PQ_CTAP_SYNC_ZERO_QR_FIELD: session_id, ek_sha256 and qr_secret must be non-zero".into());
        }
        Ok(Self {
            session_id,
            ek_sha256,
            qr_secret,
        })
    }

    pub fn to_uri(&self) -> Zeroizing<String> {
        use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
        let bytes = self.to_bytes();
        let mut uri = String::with_capacity(PQ_CTAP_SYNC_URI_PREFIX.len() + 110);
        uri.push_str(PQ_CTAP_SYNC_URI_PREFIX);
        uri.push_str(&URL_SAFE_NO_PAD.encode(&bytes[..]));
        Zeroizing::new(uri)
    }

    pub fn from_uri(uri: &str) -> Result<Self, String> {
        use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
        let encoded = uri
            .strip_prefix(PQ_CTAP_SYNC_URI_PREFIX)
            .ok_or("PQ_CTAP_SYNC_INVALID_URI_SCHEME")?;
        let decoded = Zeroizing::new(
            URL_SAFE_NO_PAD
                .decode(encoded)
                .map_err(|_| "PQ_CTAP_SYNC_INVALID_URI_BASE64")?,
        );
        if URL_SAFE_NO_PAD.encode(&*decoded) != encoded {
            return Err("PQ_CTAP_SYNC_NONCANONICAL_URI_BASE64".into());
        }
        Self::from_bytes(&decoded)
    }
}

/// One independent Level-2 site entry (`blind_tag || site_seed`) transferred alongside the 96 B root.
#[derive(Clone)]
pub struct PqCtapSyncLevel2Entry {
    pub blind_tag: [u8; 32],
    pub site_seed: Zeroizing<[u8; 32]>,
}

/// Authenticated root + Level-2 site payload transferred during `PQ-CTAP-Sync` (`RFC-005` §6.1).
#[derive(Clone)]
pub struct PqCtapSyncBundle {
    pub chain_id: String,
    pub account_id: AccountId,
    pub active_gen: u64,
    pub root_secret: Zeroizing<[u8; 96]>,
    pub level2_sites: Vec<PqCtapSyncLevel2Entry>,
}

impl PqCtapSyncBundle {
    pub fn validate(&self) -> Result<(), String> {
        if self.chain_id.is_empty()
            || self.chain_id.len() > 128
            || self.chain_id.contains('|')
            || self.account_id.is_system_reserved()
            || self.active_gen == 0
            || self.level2_sites.len() > MAX_PQ_CTAP_SYNC_L2_SITES
        {
            return Err("PQ_CTAP_SYNC_INVALID_BUNDLE: invalid chain, account, generation or site count".into());
        }
        Ok(())
    }

    /// Compact deterministic binary encoding (`[v=1, chain_len, chain, acct[16], gen_be64, root[96], n_be16, (tag[32], seed[32])*]`).
    pub fn encode_plaintext(&self) -> Result<Zeroizing<Vec<u8>>, String> {
        self.validate()?;
        let cap = 1 + 1 + self.chain_id.len() + 16 + 8 + 96 + 2 + self.level2_sites.len() * 64;
        let mut buf = Zeroizing::new(Vec::with_capacity(cap));
        buf.push(PQ_CTAP_SYNC_BUNDLE_VERSION);
        buf.push(self.chain_id.len() as u8);
        buf.extend_from_slice(self.chain_id.as_bytes());
        buf.extend_from_slice(self.account_id.as_bytes());
        buf.extend_from_slice(&self.active_gen.to_be_bytes());
        buf.extend_from_slice(&*self.root_secret);
        buf.extend_from_slice(&(self.level2_sites.len() as u16).to_be_bytes());
        for entry in &self.level2_sites {
            buf.extend_from_slice(&entry.blind_tag);
            buf.extend_from_slice(&*entry.site_seed);
        }
        Ok(buf)
    }

    pub fn decode_plaintext(raw: &[u8]) -> Result<Self, String> {
        if raw.len() < 1 + 1 + 1 + 16 + 8 + 96 + 2 || raw[0] != PQ_CTAP_SYNC_BUNDLE_VERSION {
            return Err("PQ_CTAP_SYNC_TRUNCATED_OR_UNSUPPORTED_BUNDLE".into());
        }
        let chain_len = raw[1] as usize;
        if !(1..=128).contains(&chain_len) || raw.len() < 2 + chain_len + 16 + 8 + 96 + 2 {
            return Err("PQ_CTAP_SYNC_INVALID_CHAIN_LEN".into());
        }
        let chain_id = std::str::from_utf8(&raw[2..2 + chain_len])
            .map_err(|_| "PQ_CTAP_SYNC_NON_UTF8_CHAIN")?
            .to_owned();
        let mut pos = 2 + chain_len;
        let account_id = AccountId::from_bytes(raw[pos..pos + 16].try_into().unwrap());
        pos += 16;
        let active_gen = u64::from_be_bytes(raw[pos..pos + 8].try_into().unwrap());
        pos += 8;
        let mut root_secret = Zeroizing::new([0u8; 96]);
        root_secret.copy_from_slice(&raw[pos..pos + 96]);
        pos += 96;
        let l2_count = u16::from_be_bytes(raw[pos..pos + 2].try_into().unwrap()) as usize;
        pos += 2;
        if l2_count > MAX_PQ_CTAP_SYNC_L2_SITES || raw.len() != pos + l2_count * 64 {
            return Err("PQ_CTAP_SYNC_BUNDLE_LENGTH_MISMATCH".into());
        }
        let mut level2_sites = Vec::with_capacity(l2_count);
        for _ in 0..l2_count {
            let blind_tag: [u8; 32] = raw[pos..pos + 32].try_into().unwrap();
            let mut site_seed = Zeroizing::new([0u8; 32]);
            site_seed.copy_from_slice(&raw[pos + 32..pos + 64]);
            pos += 64;
            level2_sites.push(PqCtapSyncLevel2Entry {
                blind_tag,
                site_seed,
            });
        }
        let bundle = Self {
            chain_id,
            account_id,
            active_gen,
            root_secret,
            level2_sites,
        };
        bundle.validate()?;
        Ok(bundle)
    }
}

/// Canonical 71-byte AEAD Additional Authenticated Data binding `(session_id, ek_sha256)`.
pub fn pq_ctap_sync_aad(session_id: &[u8; 16], ek_sha256: &[u8; 32]) -> [u8; 71] {
    let mut aad = [0u8; 71];
    aad[..23].copy_from_slice(b"RTA-PQAUTH-SYNC-AAD-V1|");
    aad[23..39].copy_from_slice(session_id);
    aad[39..71].copy_from_slice(ek_sha256);
    aad
}

/// Derives the one-time `(k_sync[32B], nonce[12B])` pair via `HKDF-SHA512` over
/// `IKM = ss_kem || qr_secret` and `Salt = "RTA-PQAUTH-SYNC-SALT-V1|" || session_id || ek_sha256 || ct_sha256`.
pub fn derive_pq_ctap_sync_key_and_nonce(
    kem_ss: &[u8; 32],
    qr_secret: &[u8; 32],
    session_id: &[u8; 16],
    ek_sha256: &[u8; 32],
    ct_sha256: &[u8; 32],
) -> (Zeroizing<[u8; 32]>, [u8; 12]) {
    let mut ikm = Zeroizing::new([0u8; 64]);
    ikm[..32].copy_from_slice(kem_ss);
    ikm[32..64].copy_from_slice(qr_secret);
    let mut salt = [0u8; 104];
    salt[..24].copy_from_slice(b"RTA-PQAUTH-SYNC-SALT-V1|");
    salt[24..40].copy_from_slice(session_id);
    salt[40..72].copy_from_slice(ek_sha256);
    salt[72..104].copy_from_slice(ct_sha256);
    let hk = Hkdf::<Sha512>::new(Some(&salt), &*ikm);
    let mut okm = Zeroizing::new([0u8; 44]);
    hk.expand(b"RTA-PQAUTH-SYNC-V1", &mut *okm)
        .expect("44-byte HKDF-SHA512 output valid");
    let mut key = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(&okm[..32]);
    let nonce: [u8; 12] = okm[32..44].try_into().unwrap();
    (key, nonce)
}

/// Symmetric `ChaCha20-Poly1305` sealing core shared across Rust, TypeScript, and Swift SDKs.
pub fn seal_pq_ctap_sync_aead(
    kem_ss: &[u8; 32],
    qr_secret: &[u8; 32],
    session_id: &[u8; 16],
    ek_sha256: &[u8; 32],
    ct_sha256: &[u8; 32],
    bundle: &PqCtapSyncBundle,
) -> Result<Vec<u8>, String> {
    use chacha20poly1305::{
        aead::{Aead, KeyInit, Payload},
        ChaCha20Poly1305,
    };
    let pt = bundle.encode_plaintext()?;
    let (key, nonce) =
        derive_pq_ctap_sync_key_and_nonce(kem_ss, qr_secret, session_id, ek_sha256, ct_sha256);
    let aad = pq_ctap_sync_aad(session_id, ek_sha256);
    let cipher = ChaCha20Poly1305::new((&*key).into());
    cipher
        .encrypt(
            (&nonce).into(),
            Payload {
                msg: &pt,
                aad: &aad,
            },
        )
        .map_err(|_| "PQ_CTAP_SYNC_AEAD_ENCRYPT_FAILED".into())
}

/// Symmetric `ChaCha20-Poly1305` opening core shared across Rust, TypeScript, and Swift SDKs.
pub fn open_pq_ctap_sync_aead(
    kem_ss: &[u8; 32],
    qr_secret: &[u8; 32],
    session_id: &[u8; 16],
    ek_sha256: &[u8; 32],
    ct_sha256: &[u8; 32],
    ciphertext_and_tag: &[u8],
) -> Result<PqCtapSyncBundle, String> {
    use chacha20poly1305::{
        aead::{Aead, KeyInit, Payload},
        ChaCha20Poly1305,
    };
    let (key, nonce) =
        derive_pq_ctap_sync_key_and_nonce(kem_ss, qr_secret, session_id, ek_sha256, ct_sha256);
    let aad = pq_ctap_sync_aad(session_id, ek_sha256);
    let cipher = ChaCha20Poly1305::new((&*key).into());
    let pt = Zeroizing::new(
        cipher
            .decrypt(
                (&nonce).into(),
                Payload {
                    msg: ciphertext_and_tag,
                    aad: &aad,
                },
            )
            .map_err(|_| "PQ_CTAP_SYNC_AEAD_AUTH_FAILED")?,
    );
    PqCtapSyncBundle::decode_plaintext(&pt)
}

/// Ephemeral initiator state held in memory on the new device during `PQ-CTAP-Sync`.
/// All private `ML-KEM-768` and QR secret material is zeroized on drop.
pub struct PqCtapSyncInitiatorSession {
    session_id: [u8; 16],
    ek_bytes: [u8; PQ_CTAP_SYNC_MLKEM768_EK_BYTES],
    ek_sha256: [u8; 32],
    dk_bytes: Zeroizing<[u8; PQ_CTAP_SYNC_MLKEM768_DK_BYTES]>,
    qr_secret: Zeroizing<[u8; 32]>,
}

impl PqCtapSyncInitiatorSession {
    pub fn generate() -> Self {
        use rand::RngExt;
        let mut rng = crate::ring::os_seeded_rng();
        let mut kem_seed = Zeroizing::new([0u8; 64]);
        let mut session_id = [0u8; 16];
        let mut qr_secret = Zeroizing::new([0u8; 32]);
        rng.fill(&mut kem_seed[..]);
        loop {
            rng.fill(&mut session_id);
            if session_id != [0u8; 16] {
                break;
            }
        }
        loop {
            rng.fill(&mut qr_secret[..]);
            if *qr_secret != [0u8; 32] {
                break;
            }
        }
        Self::from_deterministic_seeds(&kem_seed, session_id, *qr_secret)
    }

    pub fn from_deterministic_seeds(
        kem_seed: &[u8; 64],
        session_id: [u8; 16],
        qr_secret: [u8; 32],
    ) -> Self {
        use fips203::{
            ml_kem_768,
            traits::{KeyGen as _, SerDes as _},
        };
        let d: [u8; 32] = kem_seed[..32].try_into().unwrap();
        let z: [u8; 32] = kem_seed[32..64].try_into().unwrap();
        let (ek, dk) = ml_kem_768::KG::keygen_from_seed(d, z);
        let ek_bytes = ek.into_bytes();
        let ek_sha256: [u8; 32] = Sha256::digest(ek_bytes).into();
        let dk_bytes = Zeroizing::new(dk.into_bytes());
        Self {
            session_id,
            ek_bytes,
            ek_sha256,
            dk_bytes,
            qr_secret: Zeroizing::new(qr_secret),
        }
    }

    pub fn qr_payload(&self) -> PqCtapSyncQrPayload {
        PqCtapSyncQrPayload {
            session_id: self.session_id,
            ek_sha256: self.ek_sha256,
            qr_secret: self.qr_secret.clone(),
        }
    }

    pub fn qr_uri(&self) -> Zeroizing<String> {
        self.qr_payload().to_uri()
    }

    pub fn encapsulation_key(&self) -> &[u8; PQ_CTAP_SYNC_MLKEM768_EK_BYTES] {
        &self.ek_bytes
    }

    pub fn decapsulate_response(&self, wire_response: &[u8]) -> Result<PqCtapSyncBundle, String> {
        use fips203::{
            ml_kem_768,
            traits::{Decaps as _, SerDes as _},
        };
        if wire_response.len() < PQ_CTAP_SYNC_MLKEM768_CT_BYTES + 16 + 124 {
            return Err("PQ_CTAP_SYNC_RESPONSE_TOO_SHORT".into());
        }
        let ct_raw: [u8; PQ_CTAP_SYNC_MLKEM768_CT_BYTES] = wire_response
            [..PQ_CTAP_SYNC_MLKEM768_CT_BYTES]
            .try_into()
            .unwrap();
        let aead_ct = &wire_response[PQ_CTAP_SYNC_MLKEM768_CT_BYTES..];
        let ct = ml_kem_768::CipherText::try_from_bytes(ct_raw)
            .map_err(|_| "PQ_CTAP_SYNC_INVALID_MLKEM_CT")?;
        let dk = ml_kem_768::DecapsKey::try_from_bytes(*self.dk_bytes)
            .map_err(|_| "PQ_CTAP_SYNC_INVALID_MLKEM_DK")?;
        let ssk = dk
            .try_decaps(&ct)
            .map_err(|_| "PQ_CTAP_SYNC_DECAPS_FAILED")?;
        let ss_bytes = Zeroizing::new(ssk.into_bytes());
        let ct_sha256: [u8; 32] = Sha256::digest(ct_raw).into();
        open_pq_ctap_sync_aead(
            &ss_bytes,
            &self.qr_secret,
            &self.session_id,
            &self.ek_sha256,
            &ct_sha256,
            aead_ct,
        )
    }
}

/// Logged-in responder device encapsulation: verifies `SHA-256(received_ek) == qr.ek_sha256`
/// in constant time, encapsulates a fresh `ML-KEM-768` shared secret, and seals `bundle`
/// into `ct[1088B] || ChaCha20-Poly1305(k_sync, bundle)`.
pub fn encapsulate_pq_ctap_sync_response(
    qr: &PqCtapSyncQrPayload,
    received_ek: &[u8],
    bundle: &PqCtapSyncBundle,
) -> Result<Vec<u8>, String> {
    use fips203::{
        ml_kem_768,
        traits::{Encaps as _, SerDes as _},
    };
    if received_ek.len() != PQ_CTAP_SYNC_MLKEM768_EK_BYTES {
        return Err("PQ_CTAP_SYNC_INVALID_EK_LEN".into());
    }
    let actual_hash: [u8; 32] = Sha256::digest(received_ek).into();
    if !crate::ring::ct_eq_bytes(&actual_hash, &qr.ek_sha256) {
        return Err("PQ_CTAP_SYNC_EK_HASH_MISMATCH: relay MITM detected".into());
    }
    let ek_arr: [u8; PQ_CTAP_SYNC_MLKEM768_EK_BYTES] = received_ek.try_into().unwrap();
    let ek = ml_kem_768::EncapsKey::try_from_bytes(ek_arr)
        .map_err(|_| "PQ_CTAP_SYNC_MALFORMED_EK")?;
    let (ssk, ct) = ek
        .try_encaps()
        .map_err(|_| "PQ_CTAP_SYNC_ENCAPS_FAILED")?;
    let ct_bytes = ct.into_bytes();
    let ss_bytes = Zeroizing::new(ssk.into_bytes());
    let ct_sha256: [u8; 32] = Sha256::digest(ct_bytes).into();
    let aead_ct = seal_pq_ctap_sync_aead(
        &ss_bytes,
        &qr.qr_secret,
        &qr.session_id,
        &qr.ek_sha256,
        &ct_sha256,
        bundle,
    )?;
    let mut out = Vec::with_capacity(PQ_CTAP_SYNC_MLKEM768_CT_BYTES + aead_ct.len());
    out.extend_from_slice(&ct_bytes);
    out.extend_from_slice(&aead_ct);
    Ok(out)
}

/// Public deterministic interoperability fixture for `PQ-CTAP-Sync` across Rust, TS, and Swift.
pub fn pq_ctap_sync_vectors() -> Result<serde_json::Value, String> {
    let session_id: [u8; 16] = std::array::from_fn(|i| 0x10 + i as u8);
    let ek_sha256: [u8; 32] = std::array::from_fn(|i| 0x30 + i as u8);
    let qr_secret: [u8; 32] = std::array::from_fn(|i| 0x50 + i as u8);
    let kem_ss: [u8; 32] = std::array::from_fn(|i| 0x70 + i as u8);
    let ct_sha256: [u8; 32] = std::array::from_fn(|i| 0x90 + i as u8);
    let qr = PqCtapSyncQrPayload {
        session_id,
        ek_sha256,
        qr_secret: Zeroizing::new(qr_secret),
    };
    let bundle = PqCtapSyncBundle {
        chain_id: "qtn-test".into(),
        account_id: AccountId::from_bytes(std::array::from_fn(|i| 1 + i as u8)),
        active_gen: 7,
        root_secret: Zeroizing::new(std::array::from_fn(|i| i as u8)),
        level2_sites: vec![PqCtapSyncLevel2Entry {
            blind_tag: std::array::from_fn(|i| 0xA0 + i as u8),
            site_seed: Zeroizing::new(std::array::from_fn(|i| 0xC0 + i as u8)),
        }],
    };
    let (k_sync, nonce) =
        derive_pq_ctap_sync_key_and_nonce(&kem_ss, &qr_secret, &session_id, &ek_sha256, &ct_sha256);
    let aead = seal_pq_ctap_sync_aead(
        &kem_ss,
        &qr_secret,
        &session_id,
        &ek_sha256,
        &ct_sha256,
        &bundle,
    )?;
    Ok(serde_json::json!({
        "qr_uri": &*qr.to_uri(),
        "k_sync": hex::encode(*k_sync),
        "nonce": hex::encode(nonce),
        "aead": hex::encode(aead),
    }))
}
