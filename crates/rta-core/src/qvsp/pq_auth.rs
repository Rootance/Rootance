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
