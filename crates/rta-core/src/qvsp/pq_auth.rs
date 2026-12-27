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
