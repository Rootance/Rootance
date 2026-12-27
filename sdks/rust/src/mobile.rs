//! Optional UniFFI bridge. Only the fixed public fixture exposes derived seed
//! bytes. The application entry point returns public site material.
use crate::pq_auth::{SiteContext, SiteMaterial};
use fips204::traits::SerDes;
use rta_core::chain_kernel::AccountId;
use zeroize::Zeroizing;

#[derive(uniffi::Record)]
pub struct MobileSite {
    pub account: Vec<u8>,
    pub chain: String,
    pub generation: u64,
    pub origin: String,
    pub persona: u32,
    pub site_epoch: u64,
}

#[derive(uniffi::Record)]
pub struct PublicSiteIdentity {
    pub subject: String,
    pub blind_tag: Vec<u8>,
    pub public_key: Vec<u8>,
}

#[uniffi::export]
pub fn pq_auth_site_identity(
    site: MobileSite,
    root: Vec<u8>,
    level: u8,
    independent: Option<Vec<u8>>,
) -> Option<PublicSiteIdentity> {
    let root = Zeroizing::new(root);
    let independent = independent.map(Zeroizing::new);
    let root: &[u8; 96] = root.as_slice().try_into().ok()?;
    let ctx = SiteContext {
        chain: &site.chain,
        account: AccountId::from_bytes(site.account.try_into().ok()?),
        generation: site.generation,
        origin: &site.origin,
        persona: site.persona,
        site_epoch: site.site_epoch,
    };
    let material = match (level, independent.as_ref()) {
        (1, None) => SiteMaterial::Level1(root),
        (2, Some(secret)) => SiteMaterial::Level2(secret.as_slice().try_into().ok()?),
        _ => return None,
    };
    Some(PublicSiteIdentity {
        subject: ctx.subject(root).ok()?,
        blind_tag: ctx.blind_tag(root).ok()?.to_vec(),
        public_key: ctx.keys(material).ok()?.public_key.into_bytes().to_vec(),
    })
}

#[uniffi::export]
pub fn pq_auth_public_vectors() -> String {
    crate::pq_auth::pq_auth_vectors()
        .expect("valid public fixture")
        .to_string()
}

#[test]
fn qvsp_q4_uniffi_mobile_site() {
    use sha2::{Digest, Sha256};
    let vectors: serde_json::Value = serde_json::from_str(&pq_auth_public_vectors()).unwrap();
    let input = || MobileSite {
        account: (0..16).collect(),
        chain: "qtn-test".into(),
        generation: 7,
        origin: "https://app.example.test".into(),
        persona: 0x01020304,
        site_epoch: 0x0102030405060708,
    };
    for level in 1..=2 {
        let id = pq_auth_site_identity(
            input(),
            (0..96).collect(),
            level,
            (level == 2).then(|| (96..128).collect()),
        )
        .unwrap();
        assert_eq!(vectors["sub"], id.subject);
        assert_eq!(vectors["blind"], hex::encode(id.blind_tag));
        assert_eq!(
            vectors[format!("pk{level}_sha256")],
            hex::encode(Sha256::digest(id.public_key))
        );
    }
    assert!(pq_auth_site_identity(input(), (0..96).collect(), 2, None).is_none());
}
