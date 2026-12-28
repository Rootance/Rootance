//! Relying party state. Persist the binding and one-shot challenge in one
//! transaction in a multi-process service. The SDK serializes changes with &mut.
use super::*;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use fips204::{
    ml_dsa_65,
    traits::{SerDes, Signer, Verifier},
};
use rta_core::chain_kernel::CosePasskeyAlg;
use std::collections::BTreeMap;

const SESSION: &[u8] = b"RTA-PQAUTH-SESSION-V1";
const LINK: &[u8] = b"RTA-PQAUTH-GENERATION-LINK-V1";
pub const MAX_SESSION_SECS: u64 = 8 * 3600;
pub const MAX_CHALLENGE_SECS: u64 = 300;
pub const MAX_PENDING_CHALLENGES: usize = 16_384;

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct PqAuthSessionDelegation {
    #[cbor(key = 1)]
    pub version: u8,
    #[cbor(key = 2)]
    pub chain_id: String,
    #[cbor(key = 3)]
    pub rp_origin: String,
    #[cbor(key = 4)]
    pub rp_public_key: ByteArray<1952>,
    #[cbor(key = 5)]
    pub session_alg: i32,
    #[cbor(key = 6)]
    pub session_public_key: ByteBuf,
    #[cbor(key = 7)]
    pub issued_at_unix_secs: u64,
    #[cbor(key = 8)]
    pub expires_at_unix_secs: u64,
    #[cbor(key = 9)]
    pub nonce: ByteBuf,
    #[cbor(key = 10)]
    pub sub_rp: String,
    #[cbor(key = 11)]
    pub active_gen: u64,
    #[cbor(key = 12)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prev_gen_link_sig: Option<ByteBuf>,
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct SignedDelegation {
    #[cbor(key = 1)]
    pub delegation: PqAuthSessionDelegation,
    #[cbor(key = 2)]
    pub signature: ByteBuf,
}
impl SignedDelegation {
    pub fn from_wire(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() > 16384 {
            return Err("delegation too large".into());
        }
        let s: Self = cbor2::from_slice(bytes).map_err(|_| "invalid delegation wire")?;
        if encode(&s)? != bytes {
            return Err("noncanonical delegation".into());
        }
        Ok(s)
    }
}

fn verify(pk: &ByteArray<1952>, msg: &[u8], sig: &[u8], role: &[u8]) -> Result<(), String> {
    let pk = ml_dsa_65::PublicKey::try_from_bytes(**pk).map_err(|_| "bad site key")?;
    if !pk.verify(
        msg,
        &sig.try_into().map_err(|_| "invalid signature size")?,
        role,
    ) {
        return Err("bad PQ-Auth signature".into());
    }
    Ok(())
}
impl PqAuthSessionDelegation {
    fn link(&self, old_gen: u64) -> Result<Vec<u8>, String> {
        encode(&(
            &self.chain_id,
            &self.rp_origin,
            &self.sub_rp,
            old_gen,
            self.active_gen,
            &self.rp_public_key,
            &self.nonce,
        ))
    }
    pub fn link_from(&mut self, previous: u64, old: &ml_dsa_65::PrivateKey) -> Result<(), String> {
        if previous >= self.active_gen {
            return Err("non-increasing generation".into());
        }
        self.prev_gen_link_sig = Some(
            old.try_sign(&self.link(previous)?, LINK)
                .map_err(str::to_owned)?
                .to_vec()
                .into(),
        );
        Ok(())
    }
    pub fn sign(self, key: &ml_dsa_65::PrivateKey) -> Result<SignedDelegation, String> {
        let signature = key
            .try_sign(&encode(&self)?, SESSION)
            .map_err(str::to_owned)?
            .to_vec()
            .into();
        Ok(SignedDelegation {
            delegation: self,
            signature,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecoveryMethod {
    OldKeyOnly,
    IndependentReview,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SiteBinding {
    pub generation: u64,
    pub key: ByteArray<1952>,
    pub recovery: RecoveryMethod,
}

pub struct RelyingParty {
    chain: String,
    origin: String,
    bindings: BTreeMap<String, SiteBinding>,
    challenges: BTreeMap<[u8; 32], (u64, u64)>,
    max_challenges: usize,
}

impl RelyingParty {
    pub fn new(chain: &str, origin: &str) -> Result<Self, String> {
        https_host(origin)?;
        if chain.is_empty() {
            return Err("missing chain".into());
        }
        Ok(Self {
            chain: chain.into(),
            origin: origin.into(),
            bindings: Default::default(),
            challenges: Default::default(),
            max_challenges: MAX_PENDING_CHALLENGES,
        })
    }
    pub fn with_max_challenges(mut self, max: usize) -> Self {
        self.max_challenges = max.max(1);
        self
    }
    pub fn challenge(&mut self, now: u64) -> Result<ByteBuf, String> {
        self.challenges.retain(|_, (_, end)| *end > now);
        while self.challenges.len() >= self.max_challenges {
            let Some(oldest) = self
                .challenges
                .iter()
                .min_by_key(|(_, &(issued, end))| (end, issued))
                .map(|(k, _)| *k)
            else {
                break;
            };
            self.challenges.remove(&oldest);
        }
        let nonce = *fresh_site();
        let expires = now
            .checked_add(MAX_CHALLENGE_SECS)
            .ok_or("challenge deadline overflow")?;
        self.challenges.insert(nonce, (now, expires));
        Ok(nonce.to_vec().into())
    }
    pub fn binding(&self, sub: &str) -> Option<&SiteBinding> {
        self.bindings.get(sub)
    }
    /// Registration is an explicit application action, separate from login.
    pub fn enroll(
        &mut self,
        s: &SignedDelegation,
        now: u64,
        recovery: RecoveryMethod,
    ) -> Result<(), String> {
        self.accept(s, now, Some(recovery), |_, _| false)
    }
    pub fn login(&mut self, s: &SignedDelegation, now: u64) -> Result<(), String> {
        self.accept(s, now, None, |_, _| false)
    }
    /// The RP supplies this verifier from its previously enrolled, independent
    /// recovery channel. Never take the approval from the login request.
    pub fn reviewed_login(
        &mut self,
        s: &SignedDelegation,
        now: u64,
        verify_review: impl FnOnce(&SiteBinding, &PqAuthSessionDelegation) -> bool,
    ) -> Result<(), String> {
        self.accept(s, now, None, verify_review)
    }
    fn accept(
        &mut self,
        s: &SignedDelegation,
        now: u64,
        enroll: Option<RecoveryMethod>,
        review: impl FnOnce(&SiteBinding, &PqAuthSessionDelegation) -> bool,
    ) -> Result<(), String> {
        let d = &s.delegation;
        let nonce: [u8; 32] = d
            .nonce
            .as_ref()
            .try_into()
            .map_err(|_| "invalid challenge")?;
        let &(issued, deadline) = self
            .challenges
            .get(&nonce)
            .ok_or("unknown or consumed challenge")?;
        if d.version != 1
            || d.chain_id != self.chain
            || d.rp_origin != self.origin
            || d.active_gen == 0
            || d.sub_rp.len() != 43
            || URL_SAFE_NO_PAD
                .decode(&d.sub_rp)
                .map_err(|_| "invalid subject")?
                .len()
                != 32
            || !(issued..=now).contains(&d.issued_at_unix_secs)
            || now >= deadline
            || now >= d.expires_at_unix_secs
            || d.expires_at_unix_secs - d.issued_at_unix_secs > MAX_SESSION_SECS
        {
            return Err("wrong or expired PQ-Auth delegation".into());
        }
        let alg = match d.session_alg {
            -7 => CosePasskeyAlg::Es256Classical,
            -49 => CosePasskeyAlg::MlDsa65PostQuantum,
            _ => return Err("unsupported session algorithm".into()),
        };
        rta_core::account_id::validate_canonical_public_key_bytes(alg, &d.session_public_key)
            .map_err(|e| e.to_string())?;
        if d.session_public_key.as_ref() == d.rp_public_key.as_ref() {
            return Err("session key must be independent".into());
        }
        verify(&d.rp_public_key, &encode(d)?, &s.signature, SESSION)?;
        let recovery = match (self.bindings.get(&d.sub_rp), enroll) {
            (None, Some(method)) if d.prev_gen_link_sig.is_none() => method,
            (Some(old), None) => {
                if old.generation == d.active_gen
                    && old.key == d.rp_public_key
                    && d.prev_gen_link_sig.is_none()
                {
                    // Existing binding.
                } else if d.active_gen > old.generation && d.rp_public_key != old.key {
                    if let Some(sig) = &d.prev_gen_link_sig {
                        verify(&old.key, &d.link(old.generation)?, sig, LINK)?;
                    } else if old.recovery != RecoveryMethod::IndependentReview || !review(old, d) {
                        return Err("old site signature or independent review required".into());
                    }
                } else {
                    return Err("generation rollback or unexpected key".into());
                }
                old.recovery
            }
            _ => return Err("unexpected enrollment state".into()),
        };
        self.challenges.remove(&nonce);
        self.bindings.insert(
            d.sub_rp.clone(),
            SiteBinding {
                generation: d.active_gen,
                key: d.rp_public_key,
                recovery,
            },
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_q4_rp_challenge_table_evicts_oldest_at_capacity() {
        let mut rp = RelyingParty::new("rta-test", "https://app.example.test")
            .unwrap()
            .with_max_challenges(2);
        let c1: [u8; 32] = rp.challenge(10).unwrap().as_ref().try_into().unwrap();
        let c2: [u8; 32] = rp.challenge(11).unwrap().as_ref().try_into().unwrap();
        assert_eq!(rp.challenges.len(), 2);
        let c3: [u8; 32] = rp.challenge(12).unwrap().as_ref().try_into().unwrap();
        assert_eq!(rp.challenges.len(), 2);
        assert!(!rp.challenges.contains_key(&c1));
        assert!(rp.challenges.contains_key(&c2) && rp.challenges.contains_key(&c3));
    }
}
