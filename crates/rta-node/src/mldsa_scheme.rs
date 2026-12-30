//! Custom Attributable FIPS 204 `ML-DSA-65` Commonware `Signer`, `PublicKey`, and
//! `simplex::scheme::Scheme` implementation (`RFC-001` M3 + domain/fault-injection hardening).
//!
//! - Uses **deterministic FIPS 204 `ML-DSA-65`** (`try_sign_with_seed(&[0u8; 32], ...)`) as
//!   required by `commonware-consensus::simplex` so identical vote subjects produce byte-identical
//!   signatures for equivocation detection and single-seed deterministic simulation reproducibility.
//! - **Groot Bruinderink & Pessl (2018) deterministic-signing fault countermeasures**:
//!   1. `REMEMBERED_SIGNATURES = 16` bounded memoization queue returns previously verified bytes
//!      on `Nullify` retries instead of re-invoking deterministic nonce sampling;
//!   2. Every fresh signature is computed **twice**, compared byte-for-byte, checked against the
//!      256-byte `SampleInBall` `SHAKE256` stream limit, and **verified against the pre-expanded
//!      public key** before release; any mismatch, verification failure, or panic wipes scratch
//!      stack memory and latches the process/instance fault kill-switch so a faulted host never
//!      emits a key-leaking `(faulty_sig, honest_sig)` pair.
//! - **Pre-expanded FIPS 204 keys & per-participant verified-vote ring cache**: `MlDsa65PublicKey`
//!   and `MlDsa65PrivateKey` expand matrix `A` and unpacked vectors once at construction/decode
//!   time (eliminating per-vote `try_from_bytes` SHAKE128 expansion), and `MlDsa65SimplexScheme`
//!   caches up to `16` verified `(payload_sha3, sig)` pairs per validator index.
//! - **Chain, Committee-Turn & Signer-Index Domain Binding**: `MlDsa65SimplexScheme` derives its
//!   Simplex namespace via [`derive_simplex_namespace`] (`chain_id + validator_set_digest +
//!   turn_digest`) and signs [`rta_simplex_vote_payload`] (`signer_index || subject_msg`),
//!   eliminating cross-chain `Nullify` replay, cross-chain `L1ConsensusEquivocation` mis-slashing,
//!   and rogue-seat key-copying.

use bytes::BufMut;
use commonware_codec::{
    types::lazy::Lazy, util::max_items_size, Buf, Encode, EncodeSize, Error as CodecError,
    FixedSize, Read, ReadExt, ReadRangeExt, Write,
};
use commonware_consensus::{
    simplex::{
        scheme::Namespace as SimplexNamespace,
        types::{Activity, Finalize, Notarize, Nullify, Subject as SimplexSubject},
    },
    types::Attributable,
    Epochable, Viewable,
};
use commonware_cryptography::{
    certificate::{
        AssemblyError, Attestation, Attester as CertificateAttester, Membership,
        Namespace as CertificateNamespace, Roster as CertificateRoster,
        Signer as CertificateSigner, Signers, Subject as CertificateSubject,
        UnboundedCodec as CertificateUnboundedCodec, Verification,
        Verifier as CertificateVerifier,
    },
    Digest, PrivateKey as CwPrivateKey, PublicKey as CwPublicKey, Signature as CwSignature,
    Signer as CwSigner, Verifier as CwVerifier,
};
use commonware_math::algebra::Random;
use commonware_parallel::Strategy;
use commonware_utils::{
    bitmap::BitMap,
    iter::NonEmpty,
    ordered::{Quorum, Set},
    Array, N3f1, Participant, Span, Widen,
};
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen, SerDes, Signer as FipsSigner, Verifier as FipsVerifier};
use rta_core::{
    committee::{
        derive_simplex_namespace, rta_mldsa65_namespaced_payload, rta_simplex_vote_payload,
        SigningFraudEvidence, RTA_COMMONWARE_MLDSA65_CTX,
    },
    light_client::compute_simplex_validator_set_digest,
    ring::{sig_within_sample_in_ball_limit, PK_BYTES, SIG_BYTES},
};
use rand_core::CryptoRng;
use serde_bytes::{ByteArray, ByteBuf};
use sha3::{Digest as Sha3Digest, Sha3_256};
use std::collections::{BTreeSet, VecDeque};
use std::fmt::{Debug, Display, Formatter};
use std::hash::{Hash, Hasher};
use std::ops::Deref;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, Mutex, RwLock,
};
use zeroize::Zeroizing;

/// Seed length for FIPS 204 `ML-DSA-65` key generation (`32` bytes).
pub const MLDSA65_SEED_LEN: usize = 32;

/// Number of recent signed / verified `(payload_sha3, signature)` entries remembered per key or
/// committee participant (`2` votes per view => covers `>= 8` views of retries & re-checks).
pub const REMEMBERED_SIGNATURES: usize = 16;

/// Stack scratch wipe size (`128 KiB`, covering `ML-DSA-65`'s ~105 KiB peak stack depth)
/// overwritten via volatile writes on every signing return and fault abort.
const STACK_WIPE_BYTES: usize = 128 * 1024;

/// Process-wide latched fault indicator tripped if a deterministic `ML-DSA-65` double-sign
/// mismatch or post-sign self-verification failure ever occurs on real hardware.
static PROCESS_SIGNER_FAULTED: AtomicBool = AtomicBool::new(false);

#[inline(never)]
fn wipe_stack_scratch() {
    let mut scratch = [0u8; STACK_WIPE_BYTES];
    for b in &mut scratch {
        // SAFETY: `b` points to a valid local stack byte.
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    std::sync::atomic::compiler_fence(Ordering::SeqCst);
}

fn sha3_payload_digest(payload: &[u8]) -> [u8; 32] {
    Sha3_256::digest(payload).into()
}

fn remember_signature(
    queue: &mut VecDeque<([u8; 32], MlDsa65Signature)>,
    digest: [u8; 32],
    sig: MlDsa65Signature,
) {
    if queue.iter().any(|(d, s)| *d == digest && *s == sig) {
        return;
    }
    if queue.len() >= REMEMBERED_SIGNATURES {
        queue.pop_front();
    }
    queue.push_back((digest, sig));
}

#[cfg(test)]
#[derive(Clone, Copy, Debug)]
enum InjectedSignFault {
    /// Flips 1 bit only in the first signing pass (simulating a transient single-bit CPU/RAM fault
    /// that could still produce a valid or invalid signature on a perturbed nonce).
    TransientFirstPassBitFlip,
    /// Flips 1 bit identically in both passes (simulating a persistent fault in `\mu` / message
    /// path caught by the post-sign self-verification gate).
    PersistentBothPassesBitFlip,
}

#[cfg(test)]
std::thread_local! {
    static TEST_SIGN_FAULT: std::cell::Cell<Option<InjectedSignFault>> = const { std::cell::Cell::new(None) };
}

/// Deterministic FIPS 204 `ML-DSA-65` private key implementing Commonware's [`CwSigner`] and
/// [`CwPrivateKey`] traits, with pre-expanded FIPS 204 key structures and Groot Bruinderink–Pessl
/// fault-injection countermeasures.
///
/// Serializes as its compact 32-byte FIPS 204 `xi` seed and zeroizes all secret key material when
/// the last handle drops.
#[derive(Clone)]
pub struct MlDsa65PrivateKey {
    seed: Arc<Zeroizing<[u8; MLDSA65_SEED_LEN]>>,
    pk: MlDsa65PublicKey,
    sk_bytes: Arc<Zeroizing<[u8; ml_dsa_65::SK_LEN]>>,
    sk_expanded: Arc<ml_dsa_65::PrivateKey>,
    signed_memo: Arc<Mutex<VecDeque<([u8; 32], MlDsa65Signature)>>>,
    local_faulted: Arc<AtomicBool>,
}

impl MlDsa65PrivateKey {
    /// Deterministically expands a 32-byte FIPS 204 `xi` seed into an `ML-DSA-65` keypair once.
    pub fn from_seed_bytes(seed: [u8; MLDSA65_SEED_LEN]) -> Self {
        let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&seed);
        let pk_raw = pk.clone().into_bytes();
        let sk_raw = Zeroizing::new(sk.clone().into_bytes());
        Self {
            seed: Arc::new(Zeroizing::new(seed)),
            pk: MlDsa65PublicKey {
                raw: Arc::new(pk_raw),
                expanded: Arc::new(pk),
            },
            sk_bytes: Arc::new(sk_raw),
            sk_expanded: Arc::new(sk),
            signed_memo: Arc::new(Mutex::new(VecDeque::with_capacity(REMEMBERED_SIGNATURES))),
            local_faulted: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Returns a read-only reference to the 32-byte FIPS 204 seed.
    pub fn seed_bytes(&self) -> &[u8; MLDSA65_SEED_LEN] {
        &self.seed
    }

    /// Returns the raw FIPS 204 `ML-DSA-65` secret key bytes (`4,032 B`).
    pub fn raw_sk_bytes(&self) -> &[u8; ml_dsa_65::SK_LEN] {
        &self.sk_bytes
    }

    /// Returns the raw FIPS 204 `ML-DSA-65` public key bytes (`1,952 B`).
    pub fn raw_pk_bytes(&self) -> &[u8; PK_BYTES] {
        self.pk.as_array()
    }

    /// Returns `true` if a deterministic-signing fault has ever been detected on this key or process.
    pub fn is_faulted(&self) -> bool {
        PROCESS_SIGNER_FAULTED.load(Ordering::SeqCst) || self.local_faulted.load(Ordering::SeqCst)
    }

    #[inline(never)]
    fn sign_twice_and_verify(&self, payload: &[u8]) -> Option<[u8; SIG_BYTES]> {
        rta_ct::secret_slice(&**self.sk_bytes);
        #[cfg_attr(not(test), allow(unused_mut))]
        let mut sig_a = self
            .sk_expanded
            .try_sign_with_seed(&[0u8; 32], payload, RTA_COMMONWARE_MLDSA65_CTX)
            .ok()?;
        #[cfg_attr(not(test), allow(unused_mut))]
        let mut sig_b = self
            .sk_expanded
            .try_sign_with_seed(&[0u8; 32], payload, RTA_COMMONWARE_MLDSA65_CTX)
            .ok()?;
        #[cfg(test)]
        if let Some(fault) = TEST_SIGN_FAULT.with(|c| c.get()) {
            match fault {
                InjectedSignFault::TransientFirstPassBitFlip => {
                    sig_a[64] ^= 0x01;
                }
                InjectedSignFault::PersistentBothPassesBitFlip => {
                    sig_a[64] ^= 0x01;
                    sig_b[64] ^= 0x01;
                }
            }
        }
        let ok = rta_ct::open(
            rta_ct::ct_eq_slice(&sig_a, &sig_b)
                && sig_within_sample_in_ball_limit(&sig_a)
                && self.pk.verify_raw_payload(payload, &sig_a),
        );
        if !ok {
            return None;
        }
        rta_ct::open_slice(&sig_a);
        Some(sig_a)
    }

    /// Signs a pre-formatted payload deterministically with memoization, dual-computation
    /// comparison, 256-byte `SampleInBall` check, and post-sign self-verification.
    /// Returns `None` and latches the fault kill-switch if any fault is detected.
    pub fn try_sign_payload_checked(&self, payload: &[u8]) -> Option<MlDsa65Signature> {
        if self.is_faulted() {
            return None;
        }
        let digest = sha3_payload_digest(payload);
        {
            let guard = self
                .signed_memo
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some((_, cached)) = guard.iter().find(|(d, _)| *d == digest) {
                return Some(cached.clone());
            }
        }

        struct FaultWipeGuard<'a> {
            local_faulted: &'a AtomicBool,
            latch_process: bool,
        }
        impl Drop for FaultWipeGuard<'_> {
            fn drop(&mut self) {
                wipe_stack_scratch();
                self.local_faulted.store(true, Ordering::SeqCst);
                if self.latch_process || std::thread::panicking() {
                    PROCESS_SIGNER_FAULTED.store(true, Ordering::SeqCst);
                }
                eprintln!(
                    "FATAL: ML-DSA-65 signing fault detected, this process signs nothing more: check the hardware, then restart"
                );
            }
        }
        #[cfg(test)]
        let latch_process = TEST_SIGN_FAULT.with(|c| c.get().is_none());
        #[cfg(not(test))]
        let latch_process = true;

        let _hw = rta_ct::hw::HardwareCtGuard::enter();
        let wipe_guard = FaultWipeGuard {
            local_faulted: &self.local_faulted,
            latch_process,
        };
        let raw_sig = rta_ct::run_and_wipe_stack::<STACK_WIPE_BYTES, _>(|| {
            self.sign_twice_and_verify(payload)
        })?;
        core::mem::forget(wipe_guard);

        let sig = MlDsa65Signature(Arc::new(raw_sig));
        let mut guard = self
            .signed_memo
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        remember_signature(&mut guard, digest, sig.clone());
        Some(sig)
    }

    /// Produces a deterministic FIPS 204 `ML-DSA-65` signature over `(namespace, msg)` using
    /// `rnd = 0^32` (FIPS 204 Algorithm 2 deterministic mode) with full fault-injection checks.
    pub fn sign_deterministic(&self, namespace: &[u8], msg: &[u8]) -> MlDsa65Signature {
        let payload = rta_mldsa65_namespaced_payload(namespace, msg);
        self.try_sign_payload_checked(&payload).expect(
            "CRITICAL: ML-DSA-65 deterministic signing fault detected; halting to prevent key leakage",
        )
    }
}

impl Debug for MlDsa65PrivateKey {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "MlDsa65PrivateKey(pk={}..)", hex::encode(&self.pk.raw[..8]))
    }
}

impl Display for MlDsa65PrivateKey {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        Debug::fmt(self, f)
    }
}

impl Random for MlDsa65PrivateKey {
    fn random(mut rng: impl CryptoRng) -> Self {
        let mut seed = Zeroizing::new([0u8; MLDSA65_SEED_LEN]);
        rng.fill_bytes(&mut *seed);
        Self::from_seed_bytes(*seed)
    }
}

impl Write for MlDsa65PrivateKey {
    fn write(&self, buf: &mut impl BufMut) {
        (*self.seed).write(buf);
    }
}

impl Read for MlDsa65PrivateKey {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        let raw = Zeroizing::new(<[u8; MLDSA65_SEED_LEN]>::read(buf)?);
        Ok(Self::from_seed_bytes(*raw))
    }
}

impl FixedSize for MlDsa65PrivateKey {
    const SIZE: usize = MLDSA65_SEED_LEN;
}

impl CwSigner for MlDsa65PrivateKey {
    type Signature = MlDsa65Signature;
    type PublicKey = MlDsa65PublicKey;

    fn public_key(&self) -> Self::PublicKey {
        self.pk.clone()
    }

    fn sign(&self, namespace: &[u8], msg: &[u8]) -> Self::Signature {
        self.sign_deterministic(namespace, msg)
    }
}

impl CwPrivateKey for MlDsa65PrivateKey {}

/// Validated, pre-expanded FIPS 204 `ML-DSA-65` public key (`1,952` bytes) implementing
/// Commonware's [`CwPublicKey`], [`CwVerifier`], [`Span`], and [`Array`] traits.
#[derive(Clone)]
pub struct MlDsa65PublicKey {
    raw: Arc<[u8; PK_BYTES]>,
    expanded: Arc<ml_dsa_65::PublicKey>,
}

impl PartialEq for MlDsa65PublicKey {
    fn eq(&self, other: &Self) -> bool {
        self.raw == other.raw
    }
}

impl Eq for MlDsa65PublicKey {}

impl PartialOrd for MlDsa65PublicKey {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for MlDsa65PublicKey {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.raw.cmp(&other.raw)
    }
}

impl MlDsa65PublicKey {
    /// Parses, validates, and pre-expands a `1,952`-byte FIPS 204 `ML-DSA-65` public key once.
    pub fn from_bytes(raw: [u8; PK_BYTES]) -> Result<Self, CodecError> {
        let expanded = ml_dsa_65::PublicKey::try_from_bytes(raw)
            .map_err(|_| CodecError::Invalid("MlDsa65PublicKey", "malformed FIPS 204 public key"))?;
        Ok(Self {
            raw: Arc::new(raw),
            expanded: Arc::new(expanded),
        })
    }

    /// Returns the raw `1,952`-byte public key array.
    pub fn as_array(&self) -> &[u8; PK_BYTES] {
        &self.raw
    }

    /// Verifies an already-formatted payload against the pre-expanded public key and enforces the
    /// deterministic 256-byte `SampleInBall` `SHAKE256` stream limit.
    #[inline]
    pub fn verify_raw_payload(&self, payload: &[u8], sig: &[u8; SIG_BYTES]) -> bool {
        sig_within_sample_in_ball_limit(sig)
            && self
                .expanded
                .verify(payload, sig, RTA_COMMONWARE_MLDSA65_CTX)
    }
}

impl Hash for MlDsa65PublicKey {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.raw.as_slice().hash(state);
    }
}

impl AsRef<[u8]> for MlDsa65PublicKey {
    fn as_ref(&self) -> &[u8] {
        self.raw.as_slice()
    }
}

impl Deref for MlDsa65PublicKey {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        self.raw.as_slice()
    }
}

impl Debug for MlDsa65PublicKey {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "mldsa65:{}", hex::encode(&self.raw[..12]))
    }
}

impl Display for MlDsa65PublicKey {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", hex::encode(&self.raw[..16]))
    }
}

impl Write for MlDsa65PublicKey {
    fn write(&self, buf: &mut impl BufMut) {
        buf.put_slice(self.raw.as_slice());
    }
}

impl Read for MlDsa65PublicKey {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        if buf.remaining() < PK_BYTES {
            return Err(CodecError::EndOfBuffer);
        }
        let mut raw = Box::new([0u8; PK_BYTES]);
        buf.copy_to_slice(raw.as_mut_slice());
        let expanded = ml_dsa_65::PublicKey::try_from_bytes(*raw)
            .map_err(|_| CodecError::Invalid("MlDsa65PublicKey", "malformed FIPS 204 public key"))?;
        Ok(Self {
            raw: Arc::from(raw),
            expanded: Arc::new(expanded),
        })
    }
}

impl FixedSize for MlDsa65PublicKey {
    const SIZE: usize = PK_BYTES;
}

impl Span for MlDsa65PublicKey {}
impl Array for MlDsa65PublicKey {}

impl CwVerifier for MlDsa65PublicKey {
    type Signature = MlDsa65Signature;

    fn verify(&self, namespace: &[u8], msg: &[u8], sig: &Self::Signature) -> bool {
        let payload = rta_mldsa65_namespaced_payload(namespace, msg);
        self.verify_raw_payload(&payload, &sig.0)
    }
}

impl CwPublicKey for MlDsa65PublicKey {}

/// FIPS 204 `ML-DSA-65` signature (`3,309` bytes) implementing Commonware's [`CwSignature`],
/// [`Span`], and [`Array`] traits.
#[derive(Clone, Eq, PartialEq, Ord, PartialOrd)]
pub struct MlDsa65Signature(Arc<[u8; SIG_BYTES]>);

impl MlDsa65Signature {
    /// Wraps a raw `3,309`-byte `ML-DSA-65` signature.
    pub fn from_bytes(raw: [u8; SIG_BYTES]) -> Self {
        Self(Arc::new(raw))
    }

    /// Returns the raw `3,309`-byte signature array.
    pub fn as_array(&self) -> &[u8; SIG_BYTES] {
        &self.0
    }
}

impl Hash for MlDsa65Signature {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.0.as_slice().hash(state);
    }
}

impl AsRef<[u8]> for MlDsa65Signature {
    fn as_ref(&self) -> &[u8] {
        self.0.as_slice()
    }
}

impl Deref for MlDsa65Signature {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        self.0.as_slice()
    }
}

impl Debug for MlDsa65Signature {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "MlDsa65Sig({}..)", hex::encode(&self.0[..8]))
    }
}

impl Display for MlDsa65Signature {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", hex::encode(&self.0[..12]))
    }
}

impl Write for MlDsa65Signature {
    fn write(&self, buf: &mut impl BufMut) {
        buf.put_slice(self.0.as_slice());
    }
}

impl Read for MlDsa65Signature {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        if buf.remaining() < SIG_BYTES {
            return Err(CodecError::EndOfBuffer);
        }
        let mut raw = Box::new([0u8; SIG_BYTES]);
        buf.copy_to_slice(raw.as_mut_slice());
        Ok(Self(Arc::from(raw)))
    }
}

impl FixedSize for MlDsa65Signature {
    const SIZE: usize = SIG_BYTES;
}

impl Span for MlDsa65Signature {}
impl Array for MlDsa65Signature {}
impl CwSignature for MlDsa65Signature {}

/// Attributable `ML-DSA-65` quorum certificate pairing a compact signer bitmap with each signer's
/// independent FIPS 204 `ML-DSA-65` signature.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct MlDsa65Certificate {
    pub signers: Signers,
    pub signatures: Vec<Lazy<MlDsa65Signature>>,
}

impl MlDsa65Certificate {
    /// Empty placeholder certificate (`signers.count() == 0`, `encoded_certificate.is_empty()`)
    /// used in memory for cold (>24h pruned) blocks synchronized via `BatchFinalityAuth::LandmarkAnchored`.
    pub fn empty_placeholder(participants: usize) -> Self {
        Self {
            signers: Signers::new(participants as u32, std::iter::empty())
                .expect("empty Signers::new is infallible"),
            signatures: Vec::new(),
        }
    }
}

impl Write for MlDsa65Certificate {
    fn write(&self, writer: &mut impl BufMut) {
        self.signers.write(writer);
        self.signatures.write(writer);
    }
}

impl EncodeSize for MlDsa65Certificate {
    fn encode_size(&self) -> usize {
        self.signers.encode_size() + self.signatures.encode_size()
    }
}

impl Read for MlDsa65Certificate {
    type Cfg = usize;

    fn read_cfg(reader: &mut impl Buf, participants: &usize) -> Result<Self, CodecError> {
        let signers = Signers::read_cfg(reader, participants)?;
        if signers.count() == 0 {
            return Err(CodecError::Invalid(
                "MlDsa65Certificate",
                "certificate contains no signers",
            ));
        }
        let signatures = Vec::<Lazy<MlDsa65Signature>>::read_range(reader, ..=*participants)?;
        if signers.count() != signatures.len() {
            return Err(CodecError::Invalid(
                "MlDsa65Certificate",
                "signers bitmap count and signatures count differ",
            ));
        }
        Ok(Self {
            signers,
            signatures,
        })
    }
}

fn compute_set_digest(participants: &Set<MlDsa65PublicKey>) -> [u8; 32] {
    let raw_pks: Vec<[u8; PK_BYTES]> = participants.iter().map(|pk| *pk.as_array()).collect();
    compute_simplex_validator_set_digest(&raw_pks)
}

/// Derives the deterministic default 32-byte leader-election schedule seed from
/// `(chain_id, validator_set_digest, turn_digest)`.
pub fn derive_default_leader_beacon_seed(
    chain_id: &str,
    validator_set_digest: &[u8; 32],
    turn_digest: Option<&[u8; 32]>,
) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(b"RTA-SIMPLEX-ELECTOR-SEED-V1|");
    h.update((chain_id.len() as u32).to_be_bytes());
    h.update(chain_id.as_bytes());
    h.update(validator_set_digest);
    match turn_digest {
        Some(td) => {
            h.update([1u8]);
            h.update(td);
        }
        None => h.update([0u8]),
    }
    h.finalize().into()
}

/// Derives the deterministic leader-election schedule seed for a signed Simplex [`rta_core::genesis::EpochStart`].
///
/// - At genesis (`epoch == 0 && height == 0`), returns [`derive_default_leader_beacon_seed`]
///   unchanged.
/// - For later epochs (`epoch > 0`), mixes `(epoch, height, digest)` from the quorum-signed
///   `EpochStart` anchor (`PublicGenesis` CBOR key 11), where `digest` is the finalized boundary
///   block's `simplex_digest` (which commits to `block_entropy == fast_beacon`, incorporating
///   `latest_strong_beacon` and the proposer's RANDAO reveal). Because `EpochStart` is immutable in
///   the signed genesis document, lagging catch-up validators and mid-epoch restarted validators
///   derive the exact same schedule seed without reading mutable tip state.
pub fn derive_epoch_leader_beacon_seed(
    chain_id: &str,
    validator_set_digest: &[u8; 32],
    turn_digest: Option<&[u8; 32]>,
    epoch_start: &rta_core::genesis::EpochStart,
) -> [u8; 32] {
    let base = derive_default_leader_beacon_seed(chain_id, validator_set_digest, turn_digest);
    if epoch_start.epoch == 0 && epoch_start.height == 0 {
        return base;
    }
    let mut h = Sha3_256::new();
    h.update(b"RTA-SIMPLEX-ELECTOR-EPOCH-START-V1|");
    h.update(base);
    h.update(epoch_start.epoch.to_be_bytes());
    h.update(epoch_start.height.to_be_bytes());
    h.update(epoch_start.digest.as_slice());
    h.finalize().into()
}

/// Attributable FIPS 204 `ML-DSA-65` signing scheme for Commonware `simplex` under the `N3f1`
/// Byzantine fault model (`43-of-64` quorum on RTA's 64-validator L1 committee).
#[derive(Clone)]
pub struct MlDsa65SimplexScheme {
    chain_id: Arc<str>,
    validator_set_digest: [u8; 32],
    turn_digest: Option<[u8; 32]>,
    leader_beacon_seed: [u8; 32],
    participants: Set<MlDsa65PublicKey>,
    signer_index: Option<Participant>,
    signer_secret: Arc<RwLock<Option<MlDsa65PrivateKey>>>,
    member: Option<Participant>,
    namespace: SimplexNamespace,
    verified_cache: Arc<Vec<Mutex<VecDeque<([u8; 32], MlDsa65Signature)>>>>,
}

impl Debug for MlDsa65SimplexScheme {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MlDsa65SimplexScheme")
            .field("chain_id", &self.chain_id)
            .field("participants", &self.participants.len())
            .field("signer_index", &self.signer_index)
            .field("turn_digest", &self.turn_digest.map(hex::encode))
            .finish()
    }
}

impl MlDsa65SimplexScheme {
    fn build(
        chain_id: &str,
        turn_digest: Option<[u8; 32]>,
        participants: Set<MlDsa65PublicKey>,
        signer: Option<(Participant, MlDsa65PrivateKey)>,
        member: Option<Participant>,
    ) -> Self {
        assert!(
            !chain_id.is_empty(),
            "MlDsa65SimplexScheme requires a non-empty chain_id for domain separation"
        );
        let validator_set_digest = compute_set_digest(&participants);
        let base_ns =
            derive_simplex_namespace(chain_id, &validator_set_digest, turn_digest.as_ref());
        let leader_beacon_seed = derive_default_leader_beacon_seed(
            chain_id,
            &validator_set_digest,
            turn_digest.as_ref(),
        );
        let verified_cache = (0..participants.len())
            .map(|_| Mutex::new(VecDeque::with_capacity(REMEMBERED_SIGNATURES)))
            .collect();
        let (signer_index, secret) = match signer {
            Some((idx, sk)) => (Some(idx), Some(sk)),
            None => (None, None),
        };
        Self {
            chain_id: Arc::from(chain_id),
            validator_set_digest,
            turn_digest,
            leader_beacon_seed,
            participants,
            signer_index,
            signer_secret: Arc::new(RwLock::new(secret)),
            member,
            namespace: SimplexNamespace::derive(&base_ns),
            verified_cache: Arc::new(verified_cache),
        }
    }

    /// Creates a signing instance for a local validator inside `participants` for `chain_id`
    /// (genesis term `turn_digest = None`).
    /// Returns `None` if `private_key.public_key()` is not in `participants` or `chain_id` is empty.
    pub fn signer(
        chain_id: &str,
        participants: Set<MlDsa65PublicKey>,
        private_key: MlDsa65PrivateKey,
    ) -> Option<Self> {
        Self::signer_for_term(chain_id, None, participants, private_key)
    }

    /// Creates a term-bound signing instance whose domain binds `(chain_id, validator_set_digest, turn_digest)`.
    pub fn signer_for_term(
        chain_id: &str,
        turn_digest: Option<[u8; 32]>,
        participants: Set<MlDsa65PublicKey>,
        private_key: MlDsa65PrivateKey,
    ) -> Option<Self> {
        if chain_id.is_empty() {
            return None;
        }
        let pk = private_key.public_key();
        let index = Quorum::index(&participants, &pk)?;
        Some(Self::build(
            chain_id,
            turn_digest,
            participants,
            Some((index, private_key)),
            None,
        ))
    }

    /// Creates a read-only verifier instance for external observers, L2 signers, or light clients.
    pub fn verifier(chain_id: &str, participants: Set<MlDsa65PublicKey>) -> Self {
        Self::verifier_for_term(chain_id, None, participants)
    }

    /// Creates a term-bound read-only verifier instance.
    pub fn verifier_for_term(
        chain_id: &str,
        turn_digest: Option<[u8; 32]>,
        participants: Set<MlDsa65PublicKey>,
    ) -> Self {
        Self::build(chain_id, turn_digest, participants, None, None)
    }

    /// Creates a read-only member instance that knows its own index in `participants`.
    pub fn member(
        chain_id: &str,
        participants: Set<MlDsa65PublicKey>,
        public_key: &MlDsa65PublicKey,
    ) -> Option<Self> {
        Self::member_for_term(chain_id, None, participants, public_key)
    }

    /// Creates a term-bound read-only member instance.
    pub fn member_for_term(
        chain_id: &str,
        turn_digest: Option<[u8; 32]>,
        participants: Set<MlDsa65PublicKey>,
        public_key: &MlDsa65PublicKey,
    ) -> Option<Self> {
        if chain_id.is_empty() {
            return None;
        }
        let index = Quorum::index(&participants, public_key)?;
        Some(Self::build(
            chain_id,
            turn_digest,
            participants,
            None,
            Some(index),
        ))
    }

    /// Returns the bound `chain_id`.
    pub fn chain_id(&self) -> &str {
        &self.chain_id
    }

    /// Returns the 32-byte `compute_simplex_validator_set_digest` for `participants`.
    pub fn validator_set_digest(&self) -> &[u8; 32] {
        &self.validator_set_digest
    }

    /// Returns the optional committee handover `turn_digest` bound into this term's vote domain.
    pub fn turn_digest(&self) -> Option<&[u8; 32]> {
        self.turn_digest.as_ref()
    }

    /// Returns the 32-byte `StrongBeacon` / term seed driving `BeaconShuffledElector` leader
    /// permutations across `N`-view windows.
    pub fn leader_beacon_seed(&self) -> [u8; 32] {
        self.leader_beacon_seed
    }

    /// Overrides the 32-byte leader-election seed (e.g. with the finalized `StrongBeacon` output
    /// at an epoch/term boundary). All honest validators in the term must configure the same seed.
    pub fn with_leader_beacon_seed(mut self, seed: [u8; 32]) -> Self {
        self.leader_beacon_seed = seed;
        self
    }

    /// Binds the quorum-signed [`rta_core::genesis::EpochStart`] boundary anchor into this
    /// scheme's `BeaconShuffledElector` schedule seed (`epoch == 0 && height == 0` is a no-op).
    pub fn with_epoch_start(self, epoch_start: &rta_core::genesis::EpochStart) -> Self {
        let seed = derive_epoch_leader_beacon_seed(
            &self.chain_id,
            &self.validator_set_digest,
            self.turn_digest.as_ref(),
            epoch_start,
        );
        self.with_leader_beacon_seed(seed)
    }

    /// Mutably updates the 32-byte leader-election seed before starting consensus for a term.
    pub fn set_leader_beacon_seed(&mut self, seed: [u8; 32]) {
        self.leader_beacon_seed = seed;
    }

    /// Returns the public key at participant index `p`, if in bounds.
    pub fn participant_key(&self, p: Participant) -> Option<&MlDsa65PublicKey> {
        self.participants.get(usize::from(p))
    }

    /// Returns a clone of the local validator's signing key (`None` for verifier/member instances
    /// or after [`Self::erase_vote_key`] has been called).
    pub fn signing_key(&self) -> Option<MlDsa65PrivateKey> {
        self.signer_secret
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    /// Returns `true` iff this scheme holds an active, un-erased, un-faulted vote signing key.
    pub fn is_vote_key_live(&self) -> bool {
        self.signer_secret
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .as_ref()
            .is_some_and(|sk| !sk.is_faulted())
    }

    /// Atomically erases the vote signing key across every cloned consensus actor sharing this
    /// scheme (`Voter`, `Batcher`, `Resolver`), so the retired term key can never sign again in
    /// this process.
    pub fn erase_vote_key(&self) {
        *self
            .signer_secret
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = None;
    }

    fn verify_indexed_vote(
        &self,
        signer: Participant,
        namespace: &[u8],
        subject_msg: &[u8],
        sig: &MlDsa65Signature,
    ) -> bool {
        let idx = usize::from(signer);
        let Some(pk) = self.participants.get(idx) else {
            return false;
        };
        let payload = rta_simplex_vote_payload(namespace, usize::from(signer) as u32, subject_msg);
        let digest = sha3_payload_digest(&payload);
        {
            let guard = self.verified_cache[idx]
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if guard.iter().any(|(d, cached)| *d == digest && cached == sig) {
                return true;
            }
        }
        if !pk.verify_raw_payload(&payload, sig.as_array()) {
            return false;
        }
        let mut guard = self.verified_cache[idx]
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        remember_signature(&mut guard, digest, sig.clone());
        true
    }

    /// Verifies a certificate in parallel across `strategy`.
    fn verify_cert_inner<D: Digest>(
        &self,
        subject: SimplexSubject<'_, D>,
        certificate: &MlDsa65Certificate,
        strategy: &impl Strategy,
    ) -> bool {
        if certificate.signers.len() != self.participants.len() {
            return false;
        }
        if certificate.signers.count() != certificate.signatures.len() {
            return false;
        }
        if certificate.signers.count() < Widen::widen(self.participants.quorum::<N3f1>()) {
            return false;
        }
        let namespace = subject.namespace(&self.namespace);
        let message = subject.message();
        let pairs: Vec<(Participant, &Lazy<MlDsa65Signature>)> = certificate
            .signers
            .iter()
            .zip(certificate.signatures.iter())
            .collect();
        let results = strategy.map_collect_vec(pairs, |(signer, sig)| {
            let Some(sig) = sig.get() else {
                return false;
            };
            self.verify_indexed_vote(signer, namespace, &message, sig)
        });
        results.into_iter().all(|ok| ok)
    }
}

impl CertificateVerifier for MlDsa65SimplexScheme {
    type Subject<'a, D: Digest> = SimplexSubject<'a, D>;
    type Faults = N3f1;
    type Certificate = MlDsa65Certificate;

    fn verify_certificate<R, D>(
        &self,
        _rng: &mut R,
        subject: Self::Subject<'_, D>,
        certificate: &Self::Certificate,
        strategy: &impl Strategy,
    ) -> bool
    where
        R: CryptoRng,
        D: Digest,
    {
        self.verify_cert_inner(subject, certificate, strategy)
    }

    fn verify_certificates<'a, R, D>(
        &self,
        _rng: &mut R,
        certificates: &[(Self::Subject<'a, D>, &'a Self::Certificate)],
        strategy: &impl Strategy,
    ) -> Vec<bool>
    where
        R: CryptoRng,
        D: Digest,
    {
        certificates
            .iter()
            .map(|(subject, cert)| self.verify_cert_inner(subject.clone(), cert, strategy))
            .collect()
    }

    fn max_certificate_size(participants: u32) -> usize {
        BitMap::<1>::max_encode_size(u64::from(participants))
            + max_items_size(Widen::widen(participants), SIG_BYTES)
    }

    fn certificate_codec_config(&self) -> <Self::Certificate as Read>::Cfg {
        self.participants.len()
    }
}

impl CertificateUnboundedCodec for MlDsa65SimplexScheme {
    fn certificate_codec_config_unbounded() -> <Self::Certificate as Read>::Cfg {
        u32::MAX as usize
    }
}

impl CertificateRoster for MlDsa65SimplexScheme {
    type Name = MlDsa65PublicKey;

    fn me(&self) -> Option<Membership> {
        if let Some(idx) = self.signer_index {
            if self.is_vote_key_live() {
                return Some(Membership::Signer(idx));
            }
            return Some(Membership::Member(idx));
        }
        self.member.map(Membership::Member)
    }

    fn participants(&self) -> &Set<Self::Name> {
        &self.participants
    }
}

impl CertificateAttester for MlDsa65SimplexScheme {
    type Signature = MlDsa65Signature;

    fn verify_attestation<R, D>(
        &self,
        _rng: &mut R,
        subject: Self::Subject<'_, D>,
        attestation: &Attestation<Self>,
        _strategy: &impl Strategy,
    ) -> bool
    where
        R: CryptoRng,
        D: Digest,
    {
        let Some(sig) = attestation.signature.get() else {
            return false;
        };
        self.verify_indexed_vote(
            attestation.signer,
            subject.namespace(&self.namespace),
            &subject.message(),
            sig,
        )
    }

    fn verify_attestations<R, D, I>(
        &self,
        _rng: &mut R,
        subject: Self::Subject<'_, D>,
        attestations: I,
        strategy: &impl Strategy,
    ) -> Verification<Self>
    where
        R: CryptoRng,
        D: Digest,
        I: IntoIterator<Item = Attestation<Self>>,
    {
        let namespace = subject.namespace(&self.namespace);
        let message = subject.message();
        let items: Vec<Attestation<Self>> = attestations.into_iter().collect();
        let checked = strategy.map_collect_vec(items, |att| {
            let ok = att
                .signature
                .get()
                .is_some_and(|sig| self.verify_indexed_vote(att.signer, namespace, &message, sig));
            (att, ok)
        });
        let mut verified = Vec::new();
        let mut invalid = BTreeSet::new();
        for (att, ok) in checked {
            if ok {
                verified.push(att);
            } else {
                invalid.insert(att.signer);
            }
        }
        Verification::new(verified, invalid.into_iter().collect())
    }

    fn optimistic_assemble<'a, R, D, I, J>(
        &self,
        rng: &mut R,
        subject: Self::Subject<'_, D>,
        pending: I,
        verified: J,
        strategy: &impl Strategy,
    ) -> Result<Self::Certificate, Verification<Self>>
    where
        R: CryptoRng,
        D: Digest,
        I: IntoIterator<Item = Attestation<Self>>,
        I::IntoIter: ExactSizeIterator,
        J: IntoIterator<Item = &'a Attestation<Self>>,
    {
        commonware_cryptography::certificate::verify_then_assemble(
            self, rng, subject, pending, verified, strategy,
        )
    }

    fn assemble<I>(
        &self,
        attestations: NonEmpty<I>,
        _strategy: &impl Strategy,
    ) -> Result<Self::Certificate, AssemblyError>
    where
        I: Iterator<Item = Attestation<Self>>,
    {
        let mut entries = Vec::new();
        let mut seen = BTreeSet::new();
        for Attestation { signer, signature } in attestations {
            self.participants
                .get(usize::from(signer))
                .ok_or(AssemblyError::UnknownSigner(signer))?;
            if !seen.insert(signer) {
                return Err(AssemblyError::DuplicateSigner(signer));
            }
            let sig = signature
                .get()
                .cloned()
                .ok_or(AssemblyError::MalformedSignature(signer))?;
            entries.push((signer, sig));
        }
        entries.sort_by_key(|(signer, _)| *signer);
        let (signer_indices, signatures): (Vec<Participant>, Vec<MlDsa65Signature>) =
            entries.into_iter().unzip();
        let signers = Signers::try_from((&self.participants, signer_indices))?;
        let required = self.participants.quorum::<N3f1>();
        let found = u32::try_from(signers.count()).expect("signer count exceeds u32::MAX");
        if found < required {
            return Err(AssemblyError::InsufficientAttestations(required, found));
        }
        let signatures = signatures.into_iter().map(Lazy::from).collect();
        Ok(MlDsa65Certificate {
            signers,
            signatures,
        })
    }

    fn is_attributable() -> bool {
        true
    }

    fn is_batchable() -> bool {
        false
    }
}

impl CertificateSigner for MlDsa65SimplexScheme {
    fn sign<D: Digest>(&self, subject: Self::Subject<'_, D>) -> Option<Attestation<Self>> {
        let index = self.signer_index?;
        let sk = self.signing_key()?;
        let payload = rta_simplex_vote_payload(
            subject.namespace(&self.namespace),
            usize::from(index) as u32,
            &subject.message(),
        );
        let sig = sk.try_sign_payload_checked(&payload)?;
        Some(Attestation {
            signer: index,
            signature: sig.into(),
        })
    }
}

/// Converts a Simplex equivocation [`Activity`] produced under `scheme` into the culprit's
/// [`MlDsa65PublicKey`] and an on-chain [`SigningFraudEvidence::L1ConsensusEquivocation`]
/// directly accepted by `Chain`'s `SubmitSigningFraudProof` slashing handler.
///
/// Both conflicting votes are cryptographically verified against `scheme` before returning,
/// because Commonware's `batcher` reports rival votes prior to signature verification.
pub fn activity_to_l1_equivocation<D: Digest>(
    scheme: &MlDsa65SimplexScheme,
    activity: &Activity<MlDsa65SimplexScheme, D>,
) -> Option<(MlDsa65PublicKey, SigningFraudEvidence)> {
    match activity {
        Activity::ConflictingNotarize(ev) => {
            let signer = ev.signer();
            let culprit_pk = scheme.participant_key(signer)?.clone();
            let mut raw = ev.encode();
            let n1 = Notarize::<MlDsa65SimplexScheme, D>::read(&mut raw).ok()?;
            let n2 = Notarize::<MlDsa65SimplexScheme, D>::read(&mut raw).ok()?;
            if n1.proposal == n2.proposal {
                return None;
            }
            let sig1 = n1.attestation.signature.get()?;
            let sig2 = n2.attestation.signature.get()?;
            let ns = SimplexSubject::Notarize {
                proposal: &n1.proposal,
            }
            .namespace(&scheme.namespace);
            let msg_a = n1.proposal.encode().to_vec();
            let msg_b = n2.proposal.encode().to_vec();
            if !scheme.verify_indexed_vote(signer, ns, &msg_a, sig1)
                || !scheme.verify_indexed_vote(signer, ns, &msg_b, sig2)
            {
                return None;
            }
            Some((
                culprit_pk,
                SigningFraudEvidence::L1ConsensusEquivocation {
                    epoch: ev.epoch().get(),
                    view: ev.view().get(),
                    kind: 1,
                    msg_a: ByteBuf::from(msg_a),
                    sig_a: ByteArray::new(*sig1.as_array()),
                    msg_b: ByteBuf::from(msg_b),
                    sig_b: ByteArray::new(*sig2.as_array()),
                    chain_id: scheme.chain_id().to_string(),
                    validator_set_digest: ByteArray::new(*scheme.validator_set_digest()),
                    turn_digest: scheme.turn_digest().copied().map(ByteArray::new),
                    signer_index: usize::from(signer) as u32,
                },
            ))
        }
        Activity::ConflictingFinalize(ev) => {
            let signer = ev.signer();
            let culprit_pk = scheme.participant_key(signer)?.clone();
            let mut raw = ev.encode();
            let f1 = Finalize::<MlDsa65SimplexScheme, D>::read(&mut raw).ok()?;
            let f2 = Finalize::<MlDsa65SimplexScheme, D>::read(&mut raw).ok()?;
            if f1.proposal == f2.proposal {
                return None;
            }
            let sig1 = f1.attestation.signature.get()?;
            let sig2 = f2.attestation.signature.get()?;
            let ns = SimplexSubject::Finalize {
                proposal: &f1.proposal,
            }
            .namespace(&scheme.namespace);
            let msg_a = f1.proposal.encode().to_vec();
            let msg_b = f2.proposal.encode().to_vec();
            if !scheme.verify_indexed_vote(signer, ns, &msg_a, sig1)
                || !scheme.verify_indexed_vote(signer, ns, &msg_b, sig2)
            {
                return None;
            }
            Some((
                culprit_pk,
                SigningFraudEvidence::L1ConsensusEquivocation {
                    epoch: ev.epoch().get(),
                    view: ev.view().get(),
                    kind: 2,
                    msg_a: ByteBuf::from(msg_a),
                    sig_a: ByteArray::new(*sig1.as_array()),
                    msg_b: ByteBuf::from(msg_b),
                    sig_b: ByteArray::new(*sig2.as_array()),
                    chain_id: scheme.chain_id().to_string(),
                    validator_set_digest: ByteArray::new(*scheme.validator_set_digest()),
                    turn_digest: scheme.turn_digest().copied().map(ByteArray::new),
                    signer_index: usize::from(signer) as u32,
                },
            ))
        }
        Activity::NullifyFinalize(ev) => {
            let signer = ev.signer();
            let culprit_pk = scheme.participant_key(signer)?.clone();
            let mut raw = ev.encode();
            let nu = Nullify::<MlDsa65SimplexScheme>::read(&mut raw).ok()?;
            let fi = Finalize::<MlDsa65SimplexScheme, D>::read(&mut raw).ok()?;
            let sig_nu = nu.attestation.signature.get()?;
            let sig_fi = fi.attestation.signature.get()?;
            let ns_nu = SimplexSubject::<D>::Nullify { round: nu.round }.namespace(&scheme.namespace);
            let ns_fi = SimplexSubject::Finalize {
                proposal: &fi.proposal,
            }
            .namespace(&scheme.namespace);
            let msg_a = nu.round.encode().to_vec();
            let msg_b = fi.proposal.encode().to_vec();
            if !scheme.verify_indexed_vote(signer, ns_nu, &msg_a, sig_nu)
                || !scheme.verify_indexed_vote(signer, ns_fi, &msg_b, sig_fi)
            {
                return None;
            }
            Some((
                culprit_pk,
                SigningFraudEvidence::L1ConsensusEquivocation {
                    epoch: ev.epoch().get(),
                    view: ev.view().get(),
                    kind: 3,
                    msg_a: ByteBuf::from(msg_a),
                    sig_a: ByteArray::new(*sig_nu.as_array()),
                    msg_b: ByteBuf::from(msg_b),
                    sig_b: ByteArray::new(*sig_fi.as_array()),
                    chain_id: scheme.chain_id().to_string(),
                    validator_set_digest: ByteArray::new(*scheme.validator_set_digest()),
                    turn_digest: scheme.turn_digest().copied().map(ByteArray::new),
                    signer_index: usize::from(signer) as u32,
                },
            ))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_consensus::{
        simplex::types::{
            ConflictingFinalize, ConflictingNotarize, NullifyFinalize, Proposal,
        },
        types::{Epoch, Round, View},
    };
    use commonware_cryptography::{sha256::Digest as Sha256Digest, Hasher as _, Sha256};
    use commonware_parallel::Sequential;
    use commonware_utils::TryCollect;
    use rta_core::committee::{
        verify_signing_fraud_evidence, verify_signing_fraud_evidence_for_chain, ThresholdKeySlot,
    };
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    #[test]
    fn mldsa65_simplex_scheme_certificates_domain_binding_and_equivocation_bridge() {
        let mut rng = ChaCha20Rng::seed_from_u64(0x4D4C_D5A6);
        let sks: Vec<MlDsa65PrivateKey> = (0..4)
            .map(|i| MlDsa65PrivateKey::from_seed_bytes([0x10 + i; 32]))
            .collect();
        let participants: Set<MlDsa65PublicKey> = sks
            .iter()
            .map(|sk| sk.public_key())
            .try_collect()
            .expect("unique keys");
        let chain_id = "rta-mainnet-test";
        let schemes: Vec<MlDsa65SimplexScheme> = sks
            .iter()
            .map(|sk| MlDsa65SimplexScheme::signer(chain_id, participants.clone(), sk.clone()).unwrap())
            .collect();
        let verifier = MlDsa65SimplexScheme::verifier(chain_id, participants.clone());
        let other_chain_verifier =
            MlDsa65SimplexScheme::verifier("rta-testnet-other", participants.clone());
        let other_turn_verifier = MlDsa65SimplexScheme::verifier_for_term(
            chain_id,
            Some([0xAA; 32]),
            participants.clone(),
        );

        let round = Round::new(Epoch::new(1), View::new(5));
        let p1 = Proposal::new(round, View::new(4), Sha256::hash(&[b"block-A"]));
        let p2 = Proposal::new(round, View::new(4), Sha256::hash(&[b"block-B"]));

        // Deterministic signature check: signing twice produces identical bytes (served from memo).
        let n_a = Notarize::sign(&schemes[0], p1.clone()).unwrap();
        let n_a_again = Notarize::sign(&schemes[0], p1.clone()).unwrap();
        assert_eq!(n_a.attestation.signature, n_a_again.attestation.signature);

        // Signer-index binding: re-labelling `n_a`'s attestation to a different seat index MUST
        // fail even against `schemes[0]`'s own public key!
        let actual_idx = usize::from(n_a.attestation.signer);
        let other_idx = (actual_idx + 1) % 4;
        let mut wrong_idx_att = n_a.attestation.clone();
        wrong_idx_att.signer = Participant::from_usize(other_idx);
        assert!(!verifier.verify_attestation(
            &mut rng,
            SimplexSubject::Notarize { proposal: &p1 },
            &wrong_idx_att,
            &Sequential,
        ));
        let subj = SimplexSubject::Notarize { proposal: &p1 };
        let wrong_seat_payload = rta_simplex_vote_payload(
            subj.namespace(&schemes[0].namespace),
            other_idx as u32,
            &subj.message(),
        );
        assert!(
            !sks[0].public_key().verify_raw_payload(
                &wrong_seat_payload,
                n_a.attestation.signature.get().unwrap().as_array(),
            ),
            "even under the same public key, a vote signed for seat `actual_idx` must fail at `other_idx`"
        );

        // Assemble a 3-of-4 certificate and verify roundtrip encoding + verification.
        let atts = [0usize, 1, 2].map(|i| {
            schemes[i]
                .sign::<Sha256Digest>(SimplexSubject::Notarize { proposal: &p1 })
                .unwrap()
        });
        let cert = schemes[0]
            .assemble(NonEmpty::new(atts[0].clone(), atts[1..].iter().cloned()), &Sequential)
            .expect("quorum assembly");
        let mut encoded = cert.encode();
        let decoded = MlDsa65Certificate::read_cfg(&mut encoded, &4).unwrap();
        assert_eq!(cert, decoded);
        assert!(verifier.verify_certificate(
            &mut rng,
            SimplexSubject::Notarize { proposal: &p1 },
            &decoded,
            &Sequential,
        ));
        // Cross-chain and cross-turn replay MUST fail closed (even on digest-free Nullify!).
        assert!(!other_chain_verifier.verify_certificate(
            &mut rng,
            SimplexSubject::Notarize { proposal: &p1 },
            &decoded,
            &Sequential,
        ));
        assert!(!other_turn_verifier.verify_certificate(
            &mut rng,
            SimplexSubject::Notarize { proposal: &p1 },
            &decoded,
            &Sequential,
        ));
        let nu_vote = schemes[0]
            .sign::<Sha256Digest>(SimplexSubject::Nullify { round })
            .unwrap();
        assert!(verifier.verify_attestation(
            &mut rng,
            SimplexSubject::<Sha256Digest>::Nullify { round },
            &nu_vote,
            &Sequential,
        ));
        assert!(!other_chain_verifier.verify_attestation(
            &mut rng,
            SimplexSubject::<Sha256Digest>::Nullify { round },
            &nu_vote,
            &Sequential,
        ));

        // A failed entry must not suppress or reorder the other results in the batch.
        let batch = [&p2, &p1].map(|proposal| (SimplexSubject::Notarize { proposal }, &decoded));
        assert_eq!(
            verifier.verify_certificates(&mut rng, &batch, &Sequential),
            [false, true]
        );

        // ConflictingNotarize -> on-chain L1ConsensusEquivocation verification!
        let n_b = Notarize::sign(&schemes[0], p2.clone()).unwrap();
        let cn = Activity::ConflictingNotarize(ConflictingNotarize::new(n_a, n_b));
        let (culprit_pk, ev) = activity_to_l1_equivocation(&verifier, &cn).unwrap();
        assert_eq!(culprit_pk, sks[0].public_key());
        let ev_bytes = cbor2::to_canonical_vec(&ev).unwrap();
        verify_signing_fraud_evidence(5, culprit_pk.as_array(), &ev_bytes)
            .expect("on-chain L1ConsensusEquivocation must verify ConflictingNotarize");
        assert!(
            verify_signing_fraud_evidence_for_chain(
                Some("rta-testnet-other"),
                ThresholdKeySlot::Root,
                5,
                0,
                None,
                culprit_pk.as_array(),
                None,
                None,
                &ev_bytes,
            )
            .is_err(),
            "cross-chain equivocation replay must be rejected"
        );

        // ConflictingFinalize -> on-chain L1ConsensusEquivocation verification!
        let f_a = Finalize::sign(&schemes[1], p1.clone()).unwrap();
        let f_b = Finalize::sign(&schemes[1], p2.clone()).unwrap();
        let cf = Activity::ConflictingFinalize(ConflictingFinalize::new(f_a.clone(), f_b));
        let (pk1, ev_cf) = activity_to_l1_equivocation(&verifier, &cf).unwrap();
        assert_eq!(pk1, sks[1].public_key());
        verify_signing_fraud_evidence(5, pk1.as_array(), &cbor2::to_canonical_vec(&ev_cf).unwrap())
            .expect("on-chain L1ConsensusEquivocation must verify ConflictingFinalize");

        // NullifyFinalize -> on-chain L1ConsensusEquivocation verification!
        let nu = Nullify::sign::<Sha256Digest>(&schemes[1], round).unwrap();
        let nf = Activity::NullifyFinalize(NullifyFinalize::new(nu, f_a));
        let (pk1_nf, ev_nf) = activity_to_l1_equivocation(&verifier, &nf).unwrap();
        assert_eq!(pk1_nf, sks[1].public_key());
        verify_signing_fraud_evidence(
            5,
            pk1_nf.as_array(),
            &cbor2::to_canonical_vec(&ev_nf).unwrap(),
        )
        .expect("on-chain L1ConsensusEquivocation must verify NullifyFinalize");
    }

    #[test]
    fn deterministic_mldsa65_fault_countermeasures_memoize_and_halt_on_injected_faults() {
        let sk = MlDsa65PrivateKey::from_seed_bytes([0x42; 32]);
        let payload = b"RTA-FAULT-TEST-PAYLOAD-V1";

        // 1. Clean signature succeeds and gets memoized.
        let sig_ok = sk.try_sign_payload_checked(payload).expect("clean signature");
        assert!(sk.public_key().verify_raw_payload(payload, sig_ok.as_array()));

        // 2. Memoized retry returns identical signature without re-running `sign_twice_and_verify`,
        //    so even an active transient fault during a `Nullify` retry does NOT corrupt it!
        TEST_SIGN_FAULT.with(|c| c.set(Some(InjectedSignFault::TransientFirstPassBitFlip)));
        let sig_retry = sk
            .try_sign_payload_checked(payload)
            .expect("memoized retry must bypass re-signing");
        assert_eq!(sig_ok, sig_retry);

        // 3. On a NEW message, a transient 1-bit fault in pass 1 is caught by `sig_a != sig_b`,
        //    withholds the faulty signature (`None`), and permanently latches `sk.is_faulted()`.
        let fresh_key_1 = MlDsa65PrivateKey::from_seed_bytes([0x43; 32]);
        assert!(fresh_key_1.try_sign_payload_checked(b"new-msg-1").is_none());
        assert!(fresh_key_1.is_faulted());
        TEST_SIGN_FAULT.with(|c| c.set(None));
        assert!(
            fresh_key_1.try_sign_payload_checked(b"new-msg-2").is_none(),
            "latched faulted key must refuse all future signing calls"
        );

        // 4. Persistent fault corrupting BOTH passes identically is caught by post-sign
        //    self-verification (`verify_raw_payload`) and latches `is_faulted()`.
        let fresh_key_2 = MlDsa65PrivateKey::from_seed_bytes([0x44; 32]);
        TEST_SIGN_FAULT.with(|c| c.set(Some(InjectedSignFault::PersistentBothPassesBitFlip)));
        assert!(fresh_key_2.try_sign_payload_checked(b"new-msg-3").is_none());
        assert!(fresh_key_2.is_faulted());
        TEST_SIGN_FAULT.with(|c| c.set(None));

        // 5. Shared vote-key erasure across cloned `MlDsa65SimplexScheme` handles stops signing.
        let pks: Set<MlDsa65PublicKey> = [sk.public_key()].into_iter().try_collect().unwrap();
        let scheme_voter = MlDsa65SimplexScheme::signer("rta-erase-test", pks, sk).unwrap();
        let scheme_clone = scheme_voter.clone();
        let round = Round::new(Epoch::new(0), View::new(1));
        assert!(scheme_voter
            .sign::<Sha256Digest>(SimplexSubject::Nullify { round })
            .is_some());
        scheme_clone.erase_vote_key();
        assert!(!scheme_voter.is_vote_key_live());
        assert!(scheme_voter
            .sign::<Sha256Digest>(SimplexSubject::Nullify { round })
            .is_none());

        // 6. `with_epoch_start` preserves epoch 0's default seed and binds signed boundary digests
        //    deterministically for later epochs.
        let base_seed = scheme_voter.leader_beacon_seed();
        let ep0 = rta_core::genesis::EpochStart {
            epoch: 0,
            height: 0,
            digest: ByteArray::new([0x11; 32]),
        };
        assert_eq!(
            scheme_voter.clone().with_epoch_start(&ep0).leader_beacon_seed(),
            base_seed
        );
        let ep1_a = rta_core::genesis::EpochStart {
            epoch: 1,
            height: 30,
            digest: ByteArray::new([0xAA; 32]),
        };
        let ep1_b = rta_core::genesis::EpochStart {
            epoch: 1,
            height: 30,
            digest: ByteArray::new([0xBB; 32]),
        };
        let seed_1a = scheme_voter.clone().with_epoch_start(&ep1_a).leader_beacon_seed();
        let seed_1b = scheme_voter.with_epoch_start(&ep1_b).leader_beacon_seed();
        assert_ne!(seed_1a, base_seed);
        assert_ne!(seed_1a, seed_1b);
    }
}
