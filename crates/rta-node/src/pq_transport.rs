//! Post-Quantum Hybrid (`X25519 + FIPS 203 ML-KEM-768 + FIPS 204 ML-DSA-65`) Authenticated
//! Transport & Multiplexed `commonware-p2p` Channel Layout (`RFC-001` §4.1 + transport hardening).
//!
//! - [`X25519MlKem768`] implements [`commonware_cryptography::Kem`] by running ephemeral
//!   `X25519` and ephemeral **FIPS 203 `ML-KEM-768`** in a single hybrid KEM exchange, combining
//!   both shared secrets (`[x25519_ss || ml_kem_768_ss]`) inside a zeroized [`Secret`] and
//!   rejecting non-contributory `X25519` points and malformed `ML-KEM-768` material.
//! - [`IdentityEphemeralHedge`] & [`HedgedContext`] mix a static-key deterministic `ML-DSA-65`
//!   signature hedge, a monotonic per-node handshake counter, peer/role/namespace binding, and the
//!   runtime `CryptoRng` through `SHAKE256 -> ChaCha20Rng`, preventing ephemeral `X25519` /
//!   `ML-KEM-768` nonce reuse even across VM snapshot restores or degraded entropy sources while
//!   remaining 100% deterministic under `commonware_runtime::deterministic::Runner`.
//! - [`HandshakeRateLimiter`] enforces sliding-window per-peer and global inbound admission caps
//!   **before** expensive `ML-KEM-768` encapsulation and `ML-DSA-65` signing run.
//! - [`PqHybridUpgrader`] wraps Commonware's [`SakeCups`] (SAKE v1 + CUPS v1 [`ChaCha20Poly1305`])
//!   with [`IdentityEphemeralHedge`] and [`HandshakeRateLimiter`].
//! - [`ClocklessPqIsoHandshake`] & [`ClocklessPqIsoUpgrader`] provide a **clockless 3-message
//!   ISO/IEC 9798-3 challenge-response PQ-hybrid handshake** over CUPS v1 [`ChaCha20Poly1305`]
//!   (eliminating `SAKE v1`'s `5 s` wall-clock NTP disconnect risk, rejecting self-connections,
//!   binding [`PeerIdentityDigest`] `48 B` `SHAKE256` target labels, and completing cleanly even
//!   under arbitrary multi-hour wall-clock skew).

use crate::mldsa_scheme::{MlDsa65PrivateKey, MlDsa65PublicKey, MlDsa65Signature};
use bytes::BufMut;
use commonware_codec::{
    Buf, Copying, Encode, Error as CodecError, FixedSize, Read, ReadExt, Write,
};
use commonware_cryptography::{
    transcript::{Transcript, Version as TranscriptVersion},
    x25519::{EphemeralPublicKey as X25519PublicKey, SecretKey as X25519SecretKey, X25519},
    Blake3, ChaCha20Poly1305, Kem, Secret, Signer as _, Verifier as _,
};
use commonware_parallel::Sequential;
use commonware_runtime::{Clock, IoBuf, Sink, Stream};
use commonware_stream::{
    cups,
    sake::{self, Identity as SakeIdentity, KeyedVersion, Sake},
    utils::codec::{recv_frame, send_frame, Error as FrameError},
    Admission, Entry as _, Handshake, Secret as StreamSecret, SakeCups, SakeCupsSuite, Upgrader,
};
use commonware_utils::{Array, Span};
use fips203::ml_kem_768;
use fips203::traits::{Decaps, Encaps, KeyGen, SerDes};
use rand::SeedableRng as _;
use rand_chacha::ChaCha20Rng;
use rand_core::{CryptoRng, Infallible, TryCryptoRng, TryRng};
use shake::{ExtendableOutput as _, Shake256, Update as _, XofReader as _};
use std::{
    collections::{BTreeMap, VecDeque},
    fmt,
    future::Future,
    ops::Deref,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::{Duration, SystemTime},
};
use zeroize::Zeroizing;

/// Dedicated multiplexed `commonware-p2p` channel IDs (`RFC-001` §4.1).
/// Separating bulk resharing / offline MPC traffic from consensus prevents head-of-line blocking.
pub const CH_CONSENSUS_VOTES: u64 = 0;
pub const CH_CONSENSUS_CERTS: u64 = 1;
pub const CH_CONSENSUS_RESOLVER: u64 = 2;
pub const CH_BACKFILL: u64 = 3;
pub const CH_DACME: u64 = 4;
pub const CH_RESHARE: u64 = 5;
pub const CH_SIGNING: u64 = 6;
pub const CH_MPC_OFFLINE: u64 = 7;
pub const CH_TKD: u64 = 8;
/// Dedicated primary/backup deduplicated micro-batch dissemination channel (`RFC-004` §6.1).
pub const CH_MEMPOOL_BATCH: u64 = 9;
/// Dedicated piggybacked Landmark WOTS-C share & async STARK broadcast channel (`RFC-004` §4.1).
pub const CH_LANDMARK_WOTS: u64 = 10;

/// Compact 48-byte (`384-bit`) `SHAKE256` peer identity digest (`~40x` smaller than a `1,952 B`
/// `ML-DSA-65` public key while preserving `>= 192-bit` post-quantum Grover collision resistance).
pub const PEER_IDENTITY_DIGEST_BYTES: usize = 48;

/// FIPS 203 `ML-KEM-768` encapsulation key size (`1,184 B`).
const ML_KEM_EK_BYTES: usize = ml_kem_768::EK_LEN;
/// FIPS 203 `ML-KEM-768` ciphertext size (`1,088 B`).
const ML_KEM_CT_BYTES: usize = ml_kem_768::CT_LEN;
/// Hybrid shared secret size (`32 B` X25519 + `32 B` ML-KEM-768).
const HYBRID_SS_BYTES: usize = 64;

/// Default multi-host SAKE clock-skew tolerance (`5 s`).
const DEFAULT_SYNCHRONY_BOUND: Duration = Duration::from_secs(5);
/// Default maximum SAKE handshake age (`15 s`).
const DEFAULT_MAX_HANDSHAKE_AGE: Duration = Duration::from_secs(15);

/// Default sliding window for pre-crypto inbound handshake admission limiting.
const DEFAULT_RATE_LIMIT_WINDOW: Duration = Duration::from_secs(10);
/// Default per-claimed-peer inbound handshake attempts admitted per window.
const DEFAULT_MAX_PER_PEER_PER_WINDOW: usize = 32;
/// Default global inbound handshake attempts admitted per window.
const DEFAULT_MAX_GLOBAL_PER_WINDOW: usize = 512;
/// Maximum distinct claimed peer digests retained in [`HandshakeRateLimiter`].
const MAX_TRACKED_RATE_LIMIT_PEERS: usize = 2048;

const ISO_PROTOCOL_MAGIC: &[u8; 13] = b"RTA-PQ-ISO-V1";
const ISO_L2D_SIG_NS: &[u8] = b"RTA-PQ-ISO-L2D-V1";
const ISO_D2L_SIG_NS: &[u8] = b"RTA-PQ-ISO-D2L-V1";
const MAX_ISO_HANDSHAKE_FRAME_BYTES: u32 = 16 * 1024;

/// Compact 48-byte `SHAKE256("rta-pq-links/name-v1|" || pk)` peer label implementing Commonware's
/// [`Array`] / [`Span`] / [`FixedSize`] traits.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PeerIdentityDigest([u8; PEER_IDENTITY_DIGEST_BYTES]);

impl PeerIdentityDigest {
    /// Derives the 48-byte `PeerIdentityDigest` of an `ML-DSA-65` public key.
    pub fn from_public_key(pk: &MlDsa65PublicKey) -> Self {
        Self::from_public_key_bytes(pk.as_array())
    }

    /// Derives the 48-byte `PeerIdentityDigest` of raw `1,952`-byte `ML-DSA-65` public key bytes.
    pub fn from_public_key_bytes(pk_bytes: &[u8; rta_core::ring::PK_BYTES]) -> Self {
        let mut xof = Shake256::default();
        xof.update(b"rta-pq-links/name-v1|");
        xof.update(pk_bytes);
        let mut out = [0u8; PEER_IDENTITY_DIGEST_BYTES];
        xof.finalize_xof().read(&mut out);
        Self(out)
    }

    /// Wraps raw 48-byte digest bytes.
    pub const fn from_bytes(bytes: [u8; PEER_IDENTITY_DIGEST_BYTES]) -> Self {
        Self(bytes)
    }

    /// Returns the raw 48-byte digest array.
    pub const fn as_array(&self) -> &[u8; PEER_IDENTITY_DIGEST_BYTES] {
        &self.0
    }

    /// Verifies that `pk` hashes to this `PeerIdentityDigest`.
    pub fn matches_public_key(&self, pk: &MlDsa65PublicKey) -> bool {
        Self::from_public_key(pk) == *self
    }
}

impl AsRef<[u8]> for PeerIdentityDigest {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl Deref for PeerIdentityDigest {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl fmt::Debug for PeerIdentityDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PeerId({}..)", hex::encode(&self.0[..8]))
    }
}

impl fmt::Display for PeerIdentityDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", hex::encode(self.0))
    }
}

impl Write for PeerIdentityDigest {
    fn write(&self, buf: &mut impl BufMut) {
        buf.put_slice(&self.0);
    }
}

impl Read for PeerIdentityDigest {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        if buf.remaining() < PEER_IDENTITY_DIGEST_BYTES {
            return Err(CodecError::EndOfBuffer);
        }
        let mut out = [0u8; PEER_IDENTITY_DIGEST_BYTES];
        buf.copy_to_slice(&mut out);
        Ok(Self(out))
    }
}

impl FixedSize for PeerIdentityDigest {
    const SIZE: usize = PEER_IDENTITY_DIGEST_BYTES;
}

impl Span for PeerIdentityDigest {}
impl Array for PeerIdentityDigest {}

/// Secret per-identity hedge derived once from a deterministic `ML-DSA-65` static-key signature.
///
/// Mixed with caller `CryptoRng` bytes, namespace, role/peer context, and an atomic counter via
/// `SHAKE256` before every ephemeral `X25519 + ML-KEM-768` draw so VM-snapshot RNG replay or
/// degraded runtime entropy cannot expose or repeat ephemeral KEM keys across sessions.
#[derive(Clone)]
pub struct IdentityEphemeralHedge {
    secret: Arc<Zeroizing<[u8; 32]>>,
    seq: Arc<AtomicU64>,
}

impl IdentityEphemeralHedge {
    /// Derives the static secret hedge from `signer`.
    pub fn from_signer(signer: &MlDsa65PrivateKey) -> Self {
        let sig = signer.sign(b"RTA-PQ-TRANSPORT-HEDGE-V1", b"ephemeral-kem-hedge");
        let mut xof = Shake256::default();
        xof.update(b"rta-pq-links/hedge-v1|");
        xof.update(signer.raw_pk_bytes());
        xof.update(sig.as_ref());
        let mut secret = Zeroizing::new([0u8; 32]);
        xof.finalize_xof().read(secret.as_mut_slice());
        Self {
            secret: Arc::new(secret),
            seq: Arc::new(AtomicU64::new(0)),
        }
    }

    /// Derives a hedged `ChaCha20Rng` mixing the static secret hedge, monotonic counter,
    /// `namespace`, `peer_context`, and 32 bytes drawn from `caller_rng`.
    pub fn derive_rng(
        &self,
        caller_rng: &mut impl CryptoRng,
        namespace: &[u8],
        role_tag: u8,
        peer_context: &[u8],
    ) -> ChaCha20Rng {
        let mut runtime_draw = Zeroizing::new([0u8; 32]);
        let _ = caller_rng.try_fill_bytes(runtime_draw.as_mut_slice());
        let seq = self.seq.fetch_add(1, Ordering::Relaxed);
        let mut xof = Shake256::default();
        xof.update(b"rta-pq-links/hedged-draw-v1|");
        xof.update(self.secret.as_slice());
        xof.update(&seq.to_be_bytes());
        xof.update(&[role_tag]);
        xof.update(&(namespace.len() as u32).to_be_bytes());
        xof.update(namespace);
        xof.update(&(peer_context.len() as u32).to_be_bytes());
        xof.update(peer_context);
        xof.update(runtime_draw.as_slice());
        let mut seed = Zeroizing::new([0u8; 32]);
        xof.finalize_xof().read(seed.as_mut_slice());
        ChaCha20Rng::from_seed(*seed)
    }

    /// Wraps `context` (`Clock + CryptoRng`) so all downstream ephemeral KEM draws pull from the
    /// hedged `ChaCha20Rng` while preserving `Clock`.
    pub fn wrap_context<C: Clock + CryptoRng>(
        &self,
        mut context: C,
        namespace: &[u8],
        role_tag: u8,
        peer_context: &[u8],
    ) -> HedgedContext<C> {
        let rng = self.derive_rng(&mut context, namespace, role_tag, peer_context);
        HedgedContext {
            inner: Arc::new(context),
            rng,
        }
    }
}

/// Runtime context adapter forwarding [`Clock`] to `C` and serving [`CryptoRng`] from a
/// static-signature hedged [`ChaCha20Rng`].
pub struct HedgedContext<C> {
    inner: Arc<C>,
    rng: ChaCha20Rng,
}

impl<C> HedgedContext<C> {
    /// Returns a shared handle to the underlying [`Clock`] so listener callbacks can sample the
    /// exact arrival time of the first handshake frame.
    pub fn clock_handle(&self) -> Arc<C> {
        Arc::clone(&self.inner)
    }
}

impl<C: Clock> Clock for HedgedContext<C> {
    fn current(&self) -> SystemTime {
        self.inner.current()
    }

    fn sleep(&self, duration: Duration) -> impl Future<Output = ()> + Send + 'static + use<C> {
        self.inner.sleep(duration)
    }

    fn sleep_until(
        &self,
        deadline: SystemTime,
    ) -> impl Future<Output = ()> + Send + 'static + use<C> {
        self.inner.sleep_until(deadline)
    }
}

impl<C> TryRng for HedgedContext<C> {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        self.rng.try_next_u32()
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        self.rng.try_next_u64()
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        self.rng.try_fill_bytes(dst)
    }
}

impl<C> TryCryptoRng for HedgedContext<C> {}

/// Sliding-window configuration for pre-crypto inbound handshake admission limiting.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HandshakeRateLimitConfig {
    pub window: Duration,
    pub max_per_peer_per_window: usize,
    pub max_global_per_window: usize,
}

impl Default for HandshakeRateLimitConfig {
    fn default() -> Self {
        Self {
            window: DEFAULT_RATE_LIMIT_WINDOW,
            max_per_peer_per_window: DEFAULT_MAX_PER_PEER_PER_WINDOW,
            max_global_per_window: DEFAULT_MAX_GLOBAL_PER_WINDOW,
        }
    }
}

struct RateLimiterState {
    global_hits: VecDeque<SystemTime>,
    per_peer_hits: BTreeMap<PeerIdentityDigest, VecDeque<SystemTime>>,
}

/// Bounded sliding-window inbound handshake admission limiter enforced **before** `ML-KEM-768`
/// encapsulation and `ML-DSA-65` signing.
#[derive(Clone)]
pub struct HandshakeRateLimiter {
    cfg: HandshakeRateLimitConfig,
    state: Arc<Mutex<RateLimiterState>>,
}

impl Default for HandshakeRateLimiter {
    fn default() -> Self {
        Self::new(HandshakeRateLimitConfig::default())
    }
}

impl HandshakeRateLimiter {
    pub fn new(cfg: HandshakeRateLimitConfig) -> Self {
        Self {
            cfg,
            state: Arc::new(Mutex::new(RateLimiterState {
                global_hits: VecDeque::new(),
                per_peer_hits: BTreeMap::new(),
            })),
        }
    }

    /// Checks and records an inbound handshake attempt for `claimed_peer` at `now`.
    /// Returns `false` if either the per-peer or global sliding-window budget is exhausted.
    pub fn allow(&self, now: SystemTime, claimed_peer: &MlDsa65PublicKey) -> bool {
        self.allow_digest(now, PeerIdentityDigest::from_public_key(claimed_peer))
    }

    /// Checks and records an inbound handshake attempt for `peer_digest` at `now`.
    pub fn allow_digest(&self, now: SystemTime, peer_digest: PeerIdentityDigest) -> bool {
        if self.cfg.max_global_per_window == 0 || self.cfg.max_per_peer_per_window == 0 {
            return false;
        }
        let cutoff = now.checked_sub(self.cfg.window).unwrap_or(SystemTime::UNIX_EPOCH);
        let mut st = self.state.lock().unwrap_or_else(|p| p.into_inner());
        while st.global_hits.front().is_some_and(|&t| t < cutoff) {
            st.global_hits.pop_front();
        }
        if st.global_hits.len() >= self.cfg.max_global_per_window {
            return false;
        }
        if let Some(q) = st.per_peer_hits.get_mut(&peer_digest) {
            while q.front().is_some_and(|&t| t < cutoff) {
                q.pop_front();
            }
            if q.len() >= self.cfg.max_per_peer_per_window {
                return false;
            }
            q.push_back(now);
            st.global_hits.push_back(now);
            return true;
        }
        if st.per_peer_hits.len() >= MAX_TRACKED_RATE_LIMIT_PEERS {
            st.per_peer_hits.retain(|_, q| {
                while q.front().is_some_and(|&t| t < cutoff) {
                    q.pop_front();
                }
                !q.is_empty()
            });
            if st.per_peer_hits.len() >= MAX_TRACKED_RATE_LIMIT_PEERS {
                return false;
            }
        }
        let mut q = VecDeque::with_capacity(self.cfg.max_per_peer_per_window.min(16));
        q.push_back(now);
        st.per_peer_hits.insert(peer_digest, q);
        st.global_hits.push_back(now);
        true
    }
}

/// Ephemeral hybrid decapsulation key (`X25519` + `ML-KEM-768`), zeroized on drop.
pub struct HybridDecapsulationKey {
    x25519: X25519SecretKey,
    ml_kem_dk: Box<Zeroizing<[u8; ml_kem_768::DK_LEN]>>,
}

/// Ephemeral hybrid encapsulation key (`X25519` `32 B` + validated `ML-KEM-768` `1,184 B`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HybridEncapsulationKey {
    x25519: X25519PublicKey,
    ml_kem_ek: Box<[u8; ML_KEM_EK_BYTES]>,
}

impl Write for HybridEncapsulationKey {
    fn write(&self, buf: &mut impl BufMut) {
        self.x25519.write(buf);
        buf.put_slice(self.ml_kem_ek.as_slice());
    }
}

impl FixedSize for HybridEncapsulationKey {
    const SIZE: usize = X25519PublicKey::SIZE + ML_KEM_EK_BYTES;
}

impl Read for HybridEncapsulationKey {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _cfg: &Self::Cfg) -> Result<Self, CodecError> {
        let x25519 = X25519PublicKey::read(buf)?;
        if buf.remaining() < ML_KEM_EK_BYTES {
            return Err(CodecError::EndOfBuffer);
        }
        let mut ml_kem_ek = Box::new([0u8; ML_KEM_EK_BYTES]);
        buf.copy_to_slice(ml_kem_ek.as_mut_slice());
        ml_kem_768::EncapsKey::try_from_bytes(*ml_kem_ek).map_err(|_| {
            CodecError::Invalid("HybridEncapsulationKey", "malformed FIPS 203 ML-KEM-768 key")
        })?;
        Ok(Self { x25519, ml_kem_ek })
    }
}

/// Ephemeral hybrid ciphertext (`X25519` `32 B` + `ML-KEM-768` `1,088 B`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HybridCiphertext {
    x25519: X25519PublicKey,
    ml_kem_ct: Box<[u8; ML_KEM_CT_BYTES]>,
}

impl Write for HybridCiphertext {
    fn write(&self, buf: &mut impl BufMut) {
        self.x25519.write(buf);
        buf.put_slice(self.ml_kem_ct.as_slice());
    }
}

impl FixedSize for HybridCiphertext {
    const SIZE: usize = X25519PublicKey::SIZE + ML_KEM_CT_BYTES;
}

impl Read for HybridCiphertext {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _cfg: &Self::Cfg) -> Result<Self, CodecError> {
        let x25519 = X25519PublicKey::read(buf)?;
        if buf.remaining() < ML_KEM_CT_BYTES {
            return Err(CodecError::EndOfBuffer);
        }
        let mut ml_kem_ct = Box::new([0u8; ML_KEM_CT_BYTES]);
        buf.copy_to_slice(ml_kem_ct.as_mut_slice());
        ml_kem_768::CipherText::try_from_bytes(*ml_kem_ct).map_err(|_| {
            CodecError::Invalid(
                "HybridCiphertext",
                "malformed FIPS 203 ML-KEM-768 ciphertext",
            )
        })?;
        Ok(Self { x25519, ml_kem_ct })
    }
}

/// Hybrid post-quantum KEM combining ephemeral `X25519` and FIPS 203 `ML-KEM-768`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct X25519MlKem768;

impl Kem for X25519MlKem768 {
    type DecapsulationKey = HybridDecapsulationKey;
    type EncapsulationKey = HybridEncapsulationKey;
    type Ciphertext = HybridCiphertext;
    type SharedSecret = [u8; HYBRID_SS_BYTES];

    fn generate(mut rng: impl CryptoRng) -> (Self::DecapsulationKey, Self::EncapsulationKey) {
        let (x_dk, x_ek) = X25519::generate(&mut rng);
        let mut kem_d = Zeroizing::new([0u8; 32]);
        let mut kem_z = Zeroizing::new([0u8; 32]);
        let _ = rng.try_fill_bytes(&mut *kem_d);
        let _ = rng.try_fill_bytes(&mut *kem_z);
        let (ek, dk) = ml_kem_768::KG::keygen_from_seed(*kem_d, *kem_z);
        (
            HybridDecapsulationKey {
                x25519: x_dk,
                ml_kem_dk: Box::new(Zeroizing::new(dk.into_bytes())),
            },
            HybridEncapsulationKey {
                x25519: x_ek,
                ml_kem_ek: Box::new(ek.into_bytes()),
            },
        )
    }

    fn encapsulate(
        mut rng: impl CryptoRng,
        ek: &Self::EncapsulationKey,
    ) -> Option<(Self::Ciphertext, Secret<Self::SharedSecret>)> {
        let (x_ct, x_ss) = X25519::encapsulate(&mut rng, &ek.x25519)?;
        let ml_kem_ek = ml_kem_768::EncapsKey::try_from_bytes(*ek.ml_kem_ek).ok()?;
        let mut kem_m = Zeroizing::new([0u8; 32]);
        let _ = rng.try_fill_bytes(&mut *kem_m);
        let (ml_kem_ss_obj, ml_kem_ct_obj) = ml_kem_ek.encaps_from_seed(&kem_m);
        let ml_kem_ss = Zeroizing::new(ml_kem_ss_obj.into_bytes());
        let mut combined = Zeroizing::new([0u8; HYBRID_SS_BYTES]);
        x_ss.expose(|x_bytes| {
            combined[..32].copy_from_slice(x_bytes);
        });
        combined[32..].copy_from_slice(&*ml_kem_ss);
        Some((
            HybridCiphertext {
                x25519: x_ct,
                ml_kem_ct: Box::new(ml_kem_ct_obj.into_bytes()),
            },
            Secret::new(*combined),
        ))
    }

    fn decapsulate(
        dk: Self::DecapsulationKey,
        ct: &Self::Ciphertext,
    ) -> Option<Secret<Self::SharedSecret>> {
        let x_ss = X25519::decapsulate(dk.x25519, &ct.x25519)?;
        let ml_kem_dk = ml_kem_768::DecapsKey::try_from_bytes(**dk.ml_kem_dk).ok()?;
        let ml_kem_ct = ml_kem_768::CipherText::try_from_bytes(*ct.ml_kem_ct).ok()?;
        let ml_kem_ss = Zeroizing::new(ml_kem_dk.try_decaps(&ml_kem_ct).ok()?.into_bytes());
        let mut combined = Zeroizing::new([0u8; HYBRID_SS_BYTES]);
        x_ss.expose(|x_bytes| {
            combined[..32].copy_from_slice(x_bytes);
        });
        combined[32..].copy_from_slice(&*ml_kem_ss);
        Some(Secret::new(*combined))
    }
}

/// Ready-to-use `commonware_stream::Upgrader` combining [`X25519MlKem768`] + FIPS 204 `ML-DSA-65`
/// SAKE v1 (`Blake3` transcript) with [`ChaCha20Poly1305`] AEAD record framing (`CUPS` v1),
/// hardened with [`IdentityEphemeralHedge`] and pre-crypto [`HandshakeRateLimiter`].
#[derive(Clone)]
pub struct PqHybridUpgrader {
    inner: SakeCups<MlDsa65PublicKey, ChaCha20Poly1305>,
    suite: SakeCupsSuite,
    hedge: IdentityEphemeralHedge,
    rate_limiter: HandshakeRateLimiter,
}

impl PqHybridUpgrader {
    /// Creates a hybrid upgrader with custom SAKE clock-skew tolerances and default rate limits.
    pub fn with_timeouts(
        signer: MlDsa65PrivateKey,
        synchrony_bound: Duration,
        max_handshake_age: Duration,
    ) -> Self {
        Self::with_timeouts_and_rate_limiter(
            signer,
            synchrony_bound,
            max_handshake_age,
            HandshakeRateLimiter::default(),
        )
    }

    /// Creates a hybrid upgrader with explicit SAKE timeouts and [`HandshakeRateLimiter`].
    pub fn with_timeouts_and_rate_limiter(
        signer: MlDsa65PrivateKey,
        synchrony_bound: Duration,
        max_handshake_age: Duration,
        rate_limiter: HandshakeRateLimiter,
    ) -> Self {
        let hedge = IdentityEphemeralHedge::from_signer(&signer);
        let identity =
            SakeIdentity::new(signer.public_key()).with::<Blake3>(signer, X25519MlKem768);
        let sake = Sake::new(identity, synchrony_bound, max_handshake_age, Sequential);
        let inner = SakeCups::new(sake);
        let suite = inner
            .keyed::<MlDsa65PublicKey, X25519MlKem768, Blake3>(
                X25519MlKem768,
                KeyedVersion::V1,
                cups::Version::V1,
            )
            .suite(&());
        Self {
            inner,
            suite,
            hedge,
            rate_limiter,
        }
    }
}

/// Builds a [`PqHybridUpgrader`] for `commonware_p2p::authenticated::lookup::Network`.
pub fn pq_hybrid_upgrader(signer: MlDsa65PrivateKey) -> PqHybridUpgrader {
    PqHybridUpgrader::with_timeouts(signer, DEFAULT_SYNCHRONY_BOUND, DEFAULT_MAX_HANDSHAKE_AGE)
}

impl Upgrader for PqHybridUpgrader {
    const MAX_SIZE: u32 = SakeCups::<MlDsa65PublicKey, ChaCha20Poly1305>::MAX_SIZE;

    type Name = MlDsa65PublicKey;
    type Suite = ();
    type Error = sake::Error;
    type Sender<I: Stream, O: Sink> = cups::Sender<ChaCha20Poly1305, O>;
    type Receiver<I: Stream, O: Sink> = cups::Receiver<ChaCha20Poly1305, I>;

    fn name(&self) -> Self::Name {
        self.inner.name()
    }

    fn pairs(_own: &Self::Suite, _peer: &Self::Suite) -> bool {
        true
    }

    async fn dial<C, I, O>(
        self,
        context: C,
        namespace: &[u8],
        max_message_size: u32,
        peer: Self::Name,
        _suite: Self::Suite,
        _own: Option<Self::Suite>,
        stream: I,
        sink: O,
    ) -> Result<(Self::Suite, Self::Sender<I, O>, Self::Receiver<I, O>), Self::Error>
    where
        C: Clock + CryptoRng,
        I: Stream,
        O: Sink,
    {
        let hedged_ctx = self
            .hedge
            .wrap_context(context, namespace, 0xD1, peer.as_ref());
        let (_, tx, rx) = self
            .inner
            .dial(
                hedged_ctx,
                namespace,
                max_message_size,
                peer,
                self.suite.clone(),
                Some(self.suite),
                stream,
                sink,
            )
            .await?;
        Ok(((), tx, rx))
    }

    async fn listen<C, I, O, B, F>(
        self,
        context: C,
        namespace: &[u8],
        max_message_size: u32,
        bouncer: B,
        stream: I,
        sink: O,
    ) -> Result<
        (
            Self::Name,
            Self::Suite,
            Self::Suite,
            Self::Sender<I, O>,
            Self::Receiver<I, O>,
        ),
        Self::Error,
    >
    where
        C: Clock + CryptoRng,
        I: Stream,
        O: Sink,
        B: FnOnce(Self::Name) -> F + Send,
        F: Future<Output = Admission<Self::Suite>> + Send,
    {
        let own_pk = self.inner.name();
        let limiter = self.rate_limiter;
        let suite = self.suite;
        let hedged_ctx = self
            .hedge
            .wrap_context(context, namespace, 0xA2, own_pk.as_ref());
        let clock = hedged_ctx.clock_handle();
        let wrapped_bouncer = move |peer: Self::Name| async move {
            if peer == own_pk {
                return Admission::new(Vec::new());
            }
            let admitted = bouncer(peer.clone()).await;
            if admitted.pairs.is_empty() || !limiter.allow(clock.current(), &peer) {
                Admission::new(Vec::new())
            } else {
                Admission::new(vec![(suite.clone(), Some(suite))])
            }
        };
        let (peer, _, _, tx, rx) = self
            .inner
            .listen(
                hedged_ctx,
                namespace,
                max_message_size,
                wrapped_bouncer,
                stream,
                sink,
            )
            .await?;
        Ok((peer, (), (), tx, rx))
    }
}

/// Errors returned by [`ClocklessPqIsoHandshake`] and [`ClocklessPqIsoUpgrader`].
#[derive(Debug)]
pub enum ClocklessHandshakeError {
    Frame(FrameError),
    MalformedMessage(&'static str),
    SelfConnection,
    WrongTargetIdentity,
    RateLimited,
    RejectedByBouncer,
    KemFailure,
    InvalidPeerSignature,
    Cups(cups::Error),
}

impl fmt::Display for ClocklessHandshakeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Frame(e) => write!(f, "handshake frame error: {e}"),
            Self::MalformedMessage(msg) => write!(f, "malformed handshake message: {msg}"),
            Self::SelfConnection => f.write_str("rejected self-connection handshake"),
            Self::WrongTargetIdentity => f.write_str("dialer targeted a different listener identity"),
            Self::RateLimited => f.write_str("inbound handshake throttled by pre-crypto rate limiter"),
            Self::RejectedByBouncer => f.write_str("peer rejected by bouncer"),
            Self::KemFailure => f.write_str("X25519+ML-KEM-768 encapsulation/decapsulation failed"),
            Self::InvalidPeerSignature => f.write_str("invalid peer ML-DSA-65 handshake signature"),
            Self::Cups(e) => write!(f, "CUPS record error: {e}"),
        }
    }
}

impl std::error::Error for ClocklessHandshakeError {}

/// Clockless 3-message ISO/IEC 9798-3 challenge-response PQ-hybrid (`X25519 + ML-KEM-768 +
/// ML-DSA-65`) [`Handshake`] implementation.
///
/// Unlike wall-clock timestamped handshakes (`SAKE v1`), freshness is proven purely interactively:
/// - `Msg1` (`Dialer -> Listener`): `ISO_PROTOCOL_MAGIC || dialer_pk || target_listener_id (48 B) || dialer_ek`
/// - `Msg2` (`Listener -> Dialer`): `hybrid_ct || listener_sig(Transcript(ns, dialer_pk, listener_pk, dialer_ek, hybrid_ss, hybrid_ct))`
/// - `Msg3` (`Dialer -> Listener`): `dialer_sig(Transcript(..., listener_sig))`
///
/// Succeeds under arbitrary wall-clock / NTP skew while rejecting self-dials, replayed transcripts,
/// wrong target keys, and pre-crypto rate-limited floods.
#[derive(Clone)]
pub struct ClocklessPqIsoHandshake {
    signer: MlDsa65PrivateKey,
    own_pk: MlDsa65PublicKey,
    own_digest: PeerIdentityDigest,
    hedge: IdentityEphemeralHedge,
    rate_limiter: HandshakeRateLimiter,
}

impl ClocklessPqIsoHandshake {
    pub fn new(signer: MlDsa65PrivateKey) -> Self {
        Self::with_rate_limiter(signer, HandshakeRateLimiter::default())
    }

    pub fn with_rate_limiter(
        signer: MlDsa65PrivateKey,
        rate_limiter: HandshakeRateLimiter,
    ) -> Self {
        let own_pk = signer.public_key();
        let own_digest = PeerIdentityDigest::from_public_key(&own_pk);
        let hedge = IdentityEphemeralHedge::from_signer(&signer);
        Self {
            signer,
            own_pk,
            own_digest,
            hedge,
            rate_limiter,
        }
    }

    /// Returns this node's compact 48-byte `SHAKE256` [`PeerIdentityDigest`].
    pub fn identity_digest(&self) -> PeerIdentityDigest {
        self.own_digest
    }
}

#[derive(Clone, Copy, Debug)]
struct ClocklessPqIsoEntry;

impl commonware_stream::Entry for ClocklessPqIsoEntry {
    type Suite = ();
    type Key = ();

    fn suite(&self, &(): &()) {}
}

impl Handshake for ClocklessPqIsoHandshake {
    type Name = MlDsa65PublicKey;
    type Suite = ();
    type Error = ClocklessHandshakeError;

    fn name(&self) -> Self::Name {
        self.own_pk.clone()
    }

    fn pairs(&(): &(), &(): &()) -> bool {
        true
    }

    async fn dial<E, I, O>(
        self,
        mut context: E,
        namespace: &[u8],
        peer: Self::Name,
        (): Self::Suite,
        _own: Option<Self::Suite>,
        stream: &mut I,
        sink: &mut O,
    ) -> Result<(Self::Suite, StreamSecret), Self::Error>
    where
        E: Clock + CryptoRng,
        I: Stream,
        O: Sink,
    {
        if peer == self.own_pk {
            return Err(ClocklessHandshakeError::SelfConnection);
        }
        let mut hedged_rng =
            self.hedge
                .derive_rng(&mut context, namespace, 0xD1, peer.as_ref());
        let (dk, ek) = X25519MlKem768::generate(&mut hedged_rng);
        let target_digest = PeerIdentityDigest::from_public_key(&peer);

        // Msg1: magic (13) || dialer_pk (1952) || target_digest (48) || ek (1216)
        let mut msg1 = Vec::with_capacity(
            ISO_PROTOCOL_MAGIC.len()
                + MlDsa65PublicKey::SIZE
                + PeerIdentityDigest::SIZE
                + HybridEncapsulationKey::SIZE,
        );
        msg1.extend_from_slice(ISO_PROTOCOL_MAGIC);
        self.own_pk.write(&mut msg1);
        target_digest.write(&mut msg1);
        ek.write(&mut msg1);
        send_frame(sink, IoBuf::from(msg1), MAX_ISO_HANDSHAKE_FRAME_BYTES)
            .await
            .map_err(ClocklessHandshakeError::Frame)?;

        // Msg2: hybrid_ct (1120) || listener_sig (3309)
        let msg2_raw = recv_frame(stream, MAX_ISO_HANDSHAKE_FRAME_BYTES)
            .await
            .map_err(ClocklessHandshakeError::Frame)?
            .coalesce();
        if msg2_raw.len() != HybridCiphertext::SIZE + MlDsa65Signature::SIZE {
            return Err(ClocklessHandshakeError::MalformedMessage(
                "unexpected SynAck length",
            ));
        }
        let mut r2 = Copying(msg2_raw.as_ref());
        let ct = HybridCiphertext::read(&mut r2)
            .map_err(|_| ClocklessHandshakeError::MalformedMessage("invalid HybridCiphertext"))?;
        let listener_sig = MlDsa65Signature::read(&mut r2)
            .map_err(|_| ClocklessHandshakeError::MalformedMessage("invalid listener signature"))?;

        let ss = X25519MlKem768::decapsulate(dk, &ct)
            .ok_or(ClocklessHandshakeError::KemFailure)?;

        let mut transcript = Transcript::<Blake3>::new(namespace, TranscriptVersion::V1);
        transcript.commit(ISO_PROTOCOL_MAGIC.as_slice());
        transcript.commit(self.own_pk.as_ref());
        transcript.commit(peer.as_ref());
        let ek_bytes = ek.encode();
        transcript.commit(ek_bytes.as_ref());
        ss.expose(|ss_bytes| {
            transcript.commit(ss_bytes.as_slice());
        });
        let ct_bytes = ct.encode();
        transcript.commit(ct_bytes.as_ref());

        let l_challenge = transcript.summarize();
        if !peer.verify(ISO_L2D_SIG_NS, l_challenge.as_ref(), &listener_sig) {
            return Err(ClocklessHandshakeError::InvalidPeerSignature);
        }
        transcript.commit(listener_sig.as_ref());

        // Msg3: dialer_sig (3309) over confirmed listener challenge
        let d_challenge = transcript.summarize();
        let dialer_sig = self.signer.sign(ISO_D2L_SIG_NS, d_challenge.as_ref());
        transcript.commit(dialer_sig.as_ref());

        send_frame(
            sink,
            IoBuf::from(dialer_sig.encode()),
            MAX_ISO_HANDSHAKE_FRAME_BYTES,
        )
        .await
        .map_err(ClocklessHandshakeError::Frame)?;

        Ok(((), StreamSecret::from(transcript)))
    }

    async fn listen<E, I, O, B, F, T>(
        self,
        mut context: E,
        namespace: &[u8],
        bouncer: B,
        stream: &mut I,
        sink: &mut O,
    ) -> Result<(Self::Name, Self::Suite, T, Self::Suite, StreamSecret), Self::Error>
    where
        E: Clock + CryptoRng,
        I: Stream,
        O: Sink,
        B: FnOnce(Self::Name) -> F + Send,
        F: Future<Output = Admission<(Self::Suite, T), Self::Suite>> + Send,
        T: Send,
    {
        let expected_msg1_len = ISO_PROTOCOL_MAGIC.len()
            + MlDsa65PublicKey::SIZE
            + PeerIdentityDigest::SIZE
            + HybridEncapsulationKey::SIZE;
        let msg1_raw = recv_frame(stream, MAX_ISO_HANDSHAKE_FRAME_BYTES)
            .await
            .map_err(ClocklessHandshakeError::Frame)?
            .coalesce();
        if msg1_raw.len() != expected_msg1_len
            || &msg1_raw.as_ref()[..ISO_PROTOCOL_MAGIC.len()] != ISO_PROTOCOL_MAGIC
        {
            return Err(ClocklessHandshakeError::MalformedMessage(
                "invalid HelloSyn header or length",
            ));
        }
        let body = &msg1_raw.as_ref()[ISO_PROTOCOL_MAGIC.len()..];
        let target_offset = MlDsa65PublicKey::SIZE;
        let target_digest = PeerIdentityDigest::read(&mut Copying(
            &body[target_offset..target_offset + PeerIdentityDigest::SIZE],
        ))
        .map_err(|_| ClocklessHandshakeError::MalformedMessage("invalid target digest"))?;
        if target_digest != self.own_digest {
            return Err(ClocklessHandshakeError::WrongTargetIdentity);
        }
        let mut r1 = Copying(body);
        let dialer_pk = MlDsa65PublicKey::read(&mut r1)
            .map_err(|_| ClocklessHandshakeError::MalformedMessage("invalid dialer ML-DSA-65 pk"))?;
        let _ = PeerIdentityDigest::read(&mut r1)
            .map_err(|_| ClocklessHandshakeError::MalformedMessage("invalid target digest"))?;
        if dialer_pk == self.own_pk {
            return Err(ClocklessHandshakeError::SelfConnection);
        }

        // Pre-crypto gate: check read-only bouncer FIRST so unauthorized peers cannot exhaust
        // global rate-limit capacity, then enforce rate limiting BEFORE parsing/encapsulating
        // ML-KEM-768 or computing an ML-DSA-65 signature!
        let mut admission = bouncer(dialer_pk.clone()).await;
        if admission.pairs.is_empty() {
            return Err(ClocklessHandshakeError::RejectedByBouncer);
        }
        let now = context.current();
        if !self.rate_limiter.allow(now, &dialer_pk) {
            return Err(ClocklessHandshakeError::RateLimited);
        }
        let (((), attached), _own_suite) = admission.pairs.swap_remove(0);

        let dialer_ek = HybridEncapsulationKey::read(&mut r1).map_err(|_| {
            ClocklessHandshakeError::MalformedMessage("invalid dialer HybridEncapsulationKey")
        })?;

        let mut hedged_rng =
            self.hedge
                .derive_rng(&mut context, namespace, 0xA2, dialer_pk.as_ref());
        let (ct, ss) = X25519MlKem768::encapsulate(&mut hedged_rng, &dialer_ek)
            .ok_or(ClocklessHandshakeError::KemFailure)?;

        let mut transcript = Transcript::<Blake3>::new(namespace, TranscriptVersion::V1);
        transcript.commit(ISO_PROTOCOL_MAGIC.as_slice());
        transcript.commit(dialer_pk.as_ref());
        transcript.commit(self.own_pk.as_ref());
        let ek_bytes = dialer_ek.encode();
        transcript.commit(ek_bytes.as_ref());
        ss.expose(|ss_bytes| {
            transcript.commit(ss_bytes.as_slice());
        });
        let ct_bytes = ct.encode();
        transcript.commit(ct_bytes.as_ref());

        let l_challenge = transcript.summarize();
        let listener_sig = self.signer.sign(ISO_L2D_SIG_NS, l_challenge.as_ref());
        transcript.commit(listener_sig.as_ref());

        let mut msg2 = Vec::with_capacity(HybridCiphertext::SIZE + MlDsa65Signature::SIZE);
        ct.write(&mut msg2);
        listener_sig.write(&mut msg2);
        send_frame(sink, IoBuf::from(msg2), MAX_ISO_HANDSHAKE_FRAME_BYTES)
            .await
            .map_err(ClocklessHandshakeError::Frame)?;

        // Msg3: dialer_sig (3309)
        let msg3_raw = recv_frame(stream, MAX_ISO_HANDSHAKE_FRAME_BYTES)
            .await
            .map_err(ClocklessHandshakeError::Frame)?
            .coalesce();
        if msg3_raw.len() != MlDsa65Signature::SIZE {
            return Err(ClocklessHandshakeError::MalformedMessage(
                "unexpected Ack length",
            ));
        }
        let mut r3 = Copying(msg3_raw.as_ref());
        let dialer_sig = MlDsa65Signature::read(&mut r3)
            .map_err(|_| ClocklessHandshakeError::MalformedMessage("invalid dialer signature"))?;

        let d_challenge = transcript.summarize();
        if !dialer_pk.verify(ISO_D2L_SIG_NS, d_challenge.as_ref(), &dialer_sig) {
            return Err(ClocklessHandshakeError::InvalidPeerSignature);
        }
        transcript.commit(dialer_sig.as_ref());

        Ok((dialer_pk, (), attached, (), StreamSecret::from(transcript)))
    }
}

/// Single-suite (`Suite = ()`) `commonware_stream::Upgrader` pairing [`ClocklessPqIsoHandshake`]
/// with CUPS v1 [`ChaCha20Poly1305`] AEAD record framing — drop-in compatible with
/// `commonware_p2p::authenticated::lookup::Network`.
#[derive(Clone)]
pub struct ClocklessPqIsoUpgrader {
    inner: cups::Cups<ClocklessPqIsoHandshake, ChaCha20Poly1305>,
    suite: cups::Suite<()>,
}

impl ClocklessPqIsoUpgrader {
    pub fn new(signer: MlDsa65PrivateKey) -> Self {
        Self::with_rate_limiter(signer, HandshakeRateLimiter::default())
    }

    pub fn with_rate_limiter(
        signer: MlDsa65PrivateKey,
        rate_limiter: HandshakeRateLimiter,
    ) -> Self {
        let handshake = ClocklessPqIsoHandshake::with_rate_limiter(signer, rate_limiter);
        let inner = cups::Cups::new(handshake);
        let suite = inner.entry(ClocklessPqIsoEntry, cups::Version::V1).suite(&());
        Self { inner, suite }
    }

    /// Returns this node's 48-byte `SHAKE256` [`PeerIdentityDigest`].
    pub fn identity_digest(&self) -> PeerIdentityDigest {
        self.inner.handshake.identity_digest()
    }
}

/// Builds a clockless PQ-hybrid ISO challenge-response [`ClocklessPqIsoUpgrader`] for
/// `commonware_p2p::authenticated::lookup::Network`.
pub fn clockless_pq_iso_upgrader(signer: MlDsa65PrivateKey) -> ClocklessPqIsoUpgrader {
    ClocklessPqIsoUpgrader::new(signer)
}

impl Upgrader for ClocklessPqIsoUpgrader {
    const MAX_SIZE: u32 = cups::Cups::<ClocklessPqIsoHandshake, ChaCha20Poly1305>::MAX_SIZE;

    type Name = MlDsa65PublicKey;
    type Suite = ();
    type Error = ClocklessHandshakeError;
    type Sender<I: Stream, O: Sink> = cups::Sender<ChaCha20Poly1305, O>;
    type Receiver<I: Stream, O: Sink> = cups::Receiver<ChaCha20Poly1305, I>;

    fn name(&self) -> Self::Name {
        self.inner.name()
    }

    fn pairs(&(): &(), &(): &()) -> bool {
        true
    }

    async fn dial<C, I, O>(
        self,
        context: C,
        namespace: &[u8],
        max_message_size: u32,
        peer: Self::Name,
        (): Self::Suite,
        _own: Option<Self::Suite>,
        stream: I,
        sink: O,
    ) -> Result<(Self::Suite, Self::Sender<I, O>, Self::Receiver<I, O>), Self::Error>
    where
        C: Clock + CryptoRng,
        I: Stream,
        O: Sink,
    {
        let (_, tx, rx) = self
            .inner
            .dial(
                context,
                namespace,
                max_message_size,
                peer,
                self.suite.clone(),
                Some(self.suite),
                stream,
                sink,
            )
            .await?;
        Ok(((), tx, rx))
    }

    async fn listen<C, I, O, B, F>(
        self,
        context: C,
        namespace: &[u8],
        max_message_size: u32,
        bouncer: B,
        stream: I,
        sink: O,
    ) -> Result<
        (
            Self::Name,
            Self::Suite,
            Self::Suite,
            Self::Sender<I, O>,
            Self::Receiver<I, O>,
        ),
        Self::Error,
    >
    where
        C: Clock + CryptoRng,
        I: Stream,
        O: Sink,
        B: FnOnce(Self::Name) -> F + Send,
        F: Future<Output = Admission<Self::Suite>> + Send,
    {
        let suite = self.suite;
        let wrapped_bouncer = move |peer: Self::Name| async move {
            let admitted = bouncer(peer).await;
            if admitted.pairs.is_empty() {
                Admission::new(Vec::new())
            } else {
                Admission::new(vec![(suite.clone(), Some(suite))])
            }
        };
        let (peer, _, _, tx, rx) = self
            .inner
            .listen(
                context,
                namespace,
                max_message_size,
                wrapped_bouncer,
                stream,
                sink,
            )
            .await?;
        Ok((peer, (), (), tx, rx))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_p2p::{
        authenticated::lookup::{Config as LookupConfig, Network as LookupNetwork},
        Address, AddressableManager as _, Receiver as P2pReceiver, Recipients, Sender as P2pSender,
    };
    use commonware_runtime::{
        deterministic, Quota, Runner as _, Spawner as _, Supervisor as _,
    };
    use commonware_utils::{ordered::Map, NZU32, NZUsize};
    use futures::join;
    use rand::Rng as _;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    struct ZeroEntropyRng;
    impl TryRng for ZeroEntropyRng {
        type Error = Infallible;
        fn try_next_u32(&mut self) -> Result<u32, Infallible> {
            Ok(0)
        }
        fn try_next_u64(&mut self) -> Result<u64, Infallible> {
            Ok(0)
        }
        fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
            dst.fill(0);
            Ok(())
        }
    }
    impl TryCryptoRng for ZeroEntropyRng {}

    struct SkewedClock<C> {
        inner: C,
        offset: Duration,
    }

    impl<C: Clock> Clock for SkewedClock<C> {
        fn current(&self) -> SystemTime {
            self.inner.current() + self.offset
        }
        fn sleep(&self, duration: Duration) -> impl Future<Output = ()> + Send + 'static + use<C> {
            self.inner.sleep(duration)
        }
        fn sleep_until(
            &self,
            deadline: SystemTime,
        ) -> impl Future<Output = ()> + Send + 'static + use<C> {
            self.inner.sleep_until(deadline)
        }
    }

    impl<C: TryRng> TryRng for SkewedClock<C> {
        type Error = C::Error;
        fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
            self.inner.try_next_u32()
        }
        fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
            self.inner.try_next_u64()
        }
        fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
            self.inner.try_fill_bytes(dst)
        }
    }

    impl<C: TryCryptoRng> TryCryptoRng for SkewedClock<C> {}

    #[test]
    fn x25519_mlkem768_kem_roundtrip_and_invalid_key_rejection() {
        let mut rng = ChaCha20Rng::seed_from_u64(0x7050_C0DE);
        let (dk, ek) = X25519MlKem768::generate(&mut rng);
        let mut encoded_ek = ek.encode();
        let decoded_ek = HybridEncapsulationKey::read(&mut encoded_ek).expect("decode valid ek");
        assert_eq!(ek, decoded_ek);

        let (ct, ss_enc) = X25519MlKem768::encapsulate(&mut rng, &decoded_ek).expect("encapsulate");
        let mut encoded_ct = ct.encode();
        let decoded_ct = HybridCiphertext::read(&mut encoded_ct).expect("decode valid ct");
        assert_eq!(ct, decoded_ct);

        let ss_dec = X25519MlKem768::decapsulate(dk, &decoded_ct).expect("decapsulate");
        ss_enc.expose(|a| ss_dec.expose(|b| assert_eq!(a, b)));

        // Non-contributory all-zero X25519 point must be rejected even with a valid ML-KEM-768 key.
        let mut bad_x25519_ek = ek.encode().to_vec();
        bad_x25519_ek[..32].fill(0);
        let bad_ek = HybridEncapsulationKey::read(&mut Copying(bad_x25519_ek.as_slice()))
            .expect("decodes syntactically");
        assert!(X25519MlKem768::encapsulate(&mut rng, &bad_ek).is_none());
    }

    #[test]
    fn static_signature_hedge_prevents_ephemeral_kem_replay_even_under_zero_rng() {
        let sk_a = MlDsa65PrivateKey::from_seed_bytes([0xA1; 32]);
        let sk_b = MlDsa65PrivateKey::from_seed_bytes([0xB2; 32]);
        let hedge_a = IdentityEphemeralHedge::from_signer(&sk_a);
        let hedge_b = IdentityEphemeralHedge::from_signer(&sk_b);

        let mut z1 = ZeroEntropyRng;
        let mut z2 = ZeroEntropyRng;
        let mut z3 = ZeroEntropyRng;
        let mut rng_a1 = hedge_a.derive_rng(&mut z1, b"NS", 0xD1, b"peer-1");
        let mut rng_a2 = hedge_a.derive_rng(&mut z2, b"NS", 0xD1, b"peer-1");
        let mut rng_b1 = hedge_b.derive_rng(&mut z3, b"NS", 0xD1, b"peer-1");

        let (_, ek_a1) = X25519MlKem768::generate(&mut rng_a1);
        let (_, ek_a2) = X25519MlKem768::generate(&mut rng_a2);
        let (_, ek_b1) = X25519MlKem768::generate(&mut rng_b1);
        assert_ne!(
            ek_a1, ek_a2,
            "consecutive draws from same identity must never repeat under zeroed runtime RNG"
        );
        assert_ne!(
            ek_a1, ek_b1,
            "distinct identities must derive distinct hedged ephemeral KEM keys"
        );

        let id_a = PeerIdentityDigest::from_public_key(&sk_a.public_key());
        assert_eq!(id_a.encode().len(), 48);
        assert!(id_a.matches_public_key(&sk_a.public_key()));
        assert!(!id_a.matches_public_key(&sk_b.public_key()));
        let mut wire = id_a.encode();
        assert_eq!(PeerIdentityDigest::read(&mut wire).unwrap(), id_a);
        assert_ne!(rng_a1.next_u64(), rng_a2.next_u64());
    }

    #[test]
    fn pq_hybrid_upgrader_establishes_encrypted_channel_and_rejects_wrong_namespace() {
        let runner = deterministic::Runner::seeded(0x7051_C0DE);
        runner.start(|context| async move {
            let dialer_sk = MlDsa65PrivateKey::from_seed_bytes([0x11; 32]);
            let listener_sk = MlDsa65PrivateKey::from_seed_bytes([0x22; 32]);
            let dialer_pk = dialer_sk.public_key();
            let listener_pk = listener_sk.public_key();

            let (d_sink, l_stream) = commonware_runtime::mocks::Channel::init();
            let (l_sink, d_stream) = commonware_runtime::mocks::Channel::init();

            let d_up = pq_hybrid_upgrader(dialer_sk.clone());
            let l_up = pq_hybrid_upgrader(listener_sk.clone());
            let expected_dialer = dialer_pk.clone();

            let (d_res, l_res) = join!(
                d_up.dial(
                    context.child("dialer"),
                    b"RTA-P2P-TEST-V1",
                    1024 * 1024,
                    listener_pk.clone(),
                    (),
                    None,
                    d_stream,
                    d_sink,
                ),
                l_up.listen(
                    context.child("listener"),
                    b"RTA-P2P-TEST-V1",
                    1024 * 1024,
                    move |pk| async move {
                        if pk == expected_dialer {
                            Admission::from(vec![()])
                        } else {
                            Admission::new(Vec::new())
                        }
                    },
                    l_stream,
                    l_sink,
                ),
            );
            let ((), mut d_tx, mut d_rx) = d_res.expect("dialer PQ-hybrid upgrade");
            let (authed_pk, (), (), mut l_tx, mut l_rx) = l_res.expect("listener PQ-hybrid upgrade");
            assert_eq!(authed_pk, dialer_pk);

            // Bidirectional encrypted message exchange.
            d_tx.send(b"hello-pq-mtls-from-dialer".as_slice())
                .await
                .unwrap();
            let got_l = l_rx.recv().await.unwrap().coalesce();
            assert_eq!(got_l.as_ref(), b"hello-pq-mtls-from-dialer");

            l_tx.send(b"ack-pq-mtls-from-listener".as_slice())
                .await
                .unwrap();
            let got_d = d_rx.recv().await.unwrap().coalesce();
            assert_eq!(got_d.as_ref(), b"ack-pq-mtls-from-listener");

            // Mismatched namespace must fail handshake cleanly.
            let (d_sink2, l_stream2) = commonware_runtime::mocks::Channel::init();
            let (l_sink2, d_stream2) = commonware_runtime::mocks::Channel::init();
            let (d_bad, l_bad) = join!(
                pq_hybrid_upgrader(dialer_sk).dial(
                    context.child("dialer_bad"),
                    b"NS-A",
                    1024 * 1024,
                    listener_pk,
                    (),
                    None,
                    d_stream2,
                    d_sink2,
                ),
                pq_hybrid_upgrader(listener_sk).listen(
                    context.child("listener_bad"),
                    b"NS-B",
                    1024 * 1024,
                    |_pk| async move { Admission::from(vec![()]) },
                    l_stream2,
                    l_sink2,
                ),
            );
            assert!(d_bad.is_err() || l_bad.is_err());
        });
    }

    #[test]
    fn clockless_pq_iso_upgrader_tolerates_24h_clock_skew_rejects_self_dial_and_rate_limits() {
        let runner = deterministic::Runner::seeded(0x7053_C0DE);
        runner.start(|context| async move {
            let dialer_sk = MlDsa65PrivateKey::from_seed_bytes([0x41; 32]);
            let listener_sk = MlDsa65PrivateKey::from_seed_bytes([0x42; 32]);
            let dialer_pk = dialer_sk.public_key();
            let listener_pk = listener_sk.public_key();

            let limiter = HandshakeRateLimiter::new(HandshakeRateLimitConfig {
                window: Duration::from_secs(60),
                max_per_peer_per_window: 1,
                max_global_per_window: 1,
            });
            let d_up = clockless_pq_iso_upgrader(dialer_sk.clone());
            let l_up = ClocklessPqIsoUpgrader::with_rate_limiter(listener_sk.clone(), limiter);

            // 1. Self-dial is rejected before touching the wire.
            let (s_sink, _s_stream_peer) = commonware_runtime::mocks::Channel::init();
            let (_s_sink_peer, s_stream) = commonware_runtime::mocks::Channel::init();
            let self_err = d_up
                .clone()
                .dial(
                    context.child("self_dial"),
                    b"RTA-P2P-ISO-V1",
                    1024 * 1024,
                    dialer_pk.clone(),
                    (),
                    None,
                    s_stream,
                    s_sink,
                )
                .await;
            assert!(matches!(self_err, Err(ClocklessHandshakeError::SelfConnection)));

            // 1b. Unauthorized stranger rejected by `bouncer` must NOT consume global rate-limit budget!
            let stranger_sk = MlDsa65PrivateKey::from_seed_bytes([0x49; 32]);
            let stranger_up = clockless_pq_iso_upgrader(stranger_sk);
            let allowed_dialer = dialer_pk.clone();
            let (u_sink, ul_stream) = commonware_runtime::mocks::Channel::init();
            let (ul_sink, u_stream) = commonware_runtime::mocks::Channel::init();
            let (_u_res, ul_res) = join!(
                stranger_up.dial(
                    context.child("stranger_dialer"),
                    b"RTA-P2P-ISO-V1",
                    1024 * 1024,
                    listener_pk.clone(),
                    (),
                    None,
                    u_stream,
                    u_sink,
                ),
                l_up.clone().listen(
                    SkewedClock {
                        inner: context.child("skewed_listener_stranger"),
                        offset: Duration::from_secs(24 * 3600),
                    },
                    b"RTA-P2P-ISO-V1",
                    1024 * 1024,
                    move |pk| async move {
                        if pk == allowed_dialer {
                            Admission::from(vec![()])
                        } else {
                            Admission::new(Vec::new())
                        }
                    },
                    ul_stream,
                    ul_sink,
                ),
            );
            assert!(matches!(ul_res, Err(ClocklessHandshakeError::RejectedByBouncer)));

            // 2. 24-hour wall-clock skew between dialer and listener succeeds cleanly (unlike 5s SAKE)!
            let skewed_listener_ctx_1 = SkewedClock {
                inner: context.child("skewed_listener_1"),
                offset: Duration::from_secs(24 * 3600),
            };
            let (d_sink, l_stream) = commonware_runtime::mocks::Channel::init();
            let (l_sink, d_stream) = commonware_runtime::mocks::Channel::init();
            let (d_res, l_res) = join!(
                d_up.clone().dial(
                    context.child("iso_dialer"),
                    b"RTA-P2P-ISO-V1",
                    1024 * 1024,
                    listener_pk.clone(),
                    (),
                    None,
                    d_stream,
                    d_sink,
                ),
                l_up.clone().listen(
                    skewed_listener_ctx_1,
                    b"RTA-P2P-ISO-V1",
                    1024 * 1024,
                    |_pk| async move { Admission::from(vec![()]) },
                    l_stream,
                    l_sink,
                ),
            );
            let ((), mut d_tx, mut d_rx) = d_res.expect("clockless ISO dial under 24h skew");
            let (authed_pk, (), (), mut l_tx, mut l_rx) =
                l_res.expect("clockless ISO listen under 24h skew");
            assert_eq!(authed_pk, dialer_pk);

            d_tx.send(b"clockless-iso-ping".as_slice()).await.unwrap();
            assert_eq!(
                l_rx.recv().await.unwrap().coalesce().as_ref(),
                b"clockless-iso-ping"
            );
            l_tx.send(b"clockless-iso-pong".as_slice()).await.unwrap();
            assert_eq!(
                d_rx.recv().await.unwrap().coalesce().as_ref(),
                b"clockless-iso-pong"
            );

            // 3. Second connection attempt within the 60s window hits pre-crypto HandshakeRateLimiter!
            let skewed_listener_ctx_2 = SkewedClock {
                inner: context.child("skewed_listener_2"),
                offset: Duration::from_secs(24 * 3600),
            };
            let (d_sink2, l_stream2) = commonware_runtime::mocks::Channel::init();
            let (l_sink2, d_stream2) = commonware_runtime::mocks::Channel::init();
            let (_d_rate, l_rate) = join!(
                d_up.dial(
                    context.child("iso_dialer_2"),
                    b"RTA-P2P-ISO-V1",
                    1024 * 1024,
                    listener_pk,
                    (),
                    None,
                    d_stream2,
                    d_sink2,
                ),
                l_up.listen(
                    skewed_listener_ctx_2,
                    b"RTA-P2P-ISO-V1",
                    1024 * 1024,
                    |_pk| async move { Admission::from(vec![()]) },
                    l_stream2,
                    l_sink2,
                ),
            );
            assert!(matches!(l_rate, Err(ClocklessHandshakeError::RateLimited)));
        });
    }

    #[test]
    fn commonware_p2p_lookup_multiplexes_channels_over_pq_hybrid_upgrader() {
        let runner = deterministic::Runner::seeded(0x7052_C0DE);
        runner.start(|context| async move {
            let sk0 = MlDsa65PrivateKey::from_seed_bytes([0x31; 32]);
            let sk1 = MlDsa65PrivateKey::from_seed_bytes([0x32; 32]);
            let pk0 = sk0.public_key();
            let pk1 = sk1.public_key();
            let addr0 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 31001);
            let addr1 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 31002);

            let cfg0 = LookupConfig::local(
                pq_hybrid_upgrader(sk0),
                b"RTA-P2P-LOOKUP-V1",
                addr0,
                NZUsize!(2),
                1024 * 1024,
                NZUsize!(128),
            );
            let cfg1 = LookupConfig::local(
                pq_hybrid_upgrader(sk1),
                b"RTA-P2P-LOOKUP-V1",
                addr1,
                NZUsize!(2),
                1024 * 1024,
                NZUsize!(128),
            );
            let (mut net0, mut oracle0) = LookupNetwork::new(context.child("net0"), cfg0);
            let (mut net1, mut oracle1) = LookupNetwork::new(context.child("net1"), cfg1);

            let peers: Map<MlDsa65PublicKey, Address> =
                [(pk0.clone(), addr0.into()), (pk1.clone(), addr1.into())]
                    .try_into()
                    .unwrap();
            oracle0.track(0, peers.clone());
            oracle1.track(0, peers);

            let quota = Quota::per_second(NZU32!(100));
            let (mut s0_con, _r0_con) = net0.register(CH_CONSENSUS_VOTES, quota);
            let (_s1_con, mut r1_con) = net1.register(CH_CONSENSUS_VOTES, quota);
            let (mut s0_res, _r0_res) = net0.register(CH_RESHARE, quota);
            let (_s1_res, mut r1_res) = net1.register(CH_RESHARE, quota);

            net0.start();
            net1.start();

            let (done_tx, mut done_rx) = futures::channel::oneshot::channel::<()>();
            let pk1_cl = pk1.clone();
            let sender_task = context.child("sender").spawn(move |ctx| async move {
                loop {
                    if done_rx.try_recv().ok().flatten().is_some() {
                        break;
                    }
                    let _ = s0_con.send(
                        Recipients::One(pk1_cl.clone()),
                        IoBuf::from(b"vote-msg"),
                        true,
                    );
                    let _ = s0_res.send(
                        Recipients::One(pk1_cl.clone()),
                        IoBuf::from(b"reshare-payload"),
                        false,
                    );
                    ctx.sleep(Duration::from_millis(100)).await;
                }
            });

            let (from_con, msg_con) = r1_con.recv().await.unwrap();
            assert_eq!(from_con, pk0);
            assert_eq!(msg_con.as_ref(), b"vote-msg");

            let (from_res, msg_res) = r1_res.recv().await.unwrap();
            assert_eq!(from_res, pk0);
            assert_eq!(msg_res.as_ref(), b"reshare-payload");

            let _ = done_tx.send(());
            sender_task.await.unwrap();
            context.stop(0, None).await.unwrap();
        });
    }

    #[test]
    fn commonware_p2p_lookup_multiplexes_channels_over_clockless_pq_iso_upgrader() {
        let runner = deterministic::Runner::seeded(0x7054_C0DE);
        runner.start(|context| async move {
            let sk0 = MlDsa65PrivateKey::from_seed_bytes([0x61; 32]);
            let sk1 = MlDsa65PrivateKey::from_seed_bytes([0x62; 32]);
            let pk0 = sk0.public_key();
            let pk1 = sk1.public_key();
            let addr0 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 31101);
            let addr1 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 31102);

            let cfg0 = LookupConfig::local(
                clockless_pq_iso_upgrader(sk0),
                b"RTA-P2P-VALIDATOR-V21",
                addr0,
                NZUsize!(2),
                1024 * 1024,
                NZUsize!(128),
            );
            let cfg1 = LookupConfig::local(
                clockless_pq_iso_upgrader(sk1),
                b"RTA-P2P-VALIDATOR-V21",
                addr1,
                NZUsize!(2),
                1024 * 1024,
                NZUsize!(128),
            );
            let (mut net0, mut oracle0) = LookupNetwork::new(context.child("iso_net0"), cfg0);
            let (mut net1, mut oracle1) = LookupNetwork::new(context.child("iso_net1"), cfg1);

            let peers: Map<MlDsa65PublicKey, Address> =
                [(pk0.clone(), addr0.into()), (pk1.clone(), addr1.into())]
                    .try_into()
                    .unwrap();
            oracle0.track(0, peers.clone());
            oracle1.track(0, peers);

            let quota = Quota::per_second(NZU32!(100));
            let (mut s0_con, _r0_con) = net0.register(CH_CONSENSUS_VOTES, quota);
            let (_s1_con, mut r1_con) = net1.register(CH_CONSENSUS_VOTES, quota);
            let (mut s0_certs, _r0_certs) = net0.register(CH_CONSENSUS_CERTS, quota);
            let (_s1_certs, mut r1_certs) = net1.register(CH_CONSENSUS_CERTS, quota);

            net0.start();
            net1.start();

            let (done_tx, mut done_rx) = futures::channel::oneshot::channel::<()>();
            let pk1_cl = pk1.clone();
            let sender_task = context.child("iso_sender").spawn(move |ctx| async move {
                loop {
                    if done_rx.try_recv().ok().flatten().is_some() {
                        break;
                    }
                    let _ = s0_con.send(
                        Recipients::One(pk1_cl.clone()),
                        IoBuf::from(b"iso-vote-msg"),
                        true,
                    );
                    let _ = s0_certs.send(
                        Recipients::One(pk1_cl.clone()),
                        IoBuf::from(b"iso-cert-announce"),
                        false,
                    );
                    ctx.sleep(Duration::from_millis(100)).await;
                }
            });

            let (from_con, msg_con) = r1_con.recv().await.unwrap();
            assert_eq!(from_con, pk0);
            assert_eq!(msg_con.as_ref(), b"iso-vote-msg");

            let (from_certs, msg_certs) = r1_certs.recv().await.unwrap();
            assert_eq!(from_certs, pk0);
            assert_eq!(msg_certs.as_ref(), b"iso-cert-announce");

            let _ = done_tx.send(());
            sender_task.await.unwrap();
            context.stop(0, None).await.unwrap();
        });
    }
}
