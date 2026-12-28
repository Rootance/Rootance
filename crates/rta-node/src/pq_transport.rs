//! Post-Quantum Hybrid (`X25519 + FIPS 203 ML-KEM-768 + FIPS 204 ML-DSA-65`) Authenticated
//! Transport & Multiplexed `commonware-p2p` Channel Layout (`RFC-001` §4.1).
//!
//! - [`X25519MlKem768`] implements [`commonware_cryptography::Kem`] by running ephemeral
//!   `X25519` and ephemeral **FIPS 203 `ML-KEM-768`** in a single hybrid KEM exchange, combining
//!   both shared secrets (`[x25519_ss || ml_kem_768_ss]`) inside a zeroized [`Secret`] and
//!   rejecting non-contributory `X25519` points and malformed `ML-KEM-768` material.
//! - [`PqHybridUpgrader`] wraps Commonware's [`SakeCups`] (SAKE v1 with [`Blake3`] transcript
//!   hashing, mutual FIPS 204 `ML-DSA-65` identity authentication, bounded timestamp replay
//!   window, and CUPS v1 [`ChaCha20Poly1305`] AEAD framing) over [`X25519MlKem768`] as a
//!   single-suite (`Suite = ()`) [`Upgrader`] plugging directly into
//!   `commonware_p2p::authenticated::lookup`.

use crate::mldsa_scheme::{MlDsa65PrivateKey, MlDsa65PublicKey};
use bytes::BufMut;
use commonware_codec::{Buf, Error as CodecError, FixedSize, Read, ReadExt, Write};
use commonware_cryptography::{
    x25519::{EphemeralPublicKey as X25519PublicKey, SecretKey as X25519SecretKey, X25519},
    Blake3, ChaCha20Poly1305, Kem, Secret, Signer as _,
};
use commonware_parallel::Sequential;
use commonware_runtime::{Clock, Sink, Stream};
use commonware_stream::{
    cups,
    sake::{self, Identity as SakeIdentity, KeyedVersion, Sake},
    Admission, Entry as _, SakeCups, SakeCupsSuite, Upgrader,
};
use fips203::ml_kem_768;
use fips203::traits::{Decaps, Encaps, KeyGen, SerDes};
use rand_core::CryptoRng;
use std::future::Future;
use std::time::Duration;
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
        rng.fill_bytes(&mut *kem_d);
        rng.fill_bytes(&mut *kem_z);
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
        rng.fill_bytes(&mut *kem_m);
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
/// SAKE v1 (`Blake3` transcript) with [`ChaCha20Poly1305`] AEAD record framing (`CUPS` v1).
///
/// Exposes `Suite = ()` as a fixed single-suite upgrader so `commonware_p2p::authenticated::lookup`
/// tracks peer address maps directly without per-peer suite wrappers.
#[derive(Clone)]
pub struct PqHybridUpgrader {
    inner: SakeCups<MlDsa65PublicKey, ChaCha20Poly1305>,
    suite: SakeCupsSuite,
}

impl PqHybridUpgrader {
    /// Creates a hybrid upgrader with custom SAKE clock-skew tolerances.
    pub fn with_timeouts(
        signer: MlDsa65PrivateKey,
        synchrony_bound: Duration,
        max_handshake_age: Duration,
    ) -> Self {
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
        Self { inner, suite }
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
    use commonware_codec::{Copying, Encode};
    use commonware_p2p::{
        authenticated::lookup::{Config as LookupConfig, Network as LookupNetwork},
        Address, AddressableManager as _, Receiver as P2pReceiver, Recipients, Sender as P2pSender,
    };
    use commonware_runtime::{
        deterministic, IoBuf, Quota, Runner as _, Spawner as _, Supervisor as _,
    };
    use commonware_utils::{ordered::Map, NZU32, NZUsize};
    use futures::join;
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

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
}
