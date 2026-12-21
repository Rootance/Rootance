//! Networked P2P / TCP Replica Nodes (`1..=13` Signer + `dACME` + `PQ-vetKD` Daemons) — v0.3.0.
//!
//! Security upgrades over v0.2.1:
//! 1. **Authenticated RPC Envelopes (`ML-DSA-65`)**: Every RPC request is wrapped in
//!    `AuthenticatedP2pRpcEnvelope` carrying a monotonic `rpc_nonce` (anti-replay) and an
//!    `ML-DSA-65` signature verified against the pinned `coordinator_pk_bytes`. Unauthenticated
//!    callers are rejected immediately.
//! 2. **Anti-Overwrite Nonce Provisioning**: `ProvisionNonceShare` rejects BOTH consumed IDs AND
//!    already-provisioned `bundle_id`s so an attacker cannot overwrite an honest nonce share.
//! 3. **Optional Persistent WAL Tombstones**: Supports append-only `fsync`ed disk tombstones
//!    (`tombstone_wal_path`) so consumed `bundle_id`s and `vetkd_session_id`s survive restarts.
//! 4. **Replica-Side `PQ-vetKD` ZK Verification + Signed Shares + Session Anti-Replay**:
//!    Replicas verify `ct.zk_proof` before decryption, reject duplicate `session_id`s, and sign
//!    every `ReplicaEncryptedVetKdShare` with their `ML-DSA-65` identity key.
//! 5. **Ephemeral Disputed-Slot Mask Opening (`OpenDisputedSlotMask`)**: Exposes ONLY the single
//!    disputed `(bundle_id, slot_idx)` zero-sum mask vectors — NEVER long-term pairwise PRF seeds.
//! 6. **Zero-panic wire deserialization**, OS CSPRNG (`os_seeded_rng()`), HTTP-01 CRLF/path
//!    injection defense, `8 KiB` response cap, socket timeouts, and concurrency cap.
//! 7. **Live quorum selection**: transport failures mark a replica suspected for
//!    [`REPLICA_SUSPECT_TTL`]; signers are picked among live holders ([`choose_live_signers`]),
//!    and a round that hits an unreachable replica is retried with a fresh pre-signature bundle
//!    or vetKD session id ([`VETKD_RETRY_SHIFT`]), never by re-sending a spent one elsewhere.
//! 8. **Non-Repudiable Replica Responses (`COSE_Sign1`, `ML-DSA-65`)**: Both
//!    [`WireSigShareBundle`] and [`WireSlotMaskOpening`] carry mandatory `COSE_Sign1` signatures
//!    from the replica's persistent identity key bound to `(node_id, bundle_id, signer_set, tbs)` /
//!    `slot_idx` and verified by [`NetworkedP2pCluster`].
//!
//! > **Single-Host Multi-Process Loopback Prototype Notice (`TS-12`)**: `rta_core::p2p_node` is
//! > the single-host multi-process loopback (`127.0.0.1`) prototype cluster used by `rta-core`.
//! > Inter-replica MPC traffic (`ParticipateDealerlessPresig`, `ParticipatePrivateOnlineSign`)
//! > runs over 1-RTT mutual FIPS 203 `ML-KEM-768` + FIPS 204 `ML-DSA-65` -> `ChaCha20-Poly1305`
//! > AEAD streams with locally pinned peer identity keys (`TS-08`), while coordinator-to-replica
//! > control RPCs bind to `127.0.0.1` authenticated by `AuthenticatedP2pRpcEnvelope`. Multi-host
//! > WAN deployments use the dedicated `rta-node` binaries (`rta-validator` + `rta-signer`) over
//! > `pq_transport` (`X25519 + ML-KEM-768 + ML-DSA-65`).

use crate::dkg::{PqKeyTranscript, ReplicaState};
use crate::bitsliced_mpc::{
    compute_peer_online_session_id, run_replica_peer_online_sign, run_replica_peer_presig_ceremony,
    PeerMpcEndpoint, PeerStreamMailbox, ReplicaOnlineSignOutcome, WireReplicaSlotDisputePacket,
    WireSlotAcceptPermit,
};
use std::fs;
use std::path::Path;
use crate::mp12_mpc::{
    InteractiveObliviousSampleG, ObliviousSampleGStepOut, VetKdSampleGRoundMsg,
};
use crate::pq_vetkd::{
    aggregate_encrypted_vetkd_shares, client_recover_and_verify_identity_key,
    hash_identity_to_syndrome_mp12, replica_derive_encrypted_vetkd_share_with_delta,
    replica_prove_standalone_vetkd_share_with_delta, unpack_poly_vec_mp12_30,
    verify_replica_vetkd_share_proof_with_delta, AggregatedEncryptedVetKdShare,
    PqTransportPublicKey, PqTransportSecretKey, PqVetKdCiphertext, ReplicaEncryptedVetKdShare,
    ReplicaVetKdShare, VetKdIbeMasterPublicKeyV3, MP12_N, VETKD_DELTA_Z_PACKED_BYTES,
    VETKD_GADGET_DIGITS, VETKD_K_MP12, VETKD_M1_MP12,
};
use crate::ring::{os_seeded_rng, w1_decode, Poly, L, PK_BYTES, Q, SIG_BYTES, W1_BYTES};
use crate::shamir::{signer_set_digest, validate_signer_set, NodeId};
use crate::signer::{
    evaluate_single_slot_shares, replica_create_single_slot_share, SingleSlotSigShare,
    SlotMaskOpening, ThresholdSigShareBundle, ThresholdSignError,
};
use crate::stash::{PreSignatureBundlePublic, ReplicaNonceBundleShare};
use cbor2::Cbor;
use cose2::{iana as cose_iana, Error as CoseError, Label as CoseLabel, Sign1Message};
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen, SerDes, Signer, Verifier};
use rta_zk::{
    ml_kem_768_keygen, validate_ml_kem_768_ek, ML_KEM_768_DK_BYTES, ML_KEM_768_EK_BYTES,
};
use rand_chacha::ChaCha20Rng;
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use serde_bytes::{ByteArray, ByteBuf};
use sha3::{Digest as Sha3Digest, Sha3_256};
use std::collections::{BTreeMap, BTreeSet};
#[cfg(unix)]
use std::fs::File;
use std::fs::OpenOptions;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream, ToSocketAddrs, UdpSocket};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock, PoisonError, Weak};
use std::thread;
use std::time::{Duration, Instant};
use zeroize::Zeroize;

/// Gateway-originated `PQ-vetKD` session IDs live in the upper half of the `u64` space
/// (`GATEWAY_VETKD_SESSION_NAMESPACE | n`), on-chain syscall `call_id`s in the lower half, so the
/// replicas' shared session tombstone set can never see a cross-origin collision.
pub const GATEWAY_VETKD_SESSION_NAMESPACE: u64 = 1u64 << 63;

mod attestation;
mod daemon;
pub use daemon::*;
mod derivation;
mod dns;
pub use dns::*;
mod signing;
mod wal;
pub use wal::*;
mod wire;
pub use wire::*;

const RPC_AUTH_CTX: &[u8] = b"qtn-p2p-rpc-auth-v3";
const VETKD_SHARE_SIG_CTX: &[u8] = b"qtn-vetkd-share-auth-v3";
const THRESHOLD_SIG_SHARE_COSE_CTX: &[u8] = b"qtn-threshold-sig-share-v1";
const DISPUTED_SLOT_MASK_COSE_CTX: &[u8] = b"qtn-disputed-slot-mask-v1";
const PAIRWISE_SLOT_MASK_COSE_CTX: &[u8] = b"qtn-pairwise-slot-mask-v1";
const MAX_RPC_FRAME_BYTES: usize = 32 * 1024 * 1024;
const MAX_HTTP01_RESPONSE_BYTES: u64 = 8 * 1024;
const MAX_REPLICA_CONNS: usize = 64;
/// Upper bound on unconsumed pre-signature bundles retained in each replica's in-memory
/// `nonce_vault` (~200 KiB per bundle). Replicas outside a round's `t`-subset never sign that
/// bundle; evicting the oldest ID prevents unbounded RAM growth.
pub const MAX_REPLICA_NONCE_VAULT: usize = 256;
const MISSING_BUNDLE_ERR_PREFIX: &str = "missing bundle_id ";

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct SignedNodeAcmeAttestation {
    #[cbor(key = 1)]
    pub node_id: NodeId,
    #[cbor(key = 2)]
    pub order_id: String,
    #[cbor(key = 3)]
    pub domain: String,
    #[cbor(key = 4)]
    pub verified_key_auth: String,
    #[cbor(key = 5)]
    pub node_sig_hex: String,
}

#[derive(Clone, Debug, Cbor)]
pub struct NodeHealthInfo {
    #[cbor(key = 1)]
    pub node_id: NodeId,
    #[cbor(key = 2)]
    pub listen_addr: String,
    #[cbor(key = 3)]
    pub generation: u64,
    #[cbor(key = 4)]
    pub available_bundles: usize,
    #[cbor(key = 5)]
    pub consumed_bundles: usize,
    #[cbor(key = 6)]
    pub persistent_tombstone_wal: bool,
    #[cbor(key = 7)]
    pub rpc_auth_enforced: bool,
    #[cbor(key = 8)]
    pub vetkd_enabled: bool,
    #[cbor(key = 9)]
    pub vetkd_derivations: u64,
    #[cbor(key = 10)]
    #[serde(default)]
    pub available_vetkd_slots: usize,
}

struct MlDsa65CoseSigner<'a> {
    kid: &'a [u8],
    ctx: &'a [u8],
    sk_bytes: &'a [u8; ml_dsa_65::SK_LEN],
}

impl cose2::Signer for MlDsa65CoseSigner<'_> {
    fn alg(&self) -> Option<CoseLabel> {
        Some(cose_iana::AlgorithmML_DSA_65.into())
    }
    fn kid(&self) -> Option<&[u8]> {
        Some(self.kid)
    }
    fn sign(&self, data: &[u8]) -> Result<Vec<u8>, CoseError> {
        let sk = ml_dsa_65::PrivateKey::try_from_bytes(*self.sk_bytes)
            .map_err(|_| CoseError::custom("invalid coordinator ML-DSA-65 SK"))?;
        sk.try_sign(data, self.ctx)
            .map(|s| s.to_vec())
            .map_err(|_| CoseError::custom("ML-DSA-65 COSE_Sign1 signing failed"))
    }
}

struct MlDsa65CoseVerifier<'a> {
    ctx: &'a [u8],
    pk_bytes: &'a [u8; PK_BYTES],
}

impl cose2::Verifier for MlDsa65CoseVerifier<'_> {
    fn alg(&self) -> Option<CoseLabel> {
        Some(cose_iana::AlgorithmML_DSA_65.into())
    }
    fn verify(&self, data: &[u8], signature: &[u8]) -> Result<(), CoseError> {
        let sig_arr: [u8; SIG_BYTES] = signature
            .try_into()
            .map_err(|_| CoseError::verify("invalid ML-DSA-65 COSE signature length"))?;
        let pk = ml_dsa_65::PublicKey::try_from_bytes(*self.pk_bytes)
            .map_err(|_| CoseError::custom("invalid pinned coordinator PK"))?;
        if pk.verify(data, &sig_arr, self.ctx) {
            Ok(())
        } else {
            Err(CoseError::verify("invalid ML-DSA-65 COSE_Sign1 signature"))
        }
    }
}

/// RFC 9052 / RFC 9964 `COSE_Sign1` (`alg = -49` `ML-DSA-65`) envelope authenticating every
/// binary CBOR P2P RPC request against the coordinator's pinned `ML-DSA-65` public key.
#[derive(Cbor)]
pub struct AuthenticatedP2pRpcEnvelope {
    #[cbor(key = 1)]
    pub rpc_nonce: u64,
    /// Tagged `COSE_Sign1` bytes wrapping the canonical CBOR-encoded `P2pRpcRequest`.
    #[cbor(key = 2)]
    pub cose_sign1_bytes: ByteBuf,
}

impl AuthenticatedP2pRpcEnvelope {
    fn external_aad(rpc_nonce: u64) -> [u8; 24] {
        let mut aad = [0u8; 24];
        aad[..16].copy_from_slice(b"QTN-P2P-COSE-V3|");
        aad[16..24].copy_from_slice(&rpc_nonce.to_be_bytes());
        aad
    }

    pub fn sign(
        coordinator_sk_bytes: &[u8; ml_dsa_65::SK_LEN],
        rpc_nonce: u64,
        req: &P2pRpcRequest,
    ) -> Result<Self, String> {
        let payload_cbor = cbor2::to_canonical_vec(req).map_err(|e| e.to_string())?;
        let aad = Self::external_aad(rpc_nonce);
        let signer = MlDsa65CoseSigner {
            kid: b"qtn-coordinator-g1",
            ctx: RPC_AUTH_CTX,
            sk_bytes: coordinator_sk_bytes,
        };
        let mut msg = Sign1Message::new(Some(payload_cbor));
        let cose_sign1_bytes = msg
            .sign_and_encode(&signer, Some(&aad))
            .map_err(|e| format!("COSE_Sign1 encode failed: {}", e))?;
        Ok(Self {
            rpc_nonce,
            cose_sign1_bytes: ByteBuf::from(cose_sign1_bytes),
        })
    }

    pub fn verify(&self, coordinator_pk_bytes: &[u8; PK_BYTES]) -> Result<P2pRpcRequest, String> {
        let aad = Self::external_aad(self.rpc_nonce);
        let verifier = MlDsa65CoseVerifier {
            ctx: RPC_AUTH_CTX,
            pk_bytes: coordinator_pk_bytes,
        };
        let verified = Sign1Message::verify_and_decode(&verifier, &self.cose_sign1_bytes, Some(&aad))
            .map_err(|e| format!("RPC_AUTH_REJECTED: {}", e))?;
        let payload = verified
            .payload
            .ok_or_else(|| "RPC_AUTH_REJECTED: missing COSE_Sign1 payload".to_string())?;
        cbor2::from_slice(&payload).map_err(|e| e.to_string())
    }
}

fn default_allow_loopback() -> bool {
    true
}

#[derive(Cbor)]
pub enum P2pRpcRequest {
    ProvisionNonceShare(WireNonceShare),
    VerifyHttp01 {
        #[cbor(key = 1)]
        order_id: String,
        #[cbor(key = 2)]
        domain: String,
        /// Explicit `"host:port"` socket address OR `"AUTO_DNS"` to resolve `(domain, 80)` via DNS.
        #[cbor(key = 3)]
        http_target_addr: String,
        #[cbor(key = 4)]
        token: String,
        #[cbor(key = 5)]
        expected_key_auth: String,
        #[cbor(key = 6)]
        #[serde(default = "default_allow_loopback")]
        allow_loopback: bool,
    },
    /// RFC 8555 §8.4 DNS-01 challenge (`_acme-challenge.<base_domain>` TXT == `b64url(SHA256(keyAuth))`).
    /// Supports wildcard identifiers (`*.example.com`).
    VerifyDns01 {
        #[cbor(key = 1)]
        order_id: String,
        #[cbor(key = 2)]
        domain: String,
        #[cbor(key = 7)]
        resolver_addr: String,
        #[cbor(key = 8)]
        expected_txt_digest: String,
    },
    SignThresholdTbs {
        #[cbor(key = 9)]
        pub_bundle: WirePublicBundle,
        #[cbor(key = 10)]
        signer_set: Vec<NodeId>,
        #[cbor(key = 11)]
        tbs_der: ByteBuf,
    },
    SignThresholdSingleSlot {
        #[cbor(key = 9)]
        pub_bundle: WirePublicBundle,
        #[cbor(key = 13)]
        slot_idx: usize,
        #[cbor(key = 10)]
        signer_set: Vec<NodeId>,
        #[cbor(key = 11)]
        tbs_der: ByteBuf,
    },
    OpenDisputedSlotMask {
        #[cbor(key = 12)]
        bundle_id: u64,
        #[cbor(key = 13)]
        slot_idx: usize,
        #[cbor(key = 10)]
        signer_set: Vec<NodeId>,
    },
    OpenPairwiseSlotMasks {
        #[cbor(key = 12)]
        bundle_id: u64,
        #[cbor(key = 13)]
        slot_idx: usize,
        #[cbor(key = 10)]
        signer_set: Vec<NodeId>,
    },
    VetKdSampleGBegin {
        #[cbor(key = 14)]
        session_id: u64,
        #[cbor(key = 19)]
        slot_id: u64,
        #[cbor(key = 15)]
        enforced_scope: String,
        #[cbor(key = 16)]
        enforced_identity: String,
        #[cbor(key = 10)]
        signer_set: Vec<NodeId>,
    },
    /// Advances an active Oblivious Active-Secure `SampleG` session by one round (`R2-VK-01`, `V03`).
    VetKdSampleGStep {
        #[cbor(key = 14)]
        session_id: u64,
        #[cbor(key = 31)]
        incoming: Vec<VetKdSampleGRoundMsg>,
    },
    DeriveEncryptedVetKdShare {
        #[cbor(key = 14)]
        session_id: u64,
        #[cbor(key = 15)]
        enforced_scope: String,
        #[cbor(key = 16)]
        enforced_identity: String,
        #[cbor(key = 10)]
        signer_set: Vec<NodeId>,
        #[cbor(key = 17)]
        #[serde(default)]
        ciphertext: Option<PqVetKdCiphertext>,
        #[cbor(key = 18)]
        tpk: PqTransportPublicKey,
        #[cbor(key = 19)]
        #[serde(default)]
        slot_id: u64,
        #[cbor(key = 25)]
        #[serde(default)]
        delta_z_packed: ByteBuf,
        #[cbor(key = 26)]
        #[serde(default)]
        prove_dispute_stark: bool,
    },
    GetPeerMpcEndpoint,
    ParticipateDealerlessPresig {
        #[cbor(key = 12)]
        bundle_id: u64,
        #[cbor(key = 20)]
        participants: Vec<NodeId>,
        #[cbor(key = 21)]
        peer_endpoints: BTreeMap<NodeId, PeerMpcEndpoint>,
    },
    PrepareOnlineSignSession {
        #[cbor(key = 12)]
        bundle_id: u64,
        #[cbor(key = 22)]
        bundle_width: usize,
    },
    ParticipatePrivateOnlineSign {
        #[cbor(key = 9)]
        pub_bundle: WirePublicBundle,
        #[cbor(key = 10)]
        signer_set: Vec<NodeId>,
        #[cbor(key = 11)]
        tbs_der: ByteBuf,
        #[cbor(key = 21)]
        peer_endpoints: BTreeMap<NodeId, PeerMpcEndpoint>,
        #[cbor(key = 24)]
        #[serde(default)]
        ctx: ByteBuf,
    },
    SetTestSharePoisonDelta {
        #[cbor(key = 23)]
        slot0_delta: Option<i32>,
    },
    /// Write-once pinning of peer `ML-DSA-65` transport authentication keys (`TS-08`).
    /// Any attempt to overwrite an already-pinned `NodeId` with a different key is rejected.
    PinPeerAuthPks {
        #[cbor(key = 30)]
        peer_auth_pks: BTreeMap<NodeId, ByteArray<PK_BYTES>>,
    },
    GetHealth,
}

#[derive(Serialize, Deserialize)]
pub enum P2pRpcResponse {
    Ack,
    Http01Verified(SignedNodeAcmeAttestation),
    ThresholdSigShare(WireSigShareBundle),
    DisputedSlotMask(WireSlotMaskOpening),
    PairwiseSlotMasks(WirePairwiseMaskOpening),
    VetKdSampleGRound {
        mpk_digest: ByteArray<32>,
        epoch: u64,
        msg: VetKdSampleGRoundMsg,
    },
    VetKdSampleGDone {
        delta_z_packed: ByteBuf,
        delta_z_digest: ByteArray<32>,
        final_transcript_digest: ByteArray<32>,
    },
    VetKdEncryptedShare(ReplicaEncryptedVetKdShare),
    PeerMpcEndpointInfo(PeerMpcEndpoint),
    PresigBundlePublicReady(WirePublicBundle),
    OnlineSignPrepared(PeerMpcEndpoint),
    PrivateSignWinner {
        winning_slot: usize,
        rejected_slots_zeroized: usize,
        share: WireSigShareBundle,
        permits: Vec<WireSlotAcceptPermit>,
    },
    PrivateSignAllRejected {
        evaluated_slots: usize,
    },
    PrivateSignDispute {
        disputed_slot: usize,
        packet: WireReplicaSlotDisputePacket,
    },
    Health(NodeHealthInfo),
    Error(String),
}

enum RpcCallError {
    /// Local signing, serialization or outbound size failure (never touched the network).
    Local(String),
    /// Transport-level failure (connect, write/read I/O, timeout or premature EOF).
    Transport(String),
    /// Peer returned an out-of-bounds length prefix or invalid CBOR response frame.
    Protocol(String),
}

impl RpcCallError {
    fn into_string(self) -> String {
        match self {
            Self::Local(e) | Self::Transport(e) | Self::Protocol(e) => e,
        }
    }
}

fn encode_frame<T: Serialize>(msg: &T) -> Result<Vec<u8>, String> {
    let mut framed = vec![0u8; 4];
    cbor2::to_vec_into(msg, &mut framed).map_err(|e| e.to_string())?;
    let payload_len = framed.len() - 4;
    if payload_len > MAX_RPC_FRAME_BYTES {
        return Err("RPC outbound CBOR frame exceeds 32 MiB limit".into());
    }
    framed[..4].copy_from_slice(&(payload_len as u32).to_be_bytes());
    Ok(framed)
}

fn write_encoded_frame(stream: &mut TcpStream, framed: &[u8]) -> Result<(), String> {
    crate::tcp_write::write_all_chunked_retry(stream, framed, "RPC")?;
    stream.flush().map_err(|e| e.to_string())
}

fn send_frame<T: Serialize>(stream: &mut TcpStream, msg: &T) -> Result<(), String> {
    let payload = encode_frame(msg)?;
    write_encoded_frame(stream, &payload)
}

fn recv_frame_classified<T: for<'de> Deserialize<'de>>(
    stream: &mut TcpStream,
) -> Result<T, RpcCallError> {
    let mut len_buf = [0u8; 4];
    stream
        .read_exact(&mut len_buf)
        .map_err(|e| RpcCallError::Transport(e.to_string()))?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > MAX_RPC_FRAME_BYTES {
        return Err(RpcCallError::Protocol(
            "RPC CBOR frame size out of bounds (max 32 MiB)".into(),
        ));
    }
    let mut buf = vec![0u8; len];
    stream
        .read_exact(&mut buf)
        .map_err(|e| RpcCallError::Transport(e.to_string()))?;
    cbor2::from_slice(&buf).map_err(|e| RpcCallError::Protocol(e.to_string()))
}

fn recv_frame<T: for<'de> Deserialize<'de>>(stream: &mut TcpStream) -> Result<T, String> {
    recv_frame_classified(stream).map_err(RpcCallError::into_string)
}

/// Read timeout for a single coordinator -> replica RPC reply.
const P2P_RPC_READ_TIMEOUT: Duration = Duration::from_secs(60);
/// Read timeout for RPCs whose reply waits on a whole multi-round replica-to-replica MPC
/// ceremony (dealerless pre-signature dealing, private online signing incl. its dispute path).
/// Each peer link already fails a stalled peer after 45 s per message, so this only has to outlast
/// an honest but slow ceremony: with all 9 replicas of a single-host simulation sharing 2-3 vCPUs
/// the TS-07 dispute round exceeded 60 s, and every replica was then wrongly reported unreachable.
const P2P_CEREMONY_RPC_READ_TIMEOUT: Duration = Duration::from_secs(240);

fn rpc_read_timeout(req: &P2pRpcRequest) -> Duration {
    match req {
        P2pRpcRequest::ParticipateDealerlessPresig { .. }
        | P2pRpcRequest::ParticipatePrivateOnlineSign { .. } => P2P_CEREMONY_RPC_READ_TIMEOUT,
        _ => P2P_RPC_READ_TIMEOUT,
    }
}

fn call_p2p_rpc_raw_classified(
    addr: SocketAddr,
    env: &AuthenticatedP2pRpcEnvelope,
    read_timeout: Duration,
) -> Result<P2pRpcResponse, RpcCallError> {
    let payload = encode_frame(env).map_err(RpcCallError::Local)?;
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(5))
        .map_err(|e| RpcCallError::Transport(e.to_string()))?;
    let _ = stream.set_read_timeout(Some(read_timeout));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));
    write_encoded_frame(&mut stream, &payload).map_err(RpcCallError::Transport)?;
    recv_frame_classified(&mut stream)
}

fn call_p2p_rpc_classified(
    addr: SocketAddr,
    coordinator_sk_bytes: &[u8; ml_dsa_65::SK_LEN],
    rpc_nonce: u64,
    req: &P2pRpcRequest,
) -> Result<P2pRpcResponse, RpcCallError> {
    let env = AuthenticatedP2pRpcEnvelope::sign(coordinator_sk_bytes, rpc_nonce, req)
        .map_err(RpcCallError::Local)?;
    call_p2p_rpc_raw_classified(addr, &env, rpc_read_timeout(req))
}

/// Sends a raw envelope over TCP (used internally and for negative unauthenticated tests).
pub fn call_p2p_rpc_raw(
    addr: SocketAddr,
    env: &AuthenticatedP2pRpcEnvelope,
) -> Result<P2pRpcResponse, String> {
    call_p2p_rpc_raw_classified(addr, env, P2P_RPC_READ_TIMEOUT).map_err(RpcCallError::into_string)
}

/// Sends an `ML-DSA-65` authenticated RPC request to a replica daemon.
pub fn call_p2p_rpc(
    addr: SocketAddr,
    coordinator_sk_bytes: &[u8; ml_dsa_65::SK_LEN],
    rpc_nonce: u64,
    req: &P2pRpcRequest,
) -> Result<P2pRpcResponse, String> {
    call_p2p_rpc_classified(addr, coordinator_sk_bytes, rpc_nonce, req)
        .map_err(RpcCallError::into_string)
}

/// Bounded anti-replay window for authenticated coordinator RPCs.
#[derive(Default)]
pub struct RpcNonceWindow {
    max_accepted: u64,
    recent: BTreeSet<u64>,
}

impl RpcNonceWindow {
    pub fn check(&self, nonce: u64) -> Result<(), &'static str> {
        if nonce.saturating_add(RPC_NONCE_REPLAY_WINDOW) <= self.max_accepted {
            return Err("RPC_AUTH_REJECTED: stale rpc_nonce outside the replay window");
        }
        if self.recent.contains(&nonce) {
            return Err("RPC_AUTH_REJECTED: replayed rpc_nonce");
        }
        Ok(())
    }

    /// Records an AUTHENTICATED nonce and forgets nonces that fell out of the window.
    pub fn record(&mut self, nonce: u64) {
        self.recent.insert(nonce);
        if nonce > self.max_accepted {
            self.max_accepted = nonce;
            let floor = nonce.saturating_sub(RPC_NONCE_REPLAY_WINDOW);
            while self.recent.first().is_some_and(|&n| n < floor) {
                self.recent.pop_first();
            }
        }
    }

    pub fn len(&self) -> usize {
        self.recent.len()
    }

    pub fn is_empty(&self) -> bool {
        self.recent.is_empty()
    }
}

struct ActiveSlotSession {
    bundle_id: u64,
    signer_set: Vec<NodeId>,
    tbs_sha3: [u8; 32],
    next_min_slot: usize,
    nonce_share: ReplicaNonceBundleShare,
}

/// Persistent `ML-DSA-65` + FIPS 203 `ML-KEM-768` transport identity held exclusively inside an
/// isolated replica vault (`Zeroize` on drop).
pub struct ReplicaTransportIdentity {
    pub auth_pk_bytes: [u8; PK_BYTES],
    pub auth_sk_bytes: [u8; ml_dsa_65::SK_LEN],
    pub kem_ek_bytes: [u8; ML_KEM_768_EK_BYTES],
    pub kem_dk_bytes: [u8; ML_KEM_768_DK_BYTES],
}

impl Drop for ReplicaTransportIdentity {
    fn drop(&mut self) {
        self.auth_sk_bytes.zeroize();
        self.kem_dk_bytes.zeroize();
    }
}

impl ReplicaTransportIdentity {
    pub fn generate() -> Result<Self, String> {
        let (auth_pk, auth_sk) = ml_dsa_65::KG::try_keygen()
            .map_err(|e| format!("generate replica ML-DSA-65 identity: {e}"))?;
        let (kem_ek_bytes, kem_dk_bytes) = ml_kem_768_keygen()?;
        Ok(Self {
            auth_pk_bytes: auth_pk.into_bytes(),
            auth_sk_bytes: auth_sk.into_bytes(),
            kem_ek_bytes,
            kem_dk_bytes,
        })
    }

    /// Loads or stably creates a `0o600` persisted [`ReplicaTransportIdentity`] adjacent to a
    /// replica's WAL path so restarting a replica preserves its transport keys (`R2-TS-06`).
    pub fn load_or_create_for_wal(wal_path: &Path) -> Result<Self, String> {
        let id_path = wal_path.with_extension("transport_id.cbor");
        if id_path.exists() {
            let raw = fs::read(&id_path)
                .map_err(|e| format!("read replica transport identity {}: {e}", id_path.display()))?;
            let repr: PersistedTransportIdentity = cbor2::from_slice(&raw)
                .map_err(|e| format!("decode replica transport identity {}: {e}", id_path.display()))?;
            return Ok(Self {
                auth_pk_bytes: repr.auth_pk.into_array(),
                auth_sk_bytes: repr.auth_sk.into_array(),
                kem_ek_bytes: repr.kem_ek.into_array(),
                kem_dk_bytes: repr.kem_dk.into_array(),
            });
        }
        let fresh = Self::generate()?;
        let repr = PersistedTransportIdentity {
            auth_pk: ByteArray::new(fresh.auth_pk_bytes),
            auth_sk: ByteArray::new(fresh.auth_sk_bytes),
            kem_ek: ByteArray::new(fresh.kem_ek_bytes),
            kem_dk: ByteArray::new(fresh.kem_dk_bytes),
        };
        let bytes = cbor2::to_canonical_vec(&repr).map_err(|e| e.to_string())?;
        if let Some(parent) = id_path.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("create transport id dir: {e}"))?;
        }
        let tmp_path = id_path.with_extension("transport_id.cbor.tmp");
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            let mut f = fs::OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .mode(0o600)
                .open(&tmp_path)
                .map_err(|e| format!("create tmp transport id {}: {e}", tmp_path.display()))?;
            f.write_all(&bytes)
                .map_err(|e| format!("write tmp transport id: {e}"))?;
            f.sync_all()
                .map_err(|e| format!("sync tmp transport id: {e}"))?;
        }
        #[cfg(not(unix))]
        {
            let mut f = fs::OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(&tmp_path)
                .map_err(|e| format!("create tmp transport id {}: {e}", tmp_path.display()))?;
            f.write_all(&bytes)
                .map_err(|e| format!("write tmp transport id: {e}"))?;
            f.sync_all()
                .map_err(|e| format!("sync tmp transport id: {e}"))?;
        }
        fs::rename(&tmp_path, &id_path)
            .map_err(|e| format!("rename transport id {}: {e}", id_path.display()))?;
        Ok(fresh)
    }
}

#[derive(Cbor)]
struct PersistedTransportIdentity {
    #[cbor(key = 1)]
    auth_pk: ByteArray<PK_BYTES>,
    #[cbor(key = 2)]
    auth_sk: ByteArray<{ ml_dsa_65::SK_LEN }>,
    #[cbor(key = 3)]
    kem_ek: ByteArray<ML_KEM_768_EK_BYTES>,
    #[cbor(key = 4)]
    kem_dk: ByteArray<ML_KEM_768_DK_BYTES>,
}

struct ReplicaVault {
    transcript: PqKeyTranscript,
    replica_state: ReplicaState,
    vetkd_share: Option<ReplicaVetKdShare>,
    vetkd_derivations: u64,
    coordinator_pk_bytes: [u8; PK_BYTES],
    node_auth_sk_bytes: [u8; ml_dsa_65::SK_LEN],
    node_kem_dk_bytes: [u8; ML_KEM_768_DK_BYTES],
    my_peer_endpoint: PeerMpcEndpoint,
    peer_mailbox: PeerStreamMailbox,
    pinned_peer_auth_pks: BTreeMap<NodeId, [u8; PK_BYTES]>,
    allow_legacy_direct_share_rpc: bool,
    test_poison_slot0_delta: Option<i32>,
    nonce_vault: BTreeMap<u64, ReplicaNonceBundleShare>,
    active_slot_session: Option<ActiveSlotSession>,
    active_sample_g_sessions: BTreeMap<u64, (u64, InteractiveObliviousSampleG)>,
    completed_sample_g_sessions: BTreeMap<u64, (u64, [u8; 32])>,
    consumed_bundle_ids: BTreeSet<u64>,
    consumed_vetkd_sessions: BTreeSet<u64>,
    consumed_vetkd_slots: BTreeSet<(u64, u64)>,
    wal_appends_since_compact: usize,
    rpc_nonces: RpcNonceWindow,
    tombstone_wal_path: Option<PathBuf>,
    rng: ChaCha20Rng,
}

impl Drop for ReplicaVault {
    fn drop(&mut self) {
        self.node_auth_sk_bytes.zeroize();
        self.node_kem_dk_bytes.zeroize();
    }
}

pub fn dacme_statement_bytes(
    node_id: NodeId,
    order_id: &str,
    domain: &str,
    key_auth: &str,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(128);
    out.extend_from_slice(b"QTN-DACME-ATTEST-V3|");
    out.extend_from_slice(&node_id.to_be_bytes());
    out.extend_from_slice(&(order_id.len() as u32).to_be_bytes());
    out.extend_from_slice(order_id.as_bytes());
    out.extend_from_slice(&(domain.len() as u32).to_be_bytes());
    out.extend_from_slice(domain.as_bytes());
    out.extend_from_slice(&(key_auth.len() as u32).to_be_bytes());
    out.extend_from_slice(key_auth.as_bytes());
    out
}

/// A replica whose last RPC failed at the transport level (connect, I/O or timeout) is skipped by
/// signer selection and pre-signature provisioning for this long, then tried again.
/// Sized to `2 ×` the 60 s plain-RPC read timeout (`P2P_RPC_READ_TIMEOUT`); MPC ceremony RPCs
/// may wait longer (`P2P_CEREMONY_RPC_READ_TIMEOUT`), so retry loops additionally keep a
/// per-call exclusion set and never re-pick a replica that already failed within the same call.
pub const REPLICA_SUSPECT_TTL: Duration = Duration::from_secs(120);

/// A retried `PQ-vetKD` derivation carries its attempt number in bits `56..=62` of the session id,
/// so it never reuses an id that answering replicas have already tombstoned. The origin bit `63`
/// ([`GATEWAY_VETKD_SESSION_NAMESPACE`]) and the low 56 bits of the original id are kept.
pub const VETKD_RETRY_SHIFT: u32 = 56;
/// Exclusive upper bound on un-namespaced base `PQ-vetKD` session IDs and on-chain syscall
/// `call_id`s so neither overlaps the retry bits (`56..=62`) nor the gateway namespace bit (`63`).
pub const VETKD_BASE_SESSION_LIMIT: u64 = 1u64 << VETKD_RETRY_SHIFT;
const VETKD_RETRY_MASK: u64 = 0x7f << VETKD_RETRY_SHIFT;
const _: () = assert!(VETKD_RETRY_MASK & GATEWAY_VETKD_SESSION_NAMESPACE == 0);
const _: () = assert!((VETKD_BASE_SESSION_LIMIT - 1) & (VETKD_RETRY_MASK | GATEWAY_VETKD_SESSION_NAMESPACE) == 0);

/// Endpoint symptoms are local scheduling hints. They never identify a slashable party.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReplicaFailure {
    Unreachable,
    MissingBundle,
    Refused,
    InvalidResponse,
    BadAuthentication,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReplicaRoundError {
    pub endpoints: BTreeMap<NodeId, ReplicaFailure>,
    pub local: Option<String>,
    pub detail: Option<String>,
}

impl ReplicaRoundError {
    fn fatal(message: String) -> Self {
        Self {
            endpoints: BTreeMap::new(),
            local: Some(message),
            detail: None,
        }
    }
}

impl std::fmt::Display for ReplicaRoundError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if let Some(e) = &self.local {
            return f.write_str(e);
        }
        if let Some(d) = &self.detail {
            return write!(f, "REPLICA_ROUND_FAILED: {:?} ({d})", self.endpoints);
        }
        write!(f, "REPLICA_ROUND_FAILED: {:?}", self.endpoints)
    }
}

/// Extracts the leading `UPPER_SNAKE_CASE` error code from an untrusted remote refusal message,
/// discarding any free-form text that follows (`None` when the message has no such code).
fn remote_error_code(msg: &str) -> Option<&str> {
    let end = msg
        .find(|c: char| !(c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_'))
        .unwrap_or(msg.len());
    let code = &msg[..end.min(96)];
    (code.len() >= 3 && code.contains('_') && code.starts_with(|c: char| c.is_ascii_uppercase()))
        .then_some(code)
}

/// One replica's answer within a round.
enum RpcOutcome<T> {
    Answered(T),
    /// Request failed locally before touching the network (do not alter replica reachability).
    LocalFailure(String),
    Unreachable,
    MissingBundle,
    Refused(String),
    InvalidResponse,
    BadAuthentication,
}

/// Picks `threshold` signers among `holders` (the replicas holding the bundle's nonce share or
/// the key share): members of `preferred` first, then the lowest other ids. Replicas in `suspects`
/// are used only when too few others remain. Returns the set in ascending order, or `None` when
/// fewer than `threshold` replicas hold the material.
///
/// Off-consensus: every `threshold`-subset of a bundle yields the same FIPS 204 signature (the
/// shares reconstruct the same `z = y + c * s_1`), so the choice only affects liveness.
pub fn choose_live_signers(
    preferred: &[NodeId],
    holders: &BTreeSet<NodeId>,
    suspects: &BTreeSet<NodeId>,
    threshold: usize,
) -> Option<Vec<NodeId>> {
    if threshold == 0 || holders.len() < threshold {
        return None;
    }
    let preferred: BTreeSet<NodeId> = preferred
        .iter()
        .copied()
        .filter(|id| holders.contains(id))
        .collect();
    let (preferred_live, preferred_suspect): (Vec<NodeId>, Vec<NodeId>) =
        preferred.iter().copied().partition(|id| !suspects.contains(id));
    let (others_live, others_suspect): (Vec<NodeId>, Vec<NodeId>) = holders
        .iter()
        .copied()
        .filter(|id| !preferred.contains(id))
        .partition(|id| !suspects.contains(id));
    let mut chosen: Vec<NodeId> = preferred_live
        .into_iter()
        .chain(others_live)
        .chain(preferred_suspect)
        .chain(others_suspect)
        .take(threshold)
        .collect();
    chosen.sort_unstable();
    Some(chosen)
}

/// Half-life for decaying per-signer unattributed dispute suspicion scores (`R2-TS-03`).
pub const UNATTRIBUTED_SUSPICION_HALF_LIFE: Duration = Duration::from_secs(60);
/// Legacy constant retained for API compatibility; unattributed disputes NEVER permanently brick
/// CA/CRL signing (`R2-TS-03`), instead feeding decaying per-signer suspicion + rotation.
pub const MAX_UNATTRIBUTED_SIGNING_DISPUTES: u64 = 4;

pub struct NetworkedP2pCluster {
    pub node_addrs: BTreeMap<NodeId, SocketAddr>,
    pub node_auth_pks: BTreeMap<NodeId, [u8; PK_BYTES]>,
    pub coordinator_sk_bytes: [u8; ml_dsa_65::SK_LEN],
    pub next_rpc_nonce: AtomicU64,
    /// Monotonically advancing physical one-time `PQ-vetKD` perturbation `slot_id` (`V01`),
    /// allocated fresh on EVERY attempt and retry so no two sessions or retries ever share a slot.
    pub next_vetkd_perturb_slot: AtomicU64,
    #[allow(clippy::type_complexity)]
    vetkd_verifier_anchor:
        Mutex<Option<(VetKdIbeMasterPublicKeyV3, u64, BTreeMap<NodeId, [u8; 32]>)>>,
    faulty_vetkd_shares: Mutex<Vec<(NodeId, String)>>,
    /// Permanently quarantined Byzantine threshold signers attributed by `ZkSignDisputeProofV4` (`TS-07`).
    quarantined_byzantine_replicas: Mutex<BTreeSet<NodeId>>,
    /// Recorded `(culprit_id, bundle_id, disputed_slot)` evidence tuples for slashing / audit (`TS-07`).
    faulty_signing_shares: Mutex<Vec<(NodeId, u64, u32)>>,
    unattributed_dispute_count: AtomicU64,
    /// Decaying per-signer suspicion scores from unattributed disputes (`R2-TS-03`, never globally aborts).
    unattributed_suspicion: Mutex<BTreeMap<NodeId, (u32, Instant)>>,
    /// Replicas whose last RPC failed at the transport level, with the time of that failure.
    /// Off-consensus liveness hints for signer selection and provisioning only.
    suspected_down: Mutex<BTreeMap<NodeId, Instant>>,
    /// How long a transport failure keeps a replica in `suspected_down`
    /// (default [`REPLICA_SUSPECT_TTL`]).
    suspect_ttl: Duration,
    /// Locally spawned in-process replica daemons owned by this cluster (shut down cleanly on drop).
    owned_local_daemons: Vec<Arc<ReplicaDaemonHandle>>,
}

impl Drop for NetworkedP2pCluster {
    fn drop(&mut self) {
        self.coordinator_sk_bytes.zeroize();
        self.owned_local_daemons.clear();
    }
}

impl NetworkedP2pCluster {
    pub fn new(
        node_addrs: BTreeMap<NodeId, SocketAddr>,
        node_auth_pks: BTreeMap<NodeId, [u8; PK_BYTES]>,
        coordinator_sk_bytes: [u8; ml_dsa_65::SK_LEN],
    ) -> Self {
        let owned_local_daemons = claim_local_replica_daemons(node_addrs.values().copied());
        for h in &owned_local_daemons {
            h.pin_peer_auth_pks_write_once(&node_auth_pks);
        }
        Self {
            node_addrs,
            node_auth_pks,
            coordinator_sk_bytes,
            next_rpc_nonce: AtomicU64::new(1),
            next_vetkd_perturb_slot: AtomicU64::new(0),
            vetkd_verifier_anchor: Mutex::new(None),
            faulty_vetkd_shares: Mutex::new(Vec::new()),
            quarantined_byzantine_replicas: Mutex::new(BTreeSet::new()),
            faulty_signing_shares: Mutex::new(Vec::new()),
            unattributed_dispute_count: AtomicU64::new(0),
            unattributed_suspicion: Mutex::new(BTreeMap::new()),
            suspected_down: Mutex::new(BTreeMap::new()),
            suspect_ttl: REPLICA_SUSPECT_TTL,
            owned_local_daemons,
        }
    }

    /// Overrides [`REPLICA_SUSPECT_TTL`] for this coordinator view. Outage simulations use a long
    /// TTL so a single slow quorum round on a starved host (one vetKD retry took over two minutes
    /// on a 2-vCPU CI runner) cannot silently expire the suspicion they assert on.
    pub fn set_replica_suspect_ttl(&mut self, ttl: Duration) {
        self.suspect_ttl = ttl;
    }

    /// Retains shared ownership of any in-process replica daemons owned by `other` (used when a
    /// test temporarily replaces a cluster's addresses to simulate replica outages and recovery).
    pub fn retain_local_daemons_from(&mut self, other: &Self) {
        for h in &other.owned_local_daemons {
            if !self
                .owned_local_daemons
                .iter()
                .any(|existing| Arc::ptr_eq(existing, h))
            {
                self.owned_local_daemons.push(Arc::clone(h));
            }
        }
    }

    pub fn configure_vetkd_verifier(
        &self,
        mpk: VetKdIbeMasterPublicKeyV3,
        epoch: u64,
        anchor_commitments: BTreeMap<NodeId, [u8; 32]>,
        initial_next_slot: u64,
    ) {
        *self.vetkd_verifier_anchor.lock().unwrap() = Some((mpk, epoch, anchor_commitments));
        self.advance_min_vetkd_perturb_slot(initial_next_slot);
    }

    pub fn advance_min_vetkd_perturb_slot(&self, min_next_slot: u64) {
        let mut cur = self.next_vetkd_perturb_slot.load(Ordering::Acquire);
        while cur < min_next_slot {
            match self.next_vetkd_perturb_slot.compare_exchange_weak(
                cur,
                min_next_slot,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(actual) => cur = actual,
            }
        }
    }

    pub fn clone_vetkd_verifier_from(&self, other: &Self) {
        let snap = other.vetkd_verifier_anchor.lock().unwrap().clone();
        *self.vetkd_verifier_anchor.lock().unwrap() = snap;
        self.advance_min_vetkd_perturb_slot(other.next_vetkd_perturb_slot.load(Ordering::Acquire));
        let q = other.quarantined_replicas();
        self.quarantined_byzantine_replicas
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .extend(q);
    }

    pub fn take_faulty_vetkd_shares(&self) -> Vec<(NodeId, String)> {
        core::mem::take(&mut *self.faulty_vetkd_shares.lock().unwrap())
    }

    /// Permanently quarantined Byzantine threshold signers (`TS-07`).
    pub fn quarantined_replicas(&self) -> BTreeSet<NodeId> {
        self.quarantined_byzantine_replicas
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Permanently quarantines attributed share-poisoning culprits and records slashable reports (`TS-07`).
    pub fn record_byzantine_signing_culprits(
        &self,
        bundle_id: u64,
        disputed_slot: usize,
        culprits: &[NodeId],
    ) {
        let mut q = self
            .quarantined_byzantine_replicas
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let mut reports = self
            .faulty_signing_shares
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        for &cid in culprits {
            q.insert(cid);
            reports.push((cid, bundle_id, disputed_slot as u32));
        }
    }

    /// Drains recorded `(culprit_id, bundle_id, disputed_slot)` Byzantine threshold share reports (`TS-07`).
    pub fn take_faulty_signing_shares(&self) -> Vec<(NodeId, u64, u32)> {
        core::mem::take(
            &mut *self
                .faulty_signing_shares
                .lock()
                .unwrap_or_else(PoisonError::into_inner),
        )
    }

    /// Records an unattributed threshold signing dispute with decaying per-signer suspicion scores
    /// (`R2-TS-03`): NEVER triggers a permanent global `SECURITY_ABORT` kill-switch that could
    /// halt CA/CRL issuance; instead increments decaying suspicion for participants so future
    /// signer-set selection rotates away from suspect replicas.
    pub fn note_unattributed_signing_dispute(&self) -> Result<u64, String> {
        let count = self
            .unattributed_dispute_count
            .fetch_add(1, Ordering::AcqRel)
            + 1;
        Ok(count)
    }

    /// Increments decaying suspicion scores for `participants` involved in an unattributed dispute
    /// or missing/incomplete evidence round (`R2-TS-03`, `S04`).
    pub fn note_unattributed_signing_dispute_for(&self, participants: &[NodeId]) -> u64 {
        let count = self
            .unattributed_dispute_count
            .fetch_add(1, Ordering::AcqRel)
            + 1;
        let now = Instant::now();
        let mut scores = self
            .unattributed_suspicion
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        for &id in participants {
            let entry = scores.entry(id).or_insert((0, now));
            let elapsed_halves =
                (now.duration_since(entry.1).as_secs() / UNATTRIBUTED_SUSPICION_HALF_LIFE.as_secs())
                    .min(31) as u32;
            let decayed = entry.0 >> elapsed_halves;
            *entry = (decayed.saturating_add(2), now);
        }
        count
    }

    /// Returns current decaying suspicion score for `node_id` (`R2-TS-03`).
    pub fn unattributed_suspicion_score(&self, node_id: NodeId) -> u32 {
        let now = Instant::now();
        let scores = self
            .unattributed_suspicion
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let Some(&(score, since)) = scores.get(&node_id) else {
            return 0;
        };
        let elapsed_halves =
            (now.duration_since(since).as_secs() / UNATTRIBUTED_SUSPICION_HALF_LIFE.as_secs())
                .min(31) as u32;
        score >> elapsed_halves
    }

    /// Marks `node_ids` temporarily suspected (TTL-bounded, NOT permanently quarantined, `S04`).
    pub fn mark_temporarily_suspected(&self, node_ids: &[NodeId]) {
        let now = Instant::now();
        let mut down = self
            .suspected_down
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        for &id in node_ids {
            down.insert(id, now);
        }
    }

    fn alloc_vetkd_perturb_slot(&self) -> u64 {
        self.next_vetkd_perturb_slot.fetch_add(1, Ordering::AcqRel)
    }

    fn alloc_nonce(&self) -> u64 {
        self.next_rpc_nonce.fetch_add(1, Ordering::AcqRel)
    }

    /// Replicas whose last RPC failed at the transport level less than [`REPLICA_SUSPECT_TTL`] ago,
    /// unioned with permanently quarantined Byzantine signers (`TS-07`).
    pub fn suspected_replicas(&self) -> BTreeSet<NodeId> {
        let now = Instant::now();
        let mut down = self.suspected_down.lock().unwrap_or_else(PoisonError::into_inner);
        let ttl = self.suspect_ttl;
        down.retain(|_, since| now.duration_since(*since) < ttl);
        let mut out: BTreeSet<NodeId> = down.keys().copied().collect();
        out.extend(self.quarantined_replicas());
        out
    }

    fn note_reachability(&self, node_id: NodeId, reachable: bool) {
        let mut down = self.suspected_down.lock().unwrap_or_else(PoisonError::into_inner);
        if reachable {
            down.remove(&node_id);
        } else {
            down.insert(node_id, Instant::now());
        }
    }

    fn round_targets(&self, signer_set: &[NodeId]) -> Result<Vec<(NodeId, SocketAddr)>, ReplicaRoundError> {
        if signer_set.is_empty() || signer_set.windows(2).any(|w| w[0] >= w[1]) {
            return Err(ReplicaRoundError::fatal("invalid signer set".into()));
        }
        signer_set
            .iter()
            .map(|&id| {
                if !self.node_auth_pks.contains_key(&id) {
                    return Err(ReplicaRoundError::fatal(format!(
                        "missing auth key for {id}"
                    )));
                }
                self.node_addrs.get(&id).map(|&a| (id, a)).ok_or_else(|| {
                    ReplicaRoundError::fatal(format!("missing node_id {} in cluster", id))
                })
            })
            .collect()
    }

    // Consume every outcome, even in the presence of a fatal local error. Never forward
    // attacker-controlled strings or private material to logs or consensus receipts.
    fn settle_round<T>(&self, outcomes: Vec<(NodeId, RpcOutcome<T>)>) -> Result<Vec<T>, ReplicaRoundError> {
        let mut answers = Vec::with_capacity(outcomes.len());
        let mut errors = ReplicaRoundError {
            endpoints: BTreeMap::new(),
            local: None,
            detail: None,
        };
        for (id, outcome) in outcomes {
            let fault = match outcome {
                RpcOutcome::LocalFailure(msg) => {
                    errors.local.get_or_insert(msg);
                    continue;
                }
                RpcOutcome::Answered(answer) => {
                    self.note_reachability(id, true);
                    answers.push(answer);
                    continue;
                }
                RpcOutcome::Unreachable => ReplicaFailure::Unreachable,
                RpcOutcome::MissingBundle => ReplicaFailure::MissingBundle,
                RpcOutcome::Refused(msg) => {
                    // Remote refusal text is untrusted and may echo request material: keep only
                    // its leading machine-readable error code (e.g. `VETKD_PERTURB_SLOT_ALREADY_CONSUMED`).
                    if let Some(code) = remote_error_code(&msg) {
                        errors.detail.get_or_insert_with(|| format!("replica #{id}: {code}"));
                    }
                    ReplicaFailure::Refused
                }
                RpcOutcome::InvalidResponse => ReplicaFailure::InvalidResponse,
                RpcOutcome::BadAuthentication => ReplicaFailure::BadAuthentication,
            };
            self.note_reachability(id, fault == ReplicaFailure::MissingBundle);
            errors.endpoints.insert(id, fault);
        }
        if errors.local.is_some() || !errors.endpoints.is_empty() {
            return Err(errors);
        }
        Ok(answers)
    }

    fn provision_nonce_share_outcome(
        &self,
        node_id: NodeId,
        share: &ReplicaNonceBundleShare,
    ) -> RpcOutcome<()> {
        let Some(&addr) = self.node_addrs.get(&node_id) else {
            return RpcOutcome::LocalFailure(format!("unknown node_id {}", node_id));
        };
        match call_p2p_rpc_classified(
            addr,
            &self.coordinator_sk_bytes,
            self.alloc_nonce(),
            &P2pRpcRequest::ProvisionNonceShare(WireNonceShare::from(share)),
        ) {
            Err(RpcCallError::Local(e)) => RpcOutcome::LocalFailure(e),
            Err(RpcCallError::Transport(_)) => {
                self.note_reachability(node_id, false);
                RpcOutcome::Unreachable
            }
            Err(RpcCallError::Protocol(e)) => {
                self.note_reachability(node_id, true);
                RpcOutcome::Refused(e)
            }
            Ok(P2pRpcResponse::Ack) => {
                self.note_reachability(node_id, true);
                RpcOutcome::Answered(())
            }
            Ok(P2pRpcResponse::Error(e)) => {
                self.note_reachability(node_id, true);
                RpcOutcome::Refused(e)
            }
            Ok(_) => {
                self.note_reachability(node_id, true);
                RpcOutcome::Refused("unexpected RPC response to ProvisionNonceShare".into())
            }
        }
    }

    pub fn provision_nonce_share(
        &self,
        node_id: NodeId,
        share: &ReplicaNonceBundleShare,
    ) -> Result<(), String> {
        match self.provision_nonce_share_outcome(node_id, share) {
            RpcOutcome::Answered(()) => Ok(()),
            RpcOutcome::Unreachable => Err(format!("replica #{} unreachable during ProvisionNonceShare", node_id)),
            RpcOutcome::LocalFailure(e) | RpcOutcome::Refused(e) => Err(e),
            RpcOutcome::MissingBundle
            | RpcOutcome::InvalidResponse
            | RpcOutcome::BadAuthentication => unreachable!(),
        }
    }

    pub fn query_cluster_health(&self) -> Vec<NodeHealthInfo> {
        self.node_addrs
            .iter()
            .filter_map(|(_, &addr)| {
                match call_p2p_rpc(
                    addr,
                    &self.coordinator_sk_bytes,
                    self.alloc_nonce(),
                    &P2pRpcRequest::GetHealth,
                ) {
                    Ok(P2pRpcResponse::Health(h)) => Some(h),
                    _ => None,
                }
            })
            .collect()
    }

    #[cfg(test)]
    pub fn set_test_replica_share_poison(
        &self,
        node_id: NodeId,
        slot0_delta: Option<i32>,
    ) -> Result<(), String> {
        let addr = *self
            .node_addrs
            .get(&node_id)
            .ok_or_else(|| format!("unknown node_id {node_id}"))?;
        match call_p2p_rpc(
            addr,
            &self.coordinator_sk_bytes,
            self.alloc_nonce(),
            &P2pRpcRequest::SetTestSharePoisonDelta { slot0_delta },
        )? {
            P2pRpcResponse::Ack => Ok(()),
            P2pRpcResponse::Error(e) => Err(e),
            _ => Err("unexpected response to SetTestSharePoisonDelta".into()),
        }
    }

}

/// Outcome of one zero-rejected-`z` peer-MPC signing round over [`NetworkedP2pCluster`].
#[derive(Clone, Debug)]
pub enum PrivateOnlineSignClusterOutcome {
    Signed {
        signature: [u8; SIG_BYTES],
        winning_slot: usize,
        rejected_slots_zeroized: usize,
    },
    AllSlotsRejected {
        evaluated_slots: usize,
    },
    MaliciousShareDetected {
        disputed_slot: usize,
        culprits: Vec<NodeId>,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn live_signer_selection_prefers_the_quorum_and_skips_suspects() {
        let all: BTreeSet<NodeId> = (1..=13).collect();
        let none = BTreeSet::new();
        let preferred: Vec<NodeId> = (1..=9).collect();
        // Everyone reachable: the preferred quorum is used as is.
        assert_eq!(choose_live_signers(&preferred, &all, &none, 9), Some(preferred.clone()));
        // A suspected member is replaced by the lowest reachable non-member.
        let s3: BTreeSet<NodeId> = [3].into();
        assert_eq!(
            choose_live_signers(&preferred, &all, &s3, 9),
            Some(vec![1, 2, 4, 5, 6, 7, 8, 9, 10])
        );
        // Only replicas holding the bundle are eligible.
        let holders: BTreeSet<NodeId> = all.iter().copied().filter(|&id| id != 2).collect();
        assert_eq!(
            choose_live_signers(&preferred, &holders, &s3, 9),
            Some(vec![1, 4, 5, 6, 7, 8, 9, 10, 11])
        );
        // Suspects are used only when too few others remain.
        let s4: BTreeSet<NodeId> = [1, 2, 3, 4].into();
        assert_eq!(choose_live_signers(&preferred, &all, &s4, 9), Some((5..=13).collect()));
        let s5: BTreeSet<NodeId> = [1, 2, 3, 4, 5].into();
        assert_eq!(
            choose_live_signers(&preferred, &all, &s5, 9),
            Some(vec![1, 6, 7, 8, 9, 10, 11, 12, 13])
        );
        // Fewer holders than the threshold: no quorum.
        let few: BTreeSet<NodeId> = (1..=8).collect();
        assert_eq!(choose_live_signers(&preferred, &few, &none, 9), None);
        assert_eq!(choose_live_signers(&[], &all, &none, 0), None);
        // Unknown preferred ids never sneak in, and the result is sorted.
        assert_eq!(choose_live_signers(&[13, 999, 12], &all, &none, 3), Some(vec![1, 12, 13]));
    }

    #[test]
    fn mixed_round_retains_all_endpoint_faults_and_fails_closed_locally() {
        let c = NetworkedP2pCluster::new(BTreeMap::new(), BTreeMap::new(), [0; ml_dsa_65::SK_LEN]);
        let err = c
            .settle_round(vec![
                (4, RpcOutcome::Refused("secret remote data".into())),
                (5, RpcOutcome::BadAuthentication),
                (2, RpcOutcome::Unreachable),
                (3, RpcOutcome::MissingBundle),
                (1, RpcOutcome::LocalFailure("local".into())),
                (6, RpcOutcome::Answered(())),
            ])
            .unwrap_err();
        assert_eq!(err.local.as_deref(), Some("local"));
        assert_eq!(
            err.endpoints,
            [
                (2, ReplicaFailure::Unreachable),
                (3, ReplicaFailure::MissingBundle),
                (4, ReplicaFailure::Refused),
                (5, ReplicaFailure::BadAuthentication)
            ]
            .into()
        );
        assert_eq!(c.suspected_replicas(), [2, 4, 5].into());
        assert!(!format!("{err:?}").contains("secret"));
    }

    #[test]
    fn remote_refusal_detail_keeps_only_the_error_code() {
        assert_eq!(
            remote_error_code("VETKD_PERTURB_SLOT_ALREADY_CONSUMED: slot_id=7 secret"),
            Some("VETKD_PERTURB_SLOT_ALREADY_CONSUMED")
        );
        assert_eq!(remote_error_code("secret remote data"), None);
        assert_eq!(remote_error_code("OK"), None);
        assert_eq!(remote_error_code(""), None);
        let c = NetworkedP2pCluster::new(BTreeMap::new(), BTreeMap::new(), [0; ml_dsa_65::SK_LEN]);
        let err = c
            .settle_round::<()>(vec![(4, RpcOutcome::Refused("BUNDLE_SPENT: secret".into()))])
            .unwrap_err();
        assert_eq!(err.detail.as_deref(), Some("replica #4: BUNDLE_SPENT"));
    }

    #[test]
    fn local_rpc_failure_is_rejected_without_suspecting_replicas() {
        let mut addrs = BTreeMap::new();
        let mut pks = BTreeMap::new();
        let dummy_addr: SocketAddr = "127.0.0.1:9".parse().unwrap();
        addrs.insert(1, dummy_addr);
        pks.insert(1, [0u8; PK_BYTES]);
        // All-0xFF secret key bytes fail FIPS 204 `BitUnpack` locally before any socket is opened.
        let bad_sk = [0xffu8; ml_dsa_65::SK_LEN];
        let cluster = NetworkedP2pCluster::new(addrs, pks, bad_sk);
        let pub_b = PreSignatureBundlePublic {
            bundle_id: 1,
            bundle_width: 1,
            slots_w1_encoded: vec![[0u8; W1_BYTES]],
            slots_w1_polys: Vec::new(),
            nonce_poseidon_commitments: Vec::new(),
        };
        match cluster.request_threshold_shares(&pub_b, &[1], b"tbs") {
            Err(ReplicaRoundError {
                local: Some(msg), ..
            }) => {
                assert!(
                    msg.contains("COSE_Sign1") || msg.contains("coordinator"),
                    "{msg}"
                );
            }
            Err(other) => panic!("expected local failure to return Rejected, got {other:?}"),
            Ok(_) => panic!("expected local failure to return Rejected, got Ok"),
        }
        assert!(
            cluster.suspected_replicas().is_empty(),
            "local failures must not mark replicas suspected"
        );
        // Empty allowed_attestors map returns zero attestations without touching the network.
        let empty = BTreeMap::new();
        assert!(cluster
            .broadcast_verify_http01_for(&empty, "ord", "example.com", "127.0.0.1:9", "tok", "ka", true)
            .is_empty());
        assert!(cluster
            .broadcast_verify_dns01_for(&empty, "ord", "example.com", "127.0.0.1:9", "digest")
            .is_empty());
    }

    #[test]
    fn wire_sig_share_and_slot_mask_require_valid_replica_cose_sign1() {
        let (pk1, sk1) = ml_dsa_65::KG::keygen_from_seed(&[0x11u8; 32]);
        let (pk2, _sk2) = ml_dsa_65::KG::keygen_from_seed(&[0x22u8; 32]);
        let pk1_bytes = pk1.into_bytes();
        let sk1_bytes = sk1.into_bytes();
        let pk2_bytes = pk2.into_bytes();

        let set = [1u32, 2, 3];
        let tbs = b"TBSCertificate|cose-bound";
        let share = ThresholdSigShareBundle {
            node_id: 1,
            bundle_id: 42,
            masked_z_shares: vec![[Poly::ZERO; L]],
        };
        let mut nonce_map = BTreeMap::new();
        nonce_map.insert(1, ByteArray::new([0xC3u8; 32]));
        let manifest0 = slot_nonce_manifest_digest(42, 0, &[0x5Au8; W1_BYTES], &nonce_map);
        let signed = WireSigShareBundle::from_signed(
            &share,
            &set,
            tbs,
            &[[0x5Au8; W1_BYTES]],
            &[[0xC3u8; 32]],
            &[manifest0],
            &sk1_bytes,
        )
        .unwrap();
        assert_eq!(*signed.slots_w1_digest[0], slot_w1_digest(&[0x5Au8; W1_BYTES]));
        assert_eq!(*signed.slots_nonce_commitment[0], [0xC3u8; 32]);
        assert_eq!(*signed.slots_nonce_manifest_digest[0], manifest0);
        // Order-independent signer_set verifies cleanly.
        assert!(signed
            .clone()
            .verify_and_into_native(1, 42, &[3, 1, 2], tbs, &pk1_bytes)
            .is_ok());
        // The signed w1 / nonce-commitment / manifest bindings cannot be swapped after signing.
        let mut rebound = signed.clone();
        rebound.slots_w1_digest[0] = ByteArray::new(slot_w1_digest(&[0x5Bu8; W1_BYTES]));
        assert!(rebound
            .verify_and_into_native(1, 42, &set, tbs, &pk1_bytes)
            .is_err());
        let mut rebound = signed.clone();
        rebound.slots_nonce_commitment[0] = ByteArray::new([0xC4u8; 32]);
        assert!(rebound
            .verify_and_into_native(1, 42, &set, tbs, &pk1_bytes)
            .is_err());
        let mut rebound = signed.clone();
        rebound.slots_nonce_manifest_digest[0] = ByteArray::new([0xEEu8; 32]);
        assert!(rebound
            .verify_and_into_native(1, 42, &set, tbs, &pk1_bytes)
            .is_err());
        // Wrong key, wrong tbs, wrong signer_set, tampered coeff, or missing sig are rejected.
        assert!(signed
            .clone()
            .verify_and_into_native(1, 42, &set, tbs, &pk2_bytes)
            .is_err());
        assert!(signed
            .clone()
            .verify_and_into_native(1, 42, &set, b"other-tbs", &pk1_bytes)
            .is_err());
        assert!(signed
            .clone()
            .verify_and_into_native(1, 42, &[1, 2, 4], tbs, &pk1_bytes)
            .is_err());
        let mut tampered = signed.clone();
        tampered.masked_z_shares[0][0].0[5] = 7;
        assert!(tampered
            .verify_and_into_native(1, 42, &set, tbs, &pk1_bytes)
            .is_err());
        let mut unsigned = signed;
        unsigned.replica_cose_sign1 = ByteBuf::new();
        assert!(unsigned
            .verify_and_into_native(1, 42, &set, tbs, &pk1_bytes)
            .is_err());

        // Same strict COSE_Sign1 verification on WireSlotMaskOpening.
        let opening = SlotMaskOpening {
            node_id: 1,
            bundle_id: 42,
            slot_idx: 3,
            mask_z: [Poly::ZERO; L],
        };
        let signed_mask = WireSlotMaskOpening::from_signed(&opening, &set, &sk1_bytes).unwrap();
        assert!(signed_mask
            .clone()
            .verify_and_into_native(1, 42, 3, &[2, 3, 1], &pk1_bytes)
            .is_ok());
        assert!(signed_mask
            .clone()
            .verify_and_into_native(1, 42, 4, &set, &pk1_bytes)
            .is_err());
        assert!(signed_mask
            .clone()
            .verify_and_into_native(1, 42, 3, &[1, 2, 5], &pk1_bytes)
            .is_err());
        assert!(signed_mask
            .clone()
            .verify_and_into_native(1, 42, 3, &set, &pk2_bytes)
            .is_err());
        let mut bad_mask = signed_mask;
        bad_mask.mask_z[0].0[0] = 1;
        assert!(bad_mask
            .verify_and_into_native(1, 42, 3, &set, &pk1_bytes)
            .is_err());
    }

    #[test]
    fn wal_recovery_fails_closed_on_truncation_corruption_and_permissions_and_enforces_single_use_slots() {
        use crate::dkg::run_distributed_keygen;
        use crate::pq_vetkd::{generate_transport_keypair, run_pq_vetkd_dkg_with_ids};
        use crate::shamir::setup_pairwise_prf_network_for_ids;
        use rand::SeedableRng;

        let dir = std::env::temp_dir().join(format!(
            "qtn-wal-t10-v01-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let wal_path = dir.join("replica-1.wal");

        // 1. Non-existent WAL -> clean first-boot initialization (`Ok(empty)`).
        let (b, vs, slots) = load_wal_tombstones(&wal_path).unwrap();
        assert!(b.is_empty() && vs.is_empty() && slots.is_empty());

        // 2. Valid tombstones round-trip with parent-dir fsync on first creation (`T10`).
        append_wal_tombstone(&wal_path, "B:11:S:0").unwrap();
        append_wal_tombstone(&wal_path, "VS:1:0").unwrap();
        append_wal_tombstone(&wal_path, "V:99").unwrap();
        let (b, vs, slots) = load_wal_tombstones(&wal_path).unwrap();
        assert!(b.contains(&11));
        assert!(vs.contains(&99));
        assert!(slots.contains(&(1, 0)));

        // 3. Truncated trailing record (no `\n`) MUST fail closed (`T10`).
        let bad_trunc = dir.join("trunc.wal");
        std::fs::write(&bad_trunc, b"B:1\nVS:1:2").unwrap();
        assert!(load_wal_tombstones(&bad_trunc)
            .unwrap_err()
            .contains("WAL_TRUNCATED_RECORD"));

        // 4. Malformed line MUST fail closed instead of being skipped (`T10`).
        let bad_line = dir.join("corrupt.wal");
        std::fs::write(&bad_line, b"B:1\nCORRUPT_GARBAGE\nV:2\n").unwrap();
        assert!(load_wal_tombstones(&bad_line)
            .unwrap_err()
            .contains("WAL_CORRUPT_RECORD"));

        let mut rng = ChaCha20Rng::seed_from_u64(0x710_0106);
        let (coord_pk, coord_sk) = ml_dsa_65::KG::keygen_from_seed(&[0x33; 32]);
        let coord_pk_bytes = coord_pk.into_bytes();
        let coord_sk_bytes = coord_sk.into_bytes();
        let (tr, mut reps) = run_distributed_keygen("wal-t10", 2, 3, &mut rng);
        let rep1 = reps.remove(&1).unwrap();

        // Replica refuses to spawn when WAL is corrupt or unreadable (`T10`):
        assert!(try_spawn_replica_tcp_daemon_on(
            "127.0.0.1:0",
            tr.clone(),
            rep1.clone(),
            None,
            coord_pk_bytes,
            Some(bad_line.clone()),
        )
        .is_err());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let unreadable = dir.join("no-perm.wal");
            std::fs::write(&unreadable, b"B:1\n").unwrap();
            std::fs::set_permissions(&unreadable, std::fs::Permissions::from_mode(0o000)).unwrap();
            // Skip permission assertion only if running as root (uid 0 bypasses mode 0000).
            if std::fs::File::open(&unreadable).is_err() {
                assert!(load_wal_tombstones(&unreadable)
                    .unwrap_err()
                    .contains("WAL_RECOVERY_FAILED"));
            }
            let _ = std::fs::set_permissions(&unreadable, std::fs::Permissions::from_mode(0o600));
        }

        // 5. Physical perturbation slot single-use across retries & exhaustion (`V01` + `V06`):
        //    Pool has ONLY 2 slots (`0` and `1`). After 2 derivations, the 3rd MUST fail closed
        //    with `VETKD_PERTURBATION_POOL_EXHAUSTED` instead of wrapping modulo 2!
        let ids = [1u32, 2, 3];
        let prf = setup_pairwise_prf_network_for_ids(&ids, &mut rng);
        let (mpk, mut vet_reps) = run_pq_vetkd_dkg_with_ids(1, 2, &ids, 2, &prf, &mut rng).unwrap();
        let mut addrs = BTreeMap::new();
        let mut pks = BTreeMap::new();
        let mut anchors = BTreeMap::new();
        let (tr2, mut dsa_reps) = run_distributed_keygen("wal-v01", 2, 3, &mut rng);
        for &id in &ids {
            let vs = vet_reps.remove(&id).unwrap();
            anchors.insert(id, vs.public_anchor.anchor_commitment(1, id).unwrap());
            let wp = dir.join(format!("vet-rep-{id}.wal"));
            let (sock, apk) = try_spawn_replica_tcp_daemon_on(
                "127.0.0.1:0",
                tr2.clone(),
                dsa_reps.remove(&id).unwrap(),
                Some(vs),
                coord_pk_bytes,
                Some(wp),
            )
            .unwrap();
            addrs.insert(id, sock);
            pks.insert(id, apk);
        }
        let cluster = NetworkedP2pCluster::new(addrs, pks, coord_sk_bytes);
        cluster.configure_vetkd_verifier(mpk.clone(), 1, anchors, 0);
        let (tpk, _tsk) = generate_transport_keypair(&mut rng);
        assert!(cluster
            .derive_vetkd_with_live_quorum_optional_ct(1, "chain:qtn|s", "id1", 2, None, &tpk)
            .is_ok());
        assert!(cluster
            .derive_vetkd_with_live_quorum_optional_ct(2, "chain:qtn|s", "id2", 2, None, &tpk)
            .is_ok());
        // 3rd call (slot_id = 2 >= pool_slots = 2) MUST fail closed with zero modulo wrap-around!
        let exhausted = cluster
            .derive_vetkd_with_live_quorum_optional_ct(3, "chain:qtn|s", "id3", 2, None, &tpk)
            .unwrap_err();
        assert!(
            exhausted.contains("VETKD_QUORUM_UNREACHABLE")
                || exhausted.contains("VETKD_PERTURBATION_POOL_EXHAUSTED"),
            "expected exhaustion refusal, got: {exhausted}"
        );
        // Verify WAL recorded distinct physical slots `VS:1:0` and `VS:1:1`:
        let (_, _, slots_rep1) = load_wal_tombstones(&dir.join("vet-rep-1.wal")).unwrap();
        assert_eq!(
            slots_rep1,
            BTreeSet::from([(1, 0), (1, 1)]),
            "each physical perturbation slot must be reserved and used at most once"
        );

        // 6. Pre-settlement STARK verification (`V06`): a Byzantine replica (#1) returning a
        //    VALIDLY `ML-DSA-65`-signed `ReplicaEncryptedVetKdShare` with an invalid share/proof
        //    is caught before aggregation, attributed in `take_faulty_vetkd_shares()`, excluded,
        //    and retried on a fresh physical `slot_id` across honest replicas `{2, 3}`!
        let (mpk_b, mut vet_reps_b) =
            run_pq_vetkd_dkg_with_ids(1, 2, &ids, 4, &prf, &mut rng).unwrap();
        let (tr_b, mut dsa_reps_b) = run_distributed_keygen("wal-v06", 2, 3, &mut rng);
        let mut addrs_b = BTreeMap::new();
        let mut pks_b = BTreeMap::new();
        let mut anchors_b = BTreeMap::new();
        for &id in &[2u32, 3u32] {
            let vs = vet_reps_b.remove(&id).unwrap();
            anchors_b.insert(id, vs.public_anchor.anchor_commitment(1, id).unwrap());
            let (sock, apk) = try_spawn_replica_tcp_daemon_on(
                "127.0.0.1:0",
                tr_b.clone(),
                dsa_reps_b.remove(&id).unwrap(),
                Some(vs),
                coord_pk_bytes,
                None,
            )
            .unwrap();
            addrs_b.insert(id, sock);
            pks_b.insert(id, apk);
        }
        // Spawn Byzantine replica #1 with a real ML-DSA-65 signature over garbage share bytes:
        let vs1 = vet_reps_b.remove(&1).unwrap();
        anchors_b.insert(1, vs1.public_anchor.anchor_commitment(1, 1).unwrap());
        let (byz_pk, byz_sk) = ml_dsa_65::KG::keygen_from_seed(&[0x99; 32]);
        let byz_pk_bytes = byz_pk.into_bytes();
        let byz_sk_bytes = byz_sk.into_bytes();
        let byz_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let byz_addr = byz_listener.local_addr().unwrap();
        addrs_b.insert(1, byz_addr);
        pks_b.insert(1, byz_pk_bytes);
        // Authenticate SampleG with the same roster as the honest replicas. Only the
        // subsequent encrypted share's proof should fail verification.
        let peer_pks = pks_b.clone();
        thread::spawn(move || {
            let mut st_opt: Option<InteractiveObliviousSampleG> = None;
            loop {
                let Some(Ok(mut stream)) = byz_listener.incoming().next() else {
                    break;
                };
                let env: AuthenticatedP2pRpcEnvelope = recv_frame(&mut stream).unwrap();
                let req = env.verify(&coord_pk_bytes).unwrap();
                match req {
                    P2pRpcRequest::VetKdSampleGBegin {
                        session_id,
                        slot_id,
                        enforced_scope,
                        enforced_identity,
                        signer_set,
                    } => {
                        let (st, msg) = InteractiveObliviousSampleG::start(
                            &vs1,
                            &signer_set,
                            session_id,
                            slot_id,
                            &enforced_scope,
                            &enforced_identity,
                            Some(byz_sk_bytes),
                            Some(peer_pks.clone()),
                        )
                        .unwrap();
                        st_opt = Some(st);
                        let _ = send_frame(
                            &mut stream,
                            &P2pRpcResponse::VetKdSampleGRound {
                                mpk_digest: vs1.mpk.mpk_digest,
                                epoch: vs1.epoch,
                                msg,
                            },
                        );
                    }
                    P2pRpcRequest::VetKdSampleGStep { incoming, .. } => {
                        let out = st_opt.as_mut().unwrap().step(incoming).unwrap();
                        match out {
                            ObliviousSampleGStepOut::NextRound(msg) => {
                                let _ = send_frame(
                                    &mut stream,
                                    &P2pRpcResponse::VetKdSampleGRound {
                                        mpk_digest: vs1.mpk.mpk_digest,
                                        epoch: vs1.epoch,
                                        msg,
                                    },
                                );
                            }
                            ObliviousSampleGStepOut::Done {
                                delta_z_packed,
                                delta_z_digest,
                                final_transcript_digest,
                            } => {
                                st_opt = None;
                                let _ = send_frame(
                                    &mut stream,
                                    &P2pRpcResponse::VetKdSampleGDone {
                                        delta_z_packed: ByteBuf::from(delta_z_packed),
                                        delta_z_digest: ByteArray::new(delta_z_digest),
                                        final_transcript_digest: ByteArray::new(
                                            final_transcript_digest,
                                        ),
                                    },
                                );
                            }
                        }
                    }
                    P2pRpcRequest::DeriveEncryptedVetKdShare {
                        session_id,
                        enforced_scope,
                        enforced_identity,
                        signer_set,
                        tpk,
                        slot_id,
                        delta_z_packed,
                        ..
                    } => {
                        let mut forged = replica_derive_encrypted_vetkd_share_with_delta(
                            &vs1,
                            &signer_set,
                            session_id,
                            slot_id,
                            &enforced_scope,
                            &enforced_identity,
                            None,
                            &tpk,
                            &delta_z_packed,
                        )
                        .unwrap();
                        forged.anchor_opening = Some(vs1.public_anchor.open_slot(slot_id).unwrap());
                        forged.stark_proof = ByteBuf::from(vec![0xDE, 0xAD, 0xBE, 0xEF]);
                        let sk = ml_dsa_65::PrivateKey::try_from_bytes(byz_sk_bytes).unwrap();
                        let sig = sk
                            .try_sign(
                                &forged.signing_bytes(&enforced_scope, &enforced_identity),
                                VETKD_SHARE_SIG_CTX,
                            )
                            .unwrap();
                        forged.replica_sig = ByteBuf::from(sig.to_vec());
                        let _ =
                            send_frame(&mut stream, &P2pRpcResponse::VetKdEncryptedShare(forged));
                        break;
                    }
                    _ => {}
                }
            }
        });
        let cluster_b = NetworkedP2pCluster::new(addrs_b, pks_b, coord_sk_bytes);
        cluster_b.configure_vetkd_verifier(mpk_b.clone(), 1, anchors_b, 0);
        let (tpk_b, tsk_b) = generate_transport_keypair(&mut rng);
        let agg_b = cluster_b
            .derive_vetkd_with_live_quorum_optional_ct(
                10,
                "chain:qtn|v06",
                "alice",
                2,
                None,
                &tpk_b,
            )
            .expect("must reject validly-signed forged share from #1 and retry on fresh slot with {2, 3}");
        let faulty = cluster_b.take_faulty_vetkd_shares();
        assert_eq!(faulty.len(), 1);
        assert_eq!(faulty[0].0, 1, "attributable culprit must be replica #1");
        assert!(
            faulty[0].1.contains("failed VetKdExtractShareAir proof"),
            "{faulty:?}"
        );
        // Attempt 0 consumed slot 0 (aborted on #1), retry attempt 1 consumed fresh slot 1 (`next == 2`):
        assert_eq!(
            cluster_b.next_vetkd_perturb_slot.load(Ordering::Acquire),
            2,
            "retry after bad share must advance to a fresh physical perturbation slot"
        );
        let sk_recovered = crate::pq_vetkd::client_recover_and_verify_identity_key(
            &mpk_b,
            &tsk_b,
            "chain:qtn|v06",
            "alice",
            &agg_b,
        )
        .expect("retried honest quorum {2, 3} must produce a valid identity key");
        let ct_v06 =
            crate::pq_vetkd::vetkd_ibe_encrypt(&mpk_b, "chain:qtn|v06", "alice", b"v06-ok", &mut rng);
        assert_eq!(
            crate::pq_vetkd::vetkd_ibe_decrypt(&mpk_b, &sk_recovered, &ct_v06).unwrap(),
            b"v06-ok"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ts09_wal_recovery_linear_time_and_atomic_compaction() {
        let dir = std::env::temp_dir().join(format!(
            "qtn-wal-ts09-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let wal_path = dir.join("replica-compact.wal");

        // Write 5,000 redundant per-slot lines across 300 bundles (> WAL_COMPACT_MIN_LINES = 4,096):
        let mut raw = String::with_capacity(90_000);
        for i in 0..5_000usize {
            let bid = (i % 300) as u64 + 1;
            let slot = i % 16;
            raw.push_str(&format!("B:{bid}:S:{slot}:REJ\n"));
        }
        raw.push_str("VS:2:7\nV:42\n");
        std::fs::write(&wal_path, raw.as_bytes()).unwrap();
        let before_bytes = std::fs::metadata(&wal_path).unwrap().len();

        let (bundles, sessions, slots) = load_wal_tombstones(&wal_path).unwrap();
        assert_eq!(bundles.len(), 300);
        assert!(sessions.contains(&42));
        assert!(slots.contains(&(2, 7)));

        let after_bytes = std::fs::metadata(&wal_path).unwrap().len();
        assert!(
            after_bytes < before_bytes / 4,
            "expected compacted WAL (< {} B), got {} B",
            before_bytes / 4,
            after_bytes
        );
        // Re-loading compacted WAL yields identical tombstone sets:
        let (b2, s2, sl2) = load_wal_tombstones(&wal_path).unwrap();
        assert_eq!((b2, s2, sl2), (bundles, sessions, slots));
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// Independent COSE domain for protocol-21 identity votes. The caller reconstructs
/// the expected digest and purpose from finalized state.
pub fn sign_threshold_vote(
    id: NodeId,
    purpose: &str,
    digest: &[u8; 32],
    sk: &[u8; ml_dsa_65::SK_LEN],
) -> Result<ByteBuf, String> {
    let aad = rta_zk::threshold::hash("IdentityVote", &(21u8, id, purpose))?;
    let kid = format!("qtn-replica-{id}");
    let signer = MlDsa65CoseSigner {
        kid: kid.as_bytes(),
        ctx: b"qtn-threshold-21",
        sk_bytes: sk,
    };
    Sign1Message::new(Some(digest.to_vec()))
        .sign_and_encode(&signer, Some(&aad))
        .map(ByteBuf::from)
        .map_err(|e| e.to_string())
}

pub fn verify_threshold_vote(
    id: NodeId,
    purpose: &str,
    digest: &[u8; 32],
    signature: &[u8],
    pk: &[u8; PK_BYTES],
) -> Result<(), String> {
    if signature.len() > 4096 {
        return Err("oversize vote".into());
    }
    let aad = rta_zk::threshold::hash("IdentityVote", &(21u8, id, purpose))?;
    let verifier = MlDsa65CoseVerifier {
        ctx: b"qtn-threshold-21",
        pk_bytes: pk,
    };
    let msg = Sign1Message::verify_and_decode(&verifier, signature, Some(&aad))
        .map_err(|_| "invalid identity vote")?;
    if msg.payload.as_deref() != Some(&digest[..]) {
        return Err("identity vote digest mismatch".into());
    }
    // COSE stores kid outside the signed header. Rebuild the exact wire
    // message for this voter to reject modified or additional metadata.
    let mut expected = Sign1Message::new(Some(digest.to_vec()));
    let kid = format!("qtn-replica-{id}");
    expected
        .prepare_signature(
            Some(cose_iana::AlgorithmML_DSA_65.into()),
            Some(kid.as_bytes()),
            Some(&aad),
        )
        .map_err(|e| e.to_string())?;
    expected
        .set_signature(msg.signature())
        .map_err(|e| e.to_string())?;
    if expected.to_vec().map_err(|e| e.to_string())? != signature {
        return Err("noncanonical identity vote".into());
    }
    Ok(())
}
