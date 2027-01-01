//! Pure Sans-I/O Multi-Round Threshold Cryptography Core (`RTA-CN-UPGRADE` §3.1 & §3.3).
//!
//! Decouples multi-round MPC & threshold state transitions completely from OS randomness
//! (`SysRng` / `os_seeded_rng`), wall clocks (`SystemTime::now`), threads, sockets, and file I/O:
//!
//! - **Bytes in, Bytes out + Explicit Entropy**: Every state transition executes exclusively via
//!   [`SansIoParty::step`] consuming a [`StepInput`] (`from_peer`, `wire_frame`, `step_entropy`).
//! - **Single Unified Production & Audit Implementation**: [`OfflinePresigStateMachine`],
//!   [`OnlineSignStateMachine`], [`TrapdoorDkgStateMachine`], and [`BeaconWorkerStateMachine`]
//!   execute the exact 128-way bit-sliced `GF(2^4) ⊂ GF(2^128)` `MaliciousBitslicedMpcEngine`
//!   and dealerless Module-MP12 trapdoor DKG / zero-norm-growth reshare protocols via zero-thread
//!   stackless coroutines (`core::future::Future` + `core::task::Waker::noop()`). Production
//!   ceremonies (`offline.rs`, `online.rs`, `tkd_trapdoor_dkg.rs`, `signer_beacon.rs`),
//!   single-threaded `ProtocolMeter` benchmarks, one-rule-dropped exploit proofs
//!   (`dropped_rules_audit.rs`), critical security mutants (`critical_mutants.tsv`), and
//!   altered-message taint sweeps (`ct_altered_runner.py`) all exercise this single state-machine core.
//! - A gated [`StepEffects`] requires a matching [`WalFsyncReceipt`] before
//!   [`StepEffects::release_after_wal_fsync`] returns its outbound messages.
//!   The driver is responsible for persisting the record before issuing the receipt.
//! - Production constructors use [`RuleMask::ALL_ENABLED`]. The `RuleMask::without`
//!   helper is available only to unit tests and explicit audit builds.

use crate::aead_bitsliced_circuit::{AeadActorMpcEngine, BitslicedMpcExchange, PackedShareBits};
use crate::aead_channel::{
    finalize_handshake_half, initiate_handshake_half_seeded, AeadRoundFrame, EchoDisputeTrigger,
    EchoPermitVote, EchoTranscriptHasher, MpcAeadHandshakeMsg, MpcAeadLink,
    MpcPeerPrivateIdentity, MpcPeerPublicIdentity, PendingHandshakeHalf,
    SignedDisputeBroadcastFrame,
};
use crate::offline::{
    compute_node_bundle_commit_root, presig_manifest_v3_signing_digest, AeadParticipantBundleOut,
};
use crate::online::{MpcPrivateRejectionReport, SignAttemptOutcome, ThresholdDisputeEvidence};
use crate::tkd_trapdoor_dkg::{
    finalize_epoch_async, mp12_offline_privacy, participant_dkg_async,
    seal_reshare_dealer_packages, verify_and_decrypt_reshare_package, AsyncTrapdoorMpcChannel,
    Custody, SealedTrapdoorResharePackage,
};
use crate::MpcMetrics;
use cbor2::Cbor;
#[cfg(any(test, feature = "__internal_rule_drop_audit"))]
use fips204::ml_dsa_65;
#[cfg(any(test, feature = "__internal_rule_drop_audit"))]
use fips204::traits::{SerDes as DsaSerDes, Signer as DsaSigner, Verifier as DsaVerifier};
use rand::{RngExt, SeedableRng};
use rand_chacha::ChaCha20Rng;
use rta_core::beacon_pke::{
    beacon_binding_challenge, beacon_member_check, beacon_member_image, image_digest,
    reconstruct_beacon_round_secret, sign_beacon_batch_manifest,
    verify_and_sign_packed_round_reveal, verify_beacon_member_checks, BeaconBatchParams,
    BeaconMemberBatchVault, BeaconMerkleProof, BeaconPkBatchManifest, BeaconPkeCiphertext,
    BeaconRevealShare, BeaconRoundPublicKey, PreparedBeaconRoundDecryptor,
};
use rta_core::bitsliced_mpc::{identify_dispute_attribution, rotate_mpc_roster_for_session};
#[cfg(any(test, feature = "__internal_rule_drop_audit"))]
use rta_core::committee::RTA_COMMONWARE_MLDSA65_CTX;
use rta_core::dkg::{PqKeyTranscript, ReplicaState};
use rta_core::pq_tkd::{
    add_mp12_fast, lagrange_mp12_at_zero, mul_fast_mp12, unpack_poly_vec_mp12_30, NttPolyMp12,
    ReplicaTkdShare, TkdIbeMasterPublicKeyV3, MAX_TKD_THRESHOLD, MP12_N,
};
#[cfg(any(test, feature = "__internal_rule_drop_audit"))]
use rta_core::ring::{
    decompose, high_bits_vec, sig_within_sample_in_ball_limit,
};
use rta_core::ring::{
    compute_c_tilde, compute_mu, make_hint_vec, mat_vec_mul, mod_q, poly_mul, sample_in_ball,
    sig_encode, vec_inf_norm, w1_decode, w1_encode, Poly, BETA, GAMMA1, GAMMA2, K, L, OMEGA,
    PK_BYTES, Q, SIG_BYTES,
};
use rta_core::shamir::{validate_signer_set, NodeId, PairwisePrfBook};
use rta_core::signer::{
    release_gate_accepts, replica_create_single_slot_share, CombinedThresholdSignature,
    SingleSlotSigShare,
};
use rta_core::stash::{
    compute_slot_nonce_poseidon_commitment, PreSigBundleManifestV3, PreSignatureBundlePublic,
    ReplicaNonceBundleShare,
};
use rta_zk::{TKD_K_MP12, TKD_M0_MP12, TKD_M1_MP12};
use serde_bytes::{ByteArray, ByteBuf};
use sha3::{Digest, Sha3_256};
use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use zeroize::{Zeroize, Zeroizing};

pub const CH_SANS_IO_MPC: u64 = 7;
pub const CH_SANS_IO_BEACON: u64 = 8;
const MANIFEST_ATTEST_CTX: &[u8] = b"rta-presig-manifest-v3";
const TKD_MPK_ATTEST_CTX: &[u8] = b"rta-tkd-mpk-attest-v1";
const BEACON_ACCEPT_CTX: &[u8] = b"RTA-BEACON-ACCEPT-SIG-V1";
const BEACON_CHECK_CTX: &[u8] = b"RTA-BEACON-CHECK-RECEIPT-V1";

const WIRE_TAG_HANDSHAKE: u8 = 0x00;
const WIRE_TAG_AEAD: u8 = 0x01;
const DOMAIN_ONLINE_OPEN_WINNER: u8 = 1;
const DOMAIN_OFFLINE_MPC: u8 = 21;
const DOMAIN_ONLINE_MPC: u8 = 22;
const DOMAIN_TKD_DKG_MPC: u8 = 23;
const DOMAIN_ONLINE_PERMIT_DISPUTE: u8 = 24;

// ============================================================================
// 1. Security Rule Mask (`RuleId` / `RuleMask`)
// ============================================================================

/// Core cryptographic safety invariants audited by `crates/rta-testkit/tests/dropped_rules_audit.rs`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum RuleId {
    /// Binds `(key_slot_tag, exec_epoch, chain_id, msg_digest, ctx)` into `EchoTranscriptHasher`
    /// and challenge derivation before `OpenWinner` (`000001` `derived-keys.md`).
    EchoBindsKeySlotAndCtx = 0,
    /// Enforces durable fsync of `(bundle_id, slot_idx)` WAL reservation / tombstone barriers
    /// strictly BEFORE outbound packets or `OpenWinner` shares leave [`StepEffects`].
    ConsumeWalBeforeOpen = 1,
    /// Enforces cross-party hardware `GF(2^128)` SPDZ MAC sacrifice (`XOR_j sigma_j == 0`) AND
    /// private carry-envelope verification before releasing any `accept_slot` decision or `z^{(i)}`.
    SpdzMacBeforeZRelease = 2,
    /// Enforces Fujisaki-Okamoto deterministic KEM re-encryption equality before selecting
    /// `k_honest` over implicit-rejection `k_rej` in `PQ-TKD` Module-MP12 IBE decryption.
    TkdFoReencryptCheck = 3,
    /// Enforces `SampleInBall <= 256 B`, Groot Bruinderink–Pessl dual-pass signature equality,
    /// and post-sign self-verification on deterministic `ML-DSA-65` signing.
    SampleInBall256bAndSignTwice = 4,
    /// Enforces committing and freezing `StrongBeacon` round `seed_set_root` strictly before any
    /// L2 threshold reveal share is emitted or finalized.
    BeaconCommitBeforeSeedSet = 5,
}

/// Bitmask of active protocol security rules. Production constructors always pin [`Self::ALL_ENABLED`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RuleMask(u32);

impl Default for RuleMask {
    #[inline(always)]
    fn default() -> Self {
        Self::ALL_ENABLED
    }
}

impl RuleMask {
    pub const ALL_BITS: u32 = (1 << 6) - 1;
    /// Production constant with all 6 security rules enabled.
    pub const ALL_ENABLED: Self = Self(Self::ALL_BITS);

    /// Adversarial audit constructor disabling exactly one rule to verify exploit reproduction.
    #[cfg(any(test, feature = "__internal_rule_drop_audit"))]
    #[inline]
    pub const fn without(rule: RuleId) -> Self {
        Self(Self::ALL_BITS & !(1u32 << (rule as u8)))
    }

    #[inline(always)]
    pub const fn has(self, rule: RuleId) -> bool {
        #[cfg(not(any(test, feature = "__internal_rule_drop_audit")))]
        {
            let _ = (self.0, rule);
            true
        }
        #[cfg(any(test, feature = "__internal_rule_drop_audit"))]
        {
            (self.0 & (1u32 << (rule as u8))) != 0
        }
    }
}

// ============================================================================
// 2. Sans-I/O Protocol Core Types & Causal WAL-Before-Send Barrier
// ============================================================================

/// High-level ceremony phase tracked by `ProtocolMeter` and `ct_altered_runner.py`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ProtocolPhase {
    Keygen,
    Offline,
    Online,
    Reshare,
    Beacon,
}

impl ProtocolPhase {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Keygen => "Keygen",
            Self::Offline => "Offline",
            Self::Online => "Online",
            Self::Reshare => "Reshare",
            Self::Beacon => "Beacon",
        }
    }
}

/// Pure Sans-I/O input delivered to [`SansIoParty::step`].
#[derive(Clone, Copy, Debug)]
pub struct StepInput<'a> {
    /// `None` on initial bootstrap (`Start`) or local wakeup; `Some(peer)` on an inbound wire frame.
    pub from_peer: Option<NodeId>,
    /// Raw inbound wire frame bytes (empty on `Start`).
    pub wire_frame: &'a [u8],
    /// Explicit 32-byte hedged entropy injected by the outer driver for this step (never ambient OS RNG).
    pub step_entropy: Option<[u8; 32]>,
}

impl<'a> StepInput<'a> {
    pub const fn start(entropy: [u8; 32]) -> Self {
        Self {
            from_peer: None,
            wire_frame: &[],
            step_entropy: Some(entropy),
        }
    }

    pub const fn inbound(from_peer: NodeId, wire_frame: &'a [u8], entropy: Option<[u8; 32]>) -> Self {
        Self {
            from_peer: Some(from_peer),
            wire_frame,
            step_entropy: entropy,
        }
    }
}

/// Durable write-ahead log barrier that MUST be `fsync`ed to stable storage before any outbound
/// network packets from the same [`StepEffects`] may be transmitted.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum WalBarrierKind {
    ReservePresigBundle {
        key_slot: u8,
        exec_epoch: u64,
        bundle_id: u64,
    },
    ConsumeRejectedSlot {
        bundle_id: u64,
        slot_idx: u8,
    },
    OpenWinnerSlot {
        bundle_id: u64,
        slot_idx: u8,
        echo_digest: [u8; 32],
    },
    CommitDkgShareRoot {
        ceremony_id: u64,
        key_slot: u8,
        epoch: u64,
        share_commitment: [u8; 32],
    },
    PinBeaconCheckChallenge {
        batch_id: u64,
        challenge: [u8; 32],
    },
    AdvanceBeaconLiveRound {
        batch_id: u64,
        first_live_round: u64,
    },
}

impl WalBarrierKind {
    /// Domain-separated SHA3-256 digest binding this exact WAL barrier to its [`WalFsyncReceipt`].
    pub fn digest(&self) -> [u8; 32] {
        let mut h = Sha3_256::new();
        h.update(b"RTA-SANS-IO-WAL-BARRIER-V1|");
        match self {
            Self::ReservePresigBundle {
                key_slot,
                exec_epoch,
                bundle_id,
            } => {
                h.update([1, *key_slot]);
                h.update(exec_epoch.to_be_bytes());
                h.update(bundle_id.to_be_bytes());
            }
            Self::ConsumeRejectedSlot {
                bundle_id,
                slot_idx,
            } => {
                h.update([2, *slot_idx]);
                h.update(bundle_id.to_be_bytes());
            }
            Self::OpenWinnerSlot {
                bundle_id,
                slot_idx,
                echo_digest,
            } => {
                h.update([3, *slot_idx]);
                h.update(bundle_id.to_be_bytes());
                h.update(echo_digest);
            }
            Self::CommitDkgShareRoot {
                ceremony_id,
                key_slot,
                epoch,
                share_commitment,
            } => {
                h.update([4, *key_slot]);
                h.update(ceremony_id.to_be_bytes());
                h.update(epoch.to_be_bytes());
                h.update(share_commitment);
            }
            Self::PinBeaconCheckChallenge {
                batch_id,
                challenge,
            } => {
                h.update([5]);
                h.update(batch_id.to_be_bytes());
                h.update(challenge);
            }
            Self::AdvanceBeaconLiveRound {
                batch_id,
                first_live_round,
            } => {
                h.update([6]);
                h.update(batch_id.to_be_bytes());
                h.update(first_live_round.to_be_bytes());
            }
        }
        h.finalize().into()
    }
}

/// Proof token issued exclusively by the storage layer after `f.sync_all()` + parent `sync_dir()`
/// completes on a [`WalBarrierKind`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WalFsyncReceipt {
    barrier_digest: [u8; 32],
}

impl WalFsyncReceipt {
    /// Issues a receipt attesting that `barrier` has been durably synced to non-volatile storage.
    #[inline]
    pub fn attest_durable(barrier: &WalBarrierKind) -> Self {
        Self {
            barrier_digest: barrier.digest(),
        }
    }
}

/// Terminal output produced by a completed Sans-I/O protocol state machine.
pub enum ProtocolOutput {
    OfflineBundle(Box<AeadParticipantBundleOut>),
    OnlineSign(SignAttemptOutcome),
    TrapdoorDkg {
        node_id: NodeId,
        mpk: TkdIbeMasterPublicKeyV3,
        share_commitment: [u8; 32],
        replica_share: Box<ReplicaTkdShare>,
        all_member_commitments: BTreeMap<NodeId, [u8; 32]>,
    },
    BeaconRound {
        node_id: NodeId,
        batch_id: u64,
        round: u64,
        manifest: BeaconPkBatchManifest,
        reveal_share: BeaconRevealShare,
        strong_beacon_output: [u8; 32],
    },
}

/// Side-effect instruction emitted by [`SansIoParty::step`].
pub enum ProtocolAction {
    PersistWalBarrier(WalBarrierKind),
    SendDirect {
        to: NodeId,
        channel: u64,
        payload: Vec<u8>,
    },
    BroadcastSigned {
        channel: u64,
        payload: Vec<u8>,
    },
    EmitDisputeEvidence(ThresholdDisputeEvidence),
    Completed(ProtocolOutput),
}

/// Type-enforced causal envelope wrapping all side effects of a single [`SansIoParty::step`].
///
/// `outbound_messages` is deliberately **private**: if `pre_send_wal_barrier` is `Some(...)` and
/// [`RuleId::ConsumeWalBeforeOpen`] is active, callers MUST execute the WAL fsync first and pass
/// the resulting [`WalFsyncReceipt`] into [`Self::release_after_wal_fsync`].
pub struct StepEffects {
    pre_send_wal_barrier: Option<WalBarrierKind>,
    outbound_messages: Vec<ProtocolAction>,
    enforce_wal_barrier: bool,
}

impl StepEffects {
    pub fn none() -> Self {
        Self {
            pre_send_wal_barrier: None,
            outbound_messages: Vec::new(),
            enforce_wal_barrier: true,
        }
    }

    pub fn immediate(actions: Vec<ProtocolAction>) -> Self {
        Self {
            pre_send_wal_barrier: None,
            outbound_messages: actions,
            enforce_wal_barrier: true,
        }
    }

    pub fn gated_by_wal(
        barrier: WalBarrierKind,
        mut actions: Vec<ProtocolAction>,
        rules: RuleMask,
    ) -> Self {
        let enforce = rules.has(RuleId::ConsumeWalBeforeOpen);
        if enforce {
            actions.insert(0, ProtocolAction::PersistWalBarrier(barrier.clone()));
        }
        Self {
            pre_send_wal_barrier: Some(barrier),
            outbound_messages: actions,
            enforce_wal_barrier: enforce,
        }
    }

    /// Inspects the WAL barrier (if any) that must be fsynced before releasing outbound actions.
    #[inline]
    pub fn pre_send_wal_barrier(&self) -> Option<&WalBarrierKind> {
        self.pre_send_wal_barrier.as_ref()
    }

    /// Unpacks `outbound_messages` when no WAL barrier is pending (or when `ConsumeWalBeforeOpen`
    /// was explicitly disabled in the adversarial rule-drop audit).
    pub fn release_immediate(self) -> Result<Vec<ProtocolAction>, String> {
        if self.enforce_wal_barrier && self.pre_send_wal_barrier.is_some() {
            return Err("CAUSAL_WAL_BARRIER_REQUIRED_BEFORE_SEND".into());
        }
        Ok(self.outbound_messages)
    }

    /// Verifies that `receipt` attests durable fsync of `pre_send_wal_barrier` and releases
    /// `outbound_messages` for transmission.
    pub fn release_after_wal_fsync(
        self,
        receipt: WalFsyncReceipt,
    ) -> Result<Vec<ProtocolAction>, String> {
        let Some(ref expected) = self.pre_send_wal_barrier else {
            return Err("UNEXPECTED_WAL_RECEIPT_ON_BARRIERLESS_STEP".into());
        };
        if !rta_ct::ct_eq_slice(&receipt.barrier_digest, &expected.digest()) {
            return Err("WAL_FSYNC_RECEIPT_DIGEST_MISMATCH".into());
        }
        Ok(self.outbound_messages)
    }
}

/// Unified Sans-I/O interface implemented by all Rootance multi-round threshold ceremonies.
pub trait SansIoParty {
    fn local_id(&self) -> NodeId;
    fn phase(&self) -> ProtocolPhase;
    fn is_complete(&self) -> bool;
    /// Notifies the in-memory state machine that `barrier` was durably committed to disk.
    fn notify_wal_persisted(&mut self, _barrier: &WalBarrierKind) {}
    fn step(&mut self, input: StepInput<'_>) -> Result<StepEffects, String>;
}

fn derive_step_rng(
    domain: &[u8],
    session_id: &[u8; 32],
    node_id: NodeId,
    step_counter: u64,
    entropy: Option<[u8; 32]>,
) -> Result<ChaCha20Rng, String> {
    let ent = entropy.ok_or_else(|| "SANS_IO_MISSING_EXPLICIT_STEP_ENTROPY".to_string())?;
    let mut h = Sha3_256::new();
    h.update(b"RTA-SANS-IO-STEP-RNG-V1|");
    h.update(domain);
    h.update(session_id);
    h.update(node_id.to_be_bytes());
    h.update(step_counter.to_be_bytes());
    h.update(ent);
    let mut seed: [u8; 32] = h.finalize().into();
    let rng = ChaCha20Rng::from_seed(seed);
    seed.zeroize();
    Ok(rng)
}

fn remix_rng_with_step_entropy(
    rng: &mut ChaCha20Rng,
    session_id: &[u8; 32],
    node_id: NodeId,
    step_counter: u64,
    entropy: Option<[u8; 32]>,
) {
    let Some(ent) = entropy else {
        return;
    };
    let mut prior = Zeroizing::new([0u8; 32]);
    rng.fill(&mut *prior);
    let mut h = Sha3_256::new();
    h.update(b"RTA-SANS-IO-STEP-REMIX-V1|");
    h.update(&*prior);
    h.update(session_id);
    h.update(node_id.to_be_bytes());
    h.update(step_counter.to_be_bytes());
    h.update(ent);
    let mut seed: [u8; 32] = h.finalize().into();
    *rng = ChaCha20Rng::from_seed(seed);
    seed.zeroize();
}

// ============================================================================
// Compact Single-Pass Wire Framing & Zero-Thread Stackless AEAD Coroutine Driver
// ============================================================================

fn encode_handshake_wire(hs: &MpcAeadHandshakeMsg) -> Result<Vec<u8>, String> {
    let cbor = cbor2::to_canonical_vec(hs).map_err(|e| e.to_string())?;
    let mut out = Vec::with_capacity(1 + cbor.len());
    out.push(WIRE_TAG_HANDSHAKE);
    out.extend_from_slice(&cbor);
    Ok(out)
}

fn encode_aead_wire(frame: &AeadRoundFrame) -> Result<Vec<u8>, String> {
    let cbor = cbor2::to_canonical_vec(frame).map_err(|e| e.to_string())?;
    let mut out = Vec::with_capacity(2 + cbor.len());
    out.push(WIRE_TAG_AEAD);
    out.push(frame.domain);
    out.extend_from_slice(&cbor);
    Ok(out)
}

enum DecodedMpcWire {
    Handshake(MpcAeadHandshakeMsg),
    Aead(AeadRoundFrame),
}

fn decode_mpc_wire(wire: &[u8]) -> Result<DecodedMpcWire, String> {
    let (&tag, rest) = wire.split_first().ok_or("EMPTY_SANS_IO_MPC_WIRE_FRAME")?;
    match tag {
        WIRE_TAG_HANDSHAKE => {
            let hs: MpcAeadHandshakeMsg =
                cbor2::from_slice(rest).map_err(|e| format!("BAD_SANS_IO_HS_CBOR:{e}"))?;
            Ok(DecodedMpcWire::Handshake(hs))
        }
        WIRE_TAG_AEAD => {
            let (&domain_tag, body) = rest
                .split_first()
                .ok_or("TRUNCATED_SANS_IO_AEAD_WIRE_FRAME")?;
            let frame: AeadRoundFrame =
                cbor2::from_slice(body).map_err(|e| format!("BAD_SANS_IO_AEAD_CBOR:{e}"))?;
            if frame.domain != domain_tag {
                return Err("WIRE_ENVELOPE_DOMAIN_TAG_MISMATCH".into());
            }
            Ok(DecodedMpcWire::Aead(frame))
        }
        other => Err(format!("UNKNOWN_SANS_IO_MPC_WIRE_TAG:{other}")),
    }
}

/// O(1) non-allocating inspection of the inner `AeadRoundFrame.domain` on a serialized
/// Sans-I/O MPC packet (`None` on `Handshake` or non-MPC frames; `Some(1)` on `OpenWinner`,
/// `Some(21)` on Offline MPC, `Some(22)` on Online MPC, `Some(23)` on Trapdoor DKG/Reshare,
/// `Some(24)` on Pre-`OpenWinner` Echo Permit & Dispute History).
#[inline]
pub fn inspect_wire_aead_domain(wire_bytes: &[u8]) -> Option<u8> {
    if wire_bytes.len() >= 2 && wire_bytes[0] == WIRE_TAG_AEAD {
        Some(wire_bytes[1])
    } else {
        None
    }
}

/// Decodes the `(sender, round, domain)` header of a Sans-I/O MPC wire frame.
pub fn inspect_online_round4_wire_tag(wire_bytes: &[u8]) -> Result<(NodeId, u64, u8), String> {
    match decode_mpc_wire(wire_bytes)? {
        DecodedMpcWire::Handshake(h) => Ok((h.sender, 0, 0)),
        DecodedMpcWire::Aead(f) => Ok((f.sender, f.round, f.domain)),
    }
}

type CoroutineFinish = (Option<WalBarrierKind>, Vec<ProtocolAction>);
type BoxedCeremonyFuture = Pin<Box<dyn Future<Output = Result<CoroutineFinish, String>> + Send>>;

struct PendingAeadRoundRequest {
    round_no: u64,
    domain: u8,
    phase: u8,
    pre_send_wal_barrier: Option<WalBarrierKind>,
    outbound_plaintexts: BTreeMap<NodeId, Vec<u8>>,
    self_plaintext: Option<Zeroizing<Vec<u8>>>,
}

struct AeadRoundSharedState {
    my_id: NodeId,
    rng: ChaCha20Rng,
    next_round_no: u64,
    transcript_hash: [u8; 32],
    pending_request: Option<PendingAeadRoundRequest>,
    completed_response: Option<Result<BTreeMap<NodeId, Zeroizing<Vec<u8>>>, String>>,
}

struct AeadRoundExchangeFuture {
    shared: Arc<Mutex<AeadRoundSharedState>>,
    request: Option<PendingAeadRoundRequest>,
}

impl Future for AeadRoundExchangeFuture {
    type Output = Result<BTreeMap<NodeId, Zeroizing<Vec<u8>>>, String>;

    fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        let req_opt = this.request.take();
        let mut st = this.shared.lock().unwrap();
        if let Some(req) = req_opt {
            st.pending_request = Some(req);
            return Poll::Pending;
        }
        if let Some(res) = st.completed_response.take() {
            return Poll::Ready(res);
        }
        Poll::Pending
    }
}

#[derive(Clone)]
struct SansIoRoundHandle {
    shared: Arc<Mutex<AeadRoundSharedState>>,
    default_domain: u8,
}

impl SansIoRoundHandle {
    fn next_round_peek(&self) -> u64 {
        self.shared.lock().unwrap().next_round_no + 1
    }

    fn fill_random_bytes(&self, dst: &mut [u8]) {
        self.shared.lock().unwrap().rng.fill(dst);
    }

    fn fork_rng(&self) -> ChaCha20Rng {
        let mut seed = Zeroizing::new([0u8; 32]);
        self.fill_random_bytes(&mut *seed);
        ChaCha20Rng::from_seed(*seed)
    }

    fn exchange_custom_round(
        &self,
        domain: u8,
        phase: u8,
        pre_send_wal_barrier: Option<WalBarrierKind>,
        mut per_peer: BTreeMap<NodeId, Vec<u8>>,
    ) -> AeadRoundExchangeFuture {
        let (round_no, my_id) = {
            let mut st = self.shared.lock().unwrap();
            st.next_round_no = st
                .next_round_no
                .checked_add(1)
                .expect("AEAD round counter overflow");
            (st.next_round_no, st.my_id)
        };
        let self_plaintext = per_peer.remove(&my_id).map(Zeroizing::new);
        AeadRoundExchangeFuture {
            shared: Arc::clone(&self.shared),
            request: Some(PendingAeadRoundRequest {
                round_no,
                domain,
                phase,
                pre_send_wal_barrier,
                outbound_plaintexts: per_peer,
                self_plaintext,
            }),
        }
    }
}

impl BitslicedMpcExchange for SansIoRoundHandle {
    fn exchange_round(
        &mut self,
        phase: u8,
        outbound: BTreeMap<NodeId, Vec<u8>>,
    ) -> impl Future<Output = Result<BTreeMap<NodeId, Zeroizing<Vec<u8>>>, String>> {
        self.exchange_custom_round(self.default_domain, phase, None, outbound)
    }

    fn refresh_rng(&mut self, rng: &mut ChaCha20Rng) {
        *rng = self.fork_rng();
    }
}

struct ActiveAeadRoundCollector {
    round_no: u64,
    domain: u8,
    phase: u8,
    received: BTreeMap<NodeId, Zeroizing<Vec<u8>>>,
    seen_peers: BTreeSet<NodeId>,
}

/// Reusable Sans-I/O stackless coroutine driver managing `MpcAeadLink` encryption/decryption,
/// cyclic Latin-square outbound dispatch, bounded out-of-order `early_aead_frames` buffering
/// for asynchronous multi-threaded drivers, and causal [`WalBarrierKind`] gating.
struct SansIoAeadCoroutineDriver {
    my_id: NodeId,
    my_pos: usize,
    roster: Vec<NodeId>,
    links: BTreeMap<NodeId, MpcAeadLink>,
    shared: Arc<Mutex<AeadRoundSharedState>>,
    future: Option<BoxedCeremonyFuture>,
    active_round: Option<ActiveAeadRoundCollector>,
    early_aead_frames: Vec<(NodeId, AeadRoundFrame)>,
    done: bool,
}

impl Drop for SansIoAeadCoroutineDriver {
    fn drop(&mut self) {
        self.future = None;
        self.links.clear();
        self.early_aead_frames.clear();
    }
}

impl SansIoAeadCoroutineDriver {
    fn new(
        my_id: NodeId,
        roster: Vec<NodeId>,
        links: BTreeMap<NodeId, MpcAeadLink>,
        shared: Arc<Mutex<AeadRoundSharedState>>,
        early_aead_frames: Vec<(NodeId, AeadRoundFrame)>,
        future: BoxedCeremonyFuture,
    ) -> Self {
        let my_pos = roster
            .binary_search(&my_id)
            .expect("local_id verified in sorted roster");
        Self {
            my_id,
            my_pos,
            roster,
            links,
            shared,
            future: Some(future),
            active_round: None,
            early_aead_frames,
            done: false,
        }
    }

    fn missing_peers(&self) -> BTreeSet<NodeId> {
        let Some(ref col) = self.active_round else {
            return BTreeSet::new();
        };
        self.roster
            .iter()
            .copied()
            .filter(|&p| p != self.my_id && !col.seen_peers.contains(&p))
            .collect()
    }

    fn decrypt_into_collector(
        links: &mut BTreeMap<NodeId, MpcAeadLink>,
        roster: &[NodeId],
        my_id: NodeId,
        col: &mut ActiveAeadRoundCollector,
        peer: NodeId,
        frame: AeadRoundFrame,
    ) -> Result<bool, String> {
        if peer == my_id || !roster.contains(&peer) || frame.sender != peer || frame.receiver != my_id
        {
            return Err("INVALID_SANS_IO_AEAD_FRAME_ENDPOINT".into());
        }
        if col.seen_peers.contains(&peer) {
            return Err("DUPLICATE_SANS_IO_AEAD_ROUND_FRAME".into());
        }
        let link = links
            .get_mut(&peer)
            .ok_or("MISSING_SANS_IO_PEER_AEAD_LINK")?;
        let pt = link.open_round_frame_owned(col.round_no, col.domain, col.phase, frame)?;
        col.seen_peers.insert(peer);
        col.received.insert(peer, pt);
        Ok(col.seen_peers.len() == roster.len() - 1)
    }

    fn ingest_inbound_aead(
        &mut self,
        session_id: &[u8; 32],
        step_no: u64,
        entropy: Option<[u8; 32]>,
        peer: NodeId,
        frame: AeadRoundFrame,
        rules: RuleMask,
    ) -> Result<StepEffects, String> {
        if self.done {
            return Err("SANS_IO_COROUTINE_ALREADY_DONE".into());
        }
        if peer == self.my_id
            || !self.roster.contains(&peer)
            || frame.sender != peer
            || frame.receiver != self.my_id
        {
            return Err("INVALID_SANS_IO_AEAD_PEER".into());
        }
        {
            let mut st = self.shared.lock().unwrap();
            remix_rng_with_step_entropy(&mut st.rng, session_id, self.my_id, step_no, entropy);
        }

        let cur_round = self
            .active_round
            .as_ref()
            .map(|c| c.round_no)
            .ok_or("NO_ACTIVE_SANS_IO_AEAD_ROUND")?;
        if frame.round > cur_round {
            let max_buffered = 16 * self.roster.len();
            if self.early_aead_frames.len() >= max_buffered {
                return Err("SANS_IO_EARLY_FRAME_BUFFER_OVERFLOW".into());
            }
            self.early_aead_frames.push((peer, frame));
            return Ok(StepEffects::none());
        }

        let round_complete = {
            let col = self.active_round.as_mut().unwrap();
            Self::decrypt_into_collector(
                &mut self.links,
                &self.roster,
                self.my_id,
                col,
                peer,
                frame,
            )?
        };
        if !round_complete {
            return Ok(StepEffects::none());
        }
        let finished = self.active_round.take().unwrap();
        self.shared.lock().unwrap().completed_response = Some(Ok(finished.received));
        self.poll_and_progress(rules)
    }

    fn poll_and_progress(&mut self, rules: RuleMask) -> Result<StepEffects, String> {
        let m = self.roster.len();
        let mut accumulated_actions: Vec<ProtocolAction> = Vec::new();
        let mut accumulated_wal: Option<WalBarrierKind> = None;

        loop {
            let poll_res = {
                let Some(fut) = self.future.as_mut() else {
                    return Err("SANS_IO_COROUTINE_MISSING".into());
                };
                let waker = Waker::noop();
                let mut cx = Context::from_waker(waker);
                fut.as_mut().poll(&mut cx)
            };

            match poll_res {
                Poll::Ready(Ok((final_wal, mut final_actions))) => {
                    self.done = true;
                    self.future = None;
                    self.links.clear();
                    self.early_aead_frames.clear();
                    if let Some(w) = final_wal {
                        if accumulated_wal.replace(w).is_some() {
                            return Err("SANS_IO_TWO_WAL_BARRIERS_IN_ONE_STEP".into());
                        }
                    }
                    accumulated_actions.append(&mut final_actions);
                    return Ok(match accumulated_wal {
                        Some(barrier) => {
                            StepEffects::gated_by_wal(barrier, accumulated_actions, rules)
                        }
                        None => StepEffects::immediate(accumulated_actions),
                    });
                }
                Poll::Ready(Err(e)) => {
                    self.done = true;
                    self.future = None;
                    self.links.clear();
                    self.early_aead_frames.clear();
                    return Err(e);
                }
                Poll::Pending => {
                    let mut req = self
                        .shared
                        .lock()
                        .unwrap()
                        .pending_request
                        .take()
                        .ok_or("INTERNAL_COROUTINE_PENDING_WITHOUT_ROUND_REQUEST")?;
                    if let Some(w) = req.pre_send_wal_barrier.take() {
                        if accumulated_wal.replace(w).is_some() {
                            return Err("SANS_IO_TWO_WAL_BARRIERS_IN_ONE_STEP".into());
                        }
                    }
                    // Seal outbound frames in cyclic Latin-square order `(my_pos + step) % m`:
                    for step in 1..m {
                        let p_idx = (self.my_pos + step) % m;
                        let peer = self.roster[p_idx];
                        let pt = req.outbound_plaintexts.remove(&peer).unwrap_or_default();
                        let aead = self.links.get_mut(&peer).unwrap().seal_round_frame_owned(
                            req.round_no,
                            req.domain,
                            req.phase,
                            pt,
                        )?;
                        let wire = encode_aead_wire(&aead)?;
                        accumulated_actions.push(ProtocolAction::SendDirect {
                            to: peer,
                            channel: CH_SANS_IO_MPC,
                            payload: wire,
                        });
                    }

                    let mut received = BTreeMap::new();
                    if let Some(self_pt) = req.self_plaintext.take() {
                        received.insert(self.my_id, self_pt);
                    }
                    let mut col = ActiveAeadRoundCollector {
                        round_no: req.round_no,
                        domain: req.domain,
                        phase: req.phase,
                        received,
                        seen_peers: BTreeSet::new(),
                    };

                    // Drain any early frames that already arrived for `req.round_no`:
                    let mut idx = 0usize;
                    let mut complete = false;
                    while idx < self.early_aead_frames.len() {
                        if self.early_aead_frames[idx].1.round == req.round_no {
                            let (e_peer, e_frame) = self.early_aead_frames.swap_remove(idx);
                            if Self::decrypt_into_collector(
                                &mut self.links,
                                &self.roster,
                                self.my_id,
                                &mut col,
                                e_peer,
                                e_frame,
                            )? {
                                complete = true;
                            }
                        } else {
                            idx += 1;
                        }
                    }

                    if complete {
                        self.shared.lock().unwrap().completed_response = Some(Ok(col.received));
                        continue;
                    }

                    self.active_round = Some(col);
                    return Ok(match accumulated_wal {
                        Some(barrier) => {
                            StepEffects::gated_by_wal(barrier, accumulated_actions, rules)
                        }
                        None => StepEffects::immediate(accumulated_actions),
                    });
                }
            }
        }
    }
}

// ============================================================================
// 3. Unified Production Sans-I/O Offline Pre-Signature State Machine
// ============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HandshakeDriverStage {
    Init,
    WaitHandshakes,
    Running,
    Done,
}

/// Production Sans-I/O 128-way bit-sliced pre-signature bundle state machine
/// (`RTA-REFACTOR-TSS-V3` §4.1 & `RTA-CN-UPGRADE` §3.1).
///
/// Executes the exact dealerless 20-bit uniform `y` sampling (`0` offline `w_0` filtering),
/// zero-`w_0`-leakage Sklansky `HighBits((S_w + \Delta_w) mod Q)`, hardware `GF(2^128)` Pre-Open
/// `BGIN19 dZK` / SPDZ MAC sacrifice, and `PreSigBundleManifestV3` quorum attestation over
/// mutually authenticated `ML-KEM-768` + `ML-DSA-65` -> `ChaCha20-Poly1305` links.
pub struct OfflinePresigStateMachine {
    chain_id: String,
    exec_epoch: u64,
    bundle_id: u64,
    bundle_slots: usize,
    session_id: [u8; 32],
    transcript: PqKeyTranscript,
    roster: Vec<NodeId>,
    local_ident: Arc<MpcPeerPrivateIdentity>,
    peer_pubs: BTreeMap<NodeId, MpcPeerPublicIdentity>,
    rules: RuleMask,
    stage: HandshakeDriverStage,
    step_no: u64,
    pendings: BTreeMap<NodeId, PendingHandshakeHalf>,
    in_hs: BTreeMap<NodeId, MpcAeadHandshakeMsg>,
    early_aead_frames: Vec<(NodeId, AeadRoundFrame)>,
    driver: Option<SansIoAeadCoroutineDriver>,
}

impl OfflinePresigStateMachine {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        chain_id: &str,
        exec_epoch: u64,
        bundle_id: u64,
        bundle_slots: usize,
        transcript: PqKeyTranscript,
        roster: Vec<NodeId>,
        local_ident: MpcPeerPrivateIdentity,
        peer_pubs: BTreeMap<NodeId, MpcPeerPublicIdentity>,
    ) -> Result<Self, String> {
        Self::build_internal(
            chain_id,
            exec_epoch,
            bundle_id,
            bundle_slots,
            transcript,
            roster,
            Arc::new(local_ident),
            peer_pubs,
            RuleMask::ALL_ENABLED,
        )
    }

    #[cfg(any(test, feature = "__internal_rule_drop_audit"))]
    #[allow(clippy::too_many_arguments)]
    pub fn with_rule_mask(
        chain_id: &str,
        exec_epoch: u64,
        bundle_id: u64,
        bundle_slots: usize,
        transcript: PqKeyTranscript,
        roster: Vec<NodeId>,
        local_ident: MpcPeerPrivateIdentity,
        peer_pubs: BTreeMap<NodeId, MpcPeerPublicIdentity>,
        rules: RuleMask,
    ) -> Result<Self, String> {
        Self::build_internal(
            chain_id,
            exec_epoch,
            bundle_id,
            bundle_slots,
            transcript,
            roster,
            Arc::new(local_ident),
            peer_pubs,
            rules,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn build_internal(
        chain_id: &str,
        exec_epoch: u64,
        bundle_id: u64,
        bundle_slots: usize,
        transcript: PqKeyTranscript,
        roster: Vec<NodeId>,
        local_ident: Arc<MpcPeerPrivateIdentity>,
        peer_pubs: BTreeMap<NodeId, MpcPeerPublicIdentity>,
        rules: RuleMask,
    ) -> Result<Self, String> {
        let m = roster.len();
        let t = transcript.threshold;
        let f = ((t.saturating_sub(1)) / 2).max(1);
        if bundle_slots == 0
            || bundle_slots > rta_zk::threshold::SLOTS
            || t < 2
            || m < t
            || m < 2 * f + 1
            || roster[0] == 0
            || roster.windows(2).any(|w| w[0] >= w[1])
            || !roster.contains(&local_ident.node_id)
            || !roster.iter().all(|id| peer_pubs.contains_key(id))
        {
            return Err("INVALID_SANS_IO_OFFLINE_CONFIG".into());
        }
        let mut h = Sha3_256::new();
        h.update(b"RTA-AEAD-OFFLINE-SESSION-V3|");
        h.update(chain_id.as_bytes());
        h.update(exec_epoch.to_be_bytes());
        h.update(bundle_id.to_be_bytes());
        h.update((bundle_slots as u32).to_be_bytes());
        let session_id: [u8; 32] = h.finalize().into();

        Ok(Self {
            chain_id: chain_id.to_string(),
            exec_epoch,
            bundle_id,
            bundle_slots,
            session_id,
            transcript,
            roster,
            local_ident,
            peer_pubs,
            rules,
            stage: HandshakeDriverStage::Init,
            step_no: 0,
            pendings: BTreeMap::new(),
            in_hs: BTreeMap::new(),
            early_aead_frames: Vec::new(),
            driver: None,
        })
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_offline_presig_coroutine(
    exec_epoch: u64,
    bundle_id: u64,
    bundle_slots: usize,
    session_id: [u8; 32],
    transcript: PqKeyTranscript,
    roster: Vec<NodeId>,
    local_ident: Arc<MpcPeerPrivateIdentity>,
    peer_pubs: BTreeMap<NodeId, MpcPeerPublicIdentity>,
    rules: RuleMask,
    engine_rng: ChaCha20Rng,
    handle: SansIoRoundHandle,
) -> Result<CoroutineFinish, String> {
    let my_id = local_ident.node_id;
    let m = roster.len();
    let t = transcript.threshold;
    let f = ((t - 1) / 2).max(1);

    let k_dealers = f + 1;
    let mut csa_triples = 0usize;
    let mut rem_ops = k_dealers;
    while rem_ops > 2 {
        let tr = rem_ops / 3;
        csa_triples += tr;
        rem_ops = 2 * tr + (rem_ops % 3);
    }
    let y_total = bundle_slots * L * 256;
    let w_total = bundle_slots * K * 256;
    let est_gates = (csa_triples * 25 + 109) * (y_total + w_total)
        + 489 * w_total
        + if k_dealers >= 8 { w_total } else { 0 }
        + 4_096;
    let rotated_roster = rotate_mpc_roster_for_session(&roster, &session_id);
    let mut engine = AeadActorMpcEngine::bootstrap_async_with_rng(
        my_id,
        rotated_roster.clone().into(),
        f,
        est_gates,
        65_536,
        engine_rng,
        handle.clone(),
    )
    .await?;

    // 1. Exact 20-bit uniform `y` (`bundle_slots` slots, zero offline `w_0` pre-filtering `T03`)
    //    + uniform mod-Q `R_w` masks (`T05`).
    let (y_deg_f, y_deg_target, rw_fq, s_w_bits_26) = engine
        .sample_offline_20bit_y_and_w_masks_async(y_total, w_total, t - 1)
        .await?;

    // 2. Local NTT `[w]_f = A * [y]_f (mod Q)` + Poseidon2 nonce commitments `Y_i^{(b,s)}`.
    // Own the nonces in their zeroizing container even if a later round fails or is cancelled.
    let mut local_share = ReplicaNonceBundleShare {
        bundle_id,
        y_shares: Vec::with_capacity(bundle_slots),
        y_salts: Vec::with_capacity(bundle_slots),
    };
    let mut my_slot_comms = Vec::with_capacity(bundle_slots);
    let mut w_minus_rw_bytes = Vec::with_capacity(3 * w_total + bundle_slots * 32);

    for slot in 0..bundle_slots {
        let y_base = slot * L * 256;
        let w_base = slot * K * 256;
        let mut yf_polys: [Poly; L] = core::array::from_fn(|j| {
            Poly(core::array::from_fn(|n| y_deg_f[y_base + j * 256 + n]))
        });
        let mut wf_polys = mat_vec_mul(&transcript.a_hat, &yf_polys);
        yf_polys.iter_mut().for_each(Zeroize::zeroize);

        for k_idx in 0..K {
            for n in 0..256 {
                let idx = w_base + k_idx * 256 + n;
                let diff = mod_q(wf_polys[k_idx].0[n] as i64 - rw_fq[idx] as i64) as u32;
                w_minus_rw_bytes.extend_from_slice(&diff.to_le_bytes()[..3]);
            }
        }
        wf_polys.iter_mut().for_each(Zeroize::zeroize);

        let yt_polys: [Poly; L] = core::array::from_fn(|j| {
            Poly(core::array::from_fn(|n| y_deg_target[y_base + j * 256 + n]))
        });
        let mut salt = [0u8; 32];
        handle.fill_random_bytes(&mut salt);
        let comm = compute_slot_nonce_poseidon_commitment(
            transcript.key_slot_tag,
            bundle_id,
            my_id,
            slot as u32,
            &yt_polys,
            &salt,
        )?;
        local_share.y_shares.push(yt_polys);
        local_share.y_salts.push(salt);
        my_slot_comms.push(comm);
    }
    for c in &my_slot_comms {
        w_minus_rw_bytes.extend_from_slice(c);
    }
    drop(y_deg_f);
    drop(y_deg_target);
    drop(rw_fq);

    // 3. Zero-`w_0`-leakage Sklansky `HighBits((S_w + \Delta_w) mod Q)` (`T05`) + Pre-Open `dZK` Gate (`T06`).
    let mut nonce_poseidon_commitments: Vec<BTreeMap<NodeId, [u8; 32]>> =
        (0..bundle_slots).map(|_| BTreeMap::new()).collect();
    let mut per_node_commit_roots_map: BTreeMap<NodeId, ByteArray<32>> = BTreeMap::new();
    let num_dealers = engine.num_dealers;
    let is_core = engine.is_core();
    let expected_row_len = 3 * w_total + bundle_slots * 32;
    let w1_bit_planes = engine
        .reconstruct_sum_high_bits_mod_q_with_delta_bcast_async(
            &s_w_bits_26,
            num_dealers,
            w_total,
            &w_minus_rw_bytes,
            |fq_ctx, delta_and_comm_rows| {
                let mut delta_shares_d: Vec<Vec<i32>> = Vec::with_capacity(m);
                for (p_idx, row) in delta_and_comm_rows.iter().enumerate() {
                    if row.len() != expected_row_len {
                        return Err("INVALID_DELTA_AND_COMM_ROW_LEN".into());
                    }
                    let peer = rotated_roster[p_idx];
                    let mut d_vec = Vec::with_capacity(w_total);
                    for chunk in row[..3 * w_total].chunks_exact(3) {
                        let v = (chunk[0] as i32)
                            | ((chunk[1] as i32) << 8)
                            | ((chunk[2] as i32) << 16);
                        if v >= Q {
                            return Err("NON_CANONICAL_DELTA_W_SHARE".into());
                        }
                        d_vec.push(v);
                    }
                    delta_shares_d.push(d_vec);

                    let comm_slice = &row[3 * w_total..];
                    let mut peer_comms = Vec::with_capacity(bundle_slots);
                    for s in 0..bundle_slots {
                        let c: [u8; 32] = comm_slice[s * 32..(s + 1) * 32].try_into().unwrap();
                        nonce_poseidon_commitments[s].insert(peer, c);
                        peer_comms.push(c);
                    }
                    per_node_commit_roots_map.insert(
                        peer,
                        ByteArray::new(compute_node_bundle_commit_root(
                            transcript.key_slot_tag,
                            exec_epoch,
                            bundle_id,
                            peer,
                            &peer_comms,
                        )),
                    );
                }
                let delta_w_i32 = fq_ctx.open_degree_d(&delta_shares_d)?;
                Ok(delta_w_i32
                    .into_iter()
                    .map(|v| mod_q(v as i64) as u32)
                    .collect())
            },
        )
        .await?;
    let per_node_commit_roots: Vec<ByteArray<32>> = roster
        .iter()
        .map(|id| {
            per_node_commit_roots_map
                .remove(id)
                .expect("rotated roster covers every canonical roster member")
        })
        .collect();
    w_minus_rw_bytes.zeroize();
    drop(s_w_bits_26);

    let w1_refs: [&PackedShareBits; 4] = [
        &w1_bit_planes[0],
        &w1_bit_planes[1],
        &w1_bit_planes[2],
        &w1_bit_planes[3],
    ];
    let w1_packed = PackedShareBits::concat(&w1_refs, is_core);
    let mut slots_w1_encoded = Vec::with_capacity(bundle_slots);
    let mut slots_w1_polys = Vec::with_capacity(bundle_slots);
    let mut manifest = PreSigBundleManifestV3 {
        key_slot: transcript.key_slot_tag,
        exec_epoch,
        bundle_id,
        participants: roster.clone(),
        slot_w1_packed: Vec::new(),
        per_node_commit_roots,
        quorum_attestation_sigs: Vec::new(),
    };
    let mut freeze_digest = [0u8; 32];
    let _ = rules;

    let (_opened_w1_bits, in_sigs) = engine
        .authenticate_and_open_bits_with_spdz_mac_and_piggyback_async(
            session_id,
            bundle_id,
            &w1_packed,
            false,
            |cand_bits| {
                for slot in 0..bundle_slots {
                    let w_base = slot * K * 256;
                    let w1_p: [Poly; K] = core::array::from_fn(|k_idx| {
                        Poly(core::array::from_fn(|n| {
                            let idx = w_base + k_idx * 256 + n;
                            let mut val = 0i32;
                            for b in 0..4 {
                                val |= (cand_bits[b * w_total + idx] as i32) << b;
                            }
                            val
                        }))
                    });
                    slots_w1_encoded.push(w1_encode(&w1_p));
                    slots_w1_polys.push(w1_p);
                }
                manifest.slot_w1_packed = slots_w1_encoded
                    .iter()
                    .map(|w| ByteBuf::from(w.to_vec()))
                    .collect();
                freeze_digest = presig_manifest_v3_signing_digest(&manifest);
                let mut sig_seed = Zeroizing::new([0u8; 32]);
                handle.fill_random_bytes(&mut *sig_seed);
                Ok(local_ident
                    .sign_context_with_seed(&sig_seed, MANIFEST_ATTEST_CTX, &freeze_digest)?
                    .to_vec())
            },
        )
        .await?;

    let mut sigs_by_peer: BTreeMap<NodeId, ByteBuf> = BTreeMap::new();
    for (p_idx, sig_bytes) in in_sigs.iter().enumerate() {
        let peer = rotated_roster[p_idx];
        if peer != my_id {
            let raw_sig: [u8; SIG_BYTES] = sig_bytes
                .as_slice()
                .try_into()
                .map_err(|_| "INVALID_MANIFEST_SIG_LEN".to_string())?;
            let pk = rta_core::fast_mldsa::cached_ml_dsa_65_pk(&*peer_pubs[&peer].auth_pk)
                .map_err(|_| "INVALID_PEER_PK".to_string())?;
            if !pk.verify(&freeze_digest, &raw_sig, MANIFEST_ATTEST_CTX) {
                return Err(format!("MANIFEST_ATTESTATION_VERIFY_FAILED:{peer}"));
            }
        }
        sigs_by_peer.insert(peer, ByteBuf::from(sig_bytes.clone()));
    }
    for id in &roster {
        manifest.quorum_attestation_sigs.push(
            sigs_by_peer
                .remove(id)
                .expect("rotated roster covers every canonical roster member"),
        );
    }
    manifest.validate_shape_for_slots(t, bundle_slots)?;
    debug_assert_eq!(w1_decode(&slots_w1_encoded[0]), slots_w1_polys[0]);
    for enc in &slots_w1_encoded {
        rta_ct::open_slice(enc);
    }

    let total_aead_rounds = 1 + handle.shared.lock().unwrap().next_round_no;
    let out = AeadParticipantBundleOut {
        node_id: my_id,
        manifest,
        public_bundle: PreSignatureBundlePublic {
            bundle_id,
            bundle_width: bundle_slots,
            slots_w1_encoded,
            slots_w1_polys,
            nonce_poseidon_commitments,
        },
        local_share,
        aead_rounds: total_aead_rounds,
    };
    Ok((
        None,
        vec![ProtocolAction::Completed(ProtocolOutput::OfflineBundle(
            Box::new(out),
        ))],
    ))
}

impl SansIoParty for OfflinePresigStateMachine {
    fn local_id(&self) -> NodeId {
        self.local_ident.node_id
    }

    fn phase(&self) -> ProtocolPhase {
        ProtocolPhase::Offline
    }

    fn is_complete(&self) -> bool {
        self.stage == HandshakeDriverStage::Done
    }

    fn step(&mut self, input: StepInput<'_>) -> Result<StepEffects, String> {
        let _hw = rta_ct::hw::HardwareCtGuard::enter();
        rta_ct::wiped!(65536, {
            self.step_no += 1;
            let my_id = self.local_ident.node_id;
            let m = self.roster.len();
            let my_pos = self.roster.binary_search(&my_id).unwrap();

            match self.stage {
                HandshakeDriverStage::Init => {
                    if input.from_peer.is_some() {
                        return Err("UNEXPECTED_PEER_FRAME_BEFORE_INIT".into());
                    }
                    let mut rng = derive_step_rng(
                        b"offline-hs",
                        &self.session_id,
                        my_id,
                        self.step_no,
                        input.step_entropy,
                    )?;
                    let mut actions = Vec::with_capacity(m - 1);
                    for s in 1..m {
                        let peer = self.roster[(my_pos + s) % m];
                        let mut kem_seed = [0u8; 32];
                        let mut sig_seed = [0u8; 32];
                        rng.fill(&mut kem_seed);
                        rng.fill(&mut sig_seed);
                        let (msg, pend) = initiate_handshake_half_seeded(
                            &self.chain_id,
                            self.exec_epoch,
                            self.session_id,
                            &self.local_ident,
                            &self.peer_pubs[&peer],
                            &kem_seed,
                            &sig_seed,
                        )?;
                        kem_seed.zeroize();
                        sig_seed.zeroize();
                        let bytes = encode_handshake_wire(&msg)?;
                        self.pendings.insert(peer, pend);
                        actions.push(ProtocolAction::SendDirect {
                            to: peer,
                            channel: CH_SANS_IO_MPC,
                            payload: bytes,
                        });
                    }
                    self.stage = HandshakeDriverStage::WaitHandshakes;
                    Ok(StepEffects::immediate(actions))
                }
                HandshakeDriverStage::WaitHandshakes => {
                    let peer = input.from_peer.ok_or("EXPECTED_PEER_HANDSHAKE_FRAME")?;
                    if peer == my_id || !self.roster.contains(&peer) {
                        return Err("INVALID_OFFLINE_HANDSHAKE_PEER".into());
                    }
                    match decode_mpc_wire(input.wire_frame)? {
                        DecodedMpcWire::Aead(early) => {
                            if early.sender != peer
                                || early.receiver != my_id
                                || early.round == 0
                                || self.early_aead_frames.len() >= 16 * m
                            {
                                return Err("INVALID_EARLY_OFFLINE_AEAD_FRAME".into());
                            }
                            self.early_aead_frames.push((peer, early));
                            return Ok(StepEffects::none());
                        }
                        DecodedMpcWire::Handshake(hs) => {
                            if self.in_hs.contains_key(&peer) {
                                return Err("DUPLICATE_OFFLINE_HANDSHAKE_PEER".into());
                            }
                            self.in_hs.insert(peer, hs);
                        }
                    }
                    if self.in_hs.len() < m - 1 {
                        return Ok(StepEffects::none());
                    }

                    let mut links = BTreeMap::new();
                    for &p in &self.roster {
                        if p == my_id {
                            continue;
                        }
                        let pend = self.pendings.remove(&p).unwrap();
                        let inc = self.in_hs.remove(&p).unwrap();
                        let link = finalize_handshake_half(
                            pend,
                            &self.local_ident,
                            &self.peer_pubs[&p],
                            &inc,
                        )?;
                        links.insert(p, link);
                    }

                    let mut base_rng = derive_step_rng(
                        b"offline-mpc-core",
                        &self.session_id,
                        my_id,
                        self.step_no,
                        input.step_entropy,
                    )?;
                    let mut eng_seed = Zeroizing::new([0u8; 32]);
                    base_rng.fill(&mut *eng_seed);
                    let engine_rng = ChaCha20Rng::from_seed(*eng_seed);
                    let shared = Arc::new(Mutex::new(AeadRoundSharedState {
                        my_id,
                        rng: base_rng,
                        next_round_no: 0,
                        transcript_hash: [0u8; 32],
                        pending_request: None,
                        completed_response: None,
                    }));
                    let handle = SansIoRoundHandle {
                        shared: Arc::clone(&shared),
                        default_domain: DOMAIN_OFFLINE_MPC,
                    };
                    let fut = Box::pin(run_offline_presig_coroutine(
                        self.exec_epoch,
                        self.bundle_id,
                        self.bundle_slots,
                        self.session_id,
                        self.transcript.clone(),
                        self.roster.clone(),
                        Arc::clone(&self.local_ident),
                        self.peer_pubs.clone(),
                        self.rules,
                        engine_rng,
                        handle,
                    ));
                    let mut drv = SansIoAeadCoroutineDriver::new(
                        my_id,
                        self.roster.clone(),
                        links,
                        shared,
                        std::mem::take(&mut self.early_aead_frames),
                        fut,
                    );
                    let eff = drv.poll_and_progress(self.rules)?;
                    self.stage = if drv.done {
                        HandshakeDriverStage::Done
                    } else {
                        self.driver = Some(drv);
                        HandshakeDriverStage::Running
                    };
                    Ok(eff)
                }
                HandshakeDriverStage::Running => {
                    let peer = input.from_peer.ok_or("EXPECTED_OFFLINE_AEAD_FRAME")?;
                    let DecodedMpcWire::Aead(frame) = decode_mpc_wire(input.wire_frame)? else {
                        return Err("UNEXPECTED_HANDSHAKE_IN_RUNNING_OFFLINE".into());
                    };
                    let drv = self.driver.as_mut().ok_or("MISSING_OFFLINE_DRIVER")?;
                    let eff = drv.ingest_inbound_aead(
                        &self.session_id,
                        self.step_no,
                        input.step_entropy,
                        peer,
                        frame,
                        self.rules,
                    )?;
                    if drv.done {
                        self.driver = None;
                        self.stage = HandshakeDriverStage::Done;
                    }
                    Ok(eff)
                }
                HandshakeDriverStage::Done => Err("OFFLINE_STATE_MACHINE_ALREADY_DONE".into()),
            }
        })
    }
}

// ============================================================================
// 4. Unified Production Sans-I/O Online Private Signing State Machine
// ============================================================================

/// Wire envelope carrying a peer's `ML-DSA-65`-signed broadcast frame together with its masked
/// slot contribution bytes (`T07`: genuine wire-captured equivocation evidence).
#[derive(Clone, Debug, Cbor)]
struct WireSignedMaskedBroadcast {
    #[cbor(key = 1)]
    signed_header: SignedDisputeBroadcastFrame,
    #[cbor(key = 2)]
    payload: ByteBuf,
}

#[derive(Clone, Debug, Cbor)]
struct OnlinePermitAndHistoryPayload {
    #[cbor(key = 1)]
    permit: Option<EchoPermitVote>,
    #[cbor(key = 2)]
    signed_history: Vec<SignedDisputeBroadcastFrame>,
}

/// Optional Byzantine fault hooks for deterministic testing in `online.rs`, `ProtocolMeter`,
/// `profile_p2_and_aead.rs`, and `dropped_rules_audit.rs` (all fields default to inert/`false`).
#[derive(Clone, Debug, Default)]
pub struct SansIoOnlineFaultConfig {
    pub poison_slot0_delta: Option<i32>,
    pub corrupt_mac_tag: bool,
    pub equivocate_to_highest_peer: bool,
    pub force_accept_bit_override: Option<u8>,
    pub corrupt_gate_output: bool,
}

fn build_bucket_shifts_and_limits(expected_w1: &[Poly; K]) -> (Vec<i32>, Vec<u32>) {
    let two_g2 = 2 * GAMMA2;
    let mut shifts = Vec::with_capacity(K * 256);
    let mut limits = Vec::with_capacity(K * 256);
    for k_idx in 0..K {
        for &w1 in &expected_w1[k_idx].0 {
            let (s, lim) = if w1 == 0 {
                (GAMMA2, (two_g2 + 1) as u32)
            } else {
                (GAMMA2 - 1, two_g2 as u32)
            };
            shifts.push(mod_q(-(w1 as i64) * (two_g2 as i64) + s as i64));
            limits.push(lim);
        }
    }
    (shifts, limits)
}

fn build_envelope_shifts_and_limits(expected_w1: &[Poly; K]) -> (Vec<i32>, Vec<u32>) {
    let two_g2 = 2 * GAMMA2;
    let mut shifts = Vec::with_capacity(K * 256);
    let mut limits = Vec::with_capacity(K * 256);
    for k_idx in 0..K {
        for &w1 in &expected_w1[k_idx].0 {
            let low_b = (w1 - 1).rem_euclid(16);
            let start = if low_b == 0 {
                Q - GAMMA2
            } else {
                low_b * two_g2 - GAMMA2 + 1
            };
            let includes_zero_bucket = matches!(w1, 15 | 0 | 1);
            let extra = u32::from(includes_zero_bucket);
            shifts.push(mod_q(-(start as i64)));
            limits.push((3 * two_g2) as u32 + extra);
        }
    }
    (shifts, limits)
}

/// Upper bound on the raw CBOR byte size of a single peer's `OnlinePermitAndHistoryPayload`
/// or post-abort `Vec<SignedDisputeBroadcastFrame>` (`<= 2 * signers` `ML-DSA-65` frames plus
/// one optional `EchoPermitVote`), checked before `cbor2::from_slice` heap deserialization.
const fn max_dispute_history_wire_bytes(signers: usize) -> usize {
    (2 * signers + 2) * 4_096
}

/// Rejects a history longer than an honest session produces: each signer broadcasts once per slot
/// wave and there are at most two waves.
fn check_dispute_history_len(
    peer: NodeId,
    history: &[SignedDisputeBroadcastFrame],
    signers: usize,
) -> Result<(), String> {
    if history.len() > 2 * signers {
        return Err(format!("OVERSIZED_DISPUTE_HISTORY:{peer}"));
    }
    Ok(())
}

/// Linear, deduplicated, session-bound `ML-DSA-65` broadcast equivocation scanner.
///
/// Ignores any frame not bound to `session_id` (preventing cross-session replay of stale or
/// already-slashed equivocation frames from suppressing a peer's current-session abort/refusal)
/// and verifies each unique `(sender, round, payload_sha3, signature)` tuple at most once.
pub(crate) fn scan_session_broadcast_equivocation(
    session_id: &[u8; 32],
    frames: &[SignedDisputeBroadcastFrame],
    roster_pks: &BTreeMap<NodeId, [u8; PK_BYTES]>,
) -> Option<ThresholdDisputeEvidence> {
    let mut verified_by_round: BTreeMap<(NodeId, u64), &SignedDisputeBroadcastFrame> =
        BTreeMap::new();
    let mut attempted: BTreeSet<(NodeId, u64, [u8; 32], [u8; 32])> = BTreeSet::new();

    for frame in frames {
        if *frame.session_id != *session_id || frame.signature.len() != SIG_BYTES {
            continue;
        }
        let Some(pk) = roster_pks.get(&frame.sender) else {
            continue;
        };
        if let Some(prev) = verified_by_round.get(&(frame.sender, frame.round)) {
            if prev.payload_sha3 == frame.payload_sha3 {
                continue;
            }
        }
        let sig_digest: [u8; 32] = Sha3_256::digest(&frame.signature).into();
        if !attempted.insert((
            frame.sender,
            frame.round,
            *frame.payload_sha3,
            sig_digest,
        )) {
            continue;
        }
        if !frame.verify(pk) {
            continue;
        }
        if let Some(prev) = verified_by_round.get(&(frame.sender, frame.round)) {
            return Some(ThresholdDisputeEvidence::Equivocation {
                culprit: frame.sender,
                frame_a: (*prev).clone(),
                frame_b: frame.clone(),
            });
        }
        verified_by_round.insert((frame.sender, frame.round), frame);
    }
    None
}

fn scan_dispute_history_round(
    session_id: &[u8; 32],
    peers: &[NodeId],
    recv: &BTreeMap<NodeId, Zeroizing<Vec<u8>>>,
    roster_pks: &BTreeMap<NodeId, [u8; PK_BYTES]>,
) -> Option<ThresholdDisputeEvidence> {
    let max_wire = max_dispute_history_wire_bytes(peers.len());
    let mut all_frames = Vec::new();
    for &id in peers {
        // Ignore any peer's malformed or oversized history so the culprit cannot prevent
        // equivocation detection across honest peers' recorded frames.
        let Some(raw) = recv.get(&id) else {
            continue;
        };
        if raw.len() > max_wire {
            continue;
        }
        let Ok(peer_hist) = cbor2::from_slice::<Vec<SignedDisputeBroadcastFrame>>(raw) else {
            continue;
        };
        if check_dispute_history_len(id, &peer_hist, peers.len()).is_err() {
            continue;
        }
        all_frames.extend(peer_hist);
    }
    scan_session_broadcast_equivocation(session_id, &all_frames, roster_pks)
}

enum PermitRoundOutcome {
    Permits(Vec<EchoPermitVote>),
    Equivocation(ThresholdDisputeEvidence),
}

fn decode_permit_round_and_scan_equivocation(
    session_id: &[u8; 32],
    signer_set: &[NodeId],
    permit_in: &BTreeMap<NodeId, Zeroizing<Vec<u8>>>,
    roster_pks: &BTreeMap<NodeId, [u8; PK_BYTES]>,
) -> Result<PermitRoundOutcome, String> {
    let t = signer_set.len();
    let max_wire = max_dispute_history_wire_bytes(t);
    let mut ordered_permits = Vec::with_capacity(t);
    let mut all_signed_frames = Vec::new();
    let mut first_malformed_err: Option<String> = None;
    for &id in signer_set {
        let Some(raw) = permit_in.get(&id) else {
            first_malformed_err.get_or_insert_with(|| format!("MISSING_ONLINE_PERMIT:{id}"));
            continue;
        };
        if raw.len() > max_wire {
            first_malformed_err.get_or_insert_with(|| format!("OVERSIZED_DISPUTE_HISTORY:{id}"));
            continue;
        }
        let decoded = match cbor2::from_slice::<OnlinePermitAndHistoryPayload>(raw) {
            Ok(d) => d,
            Err(e) => {
                first_malformed_err.get_or_insert_with(|| format!("BAD_ONLINE_PERMIT_CBOR:{e}"));
                continue;
            }
        };
        if let Err(e) = check_dispute_history_len(id, &decoded.signed_history, t) {
            first_malformed_err.get_or_insert(e);
            continue;
        }
        all_signed_frames.extend(decoded.signed_history);
        if let Some(p) = decoded.permit {
            ordered_permits.push(p);
        }
    }
    if let Some(ev) =
        scan_session_broadcast_equivocation(session_id, &all_signed_frames, roster_pks)
    {
        return Ok(PermitRoundOutcome::Equivocation(ev));
    }
    if let Some(err) = first_malformed_err {
        return Err(err);
    }
    Ok(PermitRoundOutcome::Permits(ordered_permits))
}

#[derive(Default)]
struct OnlineTelemetryShared {
    wire_signed_history: Vec<SignedDisputeBroadcastFrame>,
    rejected_slots: Vec<u8>,
}

/// Production Sans-I/O 128-way bit-sliced online private rejection-sampling state machine
/// (`RTA-REFACTOR-TSS-V3` §4.2–4.3 & `RTA-CN-UPGRADE` §3.1).
///
/// Evaluates all four FIPS 204 rejection bounds and carry-envelope checks privately inside
/// `[4, remaining]` two-wave bit-sliced `GF(2^4) ⊂ GF(2^128)` MPC, gates bit opening on hardware
/// `GF(2^128)` SPDZ MAC / `BGIN19 dZK` sacrifice, gates `OpenWinner` on unanimous
/// `EchoTranscriptHasher` `ML-DSA-65` permits and durable [`WalBarrierKind::OpenWinnerSlot`],
/// and emits zero-`z`-leakage Plonky3 `ZkSignDisputeProofV4` or wire-signed `Equivocation`
/// dispute evidence on active Byzantine faults.
pub struct OnlineSignStateMachine {
    chain_id: String,
    exec_epoch: u64,
    attempt_no: u8,
    session_id: [u8; 32],
    transcript: PqKeyTranscript,
    replica: ReplicaState,
    pub_bundle: PreSignatureBundlePublic,
    nonce_share: ReplicaNonceBundleShare,
    signer_set: Vec<NodeId>,
    local_ident: Arc<MpcPeerPrivateIdentity>,
    peer_pubs: BTreeMap<NodeId, MpcPeerPublicIdentity>,
    roster_pks: BTreeMap<NodeId, [u8; PK_BYTES]>,
    msg: Vec<u8>,
    ctx: Vec<u8>,
    rules: RuleMask,
    fault_cfg: SansIoOnlineFaultConfig,
    durable_consumed_bundles: BTreeSet<u64>,
    stage: HandshakeDriverStage,
    step_no: u64,
    pendings: BTreeMap<NodeId, PendingHandshakeHalf>,
    in_hs: BTreeMap<NodeId, MpcAeadHandshakeMsg>,
    early_aead_frames: Vec<(NodeId, AeadRoundFrame)>,
    telemetry: Arc<Mutex<OnlineTelemetryShared>>,
    driver: Option<SansIoAeadCoroutineDriver>,
}

impl Clone for OnlineSignStateMachine {
    fn clone(&self) -> Self {
        assert_eq!(
            self.stage,
            HandshakeDriverStage::Init,
            "OnlineSignStateMachine::clone is only valid on unstarted Init snapshots"
        );
        Self {
            chain_id: self.chain_id.clone(),
            exec_epoch: self.exec_epoch,
            attempt_no: self.attempt_no,
            session_id: self.session_id,
            transcript: self.transcript.clone(),
            replica: self.replica.clone(),
            pub_bundle: self.pub_bundle.clone(),
            nonce_share: self.nonce_share.clone(),
            signer_set: self.signer_set.clone(),
            local_ident: Arc::clone(&self.local_ident),
            peer_pubs: self.peer_pubs.clone(),
            roster_pks: self.roster_pks.clone(),
            msg: self.msg.clone(),
            ctx: self.ctx.clone(),
            rules: self.rules,
            fault_cfg: self.fault_cfg.clone(),
            durable_consumed_bundles: self.durable_consumed_bundles.clone(),
            stage: HandshakeDriverStage::Init,
            step_no: 0,
            pendings: BTreeMap::new(),
            in_hs: BTreeMap::new(),
            early_aead_frames: Vec::new(),
            telemetry: Arc::new(Mutex::new(OnlineTelemetryShared::default())),
            driver: None,
        }
    }
}

impl OnlineSignStateMachine {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        chain_id: &str,
        exec_epoch: u64,
        attempt_no: u8,
        transcript: PqKeyTranscript,
        replica: ReplicaState,
        pub_bundle: PreSignatureBundlePublic,
        nonce_share: ReplicaNonceBundleShare,
        signer_set: Vec<NodeId>,
        local_ident: Arc<MpcPeerPrivateIdentity>,
        peer_pubs: BTreeMap<NodeId, MpcPeerPublicIdentity>,
        msg: Vec<u8>,
        ctx: Vec<u8>,
    ) -> Result<Self, String> {
        Self::build_internal(
            chain_id,
            exec_epoch,
            attempt_no,
            transcript,
            replica,
            pub_bundle,
            nonce_share,
            signer_set,
            local_ident,
            peer_pubs,
            msg,
            ctx,
            RuleMask::ALL_ENABLED,
            SansIoOnlineFaultConfig::default(),
            BTreeSet::new(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn with_faults_and_wal(
        chain_id: &str,
        exec_epoch: u64,
        attempt_no: u8,
        transcript: PqKeyTranscript,
        replica: ReplicaState,
        pub_bundle: PreSignatureBundlePublic,
        nonce_share: ReplicaNonceBundleShare,
        signer_set: Vec<NodeId>,
        local_ident: Arc<MpcPeerPrivateIdentity>,
        peer_pubs: BTreeMap<NodeId, MpcPeerPublicIdentity>,
        msg: Vec<u8>,
        ctx: Vec<u8>,
        fault_cfg: SansIoOnlineFaultConfig,
        durable_consumed_bundles: BTreeSet<u64>,
    ) -> Result<Self, String> {
        Self::build_internal(
            chain_id,
            exec_epoch,
            attempt_no,
            transcript,
            replica,
            pub_bundle,
            nonce_share,
            signer_set,
            local_ident,
            peer_pubs,
            msg,
            ctx,
            RuleMask::ALL_ENABLED,
            fault_cfg,
            durable_consumed_bundles,
        )
    }

    #[cfg(any(test, feature = "__internal_rule_drop_audit"))]
    #[allow(clippy::too_many_arguments)]
    pub fn with_rules_and_faults(
        chain_id: &str,
        exec_epoch: u64,
        attempt_no: u8,
        transcript: PqKeyTranscript,
        replica: ReplicaState,
        pub_bundle: PreSignatureBundlePublic,
        nonce_share: ReplicaNonceBundleShare,
        signer_set: Vec<NodeId>,
        local_ident: Arc<MpcPeerPrivateIdentity>,
        peer_pubs: BTreeMap<NodeId, MpcPeerPublicIdentity>,
        msg: Vec<u8>,
        ctx: Vec<u8>,
        rules: RuleMask,
        fault_cfg: SansIoOnlineFaultConfig,
        durable_consumed_bundles: BTreeSet<u64>,
    ) -> Result<Self, String> {
        Self::build_internal(
            chain_id,
            exec_epoch,
            attempt_no,
            transcript,
            replica,
            pub_bundle,
            nonce_share,
            signer_set,
            local_ident,
            peer_pubs,
            msg,
            ctx,
            rules,
            fault_cfg,
            durable_consumed_bundles,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn build_internal(
        chain_id: &str,
        exec_epoch: u64,
        attempt_no: u8,
        transcript: PqKeyTranscript,
        replica: ReplicaState,
        pub_bundle: PreSignatureBundlePublic,
        nonce_share: ReplicaNonceBundleShare,
        signer_set: Vec<NodeId>,
        local_ident: Arc<MpcPeerPrivateIdentity>,
        peer_pubs: BTreeMap<NodeId, MpcPeerPublicIdentity>,
        msg: Vec<u8>,
        ctx: Vec<u8>,
        rules: RuleMask,
        fault_cfg: SansIoOnlineFaultConfig,
        durable_consumed_bundles: BTreeSet<u64>,
    ) -> Result<Self, String> {
        validate_signer_set(&signer_set, transcript.threshold)?;
        let t = signer_set.len();
        let f = (t.saturating_sub(1) / 2).max(1);
        if t < 2 * f + 1
            || signer_set.windows(2).any(|w| w[0] >= w[1])
            || !signer_set.contains(&local_ident.node_id)
            || !signer_set.iter().all(|id| peer_pubs.contains_key(id))
            || replica.node_id != local_ident.node_id
            || ctx.len() > 255
            || nonce_share.bundle_id != pub_bundle.bundle_id
            || pub_bundle.bundle_width == 0
            || pub_bundle.bundle_width > rta_zk::threshold::SLOTS
            || pub_bundle.slots_w1_encoded.len() < pub_bundle.bundle_width
            || pub_bundle.slots_w1_polys.len() < pub_bundle.bundle_width
            || pub_bundle.nonce_poseidon_commitments.len() < pub_bundle.bundle_width
            || !pub_bundle.nonce_poseidon_commitments[..pub_bundle.bundle_width]
                .iter()
                .all(|m| signer_set.iter().all(|id| m.contains_key(id)))
            || nonce_share.y_shares.len() < pub_bundle.bundle_width
            || nonce_share.y_salts.len() < pub_bundle.bundle_width
        {
            return Err("INVALID_SANS_IO_ONLINE_CONFIG".into());
        }

        // Session ID & Echo Transcript binding:
        // When `RuleId::EchoBindsKeySlotAndCtx` is active, `(key_slot_tag, exec_epoch, msg, ctx)`
        // are bound directly into `session_id` and `EchoTranscriptHasher`. Dropping that rule
        // reproduces `000001` `derived-keys.md` cross-subkey / cross-context challenge collisions!
        let mut h = Sha3_256::new();
        h.update(b"RTA-SANS-IO-ONLINE-V1|");
        h.update(chain_id.as_bytes());
        h.update(pub_bundle.bundle_id.to_be_bytes());
        h.update([attempt_no]);
        for &id in &signer_set {
            h.update(id.to_be_bytes());
        }
        if rules.has(RuleId::EchoBindsKeySlotAndCtx) {
            h.update([transcript.key_slot_tag]);
            h.update(exec_epoch.to_be_bytes());
            h.update(&transcript.tr);
            h.update((ctx.len() as u32).to_be_bytes());
            h.update(&ctx);
            h.update(Sha3_256::digest(&msg));
        }
        let session_id: [u8; 32] = h.finalize().into();

        let roster_pks: BTreeMap<NodeId, [u8; PK_BYTES]> = peer_pubs
            .iter()
            .map(|(&id, p)| (id, *p.auth_pk))
            .collect();

        Ok(Self {
            chain_id: chain_id.to_string(),
            exec_epoch,
            attempt_no,
            session_id,
            transcript,
            replica,
            pub_bundle,
            nonce_share,
            signer_set,
            local_ident,
            peer_pubs,
            roster_pks,
            msg,
            ctx,
            rules,
            fault_cfg,
            durable_consumed_bundles,
            stage: HandshakeDriverStage::Init,
            step_no: 0,
            pendings: BTreeMap::new(),
            in_hs: BTreeMap::new(),
            early_aead_frames: Vec::new(),
            telemetry: Arc::new(Mutex::new(OnlineTelemetryShared::default())),
            driver: None,
        })
    }

    pub fn durable_consumed_bundles(&self) -> &BTreeSet<u64> {
        &self.durable_consumed_bundles
    }

    pub fn attempt_no(&self) -> u8 {
        self.attempt_no
    }

    pub fn session_id(&self) -> [u8; 32] {
        self.session_id
    }

    /// Returns all wire-signed [`SignedDisputeBroadcastFrame`]s recorded by this signer so far.
    pub fn wire_signed_history(&self) -> Vec<SignedDisputeBroadcastFrame> {
        self.telemetry.lock().unwrap().wire_signed_history.clone()
    }

    /// Returns the ordered slot indices rejected privately before `OpenWinner` / `AllSlotsRejected`.
    pub fn rejected_slots_consumed(&self) -> Vec<u8> {
        self.telemetry.lock().unwrap().rejected_slots.clone()
    }

    /// Returns the set of peers in `signer_set` that have not yet delivered their frame for the
    /// currently awaited handshake or MPC round (used by `ExcludeSilent` timeout classification).
    pub fn missing_peers_in_current_round(&self) -> BTreeSet<NodeId> {
        let my_id = self.local_ident.node_id;
        match self.stage {
            HandshakeDriverStage::Init | HandshakeDriverStage::WaitHandshakes => self
                .signer_set
                .iter()
                .copied()
                .filter(|&p| p != my_id && !self.in_hs.contains_key(&p))
                .collect(),
            HandshakeDriverStage::Running => self
                .driver
                .as_ref()
                .map(|d| d.missing_peers())
                .unwrap_or_default(),
            HandshakeDriverStage::Done => BTreeSet::new(),
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_online_sign_coroutine(
    chain_id: String,
    session_id: [u8; 32],
    transcript: PqKeyTranscript,
    replica: ReplicaState,
    pub_bundle: PreSignatureBundlePublic,
    nonce_share: ReplicaNonceBundleShare,
    signer_set: Vec<NodeId>,
    local_ident: Arc<MpcPeerPrivateIdentity>,
    roster_pks: BTreeMap<NodeId, [u8; PK_BYTES]>,
    msg: Vec<u8>,
    ctx: Vec<u8>,
    rules: RuleMask,
    fault_cfg: SansIoOnlineFaultConfig,
    telemetry: Arc<Mutex<OnlineTelemetryShared>>,
    engine_rng: ChaCha20Rng,
    handle: SansIoRoundHandle,
) -> Result<CoroutineFinish, String> {
    let my_id = local_ident.node_id;
    let t = signer_set.len();
    let f = ((t - 1) / 2).max(1);
    let n_slots = pub_bundle.bundle_width;
    let mut echo = EchoTranscriptHasher::new(&chain_id, session_id, &signer_set);

    let online_gates_for_slots = |slots_cnt: usize| -> usize {
        let k_d = (f + 1).min(7);
        let mut csa_tr = 0usize;
        let mut rem = k_d;
        while rem > 2 {
            let tr = rem / 3;
            csa_tr += tr;
            rem = 2 * tr + (rem % 3);
        }
        let mask_w = slots_cnt * (L + K) * 256;
        let chk_w = slots_cnt * (3 * K + L) * 256;
        (csa_tr * 25 + 436) * mask_w + 87 * chk_w + 32_768 * slots_cnt + 8_192
    };
    let first_wave_slots = n_slots.min(4);

    let mut engine = AeadActorMpcEngine::bootstrap_async_with_rng(
        my_id,
        signer_set.clone().into(),
        f,
        online_gates_for_slots(first_wave_slots),
        65_536,
        engine_rng,
        handle.clone(),
    )
    .await?;
    if fault_cfg.corrupt_gate_output {
        engine.test_corrupt_gate_mask = Some(1);
    }

    let mu = compute_mu(&transcript.tr, &msg, &ctx);
    let mut report = MpcPrivateRejectionReport::default();
    let num_dealers = engine.num_dealers;
    let my_idx = engine.my_idx;

    let exchange_dispute_history_and_check_equivocation =
        |h: SansIoRoundHandle,
         telem: Arc<Mutex<OnlineTelemetryShared>>,
         peers: Vec<NodeId>,
         pks: BTreeMap<NodeId, [u8; PK_BYTES]>| async move {
            let my_hist = telem.lock().unwrap().wire_signed_history.clone();
            let raw = cbor2::to_canonical_vec(&my_hist).map_err(|e| e.to_string())?;
            let fanout: BTreeMap<NodeId, Vec<u8>> =
                peers.iter().map(|&id| (id, raw.clone())).collect();
            let recv = h
                .exchange_custom_round(DOMAIN_ONLINE_PERMIT_DISPUTE, 2, None, fanout)
                .await?;
            Ok::<Option<ThresholdDisputeEvidence>, String>(scan_dispute_history_round(
                &session_id,
                &peers,
                &recv,
                &pks,
            ))
        };

    let mut batch_start = 0usize;
    while batch_start < n_slots {
        let batch_end = if batch_start == 0 {
            first_wave_slots
        } else {
            n_slots
        };
        let batch_slots = batch_end - batch_start;
        if batch_start > 0 {
            engine
                .ensure_gate_capacity_async(online_gates_for_slots(batch_slots))
                .await?;
        }
        let z_wires = batch_slots * L * 256;
        let v_wires = batch_slots * K * 256;
        let mask_wires = z_wires + v_wires;

        // 1. Multi-dealer secret-shared 23-bit mod-Q masks `(m_z, m_v)` (`T05`).
        let (my_m_u32, dealer_23bit_shares) =
            engine.deal_online_23bit_masks_async(mask_wires).await?;
        let dealer_mz_fq_shares_by_dealer = engine
            .deal_per_dealer_mz_fq_shares_async(&my_m_u32, z_wires)
            .await?;

        // 2. Compute private slot shares for `batch_start..batch_end` and signed masked offsets.
        let mut batch_singles: Vec<SingleSlotSigShare> = Vec::with_capacity(batch_slots);
        let mut batch_c_tildes = Vec::with_capacity(batch_slots);
        let mut batch_c_polys = Vec::with_capacity(batch_slots);
        let mut batch_ct_fulls = Vec::with_capacity(batch_slots);
        let mut batch_ct0s = Vec::with_capacity(batch_slots);
        let mut blind_payload = vec![0u8; 3 * mask_wires];

        for rel in 0..batch_slots {
            let slot = batch_start + rel;
            let mut single = replica_create_single_slot_share(
                &transcript,
                &replica,
                &pub_bundle,
                &nonce_share,
                &signer_set,
                slot,
                &msg,
                &ctx,
            )
            .map_err(|e| format!("{e:?}"))?;
            if let Some(poison) = fault_cfg.poison_slot0_delta {
                if slot == 0 {
                    single.masked_z[0].0[0] = mod_q(single.masked_z[0].0[0] as i64 + poison as i64);
                }
            }

            let c_tilde = compute_c_tilde(&mu, &pub_bundle.slots_w1_encoded[slot]);
            let c_poly = sample_in_ball(&c_tilde);
            let ct_full: [Poly; K] =
                core::array::from_fn(|k_idx| poly_mul(&c_poly, &transcript.t_full[k_idx]));
            let ct0: [Poly; K] =
                core::array::from_fn(|k_idx| poly_mul(&c_poly, &transcript.t0[k_idx]));
            let az_part = mat_vec_mul(&transcript.a_hat, &single.masked_z);

            for j in 0..L {
                for n in 0..256 {
                    let z_idx = rel * (L * 256) + j * 256 + n;
                    let mut val = single.masked_z[j].0[n] as i64;
                    if my_idx < num_dealers {
                        val -= my_m_u32[z_idx] as i64;
                    }
                    let c = mod_q(val) as u32;
                    blind_payload[3 * z_idx..3 * z_idx + 3].copy_from_slice(&c.to_le_bytes()[..3]);
                }
            }
            for k_idx in 0..K {
                for n in 0..256 {
                    let v_idx = z_wires + rel * (K * 256) + k_idx * 256 + n;
                    let mut val = az_part[k_idx].0[n] as i64;
                    if my_id == signer_set[0] {
                        val -= ct_full[k_idx].0[n] as i64;
                    }
                    if my_idx < num_dealers {
                        val -= my_m_u32[v_idx] as i64;
                    }
                    let c = mod_q(val) as u32;
                    blind_payload[3 * v_idx..3 * v_idx + 3].copy_from_slice(&c.to_le_bytes()[..3]);
                }
            }

            batch_singles.push(single);
            batch_c_tildes.push(c_tilde);
            batch_c_polys.push(c_poly);
            batch_ct_fulls.push(ct_full);
            batch_ct0s.push(ct0);
        }
        drop(my_m_u32);

        let bcast_round = handle.next_round_peek();
        let highest_peer = *signer_set.last().unwrap();
        let mut bcast_sig_seed = Zeroizing::new([0u8; 32]);
        handle.fill_random_bytes(&mut *bcast_sig_seed);
        let my_normal_signed = SignedDisputeBroadcastFrame::sign_seeded(
            session_id,
            bcast_round,
            &blind_payload,
            &local_ident,
            &bcast_sig_seed,
        )?;
        telemetry
            .lock()
            .unwrap()
            .wire_signed_history
            .push(my_normal_signed.clone());
        let normal_raw = cbor2::to_canonical_vec(&WireSignedMaskedBroadcast {
            signed_header: my_normal_signed,
            payload: ByteBuf::from(blind_payload.clone()),
        })
        .map_err(|e| e.to_string())?;

        let mut bcast_out: BTreeMap<NodeId, Vec<u8>> = BTreeMap::new();
        for &peer in &signer_set {
            if peer == my_id {
                bcast_out.insert(my_id, normal_raw.clone());
                continue;
            }
            if fault_cfg.equivocate_to_highest_peer && peer == highest_peer {
                let mut alt = blind_payload.clone();
                alt[0] ^= 0x01;
                let mut alt_seed = Zeroizing::new([0u8; 32]);
                handle.fill_random_bytes(&mut *alt_seed);
                let alt_hdr = SignedDisputeBroadcastFrame::sign_seeded(
                    session_id,
                    bcast_round,
                    &alt,
                    &local_ident,
                    &alt_seed,
                )?;
                let alt_raw = cbor2::to_canonical_vec(&WireSignedMaskedBroadcast {
                    signed_header: alt_hdr,
                    payload: ByteBuf::from(alt),
                })
                .map_err(|e| e.to_string())?;
                bcast_out.insert(peer, alt_raw);
            } else {
                bcast_out.insert(peer, normal_raw.clone());
            }
        }

        let bcast_in = engine.exchange_round_async(0x03, bcast_out).await?;
        let mut round_payloads: BTreeMap<NodeId, Vec<u8>> = BTreeMap::new();
        round_payloads.insert(my_id, blind_payload);
        for &peer in &signer_set {
            if peer == my_id {
                continue;
            }
            let pt = &bcast_in[&peer];
            let decoded: WireSignedMaskedBroadcast = cbor2::from_slice(pt)
                .map_err(|e| format!("INVALID_SIGNED_BCAST_CBOR:{e}"))?;
            if decoded.signed_header.sender != peer
                || *decoded.signed_header.session_id != session_id
                || decoded.signed_header.round != bcast_round
                || decoded.payload.len() != 3 * mask_wires
            {
                return Err("SIGNED_BCAST_HEADER_MISMATCH".into());
            }
            let actual_sha3: [u8; 32] = Sha3_256::digest(&decoded.payload).into();
            if *decoded.signed_header.payload_sha3 != actual_sha3
                || !decoded.signed_header.verify(&roster_pks[&peer])
            {
                return Err("SIGNED_BCAST_SIGNATURE_INVALID".into());
            }
            telemetry
                .lock()
                .unwrap()
                .wire_signed_history
                .push(decoded.signed_header);
            round_payloads.insert(peer, decoded.payload.into_vec());
        }

        let ordered_refs: Vec<(NodeId, &[u8])> = signer_set
            .iter()
            .map(|&id| (id, round_payloads[&id].as_slice()))
            .collect();
        echo.absorb_broadcast_round(bcast_round, 3, &ordered_refs);

        let mut delta_all = vec![0u32; mask_wires];
        for &id in &signer_set {
            let buf = &round_payloads[&id];
            for (dst, chunk) in delta_all.iter_mut().zip(buf.chunks_exact(3)) {
                let v =
                    (chunk[0] as i32) | ((chunk[1] as i32) << 8) | ((chunk[2] as i32) << 16);
                if v >= Q {
                    return Err("NON_CANONICAL_MASKED_BCAST_COEFF".into());
                }
                *dst = mod_q(*dst as i64 + v as i64) as u32;
            }
        }

        // 3. Reconstruct secret-shared 24-bit `(z_bits, v_bits)` and evaluate FIPS 204 bounds privately.
        let zv_bits_24 = match engine
            .reconstruct_masked_mod_q_bits_async(dealer_23bit_shares, &delta_all)
            .await
        {
            Ok(b) => b,
            Err(e) => {
                drop(batch_singles);
                // If this exchange fails as well, report the original error below.
                if let Ok(Some(ev)) = exchange_dispute_history_and_check_equivocation(
                    handle.clone(),
                    Arc::clone(&telemetry),
                    signer_set.clone(),
                    roster_pks.clone(),
                )
                .await
                {
                    return Ok((
                        None,
                        vec![
                            ProtocolAction::EmitDisputeEvidence(ev.clone()),
                            ProtocolAction::Completed(ProtocolOutput::OnlineSign(
                                SignAttemptOutcome::Dispute(ev),
                            )),
                        ],
                    ));
                }
                return Err(e);
            }
        };

        let is_core = engine.is_core();
        let total_checks = batch_slots * (K * 256 + L * 256 + K * 256 + K * 256);
        let mut chk_parts: Vec<Vec<PackedShareBits>> =
            (0..24).map(|_| Vec::with_capacity(4 * batch_slots)).collect();
        let mut chk_shifts = Vec::with_capacity(total_checks);
        let mut chk_bounds = Vec::with_capacity(total_checks);

        let z_shift_u32 = (GAMMA1 - BETA - 1) as u32;
        let z_lim_u32 = (2 * (GAMMA1 - BETA) - 1) as u32;
        let r0_lim_u32 = (2 * (GAMMA2 - BETA) - 1) as u32;
        let two_g2 = 2 * GAMMA2;

        for rel in 0..batch_slots {
            let slot = batch_start + rel;
            let expected_w1 = &pub_bundle.slots_w1_polys[slot];
            let (env_shifts, env_limits) = build_envelope_shifts_and_limits(expected_w1);
            let (bucket_shifts, bucket_limits) = build_bucket_shifts_and_limits(expected_w1);
            let ct0 = &batch_ct0s[rel];

            let z_off = rel * (L * 256);
            let v_off = z_wires + rel * (K * 256);

            for b in 0..24 {
                let v_sl = zv_bits_24[b].slice(v_off, K * 256);
                let z_sl = zv_bits_24[b].slice(z_off, L * 256);
                chk_parts[b].push(v_sl.clone());
                chk_parts[b].push(z_sl);
                chk_parts[b].push(v_sl.clone());
                chk_parts[b].push(v_sl);
            }
            for &s in &env_shifts {
                chk_shifts.push(mod_q(s as i64) as u32);
            }
            chk_bounds.extend_from_slice(&env_limits);

            chk_shifts.resize(chk_shifts.len() + L * 256, z_shift_u32);
            chk_bounds.resize(chk_bounds.len() + L * 256, z_lim_u32);

            for k_idx in 0..K {
                for &w1 in &expected_w1[k_idx].0 {
                    chk_shifts.push(
                        mod_q(-(w1 as i64) * (two_g2 as i64) + (GAMMA2 - BETA - 1) as i64) as u32,
                    );
                }
            }
            chk_bounds.resize(chk_bounds.len() + K * 256, r0_lim_u32);

            for k_idx in 0..K {
                for n in 0..256 {
                    let idx = k_idx * 256 + n;
                    chk_shifts
                        .push(mod_q(ct0[k_idx].0[n] as i64 + bucket_shifts[idx] as i64) as u32);
                }
            }
            chk_bounds.extend_from_slice(&bucket_limits);
        }
        let chk_planes: Vec<PackedShareBits> = chk_parts
            .iter()
            .map(|parts| {
                let refs: Vec<&PackedShareBits> = parts.iter().collect();
                PackedShareBits::concat(&refs, is_core)
            })
            .collect();
        drop(chk_parts);

        let all_lt = engine
            .secret_shared_modular_interval_lt_async(&chk_planes, &chk_shifts, &chk_bounds)
            .await?;
        let per_slot_stride = K * 256 + L * 256 + K * 256 + K * 256;

        let mut tree_vecs: Vec<PackedShareBits> = Vec::with_capacity(2 * batch_slots);
        let mut diff_vecs: Vec<PackedShareBits> = Vec::with_capacity(batch_slots);
        let mut ct0_oks: Vec<bool> = Vec::with_capacity(batch_slots);
        for rel in 0..batch_slots {
            let base = rel * per_slot_stride;
            let env_slice = all_lt.slice(base, K * 256);
            let zr0_slice = all_lt.slice(base + K * 256, L * 256 + K * 256);
            let h_same_slice = all_lt.slice(base + K * 256 + L * 256 + K * 256, K * 256);

            tree_vecs.push(env_slice);
            tree_vecs.push(zr0_slice);
            diff_vecs.push(engine.not_packed(&h_same_slice));
            ct0_oks.push(vec_inf_norm(&batch_ct0s[rel]) < GAMMA2);
        }
        let tree_outs = engine.and_reduce_tree_multi_async(&tree_vecs).await?;
        let hint_outs = engine
            .popcount_le_public_multi_async(&diff_vecs, OMEGA as u32)
            .await?;

        let zr0_parts: Vec<PackedShareBits> =
            (0..batch_slots).map(|rel| tree_outs.slice(2 * rel + 1, 1)).collect();
        let zr0_refs: Vec<&PackedShareBits> = zr0_parts.iter().collect();
        let zr0_lhs = PackedShareBits::concat(&zr0_refs, is_core);
        let accept_raw = engine.and_batch_packed_async(&zr0_lhs, &hint_outs).await?;

        let zero_1 = PackedShareBits::zeros(1, is_core);
        let mut dec_parts: Vec<PackedShareBits> = Vec::with_capacity(2 * batch_slots);
        for rel in 0..batch_slots {
            dec_parts.push(tree_outs.slice(2 * rel, 1));
            dec_parts.push(if ct0_oks[rel] {
                accept_raw.slice(rel, 1)
            } else {
                zero_1.clone()
            });
        }
        let dec_refs: Vec<&PackedShareBits> = dec_parts.iter().collect();
        #[allow(unused_mut)]
        let mut decision_bits = PackedShareBits::concat(&dec_refs, is_core);

        #[cfg(feature = "__internal_rule_drop_audit")]
        if batch_start == 0 && fault_cfg.force_accept_bit_override == Some(1) && is_core {
            let inv_w = engine.__audit_my_gf16_deg2f_inv_weight();
            for plane in 0..4 {
                if ((inv_w >> plane) & 1) == 1 {
                    decision_bits.planes[0][plane] ^= 1u128 << 1;
                }
            }
        }
        #[cfg(not(feature = "__internal_rule_drop_audit"))]
        let _ = fault_cfg.force_accept_bit_override;

        // 4. Cross-Party Hardware `GF(2^128)` SPDZ MAC / `BGIN19 dZK` Sacrifice Gate (`T06` & `RULE_SPDZ_MAC_BEFORE_Z_RELEASE`)!
        let enforce_spdz_mac = rules.has(RuleId::SpdzMacBeforeZRelease);
        let opened_decisions_res = if enforce_spdz_mac {
            engine
                .authenticate_and_open_bits_with_spdz_mac_async(
                    session_id,
                    bcast_round,
                    &decision_bits,
                    fault_cfg.corrupt_mac_tag,
                )
                .await
                .map_err(|e| {
                    format!(
                        "SECURITY_ABORT: PRE_OPEN_GF128_SPDZ_MAC_SACRIFICE_FAILED (PRE_OPEN_GF128_MAC_SACRIFICE_FAILED: {e})"
                    )
                })
        } else {
            #[cfg(feature = "__internal_rule_drop_audit")]
            {
                engine
                    .__audit_open_degree_2f_boolean_unchecked_async(&decision_bits)
                    .await
            }
            #[cfg(not(feature = "__internal_rule_drop_audit"))]
            {
                Err("UNREACHABLE_SPDZ_MAC_RULE_DISABLED_IN_PRODUCTION".to_string())
            }
        };

        let opened_decisions = match opened_decisions_res {
            Ok(bits) => bits,
            Err(abort_err) => {
                drop(batch_singles);
                // If this exchange fails as well, report the original error below.
                if let Ok(Some(ev)) = exchange_dispute_history_and_check_equivocation(
                    handle.clone(),
                    Arc::clone(&telemetry),
                    signer_set.clone(),
                    roster_pks.clone(),
                )
                .await
                {
                    return Ok((
                        None,
                        vec![
                            ProtocolAction::EmitDisputeEvidence(ev.clone()),
                            ProtocolAction::Completed(ProtocolOutput::OnlineSign(
                                SignAttemptOutcome::Dispute(ev),
                            )),
                        ],
                    ));
                }
                return Err(abort_err);
            }
        };

        // 5. Carry-envelope integrity gate BEFORE opening any `z` (`TS-02`: ZERO `masked_z` released!).
        if rules.has(RuleId::SpdzMacBeforeZRelease) {
            if let Some(poison_rel) = (0..batch_slots).find(|&rel| opened_decisions[2 * rel] == 0) {
                let disputed_slot = batch_start + poison_rel;
                drop(batch_singles);

                let slot_z_byte_s = 3 * poison_rel * (L * 256);
                let slot_z_byte_e = slot_z_byte_s + 3 * (L * 256);
                let mut slot_blind_z_by_signer = BTreeMap::new();
                for &sid in &signer_set {
                    let row = &round_payloads[&sid];
                    let mut vec_z = Vec::with_capacity(L * 256);
                    for chunk in row[slot_z_byte_s..slot_z_byte_e].chunks_exact(3) {
                        let v = (chunk[0] as i32)
                            | ((chunk[1] as i32) << 8)
                            | ((chunk[2] as i32) << 16);
                        vec_z.push(v);
                    }
                    slot_blind_z_by_signer.insert(sid, vec_z);
                }
                let mut slot_dealer_mz = Zeroizing::new(vec![0i32; num_dealers * L * 256]);
                for d in 0..num_dealers {
                    let src_base = d * z_wires + poison_rel * (L * 256);
                    slot_dealer_mz[d * (L * 256)..(d + 1) * (L * 256)].copy_from_slice(
                        &dealer_mz_fq_shares_by_dealer[src_base..src_base + L * 256],
                    );
                }

                let (_, dispute_packets) = engine
                    .run_zero_z_online_dispute_ceremony_async(
                        session_id,
                        &transcript,
                        &replica,
                        &pub_bundle,
                        &nonce_share,
                        local_ident.auth_sk_bytes(),
                        &signer_set,
                        disputed_slot,
                        &batch_c_polys[poison_rel],
                        &msg,
                        &ctx,
                        &slot_blind_z_by_signer,
                        &slot_dealer_mz,
                    )
                    .await?;
                let attr = identify_dispute_attribution(
                    &transcript,
                    &pub_bundle,
                    &signer_set,
                    disputed_slot,
                    &msg,
                    &ctx,
                    &roster_pks,
                    &dispute_packets,
                );
                let Some(&culprit) = attr.confirmed_culprits.first() else {
                    return Err("DISPUTE_INVALID_SHARE_MISSING_CULPRIT".into());
                };
                let expected_s1_com = *transcript
                    .s1_poseidon_commitments
                    .get(&culprit)
                    .ok_or("MISSING_CULPRIT_PUBLIC_S1_COMMITMENT")?;
                let observed_share_digest = dispute_packets
                    .get(&culprit)
                    .map(|pkt| pkt.attestation.signing_digest())
                    .unwrap_or([0u8; 32]);
                let ev = ThresholdDisputeEvidence::InvalidShare {
                    culprit,
                    bundle_id: pub_bundle.bundle_id,
                    slot_idx: disputed_slot as u32,
                    expected_poseidon_commitment: expected_s1_com,
                    observed_share_digest,
                    dispute_packets,
                };
                return Ok((
                    None,
                    vec![
                        ProtocolAction::EmitDisputeEvidence(ev.clone()),
                        ProtocolAction::Completed(ProtocolOutput::OnlineSign(
                            SignAttemptOutcome::Dispute(ev),
                        )),
                    ],
                ));
            }
        }

        // 6. Select first winning slot (recording durable rejected-slot tombstones for all prior slots).
        let mut winner_rel = None;
        for rel in 0..batch_slots {
            let slot = batch_start + rel;
            if opened_decisions[2 * rel + 1] == 1 {
                winner_rel = Some(rel);
                break;
            } else {
                telemetry.lock().unwrap().rejected_slots.push(slot as u8);
                report.rejected_slots_zeroized += 1;
                report.metrics.logical_rounds += 1;
            }
        }

        let Some(win_rel) = winner_rel else {
            drop(batch_singles);
            batch_start = batch_end;
            continue;
        };

        let win_slot = batch_start + win_rel;
        let win_single = batch_singles[win_rel].clone();
        drop(batch_singles);
        drop(engine);

        // 7. Pre-`OpenWinner` Echo-Broadcast Transcript Permit & Equivocation Gate (`1` `ML-DSA-65` sig/party).
        let mut permit_seed = Zeroizing::new([0u8; 32]);
        handle.fill_random_bytes(&mut *permit_seed);
        let my_permit =
            echo.sign_open_winner_permit_seeded(win_slot as u8, &local_ident, &permit_seed)?;
        let my_permit_msg = OnlinePermitAndHistoryPayload {
            permit: Some(my_permit),
            signed_history: telemetry.lock().unwrap().wire_signed_history.clone(),
        };
        let raw_permit = cbor2::to_canonical_vec(&my_permit_msg).map_err(|e| e.to_string())?;
        let permit_fanout: BTreeMap<NodeId, Vec<u8>> = signer_set
            .iter()
            .map(|&id| (id, raw_permit.clone()))
            .collect();
        let permit_in = handle
            .exchange_custom_round(DOMAIN_ONLINE_PERMIT_DISPUTE, 1, None, permit_fanout)
            .await?;

        let ordered_permits = match decode_permit_round_and_scan_equivocation(
            &session_id,
            &signer_set,
            &permit_in,
            &roster_pks,
        ) {
                Ok(PermitRoundOutcome::Equivocation(ev)) => {
                    drop(win_single);
                    return Ok((
                        None,
                        vec![
                            ProtocolAction::EmitDisputeEvidence(ev.clone()),
                            ProtocolAction::Completed(ProtocolOutput::OnlineSign(
                                SignAttemptOutcome::Dispute(ev),
                            )),
                        ],
                    ));
                }
                Ok(PermitRoundOutcome::Permits(permits)) => permits,
                Err(err) => {
                    drop(win_single);
                    return Err(err);
                }
            };

        if rules.has(RuleId::EchoBindsKeySlotAndCtx) {
            if ordered_permits.len() != t {
                drop(win_single);
                return Err("MISSING_ECHO_PERMIT_BEFORE_OPEN_WINNER".into());
            }
            if let Err(trig) =
                echo.verify_echo_quorum_before_open(win_slot as u8, &ordered_permits, &roster_pks)
            {
                drop(win_single);
                return match trig {
                    EchoDisputeTrigger::TranscriptDivergence { diverging_peer, .. } => {
                        Err(format!("ECHO_TRANSCRIPT_DIVERGENCE:{diverging_peer}"))
                    }
                    other => Err(format!("ECHO_PERMIT_REJECTED:{other:?}")),
                };
            }
        }

        // 8. Causal WAL Barrier (`OpenWinnerSlot`) strictly gating outbound `OpenWinner` (`domain = 1`) shares!
        let open_barrier = WalBarrierKind::OpenWinnerSlot {
            bundle_id: pub_bundle.bundle_id,
            slot_idx: win_slot as u8,
            echo_digest: echo.current_digest(),
        };
        let mut z_bytes = Vec::with_capacity(L * 256 * 4);
        for poly in &win_single.masked_z {
            for &c in &poly.0 {
                z_bytes.extend_from_slice(&c.to_le_bytes());
            }
        }
        let open_fanout: BTreeMap<NodeId, Vec<u8>> = signer_set
            .iter()
            .map(|&id| (id, z_bytes.clone()))
            .collect();
        z_bytes.zeroize();
        let open_in = handle
            .exchange_custom_round(
                DOMAIN_ONLINE_OPEN_WINNER,
                0,
                Some(open_barrier),
                open_fanout,
            )
            .await?;

        let mut z_cand = [Poly::ZERO; L];
        for &id in &signer_set {
            let pt = &open_in[&id];
            if pt.len() != L * 256 * 4 {
                return Err("OPEN_WINNER_SLOT_OR_LEN_MISMATCH".into());
            }
            let mut off = 0usize;
            for poly in &mut z_cand {
                for dst in &mut poly.0 {
                    let v = i32::from_le_bytes(pt[off..off + 4].try_into().unwrap());
                    *dst = mod_q(*dst as i64 + v as i64);
                    off += 4;
                }
            }
        }
        drop(win_single);

        let z_ok = vec_inf_norm(&z_cand) < (GAMMA1 - BETA);
        if !z_ok {
            z_cand.iter_mut().for_each(Zeroize::zeroize);
            return Err("SECURITY_ABORT: OPENED_Z_EXCEEDED_GAMMA1_MINUS_BETA".into());
        }

        let ct_full = &batch_ct_fulls[win_rel];
        let ct0 = &batch_ct0s[win_rel];
        let c_tilde = &batch_c_tildes[win_rel];
        let lhs_a = mat_vec_mul(&transcript.a_hat, &z_cand);
        let v_final: [Poly; K] =
            core::array::from_fn(|k_idx| lhs_a[k_idx].sub(&ct_full[k_idx]));
        let neg_ct0: [Poly; K] = core::array::from_fn(|k_idx| Poly::ZERO.sub(&ct0[k_idx]));
        let v_plus_ct0: [Poly; K] =
            core::array::from_fn(|k_idx| v_final[k_idx].add(&ct0[k_idx]));
        let (hint, weight) = make_hint_vec(&neg_ct0, &v_plus_ct0);
        if weight > OMEGA {
            z_cand.iter_mut().for_each(Zeroize::zeroize);
            return Err("WINNING_HINT_WEIGHT_OVERFLOW".into());
        }
        let mut sig = sig_encode(c_tilde, &z_cand, &hint);
        z_cand.iter_mut().for_each(Zeroize::zeroize);
        if rules.has(RuleId::EchoBindsKeySlotAndCtx)
            && !release_gate_accepts(&transcript, &msg, &ctx, &sig)
        {
            sig.zeroize();
            return Err("FIPS204_RELEASE_GATE_FAILED".into());
        }
        rta_ct::open_slice(&sig);

        report.opened_z_slots = 1;
        report.winning_slot = Some(win_slot);
        report.metrics = MpcMetrics {
            logical_rounds: handle.shared.lock().unwrap().next_round_no,
            ..MpcMetrics::default()
        };
        return Ok((
            None,
            vec![ProtocolAction::Completed(ProtocolOutput::OnlineSign(
                SignAttemptOutcome::Signed(
                    CombinedThresholdSignature {
                        signature: sig,
                        winning_slot: win_slot,
                        evaluated_slots: win_slot + 1,
                    },
                    report,
                ),
            ))],
        ));
    }

    let reject_barrier = WalBarrierKind::ConsumeRejectedSlot {
        bundle_id: pub_bundle.bundle_id,
        slot_idx: (n_slots - 1) as u8,
    };
    Ok((
        Some(reject_barrier),
        vec![ProtocolAction::Completed(ProtocolOutput::OnlineSign(
            SignAttemptOutcome::AllSlotsRejected {
                bundle_id: pub_bundle.bundle_id,
                evaluated_slots: n_slots,
            },
        ))],
    ))
}

impl SansIoParty for OnlineSignStateMachine {
    fn local_id(&self) -> NodeId {
        self.local_ident.node_id
    }

    fn phase(&self) -> ProtocolPhase {
        ProtocolPhase::Online
    }

    fn is_complete(&self) -> bool {
        self.stage == HandshakeDriverStage::Done
    }

    fn notify_wal_persisted(&mut self, barrier: &WalBarrierKind) {
        if let WalBarrierKind::ReservePresigBundle { bundle_id, .. }
        | WalBarrierKind::ConsumeRejectedSlot { bundle_id, .. }
        | WalBarrierKind::OpenWinnerSlot { bundle_id, .. } = barrier
        {
            self.durable_consumed_bundles.insert(*bundle_id);
        }
    }

    fn step(&mut self, input: StepInput<'_>) -> Result<StepEffects, String> {
        let _hw = rta_ct::hw::HardwareCtGuard::enter();
        rta_ct::wiped!(65536, {
            self.step_no += 1;
            let my_id = self.local_ident.node_id;
            let t = self.signer_set.len();
            let my_pos = self.signer_set.binary_search(&my_id).unwrap();
            let n_slots = self.pub_bundle.bundle_width;

            match self.stage {
                HandshakeDriverStage::Init => {
                    if input.from_peer.is_some() {
                        return Err("UNEXPECTED_ONLINE_FRAME_BEFORE_INIT".into());
                    }
                    if self.rules.has(RuleId::ConsumeWalBeforeOpen)
                        && self
                            .durable_consumed_bundles
                            .contains(&self.pub_bundle.bundle_id)
                    {
                        return Err(format!(
                            "WAL_NONCE_REUSE_BLOCKED: bundle {} already consumed in durable WAL",
                            self.pub_bundle.bundle_id
                        ));
                    }
                    if self.rules.has(RuleId::EchoBindsKeySlotAndCtx) {
                        for s in 0..n_slots {
                            let expected_comm = compute_slot_nonce_poseidon_commitment(
                                self.transcript.key_slot_tag,
                                self.pub_bundle.bundle_id,
                                my_id,
                                s as u32,
                                &self.nonce_share.y_shares[s],
                                &self.nonce_share.y_salts[s],
                            )?;
                            if self
                                .pub_bundle
                                .nonce_poseidon_commitments
                                .get(s)
                                .and_then(|m| m.get(&my_id))
                                != Some(&expected_comm)
                            {
                                return Err(
                                    "CROSS_KEY_SLOT_BUNDLE_CONFUSION_BLOCKED: bundle key_slot_tag mismatch"
                                        .into(),
                                );
                            }
                        }
                    }

                    let mut rng = derive_step_rng(
                        b"online-hs",
                        &self.session_id,
                        my_id,
                        self.step_no,
                        input.step_entropy,
                    )?;
                    let mut actions = Vec::with_capacity(t - 1);
                    for s in 1..t {
                        let peer = self.signer_set[(my_pos + s) % t];
                        let mut kem_seed = [0u8; 32];
                        let mut sig_seed = [0u8; 32];
                        rng.fill(&mut kem_seed);
                        rng.fill(&mut sig_seed);
                        let (msg, pend) = initiate_handshake_half_seeded(
                            &self.chain_id,
                            self.exec_epoch,
                            self.session_id,
                            &self.local_ident,
                            &self.peer_pubs[&peer],
                            &kem_seed,
                            &sig_seed,
                        )?;
                        kem_seed.zeroize();
                        sig_seed.zeroize();
                        let wire = encode_handshake_wire(&msg)?;
                        self.pendings.insert(peer, pend);
                        actions.push(ProtocolAction::SendDirect {
                            to: peer,
                            channel: CH_SANS_IO_MPC,
                            payload: wire,
                        });
                    }
                    self.stage = HandshakeDriverStage::WaitHandshakes;
                    let barrier = WalBarrierKind::ReservePresigBundle {
                        key_slot: self.transcript.key_slot_tag,
                        exec_epoch: self.exec_epoch,
                        bundle_id: self.pub_bundle.bundle_id,
                    };
                    Ok(StepEffects::gated_by_wal(barrier, actions, self.rules))
                }
                HandshakeDriverStage::WaitHandshakes => {
                    let peer = input.from_peer.ok_or("EXPECTED_ONLINE_HS_FRAME")?;
                    if peer == my_id || !self.signer_set.contains(&peer) {
                        return Err("INVALID_ONLINE_HS_PEER".into());
                    }
                    match decode_mpc_wire(input.wire_frame)? {
                        DecodedMpcWire::Aead(early) => {
                            if early.sender != peer
                                || early.receiver != my_id
                                || early.round == 0
                                || self.early_aead_frames.len() >= 16 * t
                            {
                                return Err("INVALID_EARLY_ONLINE_AEAD_FRAME".into());
                            }
                            self.early_aead_frames.push((peer, early));
                            return Ok(StepEffects::none());
                        }
                        DecodedMpcWire::Handshake(hs) => {
                            if self.in_hs.contains_key(&peer) {
                                return Err("DUPLICATE_ONLINE_HS_PEER".into());
                            }
                            self.in_hs.insert(peer, hs);
                        }
                    }
                    if self.in_hs.len() < t - 1 {
                        return Ok(StepEffects::none());
                    }

                    let mut links = BTreeMap::new();
                    for &p in &self.signer_set {
                        if p == my_id {
                            continue;
                        }
                        let pend = self.pendings.remove(&p).unwrap();
                        let inc = self.in_hs.remove(&p).unwrap();
                        let link = finalize_handshake_half(
                            pend,
                            &self.local_ident,
                            &self.peer_pubs[&p],
                            &inc,
                        )?;
                        links.insert(p, link);
                    }

                    let mut base_rng = derive_step_rng(
                        b"online-mpc-core",
                        &self.session_id,
                        my_id,
                        self.step_no,
                        input.step_entropy,
                    )?;
                    let mut eng_seed = Zeroizing::new([0u8; 32]);
                    base_rng.fill(&mut *eng_seed);
                    let engine_rng = ChaCha20Rng::from_seed(*eng_seed);
                    let shared = Arc::new(Mutex::new(AeadRoundSharedState {
                        my_id,
                        rng: base_rng,
                        next_round_no: 0,
                        transcript_hash: [0u8; 32],
                        pending_request: None,
                        completed_response: None,
                    }));
                    let handle = SansIoRoundHandle {
                        shared: Arc::clone(&shared),
                        default_domain: DOMAIN_ONLINE_MPC,
                    };
                    // The coroutine consumes this bundle. A completed party must not retain a copy.
                    let nonce_share = ReplicaNonceBundleShare {
                        bundle_id: self.nonce_share.bundle_id,
                        y_shares: std::mem::take(&mut self.nonce_share.y_shares),
                        y_salts: std::mem::take(&mut self.nonce_share.y_salts),
                    };
                    let fut = Box::pin(run_online_sign_coroutine(
                        self.chain_id.clone(),
                        self.session_id,
                        self.transcript.clone(),
                        self.replica.clone(),
                        self.pub_bundle.clone(),
                        nonce_share,
                        self.signer_set.clone(),
                        Arc::clone(&self.local_ident),
                        self.roster_pks.clone(),
                        self.msg.clone(),
                        self.ctx.clone(),
                        self.rules,
                        self.fault_cfg.clone(),
                        Arc::clone(&self.telemetry),
                        engine_rng,
                        handle,
                    ));
                    let mut drv = SansIoAeadCoroutineDriver::new(
                        my_id,
                        self.signer_set.clone(),
                        links,
                        shared,
                        std::mem::take(&mut self.early_aead_frames),
                        fut,
                    );
                    let eff = drv.poll_and_progress(self.rules)?;
                    self.stage = if drv.done {
                        HandshakeDriverStage::Done
                    } else {
                        self.driver = Some(drv);
                        HandshakeDriverStage::Running
                    };
                    Ok(eff)
                }
                HandshakeDriverStage::Running => {
                    let peer = input.from_peer.ok_or("EXPECTED_ONLINE_AEAD_FRAME")?;
                    let DecodedMpcWire::Aead(frame) = decode_mpc_wire(input.wire_frame)? else {
                        return Err("UNEXPECTED_HANDSHAKE_IN_RUNNING_ONLINE".into());
                    };
                    let drv = self.driver.as_mut().ok_or("MISSING_ONLINE_DRIVER")?;
                    let eff = drv.ingest_inbound_aead(
                        &self.session_id,
                        self.step_no,
                        input.step_entropy,
                        peer,
                        frame,
                        self.rules,
                    )?;
                    if drv.done {
                        self.driver = None;
                        self.stage = HandshakeDriverStage::Done;
                    }
                    Ok(eff)
                }
                HandshakeDriverStage::Done => Err("ONLINE_STATE_MACHINE_ALREADY_DONE".into()),
            }
        })
    }
}

// ============================================================================
// 5. Unified Production Sans-I/O Module-MP12 Trapdoor DKG & Reshare
// ============================================================================

#[derive(Clone, Debug, Cbor)]
struct TrapdoorAttestPayload {
    #[cbor(key = 1)]
    mpk_digest: ByteArray<32>,
    #[cbor(key = 2)]
    share_commitment: ByteArray<32>,
    #[cbor(key = 3)]
    signature: ByteBuf,
}

enum TrapdoorCeremonyMode {
    FreshDkg,
    ReshareInteractive {
        expected_mpk: TkdIbeMasterPublicKeyV3,
        old_quorum: Vec<NodeId>,
        old_replica_if_dealer: Option<Box<ReplicaTkdShare>>,
        finalized_anchors: BTreeMap<NodeId, ByteArray<32>>,
    },
    ReshareFromPackages {
        expected_mpk: TkdIbeMasterPublicKeyV3,
        old_quorum: Vec<NodeId>,
        old_pub_ids: BTreeMap<NodeId, MpcPeerPublicIdentity>,
        packages: BTreeMap<NodeId, SealedTrapdoorResharePackage>,
        finalized_anchors: BTreeMap<NodeId, ByteArray<32>>,
    },
}

struct SansIoTrapdoorChannel {
    local_id: NodeId,
    member_ids: Vec<NodeId>,
    rng: ChaCha20Rng,
    handle: SansIoRoundHandle,
}

impl AsyncTrapdoorMpcChannel for SansIoTrapdoorChannel {
    fn local_id(&self) -> NodeId {
        self.local_id
    }

    fn member_ids(&self) -> &[NodeId] {
        &self.member_ids
    }

    fn rng_mut(&mut self) -> &mut ChaCha20Rng {
        &mut self.rng
    }

    fn transcript_binding(&self) -> ([u8; 32], u64) {
        let st = self.handle.shared.lock().unwrap();
        (st.transcript_hash, st.next_round_no)
    }

    async fn exchange_private(
        &mut self,
        phase: u8,
        out: Vec<Zeroizing<Vec<u8>>>,
    ) -> Result<Vec<Zeroizing<Vec<u8>>>, String> {
        if out.len() != self.member_ids.len() {
            return Err("AEAD_EXCHANGE_OUT_LEN_MISMATCH".into());
        }
        let mut map = BTreeMap::new();
        for (&peer, mut payload) in self.member_ids.iter().zip(out.into_iter()) {
            map.insert(peer, core::mem::take(&mut *payload));
        }
        let mut recv_map = self
            .handle
            .exchange_custom_round(DOMAIN_TKD_DKG_MPC, phase, None, map)
            .await?;
        // The driver mixed the inbound steps' entropy into the shared RNG during this round.
        self.rng = self.handle.fork_rng();
        let mut ordered = Vec::with_capacity(self.member_ids.len());
        for &peer in &self.member_ids {
            ordered.push(
                recv_map
                    .remove(&peer)
                    .ok_or("MISSING_TKD_PRIVATE_ROUND_PEER")?,
            );
        }
        Ok(ordered)
    }

    async fn broadcast_public(&mut self, phase: u8, payload: &[u8]) -> Result<Vec<Vec<u8>>, String> {
        let fanout = vec![Zeroizing::new(payload.to_vec()); self.member_ids.len()];
        let recv = self.exchange_private(phase, fanout).await?;
        let rows: Vec<Vec<u8>> = recv.into_iter().map(|z| z.to_vec()).collect();
        let mut st = self.handle.shared.lock().unwrap();
        let mut h = Sha3_256::new();
        h.update(b"RTA-TKD-MP12-ECHO-V3|");
        h.update(st.transcript_hash);
        h.update(st.next_round_no.to_be_bytes());
        h.update([phase]);
        for item in &rows {
            h.update((item.len() as u64).to_be_bytes());
            h.update(item);
        }
        st.transcript_hash = h.finalize().into();
        Ok(rows)
    }
}

/// Production Sans-I/O dealerless Module-MP12 lattice trapdoor DKG & MPK-invariant cross-epoch
/// reshare state machine (`RTA-REFACTOR-TKD-V3` & `RTA-CN-UPGRADE` §3.1).
///
/// Executes the exact dealerless `U[-2, 2]` (`mod 5`) random-square bit-rejection sampler,
/// `12 x 12` `F_{P_2}` Schur-complement factor `[L_R]` CRT MPC, active-secure bounded Gaussian
/// perturbation pool generation, `Y_R == G - B` consistency checks, `ML-KEM-768` + `ML-DSA-65`
/// zero-norm-growth cross-epoch reshare verification, and [`WalBarrierKind::CommitDkgShareRoot`]-gated
/// committee anchor attestations.
pub struct TrapdoorDkgStateMachine {
    chain_id: String,
    ceremony_id: u64,
    epoch: u64,
    threshold: usize,
    pool_slots: usize,
    session_id: [u8; 32],
    roster: Vec<NodeId>,
    local_ident: Arc<MpcPeerPrivateIdentity>,
    peer_pubs: BTreeMap<NodeId, MpcPeerPublicIdentity>,
    prf_book: PairwisePrfBook,
    independent_stark_openings: bool,
    mode: Option<TrapdoorCeremonyMode>,
    is_reshare_phase: bool,
    rules: RuleMask,
    stage: HandshakeDriverStage,
    step_no: u64,
    pendings: BTreeMap<NodeId, PendingHandshakeHalf>,
    in_hs: BTreeMap<NodeId, MpcAeadHandshakeMsg>,
    early_aead_frames: Vec<(NodeId, AeadRoundFrame)>,
    driver: Option<SansIoAeadCoroutineDriver>,
}

impl TrapdoorDkgStateMachine {
    /// Creates a fresh dealerless Module-MP12 Genesis Trapdoor DKG state machine (`pool_slots = 1`).
    ///
    /// With `independent_stark_openings = false`, nothing proves that a peer's anchor matches its
    /// share. Pass `false` only if the caller owns every party and runs
    /// [`crate::tkd_trapdoor_dkg::verify_joint_mp12_material`] on the outputs.
    #[allow(clippy::too_many_arguments)]
    pub fn new_dkg(
        chain_id: &str,
        ceremony_id: u64,
        epoch: u64,
        threshold: usize,
        rho_a_context: [u8; 32],
        roster: Vec<NodeId>,
        local_ident: MpcPeerPrivateIdentity,
        peer_pubs: BTreeMap<NodeId, MpcPeerPublicIdentity>,
        independent_stark_openings: bool,
    ) -> Result<Self, String> {
        let mut h = Sha3_256::new();
        h.update(b"RTA-SANS-IO-TKD-DKG-V1|");
        h.update((chain_id.len() as u32).to_be_bytes());
        h.update(chain_id.as_bytes());
        h.update(ceremony_id.to_be_bytes());
        h.update(epoch.to_be_bytes());
        h.update(rho_a_context);
        h.update((threshold as u32).to_be_bytes());
        h.update((roster.len() as u32).to_be_bytes());
        for &id in &roster {
            h.update(id.to_be_bytes());
        }
        let session_id: [u8; 32] = h.finalize().into();
        Self::new_dkg_with_options(
            chain_id,
            ceremony_id,
            epoch,
            threshold,
            1,
            session_id,
            roster,
            local_ident,
            peer_pubs,
            PairwisePrfBook {
                peer_seeds: BTreeMap::new(),
            },
            independent_stark_openings,
        )
    }

    /// Creates a fresh dealerless Module-MP12 Genesis Trapdoor DKG state machine with explicit
    /// `pool_slots`, `session_id`, pre-seeded `PairwisePrfBook`, and optional per-member
    /// `TkdAnchorBatchAir` STARK opening verification.
    #[allow(clippy::too_many_arguments)]
    pub fn new_dkg_with_options(
        chain_id: &str,
        ceremony_id: u64,
        epoch: u64,
        threshold: usize,
        pool_slots: usize,
        session_id: [u8; 32],
        roster: Vec<NodeId>,
        local_ident: MpcPeerPrivateIdentity,
        peer_pubs: BTreeMap<NodeId, MpcPeerPublicIdentity>,
        prf_book: PairwisePrfBook,
        independent_stark_openings: bool,
    ) -> Result<Self, String> {
        if !(2..roster.len()).contains(&threshold)
            || pool_slots == 0
            || roster[0] == 0
            || roster.windows(2).any(|w| w[0] >= w[1])
            || !roster.contains(&local_ident.node_id)
            || !roster.iter().all(|id| peer_pubs.contains_key(id))
            || session_id == [0u8; 32]
        {
            return Err("INVALID_SANS_IO_TRAPDOOR_DKG_CONFIG".into());
        }
        mp12_offline_privacy(roster.len(), threshold)?;

        Ok(Self {
            chain_id: chain_id.to_string(),
            ceremony_id,
            epoch,
            threshold,
            pool_slots,
            session_id,
            roster,
            local_ident: Arc::new(local_ident),
            peer_pubs,
            prf_book,
            independent_stark_openings,
            mode: Some(TrapdoorCeremonyMode::FreshDkg),
            is_reshare_phase: false,
            rules: RuleMask::ALL_ENABLED,
            stage: HandshakeDriverStage::Init,
            step_no: 0,
            pendings: BTreeMap::new(),
            in_hs: BTreeMap::new(),
            early_aead_frames: Vec::new(),
            driver: None,
        })
    }

    /// Configures interactive MPK-invariant cross-epoch resharing when `old_quorum ⊆ roster`,
    /// exchanging `ML-KEM-768` + `ML-DSA-65` [`SealedTrapdoorResharePackage`]s over Round 1 AEAD
    /// links before running the new epoch's `[L_R]` + Gaussian perturbation pool ceremony.
    ///
    /// The first `expected_mpk.threshold` candidates deal. Only these members need an old share
    /// matching `finalized_anchors`. See [`Self::new_dkg`] for `independent_stark_openings`.
    #[allow(clippy::too_many_arguments)]
    pub fn new_reshare(
        chain_id: &str,
        ceremony_id: u64,
        new_epoch: u64,
        new_threshold: usize,
        expected_mpk: TkdIbeMasterPublicKeyV3,
        roster: Vec<NodeId>,
        mut old_quorum: Vec<NodeId>,
        old_replica_if_dealer: Option<Box<ReplicaTkdShare>>,
        finalized_anchors: BTreeMap<NodeId, ByteArray<32>>,
        local_ident: MpcPeerPrivateIdentity,
        peer_pubs: BTreeMap<NodeId, MpcPeerPublicIdentity>,
        independent_stark_openings: bool,
    ) -> Result<Self, String> {
        let my_id = local_ident.node_id;
        if new_epoch < 2
            || new_threshold < 2
            || new_threshold > MAX_TKD_THRESHOLD
            || new_threshold >= roster.len()
            || roster.len() > 31
            || !(2..=MAX_TKD_THRESHOLD).contains(&expected_mpk.threshold)
            || old_quorum.len() < expected_mpk.threshold
            || old_quorum[0] == 0
            || old_quorum.windows(2).any(|w| w[0] >= w[1])
        {
            return Err("INVALID_SANS_IO_TRAPDOOR_OLD_QUORUM".into());
        }
        old_quorum.truncate(expected_mpk.threshold);
        if !old_quorum.iter().all(|id| roster.contains(id)) {
            return Err("INVALID_SANS_IO_TRAPDOOR_OLD_QUORUM".into());
        }
        if old_quorum.contains(&my_id) && old_replica_if_dealer.is_none() {
            return Err("MISSING_OLD_TRAPDOOR_SHARE_FOR_DEALER".into());
        }
        if !old_quorum
            .iter()
            .all(|id| finalized_anchors.contains_key(id))
        {
            return Err("MISSING_FINALIZED_ANCHOR_FOR_RESHARE_DEALER".into());
        }
        if old_quorum.contains(&my_id) {
            let old_rep = old_replica_if_dealer
                .as_deref()
                .ok_or("MISSING_OLD_TRAPDOOR_SHARE_FOR_DEALER")?;
            if old_rep.mpk.rho_a != expected_mpk.rho_a
                || old_rep.mpk.b_packed != expected_mpk.b_packed
                || old_rep.mpk.mpk_digest != expected_mpk.mpk_digest
                || old_rep.node_id != my_id
                || old_rep.epoch.checked_add(1) != Some(new_epoch)
            {
                return Err("OLD_QUORUM_MPK_MISMATCH".into());
            }
            let header = rta_core::pq_tkd::tkd_epoch_header(old_rep)?;
            let verified = rta_core::pq_tkd::verify_tkd_vault_bytes_and_anchor_commitment(
                old_rep.epoch,
                my_id,
                &header,
            )?;
            if !rta_ct::ct_eq_slice(&*finalized_anchors[&my_id], &verified) {
                return Err("UNPINNED_RESHARE_DEALER_ANCHOR".into());
            }
        }

        let mut h = Sha3_256::new();
        h.update(b"RTA-SANS-IO-TKD-RESHARE-V1|");
        h.update((chain_id.len() as u32).to_be_bytes());
        h.update(chain_id.as_bytes());
        h.update(ceremony_id.to_be_bytes());
        h.update(new_epoch.to_be_bytes());
        h.update(&*expected_mpk.mpk_digest);
        h.update((new_threshold as u32).to_be_bytes());
        h.update((roster.len() as u32).to_be_bytes());
        for &id in &roster {
            h.update(id.to_be_bytes());
        }
        h.update((old_quorum.len() as u32).to_be_bytes());
        for &id in &old_quorum {
            h.update(id.to_be_bytes());
        }
        let session_id: [u8; 32] = h.finalize().into();

        let mut sm = Self::new_dkg_with_options(
            chain_id,
            ceremony_id,
            new_epoch,
            new_threshold,
            1,
            session_id,
            roster,
            local_ident,
            peer_pubs,
            PairwisePrfBook {
                peer_seeds: BTreeMap::new(),
            },
            independent_stark_openings,
        )?;
        sm.mode = Some(TrapdoorCeremonyMode::ReshareInteractive {
            expected_mpk,
            old_quorum,
            old_replica_if_dealer,
            finalized_anchors,
        });
        sm.is_reshare_phase = true;
        Ok(sm)
    }

    /// Configures cross-epoch MPK-invariant resharing for an arbitrary (potentially disjoint)
    /// incoming committee from pre-sealed outgoing quorum [`SealedTrapdoorResharePackage`]s.
    #[allow(clippy::too_many_arguments)]
    pub fn new_reshare_from_packages(
        chain_id: &str,
        ceremony_id: u64,
        new_epoch: u64,
        new_threshold: usize,
        pool_slots: usize,
        session_id: [u8; 32],
        expected_mpk: TkdIbeMasterPublicKeyV3,
        roster: Vec<NodeId>,
        old_quorum: Vec<NodeId>,
        old_pub_ids: BTreeMap<NodeId, MpcPeerPublicIdentity>,
        packages: BTreeMap<NodeId, SealedTrapdoorResharePackage>,
        finalized_anchors: BTreeMap<NodeId, ByteArray<32>>,
        local_ident: MpcPeerPrivateIdentity,
        peer_pubs: BTreeMap<NodeId, MpcPeerPublicIdentity>,
        prf_book: PairwisePrfBook,
        independent_stark_openings: bool,
    ) -> Result<Self, String> {
        if new_epoch < 2
            || new_threshold < 2
            || new_threshold > MAX_TKD_THRESHOLD
            || new_threshold >= roster.len()
            || roster.len() > 31
            || !(2..=MAX_TKD_THRESHOLD).contains(&expected_mpk.threshold)
            || old_quorum.len() != expected_mpk.threshold
            || old_quorum[0] == 0
            || old_quorum.windows(2).any(|w| w[0] >= w[1])
            || !old_quorum.iter().all(|id| {
                old_pub_ids.contains_key(id)
                    && packages.contains_key(id)
                    && finalized_anchors.contains_key(id)
            })
        {
            return Err("INVALID_SANS_IO_TRAPDOOR_RESHARE_PACKAGES".into());
        }
        let mut sm = Self::new_dkg_with_options(
            chain_id,
            ceremony_id,
            new_epoch,
            new_threshold,
            pool_slots,
            session_id,
            roster,
            local_ident,
            peer_pubs,
            prf_book,
            independent_stark_openings,
        )?;
        sm.mode = Some(TrapdoorCeremonyMode::ReshareFromPackages {
            expected_mpk,
            old_quorum,
            old_pub_ids,
            packages,
            finalized_anchors,
        });
        sm.is_reshare_phase = true;
        Ok(sm)
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_trapdoor_dkg_coroutine(
    chain_id: String,
    ceremony_id: u64,
    epoch: u64,
    threshold: usize,
    pool_slots: usize,
    session_id: [u8; 32],
    roster: Vec<NodeId>,
    local_ident: Arc<MpcPeerPrivateIdentity>,
    peer_pubs: BTreeMap<NodeId, MpcPeerPublicIdentity>,
    prf_book: PairwisePrfBook,
    custody: Custody,
    mode: TrapdoorCeremonyMode,
    mut ch: SansIoTrapdoorChannel,
) -> Result<CoroutineFinish, String> {
    let my_id = local_ident.node_id;
    let n = roster.len();

    let (expected_reshare_mpk, epoch_out) = match mode {
        TrapdoorCeremonyMode::FreshDkg => {
            let out = participant_dkg_async(
                &mut ch,
                epoch,
                threshold,
                pool_slots,
                prf_book,
                None,
                custody,
            )
            .await?;
            (None, out)
        }
        TrapdoorCeremonyMode::ReshareInteractive {
            expected_mpk,
            old_quorum,
            old_replica_if_dealer,
            finalized_anchors,
        } => {
            let mut wire_out: Vec<Zeroizing<Vec<u8>>> = Vec::with_capacity(n);
            if old_quorum.contains(&my_id) {
                let old_rep = old_replica_if_dealer
                    .as_deref()
                    .ok_or("MISSING_OLD_DEALER_REPLICA")?;
                let (mut pkgs, _) = seal_reshare_dealer_packages(
                    &chain_id,
                    session_id,
                    &expected_mpk,
                    my_id,
                    old_rep,
                    &finalized_anchors,
                    &local_ident,
                    epoch,
                    threshold,
                    &roster,
                    &peer_pubs,
                    ch.rng_mut(),
                )?;
                for &peer in &roster {
                    let pkg = pkgs.remove(&peer).unwrap();
                    let raw = cbor2::to_canonical_vec(&Some(pkg)).map_err(|e| e.to_string())?;
                    wire_out.push(Zeroizing::new(raw));
                }
            } else {
                let none_raw =
                    cbor2::to_canonical_vec(&Option::<SealedTrapdoorResharePackage>::None)
                        .map_err(|e| e.to_string())?;
                for _ in &roster {
                    wire_out.push(Zeroizing::new(none_raw.clone()));
                }
            }
            let incoming = ch.exchange_private(90, wire_out).await?;
            let mut pkgs_for_me = BTreeMap::new();
            for (&sender, raw) in roster.iter().zip(incoming.iter()) {
                let opt: Option<SealedTrapdoorResharePackage> = cbor2::from_slice(raw)
                    .map_err(|e| format!("BAD_RESHARE_PKG_CBOR_FROM_{sender}:{e}"))?;
                if old_quorum.contains(&sender) {
                    let pkg = opt.ok_or_else(|| format!("MISSING_RESHARE_PKG_FROM_{sender}"))?;
                    pkgs_for_me.insert(sender, pkg);
                } else if opt.is_some() {
                    return Err(format!("UNEXPECTED_RESHARE_PKG_FROM_NON_DEALER_{sender}"));
                }
            }
            let old_pubs: BTreeMap<NodeId, MpcPeerPublicIdentity> = old_quorum
                .iter()
                .map(|&id| (id, peer_pubs[&id].clone()))
                .collect();
            let out = combine_packages_and_finalize_reshare_async(
                &mut ch,
                &chain_id,
                &session_id,
                &expected_mpk,
                &old_quorum,
                &old_pubs,
                &pkgs_for_me,
                &finalized_anchors,
                &local_ident,
                epoch,
                threshold,
                pool_slots,
                &roster,
                prf_book,
                custody,
            )
            .await?;
            (Some(expected_mpk), out)
        }
        TrapdoorCeremonyMode::ReshareFromPackages {
            expected_mpk,
            old_quorum,
            old_pub_ids,
            packages,
            finalized_anchors,
        } => {
            let out = combine_packages_and_finalize_reshare_async(
                &mut ch,
                &chain_id,
                &session_id,
                &expected_mpk,
                &old_quorum,
                &old_pub_ids,
                &packages,
                &finalized_anchors,
                &local_ident,
                epoch,
                threshold,
                pool_slots,
                &roster,
                prf_book,
                custody,
            )
            .await?;
            (Some(expected_mpk), out)
        }
    };

    let mpk = epoch_out.mpk;
    if let Some(ref expected) = expected_reshare_mpk {
        if expected.b_packed != mpk.b_packed || expected.rho_a != mpk.rho_a {
            return Err("TKD_RESHARE_MPK_INVARIANCE_VIOLATED".into());
        }
    }

    let share_comm = *epoch_out
        .all_member_commitments
        .get(&my_id)
        .ok_or("MISSING_LOCAL_TKD_ANCHOR_COMMITMENT")?;
    let mut sig_seed = Zeroizing::new([0u8; 32]);
    ch.rng_mut().fill(&mut *sig_seed);
    let mut attest_msg = [0u8; 64];
    attest_msg[..32].copy_from_slice(&*mpk.mpk_digest);
    attest_msg[32..].copy_from_slice(&share_comm);
    let sig = local_ident.sign_context_with_seed(&sig_seed, TKD_MPK_ATTEST_CTX, &attest_msg)?;
    let my_attest = TrapdoorAttestPayload {
        mpk_digest: mpk.mpk_digest,
        share_commitment: ByteArray::new(share_comm),
        signature: ByteBuf::from(sig.to_vec()),
    };
    let raw_attest = cbor2::to_canonical_vec(&my_attest).map_err(|e| e.to_string())?;
    let attest_fanout: BTreeMap<NodeId, Vec<u8>> =
        roster.iter().map(|&id| (id, raw_attest.clone())).collect();
    let commit_barrier = WalBarrierKind::CommitDkgShareRoot {
        ceremony_id,
        key_slot: 3,
        epoch,
        share_commitment: share_comm,
    };
    let attest_in = ch
        .handle
        .exchange_custom_round(
            DOMAIN_TKD_DKG_MPC,
            99,
            Some(commit_barrier),
            attest_fanout,
        )
        .await?;

    for &id in &roster {
        let row: TrapdoorAttestPayload = cbor2::from_slice(&attest_in[&id])
            .map_err(|e| format!("BAD_TKD_ATTEST_CBOR:{e}"))?;
        if row.mpk_digest != mpk.mpk_digest
            || *row.share_commitment != epoch_out.all_member_commitments[&id]
        {
            return Err(format!("TKD_MPK_OR_COMMITMENT_DIVERGENCE:{id}"));
        }
        if id != my_id {
            let raw_sig: [u8; SIG_BYTES] = row
                .signature
                .as_slice()
                .try_into()
                .map_err(|_| "INVALID_TKD_ATTEST_SIG_LEN".to_string())?;
            let pk = rta_core::fast_mldsa::cached_ml_dsa_65_pk(&*peer_pubs[&id].auth_pk)
                .map_err(|_| "INVALID_PEER_AUTH_PK".to_string())?;
            let mut peer_msg = [0u8; 64];
            peer_msg[..32].copy_from_slice(&*row.mpk_digest);
            peer_msg[32..].copy_from_slice(&*row.share_commitment);
            if !pk.verify(&peer_msg, &raw_sig, TKD_MPK_ATTEST_CTX) {
                return Err(format!("TKD_ATTEST_SIG_VERIFY_FAILED:{id}"));
            }
        }
    }

    Ok((
        None,
        vec![ProtocolAction::Completed(ProtocolOutput::TrapdoorDkg {
            node_id: my_id,
            mpk,
            share_commitment: share_comm,
            replica_share: Box::new(epoch_out.replica_share),
            all_member_commitments: epoch_out.all_member_commitments,
        })],
    ))
}

#[allow(clippy::too_many_arguments)]
async fn combine_packages_and_finalize_reshare_async(
    ch: &mut SansIoTrapdoorChannel,
    chain_id: &str,
    session_id: &[u8; 32],
    expected_mpk: &TkdIbeMasterPublicKeyV3,
    old_quorum: &[NodeId],
    old_pub_ids: &BTreeMap<NodeId, MpcPeerPublicIdentity>,
    packages: &BTreeMap<NodeId, SealedTrapdoorResharePackage>,
    finalized_anchors: &BTreeMap<NodeId, ByteArray<32>>,
    local_ident: &MpcPeerPrivateIdentity,
    new_epoch: u64,
    new_threshold: usize,
    pool_slots: usize,
    roster: &[NodeId],
    prf_book: PairwisePrfBook,
    custody: Custody,
) -> Result<crate::tkd_trapdoor_dkg::DistributedMp12EpochMemberOut, String> {
    let my_id = local_ident.node_id;
    let old_lams = lagrange_mp12_at_zero(old_quorum)?;
    let mut r_j: Box<[[[u32; MP12_N]; TKD_M1_MP12]; TKD_M0_MP12]> =
        vec![[[0u32; MP12_N]; TKD_M1_MP12]; TKD_M0_MP12]
            .into_boxed_slice()
            .try_into()
            .unwrap();
    let mut roots_concat = Vec::with_capacity(old_quorum.len() * 32);

    for &old_id in old_quorum {
        let pkg = packages
            .get(&old_id)
            .ok_or_else(|| format!("MISSING_RESHARE_PACKAGE_FROM_{old_id}"))?;
        let old_pub = old_pub_ids
            .get(&old_id)
            .ok_or_else(|| format!("MISSING_OLD_PUB_IDENTITY_{old_id}"))?;
        let (mut sub_polys, dealer_root, _) = verify_and_decrypt_reshare_package(
            chain_id,
            session_id,
            expected_mpk,
            new_epoch,
            new_threshold,
            old_id,
            old_pub,
            my_id,
            local_ident,
            finalized_anchors,
            pkg,
        )?;
        roots_concat.extend_from_slice(&dealer_root);
        let lam = old_lams[&old_id];
        for l in 0..TKD_M0_MP12 {
            for c in 0..TKD_M1_MP12 {
                let p = &sub_polys[l * TKD_M1_MP12 + c];
                for m in 0..MP12_N {
                    r_j[l][c][m] = add_mp12_fast(r_j[l][c][m], mul_fast_mp12(lam, p.0[m]));
                }
            }
        }
        sub_polys.zeroize();
    }

    // Confirm unanimous dealer polynomial commitments across all incoming committee members:
    let all_roots = ch.broadcast_public(91, &roots_concat).await?;
    if all_roots.len() != roster.len()
        || all_roots
            .iter()
            .any(|peer_r| peer_r.as_slice() != roots_concat.as_slice())
    {
        return Err("RESHARE_DEALER_COMMITMENT_EQUIVOCATION_DETECTED".into());
    }

    let mut target_mpk = expected_mpk.clone();
    target_mpk.threshold = new_threshold;
    target_mpk.num_parties = roster.len();
    target_mpk.dealer_count = old_quorum.len();

    let b_polys = unpack_poly_vec_mp12_30(&expected_mpk.b_packed, TKD_K_MP12 * TKD_M1_MP12)?;
    let mut b_ntt_vec = vec![[NttPolyMp12::ZERO; TKD_M1_MP12]; TKD_K_MP12];
    for r in 0..TKD_K_MP12 {
        for c in 0..TKD_M1_MP12 {
            b_ntt_vec[r][c] = b_polys[r * TKD_M1_MP12 + c].ntt();
        }
    }
    let b_ntt_arr: Box<[[NttPolyMp12; TKD_M1_MP12]; TKD_K_MP12]> =
        b_ntt_vec.into_boxed_slice().try_into().unwrap();

    finalize_epoch_async(
        ch,
        new_epoch,
        new_threshold,
        pool_slots,
        target_mpk,
        &b_ntt_arr,
        r_j,
        prf_book,
        custody,
    )
    .await
}

impl SansIoParty for TrapdoorDkgStateMachine {
    fn local_id(&self) -> NodeId {
        self.local_ident.node_id
    }

    fn phase(&self) -> ProtocolPhase {
        if self.is_reshare_phase {
            ProtocolPhase::Reshare
        } else {
            ProtocolPhase::Keygen
        }
    }

    fn is_complete(&self) -> bool {
        self.stage == HandshakeDriverStage::Done
    }

    fn step(&mut self, input: StepInput<'_>) -> Result<StepEffects, String> {
        let _hw = rta_ct::hw::HardwareCtGuard::enter();
        rta_ct::wiped!(65536, {
            self.step_no += 1;
            let my_id = self.local_ident.node_id;
            let n = self.roster.len();
            let my_pos = self.roster.binary_search(&my_id).unwrap();

            match self.stage {
                HandshakeDriverStage::Init => {
                    if input.from_peer.is_some() {
                        return Err("UNEXPECTED_TKD_FRAME_BEFORE_INIT".into());
                    }
                    let mut rng = derive_step_rng(
                        b"tkd-dkg-hs",
                        &self.session_id,
                        my_id,
                        self.step_no,
                        input.step_entropy,
                    )?;
                    let mut actions = Vec::with_capacity(n - 1);
                    for s in 1..n {
                        let peer = self.roster[(my_pos + s) % n];
                        let mut kem_seed = [0u8; 32];
                        let mut sig_seed = [0u8; 32];
                        rng.fill(&mut kem_seed);
                        rng.fill(&mut sig_seed);
                        let (msg, pend) = initiate_handshake_half_seeded(
                            &self.chain_id,
                            self.epoch,
                            self.session_id,
                            &self.local_ident,
                            &self.peer_pubs[&peer],
                            &kem_seed,
                            &sig_seed,
                        )?;
                        kem_seed.zeroize();
                        sig_seed.zeroize();
                        let wire = encode_handshake_wire(&msg)?;
                        self.pendings.insert(peer, pend);
                        actions.push(ProtocolAction::SendDirect {
                            to: peer,
                            channel: CH_SANS_IO_MPC,
                            payload: wire,
                        });
                    }
                    self.stage = HandshakeDriverStage::WaitHandshakes;
                    Ok(StepEffects::immediate(actions))
                }
                HandshakeDriverStage::WaitHandshakes => {
                    let peer = input.from_peer.ok_or("EXPECTED_TKD_HS_FRAME")?;
                    if peer == my_id || !self.roster.contains(&peer) {
                        return Err("INVALID_TKD_HS_PEER".into());
                    }
                    match decode_mpc_wire(input.wire_frame)? {
                        DecodedMpcWire::Aead(early) => {
                            if early.sender != peer
                                || early.receiver != my_id
                                || early.round == 0
                                || self.early_aead_frames.len() >= 16 * n
                            {
                                return Err("INVALID_EARLY_TKD_AEAD_FRAME".into());
                            }
                            self.early_aead_frames.push((peer, early));
                            return Ok(StepEffects::none());
                        }
                        DecodedMpcWire::Handshake(hs) => {
                            if self.in_hs.contains_key(&peer) {
                                return Err("DUPLICATE_TKD_HS_PEER".into());
                            }
                            self.in_hs.insert(peer, hs);
                        }
                    }
                    if self.in_hs.len() < n - 1 {
                        return Ok(StepEffects::none());
                    }

                    let mut links = BTreeMap::new();
                    for &p in &self.roster {
                        if p == my_id {
                            continue;
                        }
                        let pend = self.pendings.remove(&p).unwrap();
                        let inc = self.in_hs.remove(&p).unwrap();
                        let link = finalize_handshake_half(
                            pend,
                            &self.local_ident,
                            &self.peer_pubs[&p],
                            &inc,
                        )?;
                        links.insert(p, link);
                    }

                    let mut h0 = Sha3_256::new();
                    h0.update(b"RTA-TKD-MP12-DKG-START-V3|");
                    h0.update((self.chain_id.len() as u32).to_be_bytes());
                    h0.update(self.chain_id.as_bytes());
                    h0.update(self.epoch.to_be_bytes());
                    h0.update(self.session_id);
                    for &id in &self.roster {
                        h0.update(id.to_be_bytes());
                    }
                    let init_transcript: [u8; 32] = h0.finalize().into();

                    let base_rng = derive_step_rng(
                        b"tkd-dkg-core",
                        &self.session_id,
                        my_id,
                        self.step_no,
                        input.step_entropy,
                    )?;
                    let shared = Arc::new(Mutex::new(AeadRoundSharedState {
                        my_id,
                        rng: base_rng,
                        next_round_no: 0,
                        transcript_hash: init_transcript,
                        pending_request: None,
                        completed_response: None,
                    }));
                    let handle = SansIoRoundHandle {
                        shared: Arc::clone(&shared),
                        default_domain: DOMAIN_TKD_DKG_MPC,
                    };
                    let channel = SansIoTrapdoorChannel {
                        local_id: my_id,
                        member_ids: self.roster.clone(),
                        rng: handle.fork_rng(),
                        handle,
                    };
                    let custody = if self.independent_stark_openings {
                        Custody::Independent
                    } else {
                        Custody::Joint
                    };
                    let mode = self.mode.take().ok_or("MISSING_TKD_CEREMONY_MODE")?;
                    let fut = Box::pin(run_trapdoor_dkg_coroutine(
                        self.chain_id.clone(),
                        self.ceremony_id,
                        self.epoch,
                        self.threshold,
                        self.pool_slots,
                        self.session_id,
                        self.roster.clone(),
                        Arc::clone(&self.local_ident),
                        self.peer_pubs.clone(),
                        std::mem::replace(
                            &mut self.prf_book,
                            PairwisePrfBook {
                                peer_seeds: BTreeMap::new(),
                            },
                        ),
                        custody,
                        mode,
                        channel,
                    ));
                    let mut drv = SansIoAeadCoroutineDriver::new(
                        my_id,
                        self.roster.clone(),
                        links,
                        shared,
                        std::mem::take(&mut self.early_aead_frames),
                        fut,
                    );
                    let eff = drv.poll_and_progress(self.rules)?;
                    self.stage = if drv.done {
                        HandshakeDriverStage::Done
                    } else {
                        self.driver = Some(drv);
                        HandshakeDriverStage::Running
                    };
                    Ok(eff)
                }
                HandshakeDriverStage::Running => {
                    let peer = input.from_peer.ok_or("EXPECTED_TKD_AEAD_FRAME")?;
                    let DecodedMpcWire::Aead(frame) = decode_mpc_wire(input.wire_frame)? else {
                        return Err("UNEXPECTED_HANDSHAKE_IN_RUNNING_TKD".into());
                    };
                    let drv = self.driver.as_mut().ok_or("MISSING_TKD_DRIVER")?;
                    let eff = drv.ingest_inbound_aead(
                        &self.session_id,
                        self.step_no,
                        input.step_entropy,
                        peer,
                        frame,
                        self.rules,
                    )?;
                    if drv.done {
                        self.driver = None;
                        self.stage = HandshakeDriverStage::Done;
                    }
                    Ok(eff)
                }
                HandshakeDriverStage::Done => Err("TKD_STATE_MACHINE_ALREADY_DONE".into()),
            }
        })
    }
}

// ============================================================================
// 6. Sans-I/O `StrongBeacon` Batch Bind & Reveal (`BeaconWorkerStateMachine`)
// ============================================================================

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
enum BeaconWireMessage {
    Acceptance {
        sender: NodeId,
        share_root: ByteArray<32>,
        images: Vec<ByteBuf>,
        receipt_sig: ByteBuf,
    },
    BoundCheck {
        sender: NodeId,
        checks: ByteBuf,
        check_sig: ByteBuf,
    },
    ManifestAndReveal {
        sender: NodeId,
        manifest_sig: ByteBuf,
        committed_seed_set_root: ByteArray<32>,
        reveal_share: BeaconRevealShare,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BeaconStage {
    Init,
    WaitAcceptances,
    WaitBoundChecks,
    WaitReveals,
    Done,
}

/// Computes the canonical `StrongBeacon` `seed_set_root` freezing ordered validator ciphertexts
/// strictly BEFORE threshold reveal shares are released (`RULE_BEACON_COMMIT_BEFORE_SEED_SET`).
pub fn compute_frozen_beacon_seed_set_root(
    chain_id: &str,
    round: u64,
    submissions: &[(NodeId, BeaconPkeCiphertext)],
) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(b"RTA-STRONG-BEACON-SEED-SET-ROOT-V1|");
    h.update((chain_id.len() as u32).to_be_bytes());
    h.update(chain_id.as_bytes());
    h.update(round.to_be_bytes());
    h.update((submissions.len() as u32).to_be_bytes());
    for (validator_id, ct) in submissions {
        h.update(validator_id.to_be_bytes());
        h.update(&*ct.pk_digest);
        h.update(&ct.kem_packed);
        h.update(&*ct.encrypted_seed);
        h.update(&*ct.aead_tag);
    }
    h.finalize().into()
}

/// Pure Sans-I/O `StrongBeacon` worker state machine executing batch acceptance receipts,
/// `PinBeaconCheckChallenge` WAL barrier + masked check publication, manifest signing,
/// `RULE_BEACON_COMMIT_BEFORE_SEED_SET` check + `AdvanceBeaconLiveRound` WAL barrier, and
/// 1-round threshold RLWE seed decryption.
pub struct BeaconWorkerStateMachine {
    chain_id: String,
    params: BeaconBatchParams,
    params_digest: [u8; 32],
    batch_pk_root: [u8; 32],
    transcript_root: [u8; 32],
    target_round: u64,
    round_pk: BeaconRoundPublicKey,
    round_pk_proof: BeaconMerkleProof,
    frozen_seed_set_root: [u8; 32],
    active_submissions: Vec<(NodeId, BeaconPkeCiphertext)>,
    auth_sk_seed: Zeroizing<[u8; 32]>,
    local_ident: MpcPeerPrivateIdentity,
    member_auth_pks: BTreeMap<NodeId, [u8; PK_BYTES]>,
    packed_rounds: BTreeMap<u64, (Vec<u8>, BeaconMerkleProof)>,
    share_root: [u8; 32],
    rules: RuleMask,
    stage: BeaconStage,
    in_accept: BTreeMap<NodeId, (ByteArray<32>, Vec<ByteBuf>, ByteBuf)>,
    in_checks: BTreeMap<NodeId, (ByteBuf, ByteBuf)>,
    in_reveals: BTreeMap<NodeId, (ByteBuf, ByteArray<32>, BeaconRevealShare)>,
    draft_manifest: Option<BeaconPkBatchManifest>,
    pinned_challenge: Option<[u8; 32]>,
}

impl BeaconWorkerStateMachine {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        chain_id: &str,
        params: BeaconBatchParams,
        batch_pk_root: [u8; 32],
        transcript_root: [u8; 32],
        target_round: u64,
        round_pk: BeaconRoundPublicKey,
        round_pk_proof: BeaconMerkleProof,
        frozen_seed_set_root: [u8; 32],
        active_submissions: Vec<(NodeId, BeaconPkeCiphertext)>,
        vault: &BeaconMemberBatchVault,
        auth_sk_seed: [u8; 32],
        member_auth_pks: BTreeMap<NodeId, [u8; PK_BYTES]>,
    ) -> Result<Self, String> {
        Self::build_with_rule_mask(
            chain_id,
            params,
            batch_pk_root,
            transcript_root,
            target_round,
            round_pk,
            round_pk_proof,
            frozen_seed_set_root,
            active_submissions,
            vault,
            auth_sk_seed,
            member_auth_pks,
            RuleMask::ALL_ENABLED,
        )
    }

    #[cfg(any(test, feature = "__internal_rule_drop_audit"))]
    #[allow(clippy::too_many_arguments)]
    pub fn with_rule_mask(
        chain_id: &str,
        params: BeaconBatchParams,
        batch_pk_root: [u8; 32],
        transcript_root: [u8; 32],
        target_round: u64,
        round_pk: BeaconRoundPublicKey,
        round_pk_proof: BeaconMerkleProof,
        frozen_seed_set_root: [u8; 32],
        active_submissions: Vec<(NodeId, BeaconPkeCiphertext)>,
        vault: &BeaconMemberBatchVault,
        auth_sk_seed: [u8; 32],
        member_auth_pks: BTreeMap<NodeId, [u8; PK_BYTES]>,
        rules: RuleMask,
    ) -> Result<Self, String> {
        Self::build_with_rule_mask(
            chain_id,
            params,
            batch_pk_root,
            transcript_root,
            target_round,
            round_pk,
            round_pk_proof,
            frozen_seed_set_root,
            active_submissions,
            vault,
            auth_sk_seed,
            member_auth_pks,
            rules,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn build_with_rule_mask(
        chain_id: &str,
        params: BeaconBatchParams,
        batch_pk_root: [u8; 32],
        transcript_root: [u8; 32],
        target_round: u64,
        round_pk: BeaconRoundPublicKey,
        round_pk_proof: BeaconMerkleProof,
        frozen_seed_set_root: [u8; 32],
        active_submissions: Vec<(NodeId, BeaconPkeCiphertext)>,
        vault: &BeaconMemberBatchVault,
        auth_sk_seed: [u8; 32],
        member_auth_pks: BTreeMap<NodeId, [u8; PK_BYTES]>,
        rules: RuleMask,
    ) -> Result<Self, String> {
        let end_round = params.validate()?;
        if target_round < params.start_round || target_round >= end_round {
            return Err("BEACON_TARGET_ROUND_OUT_OF_RANGE".into());
        }
        if !params.members.contains(&vault.node_id) {
            return Err("BEACON_VAULT_NODE_NOT_IN_MEMBERS".into());
        }
        if !params
            .members
            .iter()
            .all(|id| member_auth_pks.contains_key(id))
        {
            return Err("BEACON_MISSING_MEMBER_AUTH_PK".into());
        }
        let raw_params = cbor2::to_canonical_vec(&params).map_err(|e| e.to_string())?;
        let mut h = Sha3_256::new();
        h.update(b"RTA-BEACON-BATCH-PARAMS-V1|");
        h.update((chain_id.len() as u32).to_be_bytes());
        h.update(chain_id.as_bytes());
        h.update(&raw_params);
        let params_digest: [u8; 32] = h.finalize().into();

        let mut packed_rounds = BTreeMap::new();
        for (r, packed_se, proof) in vault.export_packed_rounds()? {
            packed_rounds.insert(r, (packed_se.to_vec(), proof));
        }
        let local_ident =
            MpcPeerPrivateIdentity::from_seeds(vault.node_id, &auth_sk_seed, &[0x42; 64]);

        Ok(Self {
            chain_id: chain_id.to_string(),
            params,
            params_digest,
            batch_pk_root,
            transcript_root,
            target_round,
            round_pk,
            round_pk_proof,
            frozen_seed_set_root,
            active_submissions,
            auth_sk_seed: Zeroizing::new(auth_sk_seed),
            local_ident,
            member_auth_pks,
            packed_rounds,
            share_root: vault.share_root(),
            rules,
            stage: BeaconStage::Init,
            in_accept: BTreeMap::new(),
            in_checks: BTreeMap::new(),
            in_reveals: BTreeMap::new(),
            draft_manifest: None,
            pinned_challenge: None,
        })
    }

    /// Simulates a late / adaptive validator replacing the last ciphertext AFTER `frozen_seed_set_root`
    /// was already committed (`RULE_BEACON_COMMIT_BEFORE_SEED_SET` adversarial test hook).
    #[cfg(any(test, feature = "__internal_rule_drop_audit"))]
    pub fn replace_active_submissions_post_commit(
        &mut self,
        tampered: Vec<(NodeId, BeaconPkeCiphertext)>,
    ) {
        self.active_submissions = tampered;
    }

    fn acceptance_digest(&self, node: NodeId, share_root: &[u8; 32], img_hashes: &[ByteArray<32>]) -> [u8; 32] {
        let mut h = Sha3_256::new();
        h.update(b"RTA-BEACON-ACCEPT-V1|");
        h.update(self.params_digest);
        h.update(node.to_be_bytes());
        h.update(self.batch_pk_root);
        h.update(self.transcript_root);
        h.update(share_root);
        for d in img_hashes {
            h.update(d.as_ref());
        }
        h.finalize().into()
    }
}

impl SansIoParty for BeaconWorkerStateMachine {
    fn local_id(&self) -> NodeId {
        self.local_ident.node_id
    }

    fn phase(&self) -> ProtocolPhase {
        ProtocolPhase::Beacon
    }

    fn is_complete(&self) -> bool {
        self.stage == BeaconStage::Done
    }

    fn step(&mut self, input: StepInput<'_>) -> Result<StepEffects, String> {
        let _hw = rta_ct::hw::HardwareCtGuard::enter();
        let my_id = self.local_ident.node_id;
        let n = self.params.members.len();

        match self.stage {
            BeaconStage::Init => {
                let sig_seed = input.step_entropy.unwrap_or([0u8; 32]);
                let mut images = Vec::with_capacity(self.params.count as usize);
                for r in self.params.start_round..(self.params.start_round + self.params.count) {
                    let (ref packed_se, _) = self.packed_rounds[&r];
                    images.push(beacon_member_image(
                        &self.chain_id,
                        self.params.batch_id,
                        packed_se,
                    )?);
                }
                let img_hashes: Vec<ByteArray<32>> =
                    images.iter().map(|raw| image_digest(raw)).collect();
                let digest = self.acceptance_digest(my_id, &self.share_root, &img_hashes);
                let sig =
                    self.local_ident
                        .sign_context_with_seed(&sig_seed, BEACON_ACCEPT_CTX, &digest)?;

                self.in_accept.insert(
                    my_id,
                    (
                        ByteArray::new(self.share_root),
                        images.clone(),
                        ByteBuf::from(sig.to_vec()),
                    ),
                );
                let wire = cbor2::to_canonical_vec(&BeaconWireMessage::Acceptance {
                    sender: my_id,
                    share_root: ByteArray::new(self.share_root),
                    images,
                    receipt_sig: ByteBuf::from(sig.to_vec()),
                })
                .map_err(|e| e.to_string())?;
                self.stage = BeaconStage::WaitAcceptances;
                Ok(StepEffects::immediate(vec![ProtocolAction::BroadcastSigned {
                    channel: CH_SANS_IO_BEACON,
                    payload: wire,
                }]))
            }
            BeaconStage::WaitAcceptances => {
                let peer = input.from_peer.ok_or("EXPECTED_BEACON_ACCEPT_FRAME")?;
                if peer == my_id
                    || !self.params.members.contains(&peer)
                    || self.in_accept.contains_key(&peer)
                {
                    return Err("INVALID_OR_DUPLICATE_BEACON_ACCEPT_PEER".into());
                }
                let BeaconWireMessage::Acceptance {
                    sender,
                    share_root,
                    images,
                    receipt_sig,
                } = cbor2::from_slice(input.wire_frame).map_err(|e| format!("BAD_BEACON_ACCEPT:{e}"))?
                else {
                    return Err("EXPECTED_BEACON_ACCEPT_MSG".into());
                };
                if sender != peer || images.len() != self.params.count as usize {
                    return Err("BEACON_ACCEPT_ENVELOPE_MISMATCH".into());
                }
                let img_hashes: Vec<ByteArray<32>> =
                    images.iter().map(|raw| image_digest(raw)).collect();
                let digest = self.acceptance_digest(peer, &*share_root, &img_hashes);
                let raw_sig: [u8; SIG_BYTES] = receipt_sig
                    .as_slice()
                    .try_into()
                    .map_err(|_| "INVALID_BEACON_ACCEPT_SIG_LEN".to_string())?;
                let pk = rta_core::fast_mldsa::cached_ml_dsa_65_pk(&self.member_auth_pks[&peer])
                    .map_err(|_| "INVALID_BEACON_PEER_PK".to_string())?;
                if !pk.verify(&digest, &raw_sig, BEACON_ACCEPT_CTX) {
                    return Err(format!("BEACON_ACCEPT_SIG_VERIFY_FAILED:{peer}"));
                }

                self.in_accept.insert(peer, (share_root, images, receipt_sig));
                if self.in_accept.len() < n {
                    return Ok(StepEffects::none());
                }

                let mut share_roots = BTreeMap::new();
                let mut images_map = BTreeMap::new();
                for &id in &self.params.members {
                    let (sr, imgs, _) = &self.in_accept[&id];
                    share_roots.insert(id, *sr);
                    images_map.insert(id, imgs.clone());
                }
                let mut manifest = rta_core::beacon_pke::beacon_batch_manifest_with_transcript(
                    &self.params,
                    self.batch_pk_root,
                    share_roots,
                    Some(self.transcript_root),
                )?;
                manifest.member_image_digests = rta_core::beacon_pke::verify_beacon_member_images(
                    &self.params,
                    &images_map,
                    &self.batch_pk_root,
                )?;
                let challenge = beacon_binding_challenge(&self.chain_id, &manifest)?;
                self.pinned_challenge = Some(challenge);
                self.draft_manifest = Some(manifest);
                self.in_accept.clear();

                let mut my_checks = Vec::new();
                for r in self.params.start_round..(self.params.start_round + self.params.count) {
                    let (ref packed_se, _) = self.packed_rounds[&r];
                    my_checks.extend_from_slice(&beacon_member_check(&challenge, r, packed_se)?);
                }
                let mut chk_h = Sha3_256::new();
                chk_h.update(BEACON_CHECK_CTX);
                chk_h.update(challenge);
                chk_h.update(my_id.to_be_bytes());
                chk_h.update(&my_checks);
                let chk_digest: [u8; 32] = chk_h.finalize().into();
                let sig_seed = input.step_entropy.unwrap_or([0u8; 32]);
                let chk_sig = self.local_ident.sign_context_with_seed(
                    &sig_seed,
                    BEACON_CHECK_CTX,
                    &chk_digest,
                )?;

                self.in_checks.insert(
                    my_id,
                    (
                        ByteBuf::from(my_checks.clone()),
                        ByteBuf::from(chk_sig.to_vec()),
                    ),
                );
                let wire = cbor2::to_canonical_vec(&BeaconWireMessage::BoundCheck {
                    sender: my_id,
                    checks: ByteBuf::from(my_checks),
                    check_sig: ByteBuf::from(chk_sig.to_vec()),
                })
                .map_err(|e| e.to_string())?;
                self.stage = BeaconStage::WaitBoundChecks;
                let barrier = WalBarrierKind::PinBeaconCheckChallenge {
                    batch_id: self.params.batch_id,
                    challenge,
                };
                Ok(StepEffects::gated_by_wal(
                    barrier,
                    vec![ProtocolAction::BroadcastSigned {
                        channel: CH_SANS_IO_BEACON,
                        payload: wire,
                    }],
                    self.rules,
                ))
            }
            BeaconStage::WaitBoundChecks => {
                let peer = input.from_peer.ok_or("EXPECTED_BEACON_CHECK_FRAME")?;
                if peer == my_id
                    || !self.params.members.contains(&peer)
                    || self.in_checks.contains_key(&peer)
                {
                    return Err("INVALID_OR_DUPLICATE_BEACON_CHECK_PEER".into());
                }
                let BeaconWireMessage::BoundCheck {
                    sender,
                    checks,
                    check_sig,
                } = cbor2::from_slice(input.wire_frame).map_err(|e| format!("BAD_BEACON_CHECK:{e}"))?
                else {
                    return Err("EXPECTED_BEACON_CHECK_MSG".into());
                };
                if sender != peer {
                    return Err("BEACON_CHECK_SENDER_MISMATCH".into());
                }
                let challenge = self.pinned_challenge.ok_or("MISSING_PINNED_CHALLENGE")?;
                let mut chk_h = Sha3_256::new();
                chk_h.update(BEACON_CHECK_CTX);
                chk_h.update(challenge);
                chk_h.update(peer.to_be_bytes());
                chk_h.update(&checks);
                let chk_digest: [u8; 32] = chk_h.finalize().into();
                let raw_sig: [u8; SIG_BYTES] = check_sig
                    .as_slice()
                    .try_into()
                    .map_err(|_| "INVALID_BEACON_CHECK_SIG_LEN".to_string())?;
                let pk = rta_core::fast_mldsa::cached_ml_dsa_65_pk(&self.member_auth_pks[&peer])
                    .map_err(|_| "INVALID_BEACON_PEER_PK".to_string())?;
                if !pk.verify(&chk_digest, &raw_sig, BEACON_CHECK_CTX) {
                    return Err(format!("BEACON_CHECK_SIG_VERIFY_FAILED:{peer}"));
                }

                self.in_checks.insert(peer, (checks, check_sig));
                if self.in_checks.len() < n {
                    return Ok(StepEffects::none());
                }

                let mut manifest = self.draft_manifest.take().unwrap();
                for &id in &self.params.members {
                    let (chk, _) = self.in_checks.remove(&id).unwrap();
                    manifest.member_checks.insert(id, chk);
                }
                verify_beacon_member_checks(&manifest)?;
                let manifest_sig =
                    sign_beacon_batch_manifest(&self.chain_id, &manifest, &self.auth_sk_seed)?;

                // Enforce `RULE_BEACON_COMMIT_BEFORE_SEED_SET` strictly before revealing any share!
                let actual_seed_root = compute_frozen_beacon_seed_set_root(
                    &self.chain_id,
                    self.target_round,
                    &self.active_submissions,
                );
                if self.rules.has(RuleId::BeaconCommitBeforeSeedSet)
                    && !rta_ct::ct_eq_slice(&actual_seed_root, &self.frozen_seed_set_root)
                {
                    return Err("BEACON_SEED_SET_MODIFIED_AFTER_ROUND_FREEZE".into());
                }

                // Erase past rounds `< target_round` in memory alongside the WAL barrier:
                let past_rounds: Vec<u64> = self
                    .packed_rounds
                    .keys()
                    .copied()
                    .filter(|&r| r < self.target_round)
                    .collect();
                for r in past_rounds {
                    if let Some((mut bytes, _)) = self.packed_rounds.remove(&r) {
                        bytes.zeroize();
                    }
                }

                let (ref packed_se, ref proof) = self.packed_rounds[&self.target_round];
                let reveal_share = verify_and_sign_packed_round_reveal(
                    &self.chain_id,
                    my_id,
                    self.params.batch_id,
                    self.params.start_round,
                    self.params.start_round + self.params.count,
                    &self.share_root,
                    self.target_round,
                    packed_se,
                    proof.clone(),
                    &self.auth_sk_seed,
                )?;
                self.draft_manifest = Some(manifest);
                self.in_reveals.insert(
                    my_id,
                    (
                        manifest_sig.clone(),
                        ByteArray::new(actual_seed_root),
                        reveal_share.clone(),
                    ),
                );

                let wire = cbor2::to_canonical_vec(&BeaconWireMessage::ManifestAndReveal {
                    sender: my_id,
                    manifest_sig,
                    committed_seed_set_root: ByteArray::new(actual_seed_root),
                    reveal_share,
                })
                .map_err(|e| e.to_string())?;
                self.stage = BeaconStage::WaitReveals;
                let barrier = WalBarrierKind::AdvanceBeaconLiveRound {
                    batch_id: self.params.batch_id,
                    first_live_round: self.target_round,
                };
                Ok(StepEffects::gated_by_wal(
                    barrier,
                    vec![ProtocolAction::BroadcastSigned {
                        channel: CH_SANS_IO_BEACON,
                        payload: wire,
                    }],
                    self.rules,
                ))
            }
            BeaconStage::WaitReveals => {
                let peer = input.from_peer.ok_or("EXPECTED_BEACON_REVEAL_FRAME")?;
                if peer == my_id
                    || !self.params.members.contains(&peer)
                    || self.in_reveals.contains_key(&peer)
                {
                    return Err("INVALID_OR_DUPLICATE_BEACON_REVEAL_PEER".into());
                }
                let BeaconWireMessage::ManifestAndReveal {
                    sender,
                    manifest_sig,
                    committed_seed_set_root,
                    reveal_share,
                } = cbor2::from_slice(input.wire_frame).map_err(|e| format!("BAD_BEACON_REVEAL:{e}"))?
                else {
                    return Err("EXPECTED_BEACON_REVEAL_MSG".into());
                };
                if sender != peer || reveal_share.node_id != peer {
                    return Err("BEACON_REVEAL_SENDER_MISMATCH".into());
                }
                if self.rules.has(RuleId::BeaconCommitBeforeSeedSet)
                    && *committed_seed_set_root != self.frozen_seed_set_root
                {
                    return Err("BEACON_PEER_SEED_SET_ROOT_MISMATCH".into());
                }

                self.in_reveals
                    .insert(peer, (manifest_sig, committed_seed_set_root, reveal_share));
                if self.in_reveals.len() < n {
                    return Ok(StepEffects::none());
                }

                let manifest = self.draft_manifest.take().unwrap();
                let manifest_digest = manifest.signing_digest(&self.chain_id)?;
                let mut reveals = Vec::with_capacity(n);
                let mut my_reveal = None;
                for &id in &self.params.members {
                    let (msig, _, rev) = self.in_reveals.remove(&id).unwrap();
                    let raw_sig: [u8; SIG_BYTES] = msig
                        .as_slice()
                        .try_into()
                        .map_err(|_| "INVALID_BEACON_MANIFEST_SIG_LEN".to_string())?;
                    let pk = rta_core::fast_mldsa::cached_ml_dsa_65_pk(&self.member_auth_pks[&id])
                        .map_err(|_| "INVALID_BEACON_PEER_PK".to_string())?;
                    if !pk.verify(
                        &manifest_digest,
                        &raw_sig,
                        b"RTA-BEACON-BATCH-SIG-V1",
                    ) {
                        return Err(format!("BEACON_MANIFEST_SIG_VERIFY_FAILED:{id}"));
                    }
                    if id == my_id {
                        my_reveal = Some(rev.clone());
                    }
                    reveals.push(rev);
                }

                let (round_sk, bad_members) = reconstruct_beacon_round_secret(
                    &self.chain_id,
                    &manifest,
                    &self.round_pk,
                    &self.round_pk_proof,
                    &reveals,
                    &self.member_auth_pks,
                )?;
                if !bad_members.is_empty() {
                    return Err(format!("BEACON_ATTRIBUTED_BAD_REVEAL_SHARES:{bad_members:?}"));
                }

                let actual_seed_root = compute_frozen_beacon_seed_set_root(
                    &self.chain_id,
                    self.target_round,
                    &self.active_submissions,
                );
                if self.rules.has(RuleId::BeaconCommitBeforeSeedSet)
                    && !rta_ct::ct_eq_slice(&actual_seed_root, &self.frozen_seed_set_root)
                {
                    return Err("BEACON_FINALIZE_SEED_SET_MUTATED".into());
                }

                let decryptor = PreparedBeaconRoundDecryptor::new(
                    &self.chain_id,
                    &self.round_pk,
                    &round_sk,
                )?;
                let mut mix = Sha3_256::new();
                mix.update(b"RTA-STRONG-BEACON-OUT-V1|");
                mix.update((self.chain_id.len() as u32).to_be_bytes());
                mix.update(self.chain_id.as_bytes());
                mix.update(self.target_round.to_be_bytes());
                mix.update(actual_seed_root);
                for (val_id, ct) in &self.active_submissions {
                    let seed = decryptor.decrypt(ct)?;
                    mix.update(val_id.to_be_bytes());
                    mix.update(seed);
                }
                let strong_beacon_output: [u8; 32] = mix.finalize().into();
                rta_ct::open_slice(&strong_beacon_output);

                self.stage = BeaconStage::Done;
                Ok(StepEffects::immediate(vec![ProtocolAction::Completed(
                    ProtocolOutput::BeaconRound {
                        node_id: my_id,
                        batch_id: self.params.batch_id,
                        round: self.target_round,
                        manifest,
                        reveal_share: my_reveal.unwrap(),
                        strong_beacon_output,
                    },
                )]))
            }
            BeaconStage::Done => Err("BEACON_STATE_MACHINE_ALREADY_DONE".into()),
        }
    }
}

// ============================================================================
// 7. Rule-Mask Deterministic `ML-DSA-65` Fault Guard (`RuleId::SampleInBall256bAndSignTwice`)
// ============================================================================

/// Fault injection mode for deterministic `ML-DSA-65` signing audit tests.
#[cfg(any(test, feature = "__internal_rule_drop_audit"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeterministicSignFault {
    /// Flips 1 coefficient of `c` (`c[deg] += delta`) ONLY during Pass 1 while reusing the exact
    /// same deterministic FIPS 204 nonce `y = ExpandMask(rho', kappa)` (Groot Bruinderink & Pessl
    /// 2018 single-fault secret-key recovery attack!).
    FirstPassChallengeCoeffFault { coeff_idx: usize },
}

/// Pure deterministic `ML-DSA-65` signer & verifier governed by [`RuleMask`] (`128 KiB` `rta_ct::wiped!`
/// child stack frame + dual-pass equality + `SampleInBall <= 256 B` + post-sign self-verification).
#[cfg(any(test, feature = "__internal_rule_drop_audit"))]
pub struct DeterministicMlDsaFaultGuard {
    pk_bytes: [u8; PK_BYTES],
    sk_bytes: Zeroizing<[u8; ml_dsa_65::SK_LEN]>,
    s1: [Poly; L],
    s2: [Poly; K],
    t0: [Poly; K],
    t1: [Poly; K],
    a_hat: Box<[[rta_core::ring::NttPoly; L]; K]>,
    tr: [u8; 64],
    rules: RuleMask,
    faulted: bool,
}

#[cfg(any(test, feature = "__internal_rule_drop_audit"))]
impl DeterministicMlDsaFaultGuard {
    pub fn from_seed(seed: [u8; 32], rules: RuleMask) -> Self {
        use fips204::traits::KeyGen as _;
        let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&seed);
        let pk_bytes = pk.into_bytes();
        let sk_bytes = Zeroizing::new(sk.into_bytes());
        let (rho, t1) = rta_core::ring::pk_decode(&pk_bytes);
        let a_hat = Box::new(rta_core::ring::expand_a(&rho));
        let tr = rta_core::ring::compute_tr(&pk_bytes);
        let (s1, s2, t0) = unpack_mldsa65_sk_vectors(&sk_bytes);
        Self {
            pk_bytes,
            sk_bytes,
            s1,
            s2,
            t0,
            t1,
            a_hat,
            tr,
            rules,
            faulted: false,
        }
    }

    pub fn public_key_bytes(&self) -> &[u8; PK_BYTES] {
        &self.pk_bytes
    }

    pub fn secret_s1(&self) -> &[Poly; L] {
        &self.s1
    }

    pub fn is_faulted(&self) -> bool {
        self.faulted
    }

    /// Verifies `sig` against `payload`, enforcing `SampleInBall <= 256 B` when
    /// [`RuleId::SampleInBall256bAndSignTwice`] is enabled.
    pub fn verify_payload(&self, payload: &[u8], sig: &[u8; SIG_BYTES]) -> bool {
        if self.rules.has(RuleId::SampleInBall256bAndSignTwice)
            && !sig_within_sample_in_ball_limit(sig)
        {
            return false;
        }
        let Ok(pk) = ml_dsa_65::PublicKey::try_from_bytes(self.pk_bytes) else {
            return false;
        };
        pk.verify(payload, sig, RTA_COMMONWARE_MLDSA65_CTX)
    }

    fn sign_single_pass_internal(
        &self,
        payload: &[u8],
        fault: Option<DeterministicSignFault>,
    ) -> Result<([u8; SIG_BYTES], [Poly; L], Poly), String> {
        if fault.is_none() {
            let sk = ml_dsa_65::PrivateKey::try_from_bytes(*self.sk_bytes)
                .map_err(|e| e.to_string())?;
            let sig = sk
                .try_sign_with_seed(&[0u8; 32], payload, RTA_COMMONWARE_MLDSA65_CTX)
                .map_err(|e| e.to_string())?;
            let mut ct = [0u8; 48];
            ct.copy_from_slice(&sig[..48]);
            let c_poly = sample_in_ball(&ct);
            let z_polys = unpack_sig_z(&sig);
            return Ok((sig, z_polys, c_poly));
        }

        // Firstcompute the exact honest signature `(c_honest, z_honest = y + c_honest * s_1)` so we
        // extract the exact deterministic FIPS 204 winning nonce `y = z_honest - c_honest * s_1`,
        // then apply the transient single-coeff challenge fault `c_faulty` to THAT SAME nonce `y`!
        let (_, z_honest, c_honest) = self.sign_single_pass_internal(payload, None)?;
        let y_nonce: [Poly; L] = core::array::from_fn(|j| {
            let cs1 = poly_mul(&c_honest, &self.s1[j]);
            z_honest[j].sub(&cs1)
        });

        let mut c_faulty = c_honest;
        if let Some(DeterministicSignFault::FirstPassChallengeCoeffFault { coeff_idx }) = fault {
            let idx = coeff_idx & 255;
            c_faulty.0[idx] = mod_q(c_faulty.0[idx] as i64 + 1);
        }
        let z_faulty: [Poly; L] =
            core::array::from_fn(|j| y_nonce[j].add(&poly_mul(&c_faulty, &self.s1[j])));
        let w = mat_vec_mul(&self.a_hat, &y_nonce);
        let w1 = high_bits_vec(&w);
        let mu = compute_mu(&self.tr, payload, RTA_COMMONWARE_MLDSA65_CTX);
        let c_tilde = compute_c_tilde(&mu, &w1_encode(&w1));

        // Encode faulty `z_faulty` (clamped if needed only if fault pushed a boundary coeff, though
        // `||z_honest|| < GAMMA1 - 196` and `||s1|| <= 4` guarantees `||z_faulty|| < GAMMA1 - 192 < GAMMA1`!):
        let ct1_2d: [Poly; K] = core::array::from_fn(|i| {
            let t1_2d = Poly(core::array::from_fn(|n| self.t1[i].0[n] << 13));
            poly_mul(&c_honest, &t1_2d)
        });
        let az = mat_vec_mul(&self.a_hat, &z_faulty);
        let v_approx: [Poly; K] = core::array::from_fn(|i| az[i].sub(&ct1_2d[i]));
        let ct0: [Poly; K] = core::array::from_fn(|i| poly_mul(&c_honest, &self.t0[i]));
        let neg_ct0: [Poly; K] = core::array::from_fn(|i| Poly::ZERO.sub(&ct0[i]));
        let (hint, weight) = make_hint_vec(&neg_ct0, &v_approx);
        let safe_hint = if weight <= OMEGA { hint } else { [Poly::ZERO; K] };
        let sig = sig_encode(&c_tilde, &z_faulty, &safe_hint);
        let _ = &self.s2;
        Ok((sig, z_faulty, c_faulty))
    }

    /// Deterministically signs `payload` inside a `128 KiB` `rta_ct::run_and_wipe_stack` frame.
    ///
    /// - When [`RuleId::SampleInBall256bAndSignTwice`] is enabled (production): computes Pass 1 and
    ///   Pass 2 independently, verifies `ct_eq_slice(&sig_a, &sig_b)`, `SampleInBall <= 256 B`, and
    ///   post-sign self-verification; latches `self.faulted = true` and returns `None` on any fault!
    /// - When [`RuleId::SampleInBall256bAndSignTwice`] is dropped (adversarial audit): runs only
    ///   Pass 1 without dual-comparison or self-verification, emitting the faulty signature!
    pub fn try_sign_checked(
        &mut self,
        payload: &[u8],
        injected_first_pass_fault: Option<DeterministicSignFault>,
    ) -> Option<([u8; SIG_BYTES], [Poly; L], Poly)> {
        if self.faulted {
            return None;
        }
        let _hw = rta_ct::hw::HardwareCtGuard::enter();
        let enforce = self.rules.has(RuleId::SampleInBall256bAndSignTwice);
        let res = rta_ct::run_and_wipe_stack::<{ 128 * 1024 }, _>(|| {
            rta_ct::secret_slice(&*self.sk_bytes);
            let (sig_a, z_a, c_a) = self
                .sign_single_pass_internal(payload, injected_first_pass_fault)
                .ok()?;
            if !enforce {
                return Some((sig_a, z_a, c_a));
            }
            let (sig_b, _, _) = self.sign_single_pass_internal(payload, None).ok()?;
            let ok = rta_ct::open(
                rta_ct::ct_eq_slice(&sig_a, &sig_b)
                    && sig_within_sample_in_ball_limit(&sig_a)
                    && self.verify_payload(payload, &sig_a),
            );
            if !ok {
                return None;
            }
            rta_ct::open_slice(&sig_a);
            Some((sig_a, z_a, c_a))
        });
        if res.is_none() && enforce {
            self.faulted = true;
        }
        res
    }
}

#[cfg(any(test, feature = "__internal_rule_drop_audit"))]
fn unpack_mldsa65_sk_vectors(sk_bytes: &[u8; ml_dsa_65::SK_LEN]) -> ([Poly; L], [Poly; K], [Poly; K]) {
    // FIPS 204 ML-DSA-65 `skEncode`: `rho(32) || K(32) || tr(64) || s1(5 * 128 = 640) || s2(6 * 128 = 768) || t0(6 * 416 = 2496)` = 4,032 B.
    let unpack_eta4 = |bytes: &[u8]| -> Poly {
        let mut p = Poly::ZERO;
        for i in 0..128 {
            let b0 = (bytes[i] & 0x0F) as i32;
            let b1 = (bytes[i] >> 4) as i32;
            p.0[2 * i] = mod_q((4 - b0) as i64);
            p.0[2 * i + 1] = mod_q((4 - b1) as i64);
        }
        p
    };
    let unpack_t0_13 = |bytes: &[u8]| -> Poly {
        let mut p = Poly::ZERO;
        let mut acc = 0u64;
        let mut bits = 0usize;
        let mut idx = 0usize;
        for c in &mut p.0 {
            while bits < 13 {
                acc |= (bytes[idx] as u64) << bits;
                bits += 8;
                idx += 1;
            }
            let raw = (acc & 0x1FFF) as i32;
            acc >>= 13;
            bits -= 13;
            *c = mod_q(((1 << 12) - raw) as i64);
        }
        p
    };

    let mut off = 128usize;
    let s1: [Poly; L] = core::array::from_fn(|j| {
        let sl = &sk_bytes[off + j * 128..off + (j + 1) * 128];
        unpack_eta4(sl)
    });
    off += L * 128;
    let s2: [Poly; K] = core::array::from_fn(|i| {
        let sl = &sk_bytes[off + i * 128..off + (i + 1) * 128];
        unpack_eta4(sl)
    });
    off += K * 128;
    let t0: [Poly; K] = core::array::from_fn(|i| {
        let sl = &sk_bytes[off + i * 416..off + (i + 1) * 416];
        unpack_t0_13(sl)
    });
    let _ = decompose(0);
    (s1, s2, t0)
}

/// Unpacks the `L = 5` 20-bit signed `z` polynomials from an `ML-DSA-65` signature (`sig[48..3248]`).
#[cfg(any(test, feature = "__internal_rule_drop_audit"))]
pub fn unpack_sig_z(sig: &[u8; SIG_BYTES]) -> [Poly; L] {
    let mut z = [Poly::ZERO; L];
    for j in 0..L {
        let bytes = &sig[48 + j * 640..48 + (j + 1) * 640];
        let mut acc = 0u64;
        let mut bits = 0usize;
        let mut idx = 0usize;
        for c in &mut z[j].0 {
            while bits < 20 {
                acc |= (bytes[idx] as u64) << bits;
                bits += 8;
                idx += 1;
            }
            let raw = (acc & 0xF_FFFF) as i32;
            acc >>= 20;
            bits -= 20;
            *c = mod_q((GAMMA1 - raw) as i64);
        }
    }
    z
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn malformed_or_oversized_culprit_history_cannot_suppress_equivocation_detection() {
        let mut rng = ChaCha20Rng::seed_from_u64(0xE017_0001);
        let signers = vec![1u32, 2, 3];
        let ids: BTreeMap<_, _> = signers
            .iter()
            .map(|&id| (id, MpcPeerPrivateIdentity::generate_random(id, &mut rng)))
            .collect();
        let pks: BTreeMap<_, _> = ids.iter().map(|(&id, k)| (id, k.auth_pk)).collect();
        let session = [0x42u8; 32];

        // Culprit (node 1) signed two conflicting broadcast frames for the same round:
        let frame_a = SignedDisputeBroadcastFrame::sign_seeded(
            session,
            7,
            b"payload-for-peer-2",
            &ids[&1],
            &[1u8; 32],
        )
        .unwrap();
        let frame_b = SignedDisputeBroadcastFrame::sign_seeded(
            session,
            7,
            b"payload-for-peer-3",
            &ids[&1],
            &[2u8; 32],
        )
        .unwrap();

        // 1. Post-abort dispute history scan: culprit sends malformed CBOR, >2*t frames, or >max_wire bytes.
        let raw_wire_bomb = vec![0xA5u8; max_dispute_history_wire_bytes(signers.len()) + 1];
        for bad_culprit_raw in [
            vec![0xFFu8; 4],
            cbor2::to_canonical_vec(&vec![frame_a.clone(); 2 * signers.len() + 1]).unwrap(),
            raw_wire_bomb.clone(),
        ] {
            let mut recv = BTreeMap::new();
            recv.insert(1, Zeroizing::new(bad_culprit_raw));
            recv.insert(
                2,
                Zeroizing::new(cbor2::to_canonical_vec(&vec![frame_a.clone()]).unwrap()),
            );
            recv.insert(
                3,
                Zeroizing::new(cbor2::to_canonical_vec(&vec![frame_b.clone()]).unwrap()),
            );
            let ev = scan_dispute_history_round(&session, &signers, &recv, &pks)
                .expect("honest peers' histories must still expose equivocation");
            assert_eq!(ev.culprit_node_id(), 1);
            assert!(matches!(ev, ThresholdDisputeEvidence::Equivocation { .. }));
        }

        // 2. Round-7 permit/history scan: culprit sends invalid CBOR, >2*t frames, or >max_wire bytes,
        //    yet equivocation across honest peers still takes precedence; without equivocation,
        //    oversized history (both frame-count and raw-byte-cap) returns OVERSIZED_DISPUTE_HISTORY.
        for bad_culprit_raw in [
            vec![0xFFu8; 4],
            cbor2::to_canonical_vec(&OnlinePermitAndHistoryPayload {
                permit: None,
                signed_history: vec![frame_a.clone(); 2 * signers.len() + 1],
            })
            .unwrap(),
            raw_wire_bomb.clone(),
        ] {
            let mut permit_in = BTreeMap::new();
            permit_in.insert(1, Zeroizing::new(bad_culprit_raw));
            permit_in.insert(
                2,
                Zeroizing::new(
                    cbor2::to_canonical_vec(&OnlinePermitAndHistoryPayload {
                        permit: None,
                        signed_history: vec![frame_a.clone()],
                    })
                    .unwrap(),
                ),
            );
            permit_in.insert(
                3,
                Zeroizing::new(
                    cbor2::to_canonical_vec(&OnlinePermitAndHistoryPayload {
                        permit: None,
                        signed_history: vec![frame_b.clone()],
                    })
                    .unwrap(),
                ),
            );
            let res = decode_permit_round_and_scan_equivocation(&session, &signers, &permit_in, &pks)
                .expect("equivocation must win over culprit's malformed permit payload");
            match res {
                PermitRoundOutcome::Equivocation(ev) => assert_eq!(ev.culprit_node_id(), 1),
                PermitRoundOutcome::Permits(_) => panic!("expected Equivocation"),
            }
        }

        for oversized_raw in [
            cbor2::to_canonical_vec(&OnlinePermitAndHistoryPayload {
                permit: None,
                signed_history: vec![frame_a.clone(); 2 * signers.len() + 1],
            })
            .unwrap(),
            raw_wire_bomb,
        ] {
            let mut no_equiv_oversized = BTreeMap::new();
            no_equiv_oversized.insert(1, Zeroizing::new(oversized_raw));
            for id in [2u32, 3] {
                no_equiv_oversized.insert(
                    id,
                    Zeroizing::new(
                        cbor2::to_canonical_vec(&OnlinePermitAndHistoryPayload {
                            permit: None,
                            signed_history: vec![frame_a.clone()],
                        })
                        .unwrap(),
                    ),
                );
            }
            assert_eq!(
                decode_permit_round_and_scan_equivocation(
                    &session,
                    &signers,
                    &no_equiv_oversized,
                    &pks,
                )
                .err()
                .as_deref(),
                Some("OVERSIZED_DISPUTE_HISTORY:1")
            );
        }

        // 3. Cross-session replay defense: validly signed equivocation frames from a stale/other
        //    session MUST be ignored so a malicious peer cannot replay already-slashed evidence to
        //    mask its own Round-7 permit refusal or post-abort failure.
        let stale_session = [0x99u8; 32];
        let stale_a = SignedDisputeBroadcastFrame::sign_seeded(
            stale_session,
            7,
            b"stale-payload-a",
            &ids[&2],
            &[3u8; 32],
        )
        .unwrap();
        let stale_b = SignedDisputeBroadcastFrame::sign_seeded(
            stale_session,
            7,
            b"stale-payload-b",
            &ids[&2],
            &[4u8; 32],
        )
        .unwrap();
        let mut replay_recv = BTreeMap::new();
        replay_recv.insert(
            1,
            Zeroizing::new(
                cbor2::to_canonical_vec(&vec![stale_a.clone(), stale_b.clone()]).unwrap(),
            ),
        );
        replay_recv.insert(
            2,
            Zeroizing::new(cbor2::to_canonical_vec(&vec![frame_a.clone()]).unwrap()),
        );
        replay_recv.insert(
            3,
            Zeroizing::new(cbor2::to_canonical_vec(&vec![frame_a.clone()]).unwrap()),
        );
        assert!(
            scan_dispute_history_round(&session, &signers, &replay_recv, &pks).is_none(),
            "cross-session equivocation frames must be ignored"
        );

        let mut replay_permit_in = BTreeMap::new();
        replay_permit_in.insert(1, Zeroizing::new(vec![0xFFu8; 4]));
        replay_permit_in.insert(
            2,
            Zeroizing::new(
                cbor2::to_canonical_vec(&OnlinePermitAndHistoryPayload {
                    permit: None,
                    signed_history: vec![stale_a, stale_b],
                })
                .unwrap(),
            ),
        );
        replay_permit_in.insert(
            3,
            Zeroizing::new(
                cbor2::to_canonical_vec(&OnlinePermitAndHistoryPayload {
                    permit: None,
                    signed_history: vec![frame_a],
                })
                .unwrap(),
            ),
        );
        let err =
            decode_permit_round_and_scan_equivocation(&session, &signers, &replay_permit_in, &pks)
                .err()
                .expect("stale cross-session equivocation must not mask malformed permit");
        assert!(err.starts_with("BAD_ONLINE_PERMIT_CBOR:"), "got {err}");
    }

    #[test]
    fn online_sign_state_machine_detects_equivocation_even_when_culprit_floods_dispute_history() {
        use rta_core::stash::NonceSamplingMode;
        use rta_testkit::{run_profile_p2_dkg, ProfileP2NoncePreprocessor};

        let mut rng = ChaCha20Rng::seed_from_u64(0xE017_0002);
        let dkg = run_profile_p2_dkg("eq-flood", 2, 3, 4, &mut rng).unwrap();
        let bundle = ProfileP2NoncePreprocessor::new(2)
            .generate_bundle_with_commitments(
                1,
                &dkg.transcript,
                1,
                NonceSamplingMode::UniformFipsBaseline,
                &mut rng,
            )
            .unwrap();
        let signers = vec![1u32, 2, 3];
        let keys: BTreeMap<_, _> = signers
            .iter()
            .map(|&id| (id, Arc::new(MpcPeerPrivateIdentity::generate_random(id, &mut rng))))
            .collect();
        let pubs: BTreeMap<_, _> = keys
            .iter()
            .map(|(&id, k)| (id, k.public_identity()))
            .collect();

        let mut parties = BTreeMap::new();
        let mut wave = Vec::new();
        for &id in &signers {
            let fault = SansIoOnlineFaultConfig {
                equivocate_to_highest_peer: id == 1,
                ..Default::default()
            };
            let mut sm = OnlineSignStateMachine::with_faults_and_wal(
                "eq-flood",
                1,
                0,
                dkg.transcript.clone(),
                dkg.replicas[&id].clone(),
                bundle.public_bundle.clone(),
                bundle.replica_shares[&id].clone(),
                signers.clone(),
                Arc::clone(&keys[&id]),
                pubs.clone(),
                b"equivocation-flood-test".to_vec(),
                b"".to_vec(),
                fault,
                BTreeSet::new(),
            )
            .unwrap();
            let eff = sm.step(StepInput::start([0x11; 32])).unwrap();
            let barrier = eff.pre_send_wal_barrier().cloned().unwrap();
            sm.notify_wal_persisted(&barrier);
            let acts = eff
                .release_after_wal_fsync(WalFsyncReceipt::attest_durable(&barrier))
                .unwrap();
            wave.push((id, acts));
            parties.insert(id, sm);
        }

        let mut step_ctr = 1u8;
        let mut flooded_culprit = false;
        let mut outcomes = BTreeMap::new();
        while !wave.is_empty() {
            let mut next = Vec::new();
            for (from, actions) in wave {
                for action in actions {
                    match action {
                        ProtocolAction::SendDirect { to, payload, .. } => {
                            let sm = parties.get_mut(&to).unwrap();
                            let eff = sm
                                .step(StepInput::inbound(from, &payload, Some([step_ctr; 32])))
                                .unwrap();
                            let acts = if let Some(b) = eff.pre_send_wal_barrier().cloned() {
                                sm.notify_wal_persisted(&b);
                                eff.release_after_wal_fsync(WalFsyncReceipt::attest_durable(&b))
                                    .unwrap()
                            } else {
                                eff.release_immediate().unwrap()
                            };
                            if !acts.is_empty() {
                                next.push((to, acts));
                            }
                        }
                        ProtocolAction::Completed(ProtocolOutput::OnlineSign(out)) => {
                            outcomes.insert(from, out);
                        }
                        ProtocolAction::PersistWalBarrier(_)
                        | ProtocolAction::EmitDisputeEvidence(_)
                        | ProtocolAction::BroadcastSigned { .. }
                        | ProtocolAction::Completed(_) => {}
                    }
                }
            }
            // Once node 1 has recorded its broadcast frames, flood its local history beyond `2 * t`
            // so its post-abort dispute history frame exceeds `check_dispute_history_len`.
            if !flooded_culprit {
                let mut telem = parties[&1].telemetry.lock().unwrap();
                if let Some(sample) = telem.wire_signed_history.first().cloned() {
                    while telem.wire_signed_history.len() <= 2 * signers.len() {
                        telem.wire_signed_history.push(sample.clone());
                    }
                    flooded_culprit = true;
                }
            }
            step_ctr = step_ctr.wrapping_add(1);
            wave = next;
        }

        assert!(flooded_culprit);
        for &honest in &[2u32, 3] {
            match outcomes.get(&honest) {
                Some(SignAttemptOutcome::Dispute(ThresholdDisputeEvidence::Equivocation {
                    culprit,
                    ..
                })) => assert_eq!(*culprit, 1),
                other => panic!("honest peer {honest} expected Equivocation(1), got {other:?}"),
            }
        }
    }
}
