//! Pure Sans-I/O Multi-Round Threshold Cryptography Core (`RTA-CN-UPGRADE` §3.1 & §3.3).
//!
//! Decouples multi-round MPC & threshold state transitions completely from OS randomness
//! (`SysRng` / `os_seeded_rng`), wall clocks (`SystemTime::now`), threads, sockets, and file I/O:
//!
//! - **Bytes in, Bytes out + Explicit Entropy**: Every state transition executes exclusively via
//!   [`SansIoParty::step`] consuming a [`StepInput`] (`from_peer`, `wire_frame`, `step_entropy`).
//! - **Causal WAL-Before-Send Type Barrier**: [`StepEffects`] keeps `outbound_messages` strictly
//!   private! Whenever `pre_send_wal_barrier` is `Some(WalBarrierKind)`, the outer driver **cannot**
//!   extract outbound wire packets without supplying a matching [`WalFsyncReceipt`] to
//!   [`StepEffects::release_after_wal_fsync`], eliminating crash/VM-snapshot nonce-reuse bugs by
//!   construction.
//! - **Zero-Overhead Compile-Time `RuleMask` + Adversarial Rule-Drop Audit Hooks**: Production
//!   constructors lock [`RuleMask::ALL_ENABLED`], while [`RuleMask::without`] lets
//!   `crates/rta-testkit/tests/dropped_rules_audit.rs` drop one security rule at a time and prove
//!   every single check stops a concrete secret-recovery or bias exploit.

#[cfg(any(test, feature = "__internal_rule_drop_audit"))]
use crate::aead_channel::{
    finalize_handshake_half, initiate_handshake_half_seeded,
    verify_broadcast_equivocation_evidence, AeadRoundFrame, EchoDisputeTrigger, EchoPermitVote,
    EchoTranscriptHasher, MpcAeadHandshakeMsg, MpcAeadLink, MpcPeerPublicIdentity,
    PendingHandshakeHalf, SignedDisputeBroadcastFrame,
};
use crate::aead_channel::MpcPeerPrivateIdentity;
#[cfg(any(test, feature = "__internal_rule_drop_audit"))]
use crate::gf2_128_hw::gf2_128_mul;
#[cfg(any(test, feature = "__internal_rule_drop_audit"))]
use crate::offline::{compute_node_bundle_commit_root, presig_manifest_v3_signing_digest};
use crate::offline::AeadParticipantBundleOut;
#[cfg(any(test, feature = "__internal_rule_drop_audit"))]
use crate::online::MpcPrivateRejectionReport;
use crate::online::{SignAttemptOutcome, ThresholdDisputeEvidence};
#[cfg(any(test, feature = "__internal_rule_drop_audit"))]
use crate::MpcMetrics;
#[cfg(any(test, feature = "__internal_rule_drop_audit"))]
use cbor2::Cbor;
#[cfg(any(test, feature = "__internal_rule_drop_audit"))]
use fips204::ml_dsa_65;
#[cfg(any(test, feature = "__internal_rule_drop_audit"))]
use fips204::traits::{SerDes as DsaSerDes, Signer as DsaSigner, Verifier as DsaVerifier};
#[cfg(any(test, feature = "__internal_rule_drop_audit"))]
use rand::{RngExt, SeedableRng};
#[cfg(any(test, feature = "__internal_rule_drop_audit"))]
use rand_chacha::ChaCha20Rng;
use rta_core::beacon_pke::{
    beacon_binding_challenge, beacon_member_check, beacon_member_image, image_digest,
    reconstruct_beacon_round_secret, sign_beacon_batch_manifest, verify_and_sign_packed_round_reveal,
    verify_beacon_member_checks, BeaconBatchParams, BeaconMemberBatchVault, BeaconMerkleProof,
    BeaconPkBatchManifest, BeaconPkeCiphertext, BeaconRevealShare, BeaconRoundPublicKey,
    PreparedBeaconRoundDecryptor,
};
#[cfg(any(test, feature = "__internal_rule_drop_audit"))]
use rta_core::committee::RTA_COMMONWARE_MLDSA65_CTX;
#[cfg(any(test, feature = "__internal_rule_drop_audit"))]
use rta_core::dkg::{PqKeyTranscript, ReplicaState};
#[cfg(any(test, feature = "__internal_rule_drop_audit"))]
use rta_core::pq_tkd::{
    add_mp12_fast, compute_mpk_digest, expand_mp12_public_matrices, lagrange_mp12_at_zero,
    mul_fast_mp12, pack_poly_slice_mp12_30, signed_to_mp12, sub_mp12_fast, NttPolyMp12, PolyMp12,
    TkdIbeMasterPublicKeyV3, MP12_N, Q_MP12, TKD_GADGET_DIGITS,
};
#[cfg(any(test, feature = "__internal_rule_drop_audit"))]
use rta_core::ring::{
    compute_c_tilde, compute_mu, decompose, high_bits_adjacent_count, high_bits_vec,
    low_bits_centered_vec, make_hint_vec, mat_vec_mul, mod_q, poly_mul, sample_in_ball,
    sig_encode, sig_within_sample_in_ball_limit, vec_inf_norm, w1_encode, Poly, BETA, GAMMA1,
    GAMMA2, K, L, OMEGA, Q,
};
use rta_core::ring::{PK_BYTES, SIG_BYTES};
#[cfg(any(test, feature = "__internal_rule_drop_audit"))]
use rta_core::shamir::{lagrange_coefficients, validate_signer_set};
use rta_core::shamir::NodeId;
#[cfg(any(test, feature = "__internal_rule_drop_audit"))]
use rta_core::signer::{
    release_gate_accepts, replica_create_single_slot_share, CombinedThresholdSignature,
    SingleSlotSigShare,
};
#[cfg(any(test, feature = "__internal_rule_drop_audit"))]
use rta_core::stash::{
    compute_slot_nonce_poseidon_commitment, PreSigBundleManifestV3, PreSignatureBundlePublic,
    ReplicaNonceBundleShare,
};
#[cfg(any(test, feature = "__internal_rule_drop_audit"))]
use rta_zk::{
    compute_mp12_full_trapdoor_commitment, TKD_K_MP12, TKD_M0_MP12, TKD_M1_MP12,
};
use serde_bytes::{ByteArray, ByteBuf};
use sha3::{Digest, Sha3_256};
use std::collections::BTreeMap;
#[cfg(any(test, feature = "__internal_rule_drop_audit"))]
use std::collections::BTreeSet;
use zeroize::{Zeroize, Zeroizing};

#[cfg(any(test, feature = "__internal_rule_drop_audit"))]
const CH_SANS_IO_MPC: u64 = 7;
const CH_SANS_IO_BEACON: u64 = 8;
#[cfg(any(test, feature = "__internal_rule_drop_audit"))]
const MANIFEST_ATTEST_CTX: &[u8] = b"rta-presig-manifest-v3";
#[cfg(any(test, feature = "__internal_rule_drop_audit"))]
const TKD_MPK_ATTEST_CTX: &[u8] = b"rta-tkd-mpk-attest-v1";
const BEACON_ACCEPT_CTX: &[u8] = b"RTA-BEACON-ACCEPT-SIG-V1";
const BEACON_CHECK_CTX: &[u8] = b"RTA-BEACON-CHECK-RECEIPT-V1";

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
    #[cfg(any(test, feature = "__internal_rule_drop_audit"))]
    TrapdoorDkg {
        node_id: NodeId,
        mpk: TkdIbeMasterPublicKeyV3,
        share_commitment: [u8; 32],
        r_share_polys: Box<[[[u32; MP12_N]; TKD_M1_MP12]; TKD_M0_MP12]>,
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

#[cfg(any(test, feature = "__internal_rule_drop_audit"))]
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

#[cfg(any(test, feature = "__internal_rule_drop_audit"))]
fn shamir_eval_mod_q(secret: i32, coeffs: &[i32], x: NodeId) -> i32 {
    let x_q = mod_q(x as i64) as i64;
    let mut acc = 0i64;
    for &c in coeffs.iter().rev() {
        acc = mod_q(acc * x_q + c as i64) as i64;
    }
    mod_q(acc * x_q + secret as i64)
}

#[cfg(any(test, feature = "__internal_rule_drop_audit"))]
fn lagrange_interpolate_zero_mod_q(points: &[(NodeId, i32)]) -> Result<i32, String> {
    let ids: Vec<NodeId> = points.iter().map(|&(id, _)| id).collect();
    validate_signer_set(&ids, ids.len())?;
    let weights = lagrange_coefficients(&ids);
    let mut acc = 0i64;
    for &(id, y) in points {
        acc = mod_q(acc + (weights[&id] as i64) * (y as i64)) as i64;
    }
    Ok(acc as i32)
}

/// Checks that all `(NodeId, y)` points lie on a single polynomial of degree `<= max_deg` over `F_Q`
/// and returns its value at `x = 0`.
#[cfg(any(test, feature = "__internal_rule_drop_audit"))]
fn reed_solomon_open_degree_checked_mod_q(
    points: &[(NodeId, i32)],
    max_deg: usize,
) -> Result<i32, String> {
    let min_pts = max_deg + 1;
    if points.len() < min_pts {
        return Err("INSUFFICIENT_SHAMIR_POINTS".into());
    }
    let basis = &points[..min_pts];
    let val0 = lagrange_interpolate_zero_mod_q(basis)?;
    // Verify every extra point agrees with Lagrange interpolation at `x_k`:
    for &(xk, yk) in &points[min_pts..] {
        let mut interp = 0i64;
        for (i, &(xi, yi)) in basis.iter().enumerate() {
            let mut num = 1i64;
            let mut den = 1i64;
            for (j, &(xj, _)) in basis.iter().enumerate() {
                if i == j {
                    continue;
                }
                num = mod_q(num * ((xk as i64) - (xj as i64))) as i64;
                den = mod_q(den * ((xi as i64) - (xj as i64))) as i64;
            }
            let den_inv = pow_mod_q(den, (Q - 2) as u32);
            let lam = mod_q(num * den_inv) as i64;
            interp = mod_q(interp + lam * (yi as i64)) as i64;
        }
        if mod_q(interp - yk as i64) != 0 {
            return Err("REED_SOLOMON_DEGREE_CHECK_FAILED".into());
        }
    }
    Ok(val0)
}

#[cfg(any(test, feature = "__internal_rule_drop_audit"))]
fn pow_mod_q(mut base: i64, mut exp: u32) -> i64 {
    base = mod_q(base) as i64;
    let mut acc = 1i64;
    while exp > 0 {
        if (exp & 1) == 1 {
            acc = (acc * base) % (Q as i64);
        }
        base = (base * base) % (Q as i64);
        exp >>= 1;
    }
    acc
}

#[cfg(any(test, feature = "__internal_rule_drop_audit"))]
fn compute_gf128_mac_digest(session_id: &[u8; 32], round: u64, bits: &[u8]) -> u128 {
    let mut h = Sha3_256::new();
    h.update(b"RTA-SANS-IO-SPDZ-MAC-VAL-V1|");
    h.update(session_id);
    h.update(round.to_be_bytes());
    h.update((bits.len() as u32).to_be_bytes());
    h.update(bits);
    let d: [u8; 32] = h.finalize().into();
    u128::from_le_bytes(d[..16].try_into().unwrap()) | 1
}

// ============================================================================
// 3. Sans-I/O Offline Pre-Signature State Machine (`OfflinePresigStateMachine`)
// ============================================================================

#[cfg(any(test, feature = "__internal_rule_drop_audit"))]
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
enum OfflineWireEnvelope {
    Handshake(MpcAeadHandshakeMsg),
    Aead(AeadRoundFrame),
}

#[cfg(any(test, feature = "__internal_rule_drop_audit"))]
#[derive(Clone, Debug, Cbor)]
struct OfflineDealerSharePayload {
    #[cbor(key = 1)]
    y_bits_packed_3b: ByteBuf,
    #[cbor(key = 2)]
    rw_deg_2f: Vec<i32>,
    #[cbor(key = 3)]
    rw_clear_for_core: Vec<i32>,
    #[cbor(key = 4)]
    mac_alpha_share_hi: u64,
    #[cbor(key = 5)]
    mac_alpha_share_lo: u64,
}

#[cfg(any(test, feature = "__internal_rule_drop_audit"))]
#[derive(Clone, Debug, Cbor)]
struct OfflineDeltaAndCommPayload {
    #[cbor(key = 1)]
    delta_w_shares: Vec<i32>,
    #[cbor(key = 2)]
    slot_commitments: Vec<ByteArray<32>>,
}

#[cfg(any(test, feature = "__internal_rule_drop_audit"))]
#[derive(Clone, Debug, Cbor)]
struct OfflineMacAndManifestSigPayload {
    #[cbor(key = 1)]
    w1_encoded: Vec<ByteBuf>,
    #[cbor(key = 2)]
    mac_sigma_hi: u64,
    #[cbor(key = 3)]
    mac_sigma_lo: u64,
    #[cbor(key = 4)]
    manifest_sig: ByteBuf,
}

#[cfg(any(test, feature = "__internal_rule_drop_audit"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OfflineStage {
    Init,
    WaitHandshakes,
    WaitDealerShares,
    WaitDeltaBroadcast,
    WaitMacAndSigs,
    Done,
}

/// Simplified Sans-I/O rule-drop & meter audit harness for pre-signature bundle transport
/// (NOT bit-sliced and NOT for production signing; production uses [`crate::offline::run_aead_presig_bundle_ceremony`]).
#[cfg(any(test, feature = "__internal_rule_drop_audit"))]
pub struct OfflinePresigStateMachine {
    chain_id: String,
    exec_epoch: u64,
    bundle_id: u64,
    bundle_slots: usize,
    session_id: [u8; 32],
    transcript: PqKeyTranscript,
    roster: Vec<NodeId>,
    local_ident: MpcPeerPrivateIdentity,
    peer_pubs: BTreeMap<NodeId, MpcPeerPublicIdentity>,
    rules: RuleMask,
    stage: OfflineStage,
    step_no: u64,
    pendings: BTreeMap<NodeId, PendingHandshakeHalf>,
    links: BTreeMap<NodeId, MpcAeadLink>,
    in_hs: BTreeMap<NodeId, MpcAeadHandshakeMsg>,
    in_r1: BTreeMap<NodeId, OfflineDealerSharePayload>,
    in_r2: BTreeMap<NodeId, OfflineDeltaAndCommPayload>,
    in_r3: BTreeMap<NodeId, OfflineMacAndManifestSigPayload>,
    y_shares: Vec<[Poly; L]>,
    y_salts: Vec<[u8; 32]>,
    rw_sum_local: Vec<i32>,
    mac_alpha_share: u128,
    mac_key_sum_share: u128,
    slots_w1_encoded: Vec<[u8; rta_core::ring::W1_BYTES]>,
    slots_w1_polys: Vec<[Poly; K]>,
    nonce_poseidon_commitments: Vec<BTreeMap<NodeId, [u8; 32]>>,
    per_node_commit_roots: Vec<ByteArray<32>>,
}

#[cfg(any(test, feature = "__internal_rule_drop_audit"))]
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
        Self::with_rule_mask(
            chain_id,
            exec_epoch,
            bundle_id,
            bundle_slots,
            transcript,
            roster,
            local_ident,
            peer_pubs,
            RuleMask::ALL_ENABLED,
        )
    }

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
        let m = roster.len();
        let t = transcript.threshold;
        if bundle_slots == 0
            || bundle_slots > rta_zk::threshold::SLOTS
            || t < 2
            || m < t
            || roster[0] == 0
            || roster.windows(2).any(|w| w[0] >= w[1])
            || !roster.contains(&local_ident.node_id)
        {
            return Err("INVALID_SANS_IO_OFFLINE_CONFIG".into());
        }
        let mut h = Sha3_256::new();
        h.update(b"RTA-SANS-IO-OFFLINE-V1|");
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
            stage: OfflineStage::Init,
            step_no: 0,
            pendings: BTreeMap::new(),
            links: BTreeMap::new(),
            in_hs: BTreeMap::new(),
            in_r1: BTreeMap::new(),
            in_r2: BTreeMap::new(),
            in_r3: BTreeMap::new(),
            y_shares: Vec::new(),
            y_salts: Vec::new(),
            rw_sum_local: Vec::new(),
            mac_alpha_share: 0,
            mac_key_sum_share: 0,
            slots_w1_encoded: Vec::new(),
            slots_w1_polys: Vec::new(),
            nonce_poseidon_commitments: Vec::new(),
            per_node_commit_roots: Vec::new(),
        })
    }
}

#[cfg(any(test, feature = "__internal_rule_drop_audit"))]
impl SansIoParty for OfflinePresigStateMachine {
    fn local_id(&self) -> NodeId {
        self.local_ident.node_id
    }

    fn phase(&self) -> ProtocolPhase {
        ProtocolPhase::Offline
    }

    fn is_complete(&self) -> bool {
        self.stage == OfflineStage::Done
    }

    fn step(&mut self, input: StepInput<'_>) -> Result<StepEffects, String> {
        let _hw = rta_ct::hw::HardwareCtGuard::enter();
        self.step_no += 1;
        let my_id = self.local_ident.node_id;
        let m = self.roster.len();
        let _t = self.transcript.threshold;
        let f = ((self.transcript.threshold - 1) / 2).max(1);
        let num_dealers = f + 1;

        match self.stage {
            OfflineStage::Init => {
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
                for &peer in &self.roster {
                    if peer == my_id {
                        continue;
                    }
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
                    let bytes =
                        cbor2::to_canonical_vec(&OfflineWireEnvelope::Handshake(msg))
                            .map_err(|e| e.to_string())?;
                    self.pendings.insert(peer, pend);
                    actions.push(ProtocolAction::SendDirect {
                        to: peer,
                        channel: CH_SANS_IO_MPC,
                        payload: bytes,
                    });
                }
                self.stage = OfflineStage::WaitHandshakes;
                Ok(StepEffects::immediate(actions))
            }
            OfflineStage::WaitHandshakes => {
                let peer = input.from_peer.ok_or("EXPECTED_PEER_HANDSHAKE_FRAME")?;
                if peer == my_id || !self.roster.contains(&peer) || self.in_hs.contains_key(&peer) {
                    return Err("INVALID_OR_DUPLICATE_OFFLINE_HANDSHAKE_PEER".into());
                }
                let OfflineWireEnvelope::Handshake(hs) =
                    cbor2::from_slice(input.wire_frame).map_err(|e| format!("BAD_OFFLINE_HS_CBOR:{e}"))?
                else {
                    return Err("EXPECTED_HANDSHAKE_ENVELOPE".into());
                };
                self.in_hs.insert(peer, hs);
                if self.in_hs.len() < m - 1 {
                    return Ok(StepEffects::none());
                }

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
                    self.links.insert(p, link);
                }

                // Round 1: Dealers (`idx < f + 1`) sample exact 20-bit uniform `y` + mod-Q `R_w`
                // + `GF(2^128)` SPDZ MAC key shares over AEAD links.
                let mut rng = derive_step_rng(
                    b"offline-deal",
                    &self.session_id,
                    my_id,
                    self.step_no,
                    input.step_entropy,
                )?;
                let my_idx = self.roster.binary_search(&my_id).unwrap();
                let y_len = self.bundle_slots * L * 256;
                let w_len = self.bundle_slots * K * 256;
                let is_bit_dealer = my_idx < 2;
                let is_rw_dealer = my_idx < num_dealers;

                let mut per_peer_payloads: BTreeMap<NodeId, OfflineDealerSharePayload> = self
                    .roster
                    .iter()
                    .map(|&id| {
                        (
                            id,
                            OfflineDealerSharePayload {
                                y_bits_packed_3b: ByteBuf::from(Vec::with_capacity(
                                    if is_bit_dealer { y_len * 20 * 3 } else { 0 },
                                )),
                                rw_deg_2f: Vec::with_capacity(if is_rw_dealer { w_len } else { 0 }),
                                rw_clear_for_core: Vec::new(),
                                mac_alpha_share_hi: 0,
                                mac_alpha_share_lo: 0,
                            },
                        )
                    })
                    .collect();

                // Every party contributes additive `GF(2^128)` SPDZ MAC global key share `alpha_i`:
                let my_alpha_part: u128 = rng.random();
                let mut alpha_shares_acc: u128 = 0;
                for &id in &self.roster {
                    let s: u128 = if id == *self.roster.last().unwrap() {
                        my_alpha_part ^ alpha_shares_acc
                    } else {
                        let r: u128 = rng.random();
                        alpha_shares_acc ^= r;
                        r
                    };
                    let entry = per_peer_payloads.get_mut(&id).unwrap();
                    entry.mac_alpha_share_hi = (s >> 64) as u64;
                    entry.mac_alpha_share_lo = s as u64;
                }
                self.mac_alpha_share = my_alpha_part;

                // Exact 20-bit uniform `y` via 2-dealer degree-`f` bit XOR (`a + b - 2*a*b` has
                // degree `2f <= t - 1`, giving exact `U[-(GAMMA1 - 1), GAMMA1]` with 0 extra rounds!):
                if is_bit_dealer {
                    let mut poly_f = vec![0i32; f];
                    let mut raw_vecs: BTreeMap<NodeId, Vec<u8>> = self
                        .roster
                        .iter()
                        .map(|&id| (id, Vec::with_capacity(y_len * 20 * 3)))
                        .collect();
                    for _ in 0..y_len {
                        let u20: u32 = rng.random_range(0..(1u32 << 20));
                        for bit in 0..20 {
                            let b_val = ((u20 >> bit) & 1) as i32;
                            for c in &mut poly_f {
                                *c = rng.random_range(0..Q);
                            }
                            for &id in &self.roster {
                                let sh = shamir_eval_mod_q(b_val, &poly_f, id) as u32;
                                raw_vecs
                                    .get_mut(&id)
                                    .unwrap()
                                    .extend_from_slice(&sh.to_le_bytes()[..3]);
                            }
                        }
                    }
                    for (id, vec_b) in raw_vecs {
                        per_peer_payloads.get_mut(&id).unwrap().y_bits_packed_3b =
                            ByteBuf::from(vec_b);
                    }
                    poly_f.zeroize();
                }

                if is_rw_dealer {
                    let mut poly_2f = vec![0i32; 2 * f];
                    let mut rw_vec = Vec::with_capacity(w_len);
                    for _ in 0..w_len {
                        let rw = rng.random_range(0..Q);
                        rw_vec.push(rw);
                        for c in &mut poly_2f {
                            *c = rng.random_range(0..Q);
                        }
                        for &id in &self.roster {
                            per_peer_payloads
                                .get_mut(&id)
                                .unwrap()
                                .rw_deg_2f
                                .push(shamir_eval_mod_q(rw, &poly_2f, id));
                        }
                    }
                    for &id in &self.roster {
                        per_peer_payloads.get_mut(&id).unwrap().rw_clear_for_core = rw_vec.clone();
                    }
                    poly_2f.zeroize();
                    rw_vec.zeroize();
                }

                self.in_r1.insert(my_id, per_peer_payloads.remove(&my_id).unwrap());
                let mut actions = Vec::with_capacity(m - 1);
                for &peer in &self.roster {
                    if peer == my_id {
                        continue;
                    }
                    let raw = cbor2::to_canonical_vec(&per_peer_payloads.remove(&peer).unwrap())
                        .map_err(|e| e.to_string())?;
                    let aead = self
                        .links
                        .get_mut(&peer)
                        .unwrap()
                        .seal_round_frame_owned(1, 21, 1, raw)?;
                    let wire = cbor2::to_canonical_vec(&OfflineWireEnvelope::Aead(aead))
                        .map_err(|e| e.to_string())?;
                    actions.push(ProtocolAction::SendDirect {
                        to: peer,
                        channel: CH_SANS_IO_MPC,
                        payload: wire,
                    });
                }
                self.stage = OfflineStage::WaitDealerShares;
                Ok(StepEffects::immediate(actions))
            }
            OfflineStage::WaitDealerShares => {
                let peer = input.from_peer.ok_or("EXPECTED_OFFLINE_R1_FRAME")?;
                if peer == my_id || !self.roster.contains(&peer) || self.in_r1.contains_key(&peer) {
                    return Err("INVALID_OR_DUPLICATE_OFFLINE_R1_PEER".into());
                }
                let OfflineWireEnvelope::Aead(frame) =
                    cbor2::from_slice(input.wire_frame).map_err(|e| format!("BAD_OFFLINE_R1_CBOR:{e}"))?
                else {
                    return Err("EXPECTED_AEAD_R1_ENVELOPE".into());
                };
                let pt = self
                    .links
                    .get_mut(&peer)
                    .unwrap()
                    .open_round_frame_owned(1, 21, 1, frame)?;
                let decoded: OfflineDealerSharePayload =
                    cbor2::from_slice(&pt).map_err(|e| format!("BAD_DEALER_PAYLOAD:{e}"))?;
                self.in_r1.insert(peer, decoded);
                if self.in_r1.len() < m {
                    return Ok(StepEffects::none());
                }

                let mut rng = derive_step_rng(
                    b"offline-salts",
                    &self.session_id,
                    my_id,
                    self.step_no,
                    input.step_entropy,
                )?;
                let y_len = self.bundle_slots * L * 256;
                let w_len = self.bundle_slots * K * 256;
                let mut bit_shares_d0 = Vec::with_capacity(y_len * 20);
                let mut bit_shares_d1 = Vec::with_capacity(y_len * 20);
                let mut rw_2f_acc = vec![0i32; w_len];
                let mut rw_clear_acc = vec![0i32; w_len];
                let mut mac_key_share = 0u128;

                for (idx, &id) in self.roster.iter().enumerate() {
                    let row = self.in_r1.remove(&id).unwrap();
                    mac_key_share ^=
                        ((row.mac_alpha_share_hi as u128) << 64) | (row.mac_alpha_share_lo as u128);
                    if idx < 2 {
                        if row.y_bits_packed_3b.len() != y_len * 20 * 3 {
                            return Err("INVALID_OFFLINE_Y_BITS_PACKED_LEN".into());
                        }
                        let dst = if idx == 0 {
                            &mut bit_shares_d0
                        } else {
                            &mut bit_shares_d1
                        };
                        for chunk in row.y_bits_packed_3b.chunks_exact(3) {
                            let v = (chunk[0] as i32)
                                | ((chunk[1] as i32) << 8)
                                | ((chunk[2] as i32) << 16);
                            if v >= Q {
                                return Err("NON_CANONICAL_OFFLINE_Y_BIT_SHARE".into());
                            }
                            dst.push(v);
                        }
                    }
                    if idx < num_dealers {
                        if row.rw_deg_2f.len() != w_len || row.rw_clear_for_core.len() != w_len {
                            return Err("INVALID_OFFLINE_DEALER_VECTOR_LEN".into());
                        }
                        for i in 0..w_len {
                            if row.rw_deg_2f[i] < 0
                                || row.rw_deg_2f[i] >= Q
                                || row.rw_clear_for_core[i] < 0
                                || row.rw_clear_for_core[i] >= Q
                            {
                                return Err("NON_CANONICAL_OFFLINE_RW_SHARE".into());
                            }
                            rw_2f_acc[i] = mod_q(rw_2f_acc[i] as i64 + row.rw_deg_2f[i] as i64);
                            rw_clear_acc[i] =
                                mod_q(rw_clear_acc[i] as i64 + row.rw_clear_for_core[i] as i64);
                        }
                    }
                }
                let mut y_2f_acc = vec![0i32; y_len];
                for coord in 0..y_len {
                    let mut u_acc = 0i64;
                    for bit in 0..20 {
                        let a = bit_shares_d0[20 * coord + bit] as i64;
                        let b = bit_shares_d1[20 * coord + bit] as i64;
                        let ab = mod_q(a * b) as i64;
                        let xor_sh = mod_q(a + b - 2 * ab) as i64;
                        u_acc = mod_q(u_acc + (xor_sh << bit)) as i64;
                    }
                    y_2f_acc[coord] = mod_q(u_acc - (GAMMA1 - 1) as i64);
                }
                bit_shares_d0.zeroize();
                bit_shares_d1.zeroize();
                self.mac_key_sum_share = mac_key_share;
                self.rw_sum_local = rw_clear_acc;

                let mut delta_w_shares = Vec::with_capacity(w_len);
                let mut slot_comms = Vec::with_capacity(self.bundle_slots);
                for slot in 0..self.bundle_slots {
                    let y_base = slot * L * 256;
                    let w_base = slot * K * 256;
                    let y2f_polys: [Poly; L] = core::array::from_fn(|j| {
                        Poly(core::array::from_fn(|n| y_2f_acc[y_base + j * 256 + n]))
                    });
                    let w2f_polys = mat_vec_mul(&self.transcript.a_hat, &y2f_polys);
                    for k_idx in 0..K {
                        for n in 0..256 {
                            let idx = w_base + k_idx * 256 + n;
                            delta_w_shares
                                .push(mod_q(w2f_polys[k_idx].0[n] as i64 - rw_2f_acc[idx] as i64));
                        }
                    }

                    let mut salt = [0u8; 32];
                    rng.fill(&mut salt);
                    let comm = compute_slot_nonce_poseidon_commitment(
                        self.transcript.key_slot_tag,
                        self.bundle_id,
                        my_id,
                        slot as u32,
                        &y2f_polys,
                        &salt,
                    )?;
                    self.y_shares.push(y2f_polys);
                    self.y_salts.push(salt);
                    slot_comms.push(ByteArray::new(comm));
                }

                let my_r2 = OfflineDeltaAndCommPayload {
                    delta_w_shares,
                    slot_commitments: slot_comms,
                };
                let raw_r2 = cbor2::to_canonical_vec(&my_r2).map_err(|e| e.to_string())?;
                self.in_r2.insert(my_id, my_r2);

                let mut actions = Vec::with_capacity(m - 1);
                for &peer in &self.roster {
                    if peer == my_id {
                        continue;
                    }
                    let aead = self.links.get_mut(&peer).unwrap().seal_round_frame(
                        2,
                        21,
                        2,
                        &raw_r2,
                    )?;
                    let wire = cbor2::to_canonical_vec(&OfflineWireEnvelope::Aead(aead))
                        .map_err(|e| e.to_string())?;
                    actions.push(ProtocolAction::SendDirect {
                        to: peer,
                        channel: CH_SANS_IO_MPC,
                        payload: wire,
                    });
                }
                self.stage = OfflineStage::WaitDeltaBroadcast;
                Ok(StepEffects::immediate(actions))
            }
            OfflineStage::WaitDeltaBroadcast => {
                let peer = input.from_peer.ok_or("EXPECTED_OFFLINE_R2_FRAME")?;
                if peer == my_id || !self.roster.contains(&peer) || self.in_r2.contains_key(&peer) {
                    return Err("INVALID_OR_DUPLICATE_OFFLINE_R2_PEER".into());
                }
                let OfflineWireEnvelope::Aead(frame) =
                    cbor2::from_slice(input.wire_frame).map_err(|e| format!("BAD_OFFLINE_R2_CBOR:{e}"))?
                else {
                    return Err("EXPECTED_AEAD_R2_ENVELOPE".into());
                };
                let pt = self
                    .links
                    .get_mut(&peer)
                    .unwrap()
                    .open_round_frame_owned(2, 21, 2, frame)?;
                let decoded: OfflineDeltaAndCommPayload =
                    cbor2::from_slice(&pt).map_err(|e| format!("BAD_R2_PAYLOAD:{e}"))?;
                self.in_r2.insert(peer, decoded);
                if self.in_r2.len() < m {
                    return Ok(StepEffects::none());
                }

                let mut rng = derive_step_rng(
                    b"offline-manifest-sig",
                    &self.session_id,
                    my_id,
                    self.step_no,
                    input.step_entropy,
                )?;
                let w_len = self.bundle_slots * K * 256;
                for &id in &self.roster {
                    let row = &self.in_r2[&id];
                    if row.delta_w_shares.len() != w_len
                        || row.slot_commitments.len() != self.bundle_slots
                    {
                        return Err("INVALID_OFFLINE_R2_VECTOR_LEN".into());
                    }
                }

                let mut delta_w = Vec::with_capacity(w_len);
                for idx in 0..w_len {
                    let pts: Vec<(NodeId, i32)> = self
                        .roster
                        .iter()
                        .map(|&id| (id, self.in_r2[&id].delta_w_shares[idx]))
                        .collect();
                    delta_w.push(reed_solomon_open_degree_checked_mod_q(&pts, 2 * f)?);
                }

                self.nonce_poseidon_commitments =
                    (0..self.bundle_slots).map(|_| BTreeMap::new()).collect();
                self.per_node_commit_roots.clear();
                for &id in &self.roster {
                    let mut peer_comms = Vec::with_capacity(self.bundle_slots);
                    for s in 0..self.bundle_slots {
                        let c = *self.in_r2[&id].slot_commitments[s];
                        self.nonce_poseidon_commitments[s].insert(id, c);
                        peer_comms.push(c);
                    }
                    self.per_node_commit_roots.push(ByteArray::new(
                        compute_node_bundle_commit_root(
                            self.transcript.key_slot_tag,
                            self.exec_epoch,
                            self.bundle_id,
                            id,
                            &peer_comms,
                        ),
                    ));
                }
                self.in_r2.clear();

                let mut w1_flat_bytes = Vec::with_capacity(self.bundle_slots * rta_core::ring::W1_BYTES);
                for slot in 0..self.bundle_slots {
                    let w_base = slot * K * 256;
                    let w_polys: [Poly; K] = core::array::from_fn(|k_idx| {
                        Poly(core::array::from_fn(|n| {
                            let idx = w_base + k_idx * 256 + n;
                            mod_q(self.rw_sum_local[idx] as i64 + delta_w[idx] as i64)
                        }))
                    });
                    let w1_p = high_bits_vec(&w_polys);
                    let enc = w1_encode(&w1_p);
                    w1_flat_bytes.extend_from_slice(&enc);
                    self.slots_w1_encoded.push(enc);
                    self.slots_w1_polys.push(w1_p);
                }
                self.rw_sum_local.zeroize();

                // Hardware `GF(2^128)` SPDZ MAC sacrifice share `sigma_i = (alpha_i XOR key_share_i) * H(w1)`:
                // Notice `XOR_i (alpha_i XOR key_share_i) == 0` across all `m` honest parties!
                let mac_val = compute_gf128_mac_digest(&self.session_id, 3, &w1_flat_bytes);
                let sigma_i = gf2_128_mul(self.mac_alpha_share ^ self.mac_key_sum_share, mac_val);

                let draft_manifest = PreSigBundleManifestV3 {
                    key_slot: self.transcript.key_slot_tag,
                    exec_epoch: self.exec_epoch,
                    bundle_id: self.bundle_id,
                    participants: self.roster.clone(),
                    slot_w1_packed: self
                        .slots_w1_encoded
                        .iter()
                        .map(|w| ByteBuf::from(w.to_vec()))
                        .collect(),
                    per_node_commit_roots: self.per_node_commit_roots.clone(),
                    quorum_attestation_sigs: Vec::new(),
                };
                let freeze_digest = presig_manifest_v3_signing_digest(&draft_manifest);
                let mut sig_seed = [0u8; 32];
                rng.fill(&mut sig_seed);
                let sig = self.local_ident.sign_context_with_seed(
                    &sig_seed,
                    MANIFEST_ATTEST_CTX,
                    &freeze_digest,
                )?;
                sig_seed.zeroize();

                let my_r3 = OfflineMacAndManifestSigPayload {
                    w1_encoded: draft_manifest.slot_w1_packed,
                    mac_sigma_hi: (sigma_i >> 64) as u64,
                    mac_sigma_lo: sigma_i as u64,
                    manifest_sig: ByteBuf::from(sig.to_vec()),
                };
                let raw_r3 = cbor2::to_canonical_vec(&my_r3).map_err(|e| e.to_string())?;
                self.in_r3.insert(my_id, my_r3);

                let mut actions = Vec::with_capacity(m - 1);
                for &peer in &self.roster {
                    if peer == my_id {
                        continue;
                    }
                    let aead = self.links.get_mut(&peer).unwrap().seal_round_frame(
                        3,
                        21,
                        3,
                        &raw_r3,
                    )?;
                    let wire = cbor2::to_canonical_vec(&OfflineWireEnvelope::Aead(aead))
                        .map_err(|e| e.to_string())?;
                    actions.push(ProtocolAction::SendDirect {
                        to: peer,
                        channel: CH_SANS_IO_MPC,
                        payload: wire,
                    });
                }
                self.stage = OfflineStage::WaitMacAndSigs;
                Ok(StepEffects::immediate(actions))
            }
            OfflineStage::WaitMacAndSigs => {
                let peer = input.from_peer.ok_or("EXPECTED_OFFLINE_R3_FRAME")?;
                if peer == my_id || !self.roster.contains(&peer) || self.in_r3.contains_key(&peer) {
                    return Err("INVALID_OR_DUPLICATE_OFFLINE_R3_PEER".into());
                }
                let OfflineWireEnvelope::Aead(frame) =
                    cbor2::from_slice(input.wire_frame).map_err(|e| format!("BAD_OFFLINE_R3_CBOR:{e}"))?
                else {
                    return Err("EXPECTED_AEAD_R3_ENVELOPE".into());
                };
                let pt = self
                    .links
                    .get_mut(&peer)
                    .unwrap()
                    .open_round_frame_owned(3, 21, 3, frame)?;
                let decoded: OfflineMacAndManifestSigPayload =
                    cbor2::from_slice(&pt).map_err(|e| format!("BAD_R3_PAYLOAD:{e}"))?;
                self.in_r3.insert(peer, decoded);
                if self.in_r3.len() < m {
                    return Ok(StepEffects::none());
                }

                let mut manifest = PreSigBundleManifestV3 {
                    key_slot: self.transcript.key_slot_tag,
                    exec_epoch: self.exec_epoch,
                    bundle_id: self.bundle_id,
                    participants: self.roster.clone(),
                    slot_w1_packed: self
                        .slots_w1_encoded
                        .iter()
                        .map(|w| ByteBuf::from(w.to_vec()))
                        .collect(),
                    per_node_commit_roots: std::mem::take(&mut self.per_node_commit_roots),
                    quorum_attestation_sigs: Vec::with_capacity(m),
                };
                let freeze_digest = presig_manifest_v3_signing_digest(&manifest);

                let mut sigma_xor = 0u128;
                for &id in &self.roster {
                    let row = self.in_r3.remove(&id).unwrap();
                    if row.w1_encoded != manifest.slot_w1_packed {
                        return Err("OFFLINE_W1_CONSENSUS_MISMATCH".into());
                    }
                    sigma_xor ^= ((row.mac_sigma_hi as u128) << 64) | (row.mac_sigma_lo as u128);
                    if id != my_id {
                        let raw_sig: [u8; SIG_BYTES] = row
                            .manifest_sig
                            .as_slice()
                            .try_into()
                            .map_err(|_| "INVALID_MANIFEST_SIG_LEN".to_string())?;
                        let pk = ml_dsa_65::PublicKey::try_from_bytes(*self.peer_pubs[&id].auth_pk)
                            .map_err(|_| "INVALID_PEER_AUTH_PK".to_string())?;
                        if !pk.verify(&freeze_digest, &raw_sig, MANIFEST_ATTEST_CTX) {
                            return Err(format!("OFFLINE_MANIFEST_SIG_VERIFY_FAILED:{id}"));
                        }
                    }
                    manifest.quorum_attestation_sigs.push(row.manifest_sig);
                }

                if self.rules.has(RuleId::SpdzMacBeforeZRelease) && sigma_xor != 0 {
                    return Err("OFFLINE_SPDZ_GF128_MAC_SACRIFICE_FAILED".into());
                }

                for enc in &self.slots_w1_encoded {
                    rta_ct::open_slice(enc);
                }

                let out = AeadParticipantBundleOut {
                    node_id: my_id,
                    manifest,
                    public_bundle: PreSignatureBundlePublic {
                        bundle_id: self.bundle_id,
                        bundle_width: self.bundle_slots,
                        slots_w1_encoded: std::mem::take(&mut self.slots_w1_encoded),
                        slots_w1_polys: std::mem::take(&mut self.slots_w1_polys),
                        nonce_poseidon_commitments: std::mem::take(
                            &mut self.nonce_poseidon_commitments,
                        ),
                    },
                    local_share: ReplicaNonceBundleShare {
                        bundle_id: self.bundle_id,
                        y_shares: std::mem::take(&mut self.y_shares),
                        y_salts: std::mem::take(&mut self.y_salts),
                    },
                    aead_rounds: 4,
                };
                self.stage = OfflineStage::Done;
                Ok(StepEffects::immediate(vec![ProtocolAction::Completed(
                    ProtocolOutput::OfflineBundle(Box::new(out)),
                )]))
            }
            OfflineStage::Done => Err("OFFLINE_STATE_MACHINE_ALREADY_DONE".into()),
        }
    }
}

// ============================================================================
// 4. Sans-I/O Online Private Signing State Machine (`OnlineSignStateMachine`)
// ============================================================================

#[cfg(any(test, feature = "__internal_rule_drop_audit"))]
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
enum OnlineWireEnvelope {
    Handshake(MpcAeadHandshakeMsg),
    Aead(AeadRoundFrame),
}

#[cfg(any(test, feature = "__internal_rule_drop_audit"))]
#[derive(Clone, Debug, Cbor)]
struct OnlineMaskDealPayload {
    #[cbor(key = 1)]
    mz_share: Vec<i32>,
    #[cbor(key = 2)]
    mv_share: Vec<i32>,
    #[cbor(key = 3)]
    mac_alpha_hi: u64,
    #[cbor(key = 4)]
    mac_alpha_lo: u64,
}

#[cfg(any(test, feature = "__internal_rule_drop_audit"))]
#[derive(Clone, Debug, Cbor)]
struct OnlineMaskedSlotBroadcast {
    #[cbor(key = 1)]
    signed_header: SignedDisputeBroadcastFrame,
    #[cbor(key = 2)]
    delta_z: Vec<i32>,
    #[cbor(key = 3)]
    delta_v: Vec<i32>,
}

#[cfg(any(test, feature = "__internal_rule_drop_audit"))]
#[derive(Clone, Debug, Cbor)]
struct OnlineGateAndPermitPayload {
    #[cbor(key = 1)]
    decisions: Vec<u8>, // 2 bytes `[env_ok, accept_ok]` per slot
    #[cbor(key = 2)]
    mac_sigma_hi: u64,
    #[cbor(key = 3)]
    mac_sigma_lo: u64,
    #[cbor(key = 4)]
    permit: Option<EchoPermitVote>,
    #[cbor(key = 5)]
    signed_history: Vec<SignedDisputeBroadcastFrame>,
}

#[cfg(any(test, feature = "__internal_rule_drop_audit"))]
#[derive(Clone, Debug, Cbor)]
struct OnlineOpenWinnerPayload {
    #[cbor(key = 1)]
    winning_slot: u8,
    #[cbor(key = 2)]
    z_share: Vec<i32>,
}

/// Optional Byzantine behavior hooks for deterministic testing in `ProtocolMeter` & `dropped_rules_audit`.
#[cfg(any(test, feature = "__internal_rule_drop_audit"))]
#[derive(Clone, Debug, Default)]
pub struct SansIoOnlineFaultConfig {
    pub poison_slot0_delta: Option<i32>,
    pub corrupt_mac_tag: bool,
    pub equivocate_to_highest_peer: bool,
    pub force_accept_bit_override: Option<u8>,
}

#[cfg(any(test, feature = "__internal_rule_drop_audit"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OnlineStage {
    Init,
    WaitHandshakes,
    WaitMaskDeals,
    WaitMaskedBroadcast,
    WaitGateAndPermits,
    WaitOpenWinner,
    Done,
}

/// Simplified Sans-I/O rule-drop & meter audit harness for online threshold `ML-DSA-65` flow
/// (NOT bit-sliced and NOT for production signing; production uses [`crate::online::run_aead_online_sign_with_fault_isolation_and_wal`]).
#[cfg(any(test, feature = "__internal_rule_drop_audit"))]
#[derive(Clone)]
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
    local_ident: std::sync::Arc<MpcPeerPrivateIdentity>,
    peer_pubs: BTreeMap<NodeId, MpcPeerPublicIdentity>,
    roster_pks: BTreeMap<NodeId, [u8; PK_BYTES]>,
    msg: Vec<u8>,
    ctx: Vec<u8>,
    rules: RuleMask,
    fault_cfg: SansIoOnlineFaultConfig,
    durable_consumed_bundles: BTreeSet<u64>,
    stage: OnlineStage,
    step_no: u64,
    pendings: BTreeMap<NodeId, PendingHandshakeHalf>,
    links: BTreeMap<NodeId, std::sync::Arc<std::sync::Mutex<MpcAeadLink>>>,
    in_hs: BTreeMap<NodeId, MpcAeadHandshakeMsg>,
    in_r1: BTreeMap<NodeId, OnlineMaskDealPayload>,
    in_r2: BTreeMap<NodeId, OnlineMaskedSlotBroadcast>,
    in_r3: BTreeMap<NodeId, OnlineGateAndPermitPayload>,
    in_r4: BTreeMap<NodeId, OnlineOpenWinnerPayload>,
    echo: EchoTranscriptHasher,
    wire_signed_history: Vec<SignedDisputeBroadcastFrame>,
    mac_cancel_share: u128,
    singles: Vec<SingleSlotSigShare>,
    c_tildes: Vec<[u8; rta_core::ring::CTILDE_BYTES]>,
    ct_fulls: Vec<[Poly; K]>,
    ct0s: Vec<[Poly; K]>,
    local_decisions: Vec<u8>,
    winning_slot: Option<usize>,
    rejected_count: usize,
}

#[cfg(any(test, feature = "__internal_rule_drop_audit"))]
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
        local_ident: std::sync::Arc<MpcPeerPrivateIdentity>,
        peer_pubs: BTreeMap<NodeId, MpcPeerPublicIdentity>,
        msg: Vec<u8>,
        ctx: Vec<u8>,
    ) -> Result<Self, String> {
        Self::with_rules_and_faults(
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
    pub fn with_rules_and_faults(
        chain_id: &str,
        exec_epoch: u64,
        attempt_no: u8,
        transcript: PqKeyTranscript,
        replica: ReplicaState,
        pub_bundle: PreSignatureBundlePublic,
        nonce_share: ReplicaNonceBundleShare,
        signer_set: Vec<NodeId>,
        local_ident: std::sync::Arc<MpcPeerPrivateIdentity>,
        peer_pubs: BTreeMap<NodeId, MpcPeerPublicIdentity>,
        msg: Vec<u8>,
        ctx: Vec<u8>,
        rules: RuleMask,
        fault_cfg: SansIoOnlineFaultConfig,
        durable_consumed_bundles: BTreeSet<u64>,
    ) -> Result<Self, String> {
        validate_signer_set(&signer_set, transcript.threshold)?;
        if signer_set.windows(2).any(|w| w[0] >= w[1])
            || !signer_set.contains(&local_ident.node_id)
            || pub_bundle.bundle_width == 0
            || pub_bundle.bundle_width > rta_zk::threshold::SLOTS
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
        let echo = EchoTranscriptHasher::new(chain_id, session_id, &signer_set);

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
            stage: OnlineStage::Init,
            step_no: 0,
            pendings: BTreeMap::new(),
            links: BTreeMap::new(),
            in_hs: BTreeMap::new(),
            in_r1: BTreeMap::new(),
            in_r2: BTreeMap::new(),
            in_r3: BTreeMap::new(),
            in_r4: BTreeMap::new(),
            echo,
            wire_signed_history: Vec::new(),
            mac_cancel_share: 0,
            singles: Vec::new(),
            c_tildes: Vec::new(),
            ct_fulls: Vec::new(),
            ct0s: Vec::new(),
            local_decisions: Vec::new(),
            winning_slot: None,
            rejected_count: 0,
        })
    }

    pub fn durable_consumed_bundles(&self) -> &BTreeSet<u64> {
        &self.durable_consumed_bundles
    }

    pub fn attempt_no(&self) -> u8 {
        self.attempt_no
    }
}

#[cfg(any(test, feature = "__internal_rule_drop_audit"))]
impl SansIoParty for OnlineSignStateMachine {
    fn local_id(&self) -> NodeId {
        self.local_ident.node_id
    }

    fn phase(&self) -> ProtocolPhase {
        ProtocolPhase::Online
    }

    fn is_complete(&self) -> bool {
        self.stage == OnlineStage::Done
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
        self.step_no += 1;
        let my_id = self.local_ident.node_id;
        let t = self.signer_set.len();
        let n_slots = self.pub_bundle.bundle_width;

        match self.stage {
            OnlineStage::Init => {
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
                for &peer in &self.signer_set {
                    if peer == my_id {
                        continue;
                    }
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
                    let wire = cbor2::to_canonical_vec(&OnlineWireEnvelope::Handshake(msg))
                        .map_err(|e| e.to_string())?;
                    self.pendings.insert(peer, pend);
                    actions.push(ProtocolAction::SendDirect {
                        to: peer,
                        channel: CH_SANS_IO_MPC,
                        payload: wire,
                    });
                }
                self.stage = OnlineStage::WaitHandshakes;
                let barrier = WalBarrierKind::ReservePresigBundle {
                    key_slot: self.transcript.key_slot_tag,
                    exec_epoch: self.exec_epoch,
                    bundle_id: self.pub_bundle.bundle_id,
                };
                Ok(StepEffects::gated_by_wal(barrier, actions, self.rules))
            }
            OnlineStage::WaitHandshakes => {
                let peer = input.from_peer.ok_or("EXPECTED_ONLINE_HS_FRAME")?;
                if peer == my_id
                    || !self.signer_set.contains(&peer)
                    || self.in_hs.contains_key(&peer)
                {
                    return Err("INVALID_OR_DUPLICATE_ONLINE_HS_PEER".into());
                }
                let OnlineWireEnvelope::Handshake(hs) =
                    cbor2::from_slice(input.wire_frame).map_err(|e| format!("BAD_ONLINE_HS_CBOR:{e}"))?
                else {
                    return Err("EXPECTED_ONLINE_HS_ENVELOPE".into());
                };
                self.in_hs.insert(peer, hs);
                if self.in_hs.len() < t - 1 {
                    return Ok(StepEffects::none());
                }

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
                    self.links
                        .insert(p, std::sync::Arc::new(std::sync::Mutex::new(link)));
                }

                // Round 1: Deal zero-sum additive mod-Q masks `(mz, mv)` + `GF(2^128)` SPDZ MAC cancel shares.
                let mut rng = derive_step_rng(
                    b"online-masks",
                    &self.session_id,
                    my_id,
                    self.step_no,
                    input.step_entropy,
                )?;
                let z_len = n_slots * L * 256;
                let v_len = n_slots * K * 256;
                let last_peer = *self.signer_set.last().unwrap();

                let mut mz_by_peer: BTreeMap<NodeId, Vec<i32>> = self
                    .signer_set
                    .iter()
                    .map(|&id| (id, vec![0i32; z_len]))
                    .collect();
                let mut mv_by_peer: BTreeMap<NodeId, Vec<i32>> = self
                    .signer_set
                    .iter()
                    .map(|&id| (id, vec![0i32; v_len]))
                    .collect();

                for idx in 0..z_len {
                    let mut sum = 0i64;
                    for &id in &self.signer_set {
                        if id == last_peer {
                            mz_by_peer.get_mut(&id).unwrap()[idx] = mod_q(-sum);
                        } else {
                            let r = rng.random_range(0..Q);
                            mz_by_peer.get_mut(&id).unwrap()[idx] = r;
                            sum = mod_q(sum + r as i64) as i64;
                        }
                    }
                }
                for idx in 0..v_len {
                    let mut sum = 0i64;
                    for &id in &self.signer_set {
                        if id == last_peer {
                            mv_by_peer.get_mut(&id).unwrap()[idx] = mod_q(-sum);
                        } else {
                            let r = rng.random_range(0..Q);
                            mv_by_peer.get_mut(&id).unwrap()[idx] = r;
                            sum = mod_q(sum + r as i64) as i64;
                        }
                    }
                }

                let mut mac_xor_acc = 0u128;
                let mut mac_by_peer = BTreeMap::new();
                for &id in &self.signer_set {
                    let s = if id == last_peer {
                        mac_xor_acc
                    } else {
                        let r: u128 = rng.random();
                        mac_xor_acc ^= r;
                        r
                    };
                    mac_by_peer.insert(id, s);
                }

                self.in_r1.insert(
                    my_id,
                    OnlineMaskDealPayload {
                        mz_share: mz_by_peer.remove(&my_id).unwrap(),
                        mv_share: mv_by_peer.remove(&my_id).unwrap(),
                        mac_alpha_hi: (mac_by_peer[&my_id] >> 64) as u64,
                        mac_alpha_lo: mac_by_peer[&my_id] as u64,
                    },
                );

                let mut actions = Vec::with_capacity(t - 1);
                for &peer in &self.signer_set {
                    if peer == my_id {
                        continue;
                    }
                    let payload = OnlineMaskDealPayload {
                        mz_share: mz_by_peer.remove(&peer).unwrap(),
                        mv_share: mv_by_peer.remove(&peer).unwrap(),
                        mac_alpha_hi: (mac_by_peer[&peer] >> 64) as u64,
                        mac_alpha_lo: mac_by_peer[&peer] as u64,
                    };
                    let raw = cbor2::to_canonical_vec(&payload).map_err(|e| e.to_string())?;
                    let aead = self
                        .links[&peer]
                        .lock()
                        .unwrap()
                        .seal_round_frame_owned(1, 22, 1, raw)?;
                    let wire = cbor2::to_canonical_vec(&OnlineWireEnvelope::Aead(aead))
                        .map_err(|e| e.to_string())?;
                    actions.push(ProtocolAction::SendDirect {
                        to: peer,
                        channel: CH_SANS_IO_MPC,
                        payload: wire,
                    });
                }
                self.stage = OnlineStage::WaitMaskDeals;
                Ok(StepEffects::immediate(actions))
            }
            OnlineStage::WaitMaskDeals => {
                let peer = input.from_peer.ok_or("EXPECTED_ONLINE_R1_FRAME")?;
                if peer == my_id
                    || !self.signer_set.contains(&peer)
                    || self.in_r1.contains_key(&peer)
                {
                    return Err("INVALID_OR_DUPLICATE_ONLINE_R1_PEER".into());
                }
                let OnlineWireEnvelope::Aead(frame) =
                    cbor2::from_slice(input.wire_frame).map_err(|e| format!("BAD_ONLINE_R1_CBOR:{e}"))?
                else {
                    return Err("EXPECTED_ONLINE_AEAD_R1".into());
                };
                let pt = self
                    .links[&peer]
                    .lock()
                    .unwrap()
                    .open_round_frame_owned(1, 22, 1, frame)?;
                let decoded: OnlineMaskDealPayload =
                    cbor2::from_slice(&pt).map_err(|e| format!("BAD_ONLINE_MASK_DEAL:{e}"))?;
                self.in_r1.insert(peer, decoded);
                if self.in_r1.len() < t {
                    return Ok(StepEffects::none());
                }

                let mut rng = derive_step_rng(
                    b"online-bcast",
                    &self.session_id,
                    my_id,
                    self.step_no,
                    input.step_entropy,
                )?;
                let z_len = n_slots * L * 256;
                let v_len = n_slots * K * 256;
                let mut mz_local = vec![0i32; z_len];
                let mut mv_local = vec![0i32; v_len];
                let mut mac_cancel = 0u128;
                for &id in &self.signer_set {
                    let row = self.in_r1.remove(&id).unwrap();
                    if row.mz_share.len() != z_len || row.mv_share.len() != v_len {
                        return Err("INVALID_ONLINE_MASK_VECTOR_LEN".into());
                    }
                    mac_cancel ^= ((row.mac_alpha_hi as u128) << 64) | (row.mac_alpha_lo as u128);
                    for i in 0..z_len {
                        mz_local[i] = mod_q(mz_local[i] as i64 + row.mz_share[i] as i64);
                    }
                    for i in 0..v_len {
                        mv_local[i] = mod_q(mv_local[i] as i64 + row.mv_share[i] as i64);
                    }
                }
                self.mac_cancel_share = mac_cancel;

                let mu = compute_mu(&self.transcript.tr, &self.msg, &self.ctx);
                let mut delta_z = vec![0i32; z_len];
                let mut delta_v = vec![0i32; v_len];

                for slot in 0..n_slots {
                    let mut single = replica_create_single_slot_share(
                        &self.transcript,
                        &self.replica,
                        &self.pub_bundle,
                        &self.nonce_share,
                        &self.signer_set,
                        slot,
                        &self.msg,
                        &self.ctx,
                    )
                    .map_err(|e| format!("{e:?}"))?;
                    if let Some(poison) = self.fault_cfg.poison_slot0_delta {
                        if slot == 0 {
                            single.masked_z[0].0[0] =
                                mod_q(single.masked_z[0].0[0] as i64 + poison as i64);
                        }
                    }

                    let c_tilde = compute_c_tilde(&mu, &self.pub_bundle.slots_w1_encoded[slot]);
                    let c_poly = sample_in_ball(&c_tilde);
                    let ct_full: [Poly; K] = core::array::from_fn(|k_idx| {
                        poly_mul(&c_poly, &self.transcript.t_full[k_idx])
                    });
                    let ct0: [Poly; K] =
                        core::array::from_fn(|k_idx| poly_mul(&c_poly, &self.transcript.t0[k_idx]));
                    let az_part = mat_vec_mul(&self.transcript.a_hat, &single.masked_z);

                    for j in 0..L {
                        for n in 0..256 {
                            let idx = slot * L * 256 + j * 256 + n;
                            // Zero-sum mask `mz_local` cancels across all `t` signers when summed!
                            delta_z[idx] =
                                mod_q(single.masked_z[j].0[n] as i64 + mz_local[idx] as i64);
                        }
                    }
                    for k_idx in 0..K {
                        for n in 0..256 {
                            let idx = slot * K * 256 + k_idx * 256 + n;
                            let mut val = az_part[k_idx].0[n] as i64 + mv_local[idx] as i64;
                            if my_id == self.signer_set[0] {
                                val -= ct_full[k_idx].0[n] as i64;
                            }
                            delta_v[idx] = mod_q(val);
                        }
                    }

                    self.singles.push(single);
                    self.c_tildes.push(c_tilde);
                    self.ct_fulls.push(ct_full);
                    self.ct0s.push(ct0);
                }
                mz_local.zeroize();
                mv_local.zeroize();

                let serialize_dv = |dz: &[i32], dv: &[i32]| -> Vec<u8> {
                    let mut bytes = Vec::with_capacity((dz.len() + dv.len()) * 4);
                    for &x in dz.iter().chain(dv.iter()) {
                        bytes.extend_from_slice(&x.to_le_bytes());
                    }
                    bytes
                };
                let canonical_bytes = serialize_dv(&delta_z, &delta_v);
                let mut sig_seed = [0u8; 32];
                rng.fill(&mut sig_seed);
                let normal_hdr = SignedDisputeBroadcastFrame::sign_seeded(
                    self.session_id,
                    2,
                    &canonical_bytes,
                    &self.local_ident,
                    &sig_seed,
                )?;
                self.wire_signed_history.push(normal_hdr.clone());

                let my_bcast = OnlineMaskedSlotBroadcast {
                    signed_header: normal_hdr,
                    delta_z: delta_z.clone(),
                    delta_v: delta_v.clone(),
                };
                let normal_raw = cbor2::to_canonical_vec(&my_bcast).map_err(|e| e.to_string())?;
                self.in_r2.insert(my_id, my_bcast);

                let highest_peer = *self.signer_set.last().unwrap();
                let mut actions = Vec::with_capacity(t - 1);
                for &peer in &self.signer_set {
                    if peer == my_id {
                        continue;
                    }
                    let raw_for_peer =
                        if self.fault_cfg.equivocate_to_highest_peer && peer == highest_peer {
                            let mut alt_dz = delta_z.clone();
                            alt_dz[0] = mod_q(alt_dz[0] as i64 + 1);
                            let alt_bytes = serialize_dv(&alt_dz, &delta_v);
                            let mut alt_seed = [0u8; 32];
                            rng.fill(&mut alt_seed);
                            let alt_hdr = SignedDisputeBroadcastFrame::sign_seeded(
                                self.session_id,
                                2,
                                &alt_bytes,
                                &self.local_ident,
                                &alt_seed,
                            )?;
                            alt_seed.zeroize();
                            cbor2::to_canonical_vec(&OnlineMaskedSlotBroadcast {
                                signed_header: alt_hdr,
                                delta_z: alt_dz,
                                delta_v: delta_v.clone(),
                            })
                            .map_err(|e| e.to_string())?
                        } else {
                            normal_raw.clone()
                        };
                    let aead = self
                        .links[&peer]
                        .lock()
                        .unwrap()
                        .seal_round_frame_owned(2, 22, 2, raw_for_peer)?;
                    let wire = cbor2::to_canonical_vec(&OnlineWireEnvelope::Aead(aead))
                        .map_err(|e| e.to_string())?;
                    actions.push(ProtocolAction::SendDirect {
                        to: peer,
                        channel: CH_SANS_IO_MPC,
                        payload: wire,
                    });
                }
                sig_seed.zeroize();
                self.stage = OnlineStage::WaitMaskedBroadcast;
                Ok(StepEffects::immediate(actions))
            }
            OnlineStage::WaitMaskedBroadcast => {
                let peer = input.from_peer.ok_or("EXPECTED_ONLINE_R2_FRAME")?;
                if peer == my_id
                    || !self.signer_set.contains(&peer)
                    || self.in_r2.contains_key(&peer)
                {
                    return Err("INVALID_OR_DUPLICATE_ONLINE_R2_PEER".into());
                }
                let OnlineWireEnvelope::Aead(frame) =
                    cbor2::from_slice(input.wire_frame).map_err(|e| format!("BAD_ONLINE_R2_CBOR:{e}"))?
                else {
                    return Err("EXPECTED_ONLINE_AEAD_R2".into());
                };
                let pt = self
                    .links[&peer]
                    .lock()
                    .unwrap()
                    .open_round_frame_owned(2, 22, 2, frame)?;
                let decoded: OnlineMaskedSlotBroadcast =
                    cbor2::from_slice(&pt).map_err(|e| format!("BAD_ONLINE_BCAST:{e}"))?;

                let z_len = n_slots * L * 256;
                let v_len = n_slots * K * 256;
                if decoded.delta_z.len() != z_len
                    || decoded.delta_v.len() != v_len
                    || decoded.signed_header.sender != peer
                    || *decoded.signed_header.session_id != self.session_id
                    || decoded.signed_header.round != 2
                {
                    return Err("ONLINE_SIGNED_BCAST_HEADER_MISMATCH".into());
                }
                let mut flat = Vec::with_capacity((z_len + v_len) * 4);
                for &x in decoded.delta_z.iter().chain(decoded.delta_v.iter()) {
                    if !(0..Q).contains(&x) {
                        return Err("NON_CANONICAL_ONLINE_BCAST_COEFF".into());
                    }
                    flat.extend_from_slice(&x.to_le_bytes());
                }
                let actual_sha3: [u8; 32] = Sha3_256::digest(&flat).into();
                if *decoded.signed_header.payload_sha3 != actual_sha3
                    || !decoded.signed_header.verify(&self.roster_pks[&peer])
                {
                    return Err("ONLINE_SIGNED_BCAST_SIG_INVALID".into());
                }
                self.wire_signed_history.push(decoded.signed_header.clone());
                self.in_r2.insert(peer, decoded);
                if self.in_r2.len() < t {
                    return Ok(StepEffects::none());
                }

                let mut rng = derive_step_rng(
                    b"online-permit",
                    &self.session_id,
                    my_id,
                    self.step_no,
                    input.step_entropy,
                )?;
                // Absorb ordered broadcast digests into `EchoTranscriptHasher`:
                let ordered_digests: Vec<(NodeId, [u8; 32])> = self
                    .signer_set
                    .iter()
                    .map(|&id| (id, *self.in_r2[&id].signed_header.payload_sha3))
                    .collect();
                let ordered_refs: Vec<(NodeId, &[u8])> = ordered_digests
                    .iter()
                    .map(|(id, dig)| (*id, dig.as_slice()))
                    .collect();
                self.echo.absorb_broadcast_round(2, 3, &ordered_refs);

                // Reconstruct candidate `(z_cand, v_cand)` inside the private evaluation circuit
                // and compute `[env_ok, accept_ok]` per slot (NEVER transmitting `z^{(i)}` yet!):
                let mut decisions = Vec::with_capacity(2 * n_slots);
                let mut first_win = None;
                for slot in 0..n_slots {
                    let mut z_cand: [Poly; L] = [Poly::ZERO; L];
                    let mut v_cand: [Poly; K] = [Poly::ZERO; K];
                    for &id in &self.signer_set {
                        let row = &self.in_r2[&id];
                        for j in 0..L {
                            for n in 0..256 {
                                let idx = slot * L * 256 + j * 256 + n;
                                z_cand[j].0[n] =
                                    mod_q(z_cand[j].0[n] as i64 + row.delta_z[idx] as i64);
                            }
                        }
                        for k_idx in 0..K {
                            for n in 0..256 {
                                let idx = slot * K * 256 + k_idx * 256 + n;
                                v_cand[k_idx].0[n] =
                                    mod_q(v_cand[k_idx].0[n] as i64 + row.delta_v[idx] as i64);
                            }
                        }
                    }

                    let expected_w1 = &self.pub_bundle.slots_w1_polys[slot];
                    let r1_actual = high_bits_vec(&v_cand);
                    let env_ok =
                        u8::from(high_bits_adjacent_count(&r1_actual, expected_w1) == K * 256);

                    let z_ok = vec_inf_norm(&z_cand) < (GAMMA1 - BETA);
                    let r0_ok = vec_inf_norm(&low_bits_centered_vec(&v_cand)) < (GAMMA2 - BETA);
                    let w1_match = r1_actual == *expected_w1;
                    let ct0_ok = vec_inf_norm(&self.ct0s[slot]) < GAMMA2;
                    let v_plus_ct0: [Poly; K] =
                        core::array::from_fn(|k_idx| v_cand[k_idx].add(&self.ct0s[slot][k_idx]));
                    let neg_ct0: [Poly; K] =
                        core::array::from_fn(|k_idx| Poly::ZERO.sub(&self.ct0s[slot][k_idx]));
                    let (_, weight) = make_hint_vec(&neg_ct0, &v_plus_ct0);
                    let mut accept_ok =
                        u8::from(env_ok == 1 && z_ok && r0_ok && w1_match && ct0_ok && weight <= OMEGA);
                    if let Some(forced) = self.fault_cfg.force_accept_bit_override {
                        if slot == 0 {
                            accept_ok = forced;
                        }
                    }

                    z_cand.iter_mut().for_each(Zeroize::zeroize);
                    v_cand.iter_mut().for_each(Zeroize::zeroize);

                    decisions.push(env_ok);
                    decisions.push(accept_ok);
                    if first_win.is_none() && accept_ok == 1 {
                        first_win = Some(slot);
                    }
                }
                self.in_r2.clear();
                self.local_decisions = decisions.clone();
                self.winning_slot = first_win;

                let mac_val = compute_gf128_mac_digest(&self.session_id, 3, &decisions);
                let mut sigma_i = gf2_128_mul(self.mac_cancel_share, mac_val);
                if self.fault_cfg.corrupt_mac_tag {
                    sigma_i ^= 0xDEAD_BEEF_CAFE_BABE_1234_5678_9ABC_DEF1u128;
                }

                let permit = {
                    let mut sig_seed = [0u8; 32];
                    rng.fill(&mut sig_seed);
                    let p = self.echo.sign_open_winner_permit_seeded(
                        first_win.unwrap_or(0) as u8,
                        &self.local_ident,
                        &sig_seed,
                    )?;
                    sig_seed.zeroize();
                    Some(p)
                };

                let my_r3 = OnlineGateAndPermitPayload {
                    decisions,
                    mac_sigma_hi: (sigma_i >> 64) as u64,
                    mac_sigma_lo: sigma_i as u64,
                    permit,
                    signed_history: self.wire_signed_history.clone(),
                };
                let raw_r3 = cbor2::to_canonical_vec(&my_r3).map_err(|e| e.to_string())?;
                self.in_r3.insert(my_id, my_r3);

                let mut actions = Vec::with_capacity(t - 1);
                for &peer in &self.signer_set {
                    if peer == my_id {
                        continue;
                    }
                    let aead = self.links[&peer].lock().unwrap().seal_round_frame(
                        3,
                        22,
                        3,
                        &raw_r3,
                    )?;
                    let wire = cbor2::to_canonical_vec(&OnlineWireEnvelope::Aead(aead))
                        .map_err(|e| e.to_string())?;
                    actions.push(ProtocolAction::SendDirect {
                        to: peer,
                        channel: CH_SANS_IO_MPC,
                        payload: wire,
                    });
                }
                self.stage = OnlineStage::WaitGateAndPermits;
                Ok(StepEffects::immediate(actions))
            }
            OnlineStage::WaitGateAndPermits => {
                let peer = input.from_peer.ok_or("EXPECTED_ONLINE_R3_FRAME")?;
                if peer == my_id
                    || !self.signer_set.contains(&peer)
                    || self.in_r3.contains_key(&peer)
                {
                    return Err("INVALID_OR_DUPLICATE_ONLINE_R3_PEER".into());
                }
                let OnlineWireEnvelope::Aead(frame) =
                    cbor2::from_slice(input.wire_frame).map_err(|e| format!("BAD_ONLINE_R3_CBOR:{e}"))?
                else {
                    return Err("EXPECTED_ONLINE_AEAD_R3".into());
                };
                let pt = self
                    .links[&peer]
                    .lock()
                    .unwrap()
                    .open_round_frame_owned(3, 22, 3, frame)?;
                let decoded: OnlineGateAndPermitPayload =
                    cbor2::from_slice(&pt).map_err(|e| format!("BAD_ONLINE_GATE_PAYLOAD:{e}"))?;
                self.in_r3.insert(peer, decoded);
                if self.in_r3.len() < t {
                    return Ok(StepEffects::none());
                }

                // Collect all wire-signed broadcast frames across peers to detect equivocation (`T07`):
                let mut all_signed_frames = Vec::new();
                let mut sigma_xor = 0u128;
                let mut decision_mismatch = false;
                for &id in &self.signer_set {
                    let row = &self.in_r3[&id];
                    if row.decisions != self.local_decisions {
                        decision_mismatch = true;
                    }
                    sigma_xor ^= ((row.mac_sigma_hi as u128) << 64) | (row.mac_sigma_lo as u128);
                    all_signed_frames.extend(row.signed_history.iter().cloned());
                }

                // Check for cryptographic broadcast equivocation first:
                for i in 0..all_signed_frames.len() {
                    for j in (i + 1)..all_signed_frames.len() {
                        if let Some(culprit) = verify_broadcast_equivocation_evidence(
                            &all_signed_frames[i],
                            &all_signed_frames[j],
                            &self.roster_pks,
                        ) {
                            self.singles.clear();
                            self.stage = OnlineStage::Done;
                            let ev = ThresholdDisputeEvidence::Equivocation {
                                culprit,
                                frame_a: all_signed_frames[i].clone(),
                                frame_b: all_signed_frames[j].clone(),
                            };
                            return Ok(StepEffects::immediate(vec![
                                ProtocolAction::EmitDisputeEvidence(ev.clone()),
                                ProtocolAction::Completed(ProtocolOutput::OnlineSign(
                                    SignAttemptOutcome::Dispute(ev),
                                )),
                            ]));
                        }
                    }
                }

                // Gate 1: Hardware `GF(2^128)` SPDZ MAC sacrifice & Carry-Envelope check (`RULE_SPDZ_MAC_BEFORE_Z_RELEASE`):
                let poison_slot = (0..n_slots).find(|&s| self.local_decisions[2 * s] == 0);
                if self.rules.has(RuleId::SpdzMacBeforeZRelease) {
                    if sigma_xor != 0 || decision_mismatch {
                        self.singles.clear();
                        return Err("SECURITY_ABORT: PRE_OPEN_GF128_SPDZ_MAC_SACRIFICE_FAILED".into());
                    }
                    if let Some(bad_slot) = poison_slot {
                        self.singles.clear();
                        self.stage = OnlineStage::Done;
                        let ev = ThresholdDisputeEvidence::InvalidShare {
                            culprit: 0,
                            bundle_id: self.pub_bundle.bundle_id,
                            slot_idx: bad_slot as u32,
                            expected_poseidon_commitment: [0u8; 32],
                            observed_share_digest: [0u8; 32],
                            dispute_packets: BTreeMap::new(),
                        };
                        return Ok(StepEffects::immediate(vec![
                            ProtocolAction::EmitDisputeEvidence(ev.clone()),
                            ProtocolAction::Completed(ProtocolOutput::OnlineSign(
                                SignAttemptOutcome::Dispute(ev),
                            )),
                        ]));
                    }
                }

                // Determine winning slot:
                let effective_win = if self.rules.has(RuleId::SpdzMacBeforeZRelease) {
                    self.winning_slot
                } else {
                    // When `SpdzMacBeforeZRelease` is dropped in the adversarial rule-drop audit,
                    // any peer claiming `accept == 1` tricks the unguarded party into opening slot 0's `z`!
                    self.winning_slot.or_else(|| {
                        self.in_r3
                            .values()
                            .find_map(|r| (0..n_slots).find(|&s| r.decisions.get(2 * s + 1) == Some(&1)))
                    })
                };

                let Some(win_slot) = effective_win else {
                    self.singles.clear();
                    self.stage = OnlineStage::Done;
                    let barrier = WalBarrierKind::ConsumeRejectedSlot {
                        bundle_id: self.pub_bundle.bundle_id,
                        slot_idx: (n_slots - 1) as u8,
                    };
                    return Ok(StepEffects::gated_by_wal(
                        barrier,
                        vec![ProtocolAction::Completed(ProtocolOutput::OnlineSign(
                            SignAttemptOutcome::AllSlotsRejected {
                                bundle_id: self.pub_bundle.bundle_id,
                                evaluated_slots: n_slots,
                            },
                        ))],
                        self.rules,
                    ));
                };

                // Gate 2: `EchoTranscriptHasher` unanimous `ML-DSA-65` permit check (`RULE_ECHO_BINDS_KEY_SLOT_AND_CTX`):
                if self.rules.has(RuleId::EchoBindsKeySlotAndCtx) {
                    let mut permits = Vec::with_capacity(t);
                    for &id in &self.signer_set {
                        let Some(ref p) = self.in_r3[&id].permit else {
                            self.singles.clear();
                            return Err("MISSING_ECHO_PERMIT_BEFORE_OPEN_WINNER".into());
                        };
                        permits.push(p.clone());
                    }
                    if let Err(trig) = self.echo.verify_echo_quorum_before_open(
                        win_slot as u8,
                        &permits,
                        &self.roster_pks,
                    ) {
                        self.singles.clear();
                        return match trig {
                            EchoDisputeTrigger::TranscriptDivergence { diverging_peer, .. } => {
                                Err(format!("ECHO_TRANSCRIPT_DIVERGENCE:{diverging_peer}"))
                            }
                            other => Err(format!("ECHO_PERMIT_REJECTED:{other:?}")),
                        };
                    }
                }
                self.in_r3.clear();
                self.winning_slot = Some(win_slot);
                self.rejected_count = win_slot;

                // Zeroize all non-winning slots BEFORE emitting `OpenWinner`!
                let win_single = self.singles[win_slot].clone();
                self.singles.clear();
                self.singles.push(win_single);

                let mut z_flat = Vec::with_capacity(L * 256);
                for poly in &self.singles[0].masked_z {
                    z_flat.extend_from_slice(&poly.0);
                }
                let my_open = OnlineOpenWinnerPayload {
                    winning_slot: win_slot as u8,
                    z_share: z_flat,
                };
                let raw_open = cbor2::to_canonical_vec(&my_open).map_err(|e| e.to_string())?;
                self.in_r4.insert(my_id, my_open);

                let mut actions = Vec::with_capacity(t - 1);
                for &peer in &self.signer_set {
                    if peer == my_id {
                        continue;
                    }
                    let aead = self.links[&peer].lock().unwrap().seal_round_frame(
                        4,
                        1,
                        0,
                        &raw_open,
                    )?;
                    let wire = cbor2::to_canonical_vec(&OnlineWireEnvelope::Aead(aead))
                        .map_err(|e| e.to_string())?;
                    actions.push(ProtocolAction::SendDirect {
                        to: peer,
                        channel: CH_SANS_IO_MPC,
                        payload: wire,
                    });
                }
                self.stage = OnlineStage::WaitOpenWinner;
                let barrier = WalBarrierKind::OpenWinnerSlot {
                    bundle_id: self.pub_bundle.bundle_id,
                    slot_idx: win_slot as u8,
                    echo_digest: self.echo.current_digest(),
                };
                Ok(StepEffects::gated_by_wal(barrier, actions, self.rules))
            }
            OnlineStage::WaitOpenWinner => {
                let peer = input.from_peer.ok_or("EXPECTED_ONLINE_R4_FRAME")?;
                if peer == my_id
                    || !self.signer_set.contains(&peer)
                    || self.in_r4.contains_key(&peer)
                {
                    return Err("INVALID_OR_DUPLICATE_ONLINE_R4_PEER".into());
                }
                let OnlineWireEnvelope::Aead(frame) =
                    cbor2::from_slice(input.wire_frame).map_err(|e| format!("BAD_ONLINE_R4_CBOR:{e}"))?
                else {
                    return Err("EXPECTED_ONLINE_AEAD_R4".into());
                };
                let pt = self
                    .links[&peer]
                    .lock()
                    .unwrap()
                    .open_round_frame_owned(4, 1, 0, frame)?;
                let decoded: OnlineOpenWinnerPayload =
                    cbor2::from_slice(&pt).map_err(|e| format!("BAD_OPEN_WINNER_PAYLOAD:{e}"))?;
                self.in_r4.insert(peer, decoded);
                if self.in_r4.len() < t {
                    return Ok(StepEffects::none());
                }

                let win_slot = self.winning_slot.ok_or("MISSING_WINNING_SLOT")?;
                let mut z_sum = [Poly::ZERO; L];
                for &id in &self.signer_set {
                    let row = self.in_r4.remove(&id).unwrap();
                    if row.winning_slot as usize != win_slot || row.z_share.len() != L * 256 {
                        return Err("OPEN_WINNER_SLOT_OR_LEN_MISMATCH".into());
                    }
                    for j in 0..L {
                        for n in 0..256 {
                            z_sum[j].0[n] =
                                mod_q(z_sum[j].0[n] as i64 + row.z_share[j * 256 + n] as i64);
                        }
                    }
                }
                self.singles.clear();

                let ct_full = &self.ct_fulls[win_slot];
                let ct0 = &self.ct0s[win_slot];
                let c_tilde = &self.c_tildes[win_slot];
                let lhs_a = mat_vec_mul(&self.transcript.a_hat, &z_sum);
                let v_final: [Poly; K] =
                    core::array::from_fn(|k_idx| lhs_a[k_idx].sub(&ct_full[k_idx]));
                let neg_ct0: [Poly; K] = core::array::from_fn(|k_idx| Poly::ZERO.sub(&ct0[k_idx]));
                let v_plus_ct0: [Poly; K] =
                    core::array::from_fn(|k_idx| v_final[k_idx].add(&ct0[k_idx]));
                let (hint, weight) = make_hint_vec(&neg_ct0, &v_plus_ct0);

                // When `SpdzMacBeforeZRelease` was dropped in the rule-drop audit, `z_sum` on a
                // rejected/poisoned slot was ALREADY transmitted over the wire in Round 4 (leaking
                // the rejected `z_sum` to the adversary!), even if `sig_encode` / `release_gate`
                // subsequently rejects it!
                if weight > OMEGA {
                    z_sum.iter_mut().for_each(Zeroize::zeroize);
                    return Err("WINNING_HINT_WEIGHT_OVERFLOW".into());
                }
                for poly in &z_sum {
                    if poly.inf_norm() >= GAMMA1 - BETA {
                        z_sum.iter_mut().for_each(Zeroize::zeroize);
                        return Err("OPENED_Z_EXCEEDED_GAMMA1_MINUS_BETA".into());
                    }
                }
                let mut sig = sig_encode(c_tilde, &z_sum, &hint);
                z_sum.iter_mut().for_each(Zeroize::zeroize);
                if self.rules.has(RuleId::EchoBindsKeySlotAndCtx)
                    && !release_gate_accepts(&self.transcript, &self.msg, &self.ctx, &sig)
                {
                    sig.zeroize();
                    return Err("FIPS204_RELEASE_GATE_FAILED".into());
                }
                rta_ct::open_slice(&sig);

                let report = MpcPrivateRejectionReport {
                    rejected_slots_zeroized: self.rejected_count,
                    opened_z_slots: 1,
                    winning_slot: Some(win_slot),
                    metrics: MpcMetrics {
                        logical_rounds: 5,
                        ..MpcMetrics::default()
                    },
                };
                self.stage = OnlineStage::Done;
                Ok(StepEffects::immediate(vec![ProtocolAction::Completed(
                    ProtocolOutput::OnlineSign(SignAttemptOutcome::Signed(
                        CombinedThresholdSignature {
                            signature: sig,
                            winning_slot: win_slot,
                            evaluated_slots: win_slot + 1,
                        },
                        report,
                    )),
                )]))
            }
            OnlineStage::Done => Err("ONLINE_STATE_MACHINE_ALREADY_DONE".into()),
        }
    }
}

/// Decodes a raw `OnlineOpenWinnerPayload` out of an unencrypted/captured or peer-observed Round 4
/// payload when auditing `RULE_SPDZ_MAC_BEFORE_Z_RELEASE`.
#[cfg(any(test, feature = "__internal_rule_drop_audit"))]
pub fn inspect_online_round4_wire_tag(wire_bytes: &[u8]) -> Result<(NodeId, u64, u8), String> {
    let env: OnlineWireEnvelope = cbor2::from_slice(wire_bytes).map_err(|e| e.to_string())?;
    match env {
        OnlineWireEnvelope::Handshake(h) => Ok((h.sender, 0, 0)),
        OnlineWireEnvelope::Aead(f) => Ok((f.sender, f.round, f.domain)),
    }
}

// ============================================================================
// 5. Sans-I/O Module-MP12 Trapdoor DKG & Reshare (`TrapdoorDkgStateMachine`)
// ============================================================================

#[cfg(any(test, feature = "__internal_rule_drop_audit"))]
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
enum TrapdoorWireEnvelope {
    Handshake(MpcAeadHandshakeMsg),
    Aead(AeadRoundFrame),
}

#[cfg(any(test, feature = "__internal_rule_drop_audit"))]
#[derive(Clone, Debug, Cbor)]
struct TrapdoorDealerPayload {
    #[cbor(key = 1)]
    r_share_flat: Vec<u32>, // 12 * 30 * 256 = 92,160 u32s
    #[cbor(key = 2)]
    b_contrib_packed: ByteBuf,
}

#[cfg(any(test, feature = "__internal_rule_drop_audit"))]
#[derive(Clone, Debug, Cbor)]
struct TrapdoorAttestPayload {
    #[cbor(key = 1)]
    mpk_digest: ByteArray<32>,
    #[cbor(key = 2)]
    share_commitment: ByteArray<32>,
    #[cbor(key = 3)]
    signature: ByteBuf,
}

#[cfg(any(test, feature = "__internal_rule_drop_audit"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TrapdoorStage {
    Init,
    WaitHandshakes,
    WaitDealerShares,
    WaitAttestations,
    Done,
}

/// Simplified Sans-I/O rule-drop & meter audit harness for dynamic `t-of-n` (`NodeId > 20`)
/// Module-MP12 `PQ-TKD` trapdoor DKG and MPK-invariant resharing (NOT for production keygen;
/// production uses [`crate::tkd_trapdoor_dkg::run_distributed_mp12_trapdoor_dkg_aead`] and
/// [`crate::tkd_trapdoor_dkg::run_distributed_mp12_trapdoor_reshare_aead`] enforcing exact
/// `[-2, 2]` mod-5 bit-rejection bounds).
#[cfg(any(test, feature = "__internal_rule_drop_audit"))]
pub struct TrapdoorDkgStateMachine {
    chain_id: String,
    ceremony_id: u64,
    epoch: u64,
    threshold: usize,
    rho_a: [u8; 32],
    session_id: [u8; 32],
    roster: Vec<NodeId>,
    local_ident: MpcPeerPrivateIdentity,
    peer_pubs: BTreeMap<NodeId, MpcPeerPublicIdentity>,
    expected_reshare_mpk: Option<TkdIbeMasterPublicKeyV3>,
    existing_old_share: Option<(Vec<NodeId>, Box<[[[u32; MP12_N]; TKD_M1_MP12]; TKD_M0_MP12]>)>,
    rules: RuleMask,
    stage: TrapdoorStage,
    step_no: u64,
    pendings: BTreeMap<NodeId, PendingHandshakeHalf>,
    links: BTreeMap<NodeId, MpcAeadLink>,
    in_hs: BTreeMap<NodeId, MpcAeadHandshakeMsg>,
    in_r1: BTreeMap<NodeId, TrapdoorDealerPayload>,
    in_r2: BTreeMap<NodeId, TrapdoorAttestPayload>,
    built_mpk: Option<TkdIbeMasterPublicKeyV3>,
    built_r_share: Option<Box<[[[u32; MP12_N]; TKD_M1_MP12]; TKD_M0_MP12]>>,
    built_comm: [u8; 32],
}

#[cfg(any(test, feature = "__internal_rule_drop_audit"))]
impl TrapdoorDkgStateMachine {
    #[allow(clippy::too_many_arguments)]
    pub fn new_dkg(
        chain_id: &str,
        ceremony_id: u64,
        epoch: u64,
        threshold: usize,
        rho_a: [u8; 32],
        roster: Vec<NodeId>,
        local_ident: MpcPeerPrivateIdentity,
        peer_pubs: BTreeMap<NodeId, MpcPeerPublicIdentity>,
    ) -> Result<Self, String> {
        if threshold < 2
            || roster.len() < threshold
            || roster[0] == 0
            || roster.windows(2).any(|w| w[0] >= w[1])
            || !roster.contains(&local_ident.node_id)
            || !roster.iter().all(|id| peer_pubs.contains_key(id))
        {
            return Err("INVALID_SANS_IO_TRAPDOOR_DKG_CONFIG".into());
        }
        let mut h = Sha3_256::new();
        h.update(b"RTA-SANS-IO-TKD-DKG-V1|");
        h.update(chain_id.as_bytes());
        h.update(ceremony_id.to_be_bytes());
        h.update(epoch.to_be_bytes());
        h.update(rho_a);
        let session_id: [u8; 32] = h.finalize().into();

        Ok(Self {
            chain_id: chain_id.to_string(),
            ceremony_id,
            epoch,
            threshold,
            rho_a,
            session_id,
            roster,
            local_ident,
            peer_pubs,
            expected_reshare_mpk: None,
            existing_old_share: None,
            rules: RuleMask::ALL_ENABLED,
            stage: TrapdoorStage::Init,
            step_no: 0,
            pendings: BTreeMap::new(),
            links: BTreeMap::new(),
            in_hs: BTreeMap::new(),
            in_r1: BTreeMap::new(),
            in_r2: BTreeMap::new(),
            built_mpk: None,
            built_r_share: None,
            built_comm: [0u8; 32],
        })
    }

    /// Configures MPK-invariant cross-epoch resharing from `old_quorum` (`[R_new] = \sum \lambda_i R_{i->j}`),
    /// verifying `G - A_0 [R_new] == B` bit-for-bit against `expected_mpk` with zero norm growth!
    #[allow(clippy::too_many_arguments)]
    pub fn new_reshare(
        chain_id: &str,
        ceremony_id: u64,
        new_epoch: u64,
        new_threshold: usize,
        expected_mpk: TkdIbeMasterPublicKeyV3,
        roster: Vec<NodeId>,
        old_quorum: Vec<NodeId>,
        old_r_share_if_dealer: Option<Box<[[[u32; MP12_N]; TKD_M1_MP12]; TKD_M0_MP12]>>,
        local_ident: MpcPeerPrivateIdentity,
        peer_pubs: BTreeMap<NodeId, MpcPeerPublicIdentity>,
    ) -> Result<Self, String> {
        let my_id = local_ident.node_id;
        let mut sm = Self::new_dkg(
            chain_id,
            ceremony_id,
            new_epoch,
            new_threshold,
            *expected_mpk.rho_a,
            roster,
            local_ident,
            peer_pubs,
        )?;
        if old_quorum.is_empty()
            || old_quorum[0] == 0
            || old_quorum.windows(2).any(|w| w[0] >= w[1])
            || !old_quorum.iter().all(|id| sm.roster.contains(id))
        {
            return Err("INVALID_SANS_IO_TRAPDOOR_OLD_QUORUM".into());
        }
        if let Some(old_r) = old_r_share_if_dealer {
            sm.existing_old_share = Some((old_quorum, old_r));
        } else {
            if old_quorum.contains(&my_id) {
                return Err("MISSING_OLD_TRAPDOOR_SHARE_FOR_DEALER".into());
            }
            let zero_box: Box<[[[u32; MP12_N]; TKD_M1_MP12]; TKD_M0_MP12]> =
                vec![[[0u32; MP12_N]; TKD_M1_MP12]; TKD_M0_MP12]
                    .into_boxed_slice()
                    .try_into()
                    .unwrap();
            sm.existing_old_share = Some((old_quorum, zero_box));
        }
        sm.expected_reshare_mpk = Some(expected_mpk);
        Ok(sm)
    }
}

#[cfg(any(test, feature = "__internal_rule_drop_audit"))]
fn eval_mp12_shamir(secret: u32, higher: &[u32], x_id: NodeId) -> u32 {
    let x = ((x_id as u64) % (Q_MP12 as u64)) as u32;
    let mut acc = 0u32;
    for &c in higher.iter().rev() {
        acc = add_mp12_fast(mul_fast_mp12(acc, x), c);
    }
    add_mp12_fast(mul_fast_mp12(acc, x), secret)
}

#[cfg(any(test, feature = "__internal_rule_drop_audit"))]
impl SansIoParty for TrapdoorDkgStateMachine {
    fn local_id(&self) -> NodeId {
        self.local_ident.node_id
    }

    fn phase(&self) -> ProtocolPhase {
        if self.expected_reshare_mpk.is_some() {
            ProtocolPhase::Reshare
        } else {
            ProtocolPhase::Keygen
        }
    }

    fn is_complete(&self) -> bool {
        self.stage == TrapdoorStage::Done
    }

    fn step(&mut self, input: StepInput<'_>) -> Result<StepEffects, String> {
        let _hw = rta_ct::hw::HardwareCtGuard::enter();
        self.step_no += 1;
        let my_id = self.local_ident.node_id;
        let n = self.roster.len();
        let deg = self.threshold - 1;

        match self.stage {
            TrapdoorStage::Init => {
                let mut rng = derive_step_rng(
                    b"tkd-dkg-hs",
                    &self.session_id,
                    my_id,
                    self.step_no,
                    input.step_entropy,
                )?;
                let mut actions = Vec::with_capacity(n - 1);
                for &peer in &self.roster {
                    if peer == my_id {
                        continue;
                    }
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
                    let wire = cbor2::to_canonical_vec(&TrapdoorWireEnvelope::Handshake(msg))
                        .map_err(|e| e.to_string())?;
                    self.pendings.insert(peer, pend);
                    actions.push(ProtocolAction::SendDirect {
                        to: peer,
                        channel: CH_SANS_IO_MPC,
                        payload: wire,
                    });
                }
                self.stage = TrapdoorStage::WaitHandshakes;
                Ok(StepEffects::immediate(actions))
            }
            TrapdoorStage::WaitHandshakes => {
                let peer = input.from_peer.ok_or("EXPECTED_TKD_HS_FRAME")?;
                if peer == my_id || !self.roster.contains(&peer) || self.in_hs.contains_key(&peer) {
                    return Err("INVALID_OR_DUPLICATE_TKD_HS_PEER".into());
                }
                let TrapdoorWireEnvelope::Handshake(hs) =
                    cbor2::from_slice(input.wire_frame).map_err(|e| format!("BAD_TKD_HS:{e}"))?
                else {
                    return Err("EXPECTED_TKD_HS_ENVELOPE".into());
                };
                self.in_hs.insert(peer, hs);
                if self.in_hs.len() < n - 1 {
                    return Ok(StepEffects::none());
                }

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
                    self.links.insert(p, link);
                }

                let mut rng = derive_step_rng(
                    b"tkd-dkg-deal",
                    &self.session_id,
                    my_id,
                    self.step_no,
                    input.step_entropy,
                )?;
                let pub_mats = expand_mp12_public_matrices(&self.rho_a);
                let total_r = TKD_M0_MP12 * TKD_M1_MP12 * MP12_N;

                // Determine this dealer's secret constant term `R^{(my_id)}`:
                // - Fresh DKG: first `f + 1` (or all `n` up to `<= 5`, scaled or 1-dealer-per-coord;
                //   in MP12 `U[-2,2]` dealer sum or weighted reshare). For clean exact `U[-2,2]`
                //   trapdoor norm in fresh DKG, we deal short `[-1, 1]` / `[-2, 2]` shares across active
                //   dealers; in Reshare, each `old_quorum` member deals `lam_i * R_old^{(i)} mod Q_MP12`!
                let (is_active_dealer, my_r_const): (
                    bool,
                    Box<[[[u32; MP12_N]; TKD_M1_MP12]; TKD_M0_MP12]>,
                ) = if let Some((ref old_q, ref old_r)) = self.existing_old_share {
                    if old_q.contains(&my_id) {
                        let lams = lagrange_mp12_at_zero(old_q)?;
                        let lam = lams[&my_id];
                        let mut scaled: Box<[[[u32; MP12_N]; TKD_M1_MP12]; TKD_M0_MP12]> =
                            vec![[[0u32; MP12_N]; TKD_M1_MP12]; TKD_M0_MP12]
                                .into_boxed_slice()
                                .try_into()
                                .unwrap();
                        for l in 0..TKD_M0_MP12 {
                            for col in 0..TKD_M1_MP12 {
                                for m_idx in 0..MP12_N {
                                    scaled[l][col][m_idx] =
                                        mul_fast_mp12(lam, old_r[l][col][m_idx]);
                                }
                            }
                        }
                        (true, scaled)
                    } else {
                        let z: Box<[[[u32; MP12_N]; TKD_M1_MP12]; TKD_M0_MP12]> =
                            vec![[[0u32; MP12_N]; TKD_M1_MP12]; TKD_M0_MP12]
                                .into_boxed_slice()
                                .try_into()
                                .unwrap();
                        (false, z)
                    }
                } else {
                    // Fresh DKG: use `f + 1 = (n - t + 1).max(2).min(n)` independent dealers so no
                    // `f`-corrupt coalition knows the combined trapdoor `R`.
                    // (Production fresh DKG uses `tkd_trapdoor_dkg::run_distributed_mp12_trapdoor_dkg_aead`
                    // with mod-5 bit-rejection and Ring Beaver triples.)
                    let fresh_dealer_count = (n - self.threshold + 1).max(2).min(n);
                    let my_pos = self.roster.binary_search(&my_id).unwrap();
                    let mut sampled: Box<[[[u32; MP12_N]; TKD_M1_MP12]; TKD_M0_MP12]> =
                        vec![[[0u32; MP12_N]; TKD_M1_MP12]; TKD_M0_MP12]
                            .into_boxed_slice()
                            .try_into()
                            .unwrap();
                    if my_pos < fresh_dealer_count {
                        for l in 0..TKD_M0_MP12 {
                            for col in 0..TKD_M1_MP12 {
                                for m_idx in 0..MP12_N {
                                    let v = rng.random_range(-1i32..=1i32);
                                    sampled[l][col][m_idx] = signed_to_mp12(v as i64);
                                }
                            }
                        }
                        (true, sampled)
                    } else {
                        (false, sampled)
                    }
                };

                // Compute public `-A_0 * R^{(my_id)} mod Q_MP12` contribution:
                let mut b_contrib_polys = vec![PolyMp12::ZERO; TKD_K_MP12 * TKD_M1_MP12];
                if is_active_dealer {
                    let r_ntt: Vec<Vec<NttPolyMp12>> = (0..TKD_M0_MP12)
                        .map(|l| {
                            (0..TKD_M1_MP12)
                                .map(|c| PolyMp12(my_r_const[l][c]).ntt())
                                .collect()
                        })
                        .collect();
                    for row in 0..TKD_K_MP12 {
                        for col in 0..TKD_M1_MP12 {
                            let mut acc = NttPolyMp12::ZERO;
                            for l in 0..TKD_M0_MP12 {
                                acc.add_assign(&pub_mats.a0_ntt[row][l].pointwise_mul(&r_ntt[l][col]));
                            }
                            let prod = acc.inv_ntt();
                            b_contrib_polys[row * TKD_M1_MP12 + col] = PolyMp12(core::array::from_fn(
                                |m_idx| sub_mp12_fast(0, prod.0[m_idx]),
                            ));
                        }
                    }
                }
                let b_contrib_packed = ByteBuf::from(pack_poly_slice_mp12_30(&b_contrib_polys));

                let mut shares_by_peer: BTreeMap<NodeId, Vec<u32>> = self
                    .roster
                    .iter()
                    .map(|&id| (id, Vec::with_capacity(if is_active_dealer { total_r } else { 0 })))
                    .collect();
                if is_active_dealer {
                    let mut higher = vec![0u32; deg];
                    for l in 0..TKD_M0_MP12 {
                        for col in 0..TKD_M1_MP12 {
                            for m_idx in 0..MP12_N {
                                let s0 = my_r_const[l][col][m_idx];
                                for c in &mut higher {
                                    *c = rng.random_range(0..Q_MP12);
                                }
                                for &id in &self.roster {
                                    shares_by_peer
                                        .get_mut(&id)
                                        .unwrap()
                                        .push(eval_mp12_shamir(s0, &higher, id));
                                }
                            }
                        }
                    }
                    higher.zeroize();
                }

                self.in_r1.insert(
                    my_id,
                    TrapdoorDealerPayload {
                        r_share_flat: shares_by_peer.remove(&my_id).unwrap(),
                        b_contrib_packed: b_contrib_packed.clone(),
                    },
                );

                let mut actions = Vec::with_capacity(n - 1);
                for &peer in &self.roster {
                    if peer == my_id {
                        continue;
                    }
                    let payload = TrapdoorDealerPayload {
                        r_share_flat: shares_by_peer.remove(&peer).unwrap(),
                        b_contrib_packed: b_contrib_packed.clone(),
                    };
                    let raw = cbor2::to_canonical_vec(&payload).map_err(|e| e.to_string())?;
                    let aead = self
                        .links
                        .get_mut(&peer)
                        .unwrap()
                        .seal_round_frame_owned(1, 23, 1, raw)?;
                    let wire = cbor2::to_canonical_vec(&TrapdoorWireEnvelope::Aead(aead))
                        .map_err(|e| e.to_string())?;
                    actions.push(ProtocolAction::SendDirect {
                        to: peer,
                        channel: CH_SANS_IO_MPC,
                        payload: wire,
                    });
                }
                self.stage = TrapdoorStage::WaitDealerShares;
                Ok(StepEffects::immediate(actions))
            }
            TrapdoorStage::WaitDealerShares => {
                let peer = input.from_peer.ok_or("EXPECTED_TKD_R1_FRAME")?;
                if peer == my_id || !self.roster.contains(&peer) || self.in_r1.contains_key(&peer) {
                    return Err("INVALID_OR_DUPLICATE_TKD_R1_PEER".into());
                }
                let TrapdoorWireEnvelope::Aead(frame) =
                    cbor2::from_slice(input.wire_frame).map_err(|e| format!("BAD_TKD_R1:{e}"))?
                else {
                    return Err("EXPECTED_TKD_AEAD_R1".into());
                };
                let pt = self
                    .links
                    .get_mut(&peer)
                    .unwrap()
                    .open_round_frame_owned(1, 23, 1, frame)?;
                let decoded: TrapdoorDealerPayload =
                    cbor2::from_slice(&pt).map_err(|e| format!("BAD_TKD_DEALER_PAYLOAD:{e}"))?;
                self.in_r1.insert(peer, decoded);
                if self.in_r1.len() < n {
                    return Ok(StepEffects::none());
                }

                let mut rng = derive_step_rng(
                    b"tkd-dkg-attest",
                    &self.session_id,
                    my_id,
                    self.step_no,
                    input.step_entropy,
                )?;
                let total_r = TKD_M0_MP12 * TKD_M1_MP12 * MP12_N;
                let mut r_acc: Box<[[[u32; MP12_N]; TKD_M1_MP12]; TKD_M0_MP12]> =
                    vec![[[0u32; MP12_N]; TKD_M1_MP12]; TKD_M0_MP12]
                        .into_boxed_slice()
                        .try_into()
                        .unwrap();

                // Initialize `B = G` (`G = I_6 \otimes [1, 64, 4096, 262144, 16777216]`):
                let mut b_polys = vec![PolyMp12::ZERO; TKD_K_MP12 * TKD_M1_MP12];
                for row in 0..TKD_K_MP12 {
                    for d in 0..TKD_GADGET_DIGITS {
                        let col = row * TKD_GADGET_DIGITS + d;
                        b_polys[row * TKD_M1_MP12 + col].0[0] = 1u32 << (6 * d);
                    }
                }

                let fresh_dealer_count = (n - self.threshold + 1).max(2).min(n);
                for (pos, &id) in self.roster.iter().enumerate() {
                    let row = self.in_r1.remove(&id).unwrap();
                    let contrib = rta_core::pq_tkd::unpack_poly_vec_mp12_30(
                        &row.b_contrib_packed,
                        TKD_K_MP12 * TKD_M1_MP12,
                    )?;
                    let expected_dealer = match self.existing_old_share {
                        Some((ref old_q, _)) => old_q.contains(&id),
                        None => pos < fresh_dealer_count,
                    };
                    if expected_dealer {
                        if row.r_share_flat.len() != total_r {
                            return Err("INVALID_TKD_R_SHARE_LEN".into());
                        }
                        for (dst, src) in b_polys.iter_mut().zip(contrib.iter()) {
                            for m_idx in 0..MP12_N {
                                dst.0[m_idx] = add_mp12_fast(dst.0[m_idx], src.0[m_idx]);
                            }
                        }
                        let mut cursor = 0usize;
                        for l in 0..TKD_M0_MP12 {
                            for col in 0..TKD_M1_MP12 {
                                for m_idx in 0..MP12_N {
                                    let v = row.r_share_flat[cursor];
                                    if v >= Q_MP12 {
                                        return Err("NON_CANONICAL_TKD_R_SCALAR".into());
                                    }
                                    r_acc[l][col][m_idx] =
                                        add_mp12_fast(r_acc[l][col][m_idx], v);
                                    cursor += 1;
                                }
                            }
                        }
                    } else if !row.r_share_flat.is_empty()
                        || contrib.iter().any(|p| p.0.iter().any(|&c| c != 0))
                    {
                        return Err("UNEXPECTED_NON_DEALER_TKD_CONTRIBUTION".into());
                    }
                }

                let b_packed = pack_poly_slice_mp12_30(&b_polys);
                let mpk_digest = compute_mpk_digest(&self.rho_a, &b_packed);
                let dealer_count = self
                    .existing_old_share
                    .as_ref()
                    .map(|(q, _)| q.len())
                    .unwrap_or(fresh_dealer_count);
                let mpk = TkdIbeMasterPublicKeyV3 {
                    version: 3,
                    threshold: self.threshold,
                    num_parties: n,
                    dealer_count,
                    rho_a: ByteArray::new(self.rho_a),
                    b_packed: std::sync::Arc::new(ByteBuf::from(b_packed)),
                    mpk_digest: ByteArray::new(mpk_digest),
                };

                if let Some(ref expected) = self.expected_reshare_mpk {
                    if expected.b_packed != mpk.b_packed || expected.rho_a != mpk.rho_a {
                        return Err("TKD_RESHARE_MPK_INVARIANCE_VIOLATED".into());
                    }
                }

                let mut salt = [0u8; 32];
                rng.fill(&mut salt);
                let mut r_flat = Vec::with_capacity(TKD_M0_MP12 * TKD_M1_MP12 * MP12_N);
                for l in 0..TKD_M0_MP12 {
                    for col in 0..TKD_M1_MP12 {
                        r_flat.extend_from_slice(&r_acc[l][col]);
                    }
                }
                let share_comm = compute_mp12_full_trapdoor_commitment(
                    self.epoch,
                    my_id,
                    &r_flat,
                    &salt,
                )?;
                r_flat.zeroize();
                salt.zeroize();

                let mut sig_seed = [0u8; 32];
                rng.fill(&mut sig_seed);
                let mut attest_msg = [0u8; 64];
                attest_msg[..32].copy_from_slice(&mpk_digest);
                attest_msg[32..].copy_from_slice(&share_comm);
                let sig = self.local_ident.sign_context_with_seed(
                    &sig_seed,
                    TKD_MPK_ATTEST_CTX,
                    &attest_msg,
                )?;
                sig_seed.zeroize();

                self.built_mpk = Some(mpk);
                self.built_r_share = Some(r_acc);
                self.built_comm = share_comm;

                let my_r2 = TrapdoorAttestPayload {
                    mpk_digest: ByteArray::new(mpk_digest),
                    share_commitment: ByteArray::new(share_comm),
                    signature: ByteBuf::from(sig.to_vec()),
                };
                let raw_r2 = cbor2::to_canonical_vec(&my_r2).map_err(|e| e.to_string())?;
                self.in_r2.insert(my_id, my_r2);

                let mut actions = Vec::with_capacity(n - 1);
                for &peer in &self.roster {
                    if peer == my_id {
                        continue;
                    }
                    let aead = self.links.get_mut(&peer).unwrap().seal_round_frame(
                        2,
                        23,
                        2,
                        &raw_r2,
                    )?;
                    let wire = cbor2::to_canonical_vec(&TrapdoorWireEnvelope::Aead(aead))
                        .map_err(|e| e.to_string())?;
                    actions.push(ProtocolAction::SendDirect {
                        to: peer,
                        channel: CH_SANS_IO_MPC,
                        payload: wire,
                    });
                }
                self.stage = TrapdoorStage::WaitAttestations;
                let barrier = WalBarrierKind::CommitDkgShareRoot {
                    ceremony_id: self.ceremony_id,
                    key_slot: 3,
                    epoch: self.epoch,
                    share_commitment: share_comm,
                };
                Ok(StepEffects::gated_by_wal(barrier, actions, self.rules))
            }
            TrapdoorStage::WaitAttestations => {
                let peer = input.from_peer.ok_or("EXPECTED_TKD_R2_FRAME")?;
                if peer == my_id || !self.roster.contains(&peer) || self.in_r2.contains_key(&peer) {
                    return Err("INVALID_OR_DUPLICATE_TKD_R2_PEER".into());
                }
                let TrapdoorWireEnvelope::Aead(frame) =
                    cbor2::from_slice(input.wire_frame).map_err(|e| format!("BAD_TKD_R2:{e}"))?
                else {
                    return Err("EXPECTED_TKD_AEAD_R2".into());
                };
                let pt = self
                    .links
                    .get_mut(&peer)
                    .unwrap()
                    .open_round_frame_owned(2, 23, 2, frame)?;
                let decoded: TrapdoorAttestPayload =
                    cbor2::from_slice(&pt).map_err(|e| format!("BAD_TKD_ATTEST:{e}"))?;
                self.in_r2.insert(peer, decoded);
                if self.in_r2.len() < n {
                    return Ok(StepEffects::none());
                }

                let mpk = self.built_mpk.take().unwrap();
                for &id in &self.roster {
                    let row = self.in_r2.remove(&id).unwrap();
                    if row.mpk_digest != mpk.mpk_digest {
                        return Err(format!("TKD_MPK_DIGEST_DIVERGENCE:{id}"));
                    }
                    if id != my_id {
                        let raw_sig: [u8; SIG_BYTES] = row
                            .signature
                            .as_slice()
                            .try_into()
                            .map_err(|_| "INVALID_TKD_ATTEST_SIG_LEN".to_string())?;
                        let pk = ml_dsa_65::PublicKey::try_from_bytes(*self.peer_pubs[&id].auth_pk)
                            .map_err(|_| "INVALID_PEER_AUTH_PK".to_string())?;
                        let mut attest_msg = [0u8; 64];
                        attest_msg[..32].copy_from_slice(&*row.mpk_digest);
                        attest_msg[32..].copy_from_slice(&*row.share_commitment);
                        if !pk.verify(&attest_msg, &raw_sig, TKD_MPK_ATTEST_CTX) {
                            return Err(format!("TKD_ATTEST_SIG_VERIFY_FAILED:{id}"));
                        }
                    }
                }

                self.stage = TrapdoorStage::Done;
                Ok(StepEffects::immediate(vec![ProtocolAction::Completed(
                    ProtocolOutput::TrapdoorDkg {
                        node_id: my_id,
                        mpk,
                        share_commitment: self.built_comm,
                        r_share_polys: self.built_r_share.take().unwrap(),
                    },
                )]))
            }
            TrapdoorStage::Done => Err("TKD_STATE_MACHINE_ALREADY_DONE".into()),
        }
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
