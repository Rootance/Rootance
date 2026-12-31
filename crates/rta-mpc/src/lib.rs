//! Rootance (`rta-mpc`) — Hardware-Accelerated Accountable Active MPC & Single-Stack
//! Threshold `ML-DSA-65` (`RTA-REFACTOR-TSS-V3` & `arXiv:2601.20917`).
//!
//! - [`gf2_128_hw`]: Hardware `vmull_p64` (`aarch64`) / `_mm_clmulepi64_si128` (`x86_64`) carryless
//!   `GF(2^128)` SPDZ MAC arithmetic and 128-way bit-sliced 24-bit interval comparators.
//! - [`aead_channel`]: 1-RTT mutual `ML-KEM-768` + `ML-DSA-65` handshake establishing direction-isolated
//!   `ChaCha20-Poly1305` streams, incremental [`aead_channel::EchoTranscriptHasher`] permits before
//!   `OpenWinner`, and [`aead_channel::SignedDisputeBroadcastFrame`] equivocation attribution.
//! - `dabit_esc` (tests): ESC / KOS19 batch Schwartz-Zippel + carry-mask `daBit` compiler (~`4.0` core `Fq6`
//!   triples per `daBit` at `f = 4`).
//! - [`offline`]: 6-round AEAD 16-slot pre-signature pipeline (`run_aead_presig_bundle_ceremony`)
//!   without offline `w_0` filtering and with canonical CBOR [`rta_core::stash::PreSigBundleManifestV3`].
//! - [`online`]: Pre-Open `GF(2^128)` MAC Sacrifice + Echo-Transcript gated online signing
//!   (`run_aead_online_sign_attempt`, `run_aead_online_sign_with_fault_isolation`) with **zero
//!   rejected-`z` leakage**, non-slashable `ExcludeSilent` liveness recovery, and deterministic
//!   `Equivocation` / `InvalidShare` dispute evidence.

/// Cumulative communication & round telemetry recorded during an MPC session.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MpcMetrics {
    pub logical_rounds: u64,
    pub gf256_and_gates: u64,
    pub fq_multiplications: u64,
    pub dabits_consumed: u64,
    pub edabits_consumed: u64,
    pub wire_bytes_exchanged: u64,
}

pub mod active;
pub mod aead_bitsliced_circuit;
pub mod aead_channel;
pub mod binding;
#[cfg(test)]
pub mod dabit_esc;
pub mod gf256;
pub mod gf2_128_hw;
mod in_process;
#[cfg(any(
    test,
    feature = "experimental-moulin",
    feature = "__internal_rule_drop_audit"
))]
pub mod moulin_scalar;
pub mod offline;
pub mod online;
pub mod protocol_core;
pub mod tkd_trapdoor_dkg;
pub mod wire;

#[cfg(any(test, feature = "__internal_rule_drop_audit"))]
pub use moulin_scalar::build_moulin_compact_bundle_from_entropy;
#[cfg(any(
    test,
    feature = "experimental-moulin",
    feature = "__internal_rule_drop_audit"
))]
pub use moulin_scalar::{
    admitted_cells, assemble_moulin_fips204_signature, compute_and_verify_key_gram_prime,
    lift_fp_to_fq_round, mix_hadamard_paley_11264, pick_best_offset_challenge,
    MoulinCompactBundlePublicV1, MoulinCompactOnlineStateMachine, MoulinOffsetTable,
    MoulinPickedChallenge, MoulinReplicaBundleShareV1, MoulinReplicaSlotShareV1,
    MoulinSignOutcome, MOULIN_BUNDLE_VERSION, MOULIN_CAP_0, MOULIN_CAP_1, MOULIN_CAP_C,
    MOULIN_COMPACT_BUNDLE_SLOTS, MOULIN_G1, MOULIN_G2, MOULIN_LAMBDA1, MOULIN_LAMBDA2, MOULIN_P,
    MOULIN_SIGMA_X_SQ, MOULIN_SPDZ_KEYS, MOULIN_W_HI, MOULIN_W_LO,
};
pub use offline::{
    compute_node_bundle_commit_root, presig_manifest_v3_signing_digest,
    run_aead_presig_bundle_ceremony, run_aead_presig_bundle_ceremony_with_identities,
    AeadParticipantBundleOut,
};
pub use online::{
    run_aead_online_sign_attempt, run_aead_online_sign_attempt_with_identities,
    run_aead_online_sign_with_fault_isolation, run_aead_online_sign_with_fault_isolation_and_wal,
    MpcPrivateRejectionReport, OnlineFaultInjection, OnlineWalEvent, SignAttemptOutcome,
    ThresholdDisputeEvidence,
};
pub use protocol_core::{
    BeaconWorkerStateMachine, OfflinePresigStateMachine, OnlineSignStateMachine, ProtocolAction,
    ProtocolOutput, ProtocolPhase, RuleId, RuleMask, SansIoOnlineFaultConfig, SansIoParty,
    StepEffects, StepInput, TrapdoorDkgStateMachine, WalBarrierKind, WalFsyncReceipt,
};
pub use tkd_trapdoor_dkg::{
    run_distributed_mp12_trapdoor_dkg_aead, run_distributed_mp12_trapdoor_reshare_aead,
    run_participant_mp12_trapdoor_dkg, AsyncTrapdoorMpcChannel, DistributedMp12EpochMemberOut,
    EncryptedTrapdoorReshareEnvelope, ScopedAeadChannelEndpoint, SealedTrapdoorResharePackage,
    TrapdoorMpcChannel,
};
pub use wire::{MpcOfflineWireMessage, MAX_MPC_WIRE_FRAME_BYTES};
