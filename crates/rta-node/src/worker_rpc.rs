//! A local supervisor relays typed jobs over a private framed pipe. Each
//! holder fetches its own quorum reports, Simplex packet and Current proofs.
//! The supervisor receives votes and encrypted outputs, never vault contents.
use crate::{
    authorization::VerifiedOrder,
    ceremony_net::{Mesh, Network, Peer, SealedDelivery, StoredKey},
    mldsa_scheme::MlDsa65PrivateKey,
    signer_worker::{CheckedBatch, CheckedWinner, DeliveryResult, Inbox},
};
use crate::{
    authorization::{FreshnessChallenge, HeadReport, VerifiedHead},
    consensus_node::{digest_bytes, GenesisTemplate, SimplexBlock},
    finality_wire::FinalityPacket,
    gateway_edge::UpstreamKeepAlivePool,
    genesis::PublicGenesis,
    mldsa_scheme::{default_simplex_namespace, MlDsa65PublicKey, MlDsa65SimplexScheme},
    signer_beacon::{BeaconReceiptRoots, StagedBeaconAccept},
    signer_vault::{ConsumedNonceFrame, IsolatedSignerVault, NonceTombstoneKind as Kind, SignerVaultData},
    signer_worker::action_digest,
    storage_engine::VerifiableStateProof,
};
use cbor2::Cbor;
use commonware_storage::Context;
use commonware_utils::{ordered::Set, TryCollect};
use rta_core::{
    beacon_pke::BeaconBatchParams,
    chain_kernel::{derive_account_id, CosePasskeyAlg, MIN_L2_SIGNER_BOND_UQTN},
    committee::{CommitteeEpochState, L2SignerRegistration, ThresholdKeySlot as Slot},
    mp12_mpc::{InteractiveObliviousSampleG, ObliviousSampleGStepOut, VetKdSampleGRoundMsg},
    p2p_node::sign_threshold_vote,
    pq_vetkd::{protocol::Contribution, VETKD_DELTA_Z_PACKED_BYTES},
    state_delta::*,
    threshold::{candidate, Id, Roster, TestGrant, TestTarget, VetKdAggregatedReceipt},
};
use rta_core::{
    pki_chain::DAcmeReplicaAttestation as Attestation,
    signing_batch::{DeferredProof, DirectedCiphertext, ShareDefense, SignedHeader, SlotLeaf},
    threshold::{DeliveryReady, Headers, Manifest, SigningAttempt, Votes},
    threshold_history::{BroadcastFrame, Replay},
    x509::RevokedEntry,
};
use rta_mpc::active::{ceremony::Plan, signing::Prepared, LocalMpcParticipant};
use rta_zk::threshold::{decode, hash, Hash};
use serde_bytes::{ByteArray, ByteBuf};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::{Read, Write},
    net::SocketAddr,
    time::Duration,
};
use zeroize::{Zeroize, Zeroizing};
mod dispatch;
mod freshness;
use freshness::*;
mod jobs;
mod rotation;
mod signing;
mod votes;
mod wire;
pub use wire::*;

mod dispute;
mod lifecycle;
#[cfg(test)]
pub(crate) mod maintenance_tests;
mod pool;
pub use pool::LOW_WATER as VETKD_LOW_WATER;
pub(crate) mod sample_g;

pub const MAX_BUNDLE: usize = 16 * 1024 * 1024;
/// Maximum single worker RPC frame. Stream larger quorums one contribution per frame with
/// [`Job::WitnessBegin`], [`Job::WitnessPart`] and [`Job::WitnessFinish`].
pub const MAX_JOB: usize = 18 * 1024 * 1024;
type Proofs = BTreeMap<Hash, VerifiableStateProof>;

#[derive(Cbor)]
pub struct ProofBundle {
    #[cbor(key = 1)]
    pub height: u64,
    #[cbor(key = 2)]
    pub packet: ByteBuf,
    #[cbor(key = 3)]
    pub suffix: Vec<SimplexBlock>,
    #[cbor(key = 4)]
    pub proofs: BTreeMap<Id, VerifiableStateProof>,
}

fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}

fn is_zero_u32(v: &u32) -> bool {
    *v == 0
}

#[derive(Cbor)]
pub enum Job {
    ApproveTest {
        #[cbor(key = 1)]
        grant: TestGrant,
    },
    ApproveDerivation {
        #[cbor(key = 2)]
        call_id: u64,
        #[cbor(key = 3)]
        signers: Vec<u32>,
    },
    Refill {
        #[cbor(key = 23)]
        capacity: u64,
        #[cbor(key = 24)]
        finish: bool,
        #[cbor(key = 56)]
        #[serde(default, skip_serializing_if = "Option::is_none")]
        master_key_id: Option<Id>,
        #[cbor(key = 8)]
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        participants: Vec<u32>,
    },
    PrepareSampleG {
        #[cbor(key = 3)]
        signers: Vec<u32>,
        #[cbor(key = 62)]
        #[serde(default, skip_serializing_if = "is_zero_u64")]
        seq: u64,
        #[cbor(key = 7)]
        #[serde(default, skip_serializing_if = "is_zero_u32")]
        batch: u32,
    },
    RunVetKdSampleG {
        #[cbor(key = 25)]
        prepared: Option<Id>,
        #[cbor(key = 2)]
        call_id: u64,
        #[cbor(key = 4)]
        decision: Id,
    },
    VetKdSampleGBegin {
        #[cbor(key = 2)]
        call_id: u64,
        #[cbor(key = 4)]
        decision: Id,
    },
    /// Advances an active Oblivious Active-Secure `SampleG` session by one round (`R2-VK-01`, `V03`).
    VetKdSampleGStep {
        #[cbor(key = 2)]
        call_id: u64,
        #[cbor(key = 4)]
        decision: Id,
        #[cbor(key = 22)]
        incoming: Vec<VetKdSampleGRoundMsg>,
    },
    Derive {
        #[cbor(key = 2)]
        call_id: u64,
        #[cbor(key = 4)]
        decision: Id,
        #[cbor(key = 21)]
        #[serde(default)]
        delta_z_packed: ByteBuf,
    },
    ProveRetainedDelivery {
        #[cbor(key = 49)]
        delivery_anchor: Id,
        #[cbor(key = 50)]
        share_input: rta_core::pq_vetkd::protocol::ShareInput,
        #[cbor(key = 21)]
        delta_z_packed: ByteBuf,
    },
    /// Automatically loads the retained `(ShareInput, delta_z_packed)` request archived locally by
    /// the holder, generates/loads the post-delivery dispute STARK proof, and returns a canonical
    /// `SystemPrimitivePayload::SubmitVetKdDisputeProof` CBOR payload ready for operator submission.
    ProveRetainedDeliveryAuto {
        #[cbor(key = 49)]
        delivery_anchor: Id,
    },
    ProveDisputedDerivation {
        #[cbor(key = 2)]
        call_id: u64,
        #[cbor(key = 4)]
        decision: Id,
        #[cbor(key = 21)]
        delta_z_packed: ByteBuf,
    },
    Witness {
        #[cbor(key = 2)]
        call_id: u64,
        #[cbor(key = 4)]
        decision: Id,
        #[cbor(key = 5)]
        shares: Vec<Contribution>,
    },
    /// Chunked per-contribution witness session open (`V12`), keeping each wire frame `< 1 MiB`
    /// while binding `(call_id, decision, total_shares, ordered indices, session_digest)`.
    WitnessBegin {
        #[cbor(key = 2)]
        call_id: u64,
        #[cbor(key = 4)]
        decision: Id,
        #[cbor(key = 14)]
        total_shares: u32,
        #[cbor(key = 15)]
        session_digest: Id,
    },
    WitnessPart {
        #[cbor(key = 2)]
        call_id: u64,
        #[cbor(key = 4)]
        decision: Id,
        #[cbor(key = 16)]
        index: u32,
        #[cbor(key = 17)]
        share: Contribution,
    },
    WitnessFinish {
        #[cbor(key = 2)]
        call_id: u64,
        #[cbor(key = 4)]
        decision: Id,
        #[cbor(key = 15)]
        session_digest: Id,
    },
    Status,
    /// Refresh the authenticated height even on an otherwise idle holder.
    Sweep,
    Prepare {
        #[cbor(key = 6)]
        manifest: Manifest,
        #[cbor(key = 7)]
        batch: u32,
        #[cbor(key = 8)]
        participants: Vec<u32>,
    },
    Signing {
        #[cbor(key = 2)]
        call_id: u64,
        #[cbor(key = 4)]
        decision: Id,
        #[cbor(key = 9)]
        evidence: Vec<Attestation>,
        #[cbor(key = 10)]
        step: SigningStep,
    },
    CloseVetKd {
        #[cbor(key = 2)]
        call_id: u64,
        #[cbor(key = 4)]
        decision: Id,
    },
    /// Local operator-sealed SignerVaultData, never plaintext via the pipe.
    StageRotation {
        #[cbor(key = 11)]
        rotation: Id,
        #[cbor(key = 12)]
        encrypted: ByteBuf,
    },
    Candidate {
        #[cbor(key = 11)]
        rotation: Id,
        #[cbor(key = 13)]
        request: ByteBuf,
    },
    /// Wraps a worker job alongside a driver-prefetched `ProofBundle` hint. Every worker still
    /// executes its own fresh random `HeadReport` quorum challenge against pinned L1 validators
    /// and verifies `FinalityPacket` + QMDB Merkle proofs locally before accepting the bundle.
    WithProofBundle {
        #[cbor(key = 63)]
        proof_bundle: ByteBuf,
        #[cbor(key = 13)]
        request: ByteBuf,
    },
    ReconcileRotation,
    Discard,
    CancelVetKd {
        #[cbor(key = 2)]
        call_id: u64,
        #[cbor(key = 4)]
        decision: Id,
    },
    /// Reports this member's auth / transport public keys for an ephemeral beacon batch.
    BeaconIdentity,
    /// Deals this member's ephemeral `StrongBeacon` batch contribution with its own randomness
    /// and seals every member's shares to that member's transport key (`Phase 4A`).
    BeaconDeal {
        #[cbor(key = 40)]
        params: rta_core::beacon_pke::BeaconBatchParams,
        #[cbor(key = 41)]
        recipients: BTreeMap<u32, ByteBuf>,
    },
    /// Begins a streamed per-dealer `StrongBeacon` acceptance session (`P1-7`), keeping each frame
    /// `< 4.5 MiB` (`< MAX_JOB = 18 MiB`) across `13-of-19`, `21-of-31`, and `43-of-64` committees.
    BeaconAcceptBegin {
        #[cbor(key = 40)]
        params: rta_core::beacon_pke::BeaconBatchParams,
        #[cbor(key = 47)]
        #[serde(default)]
        active_batch_id: Option<u64>,
    },
    /// Streams one dealer's sealed share, public-key contributions, and `BeaconDealerProof`.
    BeaconAcceptDealer {
        #[cbor(key = 45)]
        batch_id: u64,
        #[cbor(key = 52)]
        dealer: u32,
        #[cbor(key = 53)]
        sealed_share: ByteBuf,
        #[cbor(key = 54)]
        pk_contributions: Vec<ByteBuf>,
        #[cbor(key = 55)]
        dealer_proof: rta_core::beacon_pke::BeaconDealerProof,
        #[cbor(key = 58)]
        #[serde(default)]
        dealer_signature: ByteBuf,
    },
    /// Finalizes a streamed `StrongBeacon` acceptance session and persists verified commitments.
    /// Optional `finish_params` + `active_batch_id` allow a freshly reconnected worker that already
    /// persisted `batch-{batch_id}.vault` to disk to recover its verified receipt and re-confirm
    /// committee & batch eligibility against a fresh L1 head (`P2-7`).
    BeaconAcceptFinish {
        #[cbor(key = 45)]
        batch_id: u64,
        #[cbor(key = 59)]
        #[serde(default, skip_serializing_if = "Option::is_none")]
        finish_params: Option<rta_core::beacon_pke::BeaconBatchParams>,
        #[cbor(key = 47)]
        #[serde(default)]
        active_batch_id: Option<u64>,
    },
    /// Signs the batch manifest after verifying against persisted accepted dealer commitments.
    BeaconSign {
        #[cbor(key = 40)]
        params: rta_core::beacon_pke::BeaconBatchParams,
        #[cbor(key = 43)]
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        member_images: BTreeMap<u32, Vec<ByteBuf>>,
        #[cbor(key = 44)]
        beacon_manifest: rta_core::beacon_pke::BeaconPkBatchManifest,
        #[cbor(key = 60)]
        acceptance_receipts: BTreeMap<u32, ByteBuf>,
    },
    /// Return one signed, masked response after the full acceptance transcript is fixed.
    BeaconBind {
        #[cbor(key = 40)]
        params: rta_core::beacon_pke::BeaconBatchParams,
        #[cbor(key = 44)]
        beacon_manifest: rta_core::beacon_pke::BeaconPkBatchManifest,
        #[cbor(key = 60)]
        acceptance_receipts: BTreeMap<u32, ByteBuf>,
    },
    /// Reveals this member's share of a frozen round.
    BeaconReveal {
        #[cbor(key = 45)]
        batch_id: u64,
        #[cbor(key = 46)]
        round: u64,
        #[cbor(key = 48)]
        frozen_root: Id,
    },
}

/// Canonical issuer input supplied by the offline scheduler for one
/// (call, attempt). The worker independently verifies the allocation and TBS.
#[derive(Cbor)]
pub struct IssuerJob {
    #[cbor(key = 1)]
    pub authorization_id: Id,
    #[cbor(key = 2)]
    pub manifest: Manifest,
    #[cbor(key = 3)]
    pub leaves: Vec<SlotLeaf>,
    #[cbor(key = 4)]
    pub evidence: Vec<Attestation>,
    #[cbor(key = 5)]
    pub revocations: Vec<(ByteBuf, String, u8)>,
}

#[derive(Clone, Cbor)]
pub struct DeliveryInput {
    #[cbor(key = 1)]
    pub leaves: Vec<SlotLeaf>,
    #[cbor(key = 2)]
    pub paths: Vec<Vec<Id>>,
    #[cbor(key = 3)]
    pub revocations: Vec<(ByteBuf, String, u8)>,
}
impl DeliveryInput {
    fn entries(&self) -> Vec<RevokedEntry> {
        self.revocations
            .iter()
            .map(|(s, t, r)| RevokedEntry {
                serial_be: s.to_vec(),
                revocation_utc: t.clone(),
                reason_code: *r,
            })
            .collect()
    }
}
#[derive(Cbor)]
pub enum SigningStep {
    Allocate {
        #[cbor(key = 1)]
        manifest: Manifest,
    },
    Send {
        #[cbor(key = 2)]
        input: DeliveryInput,
    },
    Receive {
        #[cbor(key = 2)]
        input: DeliveryInput,
        #[cbor(key = 3)]
        messages: Vec<(SignedHeader, DirectedCiphertext)>,
    },
    ApproveLock {
        #[cbor(key = 4)]
        headers: Headers,
        #[cbor(key = 5)]
        ready: BTreeMap<u32, DeliveryReady>,
    },
    Answer {
        #[cbor(key = 6)]
        header: Id,
        #[cbor(key = 7)]
        delivery: DirectedCiphertext,
        #[cbor(key = 8)]
        complaint: ByteBuf,
    },
    Evaluate,
    Release {
        #[cbor(key = 9)]
        votes: Votes,
    },
    Close,
}
/// Maximum concurrent Oblivious `SampleG` sessions per worker (`V10`, enforced BEFORE WAL writes).
const MAX_CONCURRENT_SAMPLE_G_SESSIONS: usize = 4;

type BeaconAuthKeys = BTreeMap<u32, [u8; rta_core::ring::PK_BYTES]>;

#[derive(PartialEq, Eq)]
enum BeaconReceiptStage {
    CheckPublication,
    AwaitingHead,
    Confirmed,
}

enum StagedBeaconAcceptState {
    Collecting(StagedBeaconAccept),
    Published {
        params: BeaconBatchParams,
        active: Option<u64>,
        auth_keys: BeaconAuthKeys,
        roots: BeaconReceiptRoots,
        stage: BeaconReceiptStage,
    },
}

#[allow(clippy::too_many_arguments)]
fn finish_beacon_accept(
    state: &mut Option<StagedBeaconAcceptState>,
    chain: &str,
    data: &SignerVaultData,
    dir: &std::path::Path,
    batch_id: u64,
    finish_params: Option<BeaconBatchParams>,
    active_batch_id: Option<u64>,
    mut confirm: impl FnMut(&BeaconBatchParams, Option<u64>) -> Result<BeaconAuthKeys, String>,
) -> Result<Reply, String> {
    use StagedBeaconAcceptState::{Collecting, Published};
    if let Some(current) = state.as_ref() {
        let (params, active) = match current {
            Collecting(s) => (s.params(), s.active_batch_id()),
            Published { params, active, .. } => (params, *active),
        };
        if params.batch_id != batch_id
            || finish_params.as_ref().is_some_and(|p| p != params)
            || (finish_params.is_some() || active_batch_id.is_some()) && active_batch_id != active
        {
            return Err("mismatched BeaconAcceptFinish batch or params".into());
        }
    }

    if matches!(state, Some(Collecting(_))) {
        let Some(Collecting(stream)) = state.take() else {
            unreachable!()
        };
        let params = stream.params().clone();
        let active = stream.active_batch_id();
        let auth_keys = stream.verified_auth_pks().clone();
        let published = stream.publish(chain, data, dir)?;
        if published.revealed {
            published.cleanup?;
            return Err(
                "cannot issue a pending acceptance for an already-revealed beacon batch".into(),
            );
        }
        let stage = if published.cleanup.is_ok() {
            BeaconReceiptStage::AwaitingHead
        } else {
            BeaconReceiptStage::CheckPublication
        };
        *state = Some(Published {
            params,
            active,
            auth_keys,
            roots: published.roots,
            stage,
        });
        published.cleanup?;
    }
    if state.is_none() {
        let params = finish_params.ok_or("no active BeaconAcceptBegin stream")?;
        if params.batch_id != batch_id {
            return Err("mismatched BeaconAcceptFinish batch_id".into());
        }
        if active_batch_id.is_some() {
            confirm(&params, active_batch_id)?;
        }
        let roots = crate::signer_beacon::recover_persisted_receipt(
            chain,
            data,
            dir,
            &params,
            active_batch_id,
            None,
        )?;
        let auth_keys = confirm(&params, active_batch_id)?;
        *state = Some(Published {
            params,
            active: active_batch_id,
            auth_keys,
            roots,
            stage: BeaconReceiptStage::Confirmed,
        });
    }
    let Some(Published {
        params,
        active,
        auth_keys,
        roots,
        stage,
    }) = state
    else {
        unreachable!()
    };
    if *stage == BeaconReceiptStage::CheckPublication {
        if active.is_some() && confirm(params, *active)? != *auth_keys {
            return Err("beacon committee changed during acceptance".into());
        }
        crate::signer_beacon::recover_persisted_receipt(
            chain,
            data,
            dir,
            params,
            *active,
            Some(*roots),
        )?;
        *stage = BeaconReceiptStage::AwaitingHead;
    }
    if *stage == BeaconReceiptStage::AwaitingHead {
        // If confirmation fails, another publisher may replace this batch before retry.
        *stage = BeaconReceiptStage::CheckPublication;
        if confirm(params, *active)? != *auth_keys {
            return Err("beacon committee changed during acceptance".into());
        }
        *stage = BeaconReceiptStage::Confirmed;
    }
    let (acceptance_signature, public_images) =
        crate::signer_beacon::sign_acceptance(chain, params, data, *roots, dir)?;
    Ok(Reply::BeaconAccepted {
        acceptance_signature,
        public_images,
        share_root: roots.share.into(),
        dealer_transcript_root: roots.transcript.into(),
    })
}

/// Outcome of [`WorkerNetwork::reconcile_rotation`] (`P1-5`, `P2-1`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReconcileOutcome {
    /// Vault stayed on the same live epoch and active key material.
    Unchanged,
    /// Live epoch rotated OR a superseded vault (including `K_0` exit, which keeps `v.data.epoch`
    /// unchanged) was actually retired; callers must drop in-memory `Session` state.
    Updated,
    /// L1 has an in-flight seeded or frozen ephemeral beacon round locked to this worker's current
    /// epoch; rotation/erasure is deferred until L1 settles or times out that round.
    DeferredForBeacon,
}

#[derive(Default)]
struct Session {
    pool: Option<pool::PendingPool>,
    preparations: std::collections::VecDeque<sample_g::Preparation>,
    rejected: Option<(u64, u64, Id, Id, Vec<Attestation>)>,
    prep: BTreeMap<(u64, u32), (Hash, Prepared, usize, Mesh)>,
    inbox: Option<(u64, Inbox, ByteArray<64>)>,
    deferred: Option<(u64, DeferredProof)>,
    winner: Option<(u64, CheckedWinner<Mesh>)>,
    staged_witness: Option<(u64, Id, u32, Id, Vec<Contribution>)>,
    staged_beacon_accept: Option<StagedBeaconAcceptState>,
    /// Concurrent Oblivious `SampleG` sessions keyed by `(call_id, decision)` (`V10`, cap `4`).
    vetkd_sample_g: BTreeMap<(u64, Id), (std::time::Instant, u64, Id, InteractiveObliviousSampleG)>,
    // One-shot reuse only for the very same call and pinned certified head.
    vetkd_witness: Option<(u64, Id, VerifiedOrder)>,
    /// Completed `SampleG` `(delta_z_digest, final_transcript_digest)` bindings ready for `Job::Derive`.
    vetkd_ready_slots: BTreeMap<(u64, Id), ([u8; 32], [u8; 32])>,
}
impl Session {
    /// Clears all live cryptographic/protocol sessions. Post-rotation / post-retirement
    /// `DISPUTE_INPUT` cleanup tasks live durably in `vault_meta` (`PENDING_DISPUTE_UNLINKS_KEY`,
    /// `P2-6`), so clearing in-memory sessions can never lose pending file erasures.
    fn clear_active_sessions(&mut self) {
        *self = Self::default();
    }
    /// Fingerprint of the epoch-level vault custody that `SampleG` preparations depend on.
    /// Same-epoch scoped master imports or dispute-retention erasures do not alter this tuple.
    fn sample_g_custody_fingerprint(
        data: &crate::signer_vault::SignerVaultData,
    ) -> (
        Slot,
        u64,
        ByteArray<32>,
        Vec<u8>,
        bool,
        ByteArray<32>,
        Option<Id>,
        bool,
    ) {
        (
            data.key_slot,
            data.epoch,
            data.auth_sk_seed,
            data.kem_ek.to_vec(),
            data.kem_dk.is_empty(),
            data.share_salt,
            data.offline.as_ref().map(|k| k.key_id),
            data.vetkd_mp12_payload.is_some(),
        )
    }
    /// Clears live protocol/derivation sessions while retaining master-independent `SampleG`
    /// preparations bound to `data.epoch` when epoch-level transport and identity custody is intact.
    fn clear_active_sessions_preserving_epoch_preparations(
        &mut self,
        data: &crate::signer_vault::SignerVaultData,
    ) {
        let mut kept = std::mem::take(&mut self.preparations);
        if data.key_slot != Slot::VetKd || data.kem_dk.is_empty() {
            kept.clear();
        } else {
            kept.retain(|p| p.matches_epoch(data.epoch));
        }
        *self = Self {
            preparations: kept,
            ..Self::default()
        };
    }
    fn cancel_vetkd(&mut self, key: (u64, Id)) {
        self.vetkd_sample_g.remove(&key);
        self.vetkd_ready_slots.remove(&key);
        if self
            .vetkd_witness
            .as_ref()
            .is_some_and(|(c, d, _)| (*c, *d) == key)
        {
            self.vetkd_witness = None;
        }
        if self
            .staged_witness
            .as_ref()
            .is_some_and(|s| (s.0, s.1) == key)
        {
            self.staged_witness = None;
        }
    }
    fn reap<E: Context>(&mut self, v: &IsolatedSignerVault<E>) {
        self.vetkd_sample_g
            .retain(|_, (last, _, _, _)| last.elapsed() < Duration::from_secs(90));
        self.prep.retain(|(b, _), _| !v.closed(*b));
        if self.deferred.as_ref().is_some_and(|x| v.closed(x.0)) {
            self.deferred = None;
        }
        if self.inbox.as_ref().is_some_and(|x| v.closed(x.0)) {
            self.inbox = None;
        }
        if self.winner.as_ref().is_some_and(|x| v.closed(x.0)) {
            self.winner = None;
        }
        if self.rejected.as_ref().is_some_and(|x| v.closed(x.0)) {
            self.rejected = None;
        }
    }
    fn retire(&mut self, bundle: u64) {
        self.prep.retain(|(id, _), _| *id != bundle);
        if self.deferred.as_ref().is_some_and(|x| x.0 == bundle) {
            self.deferred = None;
        }
        if self.inbox.as_ref().is_some_and(|x| x.0 == bundle) {
            self.inbox = None;
        }
        if self.winner.as_ref().is_some_and(|x| x.0 == bundle) {
            self.winner = None;
        }
        if self.rejected.as_ref().is_some_and(|x| x.0 == bundle) {
            self.rejected = None;
        }
    }
}
/// Only public inputs from the verified order. Authentication keys are
/// deliberately absent: the issuer must use its own worker pins.
#[derive(Clone, PartialEq, Eq, Cbor)]
pub struct DefenseContext {
    #[cbor(key = 1)]
    pub signing: SigningAttempt,
    #[cbor(key = 2)]
    pub mu: ByteArray<64>,
    #[cbor(key = 3)]
    pub shares: Headers,
}

#[derive(Cbor)]
pub enum Reply {
    BeaconIdentity {
        #[cbor(key = 18)]
        epoch: u64,
        #[cbor(key = 70)]
        auth_pk: ByteArray<{ rta_core::ring::PK_BYTES }>,
        #[cbor(key = 71)]
        kem_ek: ByteBuf,
    },
    BeaconDealt {
        #[cbor(key = 72)]
        pk_contributions: Vec<ByteBuf>,
        #[cbor(key = 73)]
        sealed: BTreeMap<u32, ByteBuf>,
        #[cbor(key = 77)]
        #[serde(default)]
        dealer_proof: rta_core::beacon_pke::BeaconDealerProof,
        #[cbor(key = 82)]
        #[serde(default)]
        dealer_signature: ByteBuf,
    },
    BeaconAccepted {
        #[cbor(key = 74)]
        share_root: ByteArray<32>,
        #[cbor(key = 80)]
        #[serde(default)]
        dealer_transcript_root: ByteArray<32>,
        #[cbor(key = 83)]
        acceptance_signature: ByteBuf,
        #[cbor(key = 84)]
        public_images: Vec<ByteBuf>,
    },
    BeaconAcceptAck {
        #[cbor(key = 79)]
        accepted_dealers: u32,
    },
    BeaconBound {
        #[cbor(key = 85)]
        checks: ByteBuf,
        #[cbor(key = 86)]
        check_signature: ByteBuf,
    },
    BeaconSigned {
        #[cbor(key = 75)]
        batch_signature: ByteBuf,
    },
    BeaconRevealed {
        #[cbor(key = 76)]
        share: rta_core::beacon_pke::BeaconRevealShare,
    },
    RetainedDisputePayload {
        #[cbor(key = 78)]
        dispute_payload: ByteBuf,
    },
    SampleGPreparation {
        #[cbor(key = 39)]
        prepared: Option<Id>,
    },
    Refilling {
        #[cbor(key = 38)]
        pool_ready: bool,
    },
    Refilled {
        #[cbor(key = 37)]
        payload: ByteBuf,
        #[cbor(key = 81)]
        #[serde(default)]
        is_beacon_system_op: bool,
    },
    Vote {
        #[cbor(key = 1)]
        node: u32,
        #[cbor(key = 2)]
        digest: Id,
        #[cbor(key = 3)]
        signature: ByteBuf,
    },
    Share {
        #[cbor(key = 4)]
        contribution: Contribution,
    },
    Witness {
        #[cbor(key = 5)]
        receipt: VetKdAggregatedReceipt,
    },
    Status {
        #[cbor(key = 1)]
        node: u32,
        #[cbor(key = 6)]
        height: u64,
        #[cbor(key = 7)]
        consumed: u64,
    },
    Refused {
        #[cbor(key = 8)]
        reason: String,
    },
    Prepared {
        #[cbor(key = 2)]
        digest: Id,
    },
    Outbox {
        #[cbor(key = 9)]
        header: SignedHeader,
        #[cbor(key = 10)]
        deliveries: Vec<DirectedCiphertext>,
    },
    Ready {
        #[cbor(key = 1)]
        node: u32,
        #[cbor(key = 11)]
        ready: DeliveryReady,
    },
    Answer {
        #[cbor(key = 12)]
        replay: Replay,
        #[cbor(key = 27)]
        defense: Option<ShareDefense>,
        #[cbor(key = 36)]
        historical_shares: Headers,
    },
    Evaluated {
        #[cbor(key = 1)]
        node: u32,
        #[cbor(key = 13)]
        slot: Option<u8>,
        #[cbor(key = 14)]
        checks_root: Id,
        #[cbor(key = 3)]
        signature: ByteBuf,
    },
    Released {
        #[cbor(key = 1)]
        node: u32,
        #[cbor(key = 3)]
        signature: ByteBuf,
        #[cbor(key = 15)]
        ack: ByteBuf,
    },
    WitnessAck {
        #[cbor(key = 16)]
        accepted: u32,
    },
    VetKdSampleGRound {
        #[cbor(key = 1)]
        node: u32,
        #[cbor(key = 17)]
        mpk_digest: Id,
        #[cbor(key = 18)]
        epoch: u64,
        #[cbor(key = 19)]
        session_id: u64,
        #[cbor(key = 20)]
        slot_id: u64,
        #[cbor(key = 24)]
        msg: VetKdSampleGRoundMsg,
    },
    VetKdSampleGDone {
        #[cbor(key = 1)]
        node: u32,
        #[cbor(key = 23)]
        delta_z_packed: ByteBuf,
        #[cbor(key = 25)]
        delta_z_digest: Id,
        #[cbor(key = 26)]
        final_transcript_digest: Id,
    },
    Discarded,
    MpcFault {
        #[cbor(key = 28)]
        anchor: Id,
        #[cbor(key = 29)]
        frames: Vec<BroadcastFrame>,
        #[cbor(key = 30)]
        response: Option<(SignedHeader, ShareDefense)>,
        #[cbor(key = 34)]
        context: Box<DefenseContext>,
        #[cbor(key = 35)]
        peer_error: Option<String>,
    },
    Complaint {
        #[cbor(key = 28)]
        anchor: Id,
        #[cbor(key = 31)]
        sender: u32,
        #[cbor(key = 32)]
        original: Id,
        #[cbor(key = 33)]
        complaint: ByteBuf,
        #[cbor(key = 34)]
        context: Box<DefenseContext>,
    },
    /// Epoch credentials are usable. Only the listed masters must wait.
    ScopedMaintenance {
        #[cbor(key = 1)]
        node: u32,
        #[cbor(key = 18)]
        epoch: u64,
        #[cbor(key = 87)]
        missing_masters: BTreeSet<Id>,
    },
}

pub struct WorkerNetwork {
    http: UpstreamKeepAlivePool,
    reports: std::sync::mpsc::SyncSender<HeadRequest>,
    genesis: GenesisTemplate,
    dev_vetkd: Option<StoredKey>,
    scheme: MlDsa65SimplexScheme,
    validators: Vec<(MlDsa65PublicKey, SocketAddr)>,
    peers: BTreeMap<u32, Peer>,
    successor_peers: BTreeMap<u32, Peer>,
    dev: bool,
    beacon_dir: Option<std::path::PathBuf>,
    hint_bundle: std::sync::Mutex<Option<ByteBuf>>,
}

#[test]
fn failed_begin_cancels_only_its_decision() {
    let decision = Id::new([7; 32]);
    let mut cancelled = false;
    let result = drive_vetkd_rounds(17, decision, |job| match job {
        Job::VetKdSampleGBegin { .. } => Err("peer exited".into()),
        Job::CancelVetKd {
            call_id,
            decision: d,
        } => {
            assert_eq!((*call_id, *d), (17, decision));
            cancelled = true;
            Ok(Vec::new())
        }
        _ => panic!("unexpected continuation"),
    });
    assert!(result.is_err() && cancelled);
    let mut live = Session::default();
    live.vetkd_ready_slots
        .insert((17, decision), ([0; 32], [0; 32]));
    live.vetkd_ready_slots
        .insert((18, decision), ([0; 32], [0; 32]));
    live.cancel_vetkd((17, decision));
    assert_eq!(
        live.vetkd_ready_slots.keys().copied().collect::<Vec<_>>(),
        vec![(18, decision)]
    );
}

#[test]
fn unsupported_high_reports_do_not_take_proof_flights() {
    for bad in [12, 21] {
        let reports = (0..64)
            .map(|i| (if i < bad { u64::MAX } else { 7 }, [1; 32], i))
            .collect::<Vec<_>>();
        let mut failures = vec![0; 64];
        failures[bad] = 1;
        let selected = proof_sources(&reports, &failures, 0);
        assert_eq!(selected.len(), 64 - bad);
        assert!(selected.iter().all(|&i| i >= bad));
        assert_eq!(selected.last(), Some(&bad));
    }
}

impl WorkerNetwork {
    pub fn load(chain: &str, genesis: &[u8], pins: &str, dev: bool) -> Result<Self, String> {
        let mut validators = Vec::new();
        let mut keys = BTreeMap::new();
        let mut seen = BTreeSet::new();
        for line in pins.split(',') {
            let (pk, addr) = line
                .split_once('@')
                .ok_or("expected validator PK@IP:PORT")?;
            let pk = MlDsa65PublicKey::from_bytes(
                hex::decode(pk)
                    .map_err(|_| "invalid validator key")?
                    .try_into()
                    .map_err(|_| "wrong validator key size")?,
            )
            .map_err(|_| "bad public key")?;
            let addr = addr
                .parse::<SocketAddr>()
                .map_err(|_| "invalid validator RPC address")?;
            let account = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, pk.as_array(), 0);
            if dev && !addr.ip().is_loopback()
                || !seen.insert(addr)
                || keys.insert(pk.clone(), account).is_some()
            {
                return Err("duplicate validator or invalid dev address".into());
            }
            validators.push((pk, addr));
        }
        let roster: Set<_> = keys
            .keys()
            .cloned()
            .try_collect()
            .map_err(|_| "invalid validator set")?;
        let scheme = MlDsa65SimplexScheme::verifier(default_simplex_namespace(), roster);
        let (genesis, dev_vetkd) = if dev {
            let verified = PublicGenesis::load_local_testnet(genesis, chain, keys)?;
            let document: PublicGenesis = decode(genesis, 8 * 1024 * 1024)?;
            let transcript = document
                .dkg_transcripts
                .get(&Slot::VetKd)
                .ok_or("missing genesis vetKD transcript")?;
            let key = StoredKey::dev_vetkd(&verified, *transcript)?;
            (verified, Some(key))
        } else {
            (PublicGenesis::load(genesis, chain, keys)?, None)
        };
        let http = UpstreamKeepAlivePool::new();
        Ok(Self {
            reports: head_readers(&http, validators.len())?,
            http,
            genesis,
            dev_vetkd,
            scheme,
            validators,
            peers: BTreeMap::new(),
            successor_peers: BTreeMap::new(),
            dev,
            beacon_dir: None,
            hint_bundle: std::sync::Mutex::new(None),
        })
    }

    /// Directory holding this member's encrypted ephemeral beacon shares (one file per batch).
    pub fn with_beacon_dir(mut self, dir: std::path::PathBuf) -> Self {
        self.beacon_dir = Some(dir);
        self
    }

    fn beacon_member<E: Context>(&self, v: &IsolatedSignerVault<E>) -> Result<&std::path::Path, String> {
        if v.data.key_slot != Slot::VetKd {
            return Err("ephemeral beacon shares live on vetKD workers".into());
        }
        self.beacon_dir
            .as_deref()
            .ok_or_else(|| "worker has no beacon share directory".into())
    }
    fn vetkd_key<'a, E: Context>(
        &'a self,
        v: &'a IsolatedSignerVault<E>,
    ) -> Result<&'a StoredKey, String> {
        if let Some(key) = v.data.offline.as_ref() {
            return Ok(key);
        }
        let key = self.dev_vetkd.as_ref().ok_or("missing stored committee")?;
        if !self.dev
            || v.data.epoch != 1
            || v.data.key_slot != Slot::VetKd
            || key.commitments.get(&v.data.node_id).map(|c| **c) != Some(v.verified_commitment()?)
        {
            return Err("wrong dev genesis vetKD opening".into());
        }
        Ok(key)
    }

    pub fn with_peers(mut self, bytes: &[u8]) -> Result<Self, String> {
        self.peers = decode(bytes, 128 * 1024)?;
        if self.peers.len() > rta_core::committee::MAX_COMMITTEE_MEMBERS
            || self.peers.values().any(|p| {
                p.addr
                    .parse::<SocketAddr>()
                    .map_or(true, |a| self.dev && !a.ip().is_loopback())
            })
        {
            return Err("invalid worker peers".into());
        }
        Ok(self)
    }
    pub fn with_successor_peers(mut self, bytes: &[u8]) -> Result<Self, String> {
        let old = std::mem::take(&mut self.peers);
        let mut config = self.with_peers(bytes)?;
        config.successor_peers = std::mem::replace(&mut config.peers, old);
        Ok(config)
    }
    pub async fn serve<E: Context>(
        &self,
        v: &mut IsolatedSignerVault<E>,
        pass: &[u8],
        mut input: impl Read,
        mut out: impl Write,
    ) -> Result<(), String> {
        let mut live = Session::default();
        let mut staged = Session::default();
        while let Some(b) = read_frame(&mut input)? {
            let reply = match decode_worker_job(&b) {
                Ok(job) => Box::pin(self.dispatch(v, &mut live, &mut staged, pass, job)).await,
                Err(_) => Err("malformed worker job".into()),
            }
            .unwrap_or_else(|reason| Reply::Refused {
                reason: reason.chars().take(256).collect(),
            });
            live.reap(v);
            write_frame(&mut out, &reply)?;
            if v.is_poisoned() {
                return Err("vault I/O failed".into());
            }
        }
        Ok(())
    }
}
fn local_member(
    id: u32,
    state: &CommitteeEpochState,
    regs: &BTreeMap<rta_core::account_id::AccountId, L2SignerRegistration>,
) -> Result<L2SignerRegistration, String> {
    state
        .members
        .get(&id)
        .and_then(|a| regs.get(a))
        .cloned()
        .ok_or_else(|| "wrong worker identity".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rta_core::pq_vetkd::{AggregatedEncryptedVetKdShare, VetKdAnchorSlotOpeningV3};
    use serde_bytes::ByteArray;

    #[test]
    fn frame_retries_interrupted_first_byte() {
        struct Interrupted(bool, std::io::Cursor<Vec<u8>>);
        impl std::io::Read for Interrupted {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                if std::mem::take(&mut self.0) {
                    return Err(std::io::ErrorKind::Interrupted.into());
                }
                self.1.read(buf)
            }
        }
        let mut reader = Interrupted(true, std::io::Cursor::new(vec![0, 0, 0, 1, 7]));
        assert_eq!(read_frame(&mut reader).unwrap(), Some(vec![7]));
        assert!(read_frame(&mut reader).unwrap().is_none());
    }

    #[test]
    fn beacon_finish_accepts_both_historical_wire_forms() {
        let compact = hex::decode("a172426561636f6e41636365707446696e697368a1182d09").unwrap();
        let explicit_null =
            hex::decode("a172426561636f6e41636365707446696e697368a2182d09182ff6").unwrap();
        for bytes in [&compact, &explicit_null] {
            let job = decode_worker_job(bytes).unwrap();
            assert!(matches!(
                job,
                Job::BeaconAcceptFinish {
                    batch_id: 9,
                    finish_params: None,
                    active_batch_id: None,
                }
            ));
            assert_eq!(cbor2::to_canonical_vec(&job).unwrap(), explicit_null);
        }
        let params = rta_core::beacon_pke::BeaconBatchParams {
            batch_id: 9,
            epoch: 2,
            start_round: 3,
            count: 2,
            threshold: 2,
            members: vec![1, 2],
        };
        for active_batch_id in [None, Some(8)] {
            let job = Job::BeaconAcceptFinish {
                batch_id: 9,
                finish_params: Some(params.clone()),
                active_batch_id,
            };
            let bytes = cbor2::to_canonical_vec(&job).unwrap();
            let decoded = decode_worker_job(&bytes).unwrap();
            assert_eq!(cbor2::to_canonical_vec(&decoded).unwrap(), bytes);
        }
        let mut full_width = compact[..compact.len() - 1].to_vec();
        full_width.push(0x1b);
        full_width.extend(u64::MAX.to_be_bytes());
        assert!(matches!(
            decode_worker_job(&full_width).unwrap(),
            Job::BeaconAcceptFinish { batch_id: u64::MAX, .. }
        ));
        let mut trailing = explicit_null.clone();
        trailing.push(0);
        assert!(decode_worker_job(&trailing).is_err());
    }

    #[test]
    fn legacy_beacon_finish_retries_published_cleanup_without_redealing() {
        use crate::signer_beacon::tests::verified_test_dealing;
        let chain = "compact-finish-retry";
        let dir =
            std::env::temp_dir().join(format!("qtn-beacon-compact-retry-{}", std::process::id()));
        let member =
            SignerVaultData::generate_fresh_vetkd(1, 1, Zeroizing::new(vec![]), BTreeMap::new());
        let (old_root, _) = verified_test_dealing(chain, &member)()
            .finish(chain, &member, &dir)
            .unwrap();
        let header = dir.join("batch-9.vault");
        let old_header = std::fs::read(&header).unwrap();
        let busy = dir.join(format!(
            "batch-9.g{}.r10.share",
            hex::encode(&old_root[..8])
        ));
        std::fs::remove_file(&busy).unwrap();
        std::fs::create_dir(&busy).unwrap();
        std::fs::write(busy.join("busy"), b"hold").unwrap();

        let stream = verified_test_dealing(chain, &member)();
        let params = stream.params().clone();
        let auth_keys = stream.verified_auth_pks().clone();
        let mut state = Some(StagedBeaconAcceptState::Collecting(stream));
        let old_wire = hex::decode("a172426561636f6e41636365707446696e697368a1182d09").unwrap();
        let head_ready = std::cell::Cell::new(false);
        let confirmations = std::cell::Cell::new(0);
        let mut finish = || {
            let Job::BeaconAcceptFinish {
                batch_id,
                finish_params,
                active_batch_id,
            } = decode_worker_job(&old_wire).unwrap()
            else {
                panic!("old client finish did not decode")
            };
            finish_beacon_accept(
                &mut state,
                chain,
                &member,
                &dir,
                batch_id,
                finish_params,
                active_batch_id,
                |p, active| {
                    assert_eq!(p, &params);
                    assert_eq!(active, None);
                    confirmations.set(confirmations.get() + 1);
                    if !head_ready.get() {
                        return Err("finalized head unavailable".into());
                    }
                    Ok(auth_keys.clone())
                },
            )
        };
        for _ in 0..2 {
            assert!(finish()
                .err()
                .unwrap()
                .contains("BEACON_SHARE_ERASURE_FAILED"));
        }
        assert_eq!(confirmations.get(), 0);
        // Another publisher with identical params must never supply this stream's receipt.
        let new_header = std::fs::read(&header).unwrap();
        std::fs::write(&header, old_header).unwrap();
        assert!(finish()
            .err()
            .unwrap()
            .contains("differs from the published acceptance"));
        std::fs::write(&header, new_header).unwrap();
        std::fs::remove_dir_all(&busy).unwrap();

        assert_eq!(finish().err().unwrap(), "finalized head unavailable");
        head_ready.set(true);
        let expected =
            crate::signer_beacon::recover_persisted_accept(chain, &member, &dir, &params).unwrap();
        assert_ne!(expected.0, old_root);
        for _ in 0..2 {
            let Reply::BeaconAccepted {
                share_root,
                dealer_transcript_root,
                acceptance_signature,
                ..
            } = finish().unwrap()
            else {
                panic!("expected a receipt")
            };
            assert_eq!(acceptance_signature.len(), fips204::ml_dsa_65::SIG_LEN);
            assert_eq!((*share_root, *dealer_transcript_root), expected);
        }
        assert_eq!(confirmations.get(), 2);
        std::fs::remove_dir_all(dir).unwrap();
    }

    fn realistic_full_size_contribution(node: u32) -> Contribution {
        Contribution {
            node,
            output: AggregatedEncryptedVetKdShare {
                u_sum_packed: ByteBuf::from(vec![0x11; 8 * 960]),
                v_sum_packed: ByteBuf::from(vec![0x22; 84 * 960]),
                share_count: 1,
            },
            commitments: vec![
                ByteArray::new([0x01; 32]),
                ByteArray::new([0x02; 32]),
                ByteArray::new([0x03; 32]),
            ],
            // Exercise the full protocol allowance for a dispute proof.
            proof: ByteBuf::from(vec![node as u8; rta_core::pq_vetkd::MAX_VETKD_STARK_PROOF_BYTES]),
            signature: ByteBuf::from(vec![0x5A; 3_400]),
            anchor_opening: VetKdAnchorSlotOpeningV3 {
                yr_packed: ByteBuf::from(vec![0x33; 172_800]),
                zr_packed: ByteBuf::from(vec![0x44; 172_800]),
                epoch_pad_commitment: ByteArray::new([0x04; 32]),
                slot_id: 0,
                perturb_commitment: ByteArray::new([0x05; 32]),
                v_off_packed: ByteBuf::from(vec![0x66; 5_760]),
                slot_merkle_siblings: vec![ByteArray::new([0x07; 32]); 5],
                slot_index: 0,
                total_slots: 32,
                slots_root: ByteArray::new([0x08; 32]),
            },
            delta_z_packed: ByteBuf::from(vec![0x77; 28_800]),
        }
    }

    #[test]
    fn nine_of_thirteen_vetkd_contributions_round_trip_both_streamed_and_framed() {
        let shares: Vec<Contribution> = (1..=9).map(realistic_full_size_contribution).collect();
        let decision = Id::new([0xAB; 32]);

        // A quorum of nine proof-bearing contributions fits a single worker job.
        let full_job = Job::Witness {
            call_id: 7,
            decision,
            shares: shares.clone(),
        };
        let mut wire = Vec::new();
        write_frame(&mut wire, &full_job).expect("9-share Job::Witness must fit MAX_JOB");
        assert!(wire.len() > 9 * rta_core::pq_vetkd::MAX_VETKD_STARK_PROOF_BYTES);
        let mut cursor = std::io::Cursor::new(wire);
        let raw = read_frame(&mut cursor).unwrap().unwrap();
        let decoded: Job = decode(&raw, MAX_JOB).unwrap();
        match decoded {
            Job::Witness {
                call_id,
                shares: dec_shares,
                ..
            } => {
                assert_eq!(call_id, 7);
                assert_eq!(dec_shares.len(), 9);
            }
            _ => panic!("expected Job::Witness"),
        }

        // Streaming bounds each frame to one proof and its public inputs
        //    and binds exact count, order, and `session_digest` (`V12`).
        let expected_digest = witness_session_digest(7, decision, &shares).unwrap();
        let mut swapped = shares.clone();
        swapped.swap(0, 1);
        assert_ne!(
            witness_session_digest(7, decision, &swapped).unwrap(),
            expected_digest,
            "reordering contributions must invalidate witness_session_digest"
        );

        let (mut client_sock, mut worker_sock) =
            std::os::unix::net::UnixStream::pair().expect("unix socket pair");
        let server_shares = shares.clone();
        let handle = std::thread::spawn(move || {
            let mut staged: Option<(u64, Id, u32, Id, Vec<Contribution>)> = None;
            loop {
                let frame = read_frame(&mut worker_sock).unwrap().unwrap();
                assert!(
                    frame.len() < rta_core::pq_vetkd::MAX_VETKD_STARK_PROOF_BYTES + 512 * 1024,
                    "frame exceeds the proof plus public input allowance: {} B",
                    frame.len()
                );
                let job: Job = decode(&frame, MAX_JOB).unwrap();
                match job {
                    Job::WitnessBegin {
                        call_id,
                        decision,
                        total_shares,
                        session_digest,
                    } => {
                        staged =
                            Some((call_id, decision, total_shares, session_digest, Vec::new()));
                        write_frame(&mut worker_sock, &Reply::WitnessAck { accepted: 0 }).unwrap();
                    }
                    Job::WitnessPart { index, share, .. } => {
                        let (_, _, _, _, ref mut vec) = staged.as_mut().unwrap();
                        assert_eq!(index, vec.len() as u32);
                        vec.push(share);
                        write_frame(
                            &mut worker_sock,
                            &Reply::WitnessAck {
                                accepted: vec.len() as u32,
                            },
                        )
                        .unwrap();
                    }
                    Job::WitnessFinish {
                        call_id,
                        decision,
                        session_digest,
                    } => {
                        let (cid, dec, tot, exp, vec) = staged.take().unwrap();
                        assert_eq!(
                            (cid, dec, tot as usize, exp),
                            (call_id, decision, vec.len(), session_digest)
                        );
                        assert_eq!(
                            witness_session_digest(call_id, decision, &vec).unwrap(),
                            session_digest
                        );
                        assert_eq!(vec, server_shares);
                        write_frame(
                            &mut worker_sock,
                            &Reply::Status {
                                node: 5,
                                height: 42,
                                consumed: 1,
                            },
                        )
                        .unwrap();
                        break;
                    }
                    _ => panic!("unexpected job variant"),
                }
            }
        });
        let mut reader = client_sock.try_clone().unwrap();
        let reply =
            stream_witness_to_worker(&mut reader, &mut client_sock, 7, decision, &shares).unwrap();
        assert!(matches!(
            reply,
            Reply::Status {
                node: 5,
                height: 42,
                ..
            }
        ));
        handle.join().unwrap();
    }

    #[test]
    fn outgoing_beacon_round_guard_protects_seeded_unfrozen_and_frozen_outgoing_holders() {
        use rta_core::beacon_pke::{BeaconPkBatchManifest, BeaconPkBatchRecord};
        use rta_core::chain_kernel::{EmissionEmaState, GasRateState};
        use rta_core::state_delta::GlobalEconomicsState;
        use rta_core::threshold::{Accounting, MasterUsage, MASTER_LIMIT};

        let mut g = GlobalEconomicsState {
            governed_dacme: None,
            height: 10,
            last_block_timestamp_ms: 20_000,
            total_liquid_and_locked_supply_uqtn: 0,
            cumulative_burned_uqtn: 0,
            cumulative_slashed_uqtn: 0,
            total_gas_supply: 0,
            g0: None,
            qvsp: None,
            cumulative_gas_minted: 0,
            cumulative_gas_consumed: 0,
            cumulative_gas_refunded: 0,
            gas_rate: GasRateState::genesis(0),
            emission_ema: EmissionEmaState::genesis(0),
            validator_reward_carry_uqtn: 0,
            signer_reward_carry_uqtn: 0,
            next_call_id: 1,
            threshold_accounting: Accounting {
                master: MasterUsage {
                    master_key_id: [0u8; 32].into(),
                    used: 0,
                    limit: MASTER_LIMIT,
                    retired: false,
                },
                spent_bundles: BTreeMap::new(),
                retired_masters: BTreeMap::new(),
                rotation_seq: BTreeMap::new(),
                signed_genesis: true,
                crls: BTreeMap::new(),
                ceremonies: BTreeMap::new(),
                vetkd_epoch_used: BTreeMap::new(),
                vetkd_epoch_capacity: BTreeMap::new(),
                vetkd_policy: None,
            },
            next_bundle_id: 1,
            clock_genesis_unix_ms: 0,
            genesis_unix_ms: 0,
            fast_beacon: [0u8; 32].into(),
            latest_strong_beacon: [0u8; 32].into(),
            latest_strong_beacon_round: 11,
            beacon_window_blocks: 30,
            beacon_l1_validators: Vec::new(),
            beacon_window_slots: 30,
            active_beacon_round_start_height: 1,
            active_beacon_round_start_slot: 0,
            active_beacon_batch_id: None,
            frozen_beacon: None,
            seeded_beacon_round: None,
        };
        assert!(!WorkerNetwork::beacon_batch_locks_outgoing_epoch(Slot::VetKd, 1, 1, &g, None).unwrap());

        let batch = BeaconPkBatchRecord {
            manifest: BeaconPkBatchManifest {
                batch_id: 4,
                epoch: 1,
                start_round: 10,
                end_round: 20,
                threshold: 2,
                batch_pk_root: ByteArray::new([0x11; 32]),
                member_share_roots: BTreeMap::from([
                    (1, ByteArray::new([0x01; 32])),
                    (2, ByteArray::new([0x02; 32])),
                    (3, ByteArray::new([0x03; 32])),
                ]),
                member_image_digests: BTreeMap::new(),
                member_checks: BTreeMap::new(),
                dealer_transcript_root: Some(ByteArray::new([0xAA; 32])),
            },
            committee_signatures: BTreeMap::new(),
            round_pks: Vec::new(),
        };

        // `P1-3` / `P1-5`: Seeded but NOT YET frozen round locks outgoing epoch-1 member holders
        // across startup, `Sweep`, and `ReconcileRotation`.
        g.active_beacon_batch_id = Some(4);
        g.seeded_beacon_round = Some((4, 12));
        assert!(
            WorkerNetwork::beacon_batch_locks_outgoing_epoch(Slot::VetKd, 1, 1, &g, Some(&batch))
                .unwrap()
        );
        // Non-member, already-rotated epoch-2 worker, or non-VetKd slot is NOT locked.
        assert!(
            !WorkerNetwork::beacon_batch_locks_outgoing_epoch(Slot::VetKd, 1, 4, &g, Some(&batch))
                .unwrap()
        );
        assert!(
            !WorkerNetwork::beacon_batch_locks_outgoing_epoch(Slot::VetKd, 2, 1, &g, Some(&batch))
                .unwrap()
        );
        assert!(
            !WorkerNetwork::beacon_batch_locks_outgoing_epoch(Slot::Ica, 1, 1, &g, Some(&batch))
                .unwrap()
        );
        // Missing batch proof when a seeded round is active MUST fail closed.
        assert!(
            WorkerNetwork::beacon_batch_locks_outgoing_epoch(Slot::VetKd, 1, 1, &g, None).is_err()
        );

        // Once settled (`seeded_beacon_round == None && frozen_beacon == None`), rotation unblocks.
        g.seeded_beacon_round = None;
        g.frozen_beacon = None;
        assert!(
            !WorkerNetwork::beacon_batch_locks_outgoing_epoch(Slot::VetKd, 1, 1, &g, Some(&batch))
                .unwrap()
        );

        // `P2-6`: `Session::clear_active_sessions` clears active protocol sessions (e.g. ready
        // slots, staged beacon acceptance); post-rotation dispute unlinks live durably in `vault_meta`.
        let mut sess = Session::default();
        sess.vetkd_ready_slots
            .insert((7, Id::new([0x11; 32])), ([0x22; 32], [0x33; 32]));
        sess.clear_active_sessions();
        assert!(sess.vetkd_ready_slots.is_empty());

        // Same-epoch scoped master import/retirement clears active protocol sessions while
        // preserving current-epoch master-independent `SampleG` preparations.
        let mut vault_data = crate::signer_vault::SignerVaultData::generate_fresh(
            1,
            Slot::VetKd,
            2,
            vec![],
            vec![],
            BTreeMap::new(),
        );
        let mut sess = Session::default();
        sess.vetkd_ready_slots
            .insert((9, Id::new([0x44; 32])), ([0x55; 32], [0x66; 32]));
        sess.preparations
            .push_back(sample_g::Preparation::stub_inflight_for_test(1, 10));
        sess.preparations
            .push_back(sample_g::Preparation::stub_inflight_for_test(2, 11));
        sess.clear_active_sessions_preserving_epoch_preparations(&vault_data);
        assert!(sess.vetkd_ready_slots.is_empty());
        assert_eq!(sess.preparations.len(), 1);
        assert!(sess.preparations[0].matches_epoch(2));

        // Erasing `kem_dk` (superseded custody) drops preserved preparations as well.
        vault_data.kem_dk = ByteBuf::new();
        sess.clear_active_sessions_preserving_epoch_preparations(&vault_data);
        assert!(sess.preparations.is_empty());
    }
}
