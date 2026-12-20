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
    consensus_node::{digest_bytes, QtnGenesisTemplate, QtnSimplexBlock},
    finality_wire::FinalityPacket,
    gateway_edge::UpstreamKeepAlivePool,
    genesis::PublicGenesis,
    mldsa_scheme::{default_simplex_namespace, MlDsa65PublicKey, MlDsa65SimplexScheme},
    signer_beacon::{BeaconReceiptRoots, StagedBeaconAccept},
    signer_vault::{ConsumedNonceFrame, IsolatedSignerVault, NonceTombstoneKind as Kind, SignerVaultData},
    signer_worker::action_digest,
    storage_engine::QtnVerifiableStateProof,
};
use cbor2::Cbor;
use commonware_storage::Context;
use commonware_utils::{ordered::Set, TryCollect};
use qtn_core::{
    beacon_pke::BeaconBatchParams,
    chain_kernel::{derive_account_id, CosePasskeyAlg, MIN_L2_SIGNER_BOND_UQTN},
    committee::{CommitteeEpochState, L2SignerRegistration, ThresholdKeySlot as Slot},
    mp12_mpc::{InteractiveObliviousSampleG, ObliviousSampleGStepOut, VetKdSampleGRoundMsg},
    p2p_node::sign_threshold_vote,
    pq_vetkd::{protocol::Contribution, VETKD_DELTA_Z_PACKED_BYTES},
    state_delta::*,
    threshold::{candidate, Id, Roster, TestGrant, TestTarget, VetKdAggregatedReceipt},
};
use qtn_core::{
    pki_chain::DAcmeReplicaAttestation as Attestation,
    signing_batch::{DeferredProof, DirectedCiphertext, ShareDefense, SignedHeader, SlotLeaf},
    threshold::{DeliveryReady, Headers, Manifest, SigningAttempt, Votes},
    threshold_history::{BroadcastFrame, Replay},
    x509::RevokedEntry,
};
use qtn_mpc::active::{ceremony::Plan, signing::Prepared, LocalMpcParticipant};
use qtn_zk::threshold::{decode, hash, Hash};
use serde_bytes::{ByteArray, ByteBuf};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::{Read, Write},
    net::SocketAddr,
    time::Duration,
};
use zeroize::{Zeroize, Zeroizing};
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
type Proofs = BTreeMap<Hash, QtnVerifiableStateProof>;

#[derive(Cbor)]
pub struct ProofBundle {
    #[cbor(key = 1)]
    pub height: u64,
    #[cbor(key = 2)]
    pub packet: ByteBuf,
    #[cbor(key = 3)]
    pub suffix: Vec<QtnSimplexBlock>,
    #[cbor(key = 4)]
    pub proofs: BTreeMap<Id, QtnVerifiableStateProof>,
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
    },
    PrepareSampleG {
        #[cbor(key = 3)]
        signers: Vec<u32>,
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
        share_input: qtn_core::pq_vetkd::protocol::ShareInput,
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
        params: qtn_core::beacon_pke::BeaconBatchParams,
        #[cbor(key = 41)]
        recipients: BTreeMap<u32, ByteBuf>,
    },
    /// Begins a streamed per-dealer `StrongBeacon` acceptance session (`P1-7`), keeping each frame
    /// `< 4.5 MiB` (`< MAX_JOB = 18 MiB`) across `13-of-19`, `21-of-31`, and `43-of-64` committees.
    BeaconAcceptBegin {
        #[cbor(key = 40)]
        params: qtn_core::beacon_pke::BeaconBatchParams,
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
        dealer_proof: qtn_core::beacon_pke::BeaconDealerProof,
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
        finish_params: Option<qtn_core::beacon_pke::BeaconBatchParams>,
        #[cbor(key = 47)]
        #[serde(default)]
        active_batch_id: Option<u64>,
    },
    /// Signs the batch manifest after verifying against persisted accepted dealer commitments.
    BeaconSign {
        #[cbor(key = 40)]
        params: qtn_core::beacon_pke::BeaconBatchParams,
        #[cbor(key = 43)]
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        member_images: BTreeMap<u32, Vec<ByteBuf>>,
        #[cbor(key = 44)]
        beacon_manifest: qtn_core::beacon_pke::BeaconPkBatchManifest,
        #[cbor(key = 60)]
        acceptance_receipts: BTreeMap<u32, ByteBuf>,
    },
    /// Return one signed, masked response after the full acceptance transcript is fixed.
    BeaconBind {
        #[cbor(key = 40)]
        params: qtn_core::beacon_pke::BeaconBatchParams,
        #[cbor(key = 44)]
        beacon_manifest: qtn_core::beacon_pke::BeaconPkBatchManifest,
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

type BeaconAuthKeys = BTreeMap<u32, [u8; qtn_core::ring::PK_BYTES]>;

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
    preparation: Option<sample_g::Preparation>,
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
        auth_pk: ByteArray<{ qtn_core::ring::PK_BYTES }>,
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
        dealer_proof: qtn_core::beacon_pke::BeaconDealerProof,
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
        share: qtn_core::beacon_pke::BeaconRevealShare,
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

/// Computes the deterministic stream digest binding `(call_id, decision, total_shares, ordered shares)`
/// for chunked [`Job::WitnessBegin`] / [`Job::WitnessPart`] / [`Job::WitnessFinish`] streaming (`V12`).
pub fn witness_session_digest(
    call_id: u64,
    decision: Id,
    shares: &[Contribution],
) -> Result<Id, String> {
    let mut claims = Vec::with_capacity(shares.len());
    for (idx, c) in shares.iter().enumerate() {
        claims.push((idx as u32, c.node, c.claim()?));
    }
    Ok(Id::new(hash(
        "WitnessStreamV3",
        &(call_id, decision, shares.len() as u32, claims),
    )?))
}

/// Streams a `Contribution` slice to a worker over `WitnessBegin -> WitnessPart* -> WitnessFinish`
/// so the size of an individual CBOR frame is independent of committee threshold.
pub fn stream_witness_to_worker(
    reader: &mut impl Read,
    writer: &mut impl Write,
    call_id: u64,
    decision: Id,
    shares: &[Contribution],
) -> Result<Reply, String> {
    let mut replies = stream_witness(call_id, decision, shares, |job| {
        write_frame(writer, job)?;
        let raw = read_frame(reader)?.ok_or("worker closed stream")?;
        Ok(vec![(0, decode(&raw, MAX_JOB)?)])
    })?;
    Ok(replies.pop().ok_or("missing witness reply")?.1)
}

/// Share the framing and acknowledgement checks between a pipe and the
/// supervised fan-out. There is only one contribution in flight at a time.
pub fn stream_witness(
    call_id: u64,
    decision: Id,
    shares: &[Contribution],
    mut exchange: impl FnMut(&Job) -> Result<Vec<(u32, Reply)>, String>,
) -> Result<Vec<(u32, Reply)>, String> {
    let session_digest = witness_session_digest(call_id, decision, shares)?;
    let mut roster = None;
    for n in 0..=shares.len() {
        let job = if n == 0 {
            Job::WitnessBegin {
                call_id,
                decision,
                total_shares: shares.len() as u32,
                session_digest,
            }
        } else {
            Job::WitnessPart {
                call_id,
                decision,
                index: (n - 1) as u32,
                share: shares[n - 1].clone(),
            }
        };
        let replies = exchange(&job)?;
        let participants: Vec<_> = replies.iter().map(|r| r.0).collect();
        if participants.is_empty()
            || *roster.get_or_insert_with(|| participants.clone()) != participants
        {
            return Err("witness participant change".into());
        }
        if replies
            .iter()
            .any(|(_, r)| matches!(r, Reply::Refused { .. }))
        {
            return Ok(replies);
        }
        if !replies
            .iter()
            .all(|(_, r)| matches!(r,Reply::WitnessAck {accepted} if *accepted == n as u32))
        {
            return Err("unexpected witness acknowledgement".into());
        }
    }
    let replies = exchange(&Job::WitnessFinish {
        call_id,
        decision,
        session_digest,
    })?;
    if !replies.iter().map(|r| r.0).eq(roster.unwrap_or_default()) {
        return Err("missing witness".into());
    }
    Ok(replies)
}

/// Drives the synchronized Distributed Secret `SampleG` (`VK-01`) + optimistic `Job::Derive` (`VK-06`)
/// across `threshold` live `qtn-signer` worker pipes (`0` critical-path STARKs!).
pub fn drive_distributed_vetkd_derive_on_pipes<R: Read, W: Write>(
    pipes: &mut [(u32, &mut R, &mut W)],
    call_id: u64,
    decision: Id,
    enforced_scope: &str,
    enforced_identity: &str,
) -> Result<(Vec<Contribution>, Vec<u8>), String> {
    let _ = (enforced_scope, enforced_identity);
    drive_vetkd_rounds(call_id, decision, |job| {
        let mut framed = Vec::new();
        write_frame(&mut framed, job)?;
        let mut replies = Vec::with_capacity(pipes.len());
        // Dispatch to all peers before waiting. No worker depends on the
        // previous worker's result within one round.
        for (_, _, writer) in pipes.iter_mut() {
            writer
                .write_all(&framed)
                .and_then(|_| writer.flush())
                .map_err(|e| e.to_string())?;
        }
        for (id, reader, _) in pipes.iter_mut() {
            let raw = read_frame(*reader)?.ok_or("worker closed stream")?;
            replies.push((*id, decode(&raw, MAX_JOB)?));
        }
        Ok(replies)
    })
}

/// The transport must return one reply per participant for each barrier.
pub fn drive_vetkd_rounds(
    call_id: u64,
    decision: Id,
    mut exchange: impl FnMut(&Job) -> Result<Vec<(u32, Reply)>, String>,
) -> Result<(Vec<Contribution>, Vec<u8>), String> {
    let result = drive_vetkd_inner(call_id, decision, &mut exchange);
    if result.is_err() {
        // Only remove ephemeral state. Never undo durable consumption.
        let _ = exchange(&Job::CancelVetKd { call_id, decision });
    }
    result
}

fn drive_vetkd_inner(
    call_id: u64,
    decision: Id,
    exchange: &mut impl FnMut(&Job) -> Result<Vec<(u32, Reply)>, String>,
) -> Result<(Vec<Contribution>, Vec<u8>), String> {
    let mut meta: Option<(Id, u64, u64, u64)> = None;
    let mut current_msgs: Vec<VetKdSampleGRoundMsg> = Vec::new();

    let begin_job = Job::VetKdSampleGBegin { call_id, decision };
    for (expected_id, reply) in exchange(&begin_job)? {
        match reply {
            Reply::VetKdSampleGRound {
                node,
                mpk_digest,
                epoch,
                session_id,
                slot_id,
                msg,
            } if node == expected_id && msg.sender_id == expected_id => {
                if let Some((md, ep, sid, sl)) = meta {
                    if (md, ep, sid, sl) != (mpk_digest, epoch, session_id, slot_id) {
                        return Err("SampleG metadata disagreement across workers".into());
                    }
                } else {
                    meta = Some((mpk_digest, epoch, session_id, slot_id));
                }
                current_msgs.push(msg);
            }
            Reply::Refused { reason } => return Err(reason),
            _ => return Err("unexpected VetKdSampleGBegin reply".into()),
        }
    }
    let meta = meta.ok_or("empty worker pipe list")?;
    let participants: Vec<_> = current_msgs.iter().map(|m| m.sender_id).collect();
    if participants.windows(2).any(|w| w[0] >= w[1]) {
        return Err("unordered SampleG participants".into());
    }

    let delta_z_packed = loop {
        let step_job = Job::VetKdSampleGStep {
            call_id,
            decision,
            incoming: current_msgs,
        };
        let mut next_msgs = Vec::new();
        let mut agreed_done: Option<(Vec<u8>, Id, Id)> = None;
        let replies = exchange(&step_job)?;
        if !replies.iter().map(|(id, _)| id).eq(participants.iter()) {
            return Err("SampleG participant change".into());
        }
        for (expected_id, reply) in replies {
            match reply {
                Reply::VetKdSampleGRound {
                    node,
                    msg,
                    mpk_digest,
                    epoch,
                    session_id,
                    slot_id,
                } if node == expected_id
                    && msg.sender_id == expected_id
                    && (mpk_digest, epoch, session_id, slot_id) == meta =>
                {
                    next_msgs.push(msg);
                }
                Reply::VetKdSampleGDone {
                    node,
                    delta_z_packed,
                    delta_z_digest,
                    final_transcript_digest,
                } if node == expected_id && delta_z_packed.len() == VETKD_DELTA_Z_PACKED_BYTES => {
                    let dz = delta_z_packed.into_vec();
                    if let Some((ref prev_dz, prev_dig, tr)) = agreed_done {
                        if tr != final_transcript_digest
                            || prev_dig != delta_z_digest
                            || prev_dz != &dz
                        {
                            return Err(
                                "Oblivious SampleG delta disagreement across workers".into()
                            );
                        }
                    } else {
                        agreed_done = Some((dz, delta_z_digest, final_transcript_digest));
                    }
                }
                Reply::Refused { reason } => return Err(reason),
                _ => return Err("unexpected VetKdSampleGStep reply".into()),
            }
        }
        if let Some((dz, _, _)) = agreed_done {
            if !next_msgs.is_empty() {
                return Err("Oblivious SampleG round desync across workers".into());
            }
            break dz;
        }
        current_msgs = next_msgs;
    };

    let derive_job = Job::Derive {
        call_id,
        decision,
        delta_z_packed: ByteBuf::from(delta_z_packed.clone()),
    };
    let mut shares = Vec::new();
    for (expected_id, reply) in exchange(&derive_job)? {
        match reply {
            Reply::Share { contribution } if contribution.node == expected_id => {
                shares.push(contribution);
            }
            Reply::Refused { reason } => return Err(reason),
            _ => return Err("unexpected Job::Derive reply".into()),
        }
    }
    if !shares
        .iter()
        .map(|c| c.node)
        .eq(participants.iter().copied())
    {
        return Err("missing derivation share".into());
    }
    Ok((shares, delta_z_packed))
}

/// Dispute-fallback coordinator over worker pipes (`R2-VK-02`): requests deterministic
/// `Job::ProveDisputedDerivation` STARK proofs from every signer in `pipes`, returning
/// `(received_contributions, refusing_or_erroring_signers)` so faulty signers can be slashed.
pub fn drive_vetkd_dispute_on_pipes(
    pipes: &mut [(u32, &mut dyn Read, &mut dyn Write)],
    call_id: u64,
    decision: Id,
    delta_z_packed: &[u8],
) -> (Vec<Contribution>, BTreeMap<u32, String>) {
    let mut scratch = Vec::with_capacity(128 * 1024);
    let mut ask = |r: &mut dyn Read, w: &mut dyn Write, job: &Job| -> Result<Reply, String> {
        scratch.clear();
        scratch.extend_from_slice(&[0u8; 4]);
        cbor2::to_canonical_vec_into(job, &mut scratch).map_err(|e| e.to_string())?;
        let payload_len = scratch.len() - 4;
        if payload_len > MAX_JOB {
            return Err("oversized worker request".into());
        }
        scratch[..4].copy_from_slice(&(payload_len as u32).to_be_bytes());
        w.write_all(&scratch)
            .and_then(|_| w.flush())
            .map_err(|e| e.to_string())?;
        let raw = read_frame(&mut *r)?.ok_or("worker closed stream")?;
        decode(&raw, MAX_JOB)
    };
    let job = Job::ProveDisputedDerivation {
        call_id,
        decision,
        delta_z_packed: ByteBuf::from(delta_z_packed.to_vec()),
    };
    let mut shares = Vec::with_capacity(pipes.len());
    let mut faults = BTreeMap::new();
    for (expected_id, r, w) in pipes.iter_mut() {
        match ask(*r, *w, &job) {
            Ok(Reply::Share { contribution }) if contribution.node == *expected_id => {
                shares.push(contribution);
            }
            Ok(Reply::Refused { reason }) => {
                faults.insert(*expected_id, reason);
            }
            Ok(_) => {
                faults.insert(
                    *expected_id,
                    "unexpected ProveDisputedDerivation reply".into(),
                );
            }
            Err(e) => {
                faults.insert(*expected_id, e);
            }
        }
    }
    shares.sort_by_key(|c| c.node);
    (shares, faults)
}

fn decode_worker_job(bytes: &[u8]) -> Result<Job, String> {
    // Keep the reconnect-capable writer's explicit key 47 for existing peers.
    // The original finish frame had just key 45. Check that exact schema canonically too.
    #[derive(Cbor)]
    enum OriginalFinish {
        BeaconAcceptFinish {
            #[cbor(key = 45)]
            batch_id: u64,
        },
    }
    decode(bytes, MAX_JOB).or_else(|err| {
        // Map and field headers take 23 bytes, a u64 at most 9.
        if bytes.len() > 32 {
            return Err(err);
        }
        match decode::<OriginalFinish>(bytes, MAX_JOB) {
            Ok(OriginalFinish::BeaconAcceptFinish { batch_id }) => Ok(Job::BeaconAcceptFinish {
                batch_id,
                active_batch_id: None,
                finish_params: None,
            }),
            Err(_) => Err(err),
        }
    })
}

pub fn read_frame(reader: &mut (impl Read + ?Sized)) -> Result<Option<Vec<u8>>, String> {
    let mut len = [0; 4];
    loop {
        match reader.read(&mut len[..1]) {
            Ok(0) => return Ok(None),
            Ok(_) => break,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.to_string()),
        }
    }
    reader
        .read_exact(&mut len[1..])
        .map_err(|e| e.to_string())?;
    let n = u32::from_be_bytes(len) as usize;
    if n == 0 || n > MAX_JOB {
        return Err("invalid worker frame size".into());
    }
    let mut bytes = vec![0; n];
    reader.read_exact(&mut bytes).map_err(|e| e.to_string())?;
    Ok(Some(bytes))
}
pub fn write_frame(
    writer: &mut (impl Write + ?Sized),
    msg: &impl serde::Serialize,
) -> Result<(), String> {
    let mut framed = vec![0u8; 4];
    cbor2::to_canonical_vec_into(msg, &mut framed).map_err(|e| e.to_string())?;
    let payload_len = framed.len() - 4;
    if payload_len > MAX_JOB {
        return Err("oversized worker response".into());
    }
    framed[..4].copy_from_slice(&(payload_len as u32).to_be_bytes());
    writer
        .write_all(&framed)
        .and_then(|_| writer.flush())
        .map_err(|e| e.to_string())
}

struct HeadRequest {
    index: usize,
    address: SocketAddr,
    body: std::sync::Weak<Vec<u8>>,
    until: std::time::Instant,
    reply: std::sync::mpsc::Sender<(usize, HeadReport)>,
}

// A worker processes one authenticated challenge at a time. Keep enough
// readers to make progress even if f endpoints stall. Allow the tail of
// the preceding flight to drain, skipping any expired challenges.
fn head_readers(
    http: &UpstreamKeepAlivePool,
    n: usize,
) -> Result<std::sync::mpsc::SyncSender<HeadRequest>, String> {
    use std::sync::{mpsc, Arc, Mutex};
    let (tx, rx) = mpsc::sync_channel::<HeadRequest>(2 * n);
    let rx = Arc::new(Mutex::new(rx));
    let f = n.saturating_sub(qtn_core::chain_kernel::bft_quorum(n));
    for _ in 0..(f + 4).min(n) {
        let (queue, client) = (rx.clone(), http.clone());
        std::thread::Builder::new()
            .name("threshold-head".into())
            .spawn(move || loop {
                let request = match queue.lock() {
                    Ok(reader) => reader.recv(),
                    Err(_) => return,
                };
                let Ok(req) = request else { return };
                let Some(body) = req.body.upgrade() else {
                    continue;
                };
                let Some(left) = req.until.checked_duration_since(std::time::Instant::now()) else {
                    continue;
                };
                if let Ok(r) = fetch(&client, req.address, "/rpc/threshold/head", &body, left)
                    .and_then(|b| decode::<HeadReport>(&b, 8192))
                {
                    let _ = req.reply.send((req.index, r));
                }
            })
            .map_err(|e| e.to_string())?;
    }
    Ok(tx)
}

fn reuse_signing_head(
    elapsed: Duration,
    at_fetch: Option<(u64, Hash)>,
    current: Option<(u64, Hash)>,
    certified: (u64, Hash),
    fresh: bool,
) -> bool {
    elapsed < Duration::from_millis(600)
        && fresh
        && (current == at_fetch || current == Some(certified))
}

#[test]
fn signing_head_survives_pin_only_within_the_same_fresh_window() {
    let before = (10, [1; 32]);
    let head = (11, [2; 32]);
    let hit = |ms, current, fresh| {
        reuse_signing_head(
            Duration::from_millis(ms),
            Some(before),
            current,
            head,
            fresh,
        )
    };
    assert!(hit(1, Some(before), true));
    assert!(hit(599, Some(head), true));
    assert!(!hit(600, Some(head), true));
    assert!(!hit(20, Some(head), false));
    assert!(!hit(20, Some((11, [3; 32])), true));
    assert!(!hit(20, Some((12, head.1)), true));
    assert!(!hit(20, None, true));
    assert!(reuse_signing_head(Duration::ZERO, None, None, head, true));
}

pub struct WorkerNetwork {
    http: UpstreamKeepAlivePool,
    reports: std::sync::mpsc::SyncSender<HeadRequest>,
    genesis: QtnGenesisTemplate,
    dev_vetkd: Option<StoredKey>,
    scheme: MlDsa65SimplexScheme,
    validators: Vec<(MlDsa65PublicKey, SocketAddr)>,
    peers: BTreeMap<u32, Peer>,
    successor_peers: BTreeMap<u32, Peer>,
    dev: bool,
    beacon_dir: Option<std::path::PathBuf>,
}

fn fetch(
    http: &UpstreamKeepAlivePool,
    addr: SocketAddr,
    path: &str,
    body: &[u8],
    timeout: Duration,
) -> Result<Vec<u8>, String> {
    let (code, _, ty, _, _, bytes) = http.forward_http(
        &addr.to_string(),
        if body.is_empty() { "GET" } else { "POST" },
        path,
        "application/cbor",
        "application/cbor",
        body,
        timeout,
    )?;
    if code != 200 || ty != "application/cbor" {
        return Err(format!("validator proof request failed ({code})"));
    }
    Ok(bytes)
}

// Only an exact tip with > f signed reports and a quorum at or below it
// can pass FreshnessChallenge. Unsupported outliers get no proof-fetch slots.
fn proof_sources(reports: &[(u64, Hash, usize)], failures: &[usize], rotate: usize) -> Vec<usize> {
    let n = failures.len();
    let q = qtn_core::chain_kernel::bft_quorum(n);
    let mut groups = BTreeMap::new();
    for &(h, d, _) in reports {
        *groups.entry((h, d)).or_insert(0usize) += 1;
    }
    let Some((&(h, d), _)) = groups.iter().rev().find(|((h, d), count)| {
        **count > n.saturating_sub(q)
            && reports
                .iter()
                .filter(|(height, digest, _)| height < h || (height == h && digest == d))
                .count()
                >= q
    }) else {
        return vec![];
    };
    let mut ids: Vec<_> = reports
        .iter()
        .filter(|(height, digest, _)| *height == h && *digest == d)
        .map(|r| r.2)
        .collect();
    ids.sort_unstable_by_key(|&i| (failures[i], (i + rotate) % n));
    ids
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
        if self.peers.len() > qtn_core::committee::MAX_COMMITTEE_MEMBERS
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
    fn fresh<E: Context>(
        &self,
        v: &IsolatedSignerVault<E>,
        id: u64,
        action: Hash,
    ) -> Result<(VerifiedHead, Proofs), String> {
        self.fresh_with_history(v, id, action, None)
    }
    fn fresh_with_history<E: Context>(
        &self,
        v: &IsolatedSignerVault<E>,
        id: u64,
        action: Hash,
        history: Option<Id>,
    ) -> Result<(VerifiedHead, Proofs), String> {
        self.fresh_with_masters(v, id, action, history, &[])
    }

    fn fresh_with_masters<E: Context>(
        &self,
        v: &IsolatedSignerVault<E>,
        id: u64,
        action: Hash,
        history: Option<Id>,
        masters: &[Hash],
    ) -> Result<(VerifiedHead, Proofs), String> {
        let checkpoint = v
            .verified_checkpoint()?
            .map(|(h, d, _, _)| (h, d))
            .unwrap_or((0, digest_bytes(&self.genesis.genesis_digest())));
        let mut path = format!("/rpc/threshold/proofs/{}/{id}", v.data.key_slot.tag_byte());
        if let Some(anchor) = history {
            path.push('/');
            path.push_str(&hex::encode(*anchor));
        } else if !masters.is_empty() {
            path.push_str("?masters=");
            path.push_str(
                &masters
                    .iter()
                    .map(hex::encode)
                    .collect::<Vec<_>>()
                    .join(","),
            );
        }
        let quorum = qtn_core::chain_kernel::bft_quorum(self.validators.len());
        let chain = &self.genesis.chain_id;
        // Preserve the durable checkpoint for the entire challenge. The
        // high point of certified replies is an additional rollback guard.
        let mut observed = checkpoint;
        let mut failures = vec![0usize; self.validators.len()];
        let mut last = "proof unavailable".to_owned();
        for turn in 0..4 {
            let challenge = FreshnessChallenge::new(action, Duration::from_secs(8));
            let now = std::time::Instant::now();
            let deadline = now + Duration::from_secs(8);
            let collect_until = now + Duration::from_secs(3);
            let body = std::sync::Arc::new(challenge.body());
            let mut reports = Vec::new();
            let mut sources = Vec::new();
            let found = (|| -> Result<Option<(VerifiedHead, Proofs)>, String> {
                let (tx, rx) = std::sync::mpsc::channel();
                for (idx, (_, addr)) in self.validators.iter().enumerate() {
                    self.reports
                        .try_send(HeadRequest {
                            index: idx,
                            address: *addr,
                            body: std::sync::Arc::downgrade(&body),
                            until: collect_until,
                            reply: tx.clone(),
                        })
                        .map_err(|_| "validator poll queue unavailable")?;
                }
                drop(tx);
                let mut tried = BTreeSet::new();
                let accept = |idx: usize,
                              r: HeadReport,
                              sources: &mut Vec<_>,
                              reports: &mut Vec<HeadReport>| {
                    if r.height >= checkpoint.0
                        && (r.height != checkpoint.0 || *r.digest == checkpoint.1)
                        && challenge.authenticates(chain, &self.validators[idx].0, &r)
                    {
                        sources.push((r.height, *r.digest, idx));
                        reports.push(r);
                    }
                };
                loop {
                    for (i, r) in rx.try_iter() {
                        accept(i, r, &mut sources, &mut reports);
                    }
                    let wave = proof_sources(&sources, &failures, turn + v.data.node_id as usize)
                        .into_iter()
                        .filter(|idx| tried.insert(*idx))
                        .take(4)
                        .collect::<Vec<_>>();
                    if reports.len() < quorum || wave.is_empty() {
                        let Some(left) =
                            collect_until.checked_duration_since(std::time::Instant::now())
                        else {
                            break;
                        };
                        let Ok((i, r)) = rx.recv_timeout(left) else {
                            break;
                        };
                        accept(i, r, &mut sources, &mut reports);
                        continue;
                    }
                    let Some(left) = deadline.checked_duration_since(std::time::Instant::now())
                    else {
                        break;
                    };
                    if left < Duration::from_millis(150) {
                        break;
                    }
                    // Each wave is joined before another starts. Rotate away
                    // from every failed source on subsequent challenges.
                    let until =
                        deadline.min(std::time::Instant::now() + Duration::from_millis(1500));
                    let replies = std::thread::scope(|scope| {
                        let (tx, rx) = std::sync::mpsc::channel();
                        for idx in wave {
                            let (addr, path, send) = (self.validators[idx].1, &path, tx.clone());
                            failures[idx] += 1;
                            let _ = std::thread::Builder::new().spawn_scoped(scope, move || {
                                if let Some(left) =
                                    until.checked_duration_since(std::time::Instant::now())
                                {
                                    let _ = send.send(fetch(&self.http, addr, path, &[], left));
                                }
                            });
                        }
                        drop(tx);
                        rx.into_iter().collect::<Vec<_>>()
                    });
                    for reply in replies {
                        for (i, r) in rx.try_iter() {
                            accept(i, r, &mut sources, &mut reports);
                        }
                        let mut conflict = false;
                        let attempt = (|| {
                            let bundle: ProofBundle = decode(&reply?, MAX_BUNDLE)?;
                            if bundle.suffix.len() > 32 || bundle.height < observed.0 {
                                return Err("invalid finality range".into());
                            }
                            let entry = FinalityPacket::verify(
                                &bundle.packet,
                                &self.scheme,
                                chain,
                                bundle.height,
                                &bundle.suffix,
                            )?;
                            let digest = digest_bytes(&entry.digest);
                            if entry.height == observed.0 && digest != observed.1 {
                                conflict = true;
                                return Err("conflicting certified tip".into());
                            }
                            observed = (entry.height, digest);
                            let head = challenge.verify_candidate(
                                &self.scheme,
                                chain,
                                checkpoint,
                                &reports,
                                &entry,
                                &bundle.suffix,
                                &self.genesis,
                            )?;
                            let proofs = bundle.proofs.into_iter().map(|(k, p)| (*k, p)).collect();
                            head.check_bundle(v.data.key_slot, id, &proofs)?;
                            for master in masters {
                                head.lookup(&proofs, vetkd_master_state_key(master))?;
                            }
                            if let Some(key) = history {
                                if v.data.key_slot == Slot::VetKd {
                                    head.historical_delivery(&proofs, key, v.data.node_id)?;
                                } else {
                                    head.historical_batch(&proofs, key)?;
                                }
                            }
                            Ok((head, proofs))
                        })();
                        match attempt {
                            Ok(pair) => return Ok(Some(pair)),
                            Err(err) if conflict => return Err(err),
                            Err(err) => last = err,
                        }
                    }
                }
                Ok(None)
            })()?;
            if let Some(pair) = found {
                pair.0.still_fresh()?;
                return Ok(pair);
            }
        }
        Err(last)
    }

    /// `P1-3` / `P1-5`: Returns `Ok(true)` when L1's authenticated `GlobalEconomicsState` shows an
    /// active ephemeral `StrongBeacon` round that already has `>= 1` buffered seed (open OR frozen)
    /// encrypted under a batch belonging to `vault_epoch` that includes `node_id` as a share holder.
    /// While true, L1 forbids switching batches mid-round (`BEACON_BATCH_SWITCH_MID_ROUND_FORBIDDEN`),
    /// so outgoing workers defer rotation/erasure across startup, `Sweep`, and `ReconcileRotation`
    /// until L1 settles the round (or clears it via weak-beacon timeout).
    fn beacon_batch_locks_outgoing_epoch(
        slot: Slot,
        vault_epoch: u64,
        node_id: u32,
        g: &qtn_core::state_delta::GlobalEconomicsState,
        batch: Option<&qtn_core::beacon_pke::BeaconPkBatchRecord>,
    ) -> Result<bool, String> {
        if slot != Slot::VetKd {
            return Ok(false);
        }
        let Some((batch_id, round)) = g
            .seeded_beacon_round
            .or_else(|| g.frozen_beacon.map(|(b, r, _)| (b, r)))
        else {
            return Ok(false);
        };
        let batch = batch.ok_or("missing active beacon batch proof")?;
        Ok(batch.manifest.epoch == vault_epoch
            && batch.manifest.batch_id == batch_id
            && batch.manifest.contains_round(round)
            && batch.manifest.member_share_roots.contains_key(&node_id))
    }

    fn outgoing_beacon_round_in_flight(
        head: &VerifiedHead,
        proofs: &Proofs,
        slot: Slot,
        vault_epoch: u64,
        node_id: u32,
        g: &qtn_core::state_delta::GlobalEconomicsState,
    ) -> Result<bool, String> {
        if slot != Slot::VetKd {
            return Ok(false);
        }
        let Some((batch_id, _)) = g
            .seeded_beacon_round
            .or_else(|| g.frozen_beacon.map(|(b, r, _)| (b, r)))
        else {
            return Ok(false);
        };
        let key = qtn_core::state_delta::beacon_batch_state_key(batch_id);
        let DecodedStateEntry::BeaconEntry(
            qtn_core::state_delta::BeaconNamespaceEntry::EphemeralBatch { batch },
        ) = head.lookup(proofs, key)?
        else {
            return Err("missing active beacon batch proof".into());
        };
        Self::beacon_batch_locks_outgoing_epoch(slot, vault_epoch, node_id, g, Some(&batch))
    }

    async fn retire_superseded_with_summary<E: Context>(
        &self,
        v: &mut IsolatedSignerVault<E>,
        pass: &[u8],
    ) -> Result<lifecycle::ScopedLifecycleSummary, String> {
        v.flush_pending_dispute_unlinks().await?;
        v.retry_slot_chunk_cleanup().await?;
        let scoped = self.reconcile_scoped_lifecycle(v, pass).await?;
        if !matches!(scoped.outcome, ReconcileOutcome::Unchanged) || scoped.current_epoch_verified {
            return Ok(scoped);
        }
        if v.data.offline.is_none()
            && v.data.vetkd_mp12_payload.is_none()
            && v.data.kem_dk.is_empty()
            && v.data.share_coeffs.is_empty()
            && v.data.blind_coeffs.is_empty()
            && v.data.pairwise_seeds.is_empty()
        {
            return Ok(scoped);
        }
        let (challenge_scope, persist_scope) = match v.verified_checkpoint()? {
            Some((_, _, _, scope))
                if scope != IsolatedSignerVault::<E>::UNBOUND_VAULT_SCOPE =>
            {
                (scope, scope)
            }
            _ => {
                // A never-used spare has no on-chain `AccountId`-bound checkpoint yet. Bind the
                // retirement challenge locally, and persist `UNBOUND_VAULT_SCOPE` in `U64(0, 2)`
                // so the rollback floor advances without blocking a future `Job::StageRotation`
                // rejoin (which promotes `UNBOUND_VAULT_SCOPE` one-way to a canonical 6-tuple).
                let auth = MlDsa65PrivateKey::from_seed_bytes(*v.data.auth_sk_seed);
                let local_tag = hash(
                    "VaultScope",
                    &(
                        21u8,
                        &self.genesis.chain_id,
                        v.data.key_slot.tag_byte(),
                        v.data.node_id,
                        ByteArray::new(*auth.raw_pk_bytes()),
                    ),
                )?;
                (local_tag, IsolatedSignerVault::<E>::UNBOUND_VAULT_SCOPE)
            }
        };
        if v.data
            .offline
            .as_ref()
            .is_some_and(|local| local.chain != self.genesis.chain_id)
        {
            return Err("foreign chain".into());
        }
        let (head, proofs, mut past) = self.fresh_for_custody(
            v,
            action_digest("RetireEpoch", v.data.node_id, &challenge_scope)?,
        )?;
        let slot = v.data.key_slot;
        let DecodedStateEntry::CommitteeEpoch(state) =
            head.lookup(&proofs, comm_state_key(slot))?
        else {
            return Err("missing committee".into());
        };
        if state.epoch <= v.data.epoch {
            return Ok(lifecycle::ScopedLifecycleSummary {
                outcome: ReconcileOutcome::Unchanged,
                current_epoch_verified: state.epoch == v.data.epoch,
                ready_check: None,
            });
        }
        if v.imported_mode() {
            if let Some(acct) = state.members.get(&v.data.node_id) {
                let DecodedStateEntry::L2Signer(reg) =
                    head.lookup(&proofs, signer_state_key(acct))?
                else {
                    return Err("missing successor L2 registration".into());
                };
                if *reg.auth_pk
                    == *MlDsa65PrivateKey::from_seed_bytes(*v.data.auth_sk_seed).raw_pk_bytes()
                {
                    // Same member awaits the all-master cutover, not an exit.
                    return Ok(lifecycle::ScopedLifecycleSummary {
                        outcome: ReconcileOutcome::Unchanged,
                        current_epoch_verified: false,
                        ready_check: None,
                    });
                }
            }
        }
        let DecodedStateEntry::Global(g) = head.lookup(&proofs, global_state_key())? else {
            return Err("missing global".into());
        };
        let (h, d) = head.checkpoint();
        if !g.threshold_accounting.signed_genesis || g.height != h {
            return Err("invalid retirement proof".into());
        }
        g.threshold_accounting
            .validate(self.genesis.vetkd_mpk.master_key_id()?)?;
        g.threshold_accounting.require_active(Some(&state), slot)?;
        if Self::outgoing_beacon_round_in_flight(
            &head,
            &proofs,
            slot,
            v.data.epoch,
            v.data.node_id,
            &g,
        )? {
            return Ok(lifecycle::ScopedLifecycleSummary {
                outcome: ReconcileOutcome::DeferredForBeacon,
                current_epoch_verified: false,
                ready_check: None,
            });
        }
        head.still_fresh()?;
        let used = if v.imported_mode() {
            0
        } else {
            g.threshold_accounting.master.used
        };
        let preserved = if v.imported_mode() {
            let mut owned = BTreeMap::new();
            // The directory deliberately omits retired keys. Local headers
            // determine which public keys the finality bundle must also prove.
            for id in v.installed_master_ids()? {
                if id == self.genesis.vetkd_mpk.master_key_id()? {
                    continue;
                }
                if let Some(mpk) = past.remove(&id) {
                    owned.insert(id, mpk);
                    continue;
                }
                let DecodedStateEntry::VetKdMaster(rec) =
                    head.lookup(&proofs, vetkd_master_state_key(&id))?
                else {
                    return Err("missing imported master proof".into());
                };
                owned.insert(id, rec.mpk);
            }
            let mut mpks: BTreeMap<_, _> = owned.iter().map(|(&id, mpk)| (id, mpk)).collect();
            mpks.insert(
                self.genesis.vetkd_mpk.master_key_id()?,
                self.genesis.vetkd_mpk.as_ref(),
            );
            v.preserve_dispute_proofs(&mpks).await?
        } else if v.data.key_slot == Slot::VetKd && v.data.vetkd_mp12_payload.is_some() {
            let k0 = self.genesis.vetkd_mpk.master_key_id()?;
            let mpks = BTreeMap::from([(k0, self.genesis.vetkd_mpk.as_ref())]);
            v.preserve_dispute_proofs(&mpks).await?
        } else {
            Vec::new()
        };
        v.checkpoint(h, d, used, persist_scope).await?;
        let erase_res = v
            .erase_superseded_with_dispute_unlinks(pass, &preserved)
            .await;
        v.flush_pending_dispute_unlinks().await?;
        erase_res?;
        Ok(lifecycle::ScopedLifecycleSummary {
            outcome: ReconcileOutcome::Updated,
            current_epoch_verified: false,
            ready_check: None,
        })
    }

    async fn retire_superseded<E: Context>(
        &self,
        v: &mut IsolatedSignerVault<E>,
        pass: &[u8],
    ) -> Result<ReconcileOutcome, String> {
        Ok(self.retire_superseded_with_summary(v, pass).await?.outcome)
    }

    /// Resolve a staged rotation at worker startup or on demand (`P1-5`, `P2-1`, `P2-6`).
    pub async fn reconcile_rotation<E: Context>(
        &self,
        v: &mut IsolatedSignerVault<E>,
        pass: &[u8],
    ) -> Result<ReconcileOutcome, String> {
        Ok(self.reconcile_rotation_with_summary(v, pass).await?.outcome)
    }

    async fn reconcile_rotation_with_summary<E: Context>(
        &self,
        v: &mut IsolatedSignerVault<E>,
        pass: &[u8],
    ) -> Result<lifecycle::ScopedLifecycleSummary, String> {
        let Some(rotation) = v.pending_rotation()? else {
            return self.retire_superseded_with_summary(v, pass).await;
        };
        v.flush_pending_dispute_unlinks().await?;
        v.retry_slot_chunk_cleanup().await?;
        let next = v.staged.as_ref().ok_or("no staged key")?;
        let node = next.node_id;
        let action = action_digest("ResolveEpoch", node, &rotation)?;
        let (head, proofs) = self.fresh(v, 0, action)?;
        let slot = v.data.key_slot;
        let DecodedStateEntry::CommitteeEpoch(state) =
            head.lookup(&proofs, comm_state_key(slot))?
        else {
            return Err("missing committee".into());
        };
        let DecodedStateEntry::Global(g) = head.lookup(&proofs, global_state_key())? else {
            return Err("missing accounting".into());
        };
        let usage = &g.threshold_accounting;
        let local = next.offline.as_ref().ok_or("missing DKG context")?;
        usage.validate(self.genesis.vetkd_mpk.master_key_id()?)?;
        usage.require_active(Some(&state), slot)?;
        let (height, digest) = head.checkpoint();
        if !usage.signed_genesis || local.chain != head.chain_id() || g.height != height {
            return Err("wrong rotation chain".into());
        }
        let active = state.epoch == next.epoch;
        if !active && state.epoch.checked_add(1) != Some(next.epoch) {
            return Err("unrelated rotation state".into());
        }
        let testing = !active && candidate(&state, Some(rotation), height).is_ok();
        let (_, _, _, scope) = v
            .verified_checkpoint()?
            .ok_or("missing rotation checkpoint")?;
        let key_output = Id::new(hash(
            "CommitteeKeys",
            &(
                &state.public_key_bytes,
                &state.share_commitments,
                &state.pairwise_seed_commitments,
            ),
        )?);
        let mut roster = BTreeMap::new();
        if active {
            for (i, account) in &state.members {
                let DecodedStateEntry::L2Signer(reg) =
                    head.lookup(&proofs, signer_state_key(account))?
                else {
                    return Err("missing activated member".into());
                };
                let transport = state.transport_keys.get(i).unwrap_or(&reg.kem_ek);
                roster.insert(
                    *i,
                    Id::new(hash("OfflinePeer", &(i, reg.auth_pk, transport))?),
                );
            }
        }
        let activate = active
            && local.output == key_output
            && local.roster == roster
            && state
                .share_commitments
                .get(&node)
                .is_some_and(|c| next.active_share_commitment().ok() == Some(**c))
            && state.transport_keys.get(&node) == Some(&next.kem_ek);
        if activate
            && Self::outgoing_beacon_round_in_flight(
                &head,
                &proofs,
                slot,
                v.data.epoch,
                v.data.node_id,
                &g,
            )?
        {
            return Ok(lifecycle::ScopedLifecycleSummary {
                outcome: ReconcileOutcome::DeferredForBeacon,
                current_epoch_verified: false,
                ready_check: None,
            });
        }
        head.still_fresh()?;
        v.checkpoint(height, digest, usage.master.used, scope)
            .await?;
        if testing {
            return Ok(lifecycle::ScopedLifecycleSummary {
                outcome: ReconcileOutcome::Unchanged,
                current_epoch_verified: false,
                ready_check: None,
            });
        }
        let preserved =
            if activate && v.data.key_slot == Slot::VetKd && v.data.vetkd_mp12_payload.is_some() {
                let k0 = self.genesis.vetkd_mpk.master_key_id()?;
                let mpks = BTreeMap::from([(k0, self.genesis.vetkd_mpk.as_ref())]);
                v.preserve_dispute_proofs(&mpks).await?
            } else {
                Vec::new()
            };
        v.resolve_rotation_with_dispute_unlinks(activate, pass, &preserved)
            .await?;
        v.flush_pending_dispute_unlinks().await?;
        Ok(lifecycle::ScopedLifecycleSummary {
            outcome: if activate {
                ReconcileOutcome::Updated
            } else {
                ReconcileOutcome::Unchanged
            },
            current_epoch_verified: false,
            ready_check: None,
        })
    }

    /// Local resharing caller supplies only its new private material. Obtain
    /// the replacement public roster independently from the validators.
    #[allow(clippy::too_many_arguments)]
    pub async fn rotate_epoch<E: Context>(
        &self,
        v: &mut IsolatedSignerVault<E>,
        rotation: Id,
        shares: Vec<u64>,
        vetkd_payload: Option<ByteBuf>,
        salt: Hash,
        seeds: BTreeMap<u32, Hash>,
        ek: [u8; fips203::ml_kem_768::EK_LEN],
        dk: Zeroizing<[u8; fips203::ml_kem_768::DK_LEN]>,
        passphrase: &[u8],
    ) -> Result<(), String> {
        let mut shares = Zeroizing::new(shares);
        let mut vetkd_payload = vetkd_payload;
        let mut salt = Zeroizing::new(salt);
        let secrets = Zeroizing::new(seeds.into_iter().collect::<Vec<_>>());
        if v.pending_rotation()?.is_some() {
            let _ = self.reconcile_rotation(v, passphrase).await?;
        }
        let action = action_digest("RotateEpoch", v.data.node_id, &rotation)?;
        let (head, proofs) = self.fresh(v, 0, action)?;
        let verified = head.rotation(&proofs, rotation, &v.data)?;
        let epoch = v.data.epoch.checked_add(1).ok_or("epoch overflow")?;
        let immediate_cutover = verified.pending.is_none();
        if immediate_cutover {
            if let DecodedStateEntry::Global(g) = head.lookup(&proofs, global_state_key())? {
                if Self::outgoing_beacon_round_in_flight(
                    &head,
                    &proofs,
                    v.data.key_slot,
                    v.data.epoch,
                    v.data.node_id,
                    &g,
                )? {
                    return Err("OUTGOING_BEACON_ROUND_IN_FLIGHT".into());
                }
            }
        }
        let preserved = if immediate_cutover
            && v.data.key_slot == Slot::VetKd
            && v.data.vetkd_mp12_payload.is_some()
        {
            let k0 = self.genesis.vetkd_mpk.master_key_id()?;
            let mpks = BTreeMap::from([(k0, self.genesis.vetkd_mpk.as_ref())]);
            v.preserve_dispute_proofs(&mpks).await?
        } else {
            Vec::new()
        };
        let res = v
            .install_rotation_with_dispute_unlinks(
                epoch,
                std::mem::take(&mut *shares),
                vec![],
                vetkd_payload.take(),
                std::mem::take(&mut *salt),
                secrets.iter().copied().collect(),
                ek,
                dk,
                Some(verified),
                passphrase,
                &preserved,
            )
            .await;
        if let Some(mut buf) = vetkd_payload {
            buf.as_mut().zeroize();
        }
        res?;
        if immediate_cutover {
            v.flush_pending_dispute_unlinks().await?;
        }
        Ok(())
    }

    async fn approve<E: Context>(
        &self,
        v: &mut IsolatedSignerVault<E>,
        job: &Job,
    ) -> Result<Reply, String> {
        let node = v.data.node_id;
        let slot = v.data.key_slot;
        let (id, stage, proposed) = match job {
            Job::ApproveTest { grant } if grant.votes.is_empty() && grant.target.slot == slot => {
                (0, "AuthorizeCommitteeSelfTest", grant.digest()?)
            }
            Job::ApproveDerivation { call_id, signers }
                if *call_id > 0
                    && slot == Slot::VetKd
                    && (2..=qtn_core::pq_vetkd::MAX_VETKD_THRESHOLD).contains(&signers.len())
                    && signers.windows(2).all(|w| w[0] < w[1])
                    && signers.contains(&node) =>
            {
                (
                    *call_id,
                    "AuthorizeVetKdAttempt",
                    hash("DerivationSelection", &(call_id, signers))?,
                )
            }
            _ => return Err("invalid approval request".into()),
        };
        let (head, proofs) = self.fresh(v, id, action_digest(stage, node, &proposed)?)?;
        let (height, digest) = head.checkpoint();
        let read = |key| head.lookup(&proofs, key);
        let DecodedStateEntry::Global(g) = read(global_state_key())? else {
            return Err("missing accounting".into());
        };
        let usage = &g.threshold_accounting;
        let master = &self.genesis.vetkd_mpk;
        usage.validate(master.master_key_id()?)?;
        if !usage.signed_genesis || g.height != height {
            return Err("untrusted head".into());
        }
        let DecodedStateEntry::CommitteeEpoch(current) = read(comm_state_key(slot))? else {
            return Err("missing committee".into());
        };
        let chain = &self.genesis.chain_id;
        let call = if id == 0 {
            None
        } else {
            let DecodedStateEntry::PendingSyscall(call) = read(syscall_state_key(id))? else {
                return Err("missing order".into());
            };
            Some(call)
        };
        let registered = call
            .as_ref()
            .map(|c| head.registered_master(&proofs, c, usage))
            .transpose()?
            .flatten();
        let projected = registered.as_ref().map(|r| r.order_accounting(usage));
        let usage = projected.as_ref().unwrap_or(usage);
        let master = registered.as_ref().map_or(master.as_ref(), |r| &r.mpk);
        let current = match (&registered, &call) {
            (Some(r), Some(c)) => r.order_committee_for_call(&current, c)?,
            (Some(r), None) => r.order_committee(&current)?,
            (None, _) => current,
        };
        if let Some(c) = &call {
            c.validate_pending(chain, usage, &self.genesis.ica_transcript.pk_bytes)?;
            head.check_app_release(c, &g, registered.as_ref(), &proofs)?;
        }
        let test = match job {
            Job::ApproveTest { grant } => Some(&grant.target),
            _ => call
                .as_ref()
                .and_then(|c| c.execution())
                .and_then(|e| e.self_test.as_ref()),
        };
        let target = if let Some(t) = test {
            candidate(&current, t.rotation, height)?
        } else {
            usage.require_active(Some(&current), slot)?;
            current.clone()
        };
        let mut regs = BTreeMap::new();
        for account in target.members.values() {
            let DecodedStateEntry::L2Signer(mut reg) = read(signer_state_key(account))? else {
                return Err("missing member".into());
            };
            let DecodedStateEntry::Account(a) = read(acct_state_key(account))? else {
                return Err("missing bond".into());
            };
            reg.active &= a.is_l2_signer && a.signer_bond() >= MIN_L2_SIGNER_BOND_UQTN;
            regs.insert(*account, reg);
        }
        let (key_id, binding, check_next_slot) = match job {
            Job::ApproveTest { grant } => {
                let t = &grant.target;
                if t != &TestTarget::next(chain, usage, &current, &regs, height)? {
                    return Err("wrong self-test grant".into());
                }
                grant.verify_inputs(master)?;
                (t.key_id, proposed, None)
            }
            Job::ApproveDerivation { signers, .. } => {
                let e = call
                    .as_ref()
                    .and_then(|v| v.execution())
                    .ok_or("missing order")?;
                if e.context.key_slot != Slot::VetKd
                    || e.context.call_id != id
                    || e.current().is_some()
                    || height >= e.context.expires_at_height
                    || height >= e.valid_through
                    || e.next_attempt >= 5
                    || usage.master.retired
                    || usage.master.used >= usage.master.limit
                    || usage.vetkd_epoch_remaining_slots(target.epoch) == 0
                    || signers.iter().any(|i| {
                        target
                            .members
                            .get(i)
                            .and_then(|a| regs.get(a))
                            .is_none_or(|m| !m.active)
                    })
                {
                    return Err("derivation not authorized".into());
                }
                let next_slot_id = *usage.vetkd_epoch_used.get(&target.epoch).unwrap_or(&0);
                if let Some(t) = test {
                    t.resolve(chain, usage, &current, &regs, height)?;
                }
                let roster = Roster {
                    state: &target,
                    registrations: &regs,
                };
                let a = e.authorization(&roster, &(signers, roster.pair_root()?))?;
                (e.context.key_id, *a.authorization_id, Some(next_slot_id))
            }
            _ => return Err("unexpected job".into()),
        };
        if v.using_staged && test.and_then(|t| t.rotation) != v.pending_rotation()? {
            return Err("not a candidate self-test".into());
        }
        let mut member = local_member(node, &target, &regs)?;
        if let Some(k) = target.transport_keys.get(&node) {
            member.kem_ek = k.clone();
        }
        let (scope, key) = v.local_identity(chain, key_id, &target, &member)?;
        // These are competing public proposals. Only a finalized
        // authorization can consume a session or release a share.
        head.still_fresh()?;
        if v.imported_mode() {
            if let Some(exp) = target.share_commitments.get(&node) {
                v.accept_staged_master_pool(target.epoch, &key_id, exp)
                    .await?;
            }
        }
        // `V04` & `P2-2`: Verify local perturbation slot availability AFTER promoting any
        // L1-finalized staged replenishment so the first order using a newly replenished slot
        // sees the promoted `HEADER` / `SLOT_INDEX` immediately!
        if let Some(next_slot_id) = check_next_slot {
            let local_rep =
                v.load_cached_vetkd_share(target.epoch, master.for_epoch(&target)?.as_ref())?;
            if !local_rep.has_available_slot(next_slot_id)
                || (v.imported_mode() && !v.has_scoped_slot(target.epoch, next_slot_id, &key_id))
            {
                return Err(format!(
                    "VETKD_PERTURBATION_POOL_EXHAUSTED: local vault missing slot_id={next_slot_id}"
                ));
            }
        }
        v.checkpoint_accounting(height, digest, usage, scope)
            .await?;
        let signature = sign_threshold_vote(node, stage, &binding, key.raw_sk_bytes())?;
        Ok(Reply::Vote {
            node,
            digest: Id::new(binding),
            signature,
        })
    }
    // Close signs only a retirement digest. The worker must be eligible,
    // but it need not authorize the failed order or any other participant.
    async fn close_vote<E: Context>(
        &self,
        v: &mut IsolatedSignerVault<E>,
        live: &mut Session,
        id: u64,
        expected: Id,
    ) -> Result<Reply, String> {
        let node = v.data.node_id;
        let stage = "CloseThresholdAttempt";
        if id == 0 {
            return Err("missing call".into());
        }
        let (head, proofs) = self.fresh(v, id, action_digest(stage, node, &expected)?)?;
        let read = |k| head.lookup(&proofs, k);
        let DecodedStateEntry::Global(g) = read(global_state_key())? else {
            return Err("missing global".into());
        };
        let DecodedStateEntry::PendingSyscall(call) = read(syscall_state_key(id))? else {
            return Err("missing order".into());
        };
        let usage = &g.threshold_accounting;
        let (h, d) = head.checkpoint();
        usage.validate(self.genesis.vetkd_mpk.master_key_id()?)?;
        let registered = head.registered_master(&proofs, &call, usage)?;
        let projected = registered.as_ref().map(|r| r.order_accounting(usage));
        let usage = projected.as_ref().unwrap_or(usage);
        call.validate_pending(
            &self.genesis.chain_id,
            usage,
            &self.genesis.ica_transcript.pk_bytes,
        )?;
        let e = call.execution().ok_or("missing execution")?;
        let attempt = e.current().ok_or("no attempt")?;
        let slot = e.context.key_slot;
        let digest = hash(stage, e)?;
        let bound = if let Some(s) = &e.signing {
            hash("BatchContext", &s.batch)?
        } else {
            hash(
                "VetKdDecision",
                e.derivation.as_ref().ok_or("missing decision")?,
            )?
        };
        if slot != v.data.key_slot
            || call.call_id() != id
            || !usage.signed_genesis
            || g.height != h
            || *expected != bound
            || v.using_staged
                && e.self_test.as_ref().and_then(|t| t.rotation) != v.pending_rotation()?
        {
            return Err("wrong close context".into());
        }
        let DecodedStateEntry::CommitteeEpoch(state) = read(comm_state_key(slot))? else {
            return Err("missing committee".into());
        };
        let state = match &registered {
            Some(r) => r.order_committee_for_call(&state, &call)?,
            None => state,
        };
        let target = if let Some(t) = &e.self_test {
            candidate(&state, t.rotation, h)?
        } else {
            usage.require_active(Some(&state), slot)?;
            state
        };
        if attempt.exec_epoch != target.epoch {
            return Err("wrong close epoch".into());
        }
        let who = target.members.get(&node).ok_or("not a member")?;
        let DecodedStateEntry::L2Signer(mut m) = read(signer_state_key(who))? else {
            return Err("no member".into());
        };
        let DecodedStateEntry::Account(a) = read(acct_state_key(who))? else {
            return Err("no bond".into());
        };
        if !a.is_l2_signer || a.signer_bond() < MIN_L2_SIGNER_BOND_UQTN {
            return Err("insufficient bond".into());
        }
        if let Some(ek) = target.transport_keys.get(&node) {
            m.kem_ek = ek.clone();
        }
        let (scope, key) =
            v.local_identity(&self.genesis.chain_id, e.context.key_id, &target, &m)?;
        head.still_fresh()?;
        v.checkpoint_accounting(h, d, usage, scope).await?;
        if let Some(s) = &e.signing {
            if s.manifest.holders.contains(&node) {
                v.close_bundle(
                    s.batch.bundle_id,
                    *e.context.key_id,
                    *e.context.request_digest,
                )
                .await?;
                live.retire(s.batch.bundle_id);
            }
        }
        head.still_fresh()?;
        Ok(Reply::Vote {
            node,
            digest: Id::new(digest),
            signature: sign_threshold_vote(node, stage, &digest, key.raw_sk_bytes())?,
        })
    }

    async fn run<E: Context>(
        &self,
        v: &mut IsolatedSignerVault<E>,
        live: &mut Session,
        job: Job,
    ) -> Result<Reply, String> {
        let node = v.data.node_id;
        live.reap(v);
        match job {
            Job::PrepareSampleG { signers } => return self.prepare_sample_g(v, live, signers),
            Job::VetKdSampleGStep {
                call_id,
                decision,
                incoming,
            } => {
                let key = (call_id, decision);
                let Some((last, deadline, mpk_digest, st)) = live.vetkd_sample_g.get_mut(&key)
                else {
                    return Err("no active VetKdSampleGBegin session for order".into());
                };
                if v.data.epoch != st.epoch
                    || v.data.key_slot != Slot::VetKd
                    || v.verified_checkpoint()?
                        .is_none_or(|(h, _, _, _)| h > *deadline)
                {
                    live.cancel_vetkd(key);
                    return Err("expired SampleG session".into());
                }
                // `reap` drops idle sessions only; an advancing relay stays live.
                *last = std::time::Instant::now();
                let session_id = st.session_id;
                let slot_id = st.slot_id;
                return match st.step(incoming) {
                    Ok(ObliviousSampleGStepOut::NextRound(msg)) => Ok(Reply::VetKdSampleGRound {
                        node,
                        mpk_digest: *mpk_digest,
                        epoch: v.data.epoch,
                        session_id,
                        slot_id,
                        msg,
                    }),
                    Ok(ObliviousSampleGStepOut::Done {
                        delta_z_packed,
                        delta_z_digest,
                        final_transcript_digest,
                    }) => {
                        live.vetkd_sample_g.remove(&key);
                        if live.vetkd_ready_slots.len() >= 16 {
                            if let Some(oldest) = live.vetkd_ready_slots.keys().next().copied() {
                                live.vetkd_ready_slots.remove(&oldest);
                            }
                        }
                        live.vetkd_ready_slots
                            .insert(key, (delta_z_digest, final_transcript_digest));
                        Ok(Reply::VetKdSampleGDone {
                            node,
                            delta_z_packed: ByteBuf::from(delta_z_packed),
                            delta_z_digest: Id::new(delta_z_digest),
                            final_transcript_digest: Id::new(final_transcript_digest),
                        })
                    }
                    Err(e) => {
                        live.vetkd_sample_g.remove(&key);
                        Err(e)
                    }
                };
            }
            Job::CancelVetKd { call_id, decision } => {
                live.cancel_vetkd((call_id, decision));
                return Ok(Reply::Discarded);
            }
            Job::CloseVetKd { call_id, decision } if v.data.key_slot == Slot::VetKd => {
                let reply = self.close_vote(v, live, call_id, decision).await?;
                live.cancel_vetkd((call_id, decision));
                return Ok(reply);
            }
            Job::Prepare {
                manifest,
                batch,
                participants,
            } => return self.prepare(v, live, &manifest, batch, &participants).await,
            Job::Signing {
                call_id,
                decision,
                evidence,
                step,
            } => {
                return self
                    .signing(v, live, call_id, decision, &evidence, step)
                    .await
            }
            Job::Discard => {
                live.clear_active_sessions();
                return Ok(Reply::Discarded);
            }
            _ => {}
        }
        let (call_id, decision, stage) = match &job {
            Job::Status | Job::Sweep => {
                if matches!(job, Job::Sweep) {
                    v.flush_pending_dispute_unlinks().await?;
                    let previous = v.verified_checkpoint()?.map(|c| c.3);
                    let erased_vault = v.data.offline.is_none()
                        && v.data.vetkd_mp12_payload.is_none()
                        && v.data.kem_dk.is_empty();
                    let bound_previous = previous
                        .filter(|s| *s != IsolatedSignerVault::<E>::UNBOUND_VAULT_SCOPE);
                    // A spare holder may never have signed an order. Its
                    // pinned issuer (or first imported master) identifies the initial sweep challenge.
                    let challenge_binding = if let Some(b) = bound_previous
                        .or_else(|| v.data.offline.as_ref().map(|k| *k.key_id))
                        .or_else(|| v.imported_mode().then(|| v.first_imported_master_id()).flatten())
                    {
                        Some(b)
                    } else if previous.is_some() {
                        let auth = MlDsa65PrivateKey::from_seed_bytes(*v.data.auth_sk_seed);
                        Some(hash(
                            "VaultScope",
                            &(
                                21u8,
                                &self.genesis.chain_id,
                                v.data.key_slot.tag_byte(),
                                node,
                                ByteArray::new(*auth.raw_pk_bytes()),
                            ),
                        )?)
                    } else {
                        None
                    };
                    if let Some(binding) = challenge_binding {
                        // Fixture holders may have no offline transcript. Bind
                        // them to this chain via the verified local identity below.
                        if v.data
                            .offline
                            .as_ref()
                            .is_some_and(|key| key.chain != self.genesis.chain_id)
                        {
                            return Err("wrong chain".into());
                        }
                        let (head, proofs) =
                            self.fresh(v, 0, action_digest("Sweep", node, &binding)?)?;
                        let (height, digest) = head.checkpoint();
                        let DecodedStateEntry::Global(g) =
                            head.lookup(&proofs, global_state_key())?
                        else {
                            return Err("missing accounting".into());
                        };
                        g.threshold_accounting
                            .validate(self.genesis.vetkd_mpk.master_key_id()?)?;
                        if !g.threshold_accounting.signed_genesis || g.height != height {
                            return Err("invalid sweep checkpoint".into());
                        }
                        let scoped_sweep = v.imported_mode();
                        let scope = if erased_vault {
                            // Departed/erased vaults are no longer in `state.members`; advance
                            // their rollback floor & expire retained disputes under their stored
                            // scope (either canonical 6-tuple or `UNBOUND_VAULT_SCOPE`).
                            previous.unwrap_or(IsolatedSignerVault::<E>::UNBOUND_VAULT_SCOPE)
                        } else if scoped_sweep && bound_previous.is_some() {
                            binding
                        } else if scoped_sweep {
                            let DecodedStateEntry::CommitteeEpoch(state) =
                                head.lookup(&proofs, comm_state_key(Slot::VetKd))?
                            else {
                                return Err("missing sweep committee".into());
                            };
                            let who = state.members.get(&node).ok_or("missing sweep member")?;
                            let DecodedStateEntry::L2Signer(mut m) =
                                head.lookup(&proofs, signer_state_key(who))?
                            else {
                                return Err("missing signer".into());
                            };
                            if let Some(ek) = state.transport_keys.get(&node) {
                                m.kem_ek = ek.clone();
                            }
                            let target_state =
                                if Id::new(binding) == g.threshold_accounting.master.master_key_id {
                                    state
                                } else {
                                    let DecodedStateEntry::VetKdMaster(master_rec) =
                                        head.lookup(&proofs, vetkd_master_state_key(&binding))?
                                    else {
                                        return Err("missing authenticated imported master".into());
                                    };
                                    master_rec.order_committee(&state)?
                                };
                            v.local_identity(
                                &self.genesis.chain_id,
                                Id::new(binding),
                                &target_state,
                                &m,
                            )?
                            .0
                        } else if bound_previous.is_none() || v.data.offline.is_none() {
                            let slot = v.data.key_slot;
                            let DecodedStateEntry::CommitteeEpoch(state) =
                                head.lookup(&proofs, comm_state_key(slot))?
                            else {
                                return Err("missing sweep committee".into());
                            };
                            let who = state.members.get(&node).ok_or("missing sweep member")?;
                            let DecodedStateEntry::L2Signer(mut m) =
                                head.lookup(&proofs, signer_state_key(who))?
                            else {
                                return Err("missing signer".into());
                            };
                            if let Some(ek) = state.transport_keys.get(&node) {
                                m.kem_ek = ek.clone();
                            }
                            let key = if slot == Slot::VetKd {
                                g.threshold_accounting.master.master_key_id
                            } else {
                                Id::new(hash("IssuerKey", &state.public_key_bytes)?)
                            };
                            let checked =
                                v.local_identity(&self.genesis.chain_id, key, &state, &m)?.0;
                            if bound_previous.is_some_and(|s| s != checked) {
                                return Err("wrong sweep scope".into());
                            }
                            checked
                        } else {
                            binding
                        };
                        head.still_fresh()?;
                        v.checkpoint_accounting(height, digest, &g.threshold_accounting, scope)
                            .await?;
                        if scoped_sweep {
                            let dir_key = vetkd_directory_state_key();
                            if proofs.contains_key(&dir_key) {
                                if let Some(entry) = head.lookup_optional(&proofs, dir_key)? {
                                    let DecodedStateEntry::VetKdDirectory(dir) = entry else {
                                        return Err("invalid vetKD directory proof".into());
                                    };
                                    for entry in &dir.entries {
                                        if !matches!(
                                            entry.status,
                                            qtn_core::pq_vetkd::lifecycle::MasterLifecycleStatus::Retired { .. }
                                        ) && v.has_imported_master(&entry.master_key_id)?
                                        {
                                            let DecodedStateEntry::VetKdMaster(rec) = head.lookup(
                                                &proofs,
                                                vetkd_master_state_key(&entry.master_key_id),
                                            )?
                                            else {
                                                return Err("missing imported master proof".into());
                                            };
                                            if rec.activated_epoch == v.data.epoch {
                                                if let Some(exp) = rec.anchor_commitments.get(&node)
                                                {
                                                    v.accept_staged_master_pool(
                                                        v.data.epoch,
                                                        &entry.master_key_id,
                                                        exp,
                                                    )
                                                    .await?;
                                                }
                                            }
                                            let slots_used = rec
                                                .epoch_slots_used
                                                .get(&v.data.epoch)
                                                .copied()
                                                .unwrap_or(0);
                                            v.checkpoint_master(
                                                height,
                                                digest,
                                                rec.budget.used,
                                                slots_used,
                                                scope,
                                                entry.master_key_id,
                                            )
                                            .await?;
                                        }
                                    }
                                }
                            }
                        }
                        if let Some(local) = &v.data.offline {
                            let issuer = (v.data.key_slot.tag_byte(), local.key_id, v.data.epoch);
                            if let Some(ranges) = g.threshold_accounting.spent_bundles.get(&issuer)
                            {
                                v.sweep_spent_stock(ranges).await?;
                            }
                        }
                    }
                }
                return Ok(Reply::Status {
                    node,
                    height: v.verified_checkpoint()?.map_or(0, |c| c.0),
                    consumed: v.consumed_vetkd_count() as u64,
                });
            }
            Job::ApproveTest { .. } | Job::ApproveDerivation { .. } => {
                return self.approve(v, &job).await
            }
            Job::VetKdSampleGBegin { call_id, decision }
            | Job::RunVetKdSampleG {
                call_id, decision, ..
            } => (*call_id, *decision, "VetKdSampleGBegin"),
            Job::Derive {
                call_id, decision, ..
            } => (*call_id, *decision, "DeriveAndWitness"),
            Job::ProveDisputedDerivation {
                call_id, decision, ..
            } => (*call_id, *decision, "ProveDisputedDerivation"),
            Job::Witness {
                call_id,
                decision,
                shares,
            } if (2..=qtn_core::pq_vetkd::MAX_VETKD_THRESHOLD).contains(&shares.len()) => {
                (*call_id, *decision, "DeriveAndWitness")
            }
            _ => return Err("invalid job".into()),
        };
        if v.data.key_slot != Slot::VetKd || call_id == 0 {
            return Err("wrong holder or order".into());
        }
        let cached = if matches!(job, Job::Witness { .. }) {
            let checkpoint = v.verified_checkpoint()?;
            live.vetkd_witness
                .take()
                .filter(|(id, digest, auth)| {
                    (*id, *digest) == (call_id, decision)
                        && auth.call().is_ok_and(|c| c.app_derivation(&self.genesis.chain_id).is_ok_and(|a| a.is_none()))
                        && checkpoint
                            .is_some_and(|(h, d, _, _)| h == auth.height && d == auth.head())
                })
                .map(|(_, _, auth)| auth)
        } else {
            None
        };
        let action = action_digest(stage, node, &decision)?;
        let auth = match cached {
            Some(auth) => auth,
            None if matches!(job, Job::Witness { .. }) => {
                let (head, proofs) = self.fresh(v, call_id, action)?;
                head.verify_order(
                    action,
                    call_id,
                    &self.genesis.ica_transcript.pk_bytes,
                    &[],
                    &proofs,
                    *decision,
                    false,
                    None,
                    crate::authorization::VetKdAuthStage::PostWalSettlementWitness,
                )?
            }
            None => self.authorize_vetkd(v, call_id, decision, action)?,
        };
        let base_mpk = auth
            .registered_mpk
            .as_ref()
            .unwrap_or(&self.genesis.vetkd_mpk)
            .clone();
        let master = base_mpk.for_epoch(&auth.state)?;
        match job {
            Job::RunVetKdSampleG { prepared, .. } => {
                if live.vetkd_sample_g.len() >= MAX_CONCURRENT_SAMPLE_G_SESSIONS {
                    return Err("WORKER_VETKD_BUSY".into());
                }
                // Release every background link before reusing the fixed
                // endpoint. Even a finished pool task may contain a live actor.
                live.pool = None;
                let prepared = match (prepared, live.preparation.take()) {
                    (Some(digest), Some(work)) => Some(work.take(digest, v.data.epoch)?),
                    (Some(_), None) => return Err("missing SampleG preparation".into()),
                    (None, _) => None,
                };
                let (mut mesh, session) = self.sample_g_mesh(v, &auth, decision)?;
                let (state, _, _, msg) = v
                    .vetkd_sample_g_begin(&auth, &master, true, prepared)
                    .await?;
                let (delta, binding) = sample_g::run(&mut mesh, session, state, msg)?;
                let action = action_digest("DeriveAndWitness", node, &decision)?;
                let fresh = self.authorize_vetkd(v, call_id, decision, action)?;
                let fresh_master = fresh
                    .registered_mpk
                    .as_ref()
                    .unwrap_or(&self.genesis.vetkd_mpk)
                    .for_epoch(&fresh.state)?;
                let contribution = v
                    .derive_once(&fresh, &fresh_master, &delta, Some(binding))
                    .await?;
                live.vetkd_witness = Some((call_id, decision, fresh));
                Ok(Reply::Share { contribution })
            }
            Job::VetKdSampleGBegin { .. } => {
                // `V10`: Enforce bounded concurrent SampleG session limit BEFORE writing the WAL tombstone!
                let key = (call_id, decision);
                if live.vetkd_sample_g.contains_key(&key) {
                    return Err("VETKD_SAMPLEG_SESSION_ALREADY_ACTIVE".into());
                }
                if live.vetkd_sample_g.len() >= MAX_CONCURRENT_SAMPLE_G_SESSIONS {
                    return Err(
                        "WORKER_VETKD_BUSY: concurrent SampleG session limit reached".into(),
                    );
                }
                let (state, session_id, slot_id, msg) =
                    v.vetkd_sample_g_begin(&auth, &master, false, None).await?;
                let e = auth.call()?.execution().ok_or("missing execution")?;
                let deadline = e
                    .attempt_deadline
                    .min(e.context.expires_at_height)
                    .min(e.valid_through);
                live.vetkd_sample_g.insert(
                    key,
                    (
                        std::time::Instant::now(),
                        deadline,
                        master.mpk_digest,
                        state,
                    ),
                );
                live.vetkd_ready_slots.remove(&key);
                Ok(Reply::VetKdSampleGRound {
                    node,
                    mpk_digest: master.mpk_digest,
                    epoch: v.data.epoch,
                    session_id,
                    slot_id,
                    msg,
                })
            }
            Job::Derive { delta_z_packed, .. } => {
                let ready_binding = live.vetkd_ready_slots.remove(&(call_id, decision));
                let contribution = v
                    .derive_once(&auth, &master, &delta_z_packed, ready_binding)
                    .await?;
                live.vetkd_witness = Some((call_id, decision, auth));
                Ok(Reply::Share { contribution })
            }
            Job::ProveDisputedDerivation { delta_z_packed, .. } => {
                let contribution = v
                    .prove_disputed_derivation(auth, &master, &delta_z_packed)
                    .await?;
                // Proving can outlive the initial head challenge.
                let (head, proofs) = self.fresh(v, call_id, action)?;
                let auth = head.authorize(
                    action,
                    call_id,
                    &self.genesis.ica_transcript.pk_bytes,
                    &[],
                    &proofs,
                    *decision,
                    false,
                )?;
                v.pin(&auth, stage).await?;
                auth.call()?;
                Ok(Reply::Share { contribution })
            }
            Job::Witness { shares, .. } => Ok(Reply::Witness {
                receipt: v.witness_derivation(auth, &master, &shares).await?,
            }),
            _ => Err("invalid stage".into()),
        }
    }

    #[allow(clippy::type_complexity)]
    fn confirm_beacon_committee_and_batch<E: Context>(
        &self,
        v: &IsolatedSignerVault<E>,
        params: &qtn_core::beacon_pke::BeaconBatchParams,
        expected_active: Option<u64>,
        require_exact_active: bool,
    ) -> Result<
        (
            VerifiedHead,
            BTreeMap<u32, ByteBuf>,
            BTreeMap<u32, [u8; qtn_core::ring::PK_BYTES]>,
        ),
        String,
    > {
        params.validate()?;
        let action = action_digest(
            "ConfirmBeaconBatch",
            v.data.node_id,
            &hash(
                "BeaconBatchCeremony",
                &(params.batch_id, params.epoch, &expected_active),
            )?,
        )?;
        let (head, proofs) = self.fresh(v, 0, action)?;
        let DecodedStateEntry::Global(g) = head.lookup(&proofs, global_state_key())? else {
            return Err("missing authenticated beacon head".into());
        };
        if g.height != head.checkpoint().0
            || (require_exact_active && g.active_beacon_batch_id != expected_active)
            || g.active_beacon_batch_id
                .is_some_and(|aid| params.batch_id <= aid)
        {
            return Err("beacon batch is not current at finalized head".into());
        }
        let DecodedStateEntry::CommitteeEpoch(state) =
            head.lookup(&proofs, comm_state_key(Slot::VetKd))?
        else {
            return Err("missing authenticated vetKD committee for beacon batch".into());
        };
        if state.epoch != v.data.epoch
            || params.epoch != state.epoch
            || !params.members.iter().eq(state.members.keys())
            || (params.threshold as usize) != state.threshold.max(2)
        {
            return Err("beacon batch epoch or threshold mismatches finalized committee".into());
        }
        let local_auth_pk =
            *MlDsa65PrivateKey::from_seed_bytes(*v.data.auth_sk_seed).raw_pk_bytes();
        let mut verified_recipients = BTreeMap::new();
        let mut verified_auth_pks = BTreeMap::new();
        for &id in &params.members {
            let who = state
                .members
                .get(&id)
                .ok_or("beacon batch member not in finalized vetKD committee")?;
            let DecodedStateEntry::L2Signer(mut reg) =
                head.lookup(&proofs, signer_state_key(who))?
            else {
                return Err("missing finalized L2Signer proof for beacon batch member".into());
            };
            if let Some(ek) = state.transport_keys.get(&id) {
                reg.kem_ek = ek.clone();
            }
            if !reg.active {
                return Err("inactive L2Signer in beacon batch roster".into());
            }
            if id == v.data.node_id
                && (*reg.auth_pk != local_auth_pk || reg.kem_ek != v.data.kem_ek)
            {
                return Err("local worker identity mismatches finalized committee state".into());
            }
            verified_recipients.insert(id, reg.kem_ek);
            verified_auth_pks.insert(id, *reg.auth_pk);
        }
        head.still_fresh()?;
        Ok((head, verified_recipients, verified_auth_pks))
    }

    async fn dispatch<E: Context>(
        &self,
        v: &mut IsolatedSignerVault<E>,
        live: &mut Session,
        staged: &mut Session,
        pass: &[u8],
        job: Job,
    ) -> Result<Reply, String> {
        let chain_id = self.genesis.chain_id.clone();
        match job {
            Job::ProveRetainedDelivery {
                delivery_anchor,
                share_input,
                delta_z_packed,
            } => {
                if v.data.key_slot != Slot::VetKd {
                    return Err("expected vetKD holder".into());
                }
                let action =
                    action_digest("ProveRetainedDelivery", v.data.node_id, &delivery_anchor)?;
                let (head, proofs) =
                    self.fresh_with_history(v, 0, action, Some(delivery_anchor))?;
                let (d, state, input, output) =
                    head.historical_delivery(&proofs, delivery_anchor, v.data.node_id)?;
                if share_input.digest()? != input {
                    return Err("wrong historical delivery input".into());
                }
                let mpk: qtn_core::pq_vetkd::PqVetKdMasterPublicKey =
                    cbor2::from_slice(&state.public_key_bytes).map_err(|e| e.to_string())?;
                let proof = v
                    .prove_disputed_derivation_post_delivery(
                        &d,
                        &share_input,
                        mpk.for_epoch(&state)?.as_ref(),
                        &state.pair_versions,
                        &delta_z_packed,
                    )
                    .await?;
                if proof.claim()?.output_digest != output {
                    return Err("wrong historical delivery output".into());
                }
                let (head, proofs) =
                    self.fresh_with_history(v, 0, action, Some(delivery_anchor))?;
                head.historical_delivery(&proofs, delivery_anchor, v.data.node_id)?;
                return Ok(Reply::Share {
                    contribution: proof,
                });
            }
            Job::ProveRetainedDeliveryAuto { delivery_anchor } => {
                if v.data.key_slot != Slot::VetKd {
                    return Err("expected vetKD holder".into());
                }
                let action =
                    action_digest("ProveRetainedDelivery", v.data.node_id, &delivery_anchor)?;
                let (head, proofs) =
                    self.fresh_with_history(v, 0, action, Some(delivery_anchor))?;
                let (d, state, input, output) =
                    head.historical_delivery(&proofs, delivery_anchor, v.data.node_id)?;
                let (share_input, delta_z_packed) = v.load_retained_dispute_request(&d).await?;
                if share_input.digest()? != input {
                    return Err("wrong historical delivery input".into());
                }
                let mpk: qtn_core::pq_vetkd::PqVetKdMasterPublicKey =
                    cbor2::from_slice(&state.public_key_bytes).map_err(|e| e.to_string())?;
                let contribution = v
                    .prove_disputed_derivation_post_delivery(
                        &d,
                        &share_input,
                        mpk.for_epoch(&state)?.as_ref(),
                        &state.pair_versions,
                        &delta_z_packed,
                    )
                    .await?;
                if contribution.claim()?.output_digest != output {
                    return Err("wrong historical delivery output".into());
                }
                let (head, proofs) =
                    self.fresh_with_history(v, 0, action, Some(delivery_anchor))?;
                head.historical_delivery(&proofs, delivery_anchor, v.data.node_id)?;
                let tx_payload =
                    qtn_core::chain_kernel::SystemPrimitivePayload::SubmitVetKdDisputeProof {
                        delivery_anchor,
                        share_input,
                        contribution,
                    };
                return Ok(Reply::RetainedDisputePayload {
                    dispute_payload: ByteBuf::from(
                        cbor2::to_canonical_vec(&tx_payload).map_err(|e| e.to_string())?,
                    ),
                });
            }
            Job::BeaconIdentity => {
                let (auth_pk, kem_ek) = crate::signer_beacon::identity(&v.data)?;
                return Ok(Reply::BeaconIdentity {
                    epoch: v.data.epoch,
                    auth_pk,
                    kem_ek,
                });
            }
            Job::BeaconDeal { params, recipients } => {
                self.beacon_member(v)?;
                let (_initial_head, verified_recipients, verified_auth_pks) =
                    self.confirm_beacon_committee_and_batch(v, &params, None, false)?;
                if !recipients.is_empty() && recipients != verified_recipients {
                    return Err("unauthenticated beacon recipient keys".into());
                }
                let (pk_contributions, dealer_proof, dealer_signature, sealed) =
                    crate::signer_beacon::deal(
                        &chain_id,
                        &v.data,
                        &params,
                        &verified_recipients,
                    )?;
                // `P1-2`: Generating `BeaconShortnessAir` STARK chunks across a 64-round batch can
                // exceed the 8-second head challenge window on low-thread workers. Re-authenticate
                // a fresh finalized committee/batch head AFTER proving and verify that neither the
                // epoch/roster nor recipient keys changed before releasing the dealt output.
                let (fresh_head, fresh_recipients, fresh_auth_pks) =
                    self.confirm_beacon_committee_and_batch(v, &params, None, false)?;
                if fresh_recipients != verified_recipients || fresh_auth_pks != verified_auth_pks {
                    return Err("beacon committee changed during dealing".into());
                }
                fresh_head.still_fresh()?;
                return Ok(Reply::BeaconDealt {
                    pk_contributions,
                    sealed,
                    dealer_proof,
                    dealer_signature,
                });
            }
            Job::BeaconAcceptBegin {
                params,
                active_batch_id,
            } => {
                let _dir = self.beacon_member(v)?;
                let (_, _, verified_auth_pks) = self.confirm_beacon_committee_and_batch(
                    v,
                    &params,
                    active_batch_id,
                    true,
                )?;
                live.staged_beacon_accept = Some(StagedBeaconAcceptState::Collecting(
                    crate::signer_beacon::StagedBeaconAccept::begin(
                        &chain_id,
                        v.data.epoch,
                        params,
                        active_batch_id,
                        verified_auth_pks,
                    )?,
                ));
                return Ok(Reply::BeaconAcceptAck {
                    accepted_dealers: 0,
                });
            }
            Job::BeaconAcceptDealer {
                batch_id,
                dealer,
                sealed_share,
                pk_contributions,
                dealer_proof,
                dealer_signature,
            } => {
                let _dir = self.beacon_member(v)?;
                let Some(StagedBeaconAcceptState::Collecting(ref mut staged_accept)) =
                    live.staged_beacon_accept
                else {
                    return Err("no active BeaconAcceptBegin stream".into());
                };
                match staged_accept.accept_dealer(
                    &chain_id,
                    &v.data,
                    batch_id,
                    dealer,
                    &sealed_share,
                    pk_contributions,
                    &dealer_proof,
                    &dealer_signature,
                ) {
                    Ok(accepted_dealers) => {
                        return Ok(Reply::BeaconAcceptAck { accepted_dealers });
                    }
                    Err(e) => {
                        live.staged_beacon_accept = None;
                        return Err(e);
                    }
                }
            }
            Job::BeaconAcceptFinish {
                batch_id,
                finish_params,
                active_batch_id,
            } => {
                let dir = self.beacon_member(v)?;
                return finish_beacon_accept(
                    &mut live.staged_beacon_accept,
                    &chain_id,
                    &v.data,
                    dir,
                    batch_id,
                    finish_params,
                    active_batch_id,
                    |params, active| {
                        let (head, _, keys) =
                            self.confirm_beacon_committee_and_batch(v, params, active, true)?;
                        head.still_fresh()?;
                        Ok(keys)
                    },
                );
            }
            Job::BeaconBind {
                params,
                beacon_manifest,
                acceptance_receipts,
            } => {
                let dir = self.beacon_member(v)?;
                let (head, _, keys) =
                    self.confirm_beacon_committee_and_batch(v, &params, None, false)?;
                let (checks, check_signature) = crate::signer_beacon::bind_member(
                    &chain_id,
                    &v.data,
                    dir,
                    &params,
                    &beacon_manifest,
                    &acceptance_receipts,
                    &keys,
                )?;
                head.still_fresh()?;
                return Ok(Reply::BeaconBound {
                    checks,
                    check_signature,
                });
            }
            Job::BeaconSign {
                params,
                member_images,
                beacon_manifest,
                acceptance_receipts,
            } => {
                let dir = self.beacon_member(v)?;
                let (head, _, keys) =
                    self.confirm_beacon_committee_and_batch(v, &params, None, false)?;
                let signature = crate::signer_beacon::sign(
                    &chain_id,
                    &v.data,
                    dir,
                    &params,
                    &member_images,
                    &beacon_manifest,
                    &acceptance_receipts,
                    &keys,
                )?;
                head.still_fresh()?;
                return Ok(Reply::BeaconSigned {
                    batch_signature: signature,
                });
            }
            Job::BeaconReveal {
                batch_id,
                round,
                frozen_root,
            } => {
                let dir = self.beacon_member(v)?;
                let request = hash("BeaconReveal", &(batch_id, round, frozen_root))?;
                let action = action_digest("BeaconReveal", v.data.node_id, &request)?;
                let (head, proofs) = self.fresh(v, 0, action)?;
                let DecodedStateEntry::Global(g) = head.lookup(&proofs, global_state_key())? else {
                    return Err("missing beacon freeze proof".into());
                };
                g.require_frozen_beacon(head.checkpoint().0, batch_id, round, frozen_root)?;
                let key = qtn_core::state_delta::beacon_batch_state_key(batch_id);
                let DecodedStateEntry::BeaconEntry(
                    qtn_core::state_delta::BeaconNamespaceEntry::EphemeralBatch { batch },
                ) = head.lookup(&proofs, key)?
                else {
                    return Err("missing beacon batch proof".into());
                };
                if batch.manifest.epoch != v.data.epoch
                    || batch.manifest.batch_id != batch_id
                    || !batch.manifest.contains_round(round)
                {
                    return Err("wrong finalized beacon batch".into());
                }
                let root = batch
                    .manifest
                    .member_share_roots
                    .get(&v.data.node_id)
                    .ok_or("holder absent from finalized beacon batch")?;
                head.still_fresh()?;
                let share =
                    crate::signer_beacon::reveal(&chain_id, &v.data, dir, batch_id, round, root)?;
                head.still_fresh()?;
                return Ok(Reply::BeaconRevealed { share });
            }
            Job::Refill {
                capacity,
                finish,
                master_key_id,
            } => {
                if capacity == 0 {
                    live.pool = None;
                    return Ok(Reply::Discarded);
                }
                if live.pool.as_ref().is_some_and(|p| {
                    p.capacity != capacity || p.master_key_id != master_key_id
                }) {
                    return Err("different refill in progress".into());
                }
                if finish {
                    let p = live
                        .pool
                        .take()
                        .filter(|p| p.ready())
                        .ok_or("refill not ready")?;
                    let (payload, is_beacon_system_op) = self.finish_pool_raw(v, pass, p).await?;
                    return Ok(Reply::Refilled {
                        payload: ByteBuf::from(payload),
                        is_beacon_system_op,
                    });
                }
                if live.pool.is_none() {
                    live.preparation = None;
                    live.pool = Some(
                        self.start_pool_for_target(v, pass, master_key_id, capacity, true)
                            .await?,
                    );
                }
                return Ok(Reply::Refilling {
                    pool_ready: live.pool.as_ref().is_some_and(|p| p.ready()),
                });
            }
            Job::WitnessBegin {
                call_id,
                decision,
                total_shares,
                session_digest,
            } => {
                if v.data.key_slot != Slot::VetKd
                    || call_id == 0
                    || !(2..=qtn_core::pq_vetkd::MAX_VETKD_THRESHOLD as u32).contains(&total_shares)
                {
                    return Err("invalid WitnessBegin parameters".into());
                }
                live.staged_witness = Some((
                    call_id,
                    decision,
                    total_shares,
                    session_digest,
                    Vec::with_capacity(total_shares as usize),
                ));
                return Ok(Reply::WitnessAck { accepted: 0 });
            }
            Job::WitnessPart {
                call_id,
                decision,
                index,
                share,
            } => {
                let Some((cid, dec, total, _, ref mut collected)) = live.staged_witness else {
                    return Err("no active WitnessBegin stream".into());
                };
                if cid != call_id
                    || dec != decision
                    || index != collected.len() as u32
                    || index >= total
                {
                    live.staged_witness = None;
                    return Err("out-of-order or mismatched WitnessPart".into());
                }
                collected.push(share);
                return Ok(Reply::WitnessAck {
                    accepted: collected.len() as u32,
                });
            }
            Job::WitnessFinish {
                call_id,
                decision,
                session_digest,
            } => {
                let Some((cid, dec, total, exp_digest, collected)) = live.staged_witness.take()
                else {
                    return Err("no active WitnessBegin stream".into());
                };
                if cid != call_id
                    || dec != decision
                    || exp_digest != session_digest
                    || collected.len() != total as usize
                    || witness_session_digest(call_id, decision, &collected)? != session_digest
                {
                    return Err("WitnessFinish digest or share count mismatch".into());
                }
                return self
                    .run(
                        v,
                        live,
                        Job::Witness {
                            call_id,
                            decision,
                            shares: collected,
                        },
                    )
                    .await;
            }
            Job::StageRotation {
                rotation,
                encrypted,
            } => {
                if v.pending_rotation()?.is_some() {
                    return Err("invalid or pending rotation".into());
                }
                let mut incoming = v.decode_transition(&encrypted, pass)?;
                if incoming.auth_sk_seed != v.data.auth_sk_seed
                    || incoming.key_slot != v.data.key_slot
                    || Some(incoming.epoch) != v.data.epoch.checked_add(1)
                {
                    return Err("foreign rotation envelope".into());
                }
                let ek = incoming
                    .kem_ek
                    .as_slice()
                    .try_into()
                    .map_err(|_| "wrong EK length")?;
                let dk = Zeroizing::new(
                    incoming
                        .kem_dk
                        .as_slice()
                        .try_into()
                        .map_err(|_| "wrong DK length")?,
                );
                let prior_epoch = v.data.epoch;
                let joining = v.data.offline.is_none();
                if joining {
                    let transfer = incoming
                        .offline
                        .take()
                        .ok_or("missing sealed committee transcript")?;
                    if incoming.key_slot != Slot::VetKd {
                        transfer.signing_transcript(incoming.key_slot, incoming.epoch)?;
                    }
                    v.data.offline = Some(transfer);
                }
                let result = self
                    .rotate_epoch(
                        v,
                        rotation,
                        std::mem::take(&mut incoming.share_coeffs),
                        incoming.vetkd_mp12_payload.take(),
                        *incoming.share_salt,
                        incoming
                            .pairwise_seeds
                            .iter()
                            .map(|(&i, s)| (i, **s))
                            .collect(),
                        ek,
                        dk,
                        pass,
                    )
                    .await;
                if v.data.epoch != prior_epoch {
                    live.clear_active_sessions();
                    *staged = Session::default();
                } else if joining {
                    v.data.offline = None;
                }
                result?;
                *staged = Session::default();
                self.run(v, live, Job::Status).await
            }
            Job::Sweep if v.staged.is_none() => {
                self.reconcile_pool(v, pass).await?;
                // `P1-6` & `P2-6`: Clear active sessions whenever `erase_superseded` ACTUALLY
                // committed (even if post-commit `flush_pending_dispute_unlinks` returned an error —
                // the pending unlinks remain durably persisted in `vault_meta` for automatic retry).
                let before_custody = (
                    v.data.epoch,
                    v.data.offline.is_some(),
                    v.data.kem_dk.is_empty(),
                    v.data.vetkd_mp12_payload.is_some(),
                    v.imported_mode().then(|| v.installed_master_ids()),
                );
                let res = self.retire_superseded(v, pass).await;
                let after_custody = (
                    v.data.epoch,
                    v.data.offline.is_some(),
                    v.data.kem_dk.is_empty(),
                    v.data.vetkd_mp12_payload.is_some(),
                    v.imported_mode().then(|| v.installed_master_ids()),
                );
                if before_custody.4.as_ref().is_some_and(Result::is_err)
                    || before_custody != after_custody
                    || matches!(res, Ok(ReconcileOutcome::Updated))
                {
                    live.clear_active_sessions();
                }
                let _ = res?;
                self.run(v, live, Job::Sweep).await
            }
            Job::ReconcileRotation => {
                // `P1-5`, `P2-1`, & `P2-6`: Snapshot live custody BEFORE reconciliation so even if
                // post-commit `flush_pending_dispute_unlinks` fails, `live.clear_active_sessions()`
                // still invalidates stale `SampleG`/pool sessions immediately while pending unlinks
                // remain durably persisted in `vault_meta`.
                let before_custody = (
                    v.data.epoch,
                    v.data.offline.is_some(),
                    v.data.kem_dk.is_empty(),
                    v.data.vetkd_mp12_payload.is_some(),
                    v.imported_mode().then(|| v.installed_master_ids()),
                );
                let res = self.reconcile_rotation_with_summary(v, pass).await;
                let after_custody = (
                    v.data.epoch,
                    v.data.offline.is_some(),
                    v.data.kem_dk.is_empty(),
                    v.data.vetkd_mp12_payload.is_some(),
                    v.imported_mode().then(|| v.installed_master_ids()),
                );
                if before_custody.4.as_ref().is_some_and(Result::is_err)
                    || before_custody != after_custody
                    || matches!(
                        res,
                        Ok(lifecycle::ScopedLifecycleSummary {
                            outcome: ReconcileOutcome::Updated,
                            ..
                        })
                    )
                {
                    live.clear_active_sessions();
                }
                let summary = res?;
                match summary.outcome {
                    ReconcileOutcome::DeferredForBeacon => {
                        return Err("OUTGOING_BEACON_ROUND_IN_FLIGHT".into());
                    }
                    ReconcileOutcome::Updated | ReconcileOutcome::Unchanged => {}
                }
                self.reconcile_pool(v, pass).await?;
                if v.pending_rotation()?.is_none() {
                    *staged = Session::default();
                }
                if v.imported_mode() && !v.data.kem_dk.is_empty() {
                    let missing = match summary.ready_check {
                        Some(precomputed) => precomputed?,
                        None => self.confirm_scoped_ready(v)?,
                    };
                    if let Some(missing_masters) = missing {
                        return Ok(Reply::ScopedMaintenance {
                            node: v.data.node_id,
                            epoch: v.data.epoch,
                            missing_masters,
                        });
                    }
                }
                self.run(v, live, Job::Status).await
            }
            Job::Candidate { rotation, request } => {
                if v.pending_rotation()? != Some(rotation) {
                    return Err("wrong staged rotation".into());
                }
                let job = decode_worker_job(&request)?;
                // Candidate and active epochs share the worker's endpoint.
                if matches!(job, Job::RunVetKdSampleG { .. }) {
                    live.pool = None;
                    live.preparation = None;
                }
                v.swap_staged()?;
                let result = Box::pin(self.run(v, staged, job)).await;
                staged.reap(v);
                v.swap_staged()?;
                result
            }
            other => self.run(v, live, other).await,
        }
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
    regs: &BTreeMap<qtn_core::account_id::AccountId, L2SignerRegistration>,
) -> Result<L2SignerRegistration, String> {
    state
        .members
        .get(&id)
        .and_then(|a| regs.get(a))
        .cloned()
        .ok_or_else(|| "wrong worker identity".into())
}

impl WorkerNetwork {
    // Only operator-pinned endpoints may receive authenticated connections.
    // The ledger and DKG must independently agree on the corresponding keys.
    fn group<E: Context>(
        &self,
        v: &IsolatedSignerVault<E>,
        m: &Manifest,
        batch: u32,
        ids: &[u32],
        auth: Option<&VerifiedOrder>,
    ) -> Result<(Network, Hash), String> {
        let key = v
            .data
            .offline
            .as_ref()
            .ok_or("missing local DKG transcript")?;
        if key.chain != self.genesis.chain_id
            || v.data.key_slot == Slot::VetKd
            || ids.iter().any(|i| !m.holders.contains(i))
            || m.width == 0
        {
            return Err("unavailable signing group".into());
        }
        let mut peers = BTreeMap::new();
        for &id in ids {
            let peer = [&self.peers, &self.successor_peers]
                .into_iter()
                .filter_map(|p| p.get(&id))
                .find(|peer| {
                    hash("OfflinePeer", &(id, &peer.auth, &peer.transport))
                        .ok()
                        .map(Id::new)
                        .as_ref()
                        == key.roster.get(&id)
                })
                .ok_or("MPC endpoint not locally pinned")?;
            let tag = Id::new(hash("OfflinePeer", &(id, &peer.auth, &peer.transport))?);
            if key.roster.get(&id) != Some(&tag)
                || auth.is_some_and(|a| {
                    a.members.get(&id).is_none_or(|reg| {
                        !reg.active || reg.auth_pk != peer.auth || reg.kem_ek != peer.transport
                    })
                })
            {
                return Err("wrong MPC member".into());
            }
            peers.insert(id, peer.clone());
        }
        let plan = Plan {
            chain: key.chain.clone(),
            slot: v.data.key_slot,
            epoch: v.data.epoch,
            number: m.bundle_id,
            key: key.key_id,
            participants: ids.to_vec(),
            roster_root: Network::root(&peers)?,
            width: m.width,
            proving_parallelism: 1,
        };
        let network = Network { plan, peers };
        // Bind the codec before opening the mesh, including speculative
        // first-batch preparation. No fallback to a different wire format.
        let digest = hash(
            "Inventory",
            &(
                qtn_mpc::active::FQ6_WIRE_DOMAIN,
                Id::new(network.validate(&v.data)?),
                m,
                batch,
            ),
        )?;
        Ok((network, digest))
    }

    async fn prepare<E: Context>(
        &self,
        v: &mut IsolatedSignerVault<E>,
        live: &mut Session,
        m: &Manifest,
        batch: u32,
        ids: &[u32],
    ) -> Result<Reply, String> {
        let resumed = if v.is_bundle_consumed(m.bundle_id) {
            let (_, id, previous, expected, evidence) =
                live.rejected.as_ref().ok_or("missing local rejection")?;
            let stage = "PrepareNextBatch";
            let action = action_digest(stage, v.data.node_id, expected)?;
            let (head, proofs) = self.fresh(v, *id, action)?;
            let DecodedStateEntry::PendingSyscall(call) =
                head.lookup(&proofs, syscall_state_key(*id))?
            else {
                return Err("no pending continuation".into());
            };
            let e = call.execution().ok_or("no signing order")?;
            let s = e.signing.as_ref().ok_or("no active batch")?;
            if s.lock.is_some()
                || s.participants != ids
                || s.manifest != *m
                || s.batch.batch_idx != batch
                || e.previous != *previous
            {
                return Err("unconfirmed rejection or changed MPC group".into());
            }
            let auth = head.authorize(
                action,
                *id,
                &self.genesis.ica_transcript.pk_bytes,
                evidence,
                &proofs,
                **expected,
                false,
            )?;
            v.pin(&auth, stage).await?;
            auth.call()?;
            Some(auth)
        } else {
            None
        };
        let (network, digest) = self.group(v, m, batch, ids, resumed.as_ref())?;
        let plan = &network.plan;
        let slots = qtn_zk::threshold::batch_slots(plan.slot.tag_byte(), m.width, batch)?;
        // Allow one four-slot wave or several narrower test batches.
        // The same total bound applies to all precomputed local test inventory.
        if self.dev
            && live
                .prep
                .values()
                .map(|(_, _, width, _)| width)
                .sum::<usize>()
                + slots.len()
                > 4
        {
            return Err("local test workers permit at most four prepared slots".into());
        }
        if live.prep.len() >= qtn_zk::threshold::SLOTS
            || live.prep.keys().any(|k| k.0 != m.bundle_id)
            || live.inbox.is_some()
            || live.winner.is_some()
        {
            return Err("another inventory is live".into());
        }
        v.check_preparation(*plan.key, m, batch)?;
        let io = SealedDelivery::for_network(&network, &v.data)?;
        let mesh = Mesh::connect_online(&network, &v.data, &io, digest)?;
        if let Some(auth) = &resumed {
            auth.call()?;
        }
        v.record_authorized(ConsumedNonceFrame {
            kind: Kind::Prepare,
            key_slot: plan.slot,
            epoch: plan.epoch,
            primary_id: m.bundle_id,
            sub_slot: batch,
            bitmap: 0,
            key_id: *plan.key,
            request_digest: *m.prep_id,
            binding_digest: digest,
        })
        .await?;
        let required = v
            .data
            .offline
            .as_ref()
            .ok_or("missing offline roster")?
            .threshold();
        let f = required.checked_sub(1).ok_or("missing threshold")? / 2;
        let sk = MlDsa65PrivateKey::from_seed_bytes(*v.data.auth_sk_seed);
        let keys = network.peers.iter().map(|(&i, p)| (i, *p.auth)).collect();
        let actor = LocalMpcParticipant::new(
            v.data.node_id,
            f,
            digest,
            keys,
            Zeroizing::new(*sk.raw_sk_bytes()),
            mesh,
        )?;
        let (prep, mesh) = Prepared::make_with_transport(actor, slots.len())?;
        let root = Id::new(prep.root());
        live.prep
            .insert((m.bundle_id, batch), (digest, prep, slots.len(), mesh));
        Ok(Reply::Prepared { digest: root })
    }

    async fn signing<E: Context>(
        &self,
        v: &mut IsolatedSignerVault<E>,
        live: &mut Session,
        id: u64,
        decision: Id,
        evidence: &[Attestation],
        step: SigningStep,
    ) -> Result<Reply, String> {
        let node = v.data.node_id;
        if id == 0 || v.data.key_slot == Slot::VetKd {
            return Err("not a signing holder".into());
        }
        let stage = match &step {
            SigningStep::Allocate { .. } => "BeginSigningAttempt",
            SigningStep::Send { .. } => "SendBatch",
            SigningStep::Receive { .. } => "ReceiveBatch",
            SigningStep::ApproveLock { .. } => "ApproveLock",
            SigningStep::Evaluate => "EnterMpc",
            SigningStep::Release { .. } => "OpenWinner",
            SigningStep::Answer { .. } => "AnswerDelivery",
            SigningStep::Close => return self.close_vote(v, live, id, decision).await,
        };
        let action = action_digest(stage, node, &decision)?;
        if let SigningStep::Answer {
            header,
            delivery,
            complaint,
        } = step
        {
            // decision identifies the immutable Batch history entry, even
            // after rejection, close, order delivery or committee rotation.
            let (head, proofs) = self.fresh_with_history(v, 0, action, Some(decision))?;
            let (signing, state, regs) = head.historical_batch(&proofs, decision)?;
            let order = &signing.batch.attempt.order;
            if order.call_id != id || state.key_slot != v.data.key_slot {
                return Err("wrong historical order".into());
            }
            let DecodedStateEntry::Global(g) = head.lookup(&proofs, global_state_key())? else {
                return Err("missing accounting".into());
            };
            let (h, d) = head.checkpoint();
            if g.height != h || !g.threshold_accounting.signed_genesis {
                return Err("wrong historical head".into());
            }
            g.threshold_accounting
                .validate(self.genesis.vetkd_mpk.master_key_id()?)?;
            let (_, _, _, scope) = v
                .verified_checkpoint()?
                .ok_or("missing signer checkpoint")?;
            v.checkpoint(h, d, g.threshold_accounting.master.used, scope)
                .await?;
            let replay = v.answer_delivery(&signing, &regs, header, delivery, complaint)?;
            head.still_fresh()?;
            let defense = if live
                .deferred
                .as_ref()
                .is_some_and(|(_, p)| p.original() == header)
            {
                let (_, pending) = live.deferred.take().ok_or("missing dispute witness")?;
                let key = MlDsa65PrivateKey::from_seed_bytes(*v.data.auth_sk_seed);
                // A failed optional proof must not suppress a signed replay.
                pending.prove(key.raw_sk_bytes()).ok()
            } else {
                // After restart only the encrypted, recipient-specific Replay
                // seed survives. Never reconstruct a spent nonce to prove it.
                None
            };
            return Ok(Reply::Answer {
                replay,
                defense,
                historical_shares: state.share_commitments,
            });
        }
        let proposal = if let SigningStep::Allocate { manifest } = &step {
            Some(manifest)
        } else {
            None
        };
        let locked = matches!(&step, SigningStep::Evaluate | SigningStep::Release { .. });
        // One RPC, one call, one validator-signed action. A pinned head may
        // be reused only within its original freshness window, never across
        // decisions or epochs. Pinning this same head is an expected advance.
        let mut cache: Option<(
            std::time::Instant,
            Option<(u64, Hash)>,
            VerifiedHead,
            Proofs,
        )> = None;
        let mut authorize = |vault: &IsolatedSignerVault<E>, proposal: Option<&Manifest>| {
            let checkpoint = vault.verified_checkpoint()?.map(|(h, d, _, _)| (h, d));
            if cache.as_ref().is_none_or(|(start, at_fetch, head, _)| {
                !reuse_signing_head(
                    start.elapsed(),
                    *at_fetch,
                    checkpoint,
                    head.checkpoint(),
                    head.still_fresh().is_ok(),
                )
            }) {
                let now = std::time::Instant::now();
                let (head, proofs) = self.fresh(vault, id, action)?;
                cache = Some((now, checkpoint, head, proofs));
            }
            let (_, _, head, proofs) = cache.as_ref().ok_or("missing certified signing head")?;
            head.verify_order(
                action,
                id,
                &self.genesis.ica_transcript.pk_bytes,
                evidence,
                proofs,
                *decision,
                locked,
                proposal,
                crate::authorization::VetKdAuthStage::PreReleaseLiveGuard,
            )
        };
        let auth = authorize(v, proposal)?;
        let e = auth.call()?.execution().ok_or("no signing order")?;
        if e.context.key_slot != v.data.key_slot {
            return Err("wrong holder slot".into());
        }
        let vote = |digest, signature| Reply::Vote {
            node,
            digest: Id::new(digest),
            signature,
        };
        match step {
            SigningStep::Allocate { manifest } => {
                let key = v.pin(&auth, stage).await?;
                v.check_bundle(*e.context.key_id, &manifest)?;
                v.assign_bundle(manifest.bundle_id, &e.context, *decision)
                    .await?;
                auth.call()?;
                Ok(vote(
                    *decision,
                    sign_threshold_vote(node, stage, &decision, key.raw_sk_bytes())?,
                ))
            }
            SigningStep::Send { input } => {
                let s = e.signing.as_ref().ok_or("missing signing authorization")?;
                if s.participants.contains(&node) {
                    let (_, expected) = self.group(
                        v,
                        &s.manifest,
                        s.batch.batch_idx,
                        &s.participants,
                        Some(&auth),
                    )?;
                    if live
                        .prep
                        .get(&(s.batch.bundle_id, s.batch.batch_idx))
                        .is_none_or(|(d, _, _, _)| *d != expected)
                    {
                        return Err("prepare the finalized successor before sending".into());
                    }
                }
                let (header, deliveries, deferred) = v
                    .build_batch(&auth, &input.leaves, &input.paths, &input.entries())
                    .await?;
                let renewed = authorize(v, None)?;
                v.pin(&renewed, stage).await?;
                if renewed
                    .call()?
                    .execution()
                    .and_then(|e| e.signing.as_ref())
                    .is_none_or(|s| s.lock.is_some())
                {
                    return Err("signing batch already locked".into());
                }
                live.deferred = Some((s.batch.bundle_id, deferred));
                Ok(Reply::Outbox { header, deliveries })
            }
            SigningStep::Receive { input, messages } => {
                if live.inbox.as_ref().is_some_and(|(b, _, _)| {
                    e.signing.as_ref().is_none_or(|s| s.batch.bundle_id != *b)
                }) || live.winner.is_some()
                {
                    return Err("worker busy".into());
                }
                let signing = e.signing.as_ref().ok_or("missing signing attempt")?;
                let entries = input.entries();
                // Retain the public FIPS message representative with the inbox.
                // The later evaluation job has no CRL entries to reconstruct it.
                let call = auth.call()?;
                let qtn_core::chain_kernel::QueuedThresholdSyscall::ThresholdX509Sign {
                    tbs_der,
                    ..
                } = call
                else {
                    return Err("wrong signing purpose".into());
                };
                let crl = e
                    .crl
                    .as_ref()
                    .map(|c| c.reconstruct(&entries))
                    .transpose()?;
                let pk = auth
                    .state
                    .public_key_bytes
                    .as_slice()
                    .try_into()
                    .map_err(|_| "invalid issuer")?;
                let mu = ByteArray::new(qtn_core::ring::compute_mu(
                    &qtn_core::ring::compute_tr(pk),
                    crl.as_deref().unwrap_or(tbs_der.as_slice()),
                    call.signing_context(),
                ));
                let context = Box::new(DefenseContext {
                    signing: signing.clone(),
                    mu,
                    shares: auth.state.share_commitments.clone(),
                });
                let result = v
                    .receive_batch(auth, &input.leaves, &input.paths, &messages, &entries)
                    .await?;
                match result {
                    DeliveryResult::Ready(inbox, ready) => {
                        live.inbox = Some((context.signing.batch.bundle_id, inbox, mu));
                        Ok(Reply::Ready { node, ready })
                    }
                    DeliveryResult::Complaint {
                        anchor,
                        sender,
                        header,
                        complaint,
                    } => Ok(Reply::Complaint {
                        anchor,
                        sender,
                        original: header,
                        complaint,
                        context,
                    }),
                }
            }
            SigningStep::ApproveLock { headers, ready } => {
                let s = e.signing.as_ref().ok_or("no signing attempt")?;
                let digest = s.selection_digest(&headers, &ready)?;
                let ids: Vec<_> = ready.keys().copied().collect();
                let (_, material) =
                    self.group(v, &s.manifest, s.batch.batch_idx, &ids, Some(&auth))?;
                if live
                    .prep
                    .get(&(s.batch.bundle_id, s.batch.batch_idx))
                    .is_none_or(|(d, _, _, _)| d != &material)
                {
                    return Err("no preprocessing for selected participants".into());
                }
                let sig = v
                    .approve_lock(
                        auth,
                        &live.inbox.as_ref().ok_or("empty inbox")?.1,
                        &headers,
                        &ready,
                    )
                    .await?;
                Ok(vote(digest, sig))
            }
            SigningStep::Answer { .. } => unreachable!(),
            SigningStep::Evaluate => {
                let s = e.signing.as_ref().ok_or("no signing attempt")?;
                let position = (s.batch.bundle_id, s.batch.batch_idx);
                let (_, material) = self.group(
                    v,
                    &s.manifest,
                    s.batch.batch_idx,
                    &s.participants,
                    Some(&auth),
                )?;
                if live
                    .prep
                    .get(&position)
                    .is_none_or(|(d, _, _, _)| *d != material)
                    || live.inbox.as_ref().is_none_or(|(b, _, _)| *b != position.0)
                {
                    return Err("no matching inventory or inbox".into());
                }
                let tr = v
                    .data
                    .offline
                    .as_ref()
                    .ok_or("missing local key")?
                    .verified_transcript(&auth.state)?;
                let (_, prep, _, mesh) =
                    live.prep.remove(&position).ok_or("missing preprocessing")?;
                let mesh = mesh.into_evaluation(material, *decision)?;
                let current = authorize(v, None)?;
                let (_, inbox, mu) = live.inbox.take().ok_or("empty inbox")?;
                let anchor = inbox.anchor(&current)?;
                let pending = live.deferred.take().filter(|(bundle, p)| {
                    *bundle == position.0
                        && s.lock.as_ref().and_then(|l| l.headers.get(&node)) == Some(&p.original())
                });
                let mut batch = v.enter_mpc(current, inbox, mesh).await?;
                let log = batch.participant.record_broadcasts();
                let checked = match v.evaluate_prepared(batch, &tr, prep, material) {
                    Ok(result) => result,
                    Err(reason) => {
                        let response = if reason == "CARRY_ENVELOPE_VIOLATION_POISONED_SHARE" {
                            let key = MlDsa65PrivateKey::from_seed_bytes(*v.data.auth_sk_seed);
                            // Keep the independently recorded frames even if
                            // the one-shot witness cannot satisfy the relation.
                            pending.and_then(|(_, p)| {
                                let h = p.header.clone();
                                p.prove(key.raw_sk_bytes()).ok().map(|proof| (h, proof))
                            })
                        } else {
                            None
                        };
                        eprintln!("[worker] evaluation aborted: {reason}");
                        return Ok(Reply::MpcFault {
                            anchor,
                            frames: log.take(),
                            response,
                            context: Box::new(DefenseContext {
                                signing: s.clone(),
                                mu,
                                shares: auth.state.share_commitments.clone(),
                            }),
                            peer_error: reason.starts_with("mpc peer ").then_some(reason),
                        });
                    }
                };
                drop(pending);
                drop(log.take());
                let renewed = authorize(v, None)?;
                v.pin(&renewed, stage).await?;
                renewed.call()?;
                let (slot, checks_root, signature) = match checked {
                    CheckedBatch::Rejected { checks_root, vote } => {
                        let lock = s.lock.as_ref().ok_or("missing lock")?;
                        let previous = Id::new(hash("BatchRejected", &(lock, checks_root))?);
                        live.rejected = if s.batch.is_last() {
                            None
                        } else {
                            let expected = Id::new(hash("BatchContext", &s.next_batch(previous)?)?);
                            Some((position.0, id, previous, expected, evidence.to_vec()))
                        };
                        (None, checks_root, vote)
                    }
                    CheckedBatch::Accepted {
                        winner,
                        slot,
                        checks_root,
                        vote,
                    } => {
                        live.winner = Some((position.0, winner));
                        (Some(slot), checks_root, vote)
                    }
                };
                Ok(Reply::Evaluated {
                    node,
                    slot,
                    checks_root,
                    signature,
                })
            }
            SigningStep::Release { votes } => {
                let tr = v
                    .data
                    .offline
                    .as_ref()
                    .ok_or("missing local key")?
                    .verified_transcript(&auth.state)?;
                let bundle = e
                    .signing
                    .as_ref()
                    .ok_or("missing signing attempt")?
                    .batch
                    .bundle_id;
                if live.winner.as_ref().is_none_or(|(id, _)| *id != bundle) {
                    return Err("no winner for bundle".into());
                }
                v.validate_winner(
                    &auth,
                    &live.winner.as_ref().ok_or("missing winner")?.1,
                    &tr,
                    &votes,
                )?;
                let (_, checked) = live.winner.take().ok_or("no checked winner")?;
                let (result, ack) = v.release_checked(auth, checked, &tr, &votes).await?;
                live.retire(bundle);
                Ok(Reply::Released {
                    node,
                    signature: result.signature.to_vec().into(),
                    ack,
                })
            }
            SigningStep::Close => unreachable!(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use qtn_core::pq_vetkd::{AggregatedEncryptedVetKdShare, VetKdAnchorSlotOpeningV3};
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
        let params = qtn_core::beacon_pke::BeaconBatchParams {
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
            proof: ByteBuf::from(vec![node as u8; qtn_core::pq_vetkd::MAX_VETKD_STARK_PROOF_BYTES]),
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
        assert!(wire.len() > 9 * qtn_core::pq_vetkd::MAX_VETKD_STARK_PROOF_BYTES);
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
                    frame.len() < qtn_core::pq_vetkd::MAX_VETKD_STARK_PROOF_BYTES + 512 * 1024,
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
        use qtn_core::beacon_pke::{BeaconPkBatchManifest, BeaconPkBatchRecord};
        use qtn_core::chain_kernel::{EmissionEmaState, GasRateState};
        use qtn_core::state_delta::GlobalEconomicsState;
        use qtn_core::threshold::{Accounting, MasterUsage, MASTER_LIMIT};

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
    }
}
