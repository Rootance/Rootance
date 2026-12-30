//! Commonware `simplex` L1 BFT Consensus Engine wired to `rta_core::Chain`
//! (`RFC-001` §4.1).
//!
//! - Uses [`MlDsa65SimplexScheme`] (attributable independent FIPS 204 `ML-DSA-65` signatures)
//!   under the `N3f1` fault model (`43-of-64` quorum on RTA's 64-validator L1 committee).
//! - Wires [`SimplexAutomaton`] as Commonware's `Automaton`, `CertifiableAutomaton`, `Relay`,
//!   and `Reporter`:
//!   - `propose(context)` executes queued mempool transactions deterministically via
//!     `Chain::execute_simplex_block` on top of the exact parent state named in
//!     `context.parent`.
//!   - `verify(context, payload)` fetches the [`SimplexBlock`] over `CH_BACKFILL` if missing,
//!     re-executes it against the parent snapshot + speculative [`StorageEngine`] `MerkleizedBatch`,
//!     and accepts iff the recomputed `V8` `(state_root, block_mmb_root, ct_mmb_root)` and
//!     `header_hash` match byte-for-byte.
//!   - `report(activity)` persists finalized blocks (with their `MlDsa65Certificate` and incremental
//!     [`StateDelta`]) across the four [`StorageEngine`] pillars (`StateDb`, `BlockArchive`,
//!     `BlockMmb`, `CtMmb`, `HeadMeta`), notifies subscribed L2 `rta-signer`s, and extracts attributable
//!     [`SigningFraudEvidence::L1ConsensusEquivocation`] proofs whenever Simplex detects
//!     `ConflictingNotarize`, `ConflictingFinalize`, or `NullifyFinalize`.
//! - Only the latest finalized blocks stay in memory; older ones are served to peers and RPC
//!   clients from the QMDB archive. A validator more than [`MAX_BACKWARD_WALK_BLOCKS`] behind
//!   catches up with forward `RequestFinalized` batches, each authenticated by the finalization
//!   certificate of its last block and the parent-digest chain back to the local finalized tip.

use crate::mldsa_scheme::{
    activity_to_l1_equivocation, MlDsa65Certificate, MlDsa65PublicKey, MlDsa65SimplexScheme,
};
use crate::storage_engine::{
    AnchoredMmbProof, AnchoredMtcInclusionProof, AnchoredStateProof, StorageEngine,
    StorageCommitSummary,
};
use cbor2::Cbor;
use commonware_actor::Feedback;
use commonware_codec::{Decode, Encode};
use commonware_consensus::{
    simplex::{
        self,
        elector::Config as ElectorConfig,
        types::{Activity, Context as SimplexContext, Proposal, Subject as SimplexSubject},
        ForwardPolicy, Plan, SkipBudget, SkipPolicy,
    },
    types::{Epoch, Round, View, ViewDelta},
    Automaton, CertifiableAutomaton, Relay, Reporter,
};
use commonware_cryptography::{
    certificate::{Roster as _, Verifier as _},
    sha256::Digest as Sha256Digest,
    Hasher as _, Sha256, Signer as _,
};
use commonware_p2p::{Blocker, Receiver as P2pReceiver, Recipients, Sender as P2pSender};
use commonware_parallel::{Sequential, Strategy};
use commonware_runtime::{
    buffer::paged::CacheRef, Clock, Handle, IoBuf, Metrics, Spawner, Storage, Supervisor,
};
use commonware_storage::Context as StorageContext;
use commonware_utils::{
    channel::{fallible::OneshotExt, oneshot},
    NZU64, NZUsize, NonZeroDuration,
};
use fips204::ml_dsa_65;
use futures::StreamExt as _;
use rta_core::{
    account_id::AccountId,
    block::{
        compute_tx_subtree_root, verify_block_body_and_invariants, verify_canonical_sysops_root,
        CanonicalSysOpEntry, CanonicalTxEntry, DetachedWitnessBundle, FinalizedPublicBlock,
        L1LandmarkAuthProof, L1LandmarkRecord, SimplexAncestryProof, SimplexHeader,
        SIMPLEX_HEADER_VERSION,
    },
    chain_kernel::{
        ChainAuthSnapshot, ChainLedgerSnapshot, ExternalBlockCommitments, PasskeyAccountState,
        PreparedSimplexBlock, Chain, SignedPasskeyTx, StateDelta,
    },
    clock::{
        ChainClock, MAX_FUTURE_CLOCK_SKEW_MS, MIN_BLOCK_TIMESTAMP_STEP_MS, MIN_BURST_PACE_MS,
        SLOT_MS, TARGET_SIMPLEX_PACE_MS,
    },
    committee::SigningFraudEvidence,
    dkg::{run_distributed_keygen, PqKeyTranscript},
    fast_plane::FastConsensusPlane,
    p2p_node::NetworkedP2pCluster,
    pq_tkd::{run_pq_tkd_dkg_with_ids, PqTkdMasterPublicKey},
    ring::{os_seeded_rng, PK_BYTES},
    shamir::setup_pairwise_prf_network,
    system_ops::SystemOp,
};
use rand::{RngExt, SeedableRng};
use rand_chacha::ChaCha20Rng;
use rand_core::CryptoRng;
use serde_bytes::{ByteArray, ByteBuf};
use sha3::{Digest as Sha3Digest, Sha3_256};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;
use zeroize::Zeroizing;

/// Maximum serialized bytes accepted/sent for a single `CH_BACKFILL` message (`4 MiB`, aligned
/// with the P2P transport `max_message_size`).
pub const MAX_BACKFILL_MSG_BYTES: usize = 4 * 1024 * 1024;

/// Default number of most recent finalized entries kept in memory (older blocks are served from
/// the QMDB archive). [`MAX_FINALIZED_LOG_BYTES`] can allow fewer.
pub const MAX_FINALIZED_LOG_ENTRIES: usize = 512;

/// Upper bound on pending transactions buffered in the local validator mempool (`RFC-004` §8).
pub const MAX_MEMPOOL_TXS: usize = 16_384;

mod admission;
mod automaton;
mod backfill;
pub use backfill::*;
mod beacon;
mod committer;
pub use committer::*;
mod finalization;
mod gossip;
pub use gossip::CERTIFICATE_FANOUT;
mod landmark;
pub use landmark::*;
mod microbatch;
pub use microbatch::*;
mod orders;
mod pools;
pub use pools::{MAX_FINALIZED_LOG_BYTES, MAX_MEMPOOL_BYTES, MAX_MEMPOOL_BYTES_PER_SENDER};
mod proposal;

mod scheduling;

/// Maximum user transactions considered in a single Simplex block proposal (`RFC-004` §5.2 & `RFC-005` §7.1).
pub const MAX_PROPOSAL_USER_TXS: usize = 2_048;
/// One serialized 36,544-byte KEM, encrypted seed, scope and CBOR framing.
const BEACON_SEED_WIRE_RESERVE_BYTES: usize = 42 * 1024;

/// Maximum `SystemOp::Threshold` commands considered in a single Simplex block proposal.
pub const MAX_PROPOSAL_THRESHOLD_CMDS: usize = 128;

/// Maximum `SystemOp::EnqueueGatewayOrder` items considered in a single Simplex block proposal.
pub const MAX_PROPOSAL_GATEWAY_ORDERS: usize = 64;
/// Ephemeral beacon / multi-master ops waiting in a validator's proposal pool.
pub const MAX_BEACON_OP_POOL: usize = 16;
/// Hard serialized-byte ceiling across all entries retained in `beacon_op_pool` (`2 MiB`).
pub const MAX_BEACON_OP_POOL_BYTES: usize = 2 * 1024 * 1024;
/// Hard serialized-byte ceiling on beacon / multi-master pool ops included in any single block
/// (`1 MiB`), guaranteeing >= ~2.5 MiB wire headroom for user transactions and threshold orders.
pub const MAX_PROPOSAL_BEACON_OP_BYTES: usize = 1024 * 1024;
/// Pool ops never included within this many finalized blocks are dropped (`~1 h` at 2 s).
pub const BEACON_OP_POOL_TTL_BLOCKS: u64 = 1_800;

/// Inclusion order of pool ops (`None` = not a pool op).
pub(crate) fn beacon_op_rank(op: &SystemOp) -> Option<u8> {
    match op {
        SystemOp::SettleEphemeralBeaconRound { .. } => Some(0),
        SystemOp::RegisterBeaconPkBatch { .. } => Some(1),
        SystemOp::CompleteTkdBatchHandover { .. }
        | SystemOp::SubmitTkdDisputeProof { .. } => Some(2),
        SystemOp::RegisterTkdMaster { .. }
        | SystemOp::TransitionTkdMasterStatus { .. }
        | SystemOp::ReplenishTkdMasterPool { .. }
        | SystemOp::PlanTkdMaster { .. }
        | SystemOp::ReplenishLegacyTkdPool { .. } => Some(3),
        _ => None,
    }
}

/// Index by the operation being authorized independently of the quorum subset.
fn beacon_op_key(op: &SystemOp) -> Result<(u8, Vec<u8>), String> {
    let rank = beacon_op_rank(op).ok_or("unsupported beacon system op")?;
    let key = match op {
        SystemOp::SettleEphemeralBeaconRound { round, .. } => round.to_be_bytes().to_vec(),
        SystemOp::RegisterBeaconPkBatch { batch } => batch.manifest.batch_id.to_be_bytes().to_vec(),
        SystemOp::CompleteTkdBatchHandover { target_epoch, .. } => {
            cbor2::to_canonical_vec(&("handover", target_epoch)).map_err(|e| e.to_string())?
        }
        SystemOp::SubmitTkdDisputeProof {
            delivery_anchor,
            contribution,
            ..
        } => cbor2::to_canonical_vec(&("dispute", delivery_anchor, contribution.node))
            .map_err(|e| e.to_string())?,
        SystemOp::RegisterTkdMaster { master_record, .. } => master_record.master_key_id.to_vec(),
        SystemOp::TransitionTkdMasterStatus {
            target_master_key_id,
            new_status,
            height,
            ..
        } => cbor2::to_canonical_vec(&("status", target_master_key_id, new_status, height))
            .map_err(|e| e.to_string())?,
        SystemOp::ReplenishTkdMasterPool {
            target_master_key_id,
            target_epoch,
            new_pool_slots,
            ..
        } => {
            cbor2::to_canonical_vec(&("refill", target_master_key_id, target_epoch, new_pool_slots))
                .map_err(|e| e.to_string())?
        }
        SystemOp::PlanTkdMaster {
            purpose,
            target_generation,
            ..
        } => cbor2::to_canonical_vec(&("plan", purpose, target_generation))
            .map_err(|e| e.to_string())?,
        SystemOp::ReplenishLegacyTkdPool {
            target_epoch,
            new_pool_slots,
            ..
        } => cbor2::to_canonical_vec(&("refill_k0", target_epoch, new_pool_slots))
            .map_err(|e| e.to_string())?,
        _ => return Err("unsupported beacon system op".into()),
    };
    Ok((rank, key))
}

/// The pool is rank-sorted. Compute a non-destructive eviction plan before verification
/// and recompute it under the final lock so rejected operations cannot displace valid ones.
fn beacon_pool_keep(
    pool: &[(u64, Arc<SystemOp>)],
    rank: u8,
    bytes: usize,
) -> Result<usize, String> {
    let mut total = bytes;
    for (idx, (_, op)) in pool.iter().enumerate() {
        let len = cbor2::serialized_size(op.as_ref()).map_err(|e| e.to_string())? as usize;
        total = total.saturating_add(len);
        if idx + 1 >= MAX_BEACON_OP_POOL || total > MAX_BEACON_OP_POOL_BYTES {
            if beacon_op_rank(op).is_none_or(|existing| existing <= rank) {
                return Err("beacon op pool full".into());
            }
            return Ok(idx);
        }
    }
    Ok(pool.len())
}

/// Settlements of past rounds, registrations superseded by the active batch/epoch, and
/// already-applied multi-master ops can never validly execute.
fn beacon_op_stale(chain: &Chain, op: &SystemOp) -> bool {
    chain.is_beacon_pool_op_stale(op)
}

/// Errors from `prepare_simplex_block_filtered_with_randao` that are purely timing/boundary
/// related (`RegisterBeaconPkBatch` waiting for an empty round boundary or settlement waiting
/// for freeze), so the pool op should be retained for a later block rather than evicted.
fn transient_beacon_op_error(err: &str) -> bool {
    err.starts_with("BEACON_BATCH_SWITCH_MID_ROUND_FORBIDDEN")
        || matches!(
            err,
            "BEACON_BATCH_SWITCH_TOO_EARLY"
                | "LEGACY_BEACON_PENDING"
                | "TKD_PREVIOUS_HANDOVER_INCOMPLETE"
                | "DEFER_TKD_DISPUTE_CONFLICT"
        )
        || err.starts_with("BEACON_ROUND_WINDOW_NOT_MATURED")
        || err.starts_with("BEACON_SEED_IN_DELIVERY_BLOCK_FORBIDDEN")
        || err.starts_with("SYSTEM_OP_FUTURE_HEIGHT")
}

/// Maximum queued threshold commands in `ConsensusState::threshold_pool`.
const MAX_THRESHOLD_POOL_CMDS: usize = 256;

/// Maximum queued gateway orders in `ConsensusState::order_pool`.
const MAX_GATEWAY_ORDER_POOL: usize = 256;

/// Wire framing reserve inside `MAX_BACKFILL_MSG_BYTES` (`4 MiB`).
const PROPOSAL_WIRE_RESERVE_BYTES: usize = 384 * 1024;

/// Largest gap above the finalized tip that is closed by walking parent digests backward over
/// `CH_BACKFILL`; a validator further behind catches up with forward `RequestFinalized` batches
/// instead, so it never buffers the whole gap.
pub const MAX_BACKWARD_WALK_BLOCKS: u64 = 32;

/// Soft block-count limit of one `FinalizedBatch`.
pub const MAX_SYNC_BATCH_BLOCKS: usize = 64;

/// Hard block-count limit accepted on an incoming `FinalizedBatch` (bounds per-message CPU work
/// while leaving ample headroom for consecutive uncertified ancestor chains).
pub const MAX_SYNC_BATCH_ACCEPT_BLOCKS: usize = 256;

/// Soft encoded-size limit of one `FinalizedBatch`.
pub const MAX_SYNC_BATCH_BYTES: usize = 1024 * 1024;

/// Hard encoded-size limit of one `FinalizedBatch` (leaving room for a 43-of-64 `ML-DSA-65`
/// certificate and CBOR framing inside the 4 MiB P2P message limit).
const MAX_SYNC_BATCH_HARD_BYTES: usize = 3 * 1024 * 1024;

/// Absolute wire budget used ONLY when no self-certified cut has been reached yet, so a single
/// >3 MiB block or pair of large uncertified ancestors cannot permanently stall sync.
const MAX_SYNC_BATCH_FIRST_CUT_BYTES: usize = MAX_BACKFILL_MSG_BYTES - 256 * 1024;

/// An unanswered `RequestFinalized` is re-sent after this many further catch-up triggers.
const SYNC_RETRY_AFTER: u32 = 32;

/// Finalizations kept while their blocks are still backfilling (a newer finalization also
/// commits every older one, so the oldest are dropped first).
const MAX_DEFERRED_FINALIZATIONS: usize = 64;

/// Maximum concurrent archive read replies dispatched by `spawn_backfill_actor` so read floods
/// cannot starve `AnnounceBlock` / `FinalizedBatch` ingestion or `QMDB` commits.
const MAX_CONCURRENT_ARCHIVE_REPLIES: usize = 8;

/// Maximum queued read requests retained in `spawn_qmdb_committer` behind prioritized commits.
const MAX_QUEUED_ARCHIVE_READS: usize = 128;

/// Maximum user transactions per `CH_MEMPOOL_BATCH` [`MicroBatch`] (`RFC-004` §6.1).
pub const MAX_MICRO_BATCH_TXS: usize = 64;

/// Maximum system operations per [`MicroBatch`] (`RFC-004` §6.1).
pub const MAX_MICRO_BATCH_SYSOPS: usize = 32;

/// Soft wire-size cap of one [`MicroBatch`] (`256 KiB`, `RFC-004` §6.1).
pub const MAX_MICRO_BATCH_BYTES: usize = 256 * 1024;

/// Total memory ceiling of [`VerifiedBatchStore`] (`64 MiB`, `RFC-004` §8): enough for the
/// transactions of a full mempool ([`MAX_MEMPOOL_TXS`]) with their post-quantum signatures.
pub const MAX_VERIFIED_BATCH_STORE_BYTES: usize = 64 * 1024 * 1024;

/// Least room that [`VerifiedBatchStore`] gives each validator: one full block.
pub const MIN_BATCH_STORE_BYTES_PER_VALIDATOR: usize = 4 * 1024 * 1024;

/// Hard upper bound on [`MicroBatchSliceRef`] references per [`CompactProposal`]: one for each
/// transaction, so that a block never has too many (`< 64 KiB`, and `~54 B` per batch usually).
pub const MAX_COMPACT_PROPOSAL_BATCH_SLICES: usize = MAX_PROPOSAL_USER_TXS;

/// Hard upper bound on unbatched inline tail transactions in a [`CompactProposal`] (`<= 16` txs).
pub const MAX_COMPACT_PROPOSAL_INLINE_TXS: usize = 16;

/// Hard upper bound on unbatched inline CBOR payload in a [`CompactProposal`] (`<= 64 KiB`).
pub const MAX_COMPACT_PROPOSAL_INLINE_BYTES: usize = 64 * 1024;

/// Primary validator micro-batch flush cadence (`50 ms`, `RFC-004` §6.1).
pub const MICRO_BATCH_PRIMARY_WINDOW_MS: u64 = 50;

/// Backup validator silent deduplication observation window (`250 ms`, `RFC-004` §6.1).
pub const MICRO_BATCH_BACKUP_DEDUP_WINDOW_MS: u64 = 250;

/// How long the batches of a [`CompactProposal`] may still arrive by themselves before we ask.
pub const COMPACT_PROPOSAL_FETCH_GRACE_MS: u64 = 50;

/// Retry interval for non-blocking missing `MicroBatch` pulls (`150 ms`, `RFC-004` §6.2).
pub const COMPACT_PROPOSAL_FETCH_RETRY_MS: u64 = 150;

/// Most missing batches pulled for one [`CompactProposal`]. With more, fetch the whole block.
pub const MAX_PULLED_BATCHES: usize = 64;

/// Global upper bound on concurrent [`CompactProposal`] assemblies awaiting missing micro-batches.
pub const MAX_PENDING_BATCH_ASSEMBLIES: usize = 16;

/// Deterministic sender-hashed `(primary, backup)` validator index assignment (`RFC-004` §6.1):
/// `primary = u64::from_le_bytes(sender[0..8]) % N`, `backup = (primary + 1) % N`.
#[inline]
pub fn primary_backup_validators_for_sender(
    sender: &AccountId,
    n_validators: usize,
) -> (usize, usize) {
    let n = n_validators.max(1);
    let prefix = u64::from_le_bytes(
        sender.as_bytes()[0..8]
            .try_into()
            .expect("AccountId is 16 bytes"),
    );
    let primary = (prefix % (n as u64)) as usize;
    let backup = (primary + 1) % n;
    (primary, backup)
}

/// Shared genesis parameters needed by every validator to boot an identical headless
/// [`Chain`] state machine with zero local TCP sockets.
#[derive(Clone)]
pub struct GenesisTemplate {
    pub(crate) trust: Option<Arc<crate::genesis::Trust>>,
    pub chain_id: String,
    pub genesis_unix_ms: u64,
    pub ica_transcript: Arc<PqKeyTranscript>,
    pub tkd_mpk: Arc<PqTkdMasterPublicKey>,
    pub genesis_snapshot: ChainLedgerSnapshot,
    pub validator_accounts: BTreeMap<MlDsa65PublicKey, AccountId>,
}

impl GenesisTemplate {
    /// Builds a deterministic genesis template from `seed` (used by tests, simulations, and
    /// reproducible multi-host devnet launches).
    pub fn deterministic(
        chain_id: impl Into<String>,
        seed: u64,
        genesis_unix_ms: u64,
        validator_accounts: BTreeMap<MlDsa65PublicKey, AccountId>,
    ) -> Self {
        let mut rng = ChaCha20Rng::seed_from_u64(seed);
        let (ica_transcript, _) = run_distributed_keygen("rta-simplex-ica", 2, 3, &mut rng);
        let ica_transcript = Arc::new(ica_transcript);
        let prf = setup_pairwise_prf_network(3, &mut rng);
        let (tkd_mpk, _) = run_pq_tkd_dkg_with_ids(1, 2, &[1, 2, 3], 1, &prf, &mut rng)
            .expect("valid deterministic genesis PQ-TKD DKG parameters");
        let tkd_mpk = Arc::new(tkd_mpk);
        let chain_id = chain_id.into();
        let chain = Self::build_empty_chain(
            &chain_id,
            genesis_unix_ms,
            Arc::clone(&ica_transcript),
            Arc::clone(&tkd_mpk),
        );
        let genesis_snapshot = chain.export_ledger_snapshot();
        Self {
            trust: None,
            chain_id,
            genesis_unix_ms,
            ica_transcript,
            tkd_mpk,
            genesis_snapshot,
            validator_accounts,
        }
    }

    /// Replaces `self.genesis_snapshot` from a configured genesis [`Chain`], clearing
    /// `pending_system_ops` so genesis state setup is baked into height 0 rather than re-emitted
    /// inside block #1.
    pub fn set_genesis_state_from_chain(&mut self, chain: &mut Chain) {
        chain.clear_genesis_system_ops();
        self.genesis_snapshot = chain.export_ledger_snapshot();
    }

    /// Instantiates a fresh headless [`Chain`] restored to `snapshot` (zero OS TCP
    /// sockets or background threads), heap-allocated to keep thread stack usage small.
    pub fn instantiate_chain(
        &self,
        snapshot: &ChainLedgerSnapshot,
    ) -> Result<Box<Chain>, String> {
        let mut chain = Self::build_empty_chain(
            &self.chain_id,
            self.genesis_unix_ms,
            Arc::clone(&self.ica_transcript),
            Arc::clone(&self.tkd_mpk),
        );
        if let Some(trust) = &self.trust {
            if snapshot.chain_id != self.chain_id || !snapshot.threshold_accounting.signed_genesis {
                return Err("foreign snapshot".into());
            }
            chain.dacme_attestor_pks = trust.attestors.clone();
            chain.ica_dn = trust.anchor.ica_dn();
            chain.ica_ski = *trust.anchor.ica_ski;
            chain.root_cert_der = trust.anchor.root_cert_der.to_vec();
            chain.ica_cert_der = trust.anchor.ica_cert_der.to_vec();
        }
        chain.restore_ledger_snapshot(snapshot.clone())?;
        if self.trust.is_some() {
            let expected: BTreeSet<AccountId> = self.validator_accounts.values().copied().collect();
            if chain.beacon_l1_validators != expected {
                return Err("signed genesis L1 validator roster mismatch".into());
            }
        } else if !self.validator_accounts.is_empty() && chain.beacon_l1_validators.is_empty() {
            chain.set_beacon_l1_validators(self.validator_accounts.values().copied());
        }
        Ok(chain)
    }

    fn build_empty_chain(
        chain_id: &str,
        genesis_unix_ms: u64,
        ica_transcript: Arc<PqKeyTranscript>,
        tkd_mpk: Arc<PqTkdMasterPublicKey>,
    ) -> Box<Chain> {
        let mut rng = ChaCha20Rng::seed_from_u64(0x97A0_C0DE);
        let fast = FastConsensusPlane::bootstrap(2, 3, &mut rng);
        let empty_cluster = Arc::new(NetworkedP2pCluster::new(
            BTreeMap::new(),
            BTreeMap::new(),
            [0u8; ml_dsa_65::SK_LEN],
        ));
        let mut chain = Box::new(Chain::new(
            rta_core::mtc_plants::CertRegistryLedger::new(),
            fast,
            empty_cluster,
            (*ica_transcript).clone(),
            rta_core::pki_chain::PkiBlockchain::genesis_dns().1,
            [0x51; 20],
            Vec::new(),
            Vec::new(),
            (*tkd_mpk).clone(),
            VecDeque::new(),
        ));
        chain.chain_id = chain_id.to_string();
        chain.clock = ChainClock::Manual;
        chain.genesis_unix_ms = genesis_unix_ms;
        chain.last_block_timestamp_ms = genesis_unix_ms;
        chain.beacon_window_blocks = rta_core::chain_kernel::DEFAULT_STRONG_BEACON_WINDOW_BLOCKS;
        chain.beacon_window_slots = if genesis_unix_ms > 0 {
            rta_core::chain_kernel::DEFAULT_STRONG_BEACON_WINDOW_SLOTS
        } else {
            0
        };
        chain
    }

    /// Canonical Simplex genesis digest at view `0` anchoring `Floor::Genesis`.
    pub fn genesis_digest(&self) -> Sha256Digest {
        if let Some(t) = &self.trust {
            return Sha256Digest::from(t.digest);
        }
        Sha256::hash(&[
            b"RTA-SIMPLEX-GENESIS-V1|",
            self.chain_id.as_bytes(),
            self.genesis_snapshot.last_block_header_hash.as_ref(),
        ])
    }
}

/// Canonical CBOR block proposal ordered by Commonware `simplex` and replicated over `CH_BACKFILL`
/// (`RFC-004` §3.2–§3.3: `SimplexHeader` voting + surgical detached PQ witnesses).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct SimplexBlock {
    #[cbor(key = 1)]
    pub epoch: u64,
    #[cbor(key = 2)]
    pub view: u64,
    #[cbor(key = 3)]
    pub parent_view: u64,
    #[cbor(key = 4)]
    pub parent_digest: ByteArray<32>,
    #[cbor(key = 5)]
    pub proposer_pk: ByteArray<PK_BYTES>,
    #[cbor(key = 6)]
    pub proposer_account: AccountId,
    #[cbor(key = 7)]
    pub height: u64,
    #[cbor(key = 8)]
    pub timestamp_unix_ms: u64,
    #[cbor(key = 9)]
    pub block_entropy: ByteArray<32>,
    #[cbor(key = 10)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub system_ops: Vec<SystemOp>,
    #[cbor(key = 11)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub txs: Vec<SignedPasskeyTx>,
    #[cbor(key = 12)]
    pub expected_block_state_root: ByteArray<32>,
    #[cbor(key = 13)]
    pub expected_header_hash: ByteArray<32>,
    #[cbor(key = 14)]
    #[serde(default)]
    pub randao_reveal: ByteArray<32>,
    #[cbor(key = 15)]
    #[serde(default)]
    pub next_randao_commit: ByteArray<32>,
    /// Authoritative `latest_strong_beacon` active after executing this block (`B02`, `B10`, `R2-TB-04`).
    #[cbor(key = 16)]
    #[serde(default)]
    pub latest_strong_beacon: ByteArray<32>,
    /// Authoritative `latest_strong_beacon_round` active after executing this block (`B02`, `B10`).
    #[cbor(key = 17)]
    #[serde(default)]
    pub latest_strong_beacon_round: u64,
    /// Present only on blocks that resolve a `StrongBeacon` round (`B03`, `B10` offline proof).
    #[cbor(key = 18)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settled_strong_beacon: Option<rta_core::state_delta::StrongBeaconRecord>,
    /// Authoritative `chain_id` committed inside the finalized Simplex block digest (`R2-TB-04`).
    #[cbor(key = 19)]
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub chain_id: String,
    /// Fixed-size (`~460 B`) `SimplexHeader` directly signed by Simplex `Notarize` / `Finalize` votes (`RFC-004` §3.2).
    #[cbor(key = 20)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub header: Option<SimplexHeader>,
    #[cbor(key = 21)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub canonical_sys_ops: Vec<CanonicalSysOpEntry>,
    #[cbor(key = 22)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub canonical_txs: Vec<CanonicalTxEntry>,
    #[cbor(key = 23)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detached_witnesses: Option<DetachedWitnessBundle>,
}

impl SimplexBlock {
    /// Returns the committed `~460 B` [`SimplexHeader`] (synthesizing one deterministically if
    /// constructed from a legacy struct-literal unit test without `header`).
    pub fn effective_simplex_header(&self) -> SimplexHeader {
        if let Some(ref h) = self.header {
            return h.clone();
        }
        let tx_ids: Vec<_> = self
            .txs
            .iter()
            .map(SignedPasskeyTx::signing_digest)
            .collect();
        let sys_root = if !self.canonical_sys_ops.is_empty() {
            rta_core::system_ops::compute_canonical_system_ops_root(&self.canonical_sys_ops)
        } else {
            rta_core::system_ops::compute_system_ops_root(&self.system_ops)
        };
        let wit_root = match &self.detached_witnesses {
            Some(w) => w.subtree_root(),
            None => {
                let mut sysop_witnesses = Vec::with_capacity(self.system_ops.len());
                for op in &self.system_ops {
                    sysop_witnesses.push(op.split_witness().1);
                }
                let mut tx_witnesses = Vec::with_capacity(self.txs.len());
                for tx in &self.txs {
                    tx_witnesses.push(tx.split_witness().1);
                }
                DetachedWitnessBundle {
                    sysop_witnesses,
                    tx_witnesses,
                    stateless_state_witness: None,
                }
                .subtree_root()
            }
        };
        SimplexHeader {
            version: SIMPLEX_HEADER_VERSION,
            chain_id: self.chain_id.clone(),
            epoch: self.epoch,
            view: self.view,
            parent_view: self.parent_view,
            parent_digest: self.parent_digest,
            proposer_validator_idx: 0,
            proposer_account: self.proposer_account,
            height: self.height,
            timestamp_unix_ms: self.timestamp_unix_ms,
            block_state_root: self.expected_block_state_root,
            header_hash: self.expected_header_hash,
            state_root: ByteArray::new([0u8; 32]),
            parent_header_log_root: ByteArray::new([0u8; 32]),
            ct_mmb_root: ByteArray::new([0u8; 32]),
            tx_subtree_root: ByteArray::new(compute_tx_subtree_root(&tx_ids)),
            system_ops_subtree_root: ByteArray::new(sys_root),
            receipts_subtree_root: ByteArray::new(rta_core::mtc_plants::EMPTY_TREE_SHA256),
            witness_subtree_root: ByteArray::new(wit_root),
            tx_count: self.tx_count() as u32,
            system_op_count: self.system_op_count() as u32,
            block_entropy: self.block_entropy,
            randao_reveal: self.randao_reveal,
            next_randao_commit: self.next_randao_commit,
            latest_strong_beacon: self.latest_strong_beacon,
            latest_strong_beacon_round: self.latest_strong_beacon_round,
            settled_strong_beacon: self.settled_strong_beacon.clone(),
        }
    }

    /// Deterministic SHA-256 commitment used as the Commonware `simplex` voting payload digest:
    /// signs `SimplexHeader::simplex_digest()` (`"RTA-SIMPLEX-HEADER|" || cbor`, `RFC-004` §3.2).
    pub fn digest(&self) -> Sha256Digest {
        Sha256Digest::from(self.effective_simplex_header().simplex_digest())
    }

    #[inline]
    pub fn tx_count(&self) -> usize {
        if self.header.is_some() || !self.canonical_txs.is_empty() {
            self.canonical_txs.len()
        } else {
            self.txs.len()
        }
    }

    #[inline]
    pub fn system_op_count(&self) -> usize {
        if self.header.is_some() || !self.canonical_sys_ops.is_empty() {
            self.canonical_sys_ops.len()
        } else {
            self.system_ops.len()
        }
    }

    pub fn tx_ids(&self) -> Vec<[u8; 32]> {
        if self.header.is_some() || !self.canonical_txs.is_empty() {
            self.canonical_txs.iter().map(CanonicalTxEntry::tx_id).collect()
        } else {
            self.txs.iter().map(SignedPasskeyTx::signing_digest).collect()
        }
    }

    fn verify_envelope(
        &self,
        scheme: &MlDsa65SimplexScheme,
        chain_id: &str,
        witness_free_replay: bool,
    ) -> Result<(), String> {
        self.verify_envelope_inner(scheme, chain_id, witness_free_replay, false)
    }

    fn verify_envelope_inner(
        &self,
        scheme: &MlDsa65SimplexScheme,
        chain_id: &str,
        witness_free_replay: bool,
        subtrees_preverified: bool,
    ) -> Result<(), String> {
        let block = self;
        let hdr = block
            .header
            .as_ref()
            .ok_or("SIMPLEX_VERIFY: missing SimplexHeader")?;
        if hdr.version != SIMPLEX_HEADER_VERSION
            || hdr.chain_id != chain_id
            || hdr.chain_id != block.chain_id
            || hdr.tx_count as usize > MAX_PROPOSAL_USER_TXS
            || hdr.epoch != block.epoch
            || hdr.view != block.view
            || hdr.parent_view != block.parent_view
            || hdr.parent_digest != block.parent_digest
            || hdr.proposer_account != block.proposer_account
            || hdr.height != block.height
            || hdr.timestamp_unix_ms != block.timestamp_unix_ms
            || hdr.block_state_root != block.expected_block_state_root
            || hdr.header_hash != block.expected_header_hash
            || hdr.block_entropy != block.block_entropy
            || hdr.randao_reveal != block.randao_reveal
            || hdr.next_randao_commit != block.next_randao_commit
            || hdr.latest_strong_beacon != block.latest_strong_beacon
            || hdr.latest_strong_beacon_round != block.latest_strong_beacon_round
            || hdr.settled_strong_beacon != block.settled_strong_beacon
            || hdr.tx_count as usize != block.canonical_txs.len()
            || hdr.system_op_count as usize != block.canonical_sys_ops.len()
            || !block.txs.is_empty()
            || !block.system_ops.is_empty()
        {
            return Err("SIMPLEX_VERIFY: SimplexHeader envelope mismatch".into());
        }
        let participants = scheme.participants();
        let idx = hdr.proposer_validator_idx as usize;
        if idx >= participants.len() || participants[idx].as_array() != &*block.proposer_pk {
            return Err("SIMPLEX_VERIFY: proposer_validator_idx mismatches proposer_pk".into());
        }
        if !witness_free_replay && block.detached_witnesses.is_none() {
            return Err(
                "SIMPLEX_VERIFY: detached_witnesses required on SimplexHeader block".into(),
            );
        }
        // `witness_subtree_root` does not cover this field, so any relay could fill it with
        // megabytes of junk that every validator would then store.
        if block
            .detached_witnesses
            .as_ref()
            .is_some_and(|w| w.stateless_state_witness.is_some())
        {
            return Err("SIMPLEX_VERIFY: unauthenticated stateless_state_witness".into());
        }
        if subtrees_preverified {
            return Ok(());
        }
        if !witness_free_replay {
            let witnesses = block.detached_witnesses.as_ref().unwrap();
            if witnesses.subtree_root() != *hdr.witness_subtree_root {
                return Err("SIMPLEX_VERIFY: witness_subtree_root mismatch".into());
            }
        }
        for tx in &block.canonical_txs {
            tx.payload.validate_canonical()?;
        }
        if compute_tx_subtree_root(&block.tx_ids()) != *hdr.tx_subtree_root {
            return Err("SIMPLEX_VERIFY: tx_subtree_root mismatch".into());
        }
        if !verify_canonical_sysops_root(&block.canonical_sys_ops, &hdr.system_ops_subtree_root) {
            return Err("SIMPLEX_VERIFY: system_ops_subtree_root mismatch".into());
        }
        Ok(())
    }

    fn matches_ledger_roots(&self, ledger: &FinalizedPublicBlock) -> bool {
        self.header.as_ref().is_none_or(|hdr| {
            ledger.state_root == *hdr.state_root
                && ledger.block_mmb_root == *hdr.parent_header_log_root
                && ledger.ct_mmb_root == *hdr.ct_mmb_root
                && ledger.tx_merkle_root == *hdr.tx_subtree_root
                && ledger.system_ops_root == *hdr.system_ops_subtree_root
                && ledger.receipts_root == *hdr.receipts_subtree_root
        })
    }

    pub fn reconstruct_txs(&self) -> Result<Vec<SignedPasskeyTx>, String> {
        if !self.txs.is_empty() && self.canonical_txs.is_empty() {
            return Ok(self.txs.clone());
        }
        let Some(ref w) = self.detached_witnesses else {
            if self.canonical_txs.is_empty() {
                return Ok(Vec::new());
            }
            return Err("SIMPLEX_BLOCK_MISSING_WITNESSES: detached_witnesses absent".into());
        };
        if self.canonical_txs.len() != w.tx_witnesses.len() {
            return Err("SIMPLEX_BLOCK_WITNESS_COUNT_MISMATCH: tx_witnesses count".into());
        }
        self.canonical_txs
            .iter()
            .zip(w.tx_witnesses.iter())
            .map(|(c, tw)| c.reattach_witness(tw))
            .collect()
    }

    pub fn reconstruct_system_ops(&self) -> Result<Vec<SystemOp>, String> {
        if !self.system_ops.is_empty() && self.canonical_sys_ops.is_empty() {
            return Ok(self.system_ops.clone());
        }
        let Some(ref w) = self.detached_witnesses else {
            if self.canonical_sys_ops.is_empty() {
                return Ok(Vec::new());
            }
            return Err("SIMPLEX_BLOCK_MISSING_WITNESSES: detached_witnesses absent".into());
        };
        if self.canonical_sys_ops.len() != w.sysop_witnesses.len() {
            return Err("SIMPLEX_BLOCK_WITNESS_COUNT_MISMATCH: sysop_witnesses count".into());
        }
        self.canonical_sys_ops
            .iter()
            .zip(w.sysop_witnesses.iter())
            .map(|(c, sw)| c.reattach_witness(sw))
            .collect()
    }

    pub fn reconstruct_witness_free_txs(&self) -> Result<Vec<SignedPasskeyTx>, String> {
        if !self.txs.is_empty() && self.canonical_txs.is_empty() {
            return Ok(self.txs.clone());
        }
        self.canonical_txs
            .iter()
            .map(CanonicalTxEntry::into_witness_free_tx)
            .collect()
    }

    pub fn reconstruct_witness_free_system_ops(&self) -> Result<Vec<SystemOp>, String> {
        if !self.system_ops.is_empty() && self.canonical_sys_ops.is_empty() {
            return Ok(self.system_ops.clone());
        }
        self.canonical_sys_ops
            .iter()
            .map(CanonicalSysOpEntry::into_witness_free_sysop)
            .collect()
    }
}

/// Finality authentication carried by [`BackfillMessage::FinalizedBatch`] (`RFC-004` §4.3).
///
/// Eliminates the >24h catch-up deadlock after `PrunableAuthArchive` prunes per-block
/// `MlDsa65Certificate`s and `DetachedWitnessBundle`s: cold batches authenticate directly against
/// the next permanently retained [`L1LandmarkRecord`].
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub enum BatchFinalityAuth {
    /// Hot-window direct `MlDsa65Certificate` over the last block in `blocks`.
    DirectQuorumCert {
        #[cbor(key = 1)]
        certificate: ByteBuf,
    },
    /// Cold-window (>24h, witness-pruned) permanent Landmark anchor covering `last_block.height <= landmark.tree_size`.
    LandmarkAnchored {
        #[cbor(key = 2)]
        landmark: Box<L1LandmarkRecord>,
        #[cbor(key = 3)]
        end_header_inclusion_proof: ByteBuf,
    },
}

/// Wire protocol messages carried on the dedicated `CH_LANDMARK_WOTS = 10` P2P channel (`RFC-004` §4.1).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub enum LandmarkWotsWireMessage {
    /// Piggybacked per-validator WOTS-C share + 11-level local slot Merkle siblings (`~4.48 KB`).
    Share {
        #[cbor(key = 1)]
        share: rta_zk::LandmarkWotsShare,
    },
    /// Asynchronously aggregated 58-query Proven Johnson-Bound `FinalityAggregateAir` STARK proof.
    StarkReady {
        #[cbor(key = 2)]
        landmark_id: u64,
        #[cbor(key = 3)]
        statement: rta_zk::FinalityCheckpointStatement,
        #[cbor(key = 4)]
        stark_proof: ByteBuf,
    },
}

/// Wire protocol messages carried on the dedicated `CH_BACKFILL` multiplexed P2P channel.
#[derive(Clone, Debug, Cbor)]
pub enum BackfillMessage {
    /// Broadcasts a proposed or requested [`SimplexBlock`].
    AnnounceBlock {
        #[cbor(key = 1)]
        block: SimplexBlock,
    },
    /// Requests the full [`SimplexBlock`] matching `digest` from peers.
    RequestBlock {
        #[cbor(key = 2)]
        digest: ByteArray<32>,
    },
    /// Asks a peer for consecutive finalized blocks starting at `from_height` (catch-up).
    RequestFinalized {
        #[cbor(key = 3)]
        from_height: u64,
    },
    /// Consecutive finalized blocks answering `RequestFinalized`. Authenticated either by the last
    /// block's direct `certificate` (hot window) or by `auth = Some(LandmarkAnchored { .. })` (cold >24h window).
    FinalizedBatch {
        #[cbor(key = 4)]
        blocks: Vec<SimplexBlock>,
        #[cbor(key = 5)]
        #[serde(default)]
        certificate: ByteBuf,
        #[cbor(key = 6)]
        #[serde(default, skip_serializing_if = "Option::is_none")]
        auth: Option<BatchFinalityAuth>,
    },
    /// Broadcasts a compact micro-batch-referenced proposal (`~1.35 KB` for 1,000 txs, `RFC-004` §6.2).
    AnnounceCompactProposal {
        #[cbor(key = 7)]
        proposal: CompactProposal,
    },
}

/// One finalized L1 block entry certified by a real `MlDsa65Certificate` (`>= 2f + 1` validators).
#[derive(Clone, Debug)]
pub struct FinalizedSimplexEntry {
    pub epoch: u64,
    pub view: u64,
    pub height: u64,
    pub digest: Sha256Digest,
    /// Digest of the block `certificate` finalizes: this block, or a descendant whose
    /// finalization committed this block as an ancestor.
    pub certified_digest: Sha256Digest,
    pub simplex_block: SimplexBlock,
    pub ledger_block: FinalizedPublicBlock,
    pub certificate: MlDsa65Certificate,
    pub encoded_certificate: Vec<u8>,
}

/// A finalized block as served by `/rpc/block/{height}`, from memory or the QMDB archive.
#[derive(Clone, Debug)]
pub struct FinalizedBlockInfo {
    pub digest: Sha256Digest,
    /// Digest of the block `encoded_certificate` finalizes (this block or a descendant).
    pub certified_digest: Sha256Digest,
    pub simplex_block: SimplexBlock,
    pub tx_count: usize,
    pub certificate_signers: usize,
    pub encoded_certificate: Vec<u8>,
}

impl From<&FinalizedSimplexEntry> for FinalizedBlockInfo {
    fn from(e: &FinalizedSimplexEntry) -> Self {
        Self {
            digest: e.digest,
            certified_digest: e.certified_digest,
            simplex_block: e.simplex_block.clone(),
            tx_count: e.ledger_block.tx_count,
            certificate_signers: e.certificate.signers.count(),
            encoded_certificate: e.encoded_certificate.clone(),
        }
    }
}

/// Consecutive finalized blocks authenticated either by the last block's `MlDsa65Certificate` or
/// by a permanent `L1LandmarkRecord` (`RFC-004` §4.3).
#[derive(Clone, Debug)]
pub struct FinalizedRange {
    pub blocks: Vec<SimplexBlock>,
    pub certificate: Vec<u8>,
    pub auth: Option<BatchFinalityAuth>,
}

/// Follow-up work for the `CH_BACKFILL` actor after handling one message.
#[derive(Debug, Default)]
struct BackfillActions {
    /// Missing parent digests to request from the peer.
    request_blocks: Vec<Sha256Digest>,
    /// Height to request the next `FinalizedBatch` from, when catching up.
    request_finalized_from: Option<u64>,
    /// Newly finalized entries and their incremental [`StateDelta`]s to persist.
    committed: Vec<(FinalizedSimplexEntry, StateDelta)>,
    /// Verified permanent [`L1LandmarkRecord`]s obtained during cold `LandmarkAnchored` catch-up.
    landmarks_to_persist: Vec<L1LandmarkRecord>,
}

pub(crate) fn digest_bytes(digest: &Sha256Digest) -> [u8; 32] {
    digest.as_ref().try_into().expect("32-byte digest")
}

pub(crate) fn extract_cert_signatures(cert: &MlDsa65Certificate) -> Option<Vec<(u16, ByteBuf)>> {
    let mut out = Vec::with_capacity(cert.signatures.len());
    for (signer, lazy_sig) in cert.signers.iter().zip(cert.signatures.iter()) {
        let sig = lazy_sig.get()?;
        let idx = u16::try_from(usize::from(signer)).ok()?;
        out.push((idx, ByteBuf::from(sig.as_ref().to_vec())));
    }
    Some(out)
}

fn is_l1_landmark_boundary(
    genesis_ms: u64,
    height: u64,
    timestamp_ms: u64,
    emission_slots: u64,
) -> bool {
    if genesis_ms == 0 {
        return height > 0
            && height.is_multiple_of(rta_core::chain_kernel::DEFAULT_STRONG_BEACON_WINDOW_BLOCKS);
    }
    let slot = rta_core::clock::wall_slot(genesis_ms, timestamp_ms);
    let window = rta_core::chain_kernel::DEFAULT_STRONG_BEACON_WINDOW_SLOTS;
    // Even after a long gap the emission cap spans more than one complete window.
    slot / window > slot.saturating_sub(emission_slots) / window
}

/// Checks that `certificate` is a valid Simplex finalization of `header`.
pub(crate) fn verify_header_finalization(
    scheme: &MlDsa65SimplexScheme,
    header: &SimplexHeader,
    certificate: &MlDsa65Certificate,
) -> bool {
    let digest = Sha256Digest::from(header.simplex_digest());
    let round = Round::new(Epoch::new(header.epoch), View::new(header.view));
    let proposal = Proposal::new(round, View::new(header.parent_view), digest);
    let mut rng = ChaCha20Rng::seed_from_u64(0x5EED_F1A1);
    scheme.verify_certificate(
        &mut rng,
        SimplexSubject::Finalize {
            proposal: &proposal,
        },
        certificate,
        &Sequential,
    )
}

/// Checks that `certificate` is a valid Simplex finalization of `block` (with digest `digest`).
pub(crate) fn verify_finalization(
    scheme: &MlDsa65SimplexScheme,
    block: &SimplexBlock,
    digest: Sha256Digest,
    certificate: &MlDsa65Certificate,
) -> bool {
    let round = Round::new(Epoch::new(block.epoch), View::new(block.view));
    let proposal = Proposal::new(round, View::new(block.parent_view), digest);
    let mut rng = ChaCha20Rng::seed_from_u64(0x5EED_F1A1);
    scheme.verify_certificate(
        &mut rng,
        SimplexSubject::Finalize {
            proposal: &proposal,
        },
        certificate,
        &Sequential,
    )
}

#[derive(Clone, Copy, Debug)]
struct BlockAnchorMeta {
    height: u64,
    last_block_timestamp_ms: u64,
}

struct CachedBlock {
    simplex_block: SimplexBlock,
    ledger_block: FinalizedPublicBlock,
    state_delta: StateDelta,
}

#[derive(Clone, Debug)]
pub(crate) struct MempoolTxEntry {
    pub tx: SignedPasskeyTx,
    pub digest: [u8; 32],
    pub wire_cost: usize,
    pub preverified_sig: Option<rta_core::chain_kernel::PreverifiedTxAuth>,
}

impl MempoolTxEntry {
    pub fn new(
        tx: SignedPasskeyTx,
        digest: [u8; 32],
        preverified_sig: Option<rta_core::chain_kernel::PreverifiedTxAuth>,
    ) -> Self {
        let wire_cost = scheduling::tx_wire_cost(&tx).unwrap_or(usize::MAX);
        Self {
            tx,
            digest,
            wire_cost,
            preverified_sig,
        }
    }
}

#[derive(Default)]
pub(crate) struct ProposalPoolCleanup {
    pub permanently_rejected: BTreeSet<[u8; 32]>,
    pub deferred_digests: BTreeSet<[u8; 32]>,
    pub stale_threshold_keys: Vec<(u64, u8)>,
    pub stale_order_digests: Vec<[u8; 32]>,
    pub stale_beacon_op_keys: Vec<(u8, Vec<u8>)>,
}

pub(crate) struct PendingProposal {
    parent_digest: Sha256Digest,
    proposer_account: AccountId,
    pub(crate) accepted_txs: Vec<SignedPasskeyTx>,
    pub(crate) prepared: PreparedSimplexBlock,
    pub(crate) cleanup: ProposalPoolCleanup,
}

type PendingVerify = (
    SimplexContext<Sha256Digest, MlDsa65PublicKey>,
    oneshot::Sender<bool>,
);

type PendingCertify = (Round, oneshot::Sender<bool>);

/// Lightweight read-only summary for `/rpc/status`, avoiding cloning the full [`ChainLedgerSnapshot`].
#[derive(Clone, Debug)]
pub struct ConsensusStatusSummary {
    pub chain_id: String,
    pub height: u64,
    pub finalized_count: usize,
    pub genesis_unix_ms: u64,
    pub last_block_timestamp_ms: u64,
    pub last_block_header_hash: [u8; 32],
    pub fast_beacon: [u8; 32],
    pub latest_strong_beacon: [u8; 32],
    pub latest_strong_beacon_round: u64,
    pub beacon_window_blocks: u64,
    pub beacon_window_slots: u64,
    pub beacon_buffer_count: usize,
    pub proposal_lag_warnings_total: u64,
    pub total_supply_urta: u64,
    pub total_gas_supply: u64,
    pub observed_equivocations: usize,
    pub last_storage_commit: Option<StorageCommitSummary>,
    pub gas_quote: Option<rta_core::wire_codec::GasQuoteView>,
}

/// Shared local consensus + execution state for one `rta-validator` node.
pub struct ConsensusState {
    pub template: Arc<GenesisTemplate>,
    pub scheme: MlDsa65SimplexScheme,
    pub genesis_digest: Sha256Digest,
    /// Lightweight 16-byte `(height, last_block_timestamp_ms)` anchor for `genesis_digest` and
    /// every verified candidate/finalized digest (`MT-01`: zero full-state snapshot copies).
    snapshots: BTreeMap<Sha256Digest, BlockAnchorMeta>,
    /// Verified block cache keyed by [`SimplexBlock::digest`].
    verified_blocks: BTreeMap<Sha256Digest, CachedBlock>,
    /// Raw blocks received over `CH_BACKFILL` awaiting verification or parent resolution. Only
    /// blocks that pass [`Self::admit_block`] get here.
    received_raw: BTreeMap<Sha256Digest, SimplexBlock>,
    /// The epoch and view consensus is in, as far as its reports show.
    view_epoch: u64,
    current_view: u64,
    view_cursor: Arc<admission::ViewCursor>,
    /// Blocks admitted for each view from the one before `current_view` on.
    announced_blocks: BTreeMap<u64, Vec<Sha256Digest>>,
    /// Blocks being assembled or executed right now, so there is no need to ask peers for them.
    blocks_in_progress: BTreeSet<Sha256Digest>,
    /// Missing blocks that a [`SimplexAutomaton::fetch_block`] task is asking peers for.
    fetching: BTreeSet<Sha256Digest>,
    /// Pending `Automaton::verify` requests waiting for a block digest to arrive on `CH_BACKFILL`.
    pending_verifies: BTreeMap<Sha256Digest, Vec<PendingVerify>>,
    /// Pending `Automaton::verify` requests whose block arrived before its parent was verified.
    waiting_on_parent: BTreeMap<Sha256Digest, Vec<(Sha256Digest, PendingVerify)>>,
    /// Pending `CertifiableAutomaton::certify` requests waiting for a block digest to arrive.
    pending_certifies: BTreeMap<Sha256Digest, Vec<PendingCertify>>,
    /// Pending `CertifiableAutomaton::certify` requests waiting for a missing parent chain.
    waiting_certifies_on_parent: BTreeMap<Sha256Digest, Vec<(Sha256Digest, PendingCertify)>>,
    /// `Automaton::verify` / `CertifiableAutomaton::certify` requests to approve once their blocks are on disk.
    unsynced_approvals: Vec<oneshot::Sender<bool>>,
    /// Pending user / fraud-proof transactions waiting for inclusion in a proposed block.
    mempool: pools::Mempool,
    threshold_pool: BTreeMap<(u64, u8), rta_core::threshold::Command>,
    threshold_revision: u64,
    mempool_revision: u64,
    emergency_mempool_revision: u64,
    order_revision: u64,
    beacon_op_revision: u64,
    idle_wakeup: Option<futures::channel::oneshot::Sender<()>>,
    beacon_mpk: Option<Arc<rta_core::pq_tkd::ValidatedTkdMpk>>,
    cached_local_beacon_seed: Option<Arc<SystemOp>>,
    /// Committee-signed ephemeral beacon / multi-master `SystemOp`s from `POST /rpc/beacon/op`
    /// with the height they arrived at, kept in inclusion order (settle, register, multi-master).
    beacon_op_pool: Vec<(u64, Arc<SystemOp>)>,
    order_pool: BTreeMap<[u8; 32], rta_core::threshold::GatewayOrder>,
    mempool_seen: BTreeSet<[u8; 32]>,
    /// Most recent canonical finalized chain entries (consecutive heights).
    finalized_log: pools::FinalizedLog,
    /// Total number of blocks finalized by this validator (not capped like `finalized_log`).
    finalized_total: usize,
    /// Digests of finalized blocks in the retained window plus `tip_digest` (bounded).
    finalized_digests: BTreeSet<Sha256Digest>,
    /// Simplex digest of the latest finalized block (genesis or the restored checkpoint anchor
    /// before the first finalization).
    tip_digest: Sha256Digest,
    /// `(epoch, view)` of the latest finalized block committed in this session (used to ignore
    /// stale historical finalizations already evicted from `finalized_digests`).
    tip_epoch: u64,
    validator_epoch: Option<u64>,
    tip_view: u64,
    /// Finalizations whose blocks were still backfilling when the finality certificate arrived
    /// (at most [`MAX_DEFERRED_FINALIZATIONS`], oldest dropped first).
    deferred_finalizations: VecDeque<(u64, u64, Sha256Digest, MlDsa65Certificate)>,
    /// `from_height` of the outstanding `RequestFinalized`, how many catch-up triggers were
    /// suppressed since it was sent, rotating cursor across validator peers, and highest peer
    /// block height observed.
    sync_requested: Option<u64>,
    sync_suppressed: u32,
    sync_peer_cursor: usize,
    highest_announced_height: u64,
    /// Single authoritative finalized ledger state machine (`MT-01`: mutated incrementally in `O(Δ)`).
    canonical_chain: Box<Chain>,
    pub(crate) beacon_tip: Arc<RwLock<Arc<crate::validator_rpc::TipBeaconBundleCache>>>,
    /// Lock-free persistent `rpds` account-credential & `dACME` snapshot updated in `O(Δ log A)`
    /// on block finalization so RPC & micro-batch workers verify signatures outside the mutex (`RFC-004` §5.3).
    auth_snapshot: Arc<RwLock<Arc<ChainAuthSnapshot>>>,
    /// Attributable Simplex equivocation evidence extracted from `Activity` reports.
    equivocations: Vec<(MlDsa65PublicKey, SigningFraudEvidence)>,
    /// Waiters triggered whenever `finalized_log.len()` reaches or exceeds target count.
    finality_waiters: Vec<(usize, oneshot::Sender<FinalizedSimplexEntry>)>,
    /// Latest four-pillar storage commit summary (when durable storage is attached).
    last_storage_commit: Option<StorageCommitSummary>,
    /// Finalized `(height, accounts, app_rows, stake_rows, beacon_entries)` deltas not yet durably
    /// acknowledged by [`Self::set_last_storage_commit`], bridging the async window between consensus
    /// finalization and QMDB `StateDb::commit()` in paged mode.
    pub(super) inflight_paged_commits: VecDeque<(
        u64,
        BTreeMap<AccountId, Option<PasskeyAccountState>>,
        BTreeMap<[u8; 32], Option<rta_core::records::AppValue>>,
        BTreeMap<rta_core::stake::StakeKey, Option<rta_core::stake::StakeRow>>,
        BTreeMap<[u8; 32], Option<rta_core::state_delta::BeaconNamespaceEntry>>,
    )>,
    pub(super) archive_sender: Option<ArchiveSender>,
    upgrade_halt: Option<fn(u64)>,
    /// When `true` (storage-backed consensus node), synchronous `verify_standalone_block`
    /// MUST reject any un-preverified block instead of silently hashing standalone V8 roots.
    require_external_commitments: bool,
    /// Secret master seed for this validator's stateless-seed `RANDAO` chain (`r_k`, `C_{k+1}`)
    /// and deterministic `StrongBeacon` FO-IBE seed encryption.
    randao_master_seed: Zeroizing<[u8; 32]>,
    /// Optional monotonic wall-clock source (unix ms). Used ONLY for proposal timestamp selection
    /// (`max(parent_ts + 1, now_ms)`) and live `+5s` (`MAX_FUTURE_CLOCK_SKEW_MS`) consensus voting;
    /// historical replay / catch-up never reads `wall_clock_ms`.
    wall_clock_ms: Option<Arc<dyn Fn() -> u64 + Send + Sync>>,
    proposal_lag_warnings_total: std::sync::atomic::AtomicU64,
    last_lag_warning: Option<std::time::Instant>,
    /// Local monotonic receipt instant for each verified/finalized parent block (`R2-TB-07`:
    /// anchors proposal pacing to local arrival time so a `+4.9s` forward-skewed Byzantine parent
    /// cannot stall the next honest leader past `leader_timeout`).
    parent_received_instant: BTreeMap<Sha256Digest, std::time::Instant>,
    /// Optional pinned WOTS-C `validator_set_root` (`FinalityAggregateAir` upper 6-level root)
    /// authenticating `L1LandmarkAuthProof::Stark` records during P2P catch-up (`RFC-004` §4.1).
    wots_validator_set_root: Option<[u8; 32]>,
    /// Historical per-epoch `(sorted_validator_pks, wots_validator_set_root)` anchors enabling
    /// cold `LandmarkAnchored` catch-up from height 0 across committee rotations.
    epoch_landmark_verifiers:
        BTreeMap<u64, (Vec<[u8; PK_BYTES]>, Option<[u8; 32]>)>,
    /// Subscribers notified asynchronously whenever a new [`L1LandmarkRecord`] is persisted.
    landmark_notifiers: Vec<futures::channel::mpsc::UnboundedSender<L1LandmarkRecord>>,
    /// Subscribers notified whenever [`LandmarkWotsNodeConfig`] rotates to a new epoch.
    wots_config_notifiers:
        Vec<futures::channel::mpsc::UnboundedSender<(LandmarkWotsNodeConfig, Vec<MlDsa65PublicKey>)>>,
    /// Lock-free readiness flag gating HTTP RPC traffic until cold-boot storage recovery finishes.
    rpc_ready: Arc<std::sync::atomic::AtomicBool>,
    /// Shared verified micro-batch store (`CH_MEMPOOL_BATCH = 9`, `RFC-004` §6.1–§6.2).
    pub batch_store: Arc<Mutex<VerifiedBatchStore>>,
    /// Newly admitted local transactions awaiting routing by [`spawn_micro_batch_actor`].
    micro_batch_outbox: VecDeque<SignedPasskeyTx>,
    /// Precomputed validator roster & SHA-256 digest so HTTP proof endpoints never clone or hash
    /// `64 * 1,952 B` under `Mutex<ConsensusState>` (`Task 4.2`).
    cached_validator_pks_sorted: Arc<Vec<[u8; PK_BYTES]>>,
    cached_validator_pks_wire: Arc<Vec<ByteBuf>>,
    cached_validator_set_digest: [u8; 32],
}

/// Cached next-leader speculative proposal built during the Notarize vote-aggregation RTT window
/// (`RFC-004` §6.3, `~0 ms` zero-latency proposal emission on view entry).
pub(crate) struct PrebuiltNextProposal {
    pub epoch: u64,
    pub view: u64,
    pub parent_view: u64,
    pub parent_digest: Sha256Digest,
    pub predicted_ts_ms: u64,
    pub threshold_revision: u64,
    pub mempool_revision: u64,
    pub emergency_mempool_revision: u64,
    pub order_revision: u64,
    pub beacon_op_revision: u64,
    pub cleanup: ProposalPoolCleanup,
    pub prep_token: Option<u64>,
    pub digest: Sha256Digest,
    pub block: SimplexBlock,
    pub header_hash: [u8; 32],
}

fn transient_proposal_error(err: &str) -> bool {
    [
        "RECORDS_BACKGROUND_LIMIT",
        "BLOCK_GAS_LIMIT_EXCEEDED",
        "BLOCK_THRESHOLD_BUCKET_EXCEEDED",
        "GAS_WINDOW_MINT_CAP_EXCEEDED",
        "X509_MAX_GAS_EXCEEDED",
        "BLOCK_RATE_LIMITED",
        "SIGNING_DISPUTE_STILL_OPEN",
        "UNBOND_COOLDOWN_ACTIVE",
        "TKD_HANDOVER_BOND_LOCKED",
        "threshold backlog full",
        "TKD order already pending for caller",
        "TIMELOCK_LOCKED",
        "RESHARE_PHASE_NOT_DUE",
        "TKD_DELIVERY_RESPONSE_WINDOW_STILL_OPEN",
        "TKD_MASTER_COMMITTEE_NOT_READY",
        "TKD_MASTER_CAPACITY_BUSY",
        "TIMELOCK_DERIVATION_ALREADY_PENDING",
        "TKD_MIGRATION_DRAINING",
        "TKD_PREVIOUS_HANDOVER_INCOMPLETE",
    ]
    .iter()
    .any(|e| err.contains(e))
}

impl ConsensusState {
    pub fn new(template: GenesisTemplate, scheme: MlDsa65SimplexScheme) -> Self {
        let genesis_digest = template.genesis_digest();
        let mut canonical_chain = template
            .instantiate_chain(&template.genesis_snapshot)
            .expect("valid GenesisTemplate snapshot");
        // Keep ONLY the `~4 KiB` frontier-only MTC commitment tracker in `canonical_chain` so
        // `StorageEngine` is the single disk-backed MTC tile owner (`R2-MT-02`).
        canonical_chain.cert_registry.mtc_logs =
            canonical_chain.cert_registry.mtc_logs.to_frontier_only_clone();
        let mut snapshots = BTreeMap::new();
        snapshots.insert(
            genesis_digest,
            BlockAnchorMeta {
                height: canonical_chain.height,
                last_block_timestamp_ms: canonical_chain.last_block_timestamp_ms,
            },
        );
        let mut randao_master_seed = Zeroizing::new([0u8; 32]);
        match scheme.signing_key() {
            Some(sk) => {
                randao_master_seed =
                    rta_core::chain_kernel::derive_validator_randao_master_seed(sk.seed_bytes());
            }
            None => os_seeded_rng().fill(&mut *randao_master_seed),
        }
        let initial_auth_snapshot = Arc::new(RwLock::new(Arc::new(ChainAuthSnapshot::from_chain(
            &canonical_chain,
        ))));
        let pks_sorted: Vec<[u8; PK_BYTES]> = scheme
            .participants()
            .iter()
            .map(|pk| *pk.as_array())
            .collect();
        let cached_validator_set_digest =
            rta_core::light_client::compute_simplex_validator_set_digest(&pks_sorted);
        let cached_validator_pks_wire = Arc::new(
            pks_sorted
                .iter()
                .map(|k| ByteBuf::from(k.to_vec()))
                .collect(),
        );
        let cached_validator_pks_sorted = Arc::new(pks_sorted);
        Self {
            template: Arc::new(template),
            scheme,
            genesis_digest,
            snapshots,
            verified_blocks: BTreeMap::new(),
            received_raw: BTreeMap::new(),
            view_epoch: 0,
            current_view: 0,
            view_cursor: Arc::new(admission::ViewCursor::default()),
            announced_blocks: BTreeMap::new(),
            blocks_in_progress: BTreeSet::new(),
            fetching: BTreeSet::new(),
            pending_verifies: BTreeMap::new(),
            waiting_on_parent: BTreeMap::new(),
            pending_certifies: BTreeMap::new(),
            waiting_certifies_on_parent: BTreeMap::new(),
            unsynced_approvals: Vec::new(),
            mempool: Default::default(),
            threshold_pool: BTreeMap::new(),
            threshold_revision: 0,
            mempool_revision: 0,
            emergency_mempool_revision: 0,
            order_revision: 0,
            beacon_op_revision: 0,
            idle_wakeup: None,
            beacon_mpk: rta_core::pq_tkd::ValidatedTkdMpk::try_new(
                canonical_chain.tkd_mpk.clone(),
            )
            .ok()
            .map(Arc::new),
            cached_local_beacon_seed: None,
            beacon_op_pool: Vec::new(),
            order_pool: BTreeMap::new(),
            mempool_seen: BTreeSet::new(),
            finalized_log: Default::default(),
            finalized_total: 0,
            finalized_digests: BTreeSet::new(),
            tip_digest: genesis_digest,
            tip_epoch: 0,
            validator_epoch: None,
            tip_view: 0,
            deferred_finalizations: VecDeque::new(),
            sync_requested: None,
            sync_suppressed: 0,
            sync_peer_cursor: 0,
            highest_announced_height: 0,
            beacon_tip: Arc::new(RwLock::new(Arc::new(
                crate::validator_rpc::TipBeaconBundleCache::new(&canonical_chain),
            ))),
            canonical_chain,
            auth_snapshot: initial_auth_snapshot,
            equivocations: Vec::new(),
            finality_waiters: Vec::new(),
            last_storage_commit: None,
            inflight_paged_commits: VecDeque::new(),
            archive_sender: None,
            upgrade_halt: None,
            require_external_commitments: false,
            randao_master_seed,
            wall_clock_ms: None,
            proposal_lag_warnings_total: Default::default(),
            last_lag_warning: None,
            parent_received_instant: {
                let mut m = BTreeMap::new();
                m.insert(genesis_digest, std::time::Instant::now());
                m
            },
            wots_validator_set_root: None,
            epoch_landmark_verifiers: BTreeMap::new(),
            landmark_notifiers: Vec::new(),
            wots_config_notifiers: Vec::new(),
            rpc_ready: Arc::new(std::sync::atomic::AtomicBool::new(true)),
            batch_store: Arc::new(Mutex::new(VerifiedBatchStore::new())),
            micro_batch_outbox: VecDeque::new(),
            cached_validator_pks_sorted,
            cached_validator_pks_wire,
            cached_validator_set_digest,
        }
    }

    /// Pins the active epoch's WOTS-C `validator_set_root` (`FinalityAggregateAir` upper Merkle root).
    pub fn set_wots_validator_set_root(&mut self, root: [u8; 32]) {
        let ep = self.active_simplex_epoch();
        self.set_wots_validator_set_root_for_epoch(ep, root);
    }

    /// Pins a WOTS-C `validator_set_root` under its exact signed `wots_epoch` (`PublicGenesis`
    /// key 10). When the validator starts in a later Simplex epoch (`active_simplex_epoch() !=
    /// wots_epoch`), historical `wots_epoch` STARK landmarks remain verifiable while the active
    /// epoch retains no WOTS root unless explicitly rotated in.
    pub fn set_wots_validator_set_root_for_epoch(&mut self, wots_epoch: u64, root: [u8; 32]) {
        let pks = self.validator_pks_sorted();
        self.epoch_landmark_verifiers
            .insert(wots_epoch, (pks.clone(), Some(root)));
        let active_ep = self.active_simplex_epoch();
        if wots_epoch == active_ep {
            self.wots_validator_set_root = Some(root);
        } else {
            self.epoch_landmark_verifiers
                .entry(active_ep)
                .or_insert((pks, None));
        }
    }

    /// Returns the pinned WOTS-C `validator_set_root`, if configured.
    pub fn wots_validator_set_root(&self) -> Option<[u8; 32]> {
        self.wots_validator_set_root
    }

    /// Registers historical `(sorted_validator_pks, wots_validator_set_root)` trust anchors for
    /// `epoch` so cold `LandmarkAnchored` catch-up verifies historical landmarks across rotations.
    pub fn register_historical_epoch_verifiers(
        &mut self,
        epoch: u64,
        sorted_pks: Vec<[u8; PK_BYTES]>,
        wots_root: Option<[u8; 32]>,
    ) {
        self.epoch_landmark_verifiers
            .insert(epoch, (sorted_pks, wots_root));
    }

    pub(crate) fn landmark_verifiers_for_epoch(
        &self,
        epoch: u64,
    ) -> (Vec<[u8; PK_BYTES]>, Option<[u8; 32]>) {
        if let Some((pks, root)) = self.epoch_landmark_verifiers.get(&epoch) {
            return (pks.clone(), *root);
        }
        (self.validator_pks_sorted(), self.wots_validator_set_root)
    }

    /// Rotates the active WOTS-C epoch configuration, archiving the previous epoch's trust anchor
    /// and pushing the new config + participant roster to any live [`spawn_landmark_wots_actor`].
    pub fn rotate_landmark_wots_config(
        &mut self,
        cfg: LandmarkWotsNodeConfig,
        participants: Vec<MlDsa65PublicKey>,
    ) {
        let prev_epoch = self.active_simplex_epoch();
        let prev_pks = self.validator_pks_sorted();
        let prev_root = self.wots_validator_set_root;
        self.epoch_landmark_verifiers
            .entry(prev_epoch)
            .or_insert((prev_pks, prev_root));
        let new_epoch = cfg.local_tree.epoch;
        let new_pks: Vec<[u8; PK_BYTES]> = participants.iter().map(|pk| *pk.as_array()).collect();
        self.wots_validator_set_root = Some(cfg.wots_validator_set_root);
        self.epoch_landmark_verifiers
            .insert(new_epoch, (new_pks, Some(cfg.wots_validator_set_root)));
        self.wots_config_notifiers
            .retain(|tx| tx.unbounded_send((cfg.clone(), participants.clone())).is_ok());
    }

    pub(crate) fn subscribe_wots_configs(
        &mut self,
    ) -> futures::channel::mpsc::UnboundedReceiver<(LandmarkWotsNodeConfig, Vec<MlDsa65PublicKey>)>
    {
        let (tx, rx) = futures::channel::mpsc::unbounded();
        self.wots_config_notifiers.push(tx);
        rx
    }

    /// Controls whether HTTP RPC endpoints are ready to serve live traffic (set `false` while
    /// cold-boot `StorageEngine` recovery is streaming so genesis state is never exposed).
    pub fn set_rpc_ready(&self, ready: bool) {
        self.rpc_ready
            .store(ready, std::sync::atomic::Ordering::Release);
    }

    pub fn is_rpc_ready(&self) -> bool {
        self.rpc_ready.load(std::sync::atomic::Ordering::Acquire)
    }

    pub(crate) fn rpc_ready_handle(&self) -> Arc<std::sync::atomic::AtomicBool> {
        Arc::clone(&self.rpc_ready)
    }

    /// Subscribes to newly persisted local [`L1LandmarkRecord`]s (used by [`spawn_landmark_wots_actor`]).
    pub fn subscribe_landmarks(
        &mut self,
    ) -> futures::channel::mpsc::UnboundedReceiver<L1LandmarkRecord> {
        let (tx, rx) = futures::channel::mpsc::unbounded();
        self.landmark_notifiers.push(tx);
        rx
    }

    pub(crate) fn notify_landmark_persisted(&mut self, record: &L1LandmarkRecord) {
        self.landmark_notifiers
            .retain(|tx| tx.unbounded_send(record.clone()).is_ok());
    }

    /// Enqueues a signed transaction into this validator's local mempool (deduplicated and capped
    /// at [`MAX_MEMPOOL_TXS`] and [`MAX_MEMPOOL_BYTES`]) and stages it for `CH_MEMPOOL_BATCH`
    /// primary/backup dissemination.
    pub fn submit_tx(&mut self, tx: SignedPasskeyTx) -> bool {
        self.try_submit_tx(tx).unwrap_or(false)
    }

    fn wake_proposer(&mut self) {
        if let Some(wake) = self.idle_wakeup.take() {
            let _ = wake.send(());
        }
    }

    fn has_includable_beacon_op(&self) -> bool {
        if self.beacon_op_pool.is_empty() {
            return false;
        }
        let c = &self.canonical_chain;
        let next_round = c.latest_strong_beacon_round.saturating_add(1);
        let next_height = c.height.saturating_add(1);
        let next_ts = self.next_proposal_timestamp_ms(c.last_block_timestamp_ms);
        let next_slot = if c.genesis_unix_ms > 0 {
            rta_core::clock::wall_slot(c.genesis_unix_ms, next_ts)
        } else {
            next_height
        };
        let frozen = c.is_beacon_round_frozen_at(next_round, next_height, next_slot);
        let has_buffered = c
            .beacon_buffer
            .range((next_round, AccountId::MIN)..=(next_round, AccountId::MAX))
            .next()
            .is_some();
        self.beacon_op_pool.iter().any(|(_, op)| {
            if beacon_op_stale(c, op) {
                return false;
            }
            match op.as_ref() {
                SystemOp::SettleEphemeralBeaconRound { round, .. } => {
                    *round == next_round && frozen
                }
                SystemOp::RegisterBeaconPkBatch { batch } => {
                    !has_buffered && batch.manifest.start_round <= next_round
                }
                SystemOp::RegisterTkdMaster { .. }
                | SystemOp::TransitionTkdMasterStatus { .. }
                | SystemOp::CompleteTkdBatchHandover { .. }
                | SystemOp::ReplenishTkdMasterPool { .. }
                | SystemOp::PlanTkdMaster { .. }
                | SystemOp::ReplenishLegacyTkdPool { .. }
                | SystemOp::SubmitTkdDisputeProof { .. } => true,
                _ => false,
            }
        })
    }

    fn has_pending_work(&self) -> bool {
        !self.mempool.is_empty()
            || !self.threshold_pool.is_empty()
            || !self.order_pool.is_empty()
            || self.has_includable_beacon_op()
    }

    pub(crate) fn try_submit_tx(&mut self, tx: SignedPasskeyTx) -> Result<bool, &'static str> {
        let digest = tx.signing_digest();
        let entry = MempoolTxEntry::new(tx, digest, None);
        self.try_submit_mempool_entry(entry)
    }

    pub(crate) fn try_submit_mempool_entry(
        &mut self,
        entry: MempoolTxEntry,
    ) -> Result<bool, &'static str> {
        if self.mempool_seen.contains(&entry.digest) {
            return Ok(false);
        }
        let is_priority =
            entry.tx.payload.is_emergency() || entry.tx.payload.is_governance_reveal();
        self.push_pending_tx(entry, true)?;
        self.mempool_revision = self.mempool_revision.wrapping_add(1);
        if is_priority {
            self.emergency_mempool_revision = self.emergency_mempool_revision.wrapping_add(1);
        }
        self.wake_proposer();
        Ok(true)
    }

    /// Returns the legacy genesis `K_0` master key ID and public key for `/pki/tkd/keys*`.
    pub fn legacy_tkd_mpk(&self) -> ([u8; 32], rta_core::pq_tkd::PqTkdMasterPublicKey) {
        (
            *self
                .canonical_chain
                .threshold_accounting
                .master
                .master_key_id,
            self.canonical_chain.tkd_mpk.clone(),
        )
    }

    /// Ingests pre-verified transactions from a network [`MicroBatch`] into `mempool` without
    /// re-queuing them into `micro_batch_outbox` (preventing re-broadcast loops).
    pub(crate) fn ingest_verified_micro_batch_entries(&mut self, entries: Vec<MempoolTxEntry>) -> usize {
        let mut added = 0usize;
        let mut saw_priority = false;
        for entry in entries {
            if self.mempool_seen.contains(&entry.digest) {
                continue;
            }
            if self
                .canonical_chain
                .accounts
                .get(&entry.tx.sender)
                .is_some_and(|a| entry.tx.nonce <= a.tx_nonce)
            {
                continue;
            }
            let is_priority =
                entry.tx.payload.is_emergency() || entry.tx.payload.is_governance_reveal();
            if self.push_pending_tx(entry, false).is_err() {
                continue;
            }
            saw_priority |= is_priority;
            added += 1;
        }
        if added != 0 {
            self.mempool_revision = self.mempool_revision.wrapping_add(1);
            if saw_priority {
                self.emergency_mempool_revision = self.emergency_mempool_revision.wrapping_add(1);
            }
            self.wake_proposer();
        }
        added
    }

    /// Number of signed transactions currently queued in this validator's local mempool.
    pub fn mempool_len(&self) -> usize {
        self.mempool.len()
    }

    /// Looks up a verified or raw received [`SimplexBlock`] cached by consensus digest.
    #[cfg(test)]
    pub(crate) fn block_by_digest(&self, d: &Sha256Digest) -> Option<SimplexBlock> {
        self.verified_blocks
            .get(d)
            .map(|c| c.simplex_block.clone())
            .or_else(|| self.received_raw.get(d).cloned())
    }

    pub(crate) fn drain_micro_batch_outbox(&mut self, max_items: usize) -> Vec<SignedPasskeyTx> {
        let take = self.micro_batch_outbox.len().min(max_items);
        self.micro_batch_outbox.drain(..take).collect()
    }

    /// Returns this validator's participant index (`0..N`) if it is an active signer in `scheme`.
    pub fn local_validator_index(&self) -> Option<u16> {
        let my_pk = self.scheme.signing_key()?.public_key();
        self.scheme
            .participants()
            .iter()
            .position(|p| p == &my_pk)
            .and_then(|i| u16::try_from(i).ok())
    }

    /// Returns `Some(my_pk)` if this validator is Commonware `RoundRobin::<Sha256>`'s scheduled
    /// leader for `(epoch, view)` (`RFC-004` §6.3).
    pub fn is_local_round_robin_leader(&self, epoch: u64, view: u64) -> Option<MlDsa65PublicKey> {
        let my_pk = self.scheme.signing_key()?.public_key();
        (self.leader_of(epoch, view)? == my_pk).then_some(my_pk)
    }

    /// Exports a full `ChainLedgerSnapshot` on demand for explicit checkpointing/tests (`MT-01`).
    pub fn canonical_snapshot(&self) -> ChainLedgerSnapshot {
        self.canonical_chain
            .try_export_ledger_snapshot()
            .expect("canonical_chain snapshot export failed")
    }

    /// Fallible full snapshot export propagating serialization errors (`MT-01`).
    pub fn try_canonical_snapshot(&self) -> Result<ChainLedgerSnapshot, String> {
        self.canonical_chain.try_export_ledger_snapshot()
    }

    fn publish_beacon_tip(&self) {
        self.batch_store.lock().unwrap().settled_beacon_round =
            self.canonical_chain.latest_strong_beacon_round;
        let tip = Arc::new(crate::validator_rpc::TipBeaconBundleCache::new(
            &self.canonical_chain,
        ));
        *self.beacon_tip.write().unwrap() = tip;
    }

    pub(crate) fn beacon_entry(
        &self,
        key: &[u8; 32],
    ) -> Option<rta_core::state_delta::BeaconNamespaceEntry> {
        self.canonical_chain.beacon_entries.get(key).cloned()
    }

    /// Lightweight status snapshot for `/rpc/status` without cloning `ChainLedgerSnapshot`.
    pub fn status_summary(&self) -> ConsensusStatusSummary {
        ConsensusStatusSummary {
            chain_id: self.canonical_chain.chain_id.clone(),
            height: self.canonical_chain.height,
            finalized_count: self.finalized_total,
            genesis_unix_ms: self.canonical_chain.genesis_unix_ms,
            last_block_timestamp_ms: self.canonical_chain.last_block_timestamp_ms,
            last_block_header_hash: self.canonical_chain.last_block_header_hash,
            fast_beacon: self.canonical_chain.fast_beacon,
            latest_strong_beacon: self.canonical_chain.latest_strong_beacon,
            latest_strong_beacon_round: self.canonical_chain.latest_strong_beacon_round,
            beacon_window_blocks: self.canonical_chain.beacon_window_blocks,
            beacon_window_slots: self.canonical_chain.beacon_window_slots,
            beacon_buffer_count: self.canonical_chain.beacon_buffer.len(),
            proposal_lag_warnings_total: self
                .proposal_lag_warnings_total
                .load(std::sync::atomic::Ordering::Relaxed),
            total_supply_urta: self.canonical_chain.total_liquid_and_locked_supply_urta,
            total_gas_supply: self.canonical_chain.total_gas_supply,
            observed_equivocations: self.equivocations.len(),
            last_storage_commit: self.last_storage_commit.clone(),
            gas_quote: self.canonical_chain.next_block_gas_quote().ok(),
        }
    }

    /// Returns a clone of the shared lock-free `ChainAuthSnapshot` handle so HTTP RPC & micro-batch
    /// workers can verify `ML-DSA-65` / `ES256` / `dACME` signatures outside `Mutex<ConsensusState>`.
    pub fn auth_snapshot_handle(&self) -> Arc<RwLock<Arc<ChainAuthSnapshot>>> {
        Arc::clone(&self.auth_snapshot)
    }

    /// Reads the latest immutable `ChainAuthSnapshot` (`O(1)` `Arc` clone).
    pub fn current_auth_snapshot(&self) -> Arc<ChainAuthSnapshot> {
        self.auth_snapshot.read().unwrap().clone()
    }

    /// `O(log A)` single-account lookup for `/rpc/account/{id}` without cloning `ChainLedgerSnapshot`.
    pub fn account_state(&self, id: AccountId) -> Option<PasskeyAccountState> {
        self.canonical_chain.accounts.get(&id).cloned()
    }

    /// Verifies Passkey signature/nonce/ratchet rules for `tx` against the sender account alone,
    /// avoiding a full `ChainLedgerSnapshot` clone on every `POST /rpc/tx`.
    pub fn verify_passkey_tx(&self, tx: &SignedPasskeyTx) -> Result<(), String> {
        self.current_auth_snapshot()
            .verify_mempool_tx_admission(tx)
            .map(|_| ())
    }

    /// Configures whether synchronous verification forbids fallback to standalone `None` commitments.
    pub fn set_require_external_commitments(&mut self, required: bool) {
        self.require_external_commitments = required;
    }

    /// Attaches a monotonic wall-clock source (unix ms) for proposal timestamp selection and live
    /// `+5s` (`MAX_FUTURE_CLOCK_SKEW_MS`) future-skew vote gating (`RTA-BFT-CLOCK-BEACON-V1` §2.1).
    pub fn set_wall_clock(&mut self, clock: impl Fn() -> u64 + Send + Sync + 'static) {
        self.wall_clock_ms = Some(Arc::new(clock));
    }

    fn next_proposal_timestamp_ms(&self, parent_ts_ms: u64) -> u64 {
        let floor = parent_ts_ms.saturating_add(MIN_BLOCK_TIMESTAMP_STEP_MS);
        match &self.wall_clock_ms {
            Some(clock) => clock().max(floor),
            None => parent_ts_ms.saturating_add(SLOT_MS),
        }
    }

    /// Returns the number of finalized L1 blocks observed by this validator.
    pub fn finalized_count(&self) -> usize {
        self.finalized_total
    }

    /// Returns the retained finalized L1 entries in canonical order.
    pub fn finalized_entries(&self) -> Vec<FinalizedSimplexEntry> {
        self.finalized_log.to_vec()
    }

    /// Returns up to the last `n` retained finalized entries.
    pub fn finalized_tail(&self, n: usize) -> Vec<FinalizedSimplexEntry> {
        let start = self.finalized_log.len().saturating_sub(n);
        self.finalized_log[start..].to_vec()
    }

    /// Sets how many recent finalized blocks stay in memory (at least `1`); older ones are
    /// served from the QMDB archive.
    pub fn set_finalized_log_cap(&mut self, cap: usize) {
        self.finalized_log.max_entries = cap.max(1);
    }

    fn retained_entry(&self, height: u64) -> Option<&FinalizedSimplexEntry> {
        let first = self.finalized_log.first()?.height;
        let idx = usize::try_from(height.checked_sub(first)?).ok()?;
        self.finalized_log.get(idx).filter(|e| e.height == height)
    }

    /// Returns the retained finalized entry at `height`, if any.
    pub fn finalized_entry_at(&self, height: u64) -> Option<FinalizedSimplexEntry> {
        self.retained_entry(height).cloned()
    }

    /// Returns the finalized block at `height` if it is still in the in-memory window.
    pub fn finalized_info_at(&self, height: u64) -> Option<FinalizedBlockInfo> {
        self.retained_entry(height).map(FinalizedBlockInfo::from)
    }

    /// Consecutive retained finalized blocks from `from_height` for a catching-up peer, or `None`
    /// when `from_height` is outside the in-memory window (the QMDB archive serves older ones).
    pub fn finalized_range(&self, from_height: u64) -> Option<FinalizedRange> {
        let first = self.finalized_log.first()?.height;
        let start = usize::try_from(from_height.checked_sub(first)?).ok()?;
        let mut batch = BatchBuilder::default();
        for e in self.finalized_log.get(start..)? {
            let encoded_len = cbor2::serialized_size(&e.simplex_block)
                .ok()
                .and_then(|n| usize::try_from(n).ok())
                .unwrap_or(usize::MAX);
            let own_certificate =
                (e.certified_digest == e.digest).then_some(e.encoded_certificate.as_slice());
            if !batch.push(e.simplex_block.clone(), encoded_len, own_certificate) {
                break;
            }
        }
        batch.finish()
    }

    /// Returns all attributable Simplex equivocation proofs captured by this validator.
    pub fn observed_equivocations(&self) -> Vec<(MlDsa65PublicKey, SigningFraudEvidence)> {
        self.equivocations.clone()
    }

    /// Returns the latest four-pillar storage commit summary, if storage is attached.
    pub fn last_storage_commit(&self) -> Option<StorageCommitSummary> {
        self.last_storage_commit.clone()
    }

    /// Records the latest four-pillar storage commit summary.
    pub fn set_last_storage_commit(&mut self, summary: StorageCommitSummary) {
        self.inflight_paged_commits
            .retain(|(h, _, _, _, _)| *h > summary.height);
        self.last_storage_commit = Some(summary);
    }
    /// Installed only by the live validator. A speculative batch, failed
    /// commit or failed HeadMeta flush must never invoke the process hook.
    pub fn on_durable_upgrade(&mut self, handler: fn(u64)) {
        self.upgrade_halt = Some(handler);
    }

    /// Registers a oneshot fired once this validator has finalized at least `target_count` blocks.
    pub fn wait_for_finalized_count(
        &mut self,
        target_count: usize,
    ) -> oneshot::Receiver<FinalizedSimplexEntry> {
        let (tx, rx) = oneshot::channel();
        if self.finalized_total >= target_count {
            if let Some(last) = self.finalized_log.last().cloned() {
                tx.send_lossy(last);
                return rx;
            }
        }
        self.finality_waiters.push((target_count, tx));
        rx
    }

    /// Looks up a known block (verified, raw, or recently finalized) by digest for serving
    /// `RequestBlock` backfill.
    pub fn get_known_block(&self, digest: &Sha256Digest) -> Option<SimplexBlock> {
        self.verified_blocks
            .get(digest)
            .map(|c| c.simplex_block.clone())
            .or_else(|| self.received_raw.get(digest).cloned())
            .or_else(|| {
                self.finalized_log
                    .iter()
                    .rev()
                    .find(|e| e.digest == *digest)
                    .map(|e| e.simplex_block.clone())
            })
    }

    /// Restores canonical state from a persisted QMDB checkpoint after cold restart.
    /// `anchor_digest` is the Simplex digest of the finalized block the checkpoint was taken at;
    /// it becomes the finalized ancestor that later blocks are verified and committed on top of.
    pub fn is_signed_genesis(&self) -> bool {
        self.canonical_chain.threshold_accounting.signed_genesis
    }

    pub fn restore_checkpoint(&mut self, anchor_digest: Sha256Digest, snap: ChainLedgerSnapshot) {
        let mut restored_chain = self
            .template
            .instantiate_chain(&snap)
            .expect("restore_checkpoint failed to instantiate chain");
        restored_chain.cert_registry.mtc_logs =
            restored_chain.cert_registry.mtc_logs.to_frontier_only_clone();
        self.restore_checkpoint_chain(anchor_digest, restored_chain);
    }

    /// Directly installs an already-restored `Box<Chain>` on cold boot without an
    /// extra `O(N)` `export_ledger_snapshot()` + `instantiate_chain()` round-trip (`R2-MT-02`).
    pub fn restore_checkpoint_chain(
        &mut self,
        anchor_digest: Sha256Digest,
        mut restored_chain: Box<Chain>,
    ) {
        restored_chain.cert_registry.mtc_logs =
            restored_chain.cert_registry.mtc_logs.to_frontier_only_clone();
        let restored_height = restored_chain.height;
        let restored_ts = restored_chain.last_block_timestamp_ms;
        self.snapshots.retain(|d, _| *d == anchor_digest);
        self.snapshots.insert(
            anchor_digest,
            BlockAnchorMeta {
                height: restored_height,
                last_block_timestamp_ms: restored_ts,
            },
        );
        self.finalized_digests.clear();
        self.finalized_digests.insert(anchor_digest);
        self.tip_digest = anchor_digest;
        self.tip_epoch = self.validator_epoch.unwrap_or(self.tip_epoch);
        self.tip_view = 0;
        self.view_epoch = self.active_simplex_epoch();
        self.sync_view_cursor();
        self.finalized_total = usize::try_from(restored_height).unwrap_or(usize::MAX);
        let next_auth = Arc::new(ChainAuthSnapshot::from_chain(&restored_chain));
        self.mempool.zero_gas_cooldown_until.clear();
        if !self.mempool.is_empty() || !self.micro_batch_outbox.is_empty() {
            self.mempool
                .retain(|e| next_auth.verify_mempool_tx_admission(&e.tx).is_ok());
            self.mempool_seen = self.mempool.iter().map(|e| e.digest).collect();
            self.micro_batch_outbox
                .retain(|tx| self.mempool_seen.contains(&tx.signing_digest()));
            self.mempool_revision = self.mempool_revision.wrapping_add(1);
            self.emergency_mempool_revision = self.emergency_mempool_revision.wrapping_add(1);
        }
        *self.auth_snapshot.write().unwrap() = next_auth;
        self.inflight_paged_commits.clear();
        self.canonical_chain = restored_chain;
        self.publish_beacon_tip();
    }

    /// Temporarily steps `self.canonical_chain` forward from `self.tip_digest` along `0..k`
    /// unfinalized verified ancestors to `parent_digest` in `O(Δ log N)`, executes `f`, and
    /// unconditionally rolls back to `self.tip_digest` (`MT-01`).
    fn with_parent_chain<R>(
        &mut self,
        parent_digest: Sha256Digest,
        f: impl FnOnce(&mut Chain) -> Result<R, String>,
    ) -> Result<R, String> {
        let mut path = Vec::new();
        let mut cursor = parent_digest;
        while cursor != self.tip_digest {
            let cached = self
                .verified_blocks
                .get(&cursor)
                .ok_or("MISSING_PARENT_SNAPSHOT")?;
            let p_next = Sha256Digest::from(*cached.simplex_block.parent_digest);
            path.push((
                digest_bytes(&cursor),
                cached.state_delta.clone(),
                cached.ledger_block.header_hash(),
            ));
            cursor = p_next;
        }
        path.reverse();
        let mut undos = Vec::with_capacity(path.len());
        let mut apply_err: Option<String> = None;
        for (sd, delta, hh) in &path {
            match self.canonical_chain.apply_state_delta_reversible(delta, *hh, None) {
                Ok(u) => {
                    undos.push(u);
                    if let Err(e) = self
                        .canonical_chain
                        .advance_header_log_with_simplex_digest(sd)
                    {
                        apply_err = Some(e);
                        break;
                    }
                }
                Err(e) => {
                    apply_err = Some(e);
                    break;
                }
            }
        }
        if let Some(e) = apply_err {
            for prev_u in undos.into_iter().rev() {
                let _ = prev_u.rollback(&mut self.canonical_chain);
            }
            return Err(e);
        }
        let res = f(&mut self.canonical_chain);
        let mut rollback_err: Option<String> = None;
        for u in undos.into_iter().rev() {
            if let Err(e) = u.rollback(&mut self.canonical_chain) {
                if rollback_err.is_none() {
                    rollback_err = Some(e);
                }
            }
        }
        if let Some(e) = rollback_err {
            return Err(format!("SPECULATIVE_STATE_ROLLBACK_FAILED: {e}"));
        }
        res
    }

    fn proposer_account_for(&self, leader: &MlDsa65PublicKey) -> AccountId {
        self.template
            .validator_accounts
            .get(leader)
            .copied()
            .unwrap_or(AccountId::GATEWAY_PROPOSER)
    }

    /// Fallback proposal `block_entropy` used only in synthetic unsigned tests where the proposer
    /// account is not registered in `chain.accounts`; registered validators always derive
    /// stateless-seed `RANDAO` (`r_k`, `C_{k+1}`) and set `block_entropy = fast_beacon_h`.
    fn fallback_proposal_entropy(&self, epoch: u64, view: u64, parent: &Sha256Digest) -> [u8; 32] {
        let mut h = Sha3_256::new();
        h.update(b"RTA-SIMPLEX-ENTROPY-V2|");
        h.update(*self.randao_master_seed);
        h.update(epoch.to_be_bytes());
        h.update(view.to_be_bytes());
        h.update(parent.as_ref());
        h.finalize().into()
    }

    /// The startup roster epoch is a floor until the finalized tip catches up.
    pub fn active_simplex_epoch(&self) -> u64 {
        self.validator_epoch
            .map_or(self.tip_epoch, |epoch| epoch.max(self.tip_epoch))
    }

    /// Bind RPC lookup to the same roster epoch as the running engine,
    /// including immediately after a cold restart with an empty live tip.
    pub fn set_validator_epoch(&mut self, epoch: u64) {
        self.validator_epoch = Some(epoch);
        self.view_epoch = self.active_simplex_epoch();
        self.current_view = 0;
        self.announced_blocks.clear();
        self.sync_view_cursor();
    }

    /// Returns the strictly sorted L1 Simplex validator public keys (`1,952 B` each) for building
    /// portable `simplex-mldsa65-v1` light-client proofs (`B10`, `B11`, `R2-TB-04`).
    pub fn validator_pks_sorted(&self) -> Vec<[u8; PK_BYTES]> {
        (*self.cached_validator_pks_sorted).clone()
    }

    /// Zero-allocation access to `(validator_set_digest, sorted_pks, wire_pks)` (`Task 4.2`).
    pub(crate) fn validator_roster_cached(
        &self,
    ) -> ([u8; 32], Arc<Vec<[u8; PK_BYTES]>>, Arc<Vec<ByteBuf>>) {
        (
            self.cached_validator_set_digest,
            Arc::clone(&self.cached_validator_pks_sorted),
            Arc::clone(&self.cached_validator_pks_wire),
        )
    }

    /// Returns the newest in-memory self-certified finalized block strictly above `min_after_height`
    /// in `epoch` (`certified_digest == digest && !encoded_certificate.is_empty()`).
    pub fn latest_in_memory_self_certified_cut(
        &self,
        min_after_height: u64,
        epoch: u64,
    ) -> Option<FinalizedBlockInfo> {
        self.finalized_log
            .iter()
            .rev()
            .find(|e| {
                e.height > min_after_height
                    && e.simplex_block.epoch == epoch
                    && e.digest == e.certified_digest
                    && !e.encoded_certificate.is_empty()
            })
            .map(FinalizedBlockInfo::from)
    }

    /// Collects the consecutive finalized successor blocks from `target_height + 1` up to the
    /// block matching `certified_digest` so offline light clients can verify descendant-certified
    /// finality (`B10`, `B11`).
    pub fn finalized_ancestry_suffix(
        &self,
        target_height: u64,
        target_digest: Sha256Digest,
        certified_digest: Sha256Digest,
    ) -> Option<Vec<SimplexBlock>> {
        if target_digest == certified_digest {
            return Some(Vec::new());
        }
        let mut suffix = Vec::new();
        let mut expected_h = target_height.saturating_add(1);
        for entry in self.finalized_log.iter() {
            if entry.height < expected_h {
                continue;
            }
            if entry.height != expected_h {
                return None;
            }
            suffix.push(entry.simplex_block.clone());
            if entry.digest == certified_digest {
                return Some(suffix);
            }
            expected_h = expected_h.saturating_add(1);
        }
        None
    }

}

/// Commonware `simplex` `Automaton` + `CertifiableAutomaton` + `Relay` + `Reporter` for one RTA
/// validator node.
#[derive(Clone)]
pub struct SimplexAutomaton<S: P2pSender<Name = MlDsa65PublicKey>> {
    pub state: Arc<Mutex<ConsensusState>>,
    backfill_sender: Arc<Mutex<S>>,
    archive: Option<ArchiveSender>,
    use_storage_commitments: bool,
    slot_timer: Option<Arc<dyn Fn(u64) -> Pin<Box<dyn Future<Output = ()> + Send>> + Send + Sync>>,
    pace_proposals: bool,
    pub(crate) prebuilt_next: Arc<Mutex<Option<PrebuiltNextProposal>>>,
    prebuilt_hits: Arc<std::sync::atomic::AtomicU64>,
    prebuild_tx: Option<Arc<Mutex<futures::channel::mpsc::Sender<(u64, u64, Sha256Digest)>>>>,
    /// Runs proposals, verifications and block fetches outside the consensus voter's loop.
    background: Option<admission::Background>,
    /// Our latest proposal that peers have already been sent.
    announced: Arc<Mutex<Option<Sha256Digest>>>,
}

/// Tuning parameters for a RTA Commonware `simplex` L1 validator engine.
#[derive(Clone, Debug)]
pub struct SimplexTimingConfig {
    pub epoch: u64,
    pub leader_timeout: Duration,
    pub certification_timeout: Duration,
    pub timeout_retry: Duration,
    pub fetch_timeout: Duration,
    pub skip_timeout: Duration,
    pub view_retention: u64,
}

impl Default for SimplexTimingConfig {
    /// Production defaults matching RTA's `2.0 s` slot budget (`RFC-001` §4.1).
    fn default() -> Self {
        Self {
            epoch: 0,
            leader_timeout: Duration::from_millis(600),
            certification_timeout: Duration::from_millis(1_400),
            timeout_retry: Duration::from_secs(4),
            fetch_timeout: Duration::from_millis(500),
            skip_timeout: Duration::from_secs(6),
            view_retention: 64,
        }
    }
}

pub use admission::{BeaconShuffledElector, BeaconShuffledElectorConfig};

/// Starts a Commonware `simplex::Engine` parameterized over an explicit [`Strategy`] (`Rayon` in
/// `rta-validator`, `Sequential` in deterministic simulations, `RFC-002 §7.2`).
#[allow(clippy::too_many_arguments)]
pub fn start_simplex_engine_with_strategy<E, ST, B, SV, RV, SC, RC, SR, RR, SB>(
    mut context: E,
    partition: String,
    scheme: MlDsa65SimplexScheme,
    strategy: ST,
    page_cache: CacheRef,
    blocker: B,
    automaton: SimplexAutomaton<SB>,
    genesis_digest: Sha256Digest,
    timing: &SimplexTimingConfig,
    votes: (SV, RV),
    certs: (SC, RC),
    resolver: (SR, RR),
) -> Handle<()>
where
    E: Clock + CryptoRng + Spawner + Storage + Metrics,
    ST: Strategy,
    B: Blocker<Name = MlDsa65PublicKey>,
    SV: P2pSender<Name = MlDsa65PublicKey>,
    RV: P2pReceiver<Name = MlDsa65PublicKey>,
    SC: P2pSender<Name = MlDsa65PublicKey>,
    RC: P2pReceiver<Name = MlDsa65PublicKey>,
    SR: P2pSender<Name = MlDsa65PublicKey>,
    RR: P2pReceiver<Name = MlDsa65PublicKey>,
    SB: P2pSender<Name = MlDsa65PublicKey>,
{
    let automaton = automaton
        .with_background(context.child("automaton"))
        .with_prebuild_worker(context.child("prebuild"));
    let elector = BeaconShuffledElectorConfig::from_scheme(&scheme);
    let (votes, certs, blocker) = gossip::start_announced_certificate_relay(
        &mut context,
        &scheme,
        strategy.clone(),
        timing.epoch,
        votes,
        certs,
        blocker,
    );
    let cfg = simplex::Config {
        scheme,
        elector,
        blocker,
        automaton: automaton.clone(),
        relay: automaton.clone(),
        reporter: automaton,
        track_historical_votes: true,
        strategy,
        partition,
        mailbox_size: NZUsize!(1024),
        epoch: Epoch::new(timing.epoch),
        floor: simplex::Floor::Genesis(genesis_digest),
        // Bound startup peak memory for 43-of-64 ML-DSA-65 certificates (~142 KiB each):
        // 16 views/section keeps per-section replay buffers under ~5 MiB while reducing file count 16x.
        views_per_section: NZU64!(16),
        replay_buffer: NZUsize!(256 * 1024),
        write_buffer: NZUsize!(256 * 1024),
        page_cache,
        leader_timeout: NonZeroDuration::new(timing.leader_timeout)
            .expect("leader_timeout must be non-zero"),
        certification_timeout: timing.certification_timeout,
        timeout_retry: NonZeroDuration::new(timing.timeout_retry)
            .expect("timeout_retry must be non-zero"),
        view_retention: ViewDelta::new(timing.view_retention),
        skip: SkipPolicy::Enabled {
            timeout: timing.skip_timeout,
            budget: SkipBudget::Participants,
        },
        fetch_timeout: NonZeroDuration::new(timing.fetch_timeout)
            .expect("fetch_timeout must be non-zero"),
        fetch_retry_delay: Duration::from_millis(100),
        // A validator that lacks a certified block asks for it (`fetch_block`). Forwarding would
        // have every validator send the next leader a copy.
        forward: ForwardPolicy::Disabled,
    };
    let engine = simplex::Engine::new(context, cfg);
    engine.start(votes, certs, resolver)
}

/// Starts a complete Commonware `simplex::Engine` using `Sequential` strategy (simulation default).
#[allow(clippy::too_many_arguments)]
pub fn start_simplex_engine<E, B, SV, RV, SC, RC, SR, RR, SB>(
    context: E,
    partition: String,
    scheme: MlDsa65SimplexScheme,
    blocker: B,
    automaton: SimplexAutomaton<SB>,
    genesis_digest: Sha256Digest,
    timing: &SimplexTimingConfig,
    votes: (SV, RV),
    certs: (SC, RC),
    resolver: (SR, RR),
) -> Handle<()>
where
    E: Clock + CryptoRng + Spawner + Storage + Metrics,
    B: Blocker<Name = MlDsa65PublicKey>,
    SV: P2pSender<Name = MlDsa65PublicKey>,
    RV: P2pReceiver<Name = MlDsa65PublicKey>,
    SC: P2pSender<Name = MlDsa65PublicKey>,
    RC: P2pReceiver<Name = MlDsa65PublicKey>,
    SR: P2pSender<Name = MlDsa65PublicKey>,
    RR: P2pReceiver<Name = MlDsa65PublicKey>,
    SB: P2pSender<Name = MlDsa65PublicKey>,
{
    let page_cache = CacheRef::new(
        commonware_runtime::buffer::paged::page_size(4_096),
        NZUsize!(256),
    );
    start_simplex_engine_with_strategy(
        context,
        partition,
        scheme,
        Sequential,
        page_cache,
        blocker,
        automaton,
        genesis_digest,
        timing,
        votes,
        certs,
        resolver,
    )
}

fn matches_finalized_ledger(
    verifier: &MlDsa65SimplexScheme,
    entry: &FinalizedSimplexEntry,
) -> bool {
    let first = &entry.simplex_block;
    let l = &entry.ledger_block;
    let Ok(rec_txs) = first.reconstruct_txs() else {
        return false;
    };
    let Ok(rec_sysops) = first.reconstruct_system_ops() else {
        return false;
    };
    if first.header.is_some() {
        if first.verify_envelope(verifier, &l.chain_id, false).is_err()
            || !first.matches_ledger_roots(l)
        {
            return false;
        }
    } else if !first.canonical_txs.is_empty()
        || !first.canonical_sys_ops.is_empty()
        || first.detached_witnesses.is_some()
    {
        return false;
    }
    if entry.digest != first.digest()
        || (entry.epoch, entry.view, entry.height) != (first.epoch, first.view, first.height)
        || first.view <= first.parent_view
        || l.height != first.height
        || l.timestamp_unix_ms != first.timestamp_unix_ms
        || l.block_entropy != *first.block_entropy
        || l.pos_seal.proposer_account != first.proposer_account
        || l.pos_seal.randao_reveal != first.randao_reveal
        || l.pos_seal.next_randao_commit != first.next_randao_commit
        || l.txs != rec_txs
        || l.system_ops != rec_sysops
        || l.block_state_root != *first.expected_block_state_root
        || l.header_hash() != *first.expected_header_hash
        || l.recompute_state_root() != l.block_state_root
        || verify_block_body_and_invariants(l, None).is_err()
    {
        return false;
    }
    true
}

/// Helper verifying that a [`FinalizedSimplexEntry`]'s `MlDsa65Certificate` passes independent
/// FIPS 204 quorum verification under `verifier` (used by L2 `rta-signer`s & light clients).
/// The entry's `digest`, `epoch`, `view` and `height` must all match its Simplex block. Only
/// entries finalized by their own certificate (`certified_digest == digest`) verify on their own;
/// an ancestor's certificate finalizes the descendant `certified_digest`.
pub fn verify_finalized_simplex_entry(
    verifier: &MlDsa65SimplexScheme,
    entry: &FinalizedSimplexEntry,
) -> bool {
    verify_finalized_ancestry(verifier, entry, &[])
}

/// Verifies indirect descendant-certified finality in `O(log N)` (`< 2 µs`, zero intermediate
/// full blocks!) using an RFC 9162 `L1HeaderTiledLog` [`SimplexAncestryProof`] (`RFC-004` §3.1).
pub fn verify_finalized_header_ancestry(
    verifier: &MlDsa65SimplexScheme,
    entry: &FinalizedSimplexEntry,
    ancestry_proof: Option<&SimplexAncestryProof>,
) -> bool {
    if !matches_finalized_ledger(verifier, entry) {
        return false;
    }
    let first = &entry.simplex_block;
    let target_hdr = first.effective_simplex_header();
    match ancestry_proof {
        None => {
            entry.digest == entry.certified_digest
                && verify_header_finalization(verifier, &target_hdr, &entry.certificate)
        }
        Some(proof) => {
            let cert_digest = Sha256Digest::from(proof.certified_header.simplex_digest());
            cert_digest == entry.certified_digest
                && (proof.certified_header.proposer_validator_idx as usize)
                    < verifier.participants().len()
                && proof.verify_target(&target_hdr).is_ok()
                && verify_header_finalization(verifier, &proof.certified_header, &entry.certificate)
        }
    }
}

/// The certificate may name a descendant.
pub fn verify_finalized_ancestry(
    verifier: &MlDsa65SimplexScheme,
    entry: &FinalizedSimplexEntry,
    suffix: &[SimplexBlock],
) -> bool {
    if !matches_finalized_ledger(verifier, entry) {
        return false;
    }
    let first = &entry.simplex_block;
    let mut prev = first;
    for next in suffix {
        if (first.header.is_some()
            && next
                .verify_envelope(verifier, &first.chain_id, false)
                .is_err())
            || next.epoch != prev.epoch
            || next.view <= prev.view
            || next.parent_view != prev.view
            || prev.height.checked_add(1) != Some(next.height)
            || next.timestamp_unix_ms <= prev.timestamp_unix_ms
            || *next.parent_digest != digest_bytes(&prev.digest())
        {
            return false;
        }
        prev = next;
    }
    let digest = prev.digest();
    digest == entry.certified_digest
        && verify_finalization(verifier, prev, digest, &entry.certificate)
}

#[cfg(test)]
mod tests;
