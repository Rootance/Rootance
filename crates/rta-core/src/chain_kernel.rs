//! Rootance Sovereign Self-Sustaining PoS-BFT PKI Chain Kernel (E-RoT `v0.5.0`).
//!
//! ## Equilibrium Root-of-Trust (E-RoT) Tokenomics & Architecture
//! 1. **Service-Staked PoS-BFT (Five-Pool Proof-of-Service)**: Block production and finality are
//!    secured by `RTA`-staked L1 validators & L2 threshold-HSM signers performing useful PKI work.
//!    Block emission `R_base(h) + α · EMA_30d(burn)` splits **35% L1 Validators & dACME / 40% L2
//!    Threshold-HSM Signers & `PQ-TKD` / 15% MTC-CT Archive & Independent Mirrors / 7% Compliance
//!    Audit Treasury (`TREASURY_POOL`, hard cap `<= 10%`) / 3% PKI Misissuance Insurance Pool
//!    (`INSURANCE_POOL`, capped at `5%` of total supply — overflow is auto-burned!)**, plus
//!    on-chain validator **slashing** (50% burned, 50% `INSURANCE_POOL`).
//! 2. **Dual-Layer Zero-Oracle One-Hop `Gas` Engine**:
//!    - **Symmetric Account Balances**: **`minted_gas`** (1-hop transferable, minted via 100%
//!      permanent `RTA` burn in `BurnRtaForGas`) and **`received_gas`** (0-hop consume-only,
//!      received via `TransferGas`; spent **before** `minted_gas`). Zero reverse `Gas -> RTA`
//!      redemption and zero privileged `Sponsor` role.
//!    - **Lower Layer (`r_reserve`)**: BFT validator stake-weighted 50% median reserve price
//!      (`SetReserveGasRateVote` — Passkey-signed on-chain tx usable directly from a mobile
//!      operator app with zero SSH / zero daemon restart!), clamped `±12.5%` per 24h epoch.
//!    - **Dynamic Layer (Stock-Flow Dual-Pressure)**: Every 1h window (`1,800` blocks), effective
//!      demand adds liquid `Gas` overhang pressure `max(0, liquid_gas - 24 × target) / 8` to
//!      `max(minted, consumed)`, eliminating exact-target silent hoarding attacks; `mint_rate_urta`
//!      is bounded by `[r_reserve, MAX_GAS_MINT_RATE_URTA]`, `±12.5%` per window, and a `2×`
//!      per-window mint cap.
//!    - **Security-Aligned Pricing Matrix**: `1` light state, `2` short-lived (7d) MTC, `5` 90d
//!      MTC / `PQ-ICCSA`, **`0` revocation (prepaid at issuance!)**, `50` `PQ-TKD`, `80` 7d
//!      threshold X.509, `120` 90d threshold X.509.
//! 3. **Smooth Exponential Emission + Elastic Burn Recycling + Tiered Staking**:
//!    - Smooth 30-day integer exponential decay (`1.50 -> 0.25 RTA/block`, `T_½ ≈ 2.5 years`, zero
//!      halving-day cliffs) plus `α = 25%` 30-day EMA burn recycling (75% net permanently burned;
//!      strictly anti-self-dealing). Long-run supply is dynamically bounded by burn vs low tail.
//!    - Tiered unbonding cooldowns: **14 days** for L1/delegated stake, **28 days** for L2
//!      threshold-HSM signer bonds (`l2_signer_bond_urta`). Fiat / USDC billing lives strictly off-chain.
//!
//! ## Security Fixes over v0.2.1
//! - **Real NIST P-256 ECDSA (`p256`)** for `COSE -7 (ES256)` Passkeys (no more SHA-256 secret tag).
//! - **Corrected `RFC 9964`** citation for `COSE -49 (ML-DSA-65)` (was mis-cited as `RFC 9864`).
//! - **Complete length-prefixed `signing_digest(chain_id)`** covering every byte of every payload
//!   variant (including `new_cred.alg`, `new_cred.public_key_bytes`, `subject_pk`, full `ciphertext`,
//!   and `tpk`).
//! - **Complete `pq_lock` quantum ratchet**: Once enabled, `COSE -7 (ES256)` is permanently barred
//!   from **ALL** state-mutating operations (transfers, unbonding, `TKD`, X.509 issuance, rotation).
//! - **On-chain `dACME` quorum enforcement** inside `RequestThresholdX509Cert` for EVERY DNS SAN.
//! - **Atomic transactional block execution** (rollback on any failed transaction, zero partial
//!   mutation, checked `u64` arithmetic everywhere).
//! - **Comprehensive `block_state_root`** (SMT-CT + accounts + txs + pending syscalls + receipts +
//!   supply/burn) + standalone **`verify_finalized_block()`**.
//! - **90-day leaf validity** (`<= 100-day` Chrome 2027 cap), **126-bit random serials**, pure
//!   `serverAuth` EKU, and **OS CSPRNG** (`os_seeded_rng()`).

pub use crate::account_id::{
    canonicalize_public_key_bytes, derive_account_id, serde_u128_nonce, try_derive_user_account_id,
    validate_canonical_public_key_bytes, verify_user_account_derivation, AccountId,
    AccountIdDeriver, AccountIdError,
};
use crate::clock::{
    emission_slots, unix_now_ms, wall_slot, wall_slot_emission_slots, ChainClock, SLOT_MS,
};
use crate::committee::{
    compute_reshare_selftest_digest, compute_slash_amount_urta, fraud_proof_replay_key,
    validate_committee_membership_for_slot,
    validate_endpoint_hint, validate_ml_kem_768_ek, verify_sign_dispute_proof,
    verify_signing_fraud_evidence_full, CommitteeEpochPhase, CommitteeEpochState,
    L2SignerRegistration, Plonky3ReshareProofVerifier, ReshareComplaintRecord, ReshareDealingRecord,
    ReshareProofVerifier, ReshareSession, SigningDisputeSession, ThresholdKeySlot,
    HIGH_BITS_ADJACENT_MIN_COEFFS, RESHARE_ACCUMULATE_WINDOW_BLOCKS,
    RESHARE_COMPLAINT_RESPONSE_BLOCKS, RESHARE_COMPLAINT_WINDOW_BLOCKS,
    RESHARE_DEALING_WINDOW_BLOCKS, RESHARE_SELFTEST_WINDOW_BLOCKS, SIGNING_DISPUTE_WINDOW_BLOCKS,
    SLASH_BPS_COMPLAINT_FAULT, SLASH_BPS_SIGNING_FRAUD,
};
use crate::dkg::PqKeyTranscript;
use crate::fast_plane::{
    ConsensusBlockSignature, ConsensusPublicKey, ConsensusPurpose, ConsensusSession,
    FastConsensusPlane,
};
use crate::identity::{
    authorize_identity_claim, authorize_tkd_verified_domain_extraction_at_time,
    IdentityRegistration,
};
use crate::rewards::{StakingRewardBalance, StakingRewardLedger};
use crate::stake::{StakeHeader, StakeKey, StakeRow, StakeRows, StakeTime};
pub use crate::state_delta::{
    acct_state_key, beacon_batch_state_key, beacon_buf_state_key, beacon_round_state_key,
    cert_state_key, comm_state_key, dacme_roster_state_key, dacme_state_key,
    decode_state_db_entry, deleg_state_key, fold_standalone_append_root, global_state_key,
    ident_state_key, receipt_state_key,
    rvote_state_key, signer_state_key, slash_state_key, state_db_key, syscall_state_key,
    sysop_state_key, timelock_utc_key_scoped_state_key, timelock_utc_state_key,
    tsa_digest_state_key, verify_standalone_v8_state_proof, tkd_directory_state_key,
    tkd_master_state_key, BeaconNamespaceEntry, BeaconSeedCommitmentRecord, DecodedStateEntry,
    ExternalBlockCommitments, GenesisStaticAnchor, GlobalEconomicsState, PersistedCertState,
    PublicTimelockKeyRecord, StateDelta, StateTree, StrongBeaconRecord, TimestampAnchorRecord, V8StateProof,
    TkdDirectoryEntry, TkdDirectorySummary, TkdMasterRecord, MAX_ACTIVE_TKD_MASTERS,
    MAX_TKD_DIRECTORY_MASTERS, NS_BEACON, NS_BEACON_BUF,
};
use crate::state_tree::TrackedMap;
use crate::system_ops::{compute_system_ops_root, GatewayFeeRecord, SystemOp};

/// Bounded finality window (`64` blocks, `~2 min` at 2 s slots) during which a quorum-signed
/// multi-master `TransitionTkdMasterStatus` operation remains valid after `signed_height`.
pub const TKD_MASTER_OP_HEIGHT_WINDOW_BLOCKS: u64 = 64;
pub use crate::block::{
    build_tx_inclusion_proof, compute_receipts_subtree_root, compute_tx_subtree_root,
    tx_id_leaf_hash, verify_block_body_and_invariants, verify_block_body_and_invariants_with_clock,
    verify_canonical_sysops_root, verify_finalized_block, verify_tx_inclusion_proof,
    BlockAccountingInputs, CanonicalSysOpEntry, CanonicalTxEntry, CanonicalTxPayload,
    DetachedWitnessBundle, FinalizedBlockSummary, FinalizedPublicBlock, ServiceStakedPosSeal,
    SimplexAncestryProof, SimplexHeader, StateRootInputs, StoredCanonicalBlock, SysOpWitnessEntry,
    TxWitnessEntry, SIMPLEX_HEADER_VERSION,
};
use crate::block::{block_tx_digests, hash_digest_list, replay_mismatch};
use crate::csr::verify_and_extract_x509_cert_serial_and_pk;
use crate::mtc_plants::{
    cert_smt_key, l1_header_leaf_hash, CertLifecycleStatus, CertRegistryLedger,
    CertRegistryOverlay, CertRegistrySnapshot, CertRegistryWrite, CtCertRecord, Hash256, MapRead,
    MapWrite, MtcCaTrack, MtcLogEntry, MtcSingleLogFrontier, OverlayMap, OverlaySet,
    RewardLedgerOverlay, TbsCertLogEntryParams, CHROME_CQRP_SHORTLIVED_BLOCKS,
    DEFAULT_LEAF_VALIDITY_BLOCKS, RTA_DEFAULT_PEN,
};
use crate::p2p_node::{
    choose_live_signers, is_safe_acme_dns_identifier, slot_nonce_manifest_digest, slot_w1_digest,
    NetworkedP2pCluster, PrivateOnlineSignClusterOutcome, ReplicaFailure, WirePairwiseMaskOpening,
    WirePoly, WireSigShareBundle, TKD_BASE_SESSION_LIMIT,
};
use crate::pki_chain::{DAcmeReplicaAttestation, RootTrack};
use crate::pq_tkd::{
    AggregatedEncryptedTkdShare, PqTransportPublicKey, PqTkdCiphertext,
    PqTkdMasterPublicKey, TkdIdentityScope,
};
use crate::ring::{
    compute_c_tilde, compute_mu, compute_tr, expand_a, high_bits_adjacent_count, high_bits_vec,
    mat_vec_mul, mod_q, os_seeded_rng, pk_decode, poly_mul, sample_in_ball, w1_decode, Poly,
    CTILDE_BYTES, D as MLDSA_D, K, L, PK_BYTES, SIG_BYTES, W1_BYTES,
};
use crate::shamir::{inv_mod_q, lagrange_coefficients, validate_signer_set, NodeId};
use crate::stash::PreSignatureBundlePublic;
use crate::time_util::{
    format_x509_time_from_unix, parse_x509_time,
};
use crate::x509::{
    assemble_x509_certificate_der, encode_spki_ml_dsa_65, validate_subscriber_revocation_reason,
    DistinguishedName, REVOCATION_REASON_SUPERSEDED,
};
use cbor2::Cbor;
use cose2::{iana as cose_iana, Error as CoseError, Key as CoseKey, Label as CoseLabel, Sign1Message};
use fips204::ml_dsa_65;
use fips204::traits::{SerDes, Signer as FipsSigner, Verifier as FipsVerifier};
use p256::ecdsa::signature::{Signer as P256Signer, Verifier as P256Verifier};
use p256::ecdsa::{
    Signature as P256Signature, SigningKey as P256SigningKey, VerifyingKey as P256VerifyingKey,
};
use p256::Sec1Point;
use rand_chacha::ChaCha20Rng;
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use serde_bytes::{ByteArray, ByteBuf};
use sha2::Sha256;
use sha3::Sha3_256;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Arc;

mod account;
pub use account::*;
mod beacon;
pub use beacon::*;
mod dacme;
mod execution;
mod economics;
pub use economics::*;
mod gateway;
pub use gateway::*;
pub mod paged_cache;
mod presig;
pub(crate) use presig::PresigCoordinator;
mod simplex;
mod snapshot;
pub use snapshot::*;
mod state;
mod syscalls;
pub use syscalls::*;
#[cfg(test)]
mod tests;
#[cfg(test)]
pub(crate) use tests::test_account_template;
mod transaction;
pub use transaction::*;
mod undo;
use undo::LedgerUndo;
mod tkd;
pub use tkd::*;

pub const DEFAULT_CHAIN_ID: &str = "rta-sovereign-devnet-5";

/// Rebinding a non-DNS identity supersedes the active record in the registry,
/// including a Track B leaf. DNS-only ACME registrations are independent.
pub fn supersede_identity_record<T: CertRegistryWrite, R: MapRead<String, IdentityRegistration>>(
    smt: &mut T,
    registry: &R,
    identity_uri: &str,
    revocation_utc: &str,
    height: u64,
) -> Result<bool, String> {
    Ok(
        supersede_identity_record_key(smt, registry, identity_uri, revocation_utc, height)?
            .is_some(),
    )
}

pub(crate) fn supersede_identity_record_key<
    T: CertRegistryWrite,
    R: MapRead<String, IdentityRegistration>,
>(
    smt: &mut T,
    registry: &R,
    identity_uri: &str,
    revocation_utc: &str,
    height: u64,
) -> Result<Option<Hash256>, String> {
    let Some(prev) = registry.map_get(identity_uri) else {
        return Ok(None);
    };
    let key: Hash256 = *prev.record_key;
    let active_identity_record = smt.cert_get(&key).is_some_and(|r| {
        r.status == CertLifecycleStatus::Active && !identity_uri.starts_with("dns:")
    });
    if !active_identity_record {
        return Ok(None);
    }
    smt.cert_revoke_at(&key, REVOCATION_REASON_SUPERSEDED, revocation_utc, height)
        .map_err(|e| e.to_string())?;
    Ok(Some(key))
}

/// Inserts / updates the registry entry for `identity_uri` (keeps `registered_height` while the
/// owner is unchanged).
pub fn bind_identity<W: MapWrite<String, IdentityRegistration>>(
    registry: &mut W,
    identity_uri: &str,
    owner: AccountId,
    record_key: Hash256,
    height: u64,
) {
    let registered_height = registry
        .map_get(identity_uri)
        .filter(|r| r.owner == owner)
        .map(|r| r.registered_height)
        .unwrap_or(height);
    registry.map_insert(
        identity_uri.to_string(),
        IdentityRegistration {
            owner,
            record_key: ByteArray::new(record_key),
            registered_height,
            updated_height: height,
        },
    );
}

/// Full blocks (with their finality signatures) kept in memory.
pub const MAX_FULL_BLOCKS_IN_MEMORY: usize = 128;
/// Block summaries kept in memory and in `state.cbor` (oldest pruned first, in batches).
pub const MAX_BLOCK_SUMMARIES: usize = 65_536;
/// Completed syscall receipts kept (oldest `call_id` pruned first).
pub const MAX_COMPLETED_RECEIPTS: usize = 65_536;
/// Vec-backed histories are pruned in batches so pruning stays amortized O(1) per block.
pub const RETENTION_PRUNE_BATCH: usize = 4_096;

/// Maximum number of Passkey credentials bound to one account.
pub const MAX_PASSKEY_CREDENTIALS: usize = 16;
/// Maximum `dACME` attestations accepted in one transaction payload.
pub const MAX_DACME_ATTESTATIONS_PER_TX: usize = 64;

/// BFT quorum of an `n`-member committee: `n - f` with `f = floor((n - 1) / 3)`, i.e. `2f + 1`
/// when `n = 3f + 1` (`9` of `13`, `11` of `16`, `43` of `64`). Any two quorums share at least
/// `f + 1` members, so at least one honest one, and a quorum stays reachable with `f` members
/// offline. An empty committee yields `1`, so an unconfigured attestor set fails closed.
pub const fn bft_quorum(n: usize) -> usize {
    if n == 0 {
        1
    } else {
        n - (n - 1) / 3
    }
}

/// Everything a block producer hands to `seal_block` (ledger state already committed).
struct BlockSealInputs {
    /// The witness root cannot be reconstructed after pruning.
    canonical_header_digest: Option<Hash256>,
    proposer_account: AccountId,
    new_height: u64,
    economic_epoch: u64,
    timestamp_unix_ms: u64,
    prev_block_hash: Hash256,
    /// User transactions (transaction blocks) ...
    txs: Vec<SignedPasskeyTx>,
    /// ... or the settled gateway fees (gateway-operation blocks).
    gateway_fees: Vec<GatewayFeeRecord>,
    block_entropy: Hash256,
    delivered_receipts: Vec<ThresholdSyscallReceipt>,
    gas_minted: u64,
    gas_consumed: u64,
    gas_refunded: u64,
    gas_mint_burned_urta: u64,
    gas_mint_rate_urta: u64,
    reserve_rate_urta: u64,
    emission_slots: u64,
    settlement: PoolSettlement,
    randao_reveal: Hash256,
    next_randao_commit: Hash256,
    note: String,
}

/// Maximum length of a `PQ-TKD` identity suffix (`CallAppVaultDerive`, `/pki/tkd/derive`).
pub const MAX_TKD_IDENTITY_SUFFIX_BYTES: usize = 128;
/// Maximum `PQ-TKD` encrypted payload carried inside a queued syscall / HTTP request.
pub const MAX_TKD_PAYLOAD_BYTES: usize = 64 * 1024;

/// Allocates the next on-chain syscall `call_id`. On-chain call IDs share the replicas' TKD
/// session tombstone space with gateway sessions (`GATEWAY_TKD_SESSION_NAMESPACE`, bit 63) and
/// leave bits `56..=62` free for retry attempts (`TKD_RETRY_SHIFT`), so the two origins and
/// their retries can never collide.
fn allocate_call_id(next: &mut u64) -> Result<u64, String> {
    let id = *next;
    if id == 0 || id >= TKD_BASE_SESSION_LIMIT {
        return Err("CALL_ID_SPACE_EXHAUSTED: on-chain syscall id outside the chain namespace".into());
    }
    *next = id + 1;
    Ok(id)
}

/// Upper bound on pre-signature bundles consumed by one P2P threshold signing request
/// (leaves 8 full FIPS 204 rejection attempts even after `f = 4` sequential replica failures).
pub const MAX_P2P_SIGN_ATTEMPTS: usize = 12;

pub struct Chain {
    pub chain_id: String,
    pub height: u64,
    pub total_liquid_and_locked_supply_urta: u64,
    pub cumulative_burned_urta: u64,
    pub cumulative_slashed_urta: u64,
    /// Sum of spendable Gas and locked storage bonds across all accounts.
    pub total_gas_supply: u64,
    /// Cumulative `Gas` minted since genesis (via permanent `RTA` burns or devnet faucet).
    pub cumulative_gas_minted: u64,
    /// Cumulative `Gas` consumed across finalized blocks & gateway operations since genesis.
    pub cumulative_gas_consumed: u64,
    /// Cumulative prepaid `Gas` refunded by `SyscallFailed` receipts since genesis.
    pub cumulative_gas_refunded: u64,
    /// Dual-layer zero-oracle dynamic `RTA -> Gas` burn-rate controller (`r_reserve` + Stock-Flow).
    pub gas_rate: GasRateState,
    /// Rolling 30-day EMA tracker for demand-elastic burn recycling (`α = 25%`).
    pub emission_ema: EmissionEmaState,
    /// On-chain Passkey-signed validator `r_reserve` votes (`validator_account -> uRTA/Gas`).
    pub reserve_rate_votes: BTreeMap<AccountId, u64>,
    pub accounts: IndexedAccounts,
    pub signer_pool_account: AccountId,
    pub archive_pool_account: AccountId,
    /// On-chain Compliance Audit Treasury funded by 7% of block emission (hard cap `<= 10%`).
    pub treasury_pool_account: AccountId,
    /// On-chain PKI Misissuance Insurance Pool funded by 3% emission (capped at 5% supply) + 50% slashing.
    pub insurance_pool_account: AccountId,
    /// Maps certificate `serial_be` -> owning `AccountId` (authorizes on-chain `RevokeCert`).
    pub cert_owners: TrackedMap<Vec<u8>, AccountId>,
    /// How heights advance ([`ChainClock::WallClock`] on the gateway, manual in tests).
    pub clock: ChainClock,
    /// Timestamp (UNIX ms) of the last finalized block.
    pub last_block_timestamp_ms: u64,
    /// Pending staking rewards of the 35% validator pool and the 40% L2 signer pool.
    pub staking_rewards: StakingRewardLedger,
    /// 35% validator / delegator reward reserve (`AccountId::VALIDATOR_POOL`).
    pub validator_pool_account: AccountId,
    /// Journal of gateway system operations applied since the last block (see
    /// [`crate::system_ops`]); drained into the next sealed block.
    pub pending_system_ops: Vec<SystemOp>,
    /// On-chain identity registry (`identity_uri -> owner + current SMT-CT record`), shared by
    /// `RegisterMtcCert`, `/pki/iccsa/*`, ACME `dns:` bindings and Track B URI SANs.
    pub identity_registry: TrackedMap<String, IdentityRegistration>,
    /// Single-use replay-protection set of consumed on-chain `dACME` attestation digests
    /// (`digest -> expires_at_height`, pruned automatically once `expires_at_height < height`).
    pub used_dacme_attestations: BTreeMap<Hash256, u64>,
    /// On-chain registered L2 threshold signers (persistent `ML-DSA-65` auth PK + FIPS 203 `ML-KEM-768` EK).
    pub l2_signers: BTreeMap<AccountId, L2SignerRegistration>,
    /// On-chain threshold committee epoch & resharing state machines per managed key slot.
    pub committee_epochs: BTreeMap<ThresholdKeySlot, CommitteeEpochState>,
    /// Replay-protection set of already-slashed `(key_slot, bundle_id, slot_idx, culprit)` proofs.
    pub processed_fraud_proofs: BTreeSet<(ThresholdKeySlot, u64, u32, AccountId)>,
    pub cert_registry: CertRegistryLedger,
    pub fast_consensus: FastConsensusPlane,
    /// `dACME` attestor ML-DSA-65 identity keys. Attestors corroborate domain control under their
    /// own quorum ([`Self::dacme_quorum`]) and never choose the signers: a role separate from the
    /// ICA signing committee. Target: L1 validators corroborating from independent ASNs (MPIC).
    /// Devnet: the 13 replica daemons double as attestors with their P2P node-auth keys, all on
    /// one host behind one resolver.
    pub dacme_attestor_pks: BTreeMap<NodeId, [u8; PK_BYTES]>,
    /// The trust configuration predating the first handover. Older snapshots
    /// deliberately omit it, so a warm rewind needs the same input as cold boot.
    genesis_dacme: Option<crate::records::DacmeMap>,
    /// Shared (`Arc`) so gateway handlers can run network-bound RPCs (challenge validation,
    /// TKD) WITHOUT holding the global gateway lock. All methods take `&self`.
    pub p2p_cluster: Arc<NetworkedP2pCluster>,
    pub ica_transcript: PqKeyTranscript,
    pub ica_dn: DistinguishedName,
    pub ica_ski: [u8; 20],
    pub root_cert_der: Vec<u8>,
    pub ica_cert_der: Vec<u8>,
    pub tkd_mpk: PqTkdMasterPublicKey,
    pub public_bundle_queue: VecDeque<PreSignatureBundlePublic>,
    /// Replicas holding the nonce share of each queued bundle that did not reach every replica
    /// (no entry: all replicas hold it). Runtime-only, like the queue: not persisted, not hashed.
    pub presig_holders: BTreeMap<u64, BTreeSet<NodeId>>,
    /// Monotonic pre-signature bundle ID counter for automatic pool replenishment (never reuses WAL IDs).
    pub next_bundle_id: u64,
    /// Requests committed in finalized Block `h`, executed post-finality in Block `h + 1`!
    pub pending_syscalls: Vec<QueuedThresholdSyscall>,
    pub completed_receipts: TrackedMap<u64, ThresholdSyscallReceipt>,
    pub finalized_chain: Vec<FinalizedPublicBlock>,
    pub block_summaries: Vec<FinalizedBlockSummary>,
    pub last_block_header_hash: Hash256,
    /// Unified RFC 9162 `L1HeaderTiledLog` peak frontier (`MTH(D[0:height])`, `RFC-004` §3.1).
    pub header_log_frontier: MtcSingleLogFrontier,
    /// Total pre-signature bundles generated by this process (observability only).
    pub presig_bundles_generated: u64,
    pub threshold_accounting: crate::threshold::Accounting,
    pub threshold_history: crate::threshold_history::History,
    /// Authoritative Simplex / wall-clock genesis timestamp in UNIX ms (`0` = manual test clock).
    pub genesis_unix_ms: u64,
    /// Per-block rolling stateless-seed `RANDAO` `FastBeacon` (`block_entropy` on RANDAO blocks).
    pub fast_beacon: Hash256,
    /// Latest finalized zero-bias threshold `PQ-TKD` `StrongBeacon` output.
    pub latest_strong_beacon: Hash256,
    /// Round index `r` of `latest_strong_beacon` (`0` before Round 1 resolves).
    pub latest_strong_beacon_round: u64,
    /// Block interval `W` between periodic `StrongBeacon` rounds (`0` = disabled when `beacon_window_slots == 0`).
    pub beacon_window_blocks: u64,
    /// Wall-clock 2s slot cadence `W_slots` between periodic `StrongBeacon` rounds (`R2-TB-08`;
    /// takes precedence over `beacon_window_blocks` whenever `genesis_unix_ms > 0 && beacon_window_slots > 0`).
    pub beacon_window_slots: u64,
    /// Certified L1 Simplex validator roster eligible for `StrongBeacon` seed pre-commitments (`R2-TB-02`, `B05`).
    pub beacon_l1_validators: BTreeSet<AccountId>,
    /// Block height at which the currently collecting `StrongBeacon` round opened (`B04`, `R2-TB-03`).
    pub active_beacon_round_start_height: u64,
    /// 2-second wall slot at which the currently collecting `StrongBeacon` round opened (`B04`, `R2-TB-08`).
    pub active_beacon_round_start_slot: u64,
    /// Active `NS_BEACON_BUF` encrypted validator seed pre-commitments (`(round, validator) -> record`).
    pub beacon_buffer: BTreeMap<(u64, AccountId), BeaconSeedCommitmentRecord>,
    /// Permanent beacon records and dACME checkpoints retained for the attestation TTL.
    pub beacon_entries: TrackedMap<Hash256, BeaconNamespaceEntry>,
    /// Derived sorted `(expires_at_coord, tpk_id)` index for O(k log N) per-block TPK reclamation and O(1) global cap checks.
    pub(crate) tpk_expiries: BTreeSet<(u64, Hash256)>,
    /// Derived `(owner, tpk_id)` index for O(log N + 16) per-account TPK cap checks.
    pub(crate) account_tpks: BTreeSet<(AccountId, Hash256)>,
    /// Derived sorted `(expires_at_coord, master_key_id, owner, slot_id)` index of idle reservation slots.
    pub(crate) tkd_slot_expiries: BTreeSet<(u64, Hash256, AccountId, u8)>,
    /// Derived `(master_key_id, owner)` index for immediate O(m log N) reservation cleanup when a master retires.
    pub(crate) tkd_master_reservations: BTreeSet<(Hash256, AccountId)>,
    /// Active ephemeral threshold RLWE-PKE `StrongBeacon` batch ID (Phase 4A, zero MP12 usage).
    pub active_beacon_batch_id: Option<u64>,
    /// Bounded on-chain multi-master `PQ-TKD` registry (`NS_TKD_KEY`, `<= 16` live masters; Phase 5).
    pub tkd_masters: BTreeMap<Hash256, TkdMasterRecord>,
    /// Authenticated activation schedule, allocator and total storage bonds.
    records: Option<crate::records::RecordsEconomics>,
    app_rows: TrackedMap<Hash256, crate::records::AppValue>,
    pub(crate) stake_rows: TrackedMap<StakeKey, StakeRow>,
    /// Optional byte-bounded hot row cache when QMDB (`StateDb`) is the sole full state store (`Phase 5`).
    pub(crate) paged_cache: Option<Box<paged_cache::PagedChainCache>>,
    /// Authenticated on-chain multi-master `PQ-TKD` directory summary (`NS_TKD_KEY`, `id = [0]`).
    pub tkd_directory: Option<TkdDirectorySummary>,
    /// Optional local single-host proposer RANDAO master seed (zeroized on drop; runtime-only).
    local_randao_seed: zeroize::Zeroizing<[u8; 32]>,
    next_call_id: u64,
    rng: ChaCha20Rng,
    /// Derived from the ledger, see [`Self::v8_state_tree`].
    state_tree: std::sync::Mutex<state::StateTreeCache>,
    pub(crate) wal_baseline_state_root: std::sync::Mutex<Option<Hash256>>,
    pub(crate) wal_unjournaled_mutation: std::sync::atomic::AtomicBool,
    pub(crate) block_next_bundle_ids: BTreeMap<u64, u64>,
}

impl Chain {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        cert_registry: CertRegistryLedger,
        fast_consensus: FastConsensusPlane,
        p2p_cluster: Arc<NetworkedP2pCluster>,
        ica_transcript: PqKeyTranscript,
        ica_dn: DistinguishedName,
        ica_ski: [u8; 20],
        root_cert_der: Vec<u8>,
        ica_cert_der: Vec<u8>,
        tkd_mpk: PqTkdMasterPublicKey,
        public_bundle_queue: VecDeque<PreSignatureBundlePublic>,
    ) -> Self {
        let validator_pool_account = AccountId::VALIDATOR_POOL;
        let signer_pool_account = AccountId::SIGNER_POOL;
        let archive_pool_account = AccountId::ARCHIVE_POOL;
        let treasury_pool_account = AccountId::TREASURY_POOL;
        let insurance_pool_account = AccountId::INSURANCE_POOL;
        let mut accounts = IndexedAccounts::default();
        for sys_acct in [
            validator_pool_account,
            signer_pool_account,
            archive_pool_account,
            insurance_pool_account,
            treasury_pool_account,
        ] {
            accounts.insert(sys_acct, PasskeyAccountState::empty_system_pool(sys_acct));
        }

        let start_height = cert_registry.block_height;
        let max_existing_bundle = public_bundle_queue
            .iter()
            .map(|b| b.bundle_id)
            .max()
            .unwrap_or(0);
        let threshold_accounting = crate::threshold::Accounting::genesis(
            tkd_mpk.master_key_id().expect("canonical genesis MPK"),
        );
        let dacme_attestor_pks = p2p_cluster.node_auth_pks.clone();
        Self {
            chain_id: DEFAULT_CHAIN_ID.to_string(),
            height: start_height,
            total_liquid_and_locked_supply_urta: 0,
            cumulative_burned_urta: 0,
            cumulative_slashed_urta: 0,
            total_gas_supply: 0,
            cumulative_gas_minted: 0,
            cumulative_gas_consumed: 0,
            cumulative_gas_refunded: 0,
            gas_rate: GasRateState::genesis(start_height),
            emission_ema: EmissionEmaState::genesis(start_height),
            reserve_rate_votes: BTreeMap::new(),
            accounts,
            validator_pool_account,
            signer_pool_account,
            archive_pool_account,
            treasury_pool_account,
            insurance_pool_account,
            clock: ChainClock::Manual,
            last_block_timestamp_ms: 0,
            staking_rewards: StakingRewardLedger::default(),
            pending_system_ops: Vec::new(),
            cert_owners: TrackedMap::default(),
            identity_registry: TrackedMap::default(),
            used_dacme_attestations: BTreeMap::new(),
            l2_signers: BTreeMap::new(),
            committee_epochs: BTreeMap::new(),
            processed_fraud_proofs: BTreeSet::new(),
            cert_registry,
            fast_consensus,
            dacme_attestor_pks,
            genesis_dacme: None,
            p2p_cluster,
            ica_transcript,
            ica_dn,
            ica_ski,
            root_cert_der,
            ica_cert_der,
            tkd_mpk,
            public_bundle_queue,
            presig_holders: BTreeMap::new(),
            next_bundle_id: max_existing_bundle.saturating_add(1).max(1),
            pending_syscalls: Vec::new(),
            completed_receipts: TrackedMap::default(),
            finalized_chain: Vec::new(),
            block_summaries: Vec::new(),
            last_block_header_hash: [0u8; 32],
            header_log_frontier: MtcSingleLogFrontier::new(1),
            presig_bundles_generated: 0,
            threshold_accounting,
            threshold_history: crate::threshold_history::History::default(),
            genesis_unix_ms: 0,
            fast_beacon: [0u8; 32],
            latest_strong_beacon: [0u8; 32],
            latest_strong_beacon_round: 0,
            beacon_window_blocks: 0,
            beacon_window_slots: 0,
            beacon_l1_validators: BTreeSet::new(),
            active_beacon_round_start_height: 0,
            active_beacon_round_start_slot: 0,
            beacon_buffer: BTreeMap::new(),
            beacon_entries: TrackedMap::default(),
            tpk_expiries: BTreeSet::new(),
            account_tpks: BTreeSet::new(),
            tkd_slot_expiries: BTreeSet::new(),
            tkd_master_reservations: BTreeSet::new(),
            active_beacon_batch_id: None,
            tkd_masters: BTreeMap::new(),
            records: None,
            stake_rows: TrackedMap::default(),
            app_rows: TrackedMap::default(),
            paged_cache: None,
            tkd_directory: None,
            local_randao_seed: zeroize::Zeroizing::new([0u8; 32]),
            next_call_id: 1,
            rng: os_seeded_rng(),
            state_tree: Default::default(),
            wal_baseline_state_root: std::sync::Mutex::new(None),
            wal_unjournaled_mutation: std::sync::atomic::AtomicBool::new(false),
            block_next_bundle_ids: BTreeMap::new(),
        }
    }

    /// Registers a genesis/user account, enforcing non-reserved ID, canonical public key encoding,
    /// `pq_lock` compatibility, and duplicate rejection (strict supply accounting).
    #[cfg(test)]
    pub(crate) fn register_passkey_account(
        &mut self,
        account_id: AccountId,
        initial_cred: PasskeyCredential,
        pq_lock: bool,
        locked_bond_urta: u64,
        initial_liquid_urta: u64,
    ) -> Result<(), String> {
        self.register_passkey_account_inner(
            account_id,
            initial_cred,
            pq_lock,
            locked_bond_urta,
            initial_liquid_urta,
            false,
            None,
        )
    }

    pub(crate) fn register_passkey_account_inner(
        &mut self,
        account_id: AccountId,
        initial_cred: PasskeyCredential,
        pq_lock: bool,
        locked_bond_urta: u64,
        initial_liquid_urta: u64,
        journaled: bool,
        dirty: Option<&mut DirtyStateTracker>,
    ) -> Result<(), String> {
        account_id.ensure_registrable().map_err(|e| e.to_string())?;
        // A pre-funded counterfactual deposit is not a registration: keep its balance.
        let prior = self.accounts.get(&account_id).cloned();
        if prior
            .as_ref()
            .is_some_and(|a| !a.is_unactivated_counterfactual())
        {
            return Err("ACCOUNT_ID_ALREADY_EXISTS: account_id already registered".into());
        }
        validate_passkey_credential(&initial_cred)?;
        // System operations cannot prove a WebAuthn binding. Use RegisterAccount.
        initial_cred.check_rp(None)?;
        if pq_lock && !initial_cred.alg.is_pq() {
            return Err("cannot create pq_lock account with classical COSE -7 credential".into());
        }
        let added = locked_bond_urta
            .checked_add(initial_liquid_urta)
            .ok_or("supply overflow")?;
        let next_supply = self
            .total_liquid_and_locked_supply_urta
            .checked_add(added)
            .ok_or("total supply overflow")?;
        let liquid_urta = prior
            .as_ref()
            .map_or(0, |a| a.liquid_urta)
            .checked_add(initial_liquid_urta)
            .ok_or("counterfactual account liquid balance overflow")?;

        let mut credentials = BTreeMap::new();
        credentials.insert(initial_cred.cred_id.clone(), initial_cred);
        self.accounts.insert(
            account_id,
            AccountState {
                account_id,
                credentials,
                pq_lock,
                key_epoch: 1,
                tx_nonce: 0,
                inline_pq_auth_anchor: None,
                liquid_urta,
                minted_gas: 0,
                received_gas: 0,
                locked_storage_gas: 0,
                locked_governance_gas: 0,
                stake: None,
                vesting: None,
                recovery: None,
                validator_consensus: None,
            },
        );
        if let Err(e) = self.system_stake_change(account_id, locked_bond_urta, 0, journaled, dirty)
        {
            match prior {
                Some(a) => self.accounts.insert(account_id, a),
                None => self.accounts.remove(&account_id),
            };
            return Err(e);
        }
        self.total_liquid_and_locked_supply_urta = next_supply;
        Ok(())
    }

    /// Bootstraps the initial genesis `CommitteeEpochState` for a key slot (used before the first
    /// rotation; validates membership contiguity, active L2 registrations, and matching commitments).
    pub fn bootstrap_committee_epoch(&mut self, state: CommitteeEpochState) -> Result<(), String> {
        if self.committee_epochs.contains_key(&state.key_slot) {
            return Err(format!(
                "committee slot {:?} is already initialized",
                state.key_slot
            ));
        }
        if state.epoch == 0 {
            return Err("initial committee epoch must be >= 1".into());
        }
        if state.pending_reshare.is_some() {
            return Err("bootstrap committee epoch must not start with a pending reshare".into());
        }
        validate_committee_membership_for_slot(state.key_slot, &state.members, state.threshold)?;
        if state.share_commitments.len() != state.members.len() {
            return Err("share_commitments length must equal committee member count".into());
        }
        for (node_id, acct) in &state.members {
            if !state.share_commitments.contains_key(node_id) {
                return Err(format!("missing share commitment for NodeId {}", node_id));
            }
            let reg = self
                .l2_signers
                .get(acct)
                .ok_or_else(|| format!("committee member {} is not a registered L2 signer", acct))?;
            if !reg.active {
                return Err(format!("committee member {} is not an active L2 signer", acct));
            }
        }
        match state.key_slot {
            ThresholdKeySlot::Root | ThresholdKeySlot::Ica => {
                let pk_arr: [u8; PK_BYTES] = state
                    .public_key_bytes
                    .as_ref()
                    .try_into()
                    .map_err(|_| "Root/Ica committee slot requires a 1,952 B ML-DSA-65 public key")?;
                ml_dsa_65::PublicKey::try_from_bytes(pk_arr)
                    .map_err(|_| "malformed ML-DSA-65 public key for committee slot")?;
            }
            ThresholdKeySlot::Tkd => {
                if state.public_key_bytes.is_empty() {
                    return Err("Tkd committee slot requires non-empty public key bytes".into());
                }
            }
        }
        let member_accounts: BTreeSet<AccountId> = state.members.values().copied().collect();
        self.committee_epochs.insert(state.key_slot, state);
        let bond_cap = self.effective_l2_reward_bond_cap_urta();
        for acct_id in member_accounts {
            let units = crate::stake::active_committee_workload_units(
                acct_id,
                &self.committee_epochs,
                &self.l2_signers,
                self.accounts
                    .get(&acct_id)
                    .map_or(0, AccountState::l2_missed_duties),
            );
            if let Some(acct) = self.accounts.get_mut(&acct_id) {
                let active = units > 0;
                if acct.l2_reward_active() != active || acct.l2_workload_units() != units {
                    let old = acct
                        .stake
                        .as_ref()
                        .map(|s| s.weights())
                        .transpose()?
                        .unwrap_or([0, 0]);
                    let s = acct.ensure_stake(&self.staking_rewards.header);
                    s.settle(&self.staking_rewards.header, old)?;
                    s.l2_reward_active = active;
                    s.l2_workload_units = units;
                    s.l2_reward_bond_cap_urta = if active { bond_cap } else { 0 };
                    let new = s.weights()?;
                    if old != new {
                        self.staking_rewards.header.reweight(old, new)?;
                    }
                }
            }
        }
        Ok(())
    }

    /// Seals the (already committed) staged state into a Clean-Slate `V8` block (`RFC-002`).
    fn seal_block(
        &mut self,
        i: BlockSealInputs,
        replay: Option<&FinalizedPublicBlock>,
    ) -> Result<FinalizedPublicBlock, String> {
        let system_ops = std::mem::take(&mut self.pending_system_ops);
        self.height = i.new_height;
        self.last_block_timestamp_ms = i.timestamp_unix_ms;
        self.seal_block_with_commitments(i, system_ops, replay, None, None)
    }

    #[inline(never)]
    fn seal_block_with_commitments(
        &mut self,
        i: BlockSealInputs,
        system_ops: Vec<SystemOp>,
        replay: Option<&FinalizedPublicBlock>,
        simplex_view_round: Option<u64>,
        external_commitments: Option<ExternalBlockCommitments>,
    ) -> Result<FinalizedPublicBlock, String> {
        let system_ops_root = compute_system_ops_root(&system_ops);
        let tx_digests = block_tx_digests(i.new_height, &i.txs, &i.gateway_fees);
        let commitments = match external_commitments {
            Some(c) => c,
            None => self.standalone_v8_commitments(i.prev_block_hash, i.new_height)?,
        };
        let tx_merkle_root = compute_tx_subtree_root(&tx_digests);
        let pending_syscalls_root = hash_digest_list(
            b"RTA-PENDING-SYSCALLS-V3|",
            &self
                .pending_syscalls
                .iter()
                .map(QueuedThresholdSyscall::digest)
                .collect::<Vec<_>>(),
        );
        let receipts_root = compute_receipts_subtree_root(&i.delivered_receipts);
        let st = &i.settlement;
        let pos_seal = ServiceStakedPosSeal {
            proposer_account: i.proposer_account,
            epoch: i.economic_epoch,
            view_round: simplex_view_round.unwrap_or_else(|| {
                replay.map(|r| r.pos_seal.view_round).unwrap_or(0)
            }),
            total_active_stake_urta: self.total_active_stake_urta(),
            base_emission_urta: st.base_emission,
            randao_reveal: ByteArray::new(i.randao_reveal),
            next_randao_commit: ByteArray::new(i.next_randao_commit),
        };
        let accounting_root = FinalizedPublicBlock::compute_accounting_root(&BlockAccountingInputs {
            pos_seal: &pos_seal,
            tx_count: tx_digests.len(),
            gas_minted: i.gas_minted,
            gas_consumed: i.gas_consumed,
            gas_mint_burned_urta: i.gas_mint_burned_urta,
            archive_overflow_burned_urta: st.archive_overflow_burned_urta,
            insurance_overflow_burned_urta: st.insurance_overflow_burned_urta,
            burned_urta: st.burned_urta,
            burn_recycled_urta: st.burn_recycled_urta,
            validator_pool_urta: st.validator_pool_urta,
            signer_pool_urta: st.signer_pool_urta,
            archive_pool_urta: st.archive_pool_urta,
            treasury_pool_urta: st.treasury_pool_urta,
            insurance_pool_urta: st.insurance_pool_urta,
        });
        let block_state_root = FinalizedPublicBlock::compute_state_root(&StateRootInputs {
            chain_id: &self.chain_id,
            height: i.new_height,
            timestamp_unix_ms: i.timestamp_unix_ms,
            prev_block_hash: &i.prev_block_hash,
            state_root: &commitments.state_root,
            block_mmb_root: &commitments.block_mmb_root,
            ct_mmb_root: &commitments.ct_mmb_root,
            tx_merkle_root: &tx_merkle_root,
            pending_syscalls_root: &pending_syscalls_root,
            receipts_root: &receipts_root,
            total_supply_urta: st.new_total_supply,
            cumulative_burned_urta: st.new_cum_burned,
            total_gas_supply: self.total_gas_supply,
            gas_mint_rate_urta: i.gas_mint_rate_urta,
            reserve_rate_urta: i.reserve_rate_urta,
            gas_refunded: i.gas_refunded,
            emission_slots: i.emission_slots,
            system_ops_root: &system_ops_root,
            block_entropy: &i.block_entropy,
            accounting_root: &accounting_root,
        });
        let fast_plane_finality_sig = match (replay, simplex_view_round) {
            (Some(recorded), _) => {
                if recorded.block_state_root != block_state_root {
                    return Err(format!(
                        "REPLAY_DIVERGED: block #{} recomputes state root {} but commits {}",
                        i.new_height,
                        hex::encode(block_state_root),
                        hex::encode(recorded.block_state_root)
                    ));
                }
                recorded.fast_plane_finality_sig.clone()
            }
            (None, Some(view_round)) => ConsensusBlockSignature {
                block_height: i.new_height,
                view_round,
                state_root: ByteArray::new(block_state_root),
                signer_count: 0,
                round1_commit_digest: ByteArray::new([0u8; 32]),
                c_tilde: ByteArray::new(block_state_root),
                w_commit: Vec::new(),
                z_resp: Vec::new(),
                purpose: ConsensusPurpose::BlockFinality as u8,
            },
            (None, None) => {
                let consensus_quorum: Vec<u32> =
                    (1..=self.fast_consensus.pk.threshold as u32).collect();
                let r1 = self.fast_consensus.preprocess_round1(
                    &consensus_quorum,
                    ConsensusSession {
                        purpose: ConsensusPurpose::BlockFinality,
                        height: i.new_height,
                        view_round: 0,
                        state_root: block_state_root,
                    },
                    &mut self.rng,
                );
                self.fast_consensus.certify(r1)
            }
        };
        let blk = FinalizedPublicBlock {
            chain_id: self.chain_id.clone(),
            height: i.new_height,
            prev_block_hash: i.prev_block_hash,
            state_root: commitments.state_root,
            block_mmb_root: commitments.block_mmb_root,
            ct_mmb_root: commitments.ct_mmb_root,
            tx_merkle_root,
            pending_syscalls_root,
            receipts_root,
            block_state_root,
            tx_count: tx_digests.len(),
            gas_minted: i.gas_minted,
            gas_consumed: i.gas_consumed,
            gas_mint_rate_urta: i.gas_mint_rate_urta,
            reserve_rate_urta: i.reserve_rate_urta,
            total_gas_supply: self.total_gas_supply,
            gas_mint_burned_urta: i.gas_mint_burned_urta,
            archive_overflow_burned_urta: st.archive_overflow_burned_urta,
            insurance_overflow_burned_urta: st.insurance_overflow_burned_urta,
            burned_urta: st.burned_urta,
            burn_recycled_urta: st.burn_recycled_urta,
            validator_pool_urta: st.validator_pool_urta,
            signer_pool_urta: st.signer_pool_urta,
            archive_pool_urta: st.archive_pool_urta,
            treasury_pool_urta: st.treasury_pool_urta,
            insurance_pool_urta: st.insurance_pool_urta,
            total_supply_urta: st.new_total_supply,
            cumulative_burned_urta: st.new_cum_burned,
            pos_seal,
            fast_plane_finality_sig,
            delivered_receipts: i.delivered_receipts,
            timestamp_unix_ms: i.timestamp_unix_ms,
            gas_refunded: i.gas_refunded,
            emission_slots: i.emission_slots,
            txs: i.txs,
            system_ops,
            system_ops_root,
            gateway_fees: i.gateway_fees,
            block_entropy: i.block_entropy,
        };
        if let Some(recorded) = replay {
            if let Some(field) = replay_mismatch(&blk, recorded) {
                return Err(format!(
                    "REPLAY_DIVERGED: block #{} field '{}' differs from the recorded block",
                    i.new_height, field
                ));
            }
        }
        self.last_block_header_hash = blk.header_hash();
        if let Some(digest) = i.canonical_header_digest {
            self.advance_header_log_with_simplex_digest(&digest)?;
        } else if external_commitments.is_none() {
            let standalone_hdr = blk.to_standalone_simplex_header(
                self.latest_strong_beacon,
                self.latest_strong_beacon_round,
                self.beacon_settlement_at(blk.height).cloned(),
            );
            self.advance_header_log_with_simplex_digest(&standalone_hdr.simplex_digest())?;
        }
        self.retain_finalized_block(&blk, i.note);
        Ok(blk)
    }

    /// Appends a finalized block, keeping at most [`MAX_FULL_BLOCKS_IN_MEMORY`] full blocks (they
    /// carry tens of KB of finality signatures) and [`MAX_BLOCK_SUMMARIES`] summaries. Older
    /// blocks stay committed through the `prev_block_hash` chain.
    fn retain_finalized_block(&mut self, blk: &FinalizedPublicBlock, note: impl Into<String>) {
        if !self
            .wal_unjournaled_mutation
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            let mut guard = self.wal_baseline_state_root.lock().unwrap();
            if guard.is_some() {
                *guard = Some(blk.state_root);
            }
        }
        self.block_summaries.push(blk.to_summary(note));
        if self.block_summaries.len() > MAX_BLOCK_SUMMARIES + RETENTION_PRUNE_BATCH {
            let excess = self.block_summaries.len() - MAX_BLOCK_SUMMARIES;
            self.block_summaries.drain(..excess);
        }
        self.finalized_chain.push(blk.clone());
        self.block_next_bundle_ids
            .insert(blk.height, self.next_bundle_id);
        if self.finalized_chain.len() > MAX_FULL_BLOCKS_IN_MEMORY {
            let excess = self.finalized_chain.len() - MAX_FULL_BLOCKS_IN_MEMORY;
            for old in self.finalized_chain.drain(..excess) {
                self.block_next_bundle_ids.remove(&old.height);
            }
        }
    }

    /// Atomically validates & executes Block `h` transactions under the E-RoT dual-layer pure-BME
    /// `Gas` model (100% permanent `RTA` burn on `BurnRtaForGas`, fixed `Gas` weights per signing
    /// primitive, 0-Gas prepaid revocation), dispatches post-finality `h - 1` P2P MPC syscalls,
    /// distributes **35% Validators / 40% Signers / 15% Archive / 7% Treasury / 3% Insurance**
    /// PoS-BFT rewards (`R_base(h) + 25% × 30d EMA burn recycle`, with `INSURANCE_POOL` 5% cap
    /// auto-burn), and seals Block `h` with a `43-of-64` (128-bit+ PQ) consensus signature.
    ///
    /// **Atomicity Guarantee**: If ANY transaction in `candidate_txs` fails validation, ZERO state
    /// mutations occur and ZERO pre-signature bundles are consumed.
    pub fn produce_and_finalize_block(
        &mut self,
        proposer_account: AccountId,
        candidate_txs: Vec<SignedPasskeyTx>,
    ) -> Result<FinalizedPublicBlock, String> {
        self.execute_tx_block(proposer_account, candidate_txs, None)
    }

    /// Transaction-block state transition shared by live production (`replay = None`) and
    /// replay (height, timestamp, entropy and syscall receipts taken from the recorded block).
    fn execute_tx_block(
        &mut self,
        proposer_account: AccountId,
        candidate_txs: Vec<SignedPasskeyTx>,
        replay: Option<&FinalizedPublicBlock>,
    ) -> Result<FinalizedPublicBlock, String> {
        let seal_inputs =
            self.execute_tx_block_stage123(proposer_account, candidate_txs, replay, None, None)?;
        let system_ops = std::mem::take(&mut self.pending_system_ops);
        self.height = seal_inputs.new_height;
        self.last_block_timestamp_ms = seal_inputs.timestamp_unix_ms;
        self.seal_block_with_commitments(seal_inputs, system_ops, replay, None, None)
    }

    #[inline(never)]
    fn execute_tx_block_stage123(
        &mut self,
        proposer_account: AccountId,
        candidate_txs: Vec<SignedPasskeyTx>,
        replay: Option<&FinalizedPublicBlock>,
        simplex_slot: Option<(u64, u64, Hash256, u64)>,
        dirty_out: Option<&mut DirtyStateTracker>,
    ) -> Result<BlockSealInputs, String> {
        self.execute_tx_block_stage123_inner(
            proposer_account,
            candidate_txs,
            replay,
            simplex_slot,
            None,
            dirty_out,
            None,
            None,
            false,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn retire_failed_strong_beacon_round(
        &self,
        master_key_id: Option<crate::threshold::Id>,
        round: u64,
        enqueued_height: u64,
        frozen_seed_set_root: Option<crate::threshold::Id>,
        new_height: u64,
        timestamp_unix_ms: u64,
        effective_slot: u64,
        staged_accounts: &OverlayMap<'_, AccountId, PasskeyAccountState>,
        staged_beacon_buffer: &mut OverlayMap<'_, (u64, AccountId), BeaconSeedCommitmentRecord>,
        staged_beacon_entries: &mut OverlayMap<'_, Hash256, BeaconNamespaceEntry>,
        tx_dirty: &mut DirtyStateTracker,
        staged_latest_strong_beacon: Hash256,
        staged_latest_strong_beacon_round: &mut u64,
        staged_active_round_start_height: &mut u64,
        staged_active_round_start_slot: &mut u64,
    ) {
        let round_commits: Vec<BeaconSeedCommitmentRecord> = staged_beacon_buffer
            .iter()
            .filter(|((r, _), _)| *r == round)
            .map(|(_, rec)| rec.clone())
            .collect();
        let seed_set_root = frozen_seed_set_root
            .map(|id| *id)
            .unwrap_or_else(|| {
                let refs: Vec<(&AccountId, &BeaconSeedCommitmentRecord)> =
                    round_commits.iter().map(|r| (&r.contributor, r)).collect();
                compute_beacon_seed_set_root(round, &refs)
            });
        for rec in &round_commits {
            let key = (round, rec.contributor);
            staged_beacon_buffer.remove(&key);
            tx_dirty.beacon_buffer.insert(key);
        }
        let min_contributors = self.max_beacon_seed_contributors_on(staged_accounts) as u32;
        let bkey = beacon_round_state_key(round);
        if !staged_beacon_entries.contains_key(&bkey) {
            staged_beacon_entries.insert(
                bkey,
                BeaconNamespaceEntry::StrongBeacon {
                    strong_beacon: StrongBeaconRecord {
                        round,
                        target_height: enqueued_height,
                        resolved_height: new_height,
                        resolved_timestamp_unix_ms: timestamp_unix_ms,
                        contributor_count: 0,
                        beacon_output: ByteArray::new(staged_latest_strong_beacon),
                        sk_digest: ByteArray::new([0u8; 32]),
                        slashed_contributors: Vec::new(),
                        weak: true,
                        min_contributors,
                        seed_set_root: ByteArray::new(seed_set_root),
                        master_key_id,
                    },
                },
            );
            tx_dirty.beacon_entries.insert(bkey);
        }
        if round > *staged_latest_strong_beacon_round {
            *staged_latest_strong_beacon_round = round;
            *staged_active_round_start_height = new_height;
            *staged_active_round_start_slot = effective_slot;
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn credit_tkd_challenge_refund_received_gas(
        genesis_unix_ms: u64,
        new_height: u64,
        call_id: u64,
        caller_account: AccountId,
        error: &'static str,
        staged_accounts: &mut OverlayMap<'_, AccountId, PasskeyAccountState>,
        staged_gas_rate: &mut GasRateState,
        staged_total_gas_supply: &mut u64,
        block_gas_refunded: &mut u64,
        delivered_receipts: &mut Vec<ThresholdSyscallReceipt>,
        dirty_accounts: &mut BTreeSet<AccountId>,
        payer: AccountId,
        refunded: u64,
        enqueued_height: u64,
    ) -> Result<(), String> {
        let acct = staged_accounts
            .get_mut(&payer)
            .ok_or("refund payer missing")?;
        acct.received_gas = acct
            .received_gas
            .checked_add(refunded)
            .ok_or("refund overflow")?;
        acct.received_gas
            .checked_add(acct.minted_gas)
            .ok_or("payer gas overflow")?;
        *staged_total_gas_supply = staged_total_gas_supply
            .checked_add(refunded)
            .ok_or("gas supply overflow")?;
        *block_gas_refunded = block_gas_refunded
            .checked_add(refunded)
            .ok_or("block refund overflow")?;
        delivered_receipts.push(ThresholdSyscallReceipt::SyscallFailed {
            call_id,
            completed_height: new_height,
            caller_account,
            debited_account: payer,
            error: error.to_string(),
            refunded_gas: refunded,
        });
        dirty_accounts.insert(payer);
        let open_h = staged_gas_rate.window_open_height.max(if genesis_unix_ms == 0 {
            staged_gas_rate.window_index * GAS_RATE_WINDOW_BLOCKS
        } else {
            0
        });
        if enqueued_height > 0 && enqueued_height >= open_h {
            staged_gas_rate.window_gas_consumed = staged_gas_rate
                .window_gas_consumed
                .checked_sub(refunded)
                .ok_or("refund exceeds window consumption")?;
        }
        Ok(())
    }

    fn slash_validator_stake_on_staged<A: MapWrite<AccountId, PasskeyAccountState>>(
        header: &mut StakeHeader,
        rows: &mut StakeRows<'_>,
        now: StakeTime,
        l2: bool,
        staged_accounts: &mut A,
        insurance_pool_account: AccountId,
        culprit: AccountId,
        bps: u64,
        block_slashed_urta: &mut u64,
        block_slash_burned_urta: &mut u64,
    ) -> Result<u64, String> {
        let Some(acct) = staged_accounts.map_get(&culprit) else {
            return Ok(0);
        };
        let (from_bond, from_unbonding, slash_urta, burned, to_insurance) =
            stake_slash_split(acct, bps, l2)?;
        if slash_urta == 0 {
            return Ok(0);
        }
        let new_ins = staged_accounts
            .map_get(&insurance_pool_account)
            .ok_or("insurance pool account missing")?
            .liquid_urta
            .checked_add(to_insurance)
            .ok_or("insurance pool overflow")?;
        let new_block_slashed = block_slashed_urta
            .checked_add(slash_urta)
            .ok_or("block slash sum overflow")?;
        let new_block_burn = block_slash_burned_urta
            .checked_add(burned)
            .ok_or("block slash burn overflow")?;
        if let Some(a) = staged_accounts.map_get_mut(&culprit) {
            a.apply_slash(header, rows, now, l2, from_bond, from_unbonding)?;
        }
        staged_accounts
            .map_get_mut(&insurance_pool_account)
            .unwrap()
            .liquid_urta = new_ins;
        *block_slashed_urta = new_block_slashed;
        *block_slash_burned_urta = new_block_burn;
        Ok(slash_urta)
    }

    /// Slashes `bps` basis points of `culprit`'s slashable stake (`bond + unbonding`) on
    /// staged block state (50% permanently burned, 50% credited to `INSURANCE_POOL`) and marks its
    /// `L2SignerRegistration` inactive (disabling `l2_reward_active` while preserving the 28-day
    /// `UnbondSource::L2SignerSelf` cooldown).
    fn slash_account_on_staged<
        A: MapWrite<AccountId, PasskeyAccountState>,
        S: MapWrite<AccountId, L2SignerRegistration>,
    >(
        header: &mut StakeHeader,
        rows: &mut StakeRows<'_>,
        now: StakeTime,
        l2: bool,
        staged_accounts: &mut A,
        staged_l2_signers: &mut S,
        insurance_pool_account: AccountId,
        culprit: AccountId,
        bps: u64,
        block_slashed_urta: &mut u64,
        block_slash_burned_urta: &mut u64,
    ) -> Result<u64, String> {
        if l2 {
            if let Some(reg) = staged_l2_signers.map_get_mut(&culprit) {
                reg.active = false;
            }
        }
        let slashed = Self::slash_validator_stake_on_staged(
            header,
            rows,
            now,
            l2,
            staged_accounts,
            insurance_pool_account,
            culprit,
            bps,
            block_slashed_urta,
            block_slash_burned_urta,
        )?;
        if l2
            && staged_accounts
                .map_get(&culprit)
                .is_some_and(AccountState::l2_reward_active)
        {
            if let Some(a) = staged_accounts.map_get_mut(&culprit) {
                a.set_l2_reward_active_on_staged(header, false)?;
            }
        }
        Ok(slashed)
    }

    /// Height, timestamp and proposer entropy of the next block. Live: wall clock / manual clock
    /// (optionally a height pinned in advance) and fresh CSPRNG entropy; replay: the recorded
    /// block's values, which must extend the current chain.
    fn next_block_slot(
        &mut self,
        at_height: Option<u64>,
        replay: Option<&FinalizedPublicBlock>,
    ) -> Result<(u64, u64, Hash256), String> {
        if let Some(blk) = replay {
            if blk.height <= self.height || blk.timestamp_unix_ms < self.last_block_timestamp_ms {
                return Err(format!(
                    "REPLAY_LINKAGE: block #{} does not extend block #{}",
                    blk.height, self.height
                ));
            }
            self.clock
                .check_height(self.height, blk.height, blk.timestamp_unix_ms)
                .map_err(|e| format!("REPLAY_LINKAGE: {}", e))?;
            return Ok((blk.height, blk.timestamp_unix_ms, blk.block_entropy));
        }
        let now_ms = unix_now_ms();
        let height = match at_height {
            Some(h) => {
                self.clock.check_height(self.height, h, now_ms)?;
                h
            }
            None => self.clock.next_height(self.height, now_ms)?,
        };
        let mut entropy = [0u8; 32];
        rand::Rng::fill_bytes(&mut self.rng, &mut entropy);
        Ok((height, now_ms.max(self.last_block_timestamp_ms), entropy))
    }

    /// Fails fast if the next block (optionally pinned to `at_height`) can not be produced now.
    fn check_next_block_slot(&self, at_height: Option<u64>) -> Result<(), String> {
        let now_ms = unix_now_ms();
        match at_height {
            Some(h) => self.clock.check_height(self.height, h, now_ms),
            None => self.clock.next_height(self.height, now_ms).map(|_| ()),
        }
    }

    /// Height the next block would get if produced now (pin it with
    /// [`GatewayOperation::at_height`] when data embedded in a certificate depends on it).
    pub fn next_block_height(&self) -> Result<u64, String> {
        self.clock.next_height(self.height, unix_now_ms())
    }

    /// Re-executes a finalized block on top of the current state: verifies its body commitments
    /// and finality signature under `consensus_pk`, applies its journaled system operations,
    /// replays its transactions (or gateway fee) with the recorded height / timestamp / entropy /
    /// syscall receipts, and requires the recomputed block to match the recorded one.
    ///
    /// The replaying chain must be booted from the SAME genesis configuration as the producer
    /// (chain id, ICA identity — it keys SMT-CT records and appears in every TBS —, dACME attestor
    /// keys, threshold parameters) and restored from a ledger snapshot of the block's parent; the
    /// snapshot carries ledger state only. Threshold syscall results are taken from the recorded
    /// receipts, not recomputed. On error the replaying ledger may be partially updated and must
    /// be discarded.
    pub fn replay_block(
        &mut self,
        blk: &FinalizedPublicBlock,
        consensus_pk: &ConsensusPublicKey,
    ) -> Result<(), String> {
        if self.threshold_accounting.signed_genesis {
            return Err("signed genesis requires Simplex replay".into());
        }
        verify_finalized_block(blk, None, consensus_pk)?;
        if blk.chain_id != self.chain_id {
            return Err("REPLAY_LINKAGE: chain_id mismatch".into());
        }
        if blk.prev_block_hash != self.last_block_header_hash {
            return Err(format!(
                "REPLAY_LINKAGE: block #{} does not link to the current head",
                blk.height
            ));
        }
        // Operations already applied (journaled) when the starting snapshot was taken must be a
        // prefix of the block's operations; the rest are applied now.
        let done = self.pending_system_ops.len();
        if blk.system_ops.len() < done || blk.system_ops[..done] != self.pending_system_ops[..] {
            return Err("REPLAY_DIVERGED: pending system operations are not a prefix of the block's".into());
        }
        for op in &blk.system_ops[done..] {
            self.apply_system_op(op.clone())?;
        }
        let proposer = blk.pos_seal.proposer_account;
        if blk.gateway_fees.is_empty() {
            self.execute_tx_block(proposer, blk.txs.clone(), Some(blk))?;
        } else {
            self.execute_fee_block(proposer, blk.gateway_fees.clone(), None, Some(blk))?;
        }
        Ok(())
    }
}

/// Keep the complete public roster for hashing and replay. Only current
/// authority is reduced when a member starts unbonding or loses stake.
fn check_refund_headroom(
    calls: &[QueuedThresholdSyscall],
    mut supply: u64,
    balance: impl Fn(AccountId) -> Option<u64>,
    credit: Option<(AccountId, u64)>,
) -> Result<(), String> {
    let mut reserved = BTreeMap::<AccountId, u64>::new();
    for call in calls {
        if call.paid_gas() == 0 {
            continue;
        }
        let payer = call
            .execution()
            .map_or(call.caller_account(), |e| e.debited_account);
        let total = reserved.entry(payer);
        let total = match total {
            std::collections::btree_map::Entry::Vacant(v) => {
                let value = balance(payer).ok_or("missing refund payer")?;
                v.insert(
                    value
                        .checked_add(
                            credit
                                .filter(|(who, _)| *who == payer)
                                .map_or(0, |(_, n)| n),
                        )
                        .ok_or("payer gas overflow")?,
                )
            }
            std::collections::btree_map::Entry::Occupied(e) => e.into_mut(),
        };
        let refund = call.refundable_gas()?;
        *total = total
            .checked_add(refund)
            .ok_or("insufficient refund headroom")?;
        supply = supply
            .checked_add(refund)
            .ok_or("insufficient supply headroom")?;
    }
    Ok(())
}

fn member_registrations_raw<'a, R: MapRead<AccountId, L2SignerRegistration>>(
    members: impl Iterator<Item = &'a AccountId>,
    regs: &R,
) -> BTreeMap<AccountId, L2SignerRegistration> {
    members
        .filter_map(|id| Some((*id, regs.map_get(id)?.clone())))
        .collect()
}

fn stake_checked_members<
    'a,
    R: MapRead<AccountId, L2SignerRegistration>,
    A: MapRead<AccountId, PasskeyAccountState>,
>(
    members: impl Iterator<Item = &'a AccountId>,
    regs: &R,
    accounts: &A,
) -> BTreeMap<AccountId, L2SignerRegistration> {
    members
        .filter_map(|id| {
            let mut r = regs.map_get(id)?.clone();
            r.active &= accounts
                .map_get(id)
                .is_some_and(|a| a.signer_bond() >= MIN_L2_SIGNER_BOND_URTA);
            Some((*id, r))
        })
        .collect()
}

/// Lightweight write-through dirty key & execution-ordered CT/MTC event tracker (`RFC-002 §4`).
///
/// Replaces full-state pre-block snapshot cloning: collects only touched keys during
/// `apply_system_op_tracked` and `execute_tx_block_stage123`, plus every `CtCertRecord`
/// transition and dual-track `MtcLogEntry` append in exact execution order.
#[derive(Default)]
pub(crate) struct DirtyStateTracker {
    pub stake_rows: BTreeSet<StakeKey>,
    pub app_rows: BTreeSet<Hash256>,
    pub accounts: BTreeSet<AccountId>,
    pub newly_created_accounts: BTreeSet<AccountId>,
    pub reserve_rate_votes: BTreeSet<AccountId>,
    pub certs: BTreeSet<Hash256>,
    pub identities: BTreeSet<String>,
    pub dacme_attestations: BTreeSet<Hash256>,
    pub l2_signers: BTreeSet<AccountId>,
    pub committee_epochs: BTreeSet<ThresholdKeySlot>,
    pub threshold_history: BTreeSet<ByteArray<32>>,
    pub new_fraud_slashes: BTreeSet<(ThresholdKeySlot, u64, u32, AccountId)>,
    pub syscalls: BTreeSet<u64>,
    pub receipts: BTreeSet<u64>,
    pub pending_sysop_indices: BTreeSet<u64>,
    pub beacon_buffer: BTreeSet<(u64, AccountId)>,
    pub beacon_entries: BTreeSet<Hash256>,
    pub tkd_masters: BTreeSet<Hash256>,
    pub tkd_directory_dirty: bool,
    pub governed_dacme_dirty: bool,
    pub ct_events: Vec<CtCertRecord>,
    pub mtc_entries: Vec<(MtcCaTrack, MtcLogEntry)>,
    pub mtc_lifecycle_ops: Vec<crate::mtc_plants::tiled_log::MtcLifecycleOp>,
}

impl DirtyStateTracker {
    fn extend(&mut self, other: Self) {
        self.stake_rows.extend(other.stake_rows);
        self.app_rows.extend(other.app_rows);
        self.accounts.extend(other.accounts);
        self.newly_created_accounts
            .extend(other.newly_created_accounts);
        self.reserve_rate_votes.extend(other.reserve_rate_votes);
        self.certs.extend(other.certs);
        self.identities.extend(other.identities);
        self.dacme_attestations.extend(other.dacme_attestations);
        self.l2_signers.extend(other.l2_signers);
        self.committee_epochs.extend(other.committee_epochs);
        self.threshold_history.extend(other.threshold_history);
        self.new_fraud_slashes.extend(other.new_fraud_slashes);
        self.syscalls.extend(other.syscalls);
        self.receipts.extend(other.receipts);
        self.pending_sysop_indices.extend(other.pending_sysop_indices);
        self.beacon_buffer.extend(other.beacon_buffer);
        self.beacon_entries.extend(other.beacon_entries);
        self.tkd_masters.extend(other.tkd_masters);
        self.tkd_directory_dirty |= other.tkd_directory_dirty;
        self.governed_dacme_dirty |= other.governed_dacme_dirty;
        self.ct_events.extend(other.ct_events);
        self.mtc_entries.extend(other.mtc_entries);
        self.mtc_lifecycle_ops.extend(other.mtc_lifecycle_ops);
    }
}

/// Maximum in-flight sequential transactions per sender accepted at lock-free mempool admission.
pub const MAX_MEMPOOL_NONCE_AHEAD: u64 = 64;

struct PreverifiedStage1Input {
    tx_digest: Hash256,
    tx_sig_ok: Option<(u64, CosePasskeyAlg)>,
    record_witness_ok: Option<Arc<crate::records::PreverifiedRecordWitness>>,
    fee_preverified: Option<(Hash256, Option<(u64, CosePasskeyAlg)>)>,
    reg_pop_ok: bool,
    valid_dacme_digests: Option<BTreeSet<Hash256>>,
    has_invalid_active_dacme_sig: bool,
}

struct Stage12FilterContext {
    candidate_gateway_orders: Vec<crate::threshold::GatewayOrder>,
    candidate_threshold_cmds: Vec<crate::threshold::Command>,
    rejected_txs: Vec<(Hash256, AccountId, u64, u64, String)>,
    rejected_order_digests: Vec<(Hash256, String)>,
    stale_threshold_keys: Vec<(u64, u8)>,
    deferred_threshold_keys: Vec<(u64, u8)>,
}

/// Result of single-pass speculative Simplex proposal filtering (`RFC-004` §5.2).
pub struct SimplexProposalFilterOutcome {
    pub prepared: PreparedSimplexBlock,
    pub accepted_txs: Vec<SignedPasskeyTx>,
    /// `(tx_digest, sender, tx_nonce, expected_nonce_at_attempt, error)`.
    pub rejected_txs: Vec<(Hash256, AccountId, u64, u64, String)>,
    pub rejected_order_digests: Vec<(Hash256, String)>,
    pub stale_threshold_keys: Vec<(u64, u8)>,
    pub deferred_threshold_keys: Vec<(u64, u8)>,
    pub rejected_pre_sys_ops: Vec<SystemOp>,
    pub rejected_pre_sys_op_errors: Vec<(SystemOp, String)>,
}

/// Output of Phase-1 Simplex block execution (`prepare_simplex_block` / `prepare_replay_simplex_block`)
/// carrying the unsealed block inputs and exact [`StateDelta`] ready for speculative `StateDb`
/// and `CtMmb` merkleization (`RFC-002 §4.1`).
pub struct PreparedSimplexBlock {
    seal_inputs: BlockSealInputs,
    system_ops: Vec<SystemOp>,
    simplex_view_round: Option<u64>,
    delta: StateDelta,
    pending_syscalls_root: Hash256,
    total_active_stake_urta: u64,
    total_gas_supply: u64,
    standalone_fallback_commitments: Option<ExternalBlockCommitments>,
}

impl PreparedSimplexBlock {
    pub fn state_delta(&self) -> &StateDelta {
        &self.delta
    }

    pub fn system_ops(&self) -> &[SystemOp] {
        &self.system_ops
    }

    pub fn height(&self) -> u64 {
        self.seal_inputs.new_height
    }

    pub fn prev_block_hash(&self) -> Hash256 {
        self.seal_inputs.prev_block_hash
    }

    /// Seals a speculatively prepared Simplex block without needing a cloned `Chain` (`MT-01`).
    pub fn seal_standalone(
        self,
        chain_id: &str,
        external_commitments: Option<ExternalBlockCommitments>,
    ) -> Result<(FinalizedPublicBlock, StateDelta), String> {
        let i = self.seal_inputs;
        let system_ops = self.system_ops;
        let commitments = match external_commitments.or(self.standalone_fallback_commitments) {
            Some(c) => c,
            None => return Err("MISSING_SIMPLEX_BLOCK_COMMITMENTS".into()),
        };
        let system_ops_root = compute_system_ops_root(&system_ops);
        let tx_digests = block_tx_digests(i.new_height, &i.txs, &i.gateway_fees);
        let tx_merkle_root = compute_tx_subtree_root(&tx_digests);
        let receipts_root = compute_receipts_subtree_root(&i.delivered_receipts);
        let view_round = self.simplex_view_round.unwrap_or(0);
        let st = &i.settlement;
        let pos_seal = ServiceStakedPosSeal {
            proposer_account: i.proposer_account,
            epoch: i.economic_epoch,
            view_round,
            total_active_stake_urta: self.total_active_stake_urta,
            base_emission_urta: st.base_emission,
            randao_reveal: ByteArray::new(i.randao_reveal),
            next_randao_commit: ByteArray::new(i.next_randao_commit),
        };
        let accounting_root = FinalizedPublicBlock::compute_accounting_root(&BlockAccountingInputs {
            pos_seal: &pos_seal,
            tx_count: tx_digests.len(),
            gas_minted: i.gas_minted,
            gas_consumed: i.gas_consumed,
            gas_mint_burned_urta: i.gas_mint_burned_urta,
            archive_overflow_burned_urta: st.archive_overflow_burned_urta,
            insurance_overflow_burned_urta: st.insurance_overflow_burned_urta,
            burned_urta: st.burned_urta,
            burn_recycled_urta: st.burn_recycled_urta,
            validator_pool_urta: st.validator_pool_urta,
            signer_pool_urta: st.signer_pool_urta,
            archive_pool_urta: st.archive_pool_urta,
            treasury_pool_urta: st.treasury_pool_urta,
            insurance_pool_urta: st.insurance_pool_urta,
        });
        let block_state_root = FinalizedPublicBlock::compute_state_root(&StateRootInputs {
            chain_id,
            height: i.new_height,
            timestamp_unix_ms: i.timestamp_unix_ms,
            prev_block_hash: &i.prev_block_hash,
            state_root: &commitments.state_root,
            block_mmb_root: &commitments.block_mmb_root,
            ct_mmb_root: &commitments.ct_mmb_root,
            tx_merkle_root: &tx_merkle_root,
            pending_syscalls_root: &self.pending_syscalls_root,
            receipts_root: &receipts_root,
            total_supply_urta: st.new_total_supply,
            cumulative_burned_urta: st.new_cum_burned,
            total_gas_supply: self.total_gas_supply,
            gas_mint_rate_urta: i.gas_mint_rate_urta,
            reserve_rate_urta: i.reserve_rate_urta,
            gas_refunded: i.gas_refunded,
            emission_slots: i.emission_slots,
            system_ops_root: &system_ops_root,
            block_entropy: &i.block_entropy,
            accounting_root: &accounting_root,
        });
        let fast_plane_finality_sig = ConsensusBlockSignature {
            block_height: i.new_height,
            view_round,
            state_root: ByteArray::new(block_state_root),
            signer_count: 0,
            round1_commit_digest: ByteArray::new([0u8; 32]),
            c_tilde: ByteArray::new(block_state_root),
            w_commit: Vec::new(),
            z_resp: Vec::new(),
            purpose: ConsensusPurpose::BlockFinality as u8,
        };
        let blk = FinalizedPublicBlock {
            chain_id: chain_id.to_string(),
            height: i.new_height,
            prev_block_hash: i.prev_block_hash,
            state_root: commitments.state_root,
            block_mmb_root: commitments.block_mmb_root,
            ct_mmb_root: commitments.ct_mmb_root,
            tx_merkle_root,
            pending_syscalls_root: self.pending_syscalls_root,
            receipts_root,
            block_state_root,
            tx_count: tx_digests.len(),
            gas_minted: i.gas_minted,
            gas_consumed: i.gas_consumed,
            gas_mint_rate_urta: i.gas_mint_rate_urta,
            reserve_rate_urta: i.reserve_rate_urta,
            total_gas_supply: self.total_gas_supply,
            gas_mint_burned_urta: i.gas_mint_burned_urta,
            archive_overflow_burned_urta: st.archive_overflow_burned_urta,
            insurance_overflow_burned_urta: st.insurance_overflow_burned_urta,
            burned_urta: st.burned_urta,
            burn_recycled_urta: st.burn_recycled_urta,
            validator_pool_urta: st.validator_pool_urta,
            signer_pool_urta: st.signer_pool_urta,
            archive_pool_urta: st.archive_pool_urta,
            treasury_pool_urta: st.treasury_pool_urta,
            insurance_pool_urta: st.insurance_pool_urta,
            total_supply_urta: st.new_total_supply,
            cumulative_burned_urta: st.new_cum_burned,
            pos_seal,
            fast_plane_finality_sig,
            delivered_receipts: i.delivered_receipts,
            timestamp_unix_ms: i.timestamp_unix_ms,
            gas_refunded: i.gas_refunded,
            emission_slots: i.emission_slots,
            txs: i.txs,
            system_ops,
            system_ops_root,
            gateway_fees: i.gateway_fees,
            block_entropy: i.block_entropy,
        };
        Ok((blk, self.delta))
    }
}

struct Stage4OverlayUndo {
    prev_beacon_roster: Option<BTreeSet<AccountId>>,
    prev_window: u64,
    stake_undo: crate::mtc_plants::OverlayMapDelta<StakeKey, StakeRow>,
    apps_undo: crate::mtc_plants::OverlayMapDelta<Hash256, crate::records::AppValue>,
    prev_dacme_roster: Option<crate::records::DacmeMap>,
    prev_records: Option<crate::records::RecordsEconomics>,
    prev_tkd_directory: Option<TkdDirectorySummary>,
    masters_undo: crate::mtc_plants::OverlayMapDelta<Hash256, TkdMasterRecord>,
    smt_undo: crate::mtc_plants::CertRegistryUndo,
    accounts_undo: crate::mtc_plants::OverlayMapDelta<AccountId, PasskeyAccountState>,
    cert_owners_undo: crate::mtc_plants::OverlayMapDelta<Vec<u8>, AccountId>,
    identities_undo: crate::mtc_plants::OverlayMapDelta<String, IdentityRegistration>,
    used_dacme_undo: crate::mtc_plants::OverlayMapDelta<Hash256, u64>,
    l2_signers_undo: crate::mtc_plants::OverlayMapDelta<AccountId, L2SignerRegistration>,
    prev_history: crate::threshold_history::History,
    committee_epochs_undo:
        crate::mtc_plants::OverlayMapDelta<ThresholdKeySlot, CommitteeEpochState>,
    processed_fraud_undo:
        crate::mtc_plants::OverlaySetDelta<(ThresholdKeySlot, u64, u32, AccountId)>,
    prev_next_call_id: u64,
    prev_accounting: crate::threshold::Accounting,
    prev_gas_rate: GasRateState,
    prev_ema: EmissionEmaState,
    reserve_votes_undo: crate::mtc_plants::OverlayMapDelta<AccountId, u64>,
    prev_total_gas: u64,
    prev_cum_minted: u64,
    prev_cum_consumed: u64,
    prev_cum_refunded: u64,
    prev_cum_slashed: u64,
    prev_syscalls: Vec<QueuedThresholdSyscall>,
    prev_supply: u64,
    prev_cum_burned: u64,
    rewards_undo: crate::mtc_plants::RewardLedgerUndo,
    beacon_buffer_undo:
        crate::mtc_plants::OverlayMapDelta<(u64, AccountId), BeaconSeedCommitmentRecord>,
    beacon_entries_undo: crate::mtc_plants::OverlayMapDelta<Hash256, BeaconNamespaceEntry>,
    tpk_expiries_undo: crate::mtc_plants::OverlaySetDelta<(u64, Hash256)>,
    account_tpks_undo: crate::mtc_plants::OverlaySetDelta<(AccountId, Hash256)>,
    tkd_slot_expiries_undo: crate::mtc_plants::OverlaySetDelta<(u64, Hash256, AccountId, u8)>,
    tkd_master_reservations_undo: crate::mtc_plants::OverlaySetDelta<(Hash256, AccountId)>,
    prev_fast_beacon: Hash256,
    prev_latest_strong_beacon: Hash256,
    prev_latest_strong_beacon_round: u64,
    prev_active_round_start_height: u64,
    prev_active_round_start_slot: u64,
    prev_receipts: BTreeMap<u64, Option<ThresholdSyscallReceipt>>,
}

impl Stage4OverlayUndo {
    fn rollback(self, c: &mut Chain) -> Result<(), String> {
        let smt_res = self.smt_undo.rollback(&mut c.cert_registry);
        c.accounts.apply(self.accounts_undo);
        self.cert_owners_undo.apply(&mut c.cert_owners);
        self.identities_undo.apply(&mut c.identity_registry);
        self.used_dacme_undo.apply(&mut c.used_dacme_attestations);
        self.l2_signers_undo.apply(&mut c.l2_signers);
        c.threshold_history = self.prev_history;
        self.stake_undo.apply(&mut c.stake_rows);
        self.apps_undo.apply(&mut c.app_rows);
        if let Some(v) = self.prev_beacon_roster {
            c.beacon_l1_validators = v;
        }
        c.beacon_window_slots = self.prev_window;
        if let Some(pks) = self.prev_dacme_roster {
            c.dacme_attestor_pks = pks;
        }
        c.records = self.prev_records;
        c.tkd_directory = self.prev_tkd_directory;
        self.masters_undo.apply(&mut c.tkd_masters);
        self.committee_epochs_undo.apply(&mut c.committee_epochs);
        self.processed_fraud_undo
            .apply(&mut c.processed_fraud_proofs);
        c.next_call_id = self.prev_next_call_id;
        c.threshold_accounting = self.prev_accounting;
        c.gas_rate = self.prev_gas_rate;
        c.emission_ema = self.prev_ema;
        self.reserve_votes_undo.apply(&mut c.reserve_rate_votes);
        c.total_gas_supply = self.prev_total_gas;
        c.cumulative_gas_minted = self.prev_cum_minted;
        c.cumulative_gas_consumed = self.prev_cum_consumed;
        c.cumulative_gas_refunded = self.prev_cum_refunded;
        c.cumulative_slashed_urta = self.prev_cum_slashed;
        c.pending_syscalls = self.prev_syscalls;
        c.total_liquid_and_locked_supply_urta = self.prev_supply;
        c.cumulative_burned_urta = self.prev_cum_burned;
        self.rewards_undo.rollback(&mut c.staking_rewards);
        self.beacon_buffer_undo.apply(&mut c.beacon_buffer);
        self.beacon_entries_undo.apply(&mut c.beacon_entries);
        self.tpk_expiries_undo.apply(&mut c.tpk_expiries);
        self.account_tpks_undo.apply(&mut c.account_tpks);
        self.tkd_slot_expiries_undo
            .apply(&mut c.tkd_slot_expiries);
        self.tkd_master_reservations_undo
            .apply(&mut c.tkd_master_reservations);
        c.fast_beacon = self.prev_fast_beacon;
        c.latest_strong_beacon = self.prev_latest_strong_beacon;
        c.latest_strong_beacon_round = self.prev_latest_strong_beacon_round;
        c.active_beacon_round_start_height = self.prev_active_round_start_height;
        c.active_beacon_round_start_slot = self.prev_active_round_start_slot;
        for (cid, opt) in self.prev_receipts {
            match opt {
                Some(rec) => {
                    c.completed_receipts.insert(cid, rec);
                }
                None => {
                    c.completed_receipts.remove(&cid);
                }
            }
        }
        smt_res
    }
}

struct SimplexScalarUndo {
    height: u64,
    last_block_timestamp_ms: u64,
    last_block_header_hash: Hash256,
    header_log_frontier: MtcSingleLogFrontier,
    total_liquid_and_locked_supply_urta: u64,
    cumulative_burned_urta: u64,
    cumulative_slashed_urta: u64,
    total_gas_supply: u64,
    cumulative_gas_minted: u64,
    cumulative_gas_consumed: u64,
    cumulative_gas_refunded: u64,
    gas_rate: GasRateState,
    emission_ema: EmissionEmaState,
    validator_carry_urta: u64,
    signer_carry_urta: u64,
    next_call_id: u64,
    threshold_accounting: crate::threshold::Accounting,
    next_bundle_id: u64,
    cert_block_height: u64,
    cert_active_count: u64,
    cert_revoked_count: u64,
    genesis_unix_ms: u64,
    fast_beacon: Hash256,
    latest_strong_beacon: Hash256,
    latest_strong_beacon_round: u64,
    beacon_window_blocks: u64,
    beacon_l1_validators: Vec<AccountId>,
    beacon_window_slots: u64,
    active_beacon_round_start_height: u64,
    active_beacon_round_start_slot: u64,
    active_beacon_batch_id: Option<u64>,
    tkd_directory: Option<TkdDirectorySummary>,
}

/// Reversible `O(Δ)` undo token returned by [`Chain::apply_state_delta_reversible`] (`MT-01`, `R2-MT-01`).
pub struct SimplexStateUndo {
    prev_scalars: SimplexScalarUndo,
    prev_mtc_logs_full: Option<crate::mtc_plants::tiled_log::MtcDualTrackTiledStore>,
    mtc_undo: crate::mtc_plants::tiled_log::MtcDualTrackUndo,
    prev_accounts: BTreeMap<AccountId, Option<PasskeyAccountState>>,
    prev_reserve_votes: BTreeMap<AccountId, Option<u64>>,
    prev_certs: BTreeMap<Hash256, (Option<CtCertRecord>, Option<String>)>,
    prev_cert_owners: BTreeMap<Vec<u8>, Option<AccountId>>,
    prev_identities: BTreeMap<String, Option<IdentityRegistration>>,
    prev_dacme: BTreeMap<Hash256, Option<u64>>,
    prev_l2_signers: BTreeMap<AccountId, Option<L2SignerRegistration>>,
    prev_committee_epochs: BTreeMap<ThresholdKeySlot, Option<CommitteeEpochState>>,
    prev_threshold_history: crate::threshold_history::History,
    added_fraud_slashes: Vec<(ThresholdKeySlot, u64, u32, AccountId)>,
    prev_pending_syscalls: Vec<QueuedThresholdSyscall>,
    prev_completed_receipts: BTreeMap<u64, Option<ThresholdSyscallReceipt>>,
    prev_pending_system_ops: Vec<SystemOp>,
    prev_beacon_buffer: BTreeMap<(u64, AccountId), Option<BeaconSeedCommitmentRecord>>,
    prev_beacon_entries: BTreeMap<Hash256, Option<BeaconNamespaceEntry>>,
    prev_stake_rows: BTreeMap<StakeKey, Option<StakeRow>>,
    prev_stake_header: StakeHeader,
    prev_app_rows: BTreeMap<Hash256, Option<crate::records::AppValue>>,
    prev_paged_cache: Option<paged_cache::PagedCacheUndo>,
    prev_dacme_roster: Option<crate::records::DacmeMap>,
    prev_records: Option<crate::records::RecordsEconomics>,
    prev_tkd_masters: BTreeMap<Hash256, Option<TkdMasterRecord>>,
    pushed_summary: bool,
}

impl SimplexStateUndo {
    pub fn rollback(self, c: &mut Chain) -> Result<(), String> {
        if self.pushed_summary {
            c.block_summaries.pop();
        }
        let mtc_res = if let Some(full) = self.prev_mtc_logs_full {
            c.cert_registry
                .mtc_logs
                .restore_full_snapshot_after_undo(full, Some(self.mtc_undo))
        } else {
            c.cert_registry
                .mtc_logs
                .rollback_dual_track_undo(self.mtc_undo)
        };
        for (id, opt) in self.prev_accounts {
            match opt {
                Some(v) => {
                    c.accounts.insert(id, v);
                }
                None => {
                    c.accounts.remove(&id);
                }
            }
        }
        for (v, opt) in self.prev_reserve_votes {
            match opt {
                Some(r) => {
                    c.reserve_rate_votes.insert(v, r);
                }
                None => {
                    c.reserve_rate_votes.remove(&v);
                }
            }
        }
        for (k, (old_rec, old_rev)) in self.prev_certs {
            match old_rec {
                Some(rec) => {
                    c.cert_registry.records.insert(k, rec);
                }
                None => {
                    c.cert_registry.records.remove(&k);
                }
            }
            match old_rev {
                Some(dt) => {
                    c.cert_registry.revocation_dates.insert(k, dt);
                }
                None => {
                    c.cert_registry.revocation_dates.remove(&k);
                }
            }
        }
        for (s, opt) in self.prev_cert_owners {
            match opt {
                Some(o) => {
                    c.cert_owners.insert(s, o);
                }
                None => {
                    c.cert_owners.remove(&s);
                }
            }
        }
        for (uri, opt) in self.prev_identities {
            match opt {
                Some(reg) => {
                    c.identity_registry.insert(uri, reg);
                }
                None => {
                    c.identity_registry.remove(&uri);
                }
            }
        }
        for (d, opt) in self.prev_dacme {
            match opt {
                Some(exp) => {
                    c.used_dacme_attestations.insert(d, exp);
                }
                None => {
                    c.used_dacme_attestations.remove(&d);
                }
            }
        }
        for (id, opt) in self.prev_l2_signers {
            match opt {
                Some(reg) => {
                    c.l2_signers.insert(id, reg);
                }
                None => {
                    c.l2_signers.remove(&id);
                }
            }
        }
        for (slot, opt) in self.prev_committee_epochs {
            match opt {
                Some(st) => {
                    c.committee_epochs.insert(slot, st);
                }
                None => {
                    c.committee_epochs.remove(&slot);
                }
            }
        }
        c.threshold_history = self.prev_threshold_history;
        for item in self.added_fraud_slashes {
            c.processed_fraud_proofs.remove(&item);
        }
        c.pending_syscalls = self.prev_pending_syscalls;
        for (cid, opt) in self.prev_completed_receipts {
            match opt {
                Some(rec) => {
                    c.completed_receipts.insert(cid, rec);
                }
                None => {
                    c.completed_receipts.remove(&cid);
                }
            }
        }
        c.pending_system_ops = self.prev_pending_system_ops;
        for (k, opt) in self.prev_beacon_buffer {
            match opt {
                Some(rec) => {
                    c.beacon_buffer.insert(k, rec);
                }
                None => {
                    c.beacon_buffer.remove(&k);
                }
            }
        }
        for (k, opt) in self.prev_beacon_entries {
            let old = match &opt {
                Some(entry) => c.beacon_entries.insert(k, entry.clone()),
                None => c.beacon_entries.remove(&k),
            };
            c.sync_tkd_limit_entry(old.as_ref(), opt.as_ref());
        }
        if let Some(pks) = self.prev_dacme_roster {
            c.dacme_attestor_pks = pks;
        }
        c.records = self.prev_records;
        c.staking_rewards.header = self.prev_stake_header;
        if let (Some(ref mut pc), Some(p_undo)) = (&mut c.paged_cache, self.prev_paged_cache) {
            pc.rollback_undo(p_undo);
        } else {
            for (key, row) in self.prev_stake_rows {
                if let Some(r) = row {
                    c.stake_rows.insert(key, r);
                } else {
                    c.stake_rows.remove(&key);
                }
            }
            for (k, row) in self.prev_app_rows {
                match row {
                    Some(v) => {
                        c.app_rows.insert(k, v);
                    }
                    None => {
                        c.app_rows.remove(&k);
                    }
                }
            }
        }
        for (k, opt) in self.prev_tkd_masters {
            match opt {
                Some(rec) => {
                    c.tkd_masters.insert(k, rec);
                }
                None => {
                    c.tkd_masters.remove(&k);
                }
            }
        }

        let s = self.prev_scalars;
        c.height = s.height;
        c.last_block_timestamp_ms = s.last_block_timestamp_ms;
        c.last_block_header_hash = s.last_block_header_hash;
        c.header_log_frontier = s.header_log_frontier;
        c.total_liquid_and_locked_supply_urta = s.total_liquid_and_locked_supply_urta;
        c.cumulative_burned_urta = s.cumulative_burned_urta;
        c.cumulative_slashed_urta = s.cumulative_slashed_urta;
        c.total_gas_supply = s.total_gas_supply;
        c.cumulative_gas_minted = s.cumulative_gas_minted;
        c.cumulative_gas_consumed = s.cumulative_gas_consumed;
        c.cumulative_gas_refunded = s.cumulative_gas_refunded;
        c.gas_rate = s.gas_rate;
        c.emission_ema = s.emission_ema;
        c.staking_rewards.validator_carry_urta = s.validator_carry_urta;
        c.staking_rewards.signer_carry_urta = s.signer_carry_urta;
        c.next_call_id = s.next_call_id;
        c.threshold_accounting = s.threshold_accounting;
        c.next_bundle_id = s.next_bundle_id;
        c.cert_registry.block_height = s.cert_block_height;
        c.cert_registry
            .sync_counts_to(s.cert_active_count, s.cert_revoked_count);
        c.genesis_unix_ms = s.genesis_unix_ms;
        c.fast_beacon = s.fast_beacon;
        c.latest_strong_beacon = s.latest_strong_beacon;
        c.latest_strong_beacon_round = s.latest_strong_beacon_round;
        c.beacon_window_blocks = s.beacon_window_blocks;
        c.beacon_l1_validators = s.beacon_l1_validators.into_iter().collect();
        c.beacon_window_slots = s.beacon_window_slots;
        c.active_beacon_round_start_height = s.active_beacon_round_start_height;
        c.active_beacon_round_start_slot = s.active_beacon_round_start_slot;
        c.active_beacon_batch_id = s.active_beacon_batch_id;
        c.tkd_directory = s.tkd_directory;
        mtc_res
    }
}
