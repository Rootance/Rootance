//! QuantumTrust Network Sovereign Self-Sustaining PoS-BFT PKI Chain Kernel (E-RoT `v0.5.0`).
//!
//! ## Equilibrium Root-of-Trust (E-RoT) Tokenomics & Architecture
//! 1. **Service-Staked PoS-BFT (Five-Pool Proof-of-Service)**: Block production and finality are
//!    secured by `QTN`-staked L1 validators & L2 threshold-HSM signers performing useful PKI work.
//!    Block emission `R_base(h) + α · EMA_30d(burn)` splits **35% L1 Validators & dACME / 40% L2
//!    Threshold-HSM Signers & `PQ-vetKD` / 15% MTC-CT Archive & Independent Mirrors / 7% Compliance
//!    Audit Treasury (`TREASURY_POOL`, hard cap `<= 10%`) / 3% PKI Misissuance Insurance Pool
//!    (`INSURANCE_POOL`, capped at `5%` of total supply — overflow is auto-burned!)**, plus
//!    on-chain validator **slashing** (50% burned, 50% `INSURANCE_POOL`).
//! 2. **Dual-Layer Zero-Oracle One-Hop `Gas` Engine**:
//!    - **Symmetric Account Balances**: **`minted_gas`** (1-hop transferable, minted via 100%
//!      permanent `QTN` burn in `BurnQtnForGas`) and **`received_gas`** (0-hop consume-only,
//!      received via `TransferGas`; spent **before** `minted_gas`). Zero reverse `Gas -> QTN`
//!      redemption and zero privileged `Sponsor` role.
//!    - **Lower Layer (`r_reserve`)**: BFT validator stake-weighted 50% median reserve price
//!      (`SetReserveGasRateVote` — Passkey-signed on-chain tx usable directly from a mobile
//!      operator app with zero SSH / zero daemon restart!), clamped `±12.5%` per 24h epoch.
//!    - **Dynamic Layer (Stock-Flow Dual-Pressure)**: Every 1h window (`1,800` blocks), effective
//!      demand adds liquid `Gas` overhang pressure `max(0, liquid_gas - 24 × target) / 8` to
//!      `max(minted, consumed)`, eliminating exact-target silent hoarding attacks; `mint_rate_uqtn`
//!      is bounded by `[r_reserve, MAX_GAS_MINT_RATE_UQTN]`, `±12.5%` per window, and a `2×`
//!      per-window mint cap.
//!    - **Security-Aligned Pricing Matrix**: `1` light state, `2` short-lived (7d) MTC, `5` 90d
//!      MTC / `PQ-ICCSA`, **`0` revocation (prepaid at issuance!)**, `50` `PQ-vetKD`, `80` 7d
//!      threshold X.509, `120` 90d threshold X.509.
//! 3. **Smooth Exponential Emission + Elastic Burn Recycling + Tiered Staking**:
//!    - Smooth 30-day integer exponential decay (`1.50 -> 0.25 QTN/block`, `T_½ ≈ 2.5 years`, zero
//!      halving-day cliffs) plus `α = 25%` 30-day EMA burn recycling (75% net permanently burned;
//!      strictly anti-self-dealing). Long-run supply is dynamically bounded by burn vs low tail.
//!    - Tiered unbonding cooldowns: **14 days** for L1/delegated stake, **28 days** for L2
//!      threshold-HSM signer bonds (`is_l2_signer = true`). Fiat / USDC billing lives strictly off-chain.
//!
//! ## Security Fixes over v0.2.1
//! - **Real NIST P-256 ECDSA (`p256`)** for `COSE -7 (ES256)` Passkeys (no more SHA-256 secret tag).
//! - **Corrected `RFC 9964`** citation for `COSE -49 (ML-DSA-65)` (was mis-cited as `RFC 9864`).
//! - **Complete length-prefixed `signing_digest(chain_id)`** covering every byte of every payload
//!   variant (including `new_cred.alg`, `new_cred.public_key_bytes`, `subject_pk`, full `ciphertext`,
//!   and `tpk`).
//! - **Complete `pq_lock` quantum ratchet**: Once enabled, `COSE -7 (ES256)` is permanently barred
//!   from **ALL** state-mutating operations (transfers, unbonding, `vetKD`, X.509 issuance, rotation).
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
    compute_reshare_selftest_digest, compute_slash_amount_uqtn, fraud_proof_replay_key,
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
    authorize_identity_claim, authorize_vetkd_verified_domain_extraction_at_time,
    IdentityRegistration, IdentityRegistry,
};
use crate::rewards::{StakingRewardBalance, StakingRewardLedger};
use crate::stake::{G0Header, StakeKey, StakeRow, StakeRows, StakeTime};
pub use crate::state_delta::{
    acct_state_key, beacon_batch_state_key, beacon_buf_state_key, beacon_round_state_key,
    cert_state_key, comm_state_key, compute_standalone_v8_state_root, dacme_state_key,
    decode_state_db_entry, deleg_state_key, fold_standalone_append_root, global_state_key,
    ident_state_key, prove_standalone_v8_state_key, receipt_state_key, reward_state_key,
    rvote_state_key, signer_state_key, slash_state_key, state_db_key, syscall_state_key,
    sysop_state_key, timelock_utc_key_scoped_state_key, timelock_utc_state_key,
    tsa_digest_state_key, verify_standalone_v8_state_proof, vetkd_directory_state_key,
    vetkd_master_state_key, BeaconNamespaceEntry, BeaconSeedCommitmentRecord, DecodedStateEntry,
    ExternalBlockCommitments, GenesisStaticAnchor, GlobalEconomicsState, PersistedCertState,
    PublicTimelockKeyRecord, StateDelta, StrongBeaconRecord, TimestampAnchorRecord, V8StateProof,
    VetKdDirectoryEntry, VetKdDirectorySummary, VetKdMasterRecord, MAX_ACTIVE_VETKD_MASTERS,
    NS_BEACON, NS_BEACON_BUF,
};
use crate::system_ops::{compute_system_ops_root, GatewayFeeRecord, SystemOp};

/// Bounded finality window (`64` blocks, `~2 min` at 2 s slots) during which a quorum-signed
/// multi-master `TransitionVetKdMasterStatus` operation remains valid after `signed_height`.
pub const VETKD_MASTER_OP_HEIGHT_WINDOW_BLOCKS: u64 = 64;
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
    DEFAULT_LEAF_VALIDITY_BLOCKS, DER_ALG_ID_ML_DSA_65, QTN_DEFAULT_PEN,
};
use crate::p2p_node::{
    choose_live_signers, is_safe_acme_dns_identifier, slot_nonce_manifest_digest, slot_w1_digest,
    NetworkedP2pCluster, PrivateOnlineSignClusterOutcome, ReplicaFailure, WirePairwiseMaskOpening,
    WirePoly, WireSigShareBundle, VETKD_BASE_SESSION_LIMIT,
};
use crate::pki_chain::{
    DAcmeReplicaAttestation, RootTrack, DEFAULT_PUBLIC_CRL_URL, DEFAULT_PUBLIC_ICA_URL,
};
use crate::pq_vetkd::{
    AggregatedEncryptedVetKdShare, PqTransportPublicKey, PqVetKdCiphertext,
    PqVetKdMasterPublicKey, VetKdIdentityScope,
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
mod economics;
pub use economics::*;
mod gateway;
pub use gateway::*;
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
mod vetkd;
pub use vetkd::*;

pub const DEFAULT_CHAIN_ID: &str = "qtn-sovereign-devnet-5";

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
    /// ... or the settled gateway fee (gateway-operation blocks).
    gateway_fee: Option<GatewayFeeRecord>,
    block_entropy: Hash256,
    delivered_receipts: Vec<ThresholdSyscallReceipt>,
    gas_minted: u64,
    gas_consumed: u64,
    gas_refunded: u64,
    gas_mint_burned_uqtn: u64,
    gas_mint_rate_uqtn: u64,
    reserve_rate_uqtn: u64,
    emission_slots: u64,
    settlement: PoolSettlement,
    randao_reveal: Hash256,
    next_randao_commit: Hash256,
    note: String,
}

/// Maximum length of a `PQ-vetKD` identity suffix (`CallAppVaultDerive`, `/pki/vetkd/derive`).
pub const MAX_VETKD_IDENTITY_SUFFIX_BYTES: usize = 128;
/// Maximum `PQ-vetKD` encrypted payload carried inside a queued syscall / HTTP request.
pub const MAX_VETKD_PAYLOAD_BYTES: usize = 64 * 1024;

/// Allocates the next on-chain syscall `call_id`. On-chain call IDs share the replicas' vetKD
/// session tombstone space with gateway sessions (`GATEWAY_VETKD_SESSION_NAMESPACE`, bit 63) and
/// leave bits `56..=62` free for retry attempts (`VETKD_RETRY_SHIFT`), so the two origins and
/// their retries can never collide.
fn allocate_call_id(next: &mut u64) -> Result<u64, String> {
    let id = *next;
    if id == 0 || id >= VETKD_BASE_SESSION_LIMIT {
        return Err("CALL_ID_SPACE_EXHAUSTED: on-chain syscall id outside the chain namespace".into());
    }
    *next = id + 1;
    Ok(id)
}

/// Upper bound on pre-signature bundles consumed by one P2P threshold signing request
/// (leaves 8 full FIPS 204 rejection attempts even after `f = 4` sequential replica failures).
pub const MAX_P2P_SIGN_ATTEMPTS: usize = 12;

pub struct QuantumTrustChain {
    pub chain_id: String,
    pub height: u64,
    pub total_liquid_and_locked_supply_uqtn: u64,
    pub cumulative_burned_uqtn: u64,
    pub cumulative_slashed_uqtn: u64,
    /// Sum of spendable Gas and locked storage bonds across all accounts.
    pub total_gas_supply: u64,
    /// Cumulative `Gas` minted since genesis (via permanent `QTN` burns or devnet faucet).
    pub cumulative_gas_minted: u64,
    /// Cumulative `Gas` consumed across finalized blocks & gateway operations since genesis.
    pub cumulative_gas_consumed: u64,
    /// Cumulative prepaid `Gas` refunded by `SyscallFailed` receipts since genesis.
    pub cumulative_gas_refunded: u64,
    /// Dual-layer zero-oracle dynamic `QTN -> Gas` burn-rate controller (`r_reserve` + Stock-Flow).
    pub gas_rate: GasRateState,
    /// Rolling 30-day EMA tracker for demand-elastic burn recycling (`α = 25%`).
    pub emission_ema: EmissionEmaState,
    /// On-chain Passkey-signed validator `r_reserve` votes (`validator_account -> uQTN/Gas`).
    pub reserve_rate_votes: BTreeMap<AccountId, u64>,
    pub accounts: IndexedAccounts,
    pub signer_pool_account: AccountId,
    pub archive_pool_account: AccountId,
    /// On-chain Compliance Audit Treasury funded by 7% of block emission (hard cap `<= 10%`).
    pub treasury_pool_account: AccountId,
    /// On-chain PKI Misissuance Insurance Pool funded by 3% emission (capped at 5% supply) + 50% slashing.
    pub insurance_pool_account: AccountId,
    /// Maps `(delegator_account, validator_account)` -> actively delegated `uQTN`.
    pub delegations: BTreeMap<(AccountId, AccountId), u64>,
    /// Maps certificate `serial_be` -> owning `AccountId` (authorizes on-chain `RevokeCert`).
    pub cert_owners: BTreeMap<Vec<u8>, AccountId>,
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
    pub identity_registry: IdentityRegistry,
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
    genesis_dacme: Option<crate::qvsp::DacmeMap>,
    /// Shared (`Arc`) so gateway handlers can run network-bound RPCs (challenge validation,
    /// vetKD) WITHOUT holding the global gateway lock. All methods take `&self`.
    pub p2p_cluster: Arc<NetworkedP2pCluster>,
    pub ica_transcript: PqKeyTranscript,
    pub ica_dn: DistinguishedName,
    pub ica_ski: [u8; 20],
    pub root_cert_der: Vec<u8>,
    pub ica_cert_der: Vec<u8>,
    pub vetkd_mpk: PqVetKdMasterPublicKey,
    pub public_bundle_queue: VecDeque<PreSignatureBundlePublic>,
    /// Replicas holding the nonce share of each queued bundle that did not reach every replica
    /// (no entry: all replicas hold it). Runtime-only, like the queue: not persisted, not hashed.
    pub presig_holders: BTreeMap<u64, BTreeSet<NodeId>>,
    /// Monotonic pre-signature bundle ID counter for automatic pool replenishment (never reuses WAL IDs).
    pub next_bundle_id: u64,
    /// Requests committed in finalized Block `h`, executed post-finality in Block `h + 1`!
    pub pending_syscalls: Vec<QueuedThresholdSyscall>,
    pub completed_receipts: BTreeMap<u64, ThresholdSyscallReceipt>,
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
    /// Latest finalized zero-bias threshold `PQ-vetKD` `StrongBeacon` output.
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
    pub beacon_entries: BTreeMap<Hash256, BeaconNamespaceEntry>,
    /// Active ephemeral threshold RLWE-PKE `StrongBeacon` batch ID (Phase 4A, zero MP12 usage).
    pub active_beacon_batch_id: Option<u64>,
    /// Bounded on-chain multi-master `PQ-vetKD` registry (`NS_VETKD_KEY`, `<= 16` live masters; Phase 5).
    pub vetkd_masters: BTreeMap<Hash256, VetKdMasterRecord>,
    /// Authenticated activation schedule, allocator and total storage bonds.
    qvsp: Option<crate::qvsp::QvspEconomics>,
    app_rows: BTreeMap<Hash256, crate::qvsp::AppValue>,
    pub(crate) g0_cutover: Option<Box<crate::stake::StakeCutover>>,
    pub(crate) stake_rows: BTreeMap<StakeKey, StakeRow>,
    /// Authenticated on-chain multi-master `PQ-vetKD` directory summary (`NS_VETKD_KEY`, `id = [0]`).
    pub vetkd_directory: Option<VetKdDirectorySummary>,
    /// Optional local single-host proposer RANDAO master seed (zeroized on drop; runtime-only).
    local_randao_seed: zeroize::Zeroizing<[u8; 32]>,
    next_call_id: u64,
    rng: ChaCha20Rng,
    pub(crate) wal_baseline_state_root: std::sync::Mutex<Option<Hash256>>,
    pub(crate) wal_unjournaled_mutation: std::sync::atomic::AtomicBool,
    pub(crate) block_next_bundle_ids: BTreeMap<u64, u64>,
}

impl QuantumTrustChain {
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
        vetkd_mpk: PqVetKdMasterPublicKey,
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
            accounts.insert(
                sys_acct,
                PasskeyAccountState {
                    account_id: sys_acct,
                    credentials: BTreeMap::new(),
                    pq_lock: true,
                    key_epoch: 1,
                    tx_nonce: 0,
                    locked_bond_uqtn: 0,
                    delegated_uqtn: 0,
                    unbonding_uqtn: 0,
                    unbond_unlock_height: 0,
                    liquid_uqtn: 0,
                    minted_gas: 0,
                    received_gas: 0,
                    guardian_account: None,
                    guardian_policy_ref: None,
                    pending_recovery: None,
                    recovery_frozen_until_unix_ms: 0,
                    is_l2_signer: false,
                    randao_nonce: 0,
                    randao_commit: ByteArray::new([0u8; 32]),
                    unbond_unlock_unix_ms: 0,
                    stake_sheet: None,
                    locked_governance_gas: 0,
                    locked_storage_gas: 0,
                },
            );
        }

        let start_height = cert_registry.block_height;
        let max_existing_bundle = public_bundle_queue
            .iter()
            .map(|b| b.bundle_id)
            .max()
            .unwrap_or(0);
        let threshold_accounting = crate::threshold::Accounting::genesis(
            vetkd_mpk.master_key_id().expect("canonical genesis MPK"),
        );
        let dacme_attestor_pks = p2p_cluster.node_auth_pks.clone();
        Self {
            chain_id: DEFAULT_CHAIN_ID.to_string(),
            height: start_height,
            total_liquid_and_locked_supply_uqtn: 0,
            cumulative_burned_uqtn: 0,
            cumulative_slashed_uqtn: 0,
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
            delegations: BTreeMap::new(),
            cert_owners: BTreeMap::new(),
            identity_registry: BTreeMap::new(),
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
            vetkd_mpk,
            public_bundle_queue,
            presig_holders: BTreeMap::new(),
            next_bundle_id: max_existing_bundle.saturating_add(1).max(1),
            pending_syscalls: Vec::new(),
            completed_receipts: BTreeMap::new(),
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
            beacon_entries: BTreeMap::new(),
            active_beacon_batch_id: None,
            vetkd_masters: BTreeMap::new(),
            qvsp: None,
            g0_cutover: None,
            stake_rows: BTreeMap::new(),
            app_rows: BTreeMap::new(),
            vetkd_directory: None,
            local_randao_seed: zeroize::Zeroizing::new([0u8; 32]),
            next_call_id: 1,
            rng: os_seeded_rng(),
            wal_baseline_state_root: std::sync::Mutex::new(None),
            wal_unjournaled_mutation: std::sync::atomic::AtomicBool::new(false),
            block_next_bundle_ids: BTreeMap::new(),
        }
    }

    /// Registers a genesis/user account, enforcing non-reserved ID, canonical public key encoding,
    /// `pq_lock` compatibility, and duplicate rejection (strict supply accounting).
    pub(crate) fn register_passkey_account(
        &mut self,
        account_id: AccountId,
        initial_cred: PasskeyCredential,
        pq_lock: bool,
        locked_bond_uqtn: u64,
        initial_liquid_uqtn: u64,
    ) -> Result<(), String> {
        account_id.ensure_registrable().map_err(|e| e.to_string())?;
        if self.accounts.contains_key(&account_id) {
            return Err("ACCOUNT_ID_ALREADY_EXISTS: account_id already registered".into());
        }
        validate_passkey_credential(&initial_cred)?;
        // System operations cannot prove a WebAuthn binding. Use RegisterAccount.
        initial_cred.check_rp(None)?;
        if pq_lock && !initial_cred.alg.is_pq() {
            return Err("cannot create pq_lock account with classical COSE -7 credential".into());
        }
        let added = locked_bond_uqtn
            .checked_add(initial_liquid_uqtn)
            .ok_or("supply overflow")?;
        self.total_liquid_and_locked_supply_uqtn = self
            .total_liquid_and_locked_supply_uqtn
            .checked_add(added)
            .ok_or("total supply overflow")?;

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
                // Under G0 the system operation credits the sheet and derives this projection.
                locked_bond_uqtn: if self.staking_rewards.g0.is_some() {
                    0
                } else {
                    locked_bond_uqtn
                },
                delegated_uqtn: 0,
                unbonding_uqtn: 0,
                unbond_unlock_height: 0,
                liquid_uqtn: initial_liquid_uqtn,
                minted_gas: 0,
                received_gas: 0,
                guardian_account: None,
                guardian_policy_ref: None,
                pending_recovery: None,
                recovery_frozen_until_unix_ms: 0,
                is_l2_signer: false,
                randao_nonce: 0,
                randao_commit: ByteArray::new([0u8; 32]),
                unbond_unlock_unix_ms: 0,
                stake_sheet: self.staking_rewards.g0.as_ref().map(|_| Box::default()),
                locked_governance_gas: 0,
                locked_storage_gas: 0,
            },
        );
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
            ThresholdKeySlot::VetKd => {
                if state.public_key_bytes.is_empty() {
                    return Err("VetKd committee slot requires non-empty public key bytes".into());
                }
            }
        }
        self.committee_epochs.insert(state.key_slot, state);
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
        let tx_digests = block_tx_digests(i.new_height, &i.txs, i.gateway_fee.as_ref());
        let commitments = match external_commitments {
            Some(c) => c,
            None => self.standalone_v8_commitments(i.prev_block_hash, i.new_height)?,
        };
        let tx_merkle_root = compute_tx_subtree_root(&tx_digests);
        let pending_syscalls_root = hash_digest_list(
            b"QTN-PENDING-SYSCALLS-V3|",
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
            total_active_stake_uqtn: self.total_active_stake_uqtn(),
            base_emission_uqtn: st.base_emission,
            randao_reveal: ByteArray::new(i.randao_reveal),
            next_randao_commit: ByteArray::new(i.next_randao_commit),
        };
        let accounting_root = FinalizedPublicBlock::compute_accounting_root(&BlockAccountingInputs {
            pos_seal: &pos_seal,
            tx_count: tx_digests.len(),
            gas_minted: i.gas_minted,
            gas_consumed: i.gas_consumed,
            gas_mint_burned_uqtn: i.gas_mint_burned_uqtn,
            insurance_overflow_burned_uqtn: st.insurance_overflow_burned_uqtn,
            burned_uqtn: st.burned_uqtn,
            burn_recycled_uqtn: st.burn_recycled_uqtn,
            validator_pool_uqtn: st.validator_pool_uqtn,
            signer_pool_uqtn: st.signer_pool_uqtn,
            archive_pool_uqtn: st.archive_pool_uqtn,
            treasury_pool_uqtn: st.treasury_pool_uqtn,
            insurance_pool_uqtn: st.insurance_pool_uqtn,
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
            total_supply_uqtn: st.new_total_supply,
            cumulative_burned_uqtn: st.new_cum_burned,
            total_gas_supply: self.total_gas_supply,
            gas_mint_rate_uqtn: i.gas_mint_rate_uqtn,
            reserve_rate_uqtn: i.reserve_rate_uqtn,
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
            gas_mint_rate_uqtn: i.gas_mint_rate_uqtn,
            reserve_rate_uqtn: i.reserve_rate_uqtn,
            total_gas_supply: self.total_gas_supply,
            gas_mint_burned_uqtn: i.gas_mint_burned_uqtn,
            insurance_overflow_burned_uqtn: st.insurance_overflow_burned_uqtn,
            burned_uqtn: st.burned_uqtn,
            burn_recycled_uqtn: st.burn_recycled_uqtn,
            validator_pool_uqtn: st.validator_pool_uqtn,
            signer_pool_uqtn: st.signer_pool_uqtn,
            archive_pool_uqtn: st.archive_pool_uqtn,
            treasury_pool_uqtn: st.treasury_pool_uqtn,
            insurance_pool_uqtn: st.insurance_pool_uqtn,
            total_supply_uqtn: st.new_total_supply,
            cumulative_burned_uqtn: st.new_cum_burned,
            pos_seal,
            fast_plane_finality_sig,
            delivered_receipts: i.delivered_receipts,
            timestamp_unix_ms: i.timestamp_unix_ms,
            gas_refunded: i.gas_refunded,
            emission_slots: i.emission_slots,
            txs: i.txs,
            system_ops,
            system_ops_root,
            gateway_fee: i.gateway_fee,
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
    /// `Gas` model (100% permanent `QTN` burn on `BurnQtnForGas`, fixed `Gas` weights per signing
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
    fn credit_vetkd_challenge_refund_received_gas(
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

    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    fn execute_tx_block_stage123_inner(
        &mut self,
        proposer_account: AccountId,
        candidate_txs: Vec<SignedPasskeyTx>,
        replay: Option<&FinalizedPublicBlock>,
        simplex_slot: Option<(u64, u64, Hash256, u64)>,
        simplex_randao: Option<(Hash256, Hash256)>,
        mut dirty_out: Option<&mut DirtyStateTracker>,
        mut stage4_undo_out: Option<&mut Option<Stage4OverlayUndo>>,
        mut filter_ctx: Option<&mut Stage12FilterContext>,
        witness_free_replay: bool,
        replay_settlement: Option<&StrongBeaconRecord>,
    ) -> Result<BlockSealInputs, String> {
        if replay.is_none() && simplex_slot.is_none() {
            self.check_unjournaled_mutation_before_step();
        }
        let (new_height, timestamp_unix_ms, mut block_entropy) = match simplex_slot {
            Some((h, ts, ent, _)) => (h, ts, ent),
            None => self.next_block_slot(None, replay)?,
        };
        let (effective_slot, emission_slots) = if self.genesis_unix_ms > 0 {
            let prev_ts = if self.last_block_timestamp_ms == 0 {
                self.genesis_unix_ms
            } else {
                self.last_block_timestamp_ms
            };
            (
                wall_slot(self.genesis_unix_ms, timestamp_unix_ms),
                wall_slot_emission_slots(self.genesis_unix_ms, prev_ts, timestamp_unix_ms),
            )
        } else {
            (new_height, emission_slots(self.height, new_height))
        };
        let prev_block_hash = self
            .finalized_chain
            .last()
            .map(FinalizedPublicBlock::header_hash)
            .unwrap_or(self.last_block_header_hash);

        // =========================================================================
        // STAGE 1: Execute ALL candidate_txs against zero-clone Copy-on-Write Overlays!
        // =========================================================================
        let mut staged_accounts = OverlayMap::new(&self.accounts);
        let mut staged_delegations = OverlayMap::new(&self.delegations);
        let mut staged_smt = CertRegistryOverlay::new(&self.cert_registry);
        let mut staged_cert_owners = OverlayMap::new(&self.cert_owners);
        let mut staged_identities = OverlayMap::new(&self.identity_registry);
        let mut staged_beacon_buffer = OverlayMap::new(&self.beacon_buffer);
        let mut staged_beacon_entries = OverlayMap::new(&self.beacon_entries);
        let mut staged_latest_strong_beacon = self.latest_strong_beacon;
        let mut staged_latest_strong_beacon_round = self.latest_strong_beacon_round;
        let mut staged_active_round_start_height = self.active_beacon_round_start_height;
        let mut staged_active_round_start_slot = self.active_beacon_round_start_slot;
        let mut tx_dirty = DirtyStateTracker::default();
        let mut staged_used_dacme = OverlayMap::new(&self.used_dacme_attestations);
        let expired_dacme: Vec<Hash256> = staged_used_dacme
            .iter()
            .filter(|(_, &exp)| exp < new_height)
            .map(|(&d, _)| d)
            .collect();
        for d in expired_dacme {
            staged_used_dacme.remove(&d);
            tx_dirty.dacme_attestations.insert(d);
        }
        let mut staged_l2_signers = OverlayMap::new(&self.l2_signers);
        use crate::threshold_history::{EvidenceRecord, Record};
        // `History` uses persistent `rpds::RedBlackTreeMapSync` (`O(1)` Arc root clone).
        let mut staged_history = self.threshold_history.clone();
        staged_history.expire(new_height, &mut tx_dirty.threshold_history);
        let mut staged_committee_epochs = OverlayMap::new(&self.committee_epochs);
        let mut staged_masters = OverlayMap::new(&self.vetkd_masters);
        let mut staged_apps = OverlayMap::new(&self.app_rows);
        let mut staged_qvsp = self.qvsp;
        crate::qvsp::advance_protocol(&mut staged_qvsp, new_height, timestamp_unix_ms)?;
        let mut next_dacme: Option<Arc<crate::qvsp::DacmeMap>> = None;
        let mut next_beacon: Option<Arc<BTreeSet<AccountId>>> = None;
        let mut next_window = self.beacon_window_slots;
        let mut keyed_orders = BTreeMap::<_, (Hash256, crate::threshold::RegisteredHold)>::new();
        let mut staged_processed_fraud_proofs = OverlaySet::new(&self.processed_fraud_proofs);
        let mut staged_next_call_id = self.next_call_id;
        let simplex = dirty_out.is_some();
        if self.threshold_accounting.signed_genesis && !simplex {
            return Err("signed genesis requires Simplex".into());
        }
        let mut accounting = self.threshold_accounting.clone();
        if !simplex && accounting.vetkd_policy.is_some() {
            return Err("vetKD reservation policy requires Simplex".into());
        }
        let provided_randao = simplex_randao.or_else(|| {
            replay.and_then(|b| {
                let r = *b.pos_seal.randao_reveal;
                let c = *b.pos_seal.next_randao_commit;
                (r != [0u8; 32] || c != [0u8; 32]).then_some((r, c))
            })
        });
        let (randao_reveal, next_randao_commit, next_fast_beacon) =
            self.verify_or_derive_randao_on_staged(
                &mut staged_accounts,
                Some(&mut tx_dirty.accounts),
                proposer_account,
                new_height,
                &mut block_entropy,
                staged_latest_strong_beacon,
                provided_randao,
                replay.is_some(),
                accounting.signed_genesis,
                simplex,
            )?;
        // `R2-TB-05`, `R2-TB-06`, `B09`: Stamp (live) or strictly verify (replay/Simplex) block
        // height and timestamp on any pending `AnchorTimestampDigest` / `ArchivePublicTimelockKey`.
        Self::reconcile_block_time_system_ops(
            &mut self.pending_system_ops,
            &mut staged_beacon_entries,
            Some(&mut tx_dirty.beacon_entries),
            new_height,
            timestamp_unix_ms,
            next_fast_beacon,
            staged_latest_strong_beacon,
            self.genesis_unix_ms,
            &mut staged_active_round_start_height,
            &mut staged_active_round_start_slot,
            replay.is_some() || simplex,
        )?;
        let mut specs = BTreeMap::new();
        let mut staged_rewards = RewardLedgerOverlay::new(&self.staking_rewards);
        let stake_time = StakeTime {
            height: new_height,
            timestamp_ms: timestamp_unix_ms,
            clocked: self.genesis_unix_ms != 0,
        };
        let mut staged_stake = OverlayMap::new(&self.stake_rows);
        self.activate_g0(
            new_height,
            &mut staged_accounts,
            &mut staged_delegations,
            &mut staged_stake,
            &mut staged_rewards,
            &mut tx_dirty,
        )?;
        if let Some(h) = staged_rewards.g0.as_mut() {
            self.stage_system_stake(
                h,
                &mut staged_accounts,
                &mut tx_dirty.accounts,
                timestamp_unix_ms,
            )?;
            h.cleanup(&self.stake_rows, &mut staged_stake, timestamp_unix_ms)?;
        }
        // Block time: stamped into revocation dates (never taken from transaction payloads).
        let block_time_utc = format_x509_time_from_unix(timestamp_unix_ms / 1_000);
        let mut staged_gas_rate = self.gas_rate.clone();
        let mut staged_ema = self.emission_ema.clone();
        let mut staged_reserve_votes = OverlayMap::new(&self.reserve_rate_votes);
        let mut staged_total_gas_supply = self.total_gas_supply;
        let mut delivered_receipts = Vec::new();
        let mut block_gas_refunded = 0u64;
        // A skipped terminal slot settles before rate rollover and before
        // any candidate transaction can observe the payer or the serial.
        if simplex {
            let mut expired_beacons = Vec::new();
            for call in &self.pending_syscalls {
                let e = call.execution().ok_or("missing execution")?;
                if new_height <= e.context.expires_at_height {
                    continue;
                }
                if let Some(round) = e.beacon_round {
                    expired_beacons.push((
                        round,
                        call.enqueued_height(),
                        e.beacon_seed_set_root,
                        e.registered_hold.map(|_| e.context.key_id),
                    ));
                }
                if e.registered_hold.is_some() {
                    let key = *e.context.key_id;
                    let rec = staged_masters.get_mut(&key).ok_or("UNKNOWN_VETKD_MASTER")?;
                    call.validate_pending(
                        &self.chain_id,
                        &rec.order_accounting(&accounting),
                        &self.ica_transcript.pk_bytes,
                    )?;
                    rec.settle_order(e)?;
                    if let Some(marker) = spent_scheduled_pulse(call, e) {
                        let key = marker.state_key();
                        staged_beacon_entries.insert(key, marker);
                        tx_dirty.beacon_entries.insert(key);
                    }
                    tx_dirty.vetkd_masters.insert(key);
                } else {
                    call.validate_pending(
                        &self.chain_id,
                        &accounting,
                        &self.ica_transcript.pk_bytes,
                    )?;
                    accounting.settle_vetkd(e)?;
                }
                let payer = e.debited_account;
                let refund = call.refundable_gas()?;
                if refund != 0 {
                    let account = staged_accounts
                        .get_mut(&payer)
                        .ok_or("missing refund payer")?;
                    account.received_gas = account
                        .received_gas
                        .checked_add(refund)
                        .ok_or("refund overflow")?;
                    account
                        .received_gas
                        .checked_add(account.minted_gas)
                        .ok_or("payer gas overflow")?;
                    staged_total_gas_supply = staged_total_gas_supply
                        .checked_add(refund)
                        .ok_or("gas supply overflow")?;
                    block_gas_refunded = block_gas_refunded
                        .checked_add(refund)
                        .ok_or("refund overflow")?;
                    let open_h = staged_gas_rate.window_open_height.max(
                        if self.genesis_unix_ms == 0 {
                            staged_gas_rate.window_index * GAS_RATE_WINDOW_BLOCKS
                        } else {
                            0
                        },
                    );
                    if e.context.enqueued_height >= open_h {
                        staged_gas_rate.window_gas_consumed = staged_gas_rate
                            .window_gas_consumed
                            .checked_sub(refund)
                            .ok_or("refund exceeds window consumption")?;
                    }
                    tx_dirty.accounts.insert(payer);
                }
                if let QueuedThresholdSyscall::ThresholdX509Sign { serial_be, .. } = call {
                    if !serial_be.is_empty() {
                        let key = cert_smt_key(&self.ica_ski, serial_be);
                        staged_cert_owners.remove(serial_be.as_slice());
                        tx_dirty.certs.insert(key);
                        if staged_smt.records.get(&key).is_some_and(|r| {
                            r.status
                                == (CertLifecycleStatus::PendingIssuance {
                                    call_id: call.call_id(),
                                })
                        }) {
                            staged_smt.revoke_certificate_at(
                                &key,
                                5,
                                &block_time_utc,
                                new_height,
                            )?;
                            tx_dirty.ct_events.push(staged_smt.records[&key].clone());
                        }
                    }
                }
                tx_dirty.syscalls.insert(call.call_id());
                delivered_receipts.push(ThresholdSyscallReceipt::Expired {
                    call_id: call.call_id(),
                    completed_height: new_height,
                    caller_account: call.caller_account(),
                    debited_account: payer,
                    refunded_gas: refund,
                });
            }
            // Decide once, after all overdue holds and refunds have settled.
            // Even the records for expired rounds use this block's policy.
            accounting.begin_vetkd_block(new_height, &self.pending_syscalls)?;
            for (round, enqueued_height, seed_set_root, key) in expired_beacons {
                self.retire_failed_strong_beacon_round(
                    key.or_else(|| accounting.active_vetkd_master()),
                    round,
                    enqueued_height,
                    seed_set_root,
                    new_height,
                    timestamp_unix_ms,
                    effective_slot,
                    &staged_accounts,
                    &mut staged_beacon_buffer,
                    &mut staged_beacon_entries,
                    &mut tx_dirty,
                    staged_latest_strong_beacon,
                    &mut staged_latest_strong_beacon_round,
                    &mut staged_active_round_start_height,
                    &mut staged_active_round_start_slot,
                );
            }
        }
        let vote_median = Self::reserve_vote_median_overlay(
            &staged_accounts,
            &staged_delegations,
            &staged_reserve_votes,
        );
        staged_gas_rate.advance_to_slot_at_height_with_reserve(
            effective_slot,
            new_height,
            crate::qvsp::liquid_gas_supply(staged_total_gas_supply, self.qvsp),
            vote_median,
        );
        let active_rate = staged_gas_rate.mint_rate_uqtn;
        let active_reserve = staged_gas_rate.reserve_rate_uqtn;

        let mut newly_queued_syscalls: Vec<QueuedThresholdSyscall> = Vec::new();
        let mut applied_txs: Vec<SignedPasskeyTx> = Vec::with_capacity(candidate_txs.len());

        let mut block_gas_minted = 0u64;
        let mut block_gas_consumed = 0u64;
        let mut block_gas_mint_burned_uqtn = 0u64;
        let mut block_slashed_uqtn = 0u64;
        let mut block_slash_burned_uqtn = 0u64;
        let verifier = Plonky3ReshareProofVerifier;

        let mut payers = BTreeMap::new();
        let mut block_submitted_beacon_rounds: BTreeSet<u64> = BTreeSet::new();
        let user_count = candidate_txs.len();
        let mut inputs: Vec<_> = candidate_txs.into_iter().map(|tx| (tx, None)).collect();
        for op in &self.pending_system_ops {
            match op {
                SystemOp::EnqueueGatewayOrder { order } => {
                    if !simplex
                        || !matches!(
                            order.request.payload,
                            SystemPrimitivePayload::CallAppVaultDerive { .. }
                                | SystemPrimitivePayload::CallTimelockDerive { .. }
                                | SystemPrimitivePayload::DeriveVetKdIdentityKey { .. }
                                | SystemPrimitivePayload::DeriveVetKdByKey { .. }
                                | SystemPrimitivePayload::RequestThresholdX509Cert { .. }
                        )
                    {
                        return Err("invalid gateway order".into());
                    }
                    inputs.push((order.request.clone(), order.fee.clone()));
                }
                SystemOp::SubmitBeaconSeed { round, account, .. }
                | SystemOp::SubmitEphemeralBeaconSeed { round, account, .. } => {
                    if simplex && *account != proposer_account {
                        return Err(format!(
                            "BEACON_SEED_ACCOUNT_MUST_MATCH_PROPOSER: seed contributor {} != block proposer {}",
                            account, proposer_account
                        ));
                    }
                    // `R2-TB-01`: Enforce frozen collection window against the EXACT executing
                    // `(new_height, effective_slot)` on proposer system ops as well!
                    if self.is_beacon_round_frozen_at(*round, new_height, effective_slot) {
                        return Err(format!(
                            "BEACON_ROUND_COLLECTION_FROZEN: proposer beacon seed for round {} submitted at/after trigger height {} / slot {}",
                            round, new_height, effective_slot
                        ));
                    }
                    block_submitted_beacon_rounds.insert(*round);
                }
                _ => {}
            }
        }
        let candidate_orders_for_filter: Vec<crate::threshold::GatewayOrder> =
            if let Some(ref mut fc) = filter_ctx {
                let orders = std::mem::take(&mut fc.candidate_gateway_orders);
                for order in &orders {
                    inputs.push((order.request.clone(), order.fee.clone()));
                }
                orders
            } else {
                Vec::new()
            };

        let q4 = staged_qvsp.and_then(|q| q.q4_at(new_height));
        let preverified_inputs = (!witness_free_replay && inputs.len() >= 4)
            .then(|| self.preverify_stage1_inputs_parallel(&inputs, q4));
        let mut mutated_cred_accounts: BTreeSet<AccountId> = BTreeSet::new();
        let mut accepted_ordinal: usize = 0;
        let mut background_count = 0usize;
        let mut reveal_count = 0usize;
        let q1_active = self.qvsp.is_some_and(|q| q.q1_active(new_height));
        let mut stage1_new_vetkd_count: u64 = 0;
        let (mut filter_active_user_syscalls, mut filter_active_vetkd_callers) =
            if filter_ctx.is_some() {
                let mut cnt = 0usize;
                let mut callers = BTreeSet::new();
                for q in &self.pending_syscalls {
                    let Some(e) = q.execution() else { continue };
                    if new_height > e.context.expires_at_height {
                        continue;
                    }
                    if e.crl.is_none() && e.self_test.is_none() && e.beacon_round.is_none() {
                        cnt += 1;
                        if matches!(q, QueuedThresholdSyscall::VetKdDerive { .. }) {
                            callers.insert(q.caller_account());
                        }
                    }
                }
                (cnt, callers)
            } else {
                (0, BTreeSet::new())
            };
        let mut filter_pending_refunds_by_payer: BTreeMap<AccountId, u64> = BTreeMap::new();
        let mut filter_pending_refund_total: u64 = 0;
        if filter_ctx.is_some() {
            for q in &self.pending_syscalls {
                let Some(e) = q.execution() else { continue };
                if new_height > e.context.expires_at_height || q.paid_gas() == 0 {
                    continue;
                }
                if let Ok(r) = q.refundable_gas() {
                    if r > 0 {
                        let entry = filter_pending_refunds_by_payer
                            .entry(e.debited_account)
                            .or_insert(0);
                        *entry = entry.saturating_add(r);
                        filter_pending_refund_total = filter_pending_refund_total.saturating_add(r);
                    }
                }
            }
        }

        let mut block_dirty = tx_dirty;
        for (input_idx, (mut tx, fee)) in inputs.into_iter().enumerate() {
            let pv = preverified_inputs.as_ref().map(|v| &v[input_idx]);
            let is_filtering = filter_ctx.is_some();
            let is_user_tx = input_idx < user_count;
            let expected_nonce_at_attempt = staged_accounts
                .get(&tx.sender)
                .map_or(0, |a| a.tx_nonce)
                .saturating_add(1);
            let tx_digest_cached = pv
                .map(|p| p.tx_digest)
                .unwrap_or_else(|| tx.signing_digest());

            let may_mutate_accounting = matches!(
                tx.payload,
                SystemPrimitivePayload::ProposeCommitteeRotation { .. }
                    | SystemPrimitivePayload::RespondReshareComplaint { .. }
                    | SystemPrimitivePayload::ActivateResharedEpoch { .. }
                    | SystemPrimitivePayload::ReplenishVetKdPerturbationPool { .. }
            );
            if is_filtering {
                staged_accounts.begin_savepoint();
                staged_delegations.begin_savepoint();
                staged_smt.begin_savepoint();
                staged_cert_owners.begin_savepoint();
                staged_identities.begin_savepoint();
                staged_beacon_buffer.begin_savepoint();
                staged_beacon_entries.begin_savepoint();
                staged_used_dacme.begin_savepoint();
                staged_l2_signers.begin_savepoint();
                staged_committee_epochs.begin_savepoint();
                staged_processed_fraud_proofs.begin_savepoint();
                staged_rewards.begin_savepoint();
                staged_masters.begin_savepoint();
                staged_stake.begin_savepoint();
                staged_apps.begin_savepoint();
                staged_reserve_votes.begin_savepoint();
            }
            let prev_history = is_filtering.then(|| staged_history.clone());
            let prev_next_call_id = staged_next_call_id;
            let prev_accounting = (is_filtering && may_mutate_accounting).then(|| accounting.clone());
            let prev_gas_rate = is_filtering.then(|| staged_gas_rate.clone());
            let prev_total_gas_supply = staged_total_gas_supply;
            let prev_qvsp = staged_qvsp;
            let prev_policy = (next_dacme.clone(), next_beacon.clone(), next_window);
            let prev_block_gas = (
                block_gas_minted,
                block_gas_consumed,
                block_gas_mint_burned_uqtn,
                block_gas_refunded,
                block_slashed_uqtn,
                block_slash_burned_uqtn,
            );
            let prev_newly_queued_len = newly_queued_syscalls.len();
            let prev_delivered_len = delivered_receipts.len();
            let prev_beacon_round_present = match &tx.payload {
                SystemPrimitivePayload::SubmitBeaconSeed { beacon_round, .. } => {
                    Some((*beacon_round, block_submitted_beacon_rounds.contains(beacon_round)))
                }
                _ => None,
            };

            let tx_for_record = is_user_tx.then(|| tx.clone());
            let cred_mutated_accounts: Option<[Option<AccountId>; 2]> = match &tx.payload {
                SystemPrimitivePayload::RotateOrAddPasskey { .. }
                | SystemPrimitivePayload::SetGuardianRecovery { .. }
                | SystemPrimitivePayload::RevokePasskey { .. } => Some([Some(tx.sender), None]),
                SystemPrimitivePayload::Qvsp { request } if request.rotation_keys().is_some() => {
                    Some([Some(request.target.ns_owner.account()?), None])
                }
                SystemPrimitivePayload::ExecuteAccountRecovery {
                    recovery_target, ..
                } => Some([Some(*recovery_target), None]),
                SystemPrimitivePayload::RegisterAccount { new_account_id, .. } => {
                    Some([Some(tx.sender), Some(*new_account_id)])
                }
                _ => None,
            };
            let pulse = tx.payload.governance_pulse();
            let reveal = tx.payload.is_governance_reveal();
            let syscall_kind = match &tx.payload {
                _ if pulse.is_some() => Some(true),
                SystemPrimitivePayload::CallAppVaultDerive { .. }
                | SystemPrimitivePayload::CallTimelockDerive { .. }
                | SystemPrimitivePayload::DeriveVetKdIdentityKey { .. }
                | SystemPrimitivePayload::DeriveVetKdByKey { .. } => Some(true),
                SystemPrimitivePayload::RequestThresholdX509Cert { .. } => Some(false),
                _ => None,
            };
            let registered_key = match &tx.payload {
                _ if pulse.is_some() => pulse.map(|r| *r.master),
                SystemPrimitivePayload::DeriveVetKdByKey { master_key_id, .. }
                    if *master_key_id != accounting.master.master_key_id =>
                {
                    Some(**master_key_id)
                }
                _ => None,
            };
            let mut registered_hold = None;
            let mut unbond_reserve = 0;
            let tx_sender = tx.sender;
            let tx_nonce = tx.nonce;
            let tx_index = accepted_ordinal;
            let background = q1_active && tx.payload.is_background_maintenance();

            let step_res: Result<(DirtyStateTracker, AccountId, u64), String> = (|| {
                let mut tx_dirty = DirtyStateTracker::default();
                // A parent signature cache is not evidence under a newly delivered roster.
                let dacme = next_dacme.as_deref().unwrap_or(&self.dacme_attestor_pks);
                let dacme_pv = if next_dacme.is_some() { None } else { pv };
                if syscall_kind == Some(true)
                    && staged_qvsp.is_some_and(|q| q.derivations_paused(new_height))
                {
                    return Err("G2_DERIVATIONS_PAUSED".into());
                }
                if tx.payload.requires_g0() && staged_rewards.g0.is_none() {
                    return Err("G0 inactive".into());
                }
                // Only successful transactions consume an ordinal. Filtering
                // rolls the header and every checkpoint back on rejection.
                if let (Some(h), Some(plan)) = (&mut staged_rewards.g0, &self.g0_cutover) {
                    for o in &plan.mapping.observations {
                        if o.created_height == new_height
                            && o.created_tx_idx as usize == accepted_ordinal
                            && h.checkpoint_capacity()
                        {
                            h.open(*o, stake_time)?;
                        }
                    }
                }
                if !is_user_tx
                    && (!simplex
                        || !matches!(
                            tx.payload,
                            SystemPrimitivePayload::CallAppVaultDerive { .. }
                                | SystemPrimitivePayload::CallTimelockDerive { .. }
                                | SystemPrimitivePayload::DeriveVetKdIdentityKey { .. }
                                | SystemPrimitivePayload::DeriveVetKdByKey { .. }
                                | SystemPrimitivePayload::RequestThresholdX509Cert { .. }
                        ))
                {
                    return Err("invalid gateway order".into());
                }
                if is_filtering && simplex {
                    if let Some(is_vetkd) = syscall_kind {
                        new_height
                            .checked_add(crate::threshold::TTL)
                            .ok_or("threshold deadline overflow")?;
                        if filter_active_user_syscalls + 1 > crate::threshold::MAX_PENDING {
                            return Err("threshold backlog full".into());
                        }
                        if is_vetkd {
                            if registered_key.is_none()
                                && (accounting.master.retired
                                    || accounting
                                        .master
                                        .used
                                        .saturating_add(stage1_new_vetkd_count)
                                        >= accounting.master.limit)
                            {
                                return Err("MASTER_EXHAUSTED".into());
                            }
                            if filter_active_vetkd_callers.contains(&tx.sender) {
                                return Err("vetKD order already pending for caller".into());
                            }
                        }
                    }
                }
                if reveal
                    && (reveal_count >= crate::qvsp::MAX_REVEALS_PER_BLOCK
                        || cbor2::serialized_size(&tx).map_err(|e| e.to_string())? as u64
                            > crate::qvsp::MAX_REVEAL_BYTES)
                {
                    return Err("G3_REVEAL_LIMIT".into());
                }
                if background && background_count >= crate::qvsp::MAX_BACKGROUND_TXS {
                    return Err("QVSP_BACKGROUND_LIMIT".into());
                }
                let sender_alg = Self::verify_passkey_auth_stage1(
                    &self.chain_id,
                    &staged_accounts,
                    &mutated_cred_accounts,
                    &tx,
                    pv.and_then(|p| p.tx_sig_ok),
                    q4,
                    witness_free_replay,
                )?;

            let co_is_pq = |accounts: &OverlayMap<'_, AccountId, PasskeyAccountState>,
                            claim: &crate::qvsp::AccountCoSignerClaim| {
                accounts
                    .get(&claim.account)
                    .and_then(|a| a.credentials.get(&claim.cred_id))
                    .is_some_and(|c| c.alg.is_pq())
            };

            let mut qvsp_plan = if let SystemPrimitivePayload::Qvsp { request } = &tx.payload {
                let position = crate::qvsp::Position {
                    height: new_height,
                    ordinal: u32::try_from(tx_index).map_err(|_| "QVSP ordinal overflow")?,
                    timestamp_ms: timestamp_unix_ms,
                };
                use crate::state_delta as db;
                let mut budget = crate::qvsp::Budget::default();
                if let Some(pulse) = pulse {
                    budget.reserve_pulse(
                        pulse, staged_next_call_id, &staged_masters, &staged_beacon_entries,
                        &staged_committee_epochs,
                    )?;
                }
                if request.requires_g3() {
                    budget.read(db::vetkd_directory_state_key(), || self.vetkd_directory.as_ref()
                        .map_or(Ok(vec![]), db::encode_vetkd_directory_value));
                }
                let owns_identity = |uri: &str, id: AccountId| {
                    let reg = staged_identities.get(uri);
                    budget.read(db::ident_state_key(uri), || {
                        reg.map_or(Ok(vec![]), |r| db::encode_ident_value(uri, r))
                    });
                    reg.and_then(|reg| {
                        let key = &*reg.record_key;
                        let cert = staged_smt.records.get(key);
                        budget.read(db::cert_state_key(key), || {
                            cert.map_or(Ok(vec![]), |r| db::encode_cert_value(key, &PersistedCertState {
                                owner: staged_cert_owners.get(r.serial_bytes.as_slice()).copied(),
                                record: r.clone(),
                                revocation_date: staged_smt.revocation_dates.get(key).cloned(),
                            }))
                        });
                        let cert = cert?;
                        crate::qvsp::active_identity_owner(reg, cert, new_height, timestamp_unix_ms)
                    }) == Some(id)
                };
                let plan = request.plan(
                    tx.sender,
                    sender_alg,
                    &staged_apps,
                    &budget,
                    staged_qvsp,
                    position,
                    &|c| co_is_pq(&staged_accounts, c),
                    &owns_identity,
                    Some(crate::qvsp::GovernanceContext {
                        chain: &self.chain_id,
                        directory: self.vetkd_directory.as_ref(),
                        masters: budget.map(&staged_masters, db::vetkd_master_state_key, db::encode_vetkd_master_value),
                        beacon: budget.map(&staged_beacon_entries, |k| *k, db::encode_beacon_entry_value),
                        accounts: budget.map(&staged_accounts, db::acct_state_key, db::encode_acct_value),
                        stake: budget.map(&staged_stake, |k| k.state_key(), StakeRow::encode),
                        header: staged_rewards.g0.as_deref_mut(),
                        cutover: self.g0_cutover.as_deref(),
                        committees: budget.map(&staged_committee_epochs, |k| db::comm_state_key(*k), db::encode_comm_value),
                        registrations: budget.map(&staged_l2_signers, db::signer_state_key, db::encode_signer_value),
                        gas_target: staged_gas_rate.target_gas_per_window,
                        beacon_busy: staged_beacon_buffer.iter().next().is_some()
                            || self.frozen_ephemeral_beacon().is_some()
                            || self
                                .pending_syscalls
                                .iter()
                                .any(|x| x.execution().is_some_and(|e| e.beacon_round.is_some())),
                    }),
                )?;
                let mut global = self.export_global_economics_state();
                global.height = new_height;
                global.last_block_timestamp_ms = timestamp_unix_ms;
                global.total_gas_supply = staged_total_gas_supply;
                global.qvsp = staged_qvsp;
                if let Some(roster) = &next_dacme {
                    global.governed_dacme = Some(crate::qvsp::dacme_wire(roster));
                }
                if let Some(roster) = &next_beacon {
                    global.beacon_l1_validators = roster.iter().copied().collect();
                }
                global.g0 = staged_rewards.g0.clone();
                plan.check_budget(request, &budget, &staged_accounts, global)?;
                Some(plan)
            } else {
                None
            };
            if let Some(r) = pulse {
                if !simplex || fee.is_some() || r.master == accounting.master.master_key_id {
                    return Err("G3 requires an ordinary named public order".into());
                }
                qvsp_plan.take().ok_or("missing G3 funding plan")?.settle(
                    &mut staged_accounts,
                    &mut tx_dirty.accounts,
                    &mut staged_apps,
                    &mut staged_qvsp,
                )?;
                tx.payload = SystemPrimitivePayload::DeriveVetKdByKey {
                    master_key_id: r.master,
                    scope: r.scope(),
                    app_read_deps: vec![],
                    transport: crate::pq_vetkd::TransportKeyRef::PublicDeterministic,
                    sub_identity: crate::pq_vetkd::DEFAULT_PUBLIC_TIMELOCK_IDENTITY.into(),
                };
            }
                // Preserve the compact signed payload in tx_for_record and the
                // fee receipt. Expand only the local, authenticated execution copy.
                if let SystemPrimitivePayload::DeriveVetKdByKey {
                    app_read_deps,
                    scope,
                    sub_identity,
                    transport,
                    ..
                } = &tx.payload
                {
                    if !simplex || (registered_key.is_none() && !accounting.vetkd_active()) {
                        return Err("MASTER_NOT_READY".into());
                    }
                    let tpk = transport.resolve_legacy(&self.chain_id, scope, sub_identity)?;
                    if let Some(key) = registered_key {
                        let rec = Self::validate_extraction(
                            staged_masters.get(&key).ok_or("UNKNOWN_MASTER")?, scope, self.height,
                        )?;
                        let committee = staged_committee_epochs
                            .get(&ThresholdKeySlot::VetKd)
                            .ok_or("missing vetKD epoch")?;
                        if rec.pair_commitments.is_empty()
                            || rec.activated_epoch != committee.epoch
                            || !rec.anchor_commitments.keys().eq(committee.members.keys())
                        {
                            return Err("VETKD_MASTER_COMMITTEE_NOT_READY".into());
                        }
                        let (tag, identity) =
                            scope.extraction_input(&self.chain_id, sub_identity)?;
                        let public = matches!(scope, VetKdIdentityScope::TimeLockUnixSec { .. })
                            && identity == crate::pq_vetkd::DEFAULT_PUBLIC_TIMELOCK_IDENTITY
                            && tpk
                                == crate::pq_vetkd::derive_public_transport_keypair(
                                    &self.chain_id,
                                    &tag,
                                    identity,
                                )
                                .0;
                        let first_pulse = match scope {
                            VetKdIdentityScope::TimeLockUnixSec { unlock_unix_secs } => {
                                !staged_beacon_entries.contains_key(
                                    &crate::state_delta::spent_pulse_state_key(
                                        &key,
                                        *unlock_unix_secs,
                                    ),
                                )
                            }
                            _ => true,
                        };
                        registered_hold = Some(rec.funding(scope, public && first_pulse)?);
                    }
                    tx.payload = SystemPrimitivePayload::DeriveVetKdIdentityKey {
                        app_read_deps: app_read_deps.clone(),
                        scope: scope.clone(),
                        sub_identity: sub_identity.clone(),
                        tpk,
                        dacme_attestations: Vec::new(),
                    };
                }
            let mut pending_recovery = None;
            let gas_cost = match &tx.payload {
                SystemPrimitivePayload::Qvsp { .. } => qvsp_plan.as_ref().ok_or("missing QVSP plan")?.gas,
                SystemPrimitivePayload::DeriveVetKdByKey { .. } => return Err("unresolved vetKD input".into()),
                SystemPrimitivePayload::ReportThresholdFraud { .. } => GAS_COST_LIGHT_STATE,
                SystemPrimitivePayload::AuthorizeThresholdFee { .. } => {
                    return Err("detached payer authorization".into())
                }
                SystemPrimitivePayload::StageAccountRecovery { .. } => 2,
                SystemPrimitivePayload::VetoAccountRecovery { .. } => 0,
                SystemPrimitivePayload::RotateOrAddPasskey { .. }
                | SystemPrimitivePayload::RevokePasskey { .. }
                | SystemPrimitivePayload::SetGuardianRecovery { .. }
                | SystemPrimitivePayload::ExecuteAccountRecovery { .. }
                | SystemPrimitivePayload::RegisterAccount { .. }
                | SystemPrimitivePayload::TransferQtn { .. }
                | SystemPrimitivePayload::BondL2SignerStake { .. }
                | SystemPrimitivePayload::InitiateL2Unbond { .. }
                | SystemPrimitivePayload::RedelegateStake { .. }
                | SystemPrimitivePayload::BondStake { .. }
                | SystemPrimitivePayload::BurnQtnForGas { .. }
                | SystemPrimitivePayload::TransferGas { .. }
                | SystemPrimitivePayload::SetReserveGasRateVote { .. }
                | SystemPrimitivePayload::DelegateStake { .. }
                | SystemPrimitivePayload::UndelegateStake { .. }
                | SystemPrimitivePayload::InitiateUnbond { .. }
                | SystemPrimitivePayload::ClaimUnbonded
                | SystemPrimitivePayload::ClaimStakingRewards
                | SystemPrimitivePayload::RegisterL2Signer { .. }
                | SystemPrimitivePayload::ProposeCommitteeRotation { .. }
                | SystemPrimitivePayload::SubmitReshareDealing { .. }
                | SystemPrimitivePayload::FileReshareComplaint { .. }
                | SystemPrimitivePayload::RespondReshareComplaint { .. }
                | SystemPrimitivePayload::AdvanceResharePhase { .. }
                | SystemPrimitivePayload::CommitResharedEpoch { .. }
                | SystemPrimitivePayload::ActivateResharedEpoch { .. }
                | SystemPrimitivePayload::SubmitSigningFraudProof { .. }
                | SystemPrimitivePayload::OpenSigningDispute { .. }
                | SystemPrimitivePayload::RespondSigningDispute { .. }
                | SystemPrimitivePayload::FinalizeSigningDispute { .. }
                | SystemPrimitivePayload::ReplenishVetKdPerturbationPool { .. }
                | SystemPrimitivePayload::ChallengeDeliveredVetKd { .. }
                | SystemPrimitivePayload::SubmitVetKdDisputeProof { .. }
                | SystemPrimitivePayload::FinalizeVetKdChallenge { .. }
                | SystemPrimitivePayload::AnchorTimestampDigest { .. } => GAS_COST_LIGHT_STATE,
                SystemPrimitivePayload::SubmitBeaconSeed { .. } => GAS_COST_BEACON_SEED,
                SystemPrimitivePayload::RegisterMtcCert { shortlived, .. } => {
                    if *shortlived {
                        GAS_COST_MTC_SHORTLIVED
                    } else {
                        GAS_COST_MTC_ENTRY
                    }
                }
                SystemPrimitivePayload::RevokeCert { .. } => GAS_COST_REVOCATION,
                SystemPrimitivePayload::CallAppVaultDerive { .. }
                | SystemPrimitivePayload::CallTimelockDerive { .. }
                | SystemPrimitivePayload::DeriveVetKdIdentityKey { .. } => GAS_COST_PQ_VETKD,
                SystemPrimitivePayload::RequestThresholdX509Cert {
                    shortlived, validity_days_override, org_claim_ref, profile, ..
                } => {
                    let days = crate::qvsp::certificate_days(
                        *shortlived, *validity_days_override, org_claim_ref.as_ref(), *profile,
                    )?;
                    if org_claim_ref.is_some()
                        && (!simplex || !accounting.signed_genesis
                            || !staged_qvsp.is_some_and(|q| q.q3_active(new_height)))
                    {
                        return Err("organization issuance requires Q3 signed Simplex genesis".into());
                    }
                    crate::qvsp::certificate_gas(days)?
                }
            };
            let next_block_gas = block_gas_consumed
                .checked_add(gas_cost)
                .ok_or("block gas overflow")?;
            if next_block_gas > MAX_BLOCK_GAS {
                return Err(format!(
                    "BLOCK_GAS_LIMIT_EXCEEDED: block gas {} exceeds max {}",
                    next_block_gas, MAX_BLOCK_GAS
                ));
            }

            if accounting.signed_genesis {
                match &tx.payload {
                    SystemPrimitivePayload::CallAppVaultDerive { .. }
                    | SystemPrimitivePayload::CallTimelockDerive { .. }
                    | SystemPrimitivePayload::DeriveVetKdIdentityKey { .. } => {
                        accounting.require_active(
                            staged_committee_epochs.get(&ThresholdKeySlot::VetKd),
                            ThresholdKeySlot::VetKd,
                        )?;
                    }
                    SystemPrimitivePayload::RequestThresholdX509Cert { .. } => {
                        accounting.require_active(
                            staged_committee_epochs.get(&ThresholdKeySlot::Ica),
                            ThresholdKeySlot::Ica,
                        )?;
                    }
                    SystemPrimitivePayload::OpenSigningDispute { .. }
                    | SystemPrimitivePayload::RespondSigningDispute { .. }
                    | SystemPrimitivePayload::FinalizeSigningDispute { .. } => {
                        return Err("legacy dispute disabled".into())
                    }
                    SystemPrimitivePayload::SubmitSigningFraudProof { evidence, .. } => {
                        let proof: crate::committee::SigningFraudEvidence =
                            qtn_zk::threshold::decode(
                                evidence,
                                crate::committee::MAX_SIGNING_FRAUD_EVIDENCE_BYTES,
                            )?;
                        if !matches!(
                            proof,
                            crate::committee::SigningFraudEvidence::L1ConsensusEquivocation { .. }
                        ) {
                            return Err("use epoch-bound threshold evidence".into());
                        }
                    }
                    _ => {}
                }
            }
            let payer = if let Some(proof) = &fee {
                Self::verify_passkey_auth_stage1(
                    &self.chain_id,
                    &staged_accounts,
                    &mutated_cred_accounts,
                    proof,
                    pv.and_then(|p| p.fee_preverified.and_then(|(_, s)| s)),
                    q4,
                    witness_free_replay,
                )?;
                let SystemPrimitivePayload::AuthorizeThresholdFee {
                    order_digest,
                    max_gas,
                    valid_until,
                } = &proof.payload
                else {
                    return Err("invalid threshold payer authorization".into());
                };
                if proof.sender == tx.sender
                    || **order_digest != tx_digest_cached
                    || *max_gas < gas_cost
                    || *valid_until < new_height
                {
                    return Err("invalid or expired fee consent".into());
                }
                proof.sender
            } else {
                tx.sender
            };
            if simplex
                && matches!(
                    tx.payload,
                    SystemPrimitivePayload::CallAppVaultDerive { .. }
                        | SystemPrimitivePayload::CallTimelockDerive { .. }
                        | SystemPrimitivePayload::DeriveVetKdIdentityKey { .. }
                        | SystemPrimitivePayload::RequestThresholdX509Cert { .. }
                )
            {
                let fee_digest_opt = match (&fee, pv.and_then(|p| p.fee_preverified)) {
                    (_, Some((fd, _))) => Some(ByteArray::new(fd)),
                    (Some(f), None) => Some(ByteArray::new(f.signing_digest())),
                    (None, None) => None,
                };
                let receipt = qtn_zk::threshold::hash(
                    "FeeReceipt",
                    &(
                        payer,
                        gas_cost,
                        new_height,
                        new_height / GAS_RATE_WINDOW_BLOCKS,
                        ByteArray::new(tx_digest_cached),
                        fee_digest_opt,
                    ),
                )?;
                payers.insert(staged_next_call_id, (payer, ByteArray::new(receipt)));
            }
            // Pre-validate contract / business invariants before debiting energy/QTN
            let mut x509_valid_through = u64::MAX;
            let mut verified_org = None;
            let mut caa_valid_through_secs = u64::MAX;
            let mut x509_signer_quorum: Vec<NodeId> = Vec::new();
            let mut verified_verdict = None;
            let mut verified_vetkd_challenge_verdict: Option<crate::threshold_history::Verdict> =
                None;
            let mut verified_vetkd_refund_due = false;
            let mut rotation_id = None;
            let mut verified_deal_proof_digest: Option<[u8; 32]> = None;
            let mut verified_complaint_replay: Option<bool> = None;
            let mut verified_open_dispute: Option<SigningDisputeSession> = None;
            let mut is_l1_equivocation = false;
            let mut verified_fraud_proof_key: Option<(ThresholdKeySlot, u64, u32, AccountId)> =
                None;
            match &tx.payload {
                SystemPrimitivePayload::Qvsp { .. } => {} // Already planned against staged rows.
                SystemPrimitivePayload::DeriveVetKdByKey { .. } => return Err("unresolved vetKD input".into()),
                SystemPrimitivePayload::ReportThresholdFraud { header_evidence } => {
                    verified_verdict = Some(crate::threshold_history::FraudEvidence::verify(
                        &self.chain_id,
                        new_height,
                        &staged_history,
                        header_evidence,
                    )?);
                }
                SystemPrimitivePayload::AuthorizeThresholdFee { .. } => {
                    return Err("detached payer authorization".into())
                }
                SystemPrimitivePayload::CallAppVaultDerive {
                    identity_suffix,
                    ciphertext,
                    tpk,
                } => {
                    validate_vetkd_identity_suffix(identity_suffix)?;
                    let enforced_scope = compute_kernel_vetkd_scope("dmsg-vault");
                    let bound_id = format!("{}:{}", tx.sender, identity_suffix);
                    validate_vetkd_request(&self.vetkd_mpk, &enforced_scope, &bound_id, ciphertext, tpk)?;
                }
                SystemPrimitivePayload::CallTimelockDerive {
                    unlock_height,
                    ciphertext,
                    tpk,
                } => {
                    if new_height < *unlock_height {
                        return Err(format!(
                            "TIMELOCK_LOCKED: current block #{} < required unlock_height #{}",
                            new_height, unlock_height
                        ));
                    }
                    let enforced_scope = compute_kernel_vetkd_scope("timelock-seal");
                    let bound_id = format!("unlock_height:{}", unlock_height);
                    validate_vetkd_request(&self.vetkd_mpk, &enforced_scope, &bound_id, ciphertext, tpk)?;
                }
                SystemPrimitivePayload::DeriveVetKdIdentityKey {
                    app_read_deps,
                    scope,
                    sub_identity,
                    tpk,
                    dacme_attestations,
                } => {
                    scope.validate_app_deps(app_read_deps)?;
                    let norm_sub =
                        crate::pq_vetkd::normalize_vetkd_sub_identity(scope, sub_identity);
                    validate_vetkd_identity_suffix(norm_sub)?;
                    let _ = self.vetkd_mpk.master_key_id()?;
                    tpk.validate()
                        .map_err(|e| format!("INVALID_TRANSPORT_PUBLIC_KEY: {e}"))?;
                    match scope {
                        VetKdIdentityScope::AppStateGuarded { .. } => {
                            if !simplex || !dacme_attestations.is_empty() {
                                return Err("application extraction requires a Simplex order without dACME".into());
                            }
                            scope.extraction_input(&self.chain_id, sub_identity)?;
                            let app = crate::qvsp::AppDerivation::new(
                                scope, tx.sender, sub_identity, app_read_deps,
                            )?;
                            let master = registered_key.as_ref().and_then(|k| staged_masters.get(k));
                            app.check_route(staged_qvsp, new_height, master, accounting.vetkd_active())?;
                            app.check_overlay(
                                staged_qvsp,
                                master.is_some(),
                                new_height,
                                timestamp_unix_ms,
                                &staged_apps,
                                &staged_identities,
                                &staged_smt.records,
                            )?;
                        }
                        VetKdIdentityScope::AccountPrivate { owner } => {
                            if owner.is_system_reserved() || *owner != tx.sender {
                                return Err(format!(
                                    "VETKD_UNAUTHORIZED_ACCOUNT_SCOPE: sender {} != AccountPrivate owner {}",
                                    tx.sender, owner
                                ));
                            }
                            if !dacme_attestations.is_empty() {
                                return Err(
                                    "VETKD_UNEXPECTED_DACME_EVIDENCE: AccountPrivate scope does not accept dACME attestations"
                                        .into(),
                                );
                            }
                        }
                        VetKdIdentityScope::VerifiedDomain { identity_uri } => {
                            if dacme_attestations.len() > MAX_DACME_ATTESTATIONS_PER_TX {
                                return Err(format!(
                                    "DACME_REJECTED: at most {} attestations per transaction",
                                    MAX_DACME_ATTESTATIONS_PER_TX
                                ));
                            }
                            self.enforce_active_dacme_signatures_valid(
                        dacme,
                                dacme_attestations,
                                dacme_pv,
                                witness_free_replay,
                            )?;
                            let quorum = bft_quorum(dacme.len());
                            let tpk_bytes = cbor2::to_canonical_vec(tpk)
                                .map_err(|e| format!("ENCODE_TPK_FAILED: {e}"))?;
                            let tpk_sha256: Hash256 =
                                <Sha256 as sha2::Digest>::digest(&tpk_bytes).into();
                            let mut consumed_for_tx: Vec<(Hash256, u64)> = Vec::new();
                            let fresh: Vec<_> = dacme_attestations
                                .iter()
                                .filter(|a| {
                                    !accounting.signed_genesis
                                        || a.caa_valid_through(timestamp_unix_ms / 1000).is_some()
                                })
                                .cloned()
                                .collect();
                            authorize_vetkd_verified_domain_extraction_at_time(
                                &staged_identities,
                                &staged_smt.records,
                                identity_uri,
                                tx.sender,
                                new_height,
                                timestamp_unix_ms / 1_000,
                                !dacme_attestations.is_empty(),
                                |host| {
                                    let (ids, used_pairs) = self
                                        .collect_valid_dacme_attestations_preverified(
                                dacme,
                                            &staged_used_dacme,
                                            host,
                                            &tpk_sha256,
                                            tx.sender,
                                            new_height,
                                            &fresh,
                                            dacme_pv.and_then(|p| p.valid_dacme_digests.as_ref()),
                                            witness_free_replay,
                                        );
                                    if ids.len() >= quorum {
                                        consumed_for_tx.extend(used_pairs);
                                        Ok(())
                                    } else {
                                        Err(format!(
                                            "DACME_QUORUM_REQUIRED: {}/{} fresh tpk-bound attestations from distinct dACME attestors",
                                            ids.len(),
                                            quorum
                                        ))
                                    }
                                },
                            )?;
                            for (d, exp) in consumed_for_tx {
                                staged_used_dacme.insert(d, exp);
                                tx_dirty.dacme_attestations.insert(d);
                            }
                        }
                        VetKdIdentityScope::TimeLock { unlock_height } => {
                            if !dacme_attestations.is_empty() {
                                return Err(
                                    "VETKD_UNEXPECTED_DACME_EVIDENCE: TimeLock scope does not accept dACME attestations"
                                        .into(),
                                );
                            }
                            if new_height < *unlock_height {
                                return Err(format!(
                                    "TIMELOCK_LOCKED: current block #{} < required unlock_height #{}",
                                    new_height, unlock_height
                                ));
                            }
                        }
                        VetKdIdentityScope::TimeLockUnixSec { unlock_unix_secs } => {
                            if !dacme_attestations.is_empty() {
                                return Err(
                                    "VETKD_UNEXPECTED_DACME_EVIDENCE: TimeLockUnixSec scope does not accept dACME attestations"
                                        .into(),
                                );
                            }
                            let now_secs = timestamp_unix_ms / 1_000;
                            if now_secs < *unlock_unix_secs {
                                return Err(format!(
                                    "TIMELOCK_LOCKED: current BFT UTC {} < required unlock_unix_secs {}",
                                    now_secs, unlock_unix_secs
                                ));
                            }
                            // `R2-TB-05`, `B18`: Deduplicate public UTC timelock derivations
                            // on-chain so an attacker cannot repeatedly extract the same public
                            // key or drain the epoch perturbation pool.
                            if norm_sub.is_empty()
                                || norm_sub == crate::pq_vetkd::DEFAULT_PUBLIC_TIMELOCK_IDENTITY
                            {
                                let enforced_scope =
                                    scope.canonical_scope_for_chain(&self.chain_id);
                                let (pub_tpk, _) =
                                    crate::pq_vetkd::derive_public_transport_keypair(
                                        &self.chain_id,
                                        &enforced_scope,
                                        norm_sub,
                                    );
                                if *tpk == pub_tpk {
                                    let tl_key = registered_key.map_or_else(|| timelock_utc_state_key(*unlock_unix_secs),
                                        |key| timelock_utc_key_scoped_state_key(&key, *unlock_unix_secs));
                                    if staged_beacon_entries.contains_key(&tl_key) {
                                        return Err(format!(
                                            "TIMELOCK_ALREADY_ARCHIVED: public UTC timelock {} is already permanently archived in NS_BEACON",
                                            unlock_unix_secs
                                        ));
                                    }
                                    let dup_pending = self
                                        .pending_syscalls
                                        .iter()
                                        .chain(newly_queued_syscalls.iter())
                                        .any(|q| {
                                            if q.execution().is_some_and(|e| new_height > e.context.expires_at_height) {
                                                return false;
                                            }
                                            let q_key = q.execution().and_then(|e| e.registered_hold.map(|_| *e.context.key_id))
                                                .or_else(|| keyed_orders.get(&q.call_id()).map(|&(key, _)| key));
                                            q_key == registered_key && matches!(
                                                q,
                                                QueuedThresholdSyscall::VetKdDerive {
                                                    enforced_scope: q_scope,
                                                    identity: q_id,
                                                    tpk: q_tpk,
                                                    ..
                                                } if q_scope == &enforced_scope
                                                    && q_id == norm_sub
                                                    && q_tpk == &pub_tpk
                                            )
                                        });
                                    if dup_pending {
                                        return Err(format!(
                                            "TIMELOCK_DERIVATION_ALREADY_PENDING: public UTC timelock {} derivation is already in flight",
                                            unlock_unix_secs
                                        ));
                                    }
                                }
                            }
                        }
                        VetKdIdentityScope::BeaconRound { .. } => {
                            return Err(
                                "VETKD_RESERVED_BEACON_SCOPE: BeaconRound keys are extracted exclusively by L1 StrongBeacon consensus"
                                    .into(),
                            );
                        }
                    }
                }
                SystemPrimitivePayload::RotateOrAddPasskey {
                    new_cred,
                    enable_pq_lock,
                } => {
                    validate_credential_addition(
                        &staged_accounts[&tx.sender],
                        new_cred,
                        *enable_pq_lock,
                    )?;
                }
                SystemPrimitivePayload::RevokePasskey { cred_id } => {
                    let acct = &staged_accounts[&tx.sender];
                    if !acct.credentials.contains_key(cred_id) {
                        return Err(format!("credential '{}' does not exist on account", cred_id));
                    }
                    if acct.credentials.len() <= 1 {
                        return Err(
                            "LOCKOUT_GUARD: cannot revoke the last remaining Passkey credential"
                                .into(),
                        );
                    }
                    if acct.pq_lock {
                        let remaining_pq = acct
                            .credentials
                            .iter()
                            .filter(|(k, c)| {
                                k.as_str() != cred_id.as_str()
                                    && c.alg.is_pq()
                            })
                            .count();
                        if remaining_pq == 0 {
                            return Err(
                                "LOCKOUT_GUARD: cannot revoke the last COSE -49 ML-DSA-65 credential while pq_lock is enabled"
                                    .into(),
                            );
                        }
                    }
                }
                SystemPrimitivePayload::StageAccountRecovery { recovery } => {
                    let target = staged_accounts
                        .get(&recovery.target)
                        .ok_or("unknown recovery target")?;
                    pending_recovery = Some(recovery.stage(
                        &tx,
                        sender_alg,
                        &|c| co_is_pq(&staged_accounts, c),
                        target,
                        &staged_apps,
                        timestamp_unix_ms,
                        q4,
                    )?);
                }
                SystemPrimitivePayload::VetoAccountRecovery { recovery_id } => {
                    staged_accounts[&tx.sender].check_recovery_id(
                        *recovery_id,
                        timestamp_unix_ms,
                        false,
                    )?;
                }
                SystemPrimitivePayload::ExecuteAccountRecovery {
                    recovery_target,
                    recovery_id,
                } => {
                    let target = staged_accounts
                        .get(recovery_target)
                        .ok_or("unknown recovery target")?;
                    let p = target.check_recovery_id(*recovery_id, timestamp_unix_ms, true)?;
                    target.validate_recovery(timestamp_unix_ms, q4)?;
                    if let Some(r) = p.policy_ref {
                        r.policy(*recovery_target, &staged_apps)?;
                    }
                    if p.guardian_account
                        .is_some_and(|g| !staged_accounts.contains_key(&g))
                    {
                        return Err("missing guardian".into());
                    }
                }
                SystemPrimitivePayload::SetGuardianRecovery {
                    guardian_account,
                    guardian_policy_ref,
                } => {
                    if let Some(r) = guardian_policy_ref {
                        if guardian_account.is_some() {
                            return Err("choose a guardian or a policy".into());
                        }
                        r.policy(tx.sender, &staged_apps)?;
                    }
                    if let Some(g) = guardian_account {
                        if *g == tx.sender {
                            return Err("guardian_account cannot be self".into());
                        }
                        if g.is_system_reserved() {
                            return Err(
                                        "ACCOUNT_ID_SYSTEM_RESERVED: guardian_account cannot be a system reserved account"
                                            .into(),
                                    );
                        }
                        if !staged_accounts.contains_key(g) {
                            return Err("guardian_account must be an existing registered account".into());
                        }
                    }
                }
                SystemPrimitivePayload::RegisterAccount {
                    new_account_id,
                    initial_cred,
                    derivation_nonce,
                    initial_pop,
                    pq_lock,
                    initial_bond_uqtn,
                    initial_liquid_uqtn,
                } => {
                    validate_passkey_credential(initial_cred)?;
                    verify_user_account_derivation(
                        *new_account_id,
                        initial_cred.alg,
                        &initial_cred.public_key_bytes,
                        *derivation_nonce,
                    )
                    .map_err(|e| e.to_string())?;
                    if staged_accounts.contains_key(new_account_id) {
                        return Err("ACCOUNT_ID_ALREADY_EXISTS: new_account_id is already registered".into());
                    }
                    if *pq_lock && !initial_cred.alg.is_pq() {
                        return Err(
                            "cannot enable pq_lock on new account without COSE -49 ML-DSA-65 credential"
                                .into(),
                        );
                    }
                    if !witness_free_replay && !pv.is_some_and(|p| p.reg_pop_ok) {
                        verify_registration_at(
                            &self.chain_id,
                            *new_account_id,
                            *derivation_nonce,
                            initial_cred,
                            *pq_lock,
                            initial_pop,
                            q4,
                        )?;
                    }
                    initial_bond_uqtn
                        .checked_add(*initial_liquid_uqtn)
                        .ok_or("initial account funding overflow")?;
                }
                SystemPrimitivePayload::RedelegateStake { amount_uqtn, .. }
                | SystemPrimitivePayload::InitiateL2Unbond { amount_uqtn }
                | SystemPrimitivePayload::BondL2SignerStake { amount_uqtn }
                | SystemPrimitivePayload::BondStake { amount_uqtn } => {
                    if *amount_uqtn == 0 {
                        return Err("bond amount must be > 0".into());
                    }
                }
                SystemPrimitivePayload::BurnQtnForGas {
                    recipient,
                    gas_amount,
                    ..
                } => {
                    if *gas_amount == 0 {
                        return Err("INVALID_GAS_AMOUNT: gas_amount must be > 0".into());
                    }
                    if recipient.is_system_reserved() {
                        return Err(
                            "ACCOUNT_ID_SYSTEM_RESERVED: cannot mint Gas into a system reserved account"
                                .into(),
                        );
                    }
                    if !staged_accounts.contains_key(recipient) {
                        return Err(
                            "recipient account must be registered with a Passkey credential first"
                                .into(),
                        );
                    }
                }
                SystemPrimitivePayload::TransferGas { to, amount } => {
                    if *amount == 0 {
                        return Err("INVALID_GAS_AMOUNT: transfer amount must be > 0".into());
                    }
                    if *to == tx.sender {
                        return Err("INVALID_GAS_TRANSFER: cannot transfer Gas to self".into());
                    }
                    if to.is_system_reserved() {
                        return Err(
                            "ACCOUNT_ID_SYSTEM_RESERVED: cannot transfer Gas to a system reserved account"
                                .into(),
                        );
                    }
                    if !staged_accounts.contains_key(to) {
                        return Err(
                            "recipient account must be registered with a Passkey credential first"
                                .into(),
                        );
                    }
                }
                SystemPrimitivePayload::SetReserveGasRateVote { reserve_rate_uqtn } => {
                    if *reserve_rate_uqtn < MIN_GAS_MINT_RATE_UQTN
                        || *reserve_rate_uqtn > MAX_GAS_MINT_RATE_UQTN
                    {
                        return Err(format!(
                            "INVALID_RESERVE_RATE_VOTE: reserve_rate_uqtn {} outside [{}, {}]",
                            reserve_rate_uqtn, MIN_GAS_MINT_RATE_UQTN, MAX_GAS_MINT_RATE_UQTN
                        ));
                    }
                    let eff_stake = Self::effective_validator_stake_on(
                        &staged_accounts,
                        staged_delegations.iter(),
                        &tx.sender,
                    );
                    if eff_stake == 0 {
                        return Err(
                            "INSUFFICIENT_VALIDATOR_STAKE: sender must have self-bonded or delegated stake > 0 to vote on reserve gas rate"
                                .into(),
                        );
                    }
                }
                SystemPrimitivePayload::DelegateStake {
                    validator_account,
                    amount_uqtn,
                } => {
                    if *amount_uqtn == 0 {
                        return Err("delegation amount must be > 0".into());
                    }
                    if validator_account.is_system_reserved() {
                        return Err(
                            "ACCOUNT_ID_SYSTEM_RESERVED: cannot delegate stake to a system reserved account"
                                .into(),
                        );
                    }
                    if !staged_accounts.contains_key(validator_account) {
                        return Err("validator_account must be a registered account".into());
                    }
                }
                SystemPrimitivePayload::UndelegateStake {
                    validator_account,
                    amount_uqtn,
                } => {
                    let cur = staged_delegations
                        .get(&(tx.sender, *validator_account))
                        .copied()
                        .unwrap_or(0);
                    if *amount_uqtn == 0 || (staged_rewards.g0.is_none() && cur < *amount_uqtn) {
                        return Err(format!(
                            "invalid undelegate amount: requested {}, delegated {}",
                            amount_uqtn, cur
                        ));
                    }
                }
                SystemPrimitivePayload::InitiateUnbond { amount_uqtn } => {
                    let acct = &staged_accounts[&tx.sender];
                    if *amount_uqtn == 0 || acct.validator_bond() < *amount_uqtn {
                        return Err("invalid unbond amount".into());
                    }
                }
                SystemPrimitivePayload::ClaimStakingRewards => {
                    let mut balance = staged_rewards
                        .pending
                        .get(&tx.sender)
                        .copied()
                        .unwrap_or_default();
                    if let Some(h) = &staged_rewards.g0 {
                        let acct = &staged_accounts[&tx.sender];
                        balance = acct
                            .stake_sheet
                            .as_ref()
                            .ok_or("missing G0 sheet")?
                            .pending(h, acct.is_l2_signer, balance)?;
                    }
                    let pending = balance.total().ok_or("reward total overflow")?;
                    if pending == 0 {
                        return Err("NO_STAKING_REWARDS: nothing to claim".into());
                    }
                }
                SystemPrimitivePayload::ClaimUnbonded => {
                    let acct = &staged_accounts[&tx.sender];
                    if acct.unbonding_uqtn == 0 {
                        return Err("no unbonding balance to claim".into());
                    }
                    unbond_reserve = Self::handover_reserve(
                        acct,
                        staged_l2_signers.get(&tx.sender).is_some_and(|reg| reg.active)
                            && staged_masters.values().any(|m| Self::master_requires_authority(m, tx.sender)),
                        self.genesis_unix_ms > 0,
                        timestamp_unix_ms,
                        new_height,
                    );
                    if unbond_reserve == acct.unbonding_uqtn {
                        return Err("VETKD_HANDOVER_BOND_LOCKED".into());
                    }
                    // `B05`: Keep unbonding stake locked while the account has an unsettled
                    // `StrongBeacon` seed commitment in `NS_BEACON_BUF` so garbage commitments
                    // cannot evade 1% slashing by withdrawing stake before settlement.
                    if [
                        staged_latest_strong_beacon_round,
                        staged_latest_strong_beacon_round.saturating_add(1),
                    ]
                    .into_iter()
                    .any(|r| staged_beacon_buffer.contains_key(&(r, tx.sender)))
                    {
                        return Err(
                            "BEACON_SEED_UNSETTLED_BOND_LOCKED: cannot claim unbonded stake while a StrongBeacon seed commitment is pending settlement"
                                .into(),
                        );
                    }
                    if staged_rewards.g0.is_some() {
                        // Claim only matured source tranches in the transition.
                    } else if self.genesis_unix_ms > 0 {
                        if timestamp_unix_ms < acct.unbond_unlock_unix_ms {
                            return Err(format!(
                                "UNBOND_COOLDOWN_ACTIVE: unlocks at BFT UTC {} ms (current {} ms)",
                                acct.unbond_unlock_unix_ms, timestamp_unix_ms
                            ));
                        }
                    } else if new_height < acct.unbond_unlock_height {
                        return Err(format!(
                            "UNBOND_COOLDOWN_ACTIVE: unlocks at block #{} (current #{})",
                            acct.unbond_unlock_height, new_height
                        ));
                    }
                }
                SystemPrimitivePayload::RevokeCert {
                    serial_be,
                    reason_code,
                    revocation_utc,
                } => {
                    let owner = staged_cert_owners
                        .get(serial_be.as_ref())
                        .ok_or("certificate serial not found")?;
                    if *owner != tx.sender {
                        return Err("UNAUTHORIZED_REVOCATION: caller does not own certificate".into());
                    }
                    validate_subscriber_revocation_reason(*reason_code)?;
                    if !revocation_utc.is_empty() && parse_x509_time(revocation_utc).is_none() {
                        return Err(
                            "INVALID_REVOCATION_TIME: revocation_utc must be empty or an RFC 5280 UTCTime/GeneralizedTime (the kernel stamps the block time)"
                                .into(),
                        );
                    }
                }
                SystemPrimitivePayload::RequestThresholdX509Cert {
                    org_claim_ref,
                    profile,
                    uri_sans,
                    email_sans,
                    common_name,
                    dns_sans,
                    subject_pk,
                    dacme_attestations,
                    ..
                } => {
                    if !simplex && *profile != crate::x509::CertProfile::EndEntityTlsServer {
                        return Err("identity profiles require Simplex".into());
                    }
                    let (mut dns, mut mail, mut uris) =
                        (dns_sans.clone(), email_sans.clone(), uri_sans.clone());
                    crate::orders::canonical_sans(&mut dns, &mut mail, &mut uris)?;
                    if let Some(reference) = org_claim_ref {
                        let org = reference.resolve(tx.sender, new_height, timestamp_unix_ms, |key| {
                            staged_apps.get(key).cloned().ok_or_else(|| "missing organization evidence".into())
                        })?;
                        org.check_sans(tx.sender, *profile, &dns, &uris)?;
                        verified_org = Some(org);
                    }
                    let required = crate::orders::required_order_domains(
                        *profile, &dns, &mail, &uris, verified_org.is_some(),
                    )?;
                    if required.is_empty() && !dacme_attestations.is_empty() {
                        return Err("unexpected domain evidence".into());
                    }
                    for uri in &uris {
                        authorize_identity_claim(&staged_identities, uri, tx.sender, |host| {
                            if required.iter().any(|d| d == host) {
                                Ok(())
                            } else {
                                Err("unproven DNS identity".into())
                            }
                        })?;
                    }
                    if dacme_attestations.len() > MAX_DACME_ATTESTATIONS_PER_TX {
                        return Err(format!(
                            "DACME_REJECTED: at most {} attestations per transaction",
                            MAX_DACME_ATTESTATIONS_PER_TX
                        ));
                    }
                    self.enforce_active_dacme_signatures_valid(
                        dacme,
                        dacme_attestations,
                        dacme_pv,
                        witness_free_replay,
                    )?;
                    ml_dsa_65::PublicKey::try_from_bytes(**subject_pk)
                        .map_err(|_| "malformed subject ML-DSA-65 PK")?;
                    let spki_sha256: Hash256 =
                        <Sha256 as sha2::Digest>::digest(encode_spki_ml_dsa_65(subject_pk)).into();
                    // Each SAN needs its own attestor quorum. Attestors only corroborate domain
                    // control; they do not become the signers.
                    // Select the same witnesses for the height and wall-clock cutoffs.
                    // An otherwise valid but stale attestation must not extend either one.
                    let caa_evidence: Vec<_> = dacme_attestations
                        .iter()
                        .filter(|att| {
                            !accounting.signed_genesis
                                || att.caa_valid_through(timestamp_unix_ms / 1000).is_some()
                        })
                        .cloned()
                        .collect();
                    let quorum = bft_quorum(dacme.len());
                    let mut consumed_for_tx: Vec<(Hash256, u64)> = Vec::new();
                    for raw_dom in &required {
                        let dom = raw_dom.to_lowercase();
                        if !is_safe_acme_dns_identifier(&dom) {
                            return Err(format!("invalid DNS SAN '{}'", raw_dom));
                        }
                        let (valid_ids, used_pairs) = self
                            .collect_valid_dacme_attestations_preverified(
                                dacme,
                                &staged_used_dacme,
                                &dom,
                                &spki_sha256,
                                tx.sender,
                                new_height,
                                &caa_evidence,
                                dacme_pv.and_then(|p| p.valid_dacme_digests.as_ref()),
                                witness_free_replay,
                            );
                        if valid_ids.len() < quorum {
                            return Err(format!(
                                "DACME_QUORUM_REQUIRED: domain '{}' has only {}/{} fresh account-bound attestations from distinct dACME attestors",
                                dom,
                                valid_ids.len(),
                                quorum
                            ));
                        }
                        let mut selected = used_pairs.clone();
                        selected.sort_unstable_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
                        x509_valid_through = x509_valid_through.min(
                            selected
                                .get(quorum.saturating_sub(1))
                                .ok_or("DACME_QUORUM_REQUIRED")?
                                .1,
                        );
                        if accounting.signed_genesis {
                            let cutoffs: BTreeMap<_, _> = caa_evidence
                                .iter()
                                .map(|a| {
                                    (a.digest(), a.caa_valid_through(timestamp_unix_ms / 1000))
                                })
                                .collect();
                            for (digest, _) in selected.iter().take(quorum) {
                                caa_valid_through_secs = caa_valid_through_secs.min(
                                    cutoffs
                                        .get(digest)
                                        .copied()
                                        .flatten()
                                        .ok_or("CAA_EXPIRED")?,
                                );
                            }
                        }
                        consumed_for_tx.extend(used_pairs);
                    }
                    crate::orders::subject_common_name(common_name, &dns, &uris)?;
                    for (d, exp) in consumed_for_tx {
                        staged_used_dacme.insert(d, exp);
                        tx_dirty.dacme_attestations.insert(d);
                    }
                    // The ICA committee signs, chosen independently of which attestors answered
                    // (as for CRLs and MTC certificates). This is the PREFERRED quorum: at
                    // execution `p2p_threshold_sign` swaps unreachable members for live replicas.
                    x509_signer_quorum = (1..=self.ica_transcript.threshold as u32).collect();
                }
                SystemPrimitivePayload::TransferQtn { to, .. } => {
                    if to.is_system_reserved() {
                        return Err(
                            "ACCOUNT_ID_SYSTEM_RESERVED: cannot transfer QTN to ZERO or a system reserved account"
                                .into(),
                        );
                    }
                    if !staged_accounts.contains_key(to) {
                        return Err(
                            "recipient account must be registered with a Passkey credential first"
                                .into(),
                        );
                    }
                }
                SystemPrimitivePayload::RegisterMtcCert {
                    root_track,
                    identity_uri,
                    spki_sha256,
                    dacme_attestations,
                    spki_der,
                    ..
                } => {
                    if let Some(ref raw_spki) = spki_der {
                        let (_alg_tlv, actual_sha256, _ski) =
                            crate::mtc_plants::validate_and_extract_leaf_spki_der(raw_spki)?;
                        if actual_sha256 != **spki_sha256 {
                            return Err(
                                "MTC_SPKI_SHA256_MISMATCH: SHA-256(spki_der) != spki_sha256".into(),
                            );
                        }
                    }
                    if dacme_attestations.len() > MAX_DACME_ATTESTATIONS_PER_TX {
                        return Err(format!(
                            "DACME_REJECTED: at most {} attestations per transaction",
                            MAX_DACME_ATTESTATIONS_PER_TX
                        ));
                    }
                    self.enforce_active_dacme_signatures_valid(
                        dacme,
                        dacme_attestations,
                        dacme_pv,
                        witness_free_replay,
                    )?;
                    let quorum = bft_quorum(dacme.len());
                    let mut consumed_for_tx: Vec<(Hash256, u64)> = Vec::new();
                    let fresh: Vec<_> = dacme_attestations
                        .iter()
                        .filter(|a| {
                            !accounting.signed_genesis
                                || a.caa_valid_through(timestamp_unix_ms / 1000).is_some()
                        })
                        .cloned()
                        .collect();
                    let authority = authorize_identity_claim(
                        &staged_identities,
                        identity_uri,
                        tx.sender,
                        |host| {
                            let (ids, used_pairs) = self
                                .collect_valid_dacme_attestations_preverified(
                                dacme,
                                    &staged_used_dacme,
                                    host,
                                    spki_sha256,
                                    tx.sender,
                                    new_height,
                                    &fresh,
                                    dacme_pv.and_then(|p| p.valid_dacme_digests.as_ref()),
                                    witness_free_replay,
                                );
                            if ids.len() >= quorum {
                                consumed_for_tx.extend(used_pairs);
                                Ok(())
                            } else {
                                Err(format!(
                                    "DACME_QUORUM_REQUIRED: {}/{} fresh account-bound attestations from distinct dACME attestors",
                                    ids.len(),
                                    quorum
                                ))
                            }
                        },
                    )?;
                    if *root_track == RootTrack::PublicCqrpCompliant
                        && !matches!(authority, crate::identity::IdentityAuthority::Dns(_))
                    {
                        return Err(
                            "MTC_TRACK_A_DNS_REQUIRED: Track A Public WebPKI log accepts only DNS-authority identities"
                                .into(),
                        );
                    }
                    for (d, exp) in consumed_for_tx {
                        staged_used_dacme.insert(d, exp);
                        tx_dirty.dacme_attestations.insert(d);
                    }
                }
                SystemPrimitivePayload::RegisterL2Signer {
                    auth_pk,
                    kem_ek,
                    endpoint_hint,
                } => {
                    let acct = &staged_accounts[&tx.sender];
                    if acct.signer_bond() < MIN_L2_SIGNER_BOND_UQTN {
                        return Err(format!(
                            "L2_SIGNER_BOND_REQUIRED: need >= {} uQTN signer bond, have {}",
                            MIN_L2_SIGNER_BOND_UQTN, acct.signer_bond()
                        ));
                    }
                    if let Some(existing) = staged_l2_signers.get(&tx.sender) {
                        if !existing.active {
                            return Err(
                                "L2_SIGNER_JAILED_AFTER_SLASH: slashed L2 signer cannot self-reactivate"
                                    .into(),
                            );
                        }
                        // Complaint replay re-encapsulates to the registered `kem_ek`, and signed
                        // shares / disputes / delayed fraud proofs verify under `auth_pk`: both
                        // stay fixed while serving, joining a reshare, participating in an open
                        // signing dispute, or within the 28-day post-departure / unbonding window.
                        let keys_changed =
                            existing.auth_pk != *auth_pk || existing.kem_ek != *kem_ek;
                        let serving_or_disputed = staged_committee_epochs.values().any(|st| {
                            st.members.values().any(|a| *a == tx.sender)
                                || st.pending_reshare.as_ref().is_some_and(|s| {
                                    s.target_members.values().any(|a| *a == tx.sender)
                                })
                                || st.active_signing_disputes.values().any(|d| {
                                    d.signer_accounts.values().any(|a| *a == tx.sender)
                                })
                        });
                        let (cooling, deadline_h, deadline_ms) = acct.signer_cooldown();
                        let unbond_still_locked = if self.genesis_unix_ms > 0 {
                            timestamp_unix_ms < deadline_ms
                        } else {
                            new_height < deadline_h
                        };
                        let cooldown_locked = new_height < existing.key_lock_until_height
                            || (cooling > 0 && unbond_still_locked);
                        let handover_locked = staged_masters
                            .values()
                            .any(|m| Self::master_requires_authority(m, tx.sender))
                            && (acct.signer_bond() >= MIN_L2_SIGNER_BOND_UQTN
                                || Self::handover_reserve(
                                    acct,
                                    true,
                                    self.genesis_unix_ms > 0,
                                    timestamp_unix_ms,
                                    new_height,
                                ) > 0);
                        if keys_changed && (serving_or_disputed || cooldown_locked || handover_locked)
                        {
                            return Err(
                                "L2_SIGNER_KEYS_LOCKED: auth_pk / kem_ek cannot change while serving, pending handover, in an active dispute, or during the post-exit cooldown"
                                    .into(),
                            );
                        }
                    }
                    ml_dsa_65::PublicKey::try_from_bytes(**auth_pk)
                        .map_err(|_| "INVALID_L2_AUTH_PK: malformed ML-DSA-65 public key")?;
                    validate_ml_kem_768_ek(kem_ek)?;
                    validate_endpoint_hint(endpoint_hint)?;
                }
                SystemPrimitivePayload::ProposeCommitteeRotation {
                    consent,
                    key_slot,
                    target_members,
                    new_threshold,
                } => {
                    let state = staged_committee_epochs
                        .get(key_slot)
                        .ok_or("COMMITTEE_SLOT_NOT_INITIALIZED")?;
                    accounting.require_active(Some(state), *key_slot)?;
                    if state.pending_reshare.is_some() {
                        return Err("RESHARE_ALREADY_IN_PROGRESS".into());
                    }
                    if !state.members.values().any(|&a| a == tx.sender)
                        || !staged_l2_signers.get(&tx.sender).is_some_and(|r| r.active)
                        || staged_accounts
                            .get(&tx.sender)
                            .is_none_or(|a| a.signer_bond() < MIN_L2_SIGNER_BOND_UQTN)
                    {
                        return Err(
                            "UNAUTHORIZED_ROTATION: caller is not an active member of this committee"
                                .into(),
                        );
                    }
                    state
                        .epoch
                        .checked_add(1)
                        .ok_or("committee epoch overflow")?;
                    validate_committee_membership_for_slot(*key_slot, target_members, *new_threshold)?;
                    if let Some(c) = consent {
                        let seq = accounting
                            .rotation_seq
                            .get(key_slot)
                            .copied()
                            .unwrap_or(0)
                            .checked_add(1)
                            .ok_or("rotation sequence overflow")?;
                        let eligible = stake_checked_members(
                            state.members.values().chain(target_members.values()),
                            &staged_l2_signers,
                            &staged_accounts,
                        );
                        let r = crate::threshold::Roster {
                            state,
                            registrations: &eligible,
                        };
                        rotation_id = Some(c.verify(
                            &self.chain_id,
                            seq,
                            &r,
                            target_members,
                            *new_threshold,
                        )?);
                    } else if accounting.signed_genesis
                        || staged_qvsp.and_then(|q| q.g2_at(new_height)).is_some()
                        || (*key_slot == ThresholdKeySlot::VetKd
                            && (simplex || !state.pairwise_seed_commitments.is_empty()))
                    {
                        return Err("rotation quorum and joining votes required".into());
                    } else {
                        let seq = accounting
                            .rotation_seq
                            .get(key_slot)
                            .copied()
                            .unwrap_or(0)
                            .checked_add(1)
                            .ok_or("rotation sequence overflow")?;
                        rotation_id = Some(state.simulation_rotation_id(
                            &self.chain_id,
                            seq,
                            target_members,
                            *new_threshold,
                        )?);
                    }
                    for &member_acct in target_members.values() {
                        let reg = staged_l2_signers.get(&member_acct).ok_or_else(|| {
                            format!("TARGET_NOT_L2_SIGNER: {} is not registered", member_acct)
                        })?;
                        if !reg.active {
                            return Err(format!(
                                "TARGET_L2_SIGNER_INACTIVE: {} was ejected/slashed",
                                member_acct
                            ));
                        }
                        let acct = staged_accounts
                            .get(&member_acct)
                            .ok_or("target L2 signer account missing")?;
                        if acct.signer_bond() < MIN_L2_SIGNER_BOND_UQTN {
                            return Err(format!(
                                "TARGET_L2_BOND_TOO_LOW: {} has {} < {} uQTN",
                                member_acct, acct.signer_bond(), MIN_L2_SIGNER_BOND_UQTN
                            ));
                        }
                    }
                }
                SystemPrimitivePayload::SubmitReshareDealing {
                    rotation_id: rid,
                    key_slot,
                    target_epoch,
                    dealer_id,
                    subshare_commitments,
                    ciphertext_digests,
                    deal_proof,
                } => {
                    let state = staged_committee_epochs
                        .get(key_slot)
                        .ok_or("COMMITTEE_SLOT_NOT_INITIALIZED")?;
                    let session = state
                        .pending_reshare
                        .as_ref()
                        .ok_or("NO_ACTIVE_RESHARE_SESSION")?;
                    if session.rotation_id != Some(*rid) {
                        return Err("RESHARE_ROTATION_MISMATCH".into());
                    }
                    if session.target_epoch != *target_epoch {
                        return Err("RESHARE_EPOCH_MISMATCH".into());
                    }
                    let CommitteeEpochPhase::Dealing { deadline_height } = session.phase else {
                        return Err("RESHARE_WRONG_PHASE: expected Dealing".into());
                    };
                    if new_height > deadline_height {
                        return Err("RESHARE_DEALING_DEADLINE_EXPIRED".into());
                    }
                    let expected_acct = state
                        .members
                        .get(dealer_id)
                        .ok_or("UNKNOWN_RESHARE_DEALER")?;
                    if *expected_acct != tx.sender
                        || !staged_l2_signers.get(&tx.sender).is_some_and(|r| r.active)
                        || staged_accounts
                            .get(&tx.sender)
                            .is_none_or(|a| a.signer_bond() < MIN_L2_SIGNER_BOND_UQTN)
                    {
                        return Err("UNAUTHORIZED_DEALER: sender does not own dealer_id".into());
                    }
                    if session.dealings.contains_key(dealer_id) {
                        return Err("DUPLICATE_RESHARE_DEALING".into());
                    }
                    let old_comm = state
                        .share_commitments
                        .get(dealer_id)
                        .ok_or("MISSING_OLD_SHARE_COMMITMENT")?;
                    let digest = verifier.verify_deal_proof(
                        rid,
                        *key_slot,
                        state.epoch,
                        session.target_epoch,
                        *dealer_id,
                        old_comm,
                        session.target_threshold,
                        &session.target_members,
                        subshare_commitments,
                        ciphertext_digests,
                        &state.public_key_bytes,
                        deal_proof,
                    )?;
                    verified_deal_proof_digest = Some(digest);
                }
                SystemPrimitivePayload::FileReshareComplaint {
                    rotation_id: rid,
                    key_slot,
                    target_epoch,
                    dealer_id,
                    receiver_id,
                } => {
                    let state = staged_committee_epochs
                        .get(key_slot)
                        .ok_or("COMMITTEE_SLOT_NOT_INITIALIZED")?;
                    let session = state
                        .pending_reshare
                        .as_ref()
                        .ok_or("NO_ACTIVE_RESHARE_SESSION")?;
                    if session.rotation_id != Some(*rid) {
                        return Err("RESHARE_ROTATION_MISMATCH".into());
                    }
                    if session.target_epoch != *target_epoch {
                        return Err("RESHARE_EPOCH_MISMATCH".into());
                    }
                    let CommitteeEpochPhase::ComplaintWindow { deadline_height } = session.phase
                    else {
                        return Err("RESHARE_WRONG_PHASE: expected ComplaintWindow".into());
                    };
                    if new_height > deadline_height {
                        return Err("RESHARE_COMPLAINT_WINDOW_EXPIRED".into());
                    }
                    let expected_receiver = session
                        .target_members
                        .get(receiver_id)
                        .ok_or("UNKNOWN_RESHARE_RECEIVER")?;
                    if staged_l2_signers.get(&tx.sender).is_none_or(|r| !r.active)
                        || staged_accounts.get(&tx.sender).is_none_or(|a| {
                            !a.is_l2_signer || a.signer_bond() < MIN_L2_SIGNER_BOND_UQTN
                        })
                    {
                        return Err("ineligible reshare receiver".into());
                    }
                    if *expected_receiver != tx.sender {
                        return Err("UNAUTHORIZED_COMPLAINANT: sender does not own receiver_id".into());
                    }
                    if !session.qualified_dealers.contains(dealer_id) {
                        return Err("DEALER_NOT_QUALIFIED".into());
                    }
                    if session
                        .complaints
                        .iter()
                        .any(|c| c.dealer_id == *dealer_id && c.receiver_id == *receiver_id)
                    {
                        return Err("DUPLICATE_RESHARE_COMPLAINT".into());
                    }
                }
                SystemPrimitivePayload::RespondReshareComplaint {
                    rotation_id: rid,
                    key_slot,
                    target_epoch,
                    receiver_id,
                    kem_seed_m,
                    ciphertext_bytes,
                } => {
                    let state = staged_committee_epochs
                        .get(key_slot)
                        .ok_or("COMMITTEE_SLOT_NOT_INITIALIZED")?;
                    let session = state
                        .pending_reshare
                        .as_ref()
                        .ok_or("NO_ACTIVE_RESHARE_SESSION")?;
                    if session.rotation_id != Some(*rid) {
                        return Err("RESHARE_ROTATION_MISMATCH".into());
                    }
                    if session.target_epoch != *target_epoch {
                        return Err("RESHARE_EPOCH_MISMATCH".into());
                    }
                    if !matches!(session.phase, CommitteeEpochPhase::ComplaintWindow { .. }) {
                        return Err("RESHARE_WRONG_PHASE: expected ComplaintWindow".into());
                    }
                    let dealer_id = state
                        .members
                        .iter()
                        .find_map(|(&id, &acct)| (acct == tx.sender).then_some(id))
                        .ok_or("UNAUTHORIZED_DEALER_RESPONSE: sender not in old committee")?;
                    let complaint = session
                        .complaints
                        .iter()
                        .find(|c| {
                            c.dealer_id == dealer_id
                                && c.receiver_id == *receiver_id
                                && !c.resolved
                        })
                        .ok_or("NO_OPEN_COMPLAINT_FOR_DEALER_AND_RECEIVER")?;
                    if new_height > complaint.response_deadline_height {
                        return Err("COMPLAINT_RESPONSE_DEADLINE_EXPIRED".into());
                    }
                    let dealing = session
                        .dealings
                        .get(&dealer_id)
                        .ok_or("DEALING_MISSING_FOR_COMPLAINT")?;
                    let committed_d = dealing
                        .subshare_commitments
                        .get(receiver_id)
                        .ok_or("MISSING_SUBSHARE_COMMITMENT")?;
                    let committed_ct = dealing
                        .ciphertext_digests
                        .get(receiver_id)
                        .ok_or("MISSING_CIPHERTEXT_DIGEST")?;
                    let receiver_acct = session
                        .target_members
                        .get(receiver_id)
                        .ok_or("MISSING_RECEIVER_ACCOUNT")?;
                    let receiver_reg = staged_l2_signers
                        .get(receiver_acct)
                        .ok_or("RECEIVER_L2_REGISTRATION_MISSING")?;
                    // Deterministically replay FIPS 203 ML-KEM-768.Encaps_internal + AEAD + Poseidon2.
                    let replay_valid = verifier.replay_kem_complaint(
                        rid,
                        *key_slot,
                        session.target_epoch,
                        dealer_id,
                        *receiver_id,
                        committed_d,
                        committed_ct,
                        session
                            .transport_keys
                            .get(receiver_id)
                            .unwrap_or(&receiver_reg.kem_ek),
                        kem_seed_m,
                        ciphertext_bytes,
                    )?;
                    verified_complaint_replay = Some(replay_valid);
                }
                SystemPrimitivePayload::AdvanceResharePhase {
                    rotation_id: rid,
                    key_slot,
                } => {
                    let state = staged_committee_epochs
                        .get(key_slot)
                        .ok_or("COMMITTEE_SLOT_NOT_INITIALIZED")?;
                    let session = state
                        .pending_reshare
                        .as_ref()
                        .ok_or("NO_ACTIVE_RESHARE_SESSION")?;
                    if session.rotation_id != Some(*rid) {
                        return Err("RESHARE_ROTATION_MISMATCH".into());
                    }
                    let transition_due = match session.phase {
                        CommitteeEpochPhase::Dealing { deadline_height }
                        | CommitteeEpochPhase::Accumulating { deadline_height }
                        | CommitteeEpochPhase::SelfTest { deadline_height } => {
                            new_height > deadline_height
                        }
                        CommitteeEpochPhase::ComplaintWindow { deadline_height } => {
                            let overdue_complaint = session.complaints.iter().any(|c| {
                                !c.resolved && new_height > c.response_deadline_height
                            });
                            let window_closed_clean = new_height > deadline_height
                                && session.complaints.iter().all(|c| c.resolved);
                            overdue_complaint || window_closed_clean
                        }
                    };
                    if !transition_due {
                        return Err("RESHARE_PHASE_NOT_DUE: deadline has not elapsed yet".into());
                    }
                }
                SystemPrimitivePayload::CommitResharedEpoch {
                    rotation_id: rid,
                    key_slot,
                    target_epoch,
                    receiver_id,
                    new_share_commitment,
                    acc_proof,
                } => {
                    let state = staged_committee_epochs
                        .get(key_slot)
                        .ok_or("COMMITTEE_SLOT_NOT_INITIALIZED")?;
                    let session = state
                        .pending_reshare
                        .as_ref()
                        .ok_or("NO_ACTIVE_RESHARE_SESSION")?;
                    if session.rotation_id != Some(*rid) {
                        return Err("RESHARE_ROTATION_MISMATCH".into());
                    }
                    if session.target_epoch != *target_epoch {
                        return Err("RESHARE_EPOCH_MISMATCH".into());
                    }
                    let CommitteeEpochPhase::Accumulating { deadline_height } = session.phase
                    else {
                        return Err("RESHARE_WRONG_PHASE: expected Accumulating".into());
                    };
                    if new_height > deadline_height {
                        return Err("RESHARE_ACCUMULATE_DEADLINE_EXPIRED".into());
                    }
                    let expected_receiver = session
                        .target_members
                        .get(receiver_id)
                        .ok_or("UNKNOWN_RESHARE_RECEIVER")?;
                    if staged_l2_signers.get(&tx.sender).is_none_or(|r| !r.active)
                        || staged_accounts.get(&tx.sender).is_none_or(|a| {
                            !a.is_l2_signer || a.signer_bond() < MIN_L2_SIGNER_BOND_UQTN
                        })
                    {
                        return Err("ineligible reshare receiver".into());
                    }
                    if *expected_receiver != tx.sender {
                        return Err("UNAUTHORIZED_ACCUMULATOR: sender does not own receiver_id".into());
                    }
                    if session.new_share_commitments.contains_key(receiver_id) {
                        return Err("DUPLICATE_RESHARE_COMMITMENT".into());
                    }
                    let mut qualified_d = BTreeMap::new();
                    for &d_id in &session.qualified_dealers {
                        let d_rec = session
                            .dealings
                            .get(&d_id)
                            .ok_or("MISSING_QUALIFIED_DEALING")?;
                        let d_val = d_rec
                            .subshare_commitments
                            .get(receiver_id)
                            .ok_or("MISSING_QUALIFIED_SUBSHARE")?;
                        qualified_d.insert(d_id, **d_val);
                    }
                    let target_regs = member_registrations_raw(
                        session.target_members.values(),
                        &staged_l2_signers,
                    );
                    verifier.verify_accumulate_proof(
                        rid,
                        *key_slot,
                        session.target_epoch,
                        session.target_threshold,
                        &session.target_members,
                        &target_regs,
                        *receiver_id,
                        &qualified_d,
                        new_share_commitment,
                        &state.public_key_bytes,
                        acc_proof,
                    )?;
                }
                SystemPrimitivePayload::ActivateResharedEpoch {
                    rotation_id: rid,
                    key_slot,
                    target_epoch,
                    test_msg_sig,
                } => {
                    let state = staged_committee_epochs
                        .get(key_slot)
                        .ok_or("COMMITTEE_SLOT_NOT_INITIALIZED")?;
                    if *key_slot == ThresholdKeySlot::VetKd && staged_masters.values().any(|m|
                        !matches!(m.status,crate::pq_vetkd::lifecycle::MasterLifecycleStatus::Retired { .. })
                            && m.activated_epoch != state.epoch) {
                        return Err("VETKD_PREVIOUS_HANDOVER_INCOMPLETE".into());
                    }
                    let session = state
                        .pending_reshare
                        .as_ref()
                        .ok_or("NO_ACTIVE_RESHARE_SESSION")?;
                    if session.rotation_id != Some(*rid) {
                        return Err("RESHARE_ROTATION_MISMATCH".into());
                    }
                    if session.target_epoch != *target_epoch {
                        return Err("RESHARE_EPOCH_MISMATCH".into());
                    }
                    let CommitteeEpochPhase::SelfTest { deadline_height } = session.phase else {
                        return Err("RESHARE_WRONG_PHASE: expected SelfTest".into());
                    };
                    if new_height > deadline_height {
                        return Err("RESHARE_SELFTEST_DEADLINE_EXPIRED".into());
                    }
                    for account in session.target_members.values() {
                        if staged_l2_signers.get(account).is_none_or(|r| !r.active)
                            || staged_accounts
                                .get(account)
                                .is_none_or(|a| a.signer_bond() < MIN_L2_SIGNER_BOND_UQTN)
                        {
                            return Err("candidate ineligible at activation".into());
                        }
                    }
                    if *key_slot == ThresholdKeySlot::VetKd
                        && (simplex || !state.pairwise_seed_commitments.is_empty())
                    {
                        let next =
                            crate::threshold::candidate(state, session.rotation_id, new_height)?;
                        crate::threshold::pair_version_root(&next)?;
                    }
                    let committee_regs = member_registrations_raw(
                        state.members.values().chain(session.target_members.values()),
                        &staged_l2_signers,
                    );
                    if accounting.signed_genesis {
                        crate::threshold::TestTarget::check_pass(
                            &self.chain_id,
                            &accounting,
                            state,
                            &committee_regs,
                            new_height,
                            test_msg_sig,
                        )?;
                    } else {
                        verifier.verify_selftest_signature(
                            *key_slot,
                            session.target_epoch,
                            session.target_threshold,
                            &session.target_members,
                            &committee_regs,
                            &state.public_key_bytes,
                            &session.test_message_digest,
                            test_msg_sig,
                        )?;
                    }
                }
                SystemPrimitivePayload::SubmitSigningFraudProof {
                    key_slot,
                    bundle_id,
                    slot_idx,
                    culprit_account,
                    evidence,
                } => {
                    if culprit_account.is_system_reserved() {
                        return Err(
                            "ACCOUNT_ID_SYSTEM_RESERVED: cannot slash a system pool account".into(),
                        );
                    }
                    let key = fraud_proof_replay_key(
                        *key_slot,
                        *bundle_id,
                        *slot_idx,
                        *culprit_account,
                        evidence,
                    )?;
                    if staged_processed_fraud_proofs.contains(&key) {
                        return Err("DUPLICATE_FRAUD_PROOF: already processed".into());
                    }
                    verified_fraud_proof_key = Some(key);
                    let acct = staged_accounts
                        .get(culprit_account)
                        .ok_or("culprit account missing")?;
                    if staged_rewards.g0.is_some() {
                        let proof: crate::committee::SigningFraudEvidence =
                            cbor2::from_slice(evidence).map_err(|_| "invalid fraud evidence")?;
                        is_l1_equivocation = matches!(
                            proof,
                            crate::committee::SigningFraudEvidence::L1ConsensusEquivocation { .. }
                        );
                    }
                    let (_, slashable) = acct.slashable(!is_l1_equivocation)?;
                    if slashable == 0 {
                        return Err("NO_SLASHABLE_STAKE: culprit has zero bonded/unbonding stake".into());
                    }
                    let committee_state = staged_committee_epochs.get(key_slot);
                    let lookup_fn = |a: &AccountId| staged_l2_signers.get(a);
                    if let Some(reg) = staged_l2_signers.get(culprit_account) {
                        verify_signing_fraud_evidence_full(
                            *key_slot,
                            *bundle_id,
                            *slot_idx,
                            Some(*culprit_account),
                            &reg.auth_pk,
                            committee_state,
                            Some(&lookup_fn),
                            evidence,
                        )?;
                    } else {
                        // L1-only validators without an L2 signer registration can still be
                        // slashed for attributable ML-DSA-65 evidence under any active ML-DSA-65
                        // credential bound to `culprit_account`.
                        let mut verified_any = false;
                        let mut last_err = "UNKNOWN_L2_SIGNER: culprit is not registered".to_string();
                        for cred in acct.credentials.values() {
                            if cred.alg == CosePasskeyAlg::MlDsa65PostQuantum {
                                if let Ok(pk_arr) =
                                    <[u8; PK_BYTES]>::try_from(cred.public_key_bytes.as_ref())
                                {
                                    match verify_signing_fraud_evidence_full(
                                        *key_slot,
                                        *bundle_id,
                                        *slot_idx,
                                        Some(*culprit_account),
                                        &pk_arr,
                                        committee_state,
                                        Some(&lookup_fn),
                                        evidence,
                                    ) {
                                        Ok(()) => {
                                            verified_any = true;
                                            break;
                                        }
                                        Err(e) => last_err = e,
                                    }
                                }
                            }
                        }
                        if !verified_any {
                            return Err(last_err);
                        }
                    }
                }
                SystemPrimitivePayload::OpenSigningDispute {
                    key_slot,
                    bundle_id,
                    slot_idx,
                    signer_set,
                    tbs_der,
                    w1_encoded,
                    nonce_commitments,
                    signed_bundles,
                } => {
                    if matches!(key_slot, ThresholdKeySlot::VetKd) {
                        return Err(
                            "SIGNING_DISPUTE_REJECTED: SignDisputeAir applies only to ML-DSA-65 slots"
                                .into(),
                        );
                    }
                    let state = staged_committee_epochs
                        .get(key_slot)
                        .ok_or("COMMITTEE_NOT_INITIALIZED: unknown key_slot")?;
                    if state
                        .active_signing_disputes
                        .contains_key(&(*bundle_id, *slot_idx))
                    {
                        return Err("SIGNING_DISPUTE_EXISTS: dispute already open for slot".into());
                    }
                    validate_signer_set(signer_set, state.threshold)?;
                    if nonce_commitments.len() != signer_set.len()
                        || signed_bundles.len() != signer_set.len()
                    {
                        return Err(
                            "SIGNING_DISPUTE_REJECTED: nonce_commitments/signed_bundles size mismatch"
                                .into(),
                        );
                    }
                    let pk_arr: [u8; PK_BYTES] = state
                        .public_key_bytes
                        .as_ref()
                        .try_into()
                        .map_err(|_| "INVALID_COMMITTEE_PK: expected 1,952 B ML-DSA-65 PK")?;
                    let w1_arr: [u8; W1_BYTES] = w1_encoded
                        .as_ref()
                        .try_into()
                        .map_err(|_| "SIGNING_DISPUTE_REJECTED: w1_encoded must be 768 bytes")?;
                    let signed_w1_digest = slot_w1_digest(&w1_arr);
                    let expected_manifest_digest = slot_nonce_manifest_digest(
                        *bundle_id,
                        *slot_idx,
                        &w1_arr,
                        nonce_commitments,
                    );
                    let expected_signers: BTreeSet<NodeId> = signer_set.iter().copied().collect();
                    let mut seen = BTreeSet::new();
                    let mut z_sum = [Poly::ZERO; L];
                    let mut submitted_masked_z: BTreeMap<NodeId, [WirePoly; L]> = BTreeMap::new();
                    let mut snap_share_comms: BTreeMap<NodeId, ByteArray<32>> = BTreeMap::new();
                    let mut snap_signer_accounts: BTreeMap<NodeId, AccountId> = BTreeMap::new();
                    let mut snap_signer_auth_pks: BTreeMap<NodeId, ByteArray<PK_BYTES>> =
                        BTreeMap::new();
                    for &id in signer_set {
                        let Some(acct) = state.members.get(&id) else {
                            return Err(format!(
                                "SIGNING_DISPUTE_REJECTED: NodeId {} not in active committee",
                                id
                            ));
                        };
                        let Some(reg) = staged_l2_signers.get(acct) else {
                            return Err(format!(
                                "SIGNING_DISPUTE_REJECTED: NodeId {} missing L2 registration",
                                id
                            ));
                        };
                        if !reg.active {
                            return Err(format!(
                                "SIGNING_DISPUTE_REJECTED: NodeId {} is already inactive/slashed",
                                id
                            ));
                        }
                        let Some(&sh_com) = state.share_commitments.get(&id) else {
                            return Err(format!(
                                "SIGNING_DISPUTE_REJECTED: missing share commitment for NodeId {}",
                                id
                            ));
                        };
                        if !nonce_commitments.contains_key(&id) {
                            return Err(format!(
                                "SIGNING_DISPUTE_REJECTED: missing nonce commitment for NodeId {}",
                                id
                            ));
                        }
                        snap_share_comms.insert(id, sh_com);
                        snap_signer_accounts.insert(id, *acct);
                        snap_signer_auth_pks.insert(id, reg.auth_pk);
                    }
                    for wb in signed_bundles {
                        if !expected_signers.contains(&wb.node_id) || !seen.insert(wb.node_id) {
                            return Err(
                                "SIGNING_DISPUTE_REJECTED: unexpected or duplicate signed bundle"
                                    .into(),
                            );
                        }
                        let acct = state.members[&wb.node_id];
                        let reg = &staged_l2_signers[&acct];
                        wb.verify_signature(
                            wb.node_id,
                            *bundle_id,
                            signer_set,
                            tbs_der,
                            &reg.auth_pk,
                        )?;
                        let sidx = *slot_idx as usize;
                        if sidx >= wb.masked_z_shares.len() {
                            return Err("SIGNING_DISPUTE_REJECTED: slot_idx out of bounds".into());
                        }
                        // Every signer in the quorum must agree on `w1`, its own `Y_i^(b,s)`, AND
                        // the full offline nonce-commitment manifest digest (locking every peer's
                        // `Y_j^(b,s)` to the offline preprocessing transcript so neither an accuser
                        // can frame an honest signer nor a malicious signer can forge `Y_i*` online).
                        if wb.slots_w1_digest.get(sidx).map(|d| **d) != Some(signed_w1_digest) {
                            return Err(format!(
                                "SIGNING_DISPUTE_REJECTED: w1_encoded is not the commitment signed by NodeId {}",
                                wb.node_id
                            ));
                        }
                        if wb.slots_nonce_commitment.get(sidx) != nonce_commitments.get(&wb.node_id)
                        {
                            return Err(format!(
                                "SIGNING_DISPUTE_REJECTED: nonce commitment for NodeId {} is not the one it signed",
                                wb.node_id
                            ));
                        }
                        if wb.slots_nonce_manifest_digest.get(sidx).map(|d| **d)
                            != Some(expected_manifest_digest)
                        {
                            return Err(format!(
                                "SIGNING_DISPUTE_REJECTED: offline nonce manifest for NodeId {} does not match quorum commitments",
                                wb.node_id
                            ));
                        }
                        let slot_wire = &wb.masked_z_shares[sidx];
                        for j in 0..L {
                            let p = slot_wire[j].try_to_poly()?;
                            z_sum[j] = z_sum[j].add(&p);
                        }
                        submitted_masked_z.insert(wb.node_id, slot_wire.clone());
                    }
                    // The reference protocol uses public-key agreement as a dispute
                    // filter. It provides no evidence against an individual signer.
                    let (rho, t1) = pk_decode(&pk_arr);
                    let a_hat = expand_a(&rho);
                    let tr = compute_tr(&pk_arr);
                    let mu = compute_mu(&tr, tbs_der, b"");
                    let c_tilde = compute_c_tilde(&mu, &w1_arr);
                    let c_poly = sample_in_ball(&c_tilde);
                    let az = mat_vec_mul(&a_hat, &z_sum);
                    let t1_shifted: [Poly; K] = core::array::from_fn(|k| {
                        Poly(core::array::from_fn(|n| {
                            mod_q((t1[k].0[n] as i64) << MLDSA_D)
                        }))
                    });
                    let w_prime: [Poly; K] = core::array::from_fn(|k| {
                        let ct = poly_mul(&c_poly, &t1_shifted[k]);
                        az[k].sub(&ct)
                    });
                    let r1 = high_bits_vec(&w_prime);
                    let expected_w1 = w1_decode(&w1_arr);
                    let adjacent = high_bits_adjacent_count(&r1, &expected_w1);
                    if adjacent >= HIGH_BITS_ADJACENT_MIN_COEFFS {
                        return Err(format!(
                            "SIGNING_DISPUTE_REJECTED: HighBits adjacent matches {}/1536 within honest envelope",
                            adjacent
                        ));
                    }
                    let c_tilde_arr: [u8; CTILDE_BYTES] = c_tilde;
                    verified_open_dispute = Some(SigningDisputeSession {
                        bundle_id: *bundle_id,
                        slot_idx: *slot_idx,
                        epoch: state.epoch,
                        signer_set: signer_set.clone(),
                        opened_height: new_height,
                        deadline_height: new_height.saturating_add(SIGNING_DISPUTE_WINDOW_BLOCKS),
                        challenge_c_tilde: ByteArray::new(c_tilde_arr),
                        share_commitments: snap_share_comms,
                        nonce_commitments: nonce_commitments.clone(),
                        submitted_masked_z,
                        exonerated: BTreeSet::new(),
                        submitted_openings: BTreeMap::new(),
                        signer_accounts: snap_signer_accounts,
                        signer_auth_pks: snap_signer_auth_pks,
                    });
                }
                SystemPrimitivePayload::RespondSigningDispute {
                    key_slot,
                    bundle_id,
                    slot_idx,
                    node_id,
                    pairwise_opening,
                    sign_dispute_proof,
                } => {
                    let state = staged_committee_epochs
                        .get(key_slot)
                        .ok_or("COMMITTEE_NOT_INITIALIZED: unknown key_slot")?;
                    let dispute = state
                        .active_signing_disputes
                        .get(&(*bundle_id, *slot_idx))
                        .ok_or("NO_ACTIVE_SIGNING_DISPUTE")?;
                    if new_height > dispute.deadline_height {
                        return Err("SIGNING_DISPUTE_DEADLINE_PASSED".into());
                    }
                    if !dispute.signer_set.contains(node_id) {
                        return Err("NOT_A_DISPUTE_SIGNER".into());
                    }
                    if dispute.exonerated.contains(node_id) {
                        return Err("ALREADY_EXONERATED".into());
                    }
                    // The account that held `node_id` when the dispute opened (the committee may
                    // have rotated since).
                    let expected_acct = dispute
                        .signer_account(*node_id, &state.members)
                        .ok_or("SIGNER_NOT_IN_COMMITTEE")?;
                    if expected_acct != tx.sender {
                        return Err("SENDER_NOT_SIGNER_ACCOUNT".into());
                    }
                    let auth_pk = dispute
                        .signer_auth_pk(*node_id, staged_l2_signers.get(&expected_acct))
                        .ok_or("UNKNOWN_L2_SIGNER")?;
                    pairwise_opening.verify_signature(
                        *node_id,
                        *bundle_id,
                        *slot_idx,
                        &dispute.signer_set,
                        &auth_pk,
                    )?;
                    let mask_z = pairwise_opening.sum_mask_z()?;
                    let wire_mz = dispute
                        .submitted_masked_z
                        .get(node_id)
                        .ok_or("MISSING_SUBMITTED_MASKED_Z")?;
                    let mut masked_z = [Poly::ZERO; L];
                    for j in 0..L {
                        masked_z[j] = wire_mz[j].try_to_poly()?;
                    }
                    let lambdas = lagrange_coefficients(&dispute.signer_set);
                    let inv_lam = inv_mod_q(lambdas[node_id]);
                    let v_pub: [Poly; L] = core::array::from_fn(|j| {
                        masked_z[j].sub(&mask_z[j]).scale(inv_lam)
                    });
                    let c_poly = sample_in_ball(&dispute.challenge_c_tilde);
                    let share_com = dispute
                        .share_commitments
                        .get(node_id)
                        .ok_or("MISSING_SHARE_COMMITMENT")?;
                    let nonce_com = dispute
                        .nonce_commitments
                        .get(node_id)
                        .ok_or("MISSING_NONCE_COMMITMENT")?;
                    verify_sign_dispute_proof(
                        *key_slot,
                        dispute.epoch,
                        *bundle_id,
                        *node_id,
                        *slot_idx,
                        &c_poly,
                        &v_pub,
                        share_com,
                        nonce_com,
                        sign_dispute_proof,
                    )?;
                }
                SystemPrimitivePayload::FinalizeSigningDispute {
                    key_slot,
                    bundle_id,
                    slot_idx,
                } => {
                    let state = staged_committee_epochs
                        .get(key_slot)
                        .ok_or("COMMITTEE_NOT_INITIALIZED: unknown key_slot")?;
                    let dispute = state
                        .active_signing_disputes
                        .get(&(*bundle_id, *slot_idx))
                        .ok_or("NO_ACTIVE_SIGNING_DISPUTE")?;
                    // Responses are accepted up to and including `deadline_height`, so the
                    // dispute can only be finalized strictly after it (or once all are exonerated).
                    if new_height <= dispute.deadline_height
                        && dispute.exonerated.len() < dispute.signer_set.len()
                    {
                        return Err("SIGNING_DISPUTE_STILL_OPEN".into());
                    }
                }
                SystemPrimitivePayload::SubmitBeaconSeed {
                    beacon_round,
                    ciphertext,
                } => {
                    let round_count = staged_beacon_buffer
                        .iter()
                        .filter(|((r, _), _)| *r == *beacon_round)
                        .count();
                    self.validate_beacon_seed_commitment_on(
                        &staged_accounts,
                        next_beacon.as_deref().unwrap_or(&self.beacon_l1_validators),
                        next_window,
                        &staged_beacon_buffer,
                        round_count,
                        staged_latest_strong_beacon_round,
                        *beacon_round,
                        new_height,
                        effective_slot,
                        tx.sender,
                        ciphertext,
                        witness_free_replay,
                    )?;
                    block_submitted_beacon_rounds.insert(*beacon_round);
                }
                SystemPrimitivePayload::AnchorTimestampDigest { digest } => {
                    let tsa_key = tsa_digest_state_key(&**digest);
                    if staged_beacon_entries.contains_key(&tsa_key) {
                        return Err("TSA_DIGEST_ALREADY_ANCHORED".into());
                    }
                }
                SystemPrimitivePayload::ReplenishVetKdPerturbationPool {
                    epoch,
                    new_capacity,
                    new_share_commitments,
                    votes,
                } => {
                    let state = staged_committee_epochs
                        .get(&ThresholdKeySlot::VetKd)
                        .ok_or("VETKD_COMMITTEE_NOT_INITIALIZED")?;
                    if *epoch == 0 || *epoch != state.epoch {
                        return Err(format!(
                            "VETKD_POOL_REPLENISH_EPOCH_MISMATCH: got {}, active {}",
                            epoch, state.epoch
                        ));
                    }
                    let cur_cap = accounting.vetkd_epoch_pool_capacity(*epoch);
                    if *new_capacity <= cur_cap || *new_capacity > crate::threshold::MASTER_LIMIT {
                        return Err(format!(
                            "VETKD_POOL_REPLENISH_INVALID_CAPACITY: new={} current={}",
                            new_capacity, cur_cap
                        ));
                    }
                    if !new_share_commitments.keys().eq(state.members.keys())
                        || new_share_commitments
                            .values()
                            .any(|c| qtn_zk::poseidon::bytes_to_digest(c).is_err())
                    {
                        return Err("VETKD_POOL_REPLENISH_INVALID_COMMITMENTS".into());
                    }
                    let eligible = stake_checked_members(
                        state.members.values(),
                        &staged_l2_signers,
                        &staged_accounts,
                    );
                    let r = crate::threshold::Roster {
                        state,
                        registrations: &eligible,
                    };
                    let msg = qtn_zk::threshold::hash(
                        "ReplenishVetKdPool",
                        &(&self.chain_id, *epoch, *new_capacity, new_share_commitments),
                    )?;
                    r.check("ReplenishVetKdPool", msg, votes, None, false)?;
                }
                SystemPrimitivePayload::ChallengeDeliveredVetKd { delivery_anchor } => {
                    let rec = staged_history
                        .get(delivery_anchor)
                        .filter(|r| new_height <= r.until)
                        .ok_or("UNKNOWN_OR_EXPIRED_VETKD_DELIVERY_ANCHOR")?;
                    let EvidenceRecord::VetKdDelivery {
                        requester,
                        debited_account,
                        public_tpk_verified,
                        challenge_until_height,
                        response_deadline_height,
                        resolved,
                        ..
                    } = &rec.body
                    else {
                        return Err("INVALID_VETKD_DELIVERY_ANCHOR_TYPE".into());
                    };
                    if *public_tpk_verified {
                        return Err("VETKD_DELIVERY_ALREADY_VERIFIED_ON_CHAIN".into());
                    }
                    if *resolved || *response_deadline_height > 0 {
                        return Err("VETKD_DELIVERY_CHALLENGE_ALREADY_OPEN_OR_RESOLVED".into());
                    }
                    if new_height > *challenge_until_height {
                        return Err("VETKD_DELIVERY_CHALLENGE_WINDOW_CLOSED".into());
                    }
                    let payer_acct = debited_account.unwrap_or(*requester);
                    if tx.sender != *requester && tx.sender != payer_acct {
                        return Err("VETKD_DELIVERY_CHALLENGE_ONLY_REQUESTER".into());
                    }
                }
                SystemPrimitivePayload::SubmitVetKdDisputeProof {
                    delivery_anchor,
                    share_input,
                    contribution,
                } => {
                    let rec = staged_history
                        .get(delivery_anchor)
                        .filter(|r| new_height <= r.until)
                        .ok_or("UNKNOWN_OR_EXPIRED_VETKD_DELIVERY_ANCHOR")?;
                    let EvidenceRecord::VetKdDelivery {
                        derivation_anchor,
                        output_digests,
                        response_deadline_height,
                        proven_signers,
                        resolved,
                        ..
                    } = &rec.body
                    else {
                        return Err("INVALID_VETKD_DELIVERY_ANCHOR_TYPE".into());
                    };
                    if *resolved || *response_deadline_height == 0 {
                        return Err("VETKD_DELIVERY_CHALLENGE_NOT_OPEN".into());
                    }
                    if new_height > *response_deadline_height {
                        return Err("VETKD_DELIVERY_RESPONSE_WINDOW_EXPIRED".into());
                    }
                    if proven_signers.contains(&contribution.node) {
                        return Err("VETKD_SIGNER_ALREADY_PROVEN".into());
                    }
                    verified_vetkd_challenge_verdict =
                        crate::threshold_history::evaluate_vetkd_challenge_proof(
                            &self.chain_id,
                            new_height,
                            &staged_history,
                            *derivation_anchor,
                            output_digests.get(&contribution.node),
                            share_input,
                            contribution,
                        )?;
                }
                SystemPrimitivePayload::FinalizeVetKdChallenge {
                    delivery_anchor,
                    refund_proof,
                } => {
                    let rec = staged_history
                        .get(delivery_anchor)
                        .filter(|r| new_height <= r.until)
                        .ok_or("UNKNOWN_OR_EXPIRED_VETKD_DELIVERY_ANCHOR")?;
                    let EvidenceRecord::VetKdDelivery {
                        derivation_anchor,
                        aggregate_digest,
                        response_deadline_height,
                        resolved,
                        ..
                    } = &rec.body
                    else {
                        return Err("INVALID_VETKD_DELIVERY_ANCHOR_TYPE".into());
                    };
                    if *resolved || *response_deadline_height == 0 {
                        return Err("VETKD_DELIVERY_CHALLENGE_NOT_OPEN".into());
                    }
                    if new_height <= *response_deadline_height {
                        return Err("VETKD_DELIVERY_RESPONSE_WINDOW_STILL_OPEN".into());
                    }
                    if let Some(rp) = refund_proof {
                        crate::threshold_history::verify_vetkd_invalid_delivery_refund_proof(
                            &self.chain_id,
                            new_height,
                            &staged_history,
                            *derivation_anchor,
                            *aggregate_digest,
                            &self.vetkd_mpk,
                            &rp.share_input,
                            &rp.delivered_aggregate,
                            &rp.tsk_cbor,
                        )?;
                        verified_vetkd_refund_due = true;
                    }
                }
            }

            // Preserve the per-domain quorum errors above, then check the entire list,
            // including any surplus attestations, before committing the transaction.
            if let SystemPrimitivePayload::DeriveVetKdIdentityKey { dacme_attestations, .. }
            | SystemPrimitivePayload::RequestThresholdX509Cert { dacme_attestations, .. }
            | SystemPrimitivePayload::RegisterMtcCert { dacme_attestations, .. } = &tx.payload
            {
                Self::validate_dacme_witnesses(dacme, dacme_attestations)?;
            }

            // Pure BME one-hop `Gas` debit (`received_gas` is always spent before `minted_gas`;
            // `BurnQtnForGas` auto-mints its 1 Gas tx fee inline if `sender.total_gas() == 0`
            // so funded `QTN` accounts can never soft-lock).
            if let SystemPrimitivePayload::BurnQtnForGas {
                recipient,
                gas_amount,
                max_burn_uqtn,
            } = &tx.payload
            {
                let sender_total_gas = staged_accounts[&tx.sender].total_gas();
                let sender_liquid = staged_accounts[&tx.sender].liquid_uqtn;
                let fee_auto_mint = if sender_total_gas >= gas_cost { 0 } else { gas_cost };
                let total_minted = gas_amount
                    .checked_add(fee_auto_mint)
                    .ok_or("gas mint amount overflow")?;
                let new_win_minted = staged_gas_rate
                    .window_gas_minted
                    .checked_add(total_minted)
                    .ok_or("window gas mint overflow")?;
                if new_win_minted > staged_gas_rate.max_mint_per_window() {
                    return Err(format!(
                        "GAS_WINDOW_MINT_CAP_EXCEEDED: requested {} Gas (incl. {} auto-fee), remaining window capacity {} Gas",
                        total_minted,
                        fee_auto_mint,
                        staged_gas_rate.remaining_mint_capacity()
                    ));
                }
                let burn_uqtn = staged_gas_rate.quote_burn_uqtn(total_minted)?;
                if burn_uqtn > *max_burn_uqtn {
                    return Err(format!(
                        "GAS_SLIPPAGE_EXCEEDED: required {} uQTN > max_burn_uqtn {} uQTN (rate {} uQTN/Gas)",
                        burn_uqtn, max_burn_uqtn, active_rate
                    ));
                }
                if sender_liquid < burn_uqtn {
                    return Err(format!(
                        "INSUFFICIENT_LIQUID_QTN: need {} uQTN to mint {} Gas (rate {} uQTN/Gas), have {}",
                        burn_uqtn, total_minted, active_rate, sender_liquid
                    ));
                }
                let new_win_consumed = staged_gas_rate
                    .window_gas_consumed
                    .checked_add(gas_cost)
                    .ok_or("window gas consumed overflow")?;
                let new_total_gas = staged_total_gas_supply
                    .checked_add(total_minted)
                    .and_then(|s| s.checked_sub(gas_cost))
                    .ok_or("total gas supply arithmetic error")?;
                let new_block_minted = block_gas_minted
                    .checked_add(total_minted)
                    .ok_or("block gas minted overflow")?;
                let new_block_burn = block_gas_mint_burned_uqtn
                    .checked_add(burn_uqtn)
                    .ok_or("block gas burn overflow")?;

                let sender_acct = staged_accounts.get_mut(&tx.sender).unwrap();
                sender_acct.liquid_uqtn -= burn_uqtn;
                if fee_auto_mint == 0 {
                    sender_acct.consume_gas(gas_cost)?;
                }
                sender_acct.tx_nonce += 1;
                let recip_acct = staged_accounts.get_mut(recipient).unwrap();
                let new_recip_minted = recip_acct
                    .minted_gas
                    .checked_add(*gas_amount)
                    .ok_or("recipient minted_gas overflow")?;
                new_recip_minted
                    .checked_add(recip_acct.received_gas)
                    .ok_or("recipient total gas overflow")?;
                recip_acct.minted_gas = new_recip_minted;

                staged_gas_rate.window_gas_minted = new_win_minted;
                staged_gas_rate.window_gas_consumed = new_win_consumed;
                staged_total_gas_supply = new_total_gas;
                block_gas_minted = new_block_minted;
                block_gas_consumed = next_block_gas;
                block_gas_mint_burned_uqtn = new_block_burn;
            } else {
                let acct = staged_accounts.get_mut(&payer).unwrap();
                let extra_qtn_debit = match &tx.payload {
                    SystemPrimitivePayload::TransferQtn { amount_uqtn, .. }
                    | SystemPrimitivePayload::BondL2SignerStake { amount_uqtn }
                    | SystemPrimitivePayload::BondStake { amount_uqtn }
                    | SystemPrimitivePayload::DelegateStake { amount_uqtn, .. } => *amount_uqtn,
                    SystemPrimitivePayload::RegisterAccount {
                        initial_bond_uqtn,
                        initial_liquid_uqtn,
                        ..
                    } => initial_bond_uqtn
                        .checked_add(*initial_liquid_uqtn)
                        .ok_or("funding overflow")?,
                    _ => 0,
                };
                if acct.total_gas() < gas_cost {
                    return Err(format!(
                        "INSUFFICIENT_GAS: need {} Gas, have {} Gas (burn QTN via BurnQtnForGas first; current rate {} uQTN/Gas)",
                        gas_cost, acct.total_gas(), active_rate
                    ));
                }
                if acct.liquid_uqtn < extra_qtn_debit {
                    return Err(format!(
                        "INSUFFICIENT_LIQUID_QTN: need {} uQTN, have {}",
                        extra_qtn_debit, acct.liquid_uqtn
                    ));
                }
                staged_gas_rate.window_gas_consumed = staged_gas_rate
                    .window_gas_consumed
                    .checked_add(gas_cost)
                    .ok_or("window gas consumed overflow")?;
                staged_total_gas_supply = staged_total_gas_supply
                    .checked_sub(gas_cost)
                    .ok_or("total gas supply underflow")?;
                acct.consume_gas(gas_cost)?;
                block_gas_consumed = next_block_gas;
                acct.tx_nonce += 1;
                if payer != tx.sender {
                    tx_dirty.accounts.insert(payer);
                    staged_accounts.get_mut(&tx.sender).unwrap().tx_nonce += 1;
                }
            }

            // Accounts whose credentials must satisfy the invariants after this transaction.
            let touched_accounts = match &tx.payload {
                SystemPrimitivePayload::ExecuteAccountRecovery { recovery_target, .. } => {
                    vec![tx.sender, *recovery_target]
                }
                SystemPrimitivePayload::RegisterAccount { new_account_id, .. } => {
                    vec![tx.sender, *new_account_id]
                }
                _ => vec![tx.sender],
            };

            tx_dirty.accounts.insert(tx.sender);
            // Apply state transition onto staged snapshot
            match tx.payload {
                SystemPrimitivePayload::Qvsp { .. } => {
                    let mut plan = qvsp_plan.ok_or("missing QVSP plan")?;
                    let changes = plan.take_protocol();
                    if let Some(target) = changes.target_gas {
                        staged_gas_rate.target_gas_per_window = target;
                    }
                    if let Some(d) = changes.dacme {
                        next_dacme = Some(Arc::new(d));
                    }
                    if let Some(v) = changes.beacon {
                        next_beacon = Some(Arc::new(v));
                    }
                    if let Some(n) = changes.window {
                        next_window = n;
                    }
                    // A NoWithVeto forfeiture spends previously escrowed Gas,
                    // never a second charge to the person closing the proposal.
                    let burned = plan.burned();
                    if burned != 0 {
                        block_gas_consumed = block_gas_consumed
                            .checked_add(burned)
                            .filter(|n| *n <= MAX_BLOCK_GAS)
                            .ok_or("BLOCK_GAS_LIMIT_EXCEEDED: forfeiture")?;
                        staged_total_gas_supply = staged_total_gas_supply
                            .checked_sub(burned)
                            .ok_or("governance burn underflow")?;
                        staged_gas_rate.window_gas_consumed = staged_gas_rate
                            .window_gas_consumed
                            .checked_add(burned)
                            .ok_or("window gas overflow")?;
                    }
                    plan.settle(
                        &mut staged_accounts,
                        &mut tx_dirty.accounts,
                        &mut staged_apps,
                        &mut staged_qvsp,
                    )?;
                }
                SystemPrimitivePayload::DeriveVetKdByKey { .. } => return Err("unresolved vetKD input".into()),
                SystemPrimitivePayload::ReportThresholdFraud { .. } => {
                    let v = verified_verdict.ok_or("unverified evidence")?;
                    let event = Record::new(new_height, EvidenceRecord::Slash { event: v.id })?;
                    Self::slash_account_on_staged(
                        staged_rewards.g0.as_deref_mut(),
                        &mut staged_stake,
                        stake_time,
                        true,
                        &mut staged_accounts,
                        &mut staged_l2_signers,
                        self.insurance_pool_account,
                        v.culprit,
                        v.bps,
                        &mut block_slashed_uqtn,
                        &mut block_slash_burned_uqtn,
                    )?;
                    tx_dirty
                        .accounts
                        .extend([v.culprit, self.insurance_pool_account]);
                    tx_dirty.l2_signers.insert(v.culprit);
                    tx_dirty.threshold_history.insert(event.id);
                    staged_history.put(event);
                }
                SystemPrimitivePayload::AuthorizeThresholdFee { .. } => {
                    return Err("detached payer authorization".into())
                }
                SystemPrimitivePayload::RotateOrAddPasskey {
                    new_cred,
                    enable_pq_lock,
                } => {
                    let acct = staged_accounts.get_mut(&tx.sender).unwrap();
                    // Pre-validated by `validate_credential_addition`: never an overwrite.
                    acct.credentials.insert(new_cred.cred_id.clone(), new_cred);
                    if enable_pq_lock {
                        acct.pq_lock = true;
                    }
                    acct.bump_credential_epoch()?;
                }
                SystemPrimitivePayload::RevokePasskey { cred_id } => {
                    let acct = staged_accounts.get_mut(&tx.sender).unwrap();
                    acct.credentials.remove(&cred_id);
                    acct.bump_credential_epoch()?;
                }
                SystemPrimitivePayload::SetGuardianRecovery {
                    guardian_account,
                    guardian_policy_ref,
                } => {
                    let acct = staged_accounts.get_mut(&tx.sender).unwrap();
                    acct.guardian_account = guardian_account;
                    acct.guardian_policy_ref = guardian_policy_ref;
                    if q4.is_some() {
                        acct.recovery_frozen_until_unix_ms = 0;
                        acct.bump_credential_epoch()?;
                    }
                }
                SystemPrimitivePayload::StageAccountRecovery { recovery } => {
                    tx_dirty.accounts.insert(recovery.target);
                    let target = staged_accounts
                        .get_mut(&recovery.target)
                        .ok_or("unknown recovery target")?;
                    target.pending_recovery = Some(pending_recovery.ok_or("missing recovery plan")?);
                    target.recovery_frozen_until_unix_ms = 0;
                }
                SystemPrimitivePayload::VetoAccountRecovery { .. } => {
                    let acct = staged_accounts.get_mut(&tx.sender).unwrap();
                    acct.pending_recovery = None;
                    acct.recovery_frozen_until_unix_ms = timestamp_unix_ms
                        .checked_add(crate::qvsp::RECOVERY_FREEZE_MS)
                        .ok_or("recovery freeze overflow")?;
                }
                SystemPrimitivePayload::ExecuteAccountRecovery {
                    recovery_target, ..
                } => {
                    tx_dirty.accounts.insert(recovery_target);
                    let target = staged_accounts
                        .get_mut(&recovery_target)
                        .ok_or("unknown recovery target")?;
                    let pending = target.pending_recovery.take().ok_or("missing recovery")?;
                    target.credentials = pending
                        .proposed_credentials
                        .into_iter()
                        .map(|c| (c.cred_id.clone(), c))
                        .collect();
                    target.pq_lock |= pending.enable_pq_lock;
                    target.bump_credential_epoch()?;
                }
                SystemPrimitivePayload::RegisterAccount {
                    new_account_id,
                    initial_cred,
                    pq_lock,
                    initial_bond_uqtn,
                    initial_liquid_uqtn,
                    ..
                } => {
                    tx_dirty.accounts.insert(new_account_id);
                    let total_fund = initial_bond_uqtn + initial_liquid_uqtn;
                    staged_accounts.get_mut(&tx.sender).unwrap().liquid_uqtn -= total_fund;
                    let mut credentials = BTreeMap::new();
                    credentials.insert(initial_cred.cred_id.clone(), initial_cred);
                    staged_accounts.insert(
                        new_account_id,
                        PasskeyAccountState {
                            account_id: new_account_id,
                            credentials,
                            pq_lock,
                            key_epoch: 1,
                            tx_nonce: 0,
                            locked_bond_uqtn: if staged_rewards.g0.is_some() { 0 } else { initial_bond_uqtn },
                            delegated_uqtn: 0,
                            unbonding_uqtn: 0,
                            unbond_unlock_height: 0,
                            liquid_uqtn: initial_liquid_uqtn,
                            minted_gas: 0,
                            received_gas: 0,
                            guardian_account: None,
                            guardian_policy_ref: None,
                            pending_recovery: None,
                            recovery_frozen_until_unix_ms: 0,
                            is_l2_signer: false,
                            randao_nonce: 0,
                            randao_commit: ByteArray::new([0u8; 32]),
                            unbond_unlock_unix_ms: 0,
                            stake_sheet: None,
                            locked_governance_gas: 0,
                            locked_storage_gas: 0,
                        },
                    );
                    if let Some(h) = staged_rewards.g0.as_mut() {
                        let a = staged_accounts.get_mut(&new_account_id).unwrap();
                        a.stake_sheet = Some(Box::default());
                        if initial_bond_uqtn != 0 {
                            h.bond(&mut staged_stake, a, initial_bond_uqtn, false, stake_time)?;
                        }
                    }
                }
                SystemPrimitivePayload::TransferQtn { to, amount_uqtn } => {
                    tx_dirty.accounts.insert(to);
                    staged_accounts.get_mut(&tx.sender).unwrap().liquid_uqtn -= amount_uqtn;
                    let dst = staged_accounts.get_mut(&to).unwrap();
                    dst.liquid_uqtn = dst
                        .liquid_uqtn
                        .checked_add(amount_uqtn)
                        .ok_or("recipient balance overflow")?;
                }
                ref action if action.stake_action() && staged_rewards.g0.is_some() => {
                    staged_rewards.g0.as_mut().unwrap().apply(
                        &mut staged_stake,
                        &mut staged_accounts,
                        &mut tx_dirty,
                        stake_time,
                        tx.sender,
                        action,
                        unbond_reserve,
                    )?;
                }
                SystemPrimitivePayload::BondL2SignerStake { .. }
                | SystemPrimitivePayload::InitiateL2Unbond { .. }
                | SystemPrimitivePayload::RedelegateStake { .. } => return Err("G0 inactive".into()),
                SystemPrimitivePayload::BondStake { amount_uqtn } => {
                    let acct = staged_accounts.get_mut(&tx.sender).unwrap();
                    acct.liquid_uqtn -= amount_uqtn;
                    acct.locked_bond_uqtn = acct
                        .locked_bond_uqtn
                        .checked_add(amount_uqtn)
                        .ok_or("bond overflow")?;
                }
                SystemPrimitivePayload::BurnQtnForGas { recipient, .. } => {
                    // Already applied atomically in the pure-BME Gas accounting phase above.
                    tx_dirty.accounts.insert(recipient);
                }
                SystemPrimitivePayload::TransferGas { to, amount } => {
                    tx_dirty.accounts.insert(to);
                    // Tx fee (1 Gas) was already consumed above (`received_gas` first).
                    // Strictly debit transferable `minted_gas` and credit non-transferable `received_gas`!
                    let sender_acct = staged_accounts.get_mut(&tx.sender).unwrap();
                    if sender_acct.minted_gas < amount {
                        return Err(format!(
                            "INSUFFICIENT_MINTED_GAS: need {} transferable minted_gas (after {} Gas tx fee), have {} (received_gas={} cannot be re-transferred)",
                            amount, gas_cost, sender_acct.minted_gas, sender_acct.received_gas
                        ));
                    }
                    sender_acct.minted_gas -= amount;
                    let dst = staged_accounts.get_mut(&to).unwrap();
                    let new_recv = dst
                        .received_gas
                        .checked_add(amount)
                        .ok_or("recipient received_gas overflow")?;
                    new_recv
                        .checked_add(dst.minted_gas)
                        .ok_or("recipient total gas overflow")?;
                    dst.received_gas = new_recv;
                }
                SystemPrimitivePayload::SetReserveGasRateVote { reserve_rate_uqtn } => {
                    staged_reserve_votes.insert(tx.sender, reserve_rate_uqtn);
                    tx_dirty.reserve_rate_votes.insert(tx.sender);
                }
                SystemPrimitivePayload::DelegateStake {
                    validator_account,
                    amount_uqtn,
                } => {
                    tx_dirty.delegations.insert((tx.sender, validator_account));
                    let acct = staged_accounts.get_mut(&tx.sender).unwrap();
                    acct.liquid_uqtn -= amount_uqtn;
                    acct.delegated_uqtn = acct
                        .delegated_uqtn
                        .checked_add(amount_uqtn)
                        .ok_or("delegated overflow")?;
                    let entry = staged_delegations.entry_or_default((tx.sender, validator_account));
                    *entry = entry
                        .checked_add(amount_uqtn)
                        .ok_or("validator delegation overflow")?;
                }
                SystemPrimitivePayload::UndelegateStake {
                    validator_account,
                    amount_uqtn,
                } => {
                    tx_dirty.delegations.insert((tx.sender, validator_account));
                    let entry = staged_delegations
                        .get_mut(&(tx.sender, validator_account))
                        .unwrap();
                    *entry -= amount_uqtn;
                    if *entry == 0 {
                        staged_delegations.remove(&(tx.sender, validator_account));
                    }
                    let acct = staged_accounts.get_mut(&tx.sender).unwrap();
                    acct.delegated_uqtn -= amount_uqtn;
                    acct.unbonding_uqtn = acct
                        .unbonding_uqtn
                        .checked_add(amount_uqtn)
                        .ok_or("unbonding overflow")?;
                    let unlock = new_height
                        .checked_add(UNBOND_COOLDOWN_BLOCKS)
                        .ok_or("cooldown overflow")?;
                    let unlock_ms = timestamp_unix_ms
                        .checked_add(UNBOND_COOLDOWN_MS)
                        .ok_or("cooldown ms overflow")?;
                    acct.unbond_unlock_height = acct.unbond_unlock_height.max(unlock);
                    acct.unbond_unlock_unix_ms = acct.unbond_unlock_unix_ms.max(unlock_ms);
                }
                SystemPrimitivePayload::InitiateUnbond { amount_uqtn } => {
                    let acct = staged_accounts.get_mut(&tx.sender).unwrap();
                    acct.locked_bond_uqtn -= amount_uqtn;
                    acct.unbonding_uqtn = acct
                        .unbonding_uqtn
                        .checked_add(amount_uqtn)
                        .ok_or("unbonding overflow")?;
                    let (cooldown, cooldown_ms) = if acct.is_l2_signer {
                        (L2_SIGNER_UNBOND_COOLDOWN_BLOCKS, L2_SIGNER_UNBOND_COOLDOWN_MS)
                    } else {
                        (UNBOND_COOLDOWN_BLOCKS, UNBOND_COOLDOWN_MS)
                    };
                    let unlock = new_height
                        .checked_add(cooldown)
                        .ok_or("cooldown overflow")?;
                    let unlock_ms = timestamp_unix_ms
                        .checked_add(cooldown_ms)
                        .ok_or("cooldown ms overflow")?;
                    acct.unbond_unlock_height = acct.unbond_unlock_height.max(unlock);
                    acct.unbond_unlock_unix_ms = acct.unbond_unlock_unix_ms.max(unlock_ms);
                }
                SystemPrimitivePayload::ClaimStakingRewards => {
                    tx_dirty.staking_rewards.insert(tx.sender);
                    tx_dirty.accounts.insert(self.validator_pool_account);
                    tx_dirty.accounts.insert(self.signer_pool_account);
                    let mut bal = staged_rewards.pending.remove(&tx.sender).unwrap_or_default();
                    if let Some(h) = staged_rewards.g0.as_mut() {
                        bal = h.claim(staged_accounts.get_mut(&tx.sender).unwrap(), bal)?;
                    }
                    let total = bal.total().ok_or("reward total overflow")?;
                    for (pool, amt) in [
                        (self.validator_pool_account, bal.validator_uqtn),
                        (self.signer_pool_account, bal.signer_uqtn),
                    ] {
                        let p = staged_accounts.get_mut(&pool).ok_or("reward pool missing")?;
                        p.liquid_uqtn = p
                            .liquid_uqtn
                            .checked_sub(amt)
                            .ok_or("REWARD_POOL_INSOLVENT: pool balance below pending rewards")?;
                    }
                    let acct = staged_accounts.get_mut(&tx.sender).unwrap();
                    acct.liquid_uqtn = acct
                        .liquid_uqtn
                        .checked_add(total)
                        .ok_or("liquid overflow")?;
                }
                SystemPrimitivePayload::ClaimUnbonded => {
                    let acct = staged_accounts.get_mut(&tx.sender).unwrap();
                    let amt = acct.unbonding_uqtn.checked_sub(unbond_reserve)
                        .ok_or("invalid handover reserve")?;
                    acct.unbonding_uqtn = unbond_reserve;
                    if unbond_reserve == 0 {
                        acct.unbond_unlock_height = 0;
                        acct.unbond_unlock_unix_ms = 0;
                    }
                    acct.liquid_uqtn = acct
                        .liquid_uqtn
                        .checked_add(amt)
                        .ok_or("liquid overflow")?;
                }
                SystemPrimitivePayload::CallAppVaultDerive {
                    identity_suffix,
                    ciphertext,
                    tpk,
                } => {
                    let call_id = allocate_call_id(&mut staged_next_call_id)?;
                    tx_dirty.syscalls.insert(call_id);
                    let enforced_scope = compute_kernel_vetkd_scope("dmsg-vault");
                    let bound_id = format!("{}:{}", tx.sender, identity_suffix);
                    newly_queued_syscalls.push(QueuedThresholdSyscall::VetKdDerive {
                        app_guard_deps: Vec::new(),
                        call_id,
                        enqueued_height: new_height,
                        caller_account: tx.sender,
                        enforced_scope,
                        identity: bound_id,
                        ciphertext: Some(ciphertext),
                        tpk,
                        paid_gas: gas_cost,
                        execution: None,
                    });
                }
                SystemPrimitivePayload::CallTimelockDerive {
                    unlock_height,
                    ciphertext,
                    tpk,
                } => {
                    let call_id = allocate_call_id(&mut staged_next_call_id)?;
                    tx_dirty.syscalls.insert(call_id);
                    let enforced_scope = compute_kernel_vetkd_scope("timelock-seal");
                    let bound_id = format!("unlock_height:{}", unlock_height);
                    newly_queued_syscalls.push(QueuedThresholdSyscall::VetKdDerive {
                        app_guard_deps: Vec::new(),
                        call_id,
                        enqueued_height: new_height,
                        caller_account: tx.sender,
                        enforced_scope,
                        identity: bound_id,
                        ciphertext: Some(ciphertext),
                        tpk,
                        paid_gas: gas_cost,
                        execution: None,
                    });
                }
                SystemPrimitivePayload::DeriveVetKdIdentityKey {
                    app_read_deps,
                    scope,
                    sub_identity,
                    tpk,
                    ..
                } => {
                    let call_id = allocate_call_id(&mut staged_next_call_id)?;
                    tx_dirty.syscalls.insert(call_id);
                    let enforced_scope = scope.canonical_scope_for_chain(&self.chain_id);
                    let normalized_identity =
                        crate::pq_vetkd::normalize_vetkd_sub_identity(&scope, &sub_identity)
                            .to_string();
                    newly_queued_syscalls.push(QueuedThresholdSyscall::VetKdDerive {
                        app_guard_deps: app_read_deps,
                        call_id,
                        enqueued_height: new_height,
                        caller_account: tx.sender,
                        enforced_scope,
                        identity: normalized_identity,
                        ciphertext: None,
                        tpk,
                        paid_gas: gas_cost,
                        execution: None,
                    });
                }
                SystemPrimitivePayload::RegisterMtcCert {
                    root_track,
                    identity_uri,
                    spki_sha256,
                    shortlived,
                    spki_der,
                    ..
                } => {
                    let mtc_track = match root_track {
                        RootTrack::PublicCqrpCompliant => MtcCaTrack::TrackAPublicWebPki,
                        RootTrack::SovereignNative => MtcCaTrack::TrackBSovereignAgent,
                    };
                    let validity_days: u64 = if shortlived {
                        7
                    } else if mtc_track == MtcCaTrack::TrackAPublicWebPki {
                        45
                    } else {
                        90
                    };
                    let validity_blocks = (validity_days * 86_400) / 2;
                    let nb_unix = (timestamp_unix_ms / 1_000).max(1);
                    let na_unix = nb_unix
                        .checked_add(validity_days * 86_400 - 1)
                        .ok_or("MTC certificate validity overflow")?;
                    let (common_name, dns_sans, uri_sans) = match mtc_track {
                        MtcCaTrack::TrackAPublicWebPki => {
                            let crate::identity::IdentityAuthority::Dns(host) =
                                crate::identity::classify_identity_uri(&identity_uri)?
                            else {
                                return Err(
                                    "MTC_TRACK_A_DNS_REQUIRED: Track A accepts only DNS identities"
                                        .into(),
                                );
                            };
                            (host.clone(), vec![host], Vec::new())
                        }
                        MtcCaTrack::TrackBSovereignAgent => {
                            (String::new(), Vec::new(), vec![identity_uri.clone()])
                        }
                    };
                    let (spki_alg_tlv, subject_key_id) = match spki_der {
                        Some(ref raw_spki) => {
                            let (alg_tlv, actual_sha256, ski) =
                                crate::mtc_plants::validate_and_extract_leaf_spki_der(raw_spki)?;
                            if actual_sha256 != *spki_sha256 {
                                return Err(
                                    "MTC_SPKI_SHA256_MISMATCH: SHA-256(spki_der) != spki_sha256"
                                        .into(),
                                );
                            }
                            (alg_tlv, Some(ski))
                        }
                        None => (DER_ALG_ID_ML_DSA_65.to_vec(), None),
                    };
                    let issuer_ca_id = mtc_track.ca_id(QTN_DEFAULT_PEN);
                    let tbs_entry = TbsCertLogEntryParams {
                        issuer_ca_id: issuer_ca_id.clone(),
                        track: mtc_track,
                        not_before_unix: nb_unix,
                        not_after_unix: na_unix,
                        common_name,
                        dns_sans,
                        ip_sans: Vec::new(),
                        uri_sans,
                        email_sans: Vec::new(),
                        spki_alg_tlv,
                        spki_sha256: *spki_sha256,
                        subject_key_id,
                        authority_key_id: None,
                        aia_ca_issuers_url: None,
                    }
                    .encode_entry()?;
                    let mtc_entry = MtcLogEntry::new_tbs_cert(tbs_entry);
                    let (_log_no, _idx, serial_u64) =
                        staged_smt.append_mtc_entry(mtc_track, mtc_entry, new_height)?;
                    let serial_be = serial_u64.to_be_bytes().to_vec();
                    let smt_key = cert_smt_key(
                        &crate::mtc_plants::mtc_issuer_ski_20(&issuer_ca_id),
                        &serial_be,
                    );
                    if staged_smt.records.contains_key(&smt_key)
                        || staged_cert_owners.contains_key(&serial_be)
                    {
                        return Err("SERIAL_ALREADY_REGISTERED".into());
                    }
                    // Re-binding an identity (owner rotation or DNS-proven transfer) supersedes
                    // its previous record so stale proofs stop verifying.
                    if let Some(old_key) = supersede_identity_record_key(
                        &mut staged_smt,
                        &staged_identities,
                        &identity_uri,
                        &block_time_utc,
                        new_height,
                    )? {
                        tx_dirty.certs.insert(old_key);
                        if let Some(old_rec) = staged_smt.records.get(&old_key) {
                            tx_dirty.ct_events.push(old_rec.clone());
                        }
                    }
                    bind_identity(
                        &mut staged_identities,
                        &identity_uri,
                        tx.sender,
                        smt_key,
                        new_height,
                    );
                    tx_dirty.identities.insert(identity_uri.clone());
                    let expires_at_height = new_height
                        .checked_add(validity_blocks)
                        .ok_or("certificate expiry height overflow")?;
                    let new_rec = CtCertRecord {
                        serial_bytes: ByteBuf::from(serial_be.clone()),
                        subject_dn: identity_uri,
                        spki_sha256,
                        logged_at_height: new_height,
                        updated_at_height: new_height,
                        expires_at_height,
                        status: CertLifecycleStatus::Active,
                        expires_at_unix_secs: na_unix,
                    };
                    staged_smt
                        .try_upsert_record(smt_key, new_rec.clone(), new_height)
                        .map_err(String::from)?;
                    staged_cert_owners.insert(serial_be, tx.sender);
                    tx_dirty.certs.insert(smt_key);
                    tx_dirty.ct_events.push(new_rec);
                }
                SystemPrimitivePayload::RevokeCert {
                    serial_be,
                    reason_code,
                    revocation_utc,
                } => {
                    let _ = revocation_utc; // informational only (validated above)
                    let smt_key = crate::mtc_plants::leaf_or_mtc_cert_smt_key(
                        &self.ica_ski,
                        QTN_DEFAULT_PEN,
                        &serial_be,
                    );
                    staged_smt
                        .revoke_certificate_at(&smt_key, reason_code, &block_time_utc, new_height)
                        .map_err(|e| e.to_string())?;
                    tx_dirty.certs.insert(smt_key);
                    if let Some(rec) = staged_smt.records.get(&smt_key) {
                        tx_dirty.ct_events.push(rec.clone());
                    }
                }
                SystemPrimitivePayload::RequestThresholdX509Cert {
                    org_claim_ref,
                    validity_days_override,
                    profile,
                    uri_sans,
                    email_sans,
                    common_name,
                    dns_sans,
                    subject_pk,
                    shortlived,
                    dacme_attestations,
                } => {
                    let validity_days = crate::qvsp::certificate_days(
                        shortlived, validity_days_override, org_claim_ref.as_ref(), profile,
                    )?;
                    let issued = timestamp_unix_ms / 1000;
                    let (validity_blocks, expires_at_unix_secs) = if let Some(org) = &verified_org {
                        let (_, end, _, _) = crate::time_util::leaf_validity_window_clamped(
                            issued, validity_days as i64, Some(org.claim_expires_at_unix_ms / 1000),
                        )?;
                        ((end - issued + 1).div_ceil(2), end)
                    } else {
                        let blocks = if shortlived {
                            CHROME_CQRP_SHORTLIVED_BLOCKS
                        } else {
                            DEFAULT_LEAF_VALIDITY_BLOCKS
                        };
                        (blocks, issued.saturating_add(validity_days * 86_400 - 1))
                    };
                    let call_id = allocate_call_id(&mut staged_next_call_id)?;
                    tx_dirty.syscalls.insert(call_id);
                    let issuer = qtn_zk::threshold::hash(
                        "IssuerKey",
                        &serde_bytes::Bytes::new(&self.ica_transcript.pk_bytes),
                    )?;
                    let serial_be = crate::orders::derive_x509_serial(
                        &self.chain_id,
                        &issuer,
                        &block_entropy,
                        call_id,
                    )?;
                    let spki_sha256: Hash256 =
                        <Sha256 as sha2::Digest>::digest(encode_spki_ml_dsa_65(&subject_pk)).into();
                    let smt_key = cert_smt_key(&self.ica_ski, &serial_be);
                    if staged_smt.records.contains_key(&smt_key)
                        || staged_cert_owners.contains_key(&serial_be)
                    {
                        return Err("SERIAL_ALREADY_REGISTERED".into());
                    }
                    let mut norm_sans = dns_sans;
                    let mut uri_sans = uri_sans;
                    let mut email_sans = email_sans;
                    crate::orders::canonical_sans(&mut norm_sans, &mut email_sans, &mut uri_sans)?;
                    let subj_dn = crate::orders::leaf_subject(
                        crate::orders::subject_common_name(&common_name, &norm_sans, &uri_sans)?,
                        verified_org.as_ref(),
                    );
                    let expires_at_height = new_height
                        .checked_add(validity_blocks)
                        .ok_or("certificate expiry height overflow")?;
                    let new_rec = CtCertRecord {
                        serial_bytes: ByteBuf::from(serial_be.clone()),
                        subject_dn: subj_dn.display_dn(),
                        spki_sha256: ByteArray::new(spki_sha256),
                        logged_at_height: new_height,
                        updated_at_height: new_height,
                        expires_at_height,
                        status: CertLifecycleStatus::PendingIssuance { call_id },
                        expires_at_unix_secs,
                    };
                    staged_smt
                        .try_upsert_record(smt_key, new_rec.clone(), new_height)
                        .map_err(String::from)?;
                    staged_cert_owners.insert(serial_be.clone(), tx.sender);
                    tx_dirty.certs.insert(smt_key);
                    tx_dirty.ct_events.push(new_rec.clone());
                    let mut spec = crate::orders::AuthorizedOrderSpec {
                        issuer_country: self.ica_dn.country.clone(),
                        issuer_org: self.ica_dn.organization.clone(),
                        issuer_cn: self.ica_dn.common_name.clone(),
                        issuer_ski: ByteArray::new(self.ica_ski),
                        entropy: ByteArray::new(block_entropy),
                        issued_secs: timestamp_unix_ms / 1000,
                        validity_days,
                        org_claim_ref: verified_org,
                        subject_pk,
                        common_name: subj_dn.common_name,
                        dns_sans: norm_sans,
                        previous_identities: uri_sans
                            .iter()
                            .map(|u| staged_identities.get(u).cloned())
                            .collect(),
                        profile,
                        uri_sans,
                        email_sans,
                        registration: new_rec,
                        tx_index: tx_index as u64,
                        cdp: DEFAULT_PUBLIC_CRL_URL.into(),
                        aia: DEFAULT_PUBLIC_ICA_URL.into(),
                        authorization_digest: ByteArray::new(
                            crate::pki_chain::compute_dacme_evidence_digest(&dacme_attestations)?,
                        ),
                        tbs_sha256: ByteArray::new([0; 32]),
                        caa_valid_through_secs,
                    };
                    let tbs_der = spec.render(&self.chain_id, &issuer, call_id, new_height)?;
                    spec.tbs_sha256 =
                        ByteArray::new(<Sha256 as sha2::Digest>::digest(&tbs_der).into());
                    specs.insert(call_id, (spec, x509_valid_through));
                    newly_queued_syscalls.push(QueuedThresholdSyscall::ThresholdX509Sign {
                        call_id,
                        enqueued_height: new_height,
                        caller_account: tx.sender,
                        signer_quorum: x509_signer_quorum,
                        serial_be: ByteBuf::from(serial_be),
                        tbs_der: ByteBuf::from(tbs_der),
                        paid_gas: gas_cost,
                        execution: None,
                    });
                }
                SystemPrimitivePayload::RegisterL2Signer {
                    auth_pk,
                    kem_ek,
                    endpoint_hint,
                } => {
                    tx_dirty.l2_signers.insert(tx.sender);
                    let (registered_height, key_lock_until_height) = staged_l2_signers
                        .get(&tx.sender)
                        .map(|r| (r.registered_height, r.key_lock_until_height))
                        .unwrap_or((new_height, 0));
                    staged_l2_signers.insert(
                        tx.sender,
                        L2SignerRegistration {
                            account: tx.sender,
                            auth_pk,
                            kem_ek,
                            endpoint_hint,
                            registered_height,
                            active: true,
                            key_lock_until_height,
                        },
                    );
                    if let Some(acct) = staged_accounts.get_mut(&tx.sender) {
                        if let Some(h)=&staged_rewards.g0 {
                            acct.settle_stake_before_role_change(h)?;
                        }
                        acct.is_l2_signer = true;
                    }
                }
                SystemPrimitivePayload::ProposeCommitteeRotation {
                    consent,
                    key_slot,
                    target_members,
                    new_threshold,
                } => {
                    tx_dirty.committee_epochs.insert(key_slot);
                    let state = staged_committee_epochs.get_mut(&key_slot).unwrap();
                    if let Some(g) = staged_qvsp.and_then(|q| q.g2_at(new_height)) {
                        crate::qvsp::transition_mandate(
                            g,
                            &mut staged_apps,
                            crate::qvsp::Position {
                                height: new_height,
                                ordinal: tx_index.try_into().map_err(|_| "ordinal overflow")?,
                                timestamp_ms: timestamp_unix_ms,
                            },
                            key_slot,
                            state.epoch,
                            &target_members,
                            new_threshold,
                            rotation_id.ok_or("rotation consent required")?,
                            false,
                        )?;
                    }
                    let target_epoch = state.epoch + 1;
                    let deadline_height = new_height
                        .checked_add(RESHARE_DEALING_WINDOW_BLOCKS)
                        .ok_or("reshare deadline overflow")?;
                    let seq = accounting.rotation_seq.entry(key_slot).or_default();
                    *seq = seq.checked_add(1).ok_or("rotation sequence overflow")?;
                    state.pending_reshare = Some(ReshareSession {
                        rotation_id,
                        transport_keys: consent
                            .as_ref()
                            .map(|c| c.transport.clone())
                            .unwrap_or_default(),
                        target_pair_versions: consent
                            .as_ref()
                            .map(|c| c.pair_versions.clone())
                            .unwrap_or_default(),
                        target_pairs: consent.map(|c| c.pairs).unwrap_or_default(),
                        target_epoch,
                        attempt: u32::try_from(*seq).map_err(|_| "rotation sequence exhausted")?,
                        target_threshold: new_threshold,
                        target_members,
                        phase: CommitteeEpochPhase::Dealing { deadline_height },
                        dealings: BTreeMap::new(),
                        qualified_dealers: Vec::new(),
                        complaints: Vec::new(),
                        new_share_commitments: BTreeMap::new(),
                        test_message_digest: ByteArray::new([0u8; 32]),
                    });
                }
                SystemPrimitivePayload::SubmitReshareDealing {
                    key_slot,
                    dealer_id,
                    subshare_commitments,
                    ciphertext_digests,
                    ..
                } => {
                    tx_dirty.committee_epochs.insert(key_slot);
                    let state = staged_committee_epochs.get_mut(&key_slot).unwrap();
                    let old_threshold = state.threshold;
                    let session = state.pending_reshare.as_mut().unwrap();
                    let deal_proof_digest = verified_deal_proof_digest
                        .expect("SubmitReshareDealing proof verified in pre-validation pass");
                    session.dealings.insert(
                        dealer_id,
                        ReshareDealingRecord {
                            dealer_id,
                            dealer_account: tx.sender,
                            subshare_commitments,
                            ciphertext_digests,
                            deal_proof_digest: ByteArray::new(deal_proof_digest),
                            submitted_height: new_height,
                        },
                    );
                    if session.dealings.len() >= old_threshold {
                        session.qualified_dealers = session.dealings.keys().copied().collect();
                        let deadline_height = new_height
                            .checked_add(RESHARE_COMPLAINT_WINDOW_BLOCKS)
                            .ok_or("complaint window overflow")?;
                        session.phase = CommitteeEpochPhase::ComplaintWindow { deadline_height };
                    }
                }
                SystemPrimitivePayload::FileReshareComplaint {
                    key_slot,
                    dealer_id,
                    receiver_id,
                    ..
                } => {
                    tx_dirty.committee_epochs.insert(key_slot);
                    let state = staged_committee_epochs.get_mut(&key_slot).unwrap();
                    let session = state.pending_reshare.as_mut().unwrap();
                    let response_deadline_height = new_height
                        .checked_add(RESHARE_COMPLAINT_RESPONSE_BLOCKS)
                        .ok_or("complaint response deadline overflow")?;
                    session.complaints.push(ReshareComplaintRecord {
                        dealer_id,
                        receiver_id,
                        complainant_account: tx.sender,
                        filed_height: new_height,
                        response_deadline_height,
                        resolved: false,
                    });
                }
                SystemPrimitivePayload::RespondReshareComplaint {
                    key_slot,
                    ..
                } => {
                    tx_dirty.committee_epochs.insert(key_slot);
                    let state = staged_committee_epochs.get_mut(&key_slot).unwrap();
                    // A valid later opening cannot establish earlier delivery.
                    // Retire the exposed polynomial in either case, without
                    // penalizing a receiver for a missing delivery.
                    if !verified_complaint_replay.ok_or("missing complaint verdict")? {
                        let culprit_acct = tx.sender;
                        Self::slash_account_on_staged(
                            staged_rewards.g0.as_deref_mut(),
                            &mut staged_stake,
                            stake_time,
                            true,
                            &mut staged_accounts,
                            &mut staged_l2_signers,
                            self.insurance_pool_account,
                            culprit_acct,
                            SLASH_BPS_COMPLAINT_FAULT,
                            &mut block_slashed_uqtn,
                            &mut block_slash_burned_uqtn,
                        )?;
                        tx_dirty.accounts.insert(culprit_acct);
                        tx_dirty.accounts.insert(self.insurance_pool_account);
                        if staged_l2_signers.contains_key(&culprit_acct) {
                            tx_dirty.l2_signers.insert(culprit_acct);
                        }
                    }
                    // Abort the compromised resharing attempt so fresh polynomials are used after
                    // ejecting the slashed party (preserving zero-leakage mobile-adversary secrecy).
                    if let Some(c) = accounting.ceremonies.get_mut(&key_slot) {
                        c.passed_rotation = None;
                    }
                    state.pending_reshare = None;
                }
                SystemPrimitivePayload::AdvanceResharePhase { key_slot, .. } => {
                    tx_dirty.committee_epochs.insert(key_slot);
                    let state = staged_committee_epochs.get_mut(&key_slot).unwrap();
                    let session = state.pending_reshare.as_mut().unwrap();
                    // A deadline proves neither delivery nor intent. Only a cleanly
                    // completed complaint window advances to accumulation.
                    if matches!(session.phase, CommitteeEpochPhase::ComplaintWindow { .. })
                        && session.complaints.iter().all(|c| c.resolved)
                    {
                        session.phase = CommitteeEpochPhase::Accumulating {
                            deadline_height: new_height
                                .checked_add(RESHARE_ACCUMULATE_WINDOW_BLOCKS)
                                .ok_or("accumulate window overflow")?,
                        };
                    } else {
                        if let Some(c) = accounting.ceremonies.get_mut(&key_slot) {
                            c.passed_rotation = None;
                        }
                        state.pending_reshare = None;
                    }
                }
                SystemPrimitivePayload::CommitResharedEpoch {
                    key_slot,
                    receiver_id,
                    new_share_commitment,
                    ..
                } => {
                    tx_dirty.committee_epochs.insert(key_slot);
                    let state = staged_committee_epochs.get_mut(&key_slot).unwrap();
                    let session = state.pending_reshare.as_mut().unwrap();
                    session
                        .new_share_commitments
                        .insert(receiver_id, new_share_commitment);
                    if session.new_share_commitments.len() == session.target_members.len() {
                        session.test_message_digest = ByteArray::new(
                            compute_reshare_selftest_digest(
                                &self.chain_id,
                                key_slot,
                                session.target_epoch,
                                session.attempt,
                                &block_entropy,
                                &staged_latest_strong_beacon,
                            ),
                        );
                        if let Some(rotation) = session.rotation_id {
                            session.test_message_digest = ByteArray::new(qtn_zk::threshold::hash(
                                "RotationSelfTest",
                                &(
                                    rotation,
                                    session.test_message_digest,
                                    &session.new_share_commitments,
                                    &session.target_pairs,
                                ),
                            )?);
                        }
                        let deadline_height = new_height
                            .checked_add(RESHARE_SELFTEST_WINDOW_BLOCKS)
                            .ok_or("selftest window overflow")?;
                        session.phase = CommitteeEpochPhase::SelfTest { deadline_height };
                    }
                }
                SystemPrimitivePayload::ActivateResharedEpoch { key_slot, .. } => {
                    tx_dirty.committee_epochs.insert(key_slot);
                    let state = staged_committee_epochs.get_mut(&key_slot).unwrap();
                    let archived = Record::committee(new_height, state, &staged_l2_signers)?;
                    tx_dirty.threshold_history.insert(archived.id);
                    staged_history.put(archived);
                    let session = state.pending_reshare.take().unwrap();
                    if let Some(g) = staged_qvsp.and_then(|q| q.g2_at(new_height)) {
                        crate::qvsp::transition_mandate(
                            g,
                            &mut staged_apps,
                            crate::qvsp::Position {
                                height: new_height,
                                ordinal: tx_index.try_into().map_err(|_| "ordinal overflow")?,
                                timestamp_ms: timestamp_unix_ms,
                            },
                            key_slot,
                            state.epoch,
                            &session.target_members,
                            session.target_threshold,
                            session.rotation_id.ok_or("missing mandate rotation")?,
                            true,
                        )?;
                    }
                    let next_members: BTreeSet<AccountId> =
                        session.target_members.values().copied().collect();
                    let lock_until = new_height.saturating_add(L2_SIGNER_UNBOND_COOLDOWN_BLOCKS);
                    for old_acct in state.members.values() {
                        if !next_members.contains(old_acct) {
                            if let Some(reg) = staged_l2_signers.get_mut(old_acct) {
                                reg.key_lock_until_height =
                                    reg.key_lock_until_height.max(lock_until);
                                tx_dirty.l2_signers.insert(*old_acct);
                            }
                        }
                    }
                    state.transport_keys = session.transport_keys;
                    state.pairwise_seed_commitments = session.target_pairs;
                    state.pair_versions = session.target_pair_versions;
                    if accounting.signed_genesis {
                        let test = accounting
                            .ceremonies
                            .get_mut(&key_slot)
                            .ok_or("missing rotation test")?;
                        test.active_epoch = session.target_epoch;
                        test.passed_rotation = None;
                    }
                    state.epoch = session.target_epoch;
                    state.threshold = session.target_threshold;
                    state.members = session.target_members;
                    state.share_commitments = session.new_share_commitments;
                }
                SystemPrimitivePayload::SubmitSigningFraudProof {
                    culprit_account, ..
                } => {
                    let fkey = verified_fraud_proof_key
                        .expect("SubmitSigningFraudProof key derived in pre-validation pass");
                    if staged_processed_fraud_proofs.insert(fkey) {
                        tx_dirty.new_fraud_slashes.insert(fkey);
                    }
                    let l2 = !is_l1_equivocation;
                    Self::slash_account_on_staged(
                        staged_rewards.g0.as_deref_mut(),
                        &mut staged_stake,
                        stake_time,
                        l2,
                        &mut staged_accounts,
                        &mut staged_l2_signers,
                        self.insurance_pool_account,
                        culprit_account,
                        SLASH_BPS_SIGNING_FRAUD,
                        &mut block_slashed_uqtn,
                        &mut block_slash_burned_uqtn,
                    )?;
                    tx_dirty.accounts.insert(culprit_account);
                    tx_dirty.accounts.insert(self.insurance_pool_account);
                    if staged_l2_signers.contains_key(&culprit_account) {
                        tx_dirty.l2_signers.insert(culprit_account);
                    }
                }
                SystemPrimitivePayload::OpenSigningDispute {
                    key_slot,
                    bundle_id,
                    slot_idx,
                    ..
                } => {
                    tx_dirty.committee_epochs.insert(key_slot);
                    let state = staged_committee_epochs.get_mut(&key_slot).unwrap();
                    let session = verified_open_dispute
                        .take()
                        .expect("verified signing dispute session");
                    state
                        .active_signing_disputes
                        .insert((bundle_id, slot_idx), session);
                }
                SystemPrimitivePayload::RespondSigningDispute {
                    key_slot,
                    bundle_id,
                    slot_idx,
                    node_id,
                    pairwise_opening,
                    ..
                } => {
                    tx_dirty.committee_epochs.insert(key_slot);
                    let state = staged_committee_epochs.get_mut(&key_slot).unwrap();
                    let dispute = state
                        .active_signing_disputes
                        .get_mut(&(bundle_id, slot_idx))
                        .unwrap();
                    dispute.exonerated.insert(node_id);
                    dispute.submitted_openings.insert(node_id, pairwise_opening);
                }
                SystemPrimitivePayload::FinalizeSigningDispute {
                    key_slot,
                    bundle_id,
                    slot_idx,
                } => {
                    tx_dirty.committee_epochs.insert(key_slot);
                    let state = staged_committee_epochs.get_mut(&key_slot).unwrap();
                    // No authenticated contradiction can be inferred from silence.
                    state.active_signing_disputes.remove(&(bundle_id, slot_idx));
                }
                SystemPrimitivePayload::SubmitBeaconSeed {
                    beacon_round,
                    ciphertext,
                } => {
                    let key = (beacon_round, tx.sender);
                    staged_beacon_buffer.insert(
                        key,
                        BeaconSeedCommitmentRecord::new(beacon_round, tx.sender, new_height, ciphertext),
                    );
                    tx_dirty.beacon_buffer.insert(key);
                }
                SystemPrimitivePayload::AnchorTimestampDigest { digest } => {
                    let tsa_key = tsa_digest_state_key(&*digest);
                    staged_beacon_entries.insert(
                        tsa_key,
                        BeaconNamespaceEntry::TimestampAnchor {
                            timestamp_anchor: TimestampAnchorRecord {
                                digest,
                                anchored_height: new_height,
                                timestamp_unix_ms,
                                source: Some(crate::state_delta::TimestampSource::Tx {
                                    ordinal: u32::try_from(applied_txs.len()).map_err(|_| "TSA_TX_ORDINAL_OVERFLOW")?,
                                }),
                                submitter: tx.sender,
                                fast_beacon: ByteArray::new(next_fast_beacon),
                                latest_strong_beacon: ByteArray::new(staged_latest_strong_beacon),
                            },
                        },
                    );
                    tx_dirty.beacon_entries.insert(tsa_key);
                }
                SystemPrimitivePayload::ReplenishVetKdPerturbationPool {
                    epoch,
                    new_capacity,
                    new_share_commitments,
                    ..
                } => {
                    tx_dirty.committee_epochs.insert(ThresholdKeySlot::VetKd);
                    let state = staged_committee_epochs
                        .get_mut(&ThresholdKeySlot::VetKd)
                        .unwrap();
                    state.share_commitments = new_share_commitments;
                    accounting.vetkd_epoch_capacity.insert(epoch, new_capacity);
                }
                SystemPrimitivePayload::ChallengeDeliveredVetKd { delivery_anchor } => {
                    let mut rec = staged_history.get(&delivery_anchor).unwrap().clone();
                    if let EvidenceRecord::VetKdDelivery {
                        response_deadline_height,
                        ..
                    } = &mut rec.body
                    {
                        *response_deadline_height = new_height.saturating_add(
                            crate::threshold_history::VETKD_DISPUTE_RESPONSE_WINDOW_BLOCKS,
                        );
                    }
                    tx_dirty.threshold_history.insert(rec.id);
                    staged_history.put(rec);
                }
                SystemPrimitivePayload::SubmitVetKdDisputeProof {
                    delivery_anchor,
                    contribution,
                    ..
                } => {
                    let mut rec = staged_history.get(&delivery_anchor).unwrap().clone();
                    let (derivation_anchor_id, call_id, requester_acct, refund_acct, paid_gas_amt, enqueued_h) =
                        match &rec.body {
                            EvidenceRecord::VetKdDelivery {
                                derivation_anchor,
                                call_id,
                                requester,
                                debited_account,
                                paid_gas,
                                enqueued_height,
                                ..
                            } => (
                                *derivation_anchor,
                                *call_id,
                                *requester,
                                debited_account.unwrap_or(*requester),
                                *paid_gas,
                                *enqueued_height,
                            ),
                            _ => unreachable!(),
                        };
                    if let Some(v) = verified_vetkd_challenge_verdict.take() {
                        let event =
                            Record::new(new_height, EvidenceRecord::Slash { event: v.id })?;
                        Self::slash_account_on_staged(
                            staged_rewards.g0.as_deref_mut(),
                            &mut staged_stake,
                            stake_time,
                            true,
                            &mut staged_accounts,
                            &mut staged_l2_signers,
                            self.insurance_pool_account,
                            v.culprit,
                            v.bps,
                            &mut block_slashed_uqtn,
                            &mut block_slash_burned_uqtn,
                        )?;
                        tx_dirty
                            .accounts
                            .extend([v.culprit, self.insurance_pool_account]);
                        tx_dirty.l2_signers.insert(v.culprit);
                        tx_dirty.threshold_history.insert(event.id);
                        staged_history.put(event);
                        if paid_gas_amt > 0 {
                            Self::credit_vetkd_challenge_refund_received_gas(
                                self.genesis_unix_ms,
                                new_height,
                                call_id,
                                requester_acct,
                                "VETKD_CHALLENGE_SLASHED",
                                &mut staged_accounts,
                                &mut staged_gas_rate,
                                &mut staged_total_gas_supply,
                                &mut block_gas_refunded,
                                &mut delivered_receipts,
                                &mut tx_dirty.accounts,
                                refund_acct,
                                paid_gas_amt,
                                enqueued_h,
                            )?;
                        }
                        if let EvidenceRecord::VetKdDelivery { resolved, .. } = &mut rec.body {
                            *resolved = true;
                        }
                    } else {
                        let total_signers = staged_history
                            .get(&derivation_anchor_id)
                            .and_then(|r| match &r.body {
                                EvidenceRecord::Derivation { derivation, .. } => {
                                    Some(derivation.signers.len())
                                }
                                _ => None,
                            })
                            .unwrap_or(0);
                        if let EvidenceRecord::VetKdDelivery {
                            proven_signers,
                            resolved,
                            ..
                        } = &mut rec.body
                        {
                            proven_signers.push(contribution.node);
                            proven_signers.sort_unstable();
                            proven_signers.dedup();
                            if total_signers > 0 && proven_signers.len() >= total_signers {
                                *resolved = true;
                            }
                        }
                    }
                    tx_dirty.threshold_history.insert(rec.id);
                    staged_history.put(rec);
                }
                SystemPrimitivePayload::FinalizeVetKdChallenge {
                    delivery_anchor, ..
                } => {
                    let mut rec = staged_history.get(&delivery_anchor).unwrap().clone();
                    let (call_id, requester_acct, refund_acct, paid_gas_amt, enqueued_h) =
                        match &rec.body {
                            EvidenceRecord::VetKdDelivery {
                                call_id,
                                requester,
                                debited_account,
                                paid_gas,
                                enqueued_height,
                                ..
                            } => (
                                *call_id,
                                *requester,
                                debited_account.unwrap_or(*requester),
                                *paid_gas,
                                *enqueued_height,
                            ),
                            _ => unreachable!(),
                        };
                    // Protocol 21 silence rule (`FinalizeSigningDispute`): no authenticated
                    // contradiction can be inferred from silence, so signer bonds are never
                    // slashed on timeout; `paid_gas` is refunded as 0-hop `received_gas` iff
                    // `verified_vetkd_refund_due` proved the delivered aggregate invalid.
                    if verified_vetkd_refund_due && paid_gas_amt > 0 {
                        Self::credit_vetkd_challenge_refund_received_gas(
                            self.genesis_unix_ms,
                            new_height,
                            call_id,
                            requester_acct,
                            "VETKD_CHALLENGE_INVALID_DELIVERY",
                            &mut staged_accounts,
                            &mut staged_gas_rate,
                            &mut staged_total_gas_supply,
                            &mut block_gas_refunded,
                            &mut delivered_receipts,
                            &mut tx_dirty.accounts,
                            refund_acct,
                            paid_gas_amt,
                            enqueued_h,
                        )?;
                    }
                    if let EvidenceRecord::VetKdDelivery { resolved, .. } = &mut rec.body {
                        *resolved = true;
                    }
                    tx_dirty.threshold_history.insert(rec.id);
                    staged_history.put(rec);
                }
            }
            for id in &touched_accounts {
                let acct = staged_accounts
                    .get(id)
                    .ok_or("internal: touched account missing")?;
                check_credential_invariants(acct)?;
            }
            if is_filtering {
                let mut added_refund = 0u64;
                if let Some(last_call) = newly_queued_syscalls.get(prev_newly_queued_len..) {
                    for c in last_call {
                        if c.paid_gas() > 0 {
                            let r = c.refundable_gas()?;
                            added_refund = added_refund
                                .checked_add(r)
                                .ok_or("insufficient refund headroom")?;
                        }
                    }
                }
                let next_refund_total = filter_pending_refund_total
                    .checked_add(added_refund)
                    .ok_or("insufficient refund headroom")?;
                staged_total_gas_supply
                    .checked_add(next_refund_total)
                    .ok_or("gas supply overflow")?;
                if added_refund > 0 {
                    let cur_payer_bal = staged_accounts
                        .get(&payer)
                        .map(|a| a.total_gas())
                        .ok_or("missing refund payer")?;
                    let cur_reserved = filter_pending_refunds_by_payer
                        .get(&payer)
                        .copied()
                        .unwrap_or(0)
                        .checked_add(added_refund)
                        .ok_or("insufficient refund headroom")?;
                    cur_payer_bal
                        .checked_add(cur_reserved)
                        .ok_or("insufficient refund headroom")?;
                }
                for (reserved_payer, &reserved_amt) in &filter_pending_refunds_by_payer {
                    if reserved_amt > 0 {
                        let bal = staged_accounts
                            .get(reserved_payer)
                            .map(|a| a.total_gas())
                            .ok_or("missing refund payer")?;
                        let extra = if *reserved_payer == payer {
                            added_refund
                        } else {
                            0
                        };
                        bal.checked_add(reserved_amt)
                            .and_then(|v| v.checked_add(extra))
                            .ok_or("insufficient refund headroom")?;
                    }
                }
            }
            // Reservations and order IDs share the transaction savepoint.
            if let (Some(key), Some(hold)) = (registered_key, registered_hold) {
                let call = newly_queued_syscalls.last().ok_or("missing registered order")?;
                let master = staged_masters.get_mut(&key).ok_or("UNKNOWN_VETKD_MASTER")?;
                if let Err(err) = hold.hold(&mut master.budget) {
                    // Probe the actual release destinations, including this block's prior holds.
                    if is_filtering && master.budget.pending > 0 {
                        let mut released = master.budget.clone();
                        for e in self.pending_syscalls.iter().filter_map(QueuedThresholdSyscall::execution)
                            .filter(|e| e.registered_hold.is_some() && *e.context.key_id == key
                                && new_height <= e.context.expires_at_height)
                        {
                            e.registered_hold.unwrap().probe_release(&mut released, master.status, e.remaining()?, hold)?;
                        }
                        for &(k, prior) in keyed_orders.values() {
                            if k == key {
                                prior.probe_release(&mut released, master.status, crate::pq_vetkd::lifecycle::ATTEMPTS, hold)?;
                            }
                        }
                        if hold.hold(&mut released).is_ok() {
                            return Err("VETKD_MASTER_CAPACITY_BUSY".into());
                        }
                    }
                    return Err(err);
                }
                keyed_orders.insert(call.call_id(), (key, hold));
                tx_dirty.vetkd_masters.insert(key);
            } else if simplex && syscall_kind == Some(true) {
                if let Err(err) = accounting.hold_vetkd(new_height, false) {
                    if is_filtering && err == "NO_UNRESERVED_CAPACITY"
                        && accounting.legacy_capacity_busy(new_height, &self.pending_syscalls, stage1_new_vetkd_count)?
                    {
                        return Err("VETKD_MASTER_CAPACITY_BUSY".into());
                    }
                    return Err(err);
                }
            }
            Ok((tx_dirty, payer, gas_cost))
            })();

            match step_res {
                Ok((item_dirty, payer_id, paid_gas_cost)) => {
                    if is_filtering {
                        staged_accounts.commit_savepoint();
                        staged_delegations.commit_savepoint();
                        staged_smt.commit_savepoint();
                        staged_cert_owners.commit_savepoint();
                        staged_identities.commit_savepoint();
                        staged_beacon_buffer.commit_savepoint();
                        staged_beacon_entries.commit_savepoint();
                        staged_used_dacme.commit_savepoint();
                        staged_l2_signers.commit_savepoint();
                        staged_committee_epochs.commit_savepoint();
                        staged_processed_fraud_proofs.commit_savepoint();
                        staged_rewards.commit_savepoint();
                        staged_masters.commit_savepoint();
                        staged_stake.commit_savepoint();
                        staged_apps.commit_savepoint();
                        staged_reserve_votes.commit_savepoint();
                    }
                    block_dirty.extend(item_dirty);
                    if let Some(ids) = cred_mutated_accounts {
                        for id in ids.into_iter().flatten() {
                            mutated_cred_accounts.insert(id);
                        }
                    }
                    if let Some(is_vetkd) = syscall_kind {
                        if is_filtering && simplex {
                            filter_active_user_syscalls += 1;
                            if is_vetkd {
                                stage1_new_vetkd_count += u64::from(registered_key.is_none());
                                filter_active_vetkd_callers.insert(tx_sender);
                            }
                            if paid_gas_cost > 0 {
                                if let Some(last_call) = newly_queued_syscalls.last() {
                                    if let Ok(r) = last_call.refundable_gas() {
                                        if r > 0 {
                                            *filter_pending_refunds_by_payer
                                                .entry(payer_id)
                                                .or_insert(0) += r;
                                            filter_pending_refund_total += r;
                                        }
                                    }
                                }
                            }
                        }
                    }
                    background_count += usize::from(background);
                    reveal_count += usize::from(reveal);
                    accepted_ordinal += 1;
                    if let Some(accepted_user_tx) = tx_for_record {
                        applied_txs.push(accepted_user_tx);
                    } else if is_filtering {
                        let order_idx = input_idx - user_count;
                        self.pending_system_ops.push(SystemOp::EnqueueGatewayOrder {
                            order: candidate_orders_for_filter[order_idx].clone(),
                        });
                    }
                }
                Err(err) => {
                    if !is_filtering {
                        return Err(err);
                    }
                    staged_accounts.rollback_savepoint();
                    staged_delegations.rollback_savepoint();
                    staged_smt.rollback_savepoint();
                    staged_cert_owners.rollback_savepoint();
                    staged_identities.rollback_savepoint();
                    staged_beacon_buffer.rollback_savepoint();
                    staged_beacon_entries.rollback_savepoint();
                    staged_used_dacme.rollback_savepoint();
                    staged_l2_signers.rollback_savepoint();
                    staged_committee_epochs.rollback_savepoint();
                    staged_processed_fraud_proofs.rollback_savepoint();
                    staged_rewards.rollback_savepoint();
                    staged_masters.rollback_savepoint();
                    staged_stake.rollback_savepoint();
                    staged_apps.rollback_savepoint();
                    staged_reserve_votes.rollback_savepoint();
                    if let Some(h) = prev_history {
                        staged_history = h;
                    }
                    staged_next_call_id = prev_next_call_id;
                    if let Some(acc) = prev_accounting {
                        accounting = acc;
                    }
                    if let Some(gr) = prev_gas_rate {
                        staged_gas_rate = gr;
                    }
                    staged_total_gas_supply = prev_total_gas_supply;
                    staged_qvsp = prev_qvsp;
                    (next_dacme, next_beacon, next_window) = prev_policy;
                    (
                        block_gas_minted,
                        block_gas_consumed,
                        block_gas_mint_burned_uqtn,
                        block_gas_refunded,
                        block_slashed_uqtn,
                        block_slash_burned_uqtn,
                    ) = prev_block_gas;
                    newly_queued_syscalls.truncate(prev_newly_queued_len);
                    delivered_receipts.truncate(prev_delivered_len);
                    let _ = payers.split_off(&prev_next_call_id);
                    let _ = specs.split_off(&prev_next_call_id);
                    let _ = keyed_orders.split_off(&prev_next_call_id);
                    if let Some((round, existed_before)) = prev_beacon_round_present {
                        if !existed_before {
                            block_submitted_beacon_rounds.remove(&round);
                        }
                    }
                    if let Some(ref mut fc) = filter_ctx {
                        if is_user_tx {
                            fc.rejected_txs.push((
                                tx_digest_cached,
                                tx_sender,
                                tx_nonce,
                                expected_nonce_at_attempt,
                                err,
                            ));
                        } else {
                            fc.rejected_order_digests.push((tx_digest_cached, err));
                        }
                    }
                }
            }
        }
        let mut tx_dirty = block_dirty;

        // =========================================================================
        // STAGE 2. Simplex executes only proposal-supplied commands. The isolated
        // single-host simulator may use its own local threshold cluster.
        let mut outcomes = BTreeMap::new();
        let mut ready_syscalls = Vec::new();
        if simplex {
            use crate::threshold::*;
            let mut commands: BTreeMap<(u64, u8), crate::threshold::Command> = BTreeMap::new();
            let mut accepted_threshold_cmds: Vec<crate::threshold::Command> = Vec::new();
            if let Some(ref mut fc) = filter_ctx {
                for cmd in std::mem::take(&mut fc.candidate_threshold_cmds) {
                    let key = cmd.pool_key();
                    if (cmd.call_id == 0)
                        != matches!(cmd.action, Action::AuthorizeCommitteeSelfTest { .. })
                    {
                        fc.stale_threshold_keys.push(key);
                        continue;
                    }
                    match commands.get(&key) {
                        Some(existing) if existing.priority() >= cmd.priority() => {}
                        _ => {
                            commands.insert(key, cmd);
                        }
                    }
                }
            } else {
                for op in &self.pending_system_ops {
                    if let SystemOp::Threshold { command } = op {
                        if commands
                            .insert(command.pool_key(), command.clone())
                            .is_some()
                        {
                            return Err("duplicate threshold command".into());
                        }
                    }
                }
            }
            let mut pending = self.pending_syscalls.clone();
            pending.sort_by_key(QueuedThresholdSyscall::call_id);
            let mut projected_master_committees: BTreeMap<
                (Hash256, Option<u64>),
                Option<CommitteeEpochState>,
            > = BTreeMap::new();
            for mut call in pending {
                if call
                    .execution()
                    .is_some_and(|e| new_height > e.context.expires_at_height)
                {
                    continue;
                }
                let id = call.call_id();
                let mut e = call.execution().ok_or("missing execution")?.clone();
                let initial_attempt = e.next_attempt;
                let registered_key = e.registered_hold.map(|_| *e.context.key_id);
                let record = registered_key
                    .map(|key| staged_masters.get(&key).ok_or("UNKNOWN_VETKD_MASTER"))
                    .transpose()?;
                let order_mpk = record.map_or(&self.vetkd_mpk, |rec| &rec.mpk);
                let mut projected = record.map(|rec| rec.order_accounting(&accounting));
                let accounting = projected.as_mut().unwrap_or(&mut accounting);
                call.validate_pending(&self.chain_id, accounting, &self.ica_transcript.pk_bytes)?;
                let mut cmd_obj = commands.remove(&(id, 0));
                let until = e.context.expires_at_height;
                let slot = e.context.key_slot;
                let current = staged_committee_epochs.get(&slot);
                let current = if let Some(rec) = record {
                    let gen_cutoff = rec.anchor_generation_cutoff_for_call(&call);
                    let cache_key = (*rec.master_key_id, gen_cutoff);
                    if !projected_master_committees.contains_key(&cache_key) {
                        let built = current.and_then(|st| {
                            rec.order_committee_for_generation(st, gen_cutoff).ok()
                        });
                        projected_master_committees.insert(cache_key, built);
                    }
                    projected_master_committees
                        .get(&cache_key)
                        .and_then(Option::as_ref)
                } else {
                    current
                };
                let candidate = e.self_test.as_ref().and_then(|test| {
                    current.and_then(|state| {
                        let proposed =
                            crate::threshold::candidate(state, test.rotation, new_height).ok()?;
                        let regs = stake_checked_members(
                            proposed.members.values(),
                            &staged_l2_signers,
                            &staged_accounts,
                        );
                        test.resolve(&self.chain_id, &accounting, state, &regs, new_height)
                            .ok()
                    })
                });
                let committee = if e.self_test.is_some() {
                    candidate.as_ref()
                } else {
                    current
                };
                let mut crl_tbs = None;
                let invalid = new_height > e.valid_through
                    || e.spec.as_ref().is_some_and(|s| {
                        timestamp_unix_ms / 1000 > s.caa_valid_through_secs
                            || !s.identities_valid(call.caller_account(), &staged_identities)
                            || s.recheck_org(
                                call.caller_account(),
                                new_height,
                                timestamp_unix_ms,
                                |key| {
                                    staged_apps
                                        .get(key)
                                        .cloned()
                                        .ok_or_else(|| "missing organization evidence".into())
                                },
                            )
                            .is_err()
                    })
                    || if e.self_test.is_some() {
                        committee.is_none()
                            || (slot == ThresholdKeySlot::VetKd && accounting.master.retired)
                    } else if let Some(crl) = &e.crl {
                        crl_tbs = staged_smt.frozen_crl_tbs(crl, e.context.enqueued_height)?;
                        crl_tbs.is_none()
                            || committee.is_none_or(|c| {
                                qtn_zk::threshold::hash("IssuerKey", &c.public_key_bytes).ok()
                                    != Some(*e.context.key_id)
                            })
                            || timestamp_unix_ms / 1000
                                >= crl
                                    .this_update
                                    .saturating_add(crate::orders::CRL_LIFETIME / 2)
                    } else {
                        match &call {
                            QueuedThresholdSyscall::ThresholdX509Sign { serial_be, .. } => {
                                let key = cert_smt_key(&self.ica_ski, serial_be);
                                staged_smt.records.get(&key).is_none_or(|r| {
                                    r.status
                                        != (CertLifecycleStatus::PendingIssuance { call_id: id })
                                })
                            }
                            QueuedThresholdSyscall::VetKdDerive { .. } => {
                                // Only genuine master retirement (or missing master) invalidates an
                                // in-flight order; during the 1-block epoch gap between
                                // `ActivateResharedEpoch` and `CompleteVetKdBatchHandover`,
                                // `committee` is temporarily `None` so any open attempt closes
                                // below while preserving the order and its reserved hold.
                                accounting.master.retired
                                    || registered_key.is_some_and(|_| record.is_none())
                            }
                        }
                    };
                if let Some(ref mut fc) = filter_ctx {
                    if (new_height > until || invalid) && cmd_obj.is_some() {
                        if let Some(dropped) = cmd_obj.take() {
                            fc.stale_threshold_keys.push(dropped.pool_key());
                        }
                    }
                }
                let mut result = None;
                if new_height > until {
                    result = Some(Err("ORDER_EXPIRED".to_string()));
                } else if invalid {
                    result = Some(Err("ORDER_AUTHORIZATION_LOST".to_string()));
                } else {
                    if e.current().is_some_and(|a| {
                        committee.is_none_or(|s| s.epoch != a.exec_epoch)
                            || new_height > e.attempt_deadline
                    }) {
                        if cmd_obj.is_some() {
                            if let Some(ref mut fc) = filter_ctx {
                                if let Some(dropped) = cmd_obj.take() {
                                    fc.stale_threshold_keys.push(dropped.pool_key());
                                }
                            } else {
                                return Err("stale attempt must close before reassignment".into());
                            }
                        }
                        e.close()?;
                    }
                    if let Some(full_cmd) = cmd_obj.as_ref() {
                        let action = &full_cmd.action;
                        let is_filtering_cmd = filter_ctx.is_some();
                        let saved_cmd_state = is_filtering_cmd.then(|| {
                            staged_smt.begin_savepoint();
                            staged_identities.begin_savepoint();
                            (e.clone(), accounting.clone(), staged_history.clone())
                        });
                        let mut cmd_dirty = DirtyStateTracker::default();
                        let cmd_res: Result<Option<Result<ThresholdSyscallReceipt, String>>, String> = (|| {
                            let state = match committee {
                                Some(st) => st,
                                None if is_filtering_cmd && registered_key.is_some() => {
                                    return Err("DEFER:VETKD_MASTER_COMMITTEE_NOT_READY".into());
                                }
                                None => return Err("committee not active".into()),
                            };
                            let eligible = stake_checked_members(
                                state.members.values(),
                                &staged_l2_signers,
                                &staged_accounts,
                            );
                            let roster = Roster {
                                state,
                                registrations: &eligible,
                            };
                            if eligible.values().filter(|r| r.active).count() < state.threshold {
                                return Err("insufficient eligible signers".into());
                            }
                            // A new release requires the live overlay. Receipt settlement
                            // attests to a previously authorized, durably bound output.
                            if matches!(
                                action,
                                crate::threshold::Action::AuthorizeVetKdAttempt { .. }
                            ) {
                                if staged_qvsp.is_some_and(|q| q.derivations_paused(new_height)) {
                                    return Err("G2_DERIVATIONS_PAUSED".into());
                                }
                                if let Some(app) = call.app_derivation(&self.chain_id)? {
                                    app.check_route(
                                        staged_qvsp,
                                        new_height,
                                        record,
                                        accounting.vetkd_active(),
                                    )?;
                                    app.check_overlay(
                                        staged_qvsp,
                                        record.is_some(),
                                        new_height,
                                        timestamp_unix_ms,
                                        &staged_apps,
                                        &staged_identities,
                                        &staged_smt.records,
                                    )?;
                                }
                            }
                            let mut cmd_result = None;
                            if let Some(rec) = e.advance_with_mode(
                                new_height,
                                &call,
                                &roster,
                                accounting,
                                action,
                                crl_tbs.as_deref(),
                                witness_free_replay,
                            )? {
                                if is_filtering_cmd
                                    && registered_key.is_none()
                                    && stage1_new_vetkd_count > 0
                                    && (accounting.master.retired
                                        || accounting
                                            .master
                                            .used
                                            .saturating_add(stage1_new_vetkd_count)
                                            > accounting.master.limit)
                                {
                                    return Err("DEFER:MASTER_HEADROOM_RESERVED".into());
                                }
                                if let Some(spec) = &e.spec {
                                    let key =
                                        cert_smt_key(&self.ica_ski, &spec.registration.serial_bytes);
                                    for uri in &spec.uri_sans {
                                        if let Some(old) = supersede_identity_record_key(
                                            &mut staged_smt,
                                            &staged_identities,
                                            uri,
                                            &block_time_utc,
                                            new_height,
                                        )? {
                                            cmd_dirty.certs.insert(old);
                                            cmd_dirty.ct_events.push(staged_smt.records[&old].clone());
                                        }
                                        bind_identity(
                                            &mut staged_identities,
                                            uri,
                                            call.caller_account(),
                                            key,
                                            new_height,
                                        );
                                        cmd_dirty.identities.insert(uri.clone());
                                    }
                                }
                                if let (
                                    Action::DeliverVetKdReceipt { derivation: x },
                                    Some(d),
                                    None,
                                ) = (action, e.derivation.as_ref(), &e.self_test)
                                {
                                    let members = Record::committee(
                                        new_height,
                                        roster.state,
                                        &staged_l2_signers,
                                    )?;
                                    let input =
                                        crate::pq_vetkd::protocol::ShareInput::from_call(&call, d)?;
                                    let input_digest = input.digest()?;
                                    let deriv_rec = Record::new(
                                        new_height,
                                        EvidenceRecord::Derivation {
                                            derivation: d.clone(),
                                            input_digest,
                                            roster: members.id,
                                        },
                                    )?;
                                    let is_public_tpk = e.beacon_round.is_some()
                                        || parse_chain_timelock_utc_scope(&self.chain_id, &input.scope)
                                            .is_some_and(|_| {
                                                (input.identity.is_empty()
                                                    || input.identity
                                                        == crate::pq_vetkd::DEFAULT_PUBLIC_TIMELOCK_IDENTITY)
                                                    && input.tpk
                                                        == crate::pq_vetkd::derive_public_transport_keypair(
                                                            &self.chain_id,
                                                            &input.scope,
                                                            &input.identity,
                                                        )
                                                        .0
                                            });
                                    let aggregate_digest = crate::threshold::Id::new(
                                        qtn_zk::threshold::hash("VetKdAggregate", &x.aggregate)?,
                                    );
                                    let delivery_rec = Record::new(
                                        new_height,
                                        EvidenceRecord::VetKdDelivery {
                                            derivation_anchor: deriv_rec.id,
                                            call_id: id,
                                            contributions_root: x.contributions_root,
                                            requester: call.caller_account(),
                                            paid_gas: call.paid_gas(),
                                            delivered_height: new_height,
                                            challenge_until_height: new_height.saturating_add(
                                                crate::threshold_history::VETKD_DISPUTE_CHALLENGE_WINDOW_BLOCKS,
                                            ),
                                            response_deadline_height: 0,
                                            proven_signers: Vec::new(),
                                            resolved: false,
                                            debited_account: Some(e.debited_account),
                                            output_digests: x.output_digests.clone(),
                                            aggregate_digest,
                                            public_tpk_verified: is_public_tpk,
                                            enqueued_height: call.enqueued_height(),
                                        },
                                    )?;
                                    for entry in [members, deriv_rec, delivery_rec] {
                                        cmd_dirty.threshold_history.insert(entry.id);
                                        staged_history.put(entry);
                                    }
                                }
                                let rec = if let Some(t) = &e.self_test {
                                    let master = if slot == ThresholdKeySlot::VetKd {
                                        self.vetkd_mpk.for_epoch(state)?
                                    } else {
                                        std::borrow::Cow::Borrowed(&self.vetkd_mpk)
                                    };
                                    call.finish_test(t, accounting, &master, new_height, action)?
                                } else {
                                    rec
                                };
                                if is_filtering_cmd {
                                    if let (
                                        QueuedThresholdSyscall::VetKdDerive {
                                            enforced_scope,
                                            identity,
                                            tpk,
                                            ..
                                        },
                                        ThresholdSyscallReceipt::VetKdDerived {
                                            aggregated_share, ..
                                        },
                                    ) = (&call, &rec)
                                    {
                                        let master = order_mpk.for_epoch(
                                            staged_committee_epochs
                                                .get(&ThresholdKeySlot::VetKd)
                                                .ok_or("missing vetKD epoch")?,
                                        )?;
                                        let b_round = e.beacon_round.or_else(|| {
                                            (identity
                                                == crate::pq_vetkd::DEFAULT_STRONG_BEACON_IDENTITY)
                                                .then(|| {
                                                    parse_chain_beacon_round_scope(
                                                        &self.chain_id,
                                                        enforced_scope,
                                                    )
                                                })
                                                .flatten()
                                        });
                                        if let Some(round) = b_round {
                                            if block_submitted_beacon_rounds.contains(&round) {
                                                return Err("DEFER:BEACON_SEED_IN_DELIVERY_BLOCK".into());
                                            }
                                            let (expected_tpk, pub_tsk) =
                                                crate::pq_vetkd::derive_public_transport_keypair(
                                                    &self.chain_id,
                                                    enforced_scope,
                                                    identity,
                                                );
                                            if *tpk != expected_tpk {
                                                return Err("STRONG_BEACON_TPK_MISMATCH".into());
                                            }
                                            crate::pq_vetkd::client_recover_and_verify_identity_key(
                                                &master,
                                                &pub_tsk,
                                                enforced_scope,
                                                identity,
                                                aggregated_share,
                                            )?;
                                        } else if parse_chain_timelock_utc_scope(
                                            &self.chain_id,
                                            enforced_scope,
                                        )
                                        .is_some()
                                            && (identity.is_empty()
                                                || identity
                                                    == crate::pq_vetkd::DEFAULT_PUBLIC_TIMELOCK_IDENTITY)
                                        {
                                            let (pub_tpk, pub_tsk) =
                                                crate::pq_vetkd::derive_public_transport_keypair(
                                                    &self.chain_id,
                                                    enforced_scope,
                                                    identity,
                                                );
                                            if *tpk == pub_tpk {
                                                let sk_tl = crate::pq_vetkd::client_recover_and_verify_identity_key(
                                                    &master,
                                                    &pub_tsk,
                                                    enforced_scope,
                                                    identity,
                                                    aggregated_share,
                                                )?;
                                                sk_tl.to_compact_cbor_bytes()?;
                                            }
                                        }
                                    }
                                }
                                cmd_result = Some(Ok(rec));
                            } else {
                                if is_filtering_cmd
                                    && registered_key.is_none()
                                    && stage1_new_vetkd_count > 0
                                    && (accounting.master.retired
                                        || accounting
                                            .master
                                            .used
                                            .saturating_add(stage1_new_vetkd_count)
                                            > accounting.master.limit)
                                {
                                    return Err("DEFER:MASTER_HEADROOM_RESERVED".into());
                                }
                                // Retain the finalized participant lock as the only valid
                                // anchor for signed MPC broadcast conflicts.
                                if e.current().is_some() {
                                    let members = Record::committee(
                                        new_height,
                                        roster.state,
                                        &staged_l2_signers,
                                    )?;
                                    let roster = members.id;
                                    let body = if let Some(s) = &e.signing {
                                        let QueuedThresholdSyscall::ThresholdX509Sign {
                                            tbs_der, ..
                                        } = &call
                                        else {
                                            return Err("wrong batch type".into());
                                        };
                                        let tbs = crl_tbs.as_deref().unwrap_or(tbs_der.as_slice());
                                        let pk: &[u8; PK_BYTES] = committee
                                            .ok_or("missing committee")?
                                            .public_key_bytes
                                            .as_slice()
                                            .try_into()
                                            .map_err(|_| "bad signing key")?;
                                        let mu = ByteArray::new(compute_mu(
                                            &compute_tr(pk),
                                            tbs,
                                            call.signing_context(),
                                        ));
                                        EvidenceRecord::Batch {
                                            signing: s.clone(),
                                            roster,
                                            mu,
                                        }
                                    } else {
                                        let derivation =
                                            e.derivation.clone().ok_or("missing decision")?;
                                        let input_digest =
                                            crate::pq_vetkd::protocol::ShareInput::from_call(
                                                &call,
                                                &derivation,
                                            )?
                                            .digest()?;
                                        EvidenceRecord::Derivation {
                                            derivation,
                                            input_digest,
                                            roster,
                                        }
                                    };
                                    for entry in [members, Record::new(new_height, body)?] {
                                        cmd_dirty.threshold_history.insert(entry.id);
                                        staged_history.put(entry);
                                    }
                                }
                            }
                            Ok(cmd_result)
                        })();
                        match cmd_res {
                            Ok(r_opt) => {
                                if is_filtering_cmd {
                                    staged_smt.commit_savepoint();
                                    staged_identities.commit_savepoint();
                                    accepted_threshold_cmds.push(cmd_obj.take().unwrap());
                                }
                                tx_dirty.extend(cmd_dirty);
                                result = r_opt;
                            }
                            Err(err) => {
                                if let Some((prev_e, prev_acc, prev_hist)) = saved_cmd_state {
                                    staged_smt.rollback_savepoint();
                                    staged_identities.rollback_savepoint();
                                    e = prev_e;
                                    *accounting = prev_acc;
                                    staged_history = prev_hist;
                                    let dropped = cmd_obj.take().unwrap();
                                    if let Some(ref mut fc) = filter_ctx {
                                        if err.starts_with("DEFER:") {
                                            fc.deferred_threshold_keys.push(dropped.pool_key());
                                        } else {
                                            fc.stale_threshold_keys.push(dropped.pool_key());
                                        }
                                    }
                                } else {
                                    return Err(err);
                                }
                            }
                        }
                    }
                    if e.current().is_some() && new_height >= e.attempt_deadline && result.is_none()
                    {
                        e.close()?;
                    }
                    if result.is_none() && new_height == until {
                        result = Some(Err("ORDER_EXPIRED".to_string()));
                    } else if result.is_none()
                        && slot == ThresholdKeySlot::VetKd
                        && e.derivation.is_none()
                        && accounting.master.used >= accounting.master.limit
                    {
                        result = Some(Err("MASTER_EXHAUSTED".to_string()));
                    }
                }
                if invalid && cmd_obj.is_some() || new_height > until && cmd_obj.is_some() {
                    return Err("command for stale or revoked order".into());
                }
                if let Some(key) = registered_key {
                    if e.next_attempt != initial_attempt || result.is_some() {
                        let master = staged_masters.get_mut(&key).ok_or("UNKNOWN_VETKD_MASTER")?;
                        if e.next_attempt != initial_attempt {
                            master.record_attempt(&e)?;
                        }
                        if result.is_some() {
                            master.settle_order(&e)?;
                        }
                        if result.as_ref().is_some_and(Result::is_err) {
                            if let Some(marker) = spent_scheduled_pulse(&call, &e) {
                                let key = marker.state_key();
                                staged_beacon_entries.insert(key, marker);
                                tx_dirty.beacon_entries.insert(key);
                            }
                        }
                        tx_dirty.vetkd_masters.insert(key);
                    }
                }
                if let Some(rec) = result {
                    if registered_key.is_none() {
                        accounting.settle_vetkd(&e)?;
                    }
                    tx_dirty.syscalls.insert(id);
                    outcomes.insert(id, rec);
                    *call.execution_mut() = Some(e);
                    ready_syscalls.push(call);
                } else {
                    if call.execution() != Some(&e) {
                        tx_dirty.syscalls.insert(id);
                    }
                    *call.execution_mut() = Some(e);
                    newly_queued_syscalls.push(call);
                }
            }
            for tag in 1..=3 {
                let Some(full_cmd) = commands.remove(&(0, tag)) else {
                    continue;
                };
                let is_filtering_cmd = filter_ctx.is_some();
                let prev_grant_state = is_filtering_cmd.then(|| {
                    (
                        staged_next_call_id,
                        accounting.clone(),
                        newly_queued_syscalls.len(),
                    )
                });
                let grant_res: Result<u64, String> = (|| {
                    let Action::AuthorizeCommitteeSelfTest { grant } = &full_cmd.action else {
                        return Err("invalid self-test command".into());
                    };
                    let slot = grant.target.slot;
                    if self.pending_syscalls.iter().any(|q| {
                        q.execution()
                            .filter(|e| new_height <= e.context.expires_at_height)
                            .and_then(|e| e.self_test.as_ref())
                            .is_some_and(|t| t.slot == slot)
                    }) {
                        return Err("test already pending".into());
                    }
                    let state = staged_committee_epochs
                        .get(&slot)
                        .ok_or("missing self-test slot")?;
                    if self.committee_epochs.get(&slot) != Some(state) {
                        return Err("test target must be finalized".into());
                    }
                    let target =
                        crate::threshold::candidate(state, grant.target.rotation, new_height)?;
                    if target.members.values().any(|a| {
                        staged_accounts
                            .get(a)
                            .is_none_or(|x| x.signer_bond() < MIN_L2_SIGNER_BOND_UQTN)
                    }) {
                        return Err("ineligible self-test committee".into());
                    }
                    let test_regs = member_registrations_raw(
                        state.members.values().chain(target.members.values()),
                        &staged_l2_signers,
                    );
                    grant.verify_with_mode(
                        &self.chain_id,
                        new_height,
                        &accounting,
                        state,
                        &test_regs,
                        &self.vetkd_mpk,
                        witness_free_replay,
                    )?;
                    let id = allocate_call_id(&mut staged_next_call_id)?;
                    newly_queued_syscalls.push(grant.enqueue(
                        &self.chain_id,
                        new_height,
                        id,
                        &mut accounting,
                    )?);
                    if is_filtering_cmd
                        && stage1_new_vetkd_count > 0
                        && (accounting.master.retired
                            || accounting
                                .master
                                .used
                                .saturating_add(stage1_new_vetkd_count)
                                > accounting.master.limit)
                    {
                        return Err("DEFER:MASTER_HEADROOM_RESERVED".into());
                    }
                    Ok(id)
                })();
                match grant_res {
                    Ok(id) => {
                        tx_dirty.syscalls.insert(id);
                        if is_filtering_cmd {
                            accepted_threshold_cmds.push(full_cmd);
                        }
                    }
                    Err(err) => {
                        if let Some((prev_id, prev_acc, prev_len)) = prev_grant_state {
                            staged_next_call_id = prev_id;
                            accounting = prev_acc;
                            newly_queued_syscalls.truncate(prev_len);
                            if let Some(ref mut fc) = filter_ctx {
                                if err.starts_with("DEFER:") {
                                    fc.deferred_threshold_keys.push(full_cmd.pool_key());
                                } else {
                                    fc.stale_threshold_keys.push(full_cmd.pool_key());
                                }
                            }
                        } else {
                            return Err(err);
                        }
                    }
                }
            }
            accounting.spent_bundles.retain(|(tag, _, epoch), _| {
                staged_committee_epochs
                    .values()
                    .any(|s| s.key_slot.tag_byte() == *tag && *epoch >= s.epoch)
            });
            if !commands.is_empty() {
                if let Some(ref mut fc) = filter_ctx {
                    for (k, _) in commands {
                        fc.stale_threshold_keys.push(k);
                    }
                } else {
                    return Err("unknown, terminal or unfinalized order".into());
                }
            }
            if filter_ctx.is_some() {
                for command in accepted_threshold_cmds {
                    self.pending_system_ops.push(SystemOp::Threshold { command });
                }
            }
            if newly_queued_syscalls
                .iter()
                .filter(|q| {
                    q.execution().is_none_or(|e| {
                        e.crl.is_none() && e.self_test.is_none() && e.beacon_round.is_none()
                    })
                })
                .count()
                > MAX_PENDING
            {
                return Err("threshold backlog full".into());
            }
            for call in &mut newly_queued_syscalls {
                if call.enqueued_height() != new_height || call.execution().is_some() {
                    continue;
                }
                let (spec, valid) = match specs.remove(&call.call_id()) {
                    Some((spec, valid)) => (Some(spec), valid),
                    None => (None, u64::MAX),
                };
                let fee = payers.remove(&call.call_id()).ok_or("missing order fee")?;
                let keyed = keyed_orders.remove(&call.call_id());
                let scoped = keyed.map(|(key, _)| {
                    staged_masters
                        .get(&key)
                        .unwrap()
                        .order_accounting(&accounting)
                });
                call.enqueue(
                    &self.chain_id,
                    scoped.as_ref().unwrap_or(&accounting),
                    &self.ica_transcript.pk_bytes,
                    spec,
                    valid,
                    fee,
                )?;
                call.execution_mut().as_mut().unwrap().registered_hold =
                    keyed.map(|(_, hold)| hold);
            }
            // A caller can keep only one derivation order in flight, including
            // paid-by-another-account requests and the gaps between attempts.
            let mut callers = BTreeSet::new();
            for call in &newly_queued_syscalls {
                if matches!(call, QueuedThresholdSyscall::VetKdDerive { .. })
                    && call
                        .execution()
                        .is_none_or(|e| e.self_test.is_none() && e.beacon_round.is_none())
                    && !callers.insert(call.caller_account())
                {
                    return Err("vetKD order already pending for caller".into());
                }
            }
        } else {
            if self
                .pending_syscalls
                .iter()
                .any(|c| c.execution().is_some())
            {
                return Err("Simplex orders cannot use direct signing".into());
            }
            ready_syscalls.clone_from(&self.pending_syscalls);
            tx_dirty
                .syscalls
                .extend(ready_syscalls.iter().map(QueuedThresholdSyscall::call_id));
        }

        // Replay: the threshold network is not re-queried; the recorded receipts (committed in
        // `receipts_root`) must match any deterministic Stage-1 challenge refund receipts plus
        // exactly the queued Stage-2 calls, in order.
        let stage1_receipts_len = delivered_receipts.len();
        let recorded_receipts = replay.filter(|_| !simplex).map(|b| &b.delivered_receipts);
        if let Some(rec) = recorded_receipts {
            let expected_len = stage1_receipts_len + ready_syscalls.len();
            if rec.len() != expected_len || rec[..stage1_receipts_len] != delivered_receipts[..] {
                return Err(format!(
                    "REPLAY_DIVERGED: block #{} receipt count {} != expected {}",
                    new_height,
                    rec.len(),
                    expected_len
                ));
            }
            let mut bad_call_id = None;
            for (r, c) in rec[stage1_receipts_len..].iter().zip(&ready_syscalls) {
                let valid_match = r.call_id() == c.call_id()
                    && r.completed_height() == new_height
                    && match (r, c) {
                        (
                            ThresholdSyscallReceipt::SyscallFailed { caller_account, .. },
                            call,
                        ) => *caller_account == call.caller_account(),
                        (
                            ThresholdSyscallReceipt::VetKdDerived {
                                enforced_scope: rs,
                                identity: ri,
                                aggregated_share,
                                delivery_epoch: None,
                                ..
                            },
                            QueuedThresholdSyscall::VetKdDerive {
                                enforced_scope: cs,
                                identity: ci,
                                ..
                            },
                        ) => {
                            let expected_t = staged_committee_epochs
                                .get(&ThresholdKeySlot::VetKd)
                                .map(|s| s.threshold)
                                .unwrap_or(self.vetkd_mpk.threshold);
                            rs == cs
                                && ri == ci
                                && aggregated_share.validate_for_threshold(expected_t).is_ok()
                        }
                        (
                            ThresholdSyscallReceipt::X509CertificateIssued {
                                serial_hex,
                                cert_der,
                                ..
                            },
                            QueuedThresholdSyscall::ThresholdX509Sign {
                                serial_be, tbs_der, ..
                            },
                        ) => {
                            *serial_hex == hex::encode(serial_be)
                                && cert_der.len() > SIG_BYTES
                                && cert_der.as_slice()
                                    == assemble_x509_certificate_der(
                                        tbs_der,
                                        cert_der[cert_der.len() - SIG_BYTES..].try_into().unwrap(),
                                    )
                                && verify_and_extract_x509_cert_serial_and_pk(
                                    cert_der,
                                    &self.ica_transcript.pk_bytes,
                                )
                                .is_ok_and(|(extracted_serial, _)| {
                                    extracted_serial == serial_be.as_slice()
                                })
                        }
                        _ => false,
                    };
                if !valid_match {
                    bad_call_id = Some(c.call_id());
                    break;
                }
            }
            if let Some(cid) = bad_call_id {
                return Err(format!(
                    "REPLAY_DIVERGED: block #{} receipt for call_id={} does not match queued syscall or fails signature verification",
                    new_height, cid
                ));
            }
        }

        for (call_index, call) in ready_syscalls.iter().enumerate() {
            let pending_key = match call {
                QueuedThresholdSyscall::ThresholdX509Sign { serial_be, .. }
                    if !serial_be.is_empty() =>
                {
                    Some(cert_smt_key(&self.ica_ski, serial_be))
                }
                _ => None,
            };
            let revoked = pending_key.is_some_and(|key| {
                staged_smt.records.get(&key).is_none_or(|r| {
                    r.status
                        != (CertLifecycleStatus::PendingIssuance {
                            call_id: call.call_id(),
                        })
                })
            });
            let res: Result<ThresholdSyscallReceipt, String> = if simplex {
                outcomes
                    .remove(&call.call_id())
                    .ok_or("missing order result")?
            } else if revoked {
                Err("ORDER_REVOKED".into())
            } else {
                match recorded_receipts {
                    Some(rec) => match &rec[stage1_receipts_len + call_index] {
                        ThresholdSyscallReceipt::SyscallFailed { error, .. } => Err(error.clone()),
                        ok => Ok(ok.clone()),
                    },
                    None => match call {
                        QueuedThresholdSyscall::VetKdDerive {
                            call_id,
                            enforced_scope,
                            identity,
                            ciphertext,
                            tpk,
                            ..
                        } => {
                            let (pub_tpk, pub_tsk) =
                                crate::pq_vetkd::derive_public_transport_keypair(
                                    &self.chain_id,
                                    enforced_scope,
                                    identity,
                                );
                            let verify_tsk = if *tpk == pub_tpk {
                                Some(&pub_tsk)
                            } else {
                                None
                            };
                            self.p2p_cluster
                                .derive_vetkd_with_live_quorum_optional_ct_verified(
                                    *call_id,
                                    enforced_scope,
                                    identity,
                                    staged_committee_epochs
                                        .get(&ThresholdKeySlot::VetKd)
                                        .map(|s| s.threshold)
                                        .unwrap_or(self.vetkd_mpk.threshold),
                                    ciphertext.as_ref(),
                                    tpk,
                                    verify_tsk,
                                )
                                .map(|agg| ThresholdSyscallReceipt::VetKdDerived {
                                    call_id: *call_id,
                                    completed_height: new_height,
                                    enforced_scope: enforced_scope.clone(),
                                    identity: identity.clone(),
                                    aggregated_share: agg,
                                    delivery_epoch: None,
                                })
                        }
                        QueuedThresholdSyscall::ThresholdX509Sign {
                            call_id,
                            signer_quorum,
                            serial_be,
                            tbs_der,
                            ..
                        } => (PresigCoordinator {
                            p2p_cluster: &self.p2p_cluster,
                            ica_transcript: &self.ica_transcript,
                            public_bundle_queue: &mut self.public_bundle_queue,
                            presig_holders: &mut self.presig_holders,
                            next_bundle_id: &mut self.next_bundle_id,
                            presig_bundles_generated: &mut self.presig_bundles_generated,
                        })
                        .threshold_sign(signer_quorum, tbs_der)
                        .map(|(sig, win_slot)| ThresholdSyscallReceipt::X509CertificateIssued {
                            call_id: *call_id,
                            completed_height: new_height,
                            serial_hex: hex::encode(serial_be),
                            cert_der: ByteBuf::from(assemble_x509_certificate_der(tbs_der, &sig)),
                            winning_slot: win_slot,
                        }),
                    },
                }
            };

            match res {
                Ok(rec) => {
                    if let Some(key) = pending_key {
                        if revoked {
                            return Err("order already revoked".into());
                        }
                        let mut record = staged_smt.records[&key].clone();
                        record.status = CertLifecycleStatus::Active;
                        record.updated_at_height = new_height;
                        staged_smt.try_upsert_record(key, record.clone(), new_height)?;
                        tx_dirty.certs.insert(key);
                        tx_dirty.ct_events.push(record);
                    }
                    if let (
                        QueuedThresholdSyscall::VetKdDerive {
                            enforced_scope,
                            identity,
                            tpk,
                            execution,
                            ..
                        },
                        ThresholdSyscallReceipt::VetKdDerived {
                            aggregated_share, ..
                        },
                    ) = (call, &rec)
                    {
                        let registered_key = execution
                            .as_ref()
                            .and_then(|e| e.registered_hold.map(|_| e.context.key_id));
                        let order_mpk = if let Some(key) = registered_key {
                            &staged_masters.get(&*key).ok_or("UNKNOWN_VETKD_MASTER")?.mpk
                        } else {
                            &self.vetkd_mpk
                        };
                        let master = if simplex {
                            order_mpk.for_epoch(
                                staged_committee_epochs
                                    .get(&ThresholdKeySlot::VetKd)
                                    .ok_or("missing vetKD epoch")?,
                            )?
                        } else {
                            std::borrow::Cow::Borrowed(&self.vetkd_mpk)
                        };
                        let beacon_round = execution
                            .as_ref()
                            .and_then(|e| e.beacon_round)
                            .or_else(|| {
                                (identity == crate::pq_vetkd::DEFAULT_STRONG_BEACON_IDENTITY)
                                    .then(|| {
                                        parse_chain_beacon_round_scope(
                                            &self.chain_id,
                                            enforced_scope,
                                        )
                                    })
                                    .flatten()
                            });
                        if let Some(round) = beacon_round {
                            // `R2-TB-01`: Forbid any `SubmitBeaconSeed` for `round` in the same
                            // block that delivers `round`'s threshold key (prevents Byzantine
                            // delivery-block proposer from decrypting `sk_r` and grinding a seed).
                            if block_submitted_beacon_rounds.contains(&round) {
                                return Err(format!(
                                    "BEACON_SEED_IN_DELIVERY_BLOCK_FORBIDDEN: block #{} cannot both submit a seed for round {} and settle it",
                                    new_height, round
                                ));
                            }
                            let (expected_tpk, pub_tsk) =
                                crate::pq_vetkd::derive_public_transport_keypair(
                                    &self.chain_id,
                                    enforced_scope,
                                    identity,
                                );
                            if *tpk != expected_tpk {
                                return Err(
                                    "STRONG_BEACON_TPK_MISMATCH: beacon call did not use canonical tpk_pub"
                                        .into(),
                                );
                            }
                            let sk_beacon =
                                match crate::pq_vetkd::client_recover_and_verify_identity_key(
                                    &master,
                                    &pub_tsk,
                                    enforced_scope,
                                    identity,
                                    aggregated_share,
                                ) {
                                    Ok(sk) => sk,
                                    Err(e) if !simplex => {
                                        // `R2-VK-02` & `R2-TB-01`: Single-host fallback degrades cleanly
                                        // to `SyscallFailed` while retiring `round` (`weak = true`) and
                                        // purging `NS_BEACON_BUF` so seed collection never re-opens on `round`.
                                        self.retire_failed_strong_beacon_round(
                                            accounting.active_vetkd_master(),
                                            round,
                                            call.enqueued_height(),
                                            execution.as_ref().and_then(|ex| ex.beacon_seed_set_root),
                                            new_height,
                                            timestamp_unix_ms,
                                            effective_slot,
                                            &staged_accounts,
                                            &mut staged_beacon_buffer,
                                            &mut staged_beacon_entries,
                                            &mut tx_dirty,
                                            staged_latest_strong_beacon,
                                            &mut staged_latest_strong_beacon_round,
                                            &mut staged_active_round_start_height,
                                            &mut staged_active_round_start_slot,
                                        );
                                        delivered_receipts.push(
                                            ThresholdSyscallReceipt::SyscallFailed {
                                                debited_account: call.caller_account(),
                                                call_id: call.call_id(),
                                                completed_height: new_height,
                                                caller_account: call.caller_account(),
                                                error: truncate_error(&format!(
                                                    "STRONG_BEACON_KEY_RECOVERY_FAILED: {e}"
                                                )),
                                                refunded_gas: 0,
                                            },
                                        );
                                        continue;
                                    }
                                    Err(e) => return Err(e),
                                };
                            let sk_digest = sk_beacon.canonical_sk_digest()?;
                            let enqueued_h = call.enqueued_height();
                            let round_commits: Vec<BeaconSeedCommitmentRecord> =
                                staged_beacon_buffer
                                    .iter()
                                    .filter(|((r, _), _)| *r == round)
                                    .map(|(_, rec)| rec.clone())
                                    .collect();
                            // `R2-TB-01` & `V07`: Defense-in-depth verification that every settled
                            // seed was committed strictly BEFORE derivation enqueue AND matches
                            // the frozen `seed_set_root` committed at enqueue!
                            if round_commits.iter().any(|rec| rec.committed_height >= enqueued_h) {
                                return Err(format!(
                                    "BEACON_SEED_AFTER_TRIGGER_FORBIDDEN: round {} buffer contains seed with committed_height >= enqueued_height {}",
                                    round, enqueued_h
                                ));
                            }
                            let commit_refs: Vec<(&AccountId, &BeaconSeedCommitmentRecord)> =
                                round_commits.iter().map(|r| (&r.contributor, r)).collect();
                            let actual_seed_set_root =
                                compute_beacon_seed_set_root(round, &commit_refs);
                            if let Some(expected_root) =
                                execution.as_ref().and_then(|e| e.beacon_seed_set_root)
                            {
                                if *expected_root != actual_seed_set_root {
                                    return Err(format!(
                                        "BEACON_SEED_SET_ROOT_MISMATCH: round {} frozen root {} != settled root {}",
                                        round,
                                        hex::encode(*expected_root),
                                        hex::encode(actual_seed_set_root)
                                    ));
                                }
                            }
                            let total_distinct_committers = round_commits.len() as u32;
                            // Only a landmark-authenticated historical header can substitute for
                            // pruned ciphertexts. Live validators always run the full FO check.
                            let pruned = round_commits.iter().any(|r| r.ciphertext.is_none());
                            let archived = if pruned {
                                let a = replay_settlement
                                    .filter(|_| witness_free_replay)
                                    .ok_or("BEACON_SEED_WITNESS_MISSING")?;
                                if a.round != round
                                    || a.master_key_id
                                        != registered_key
                                            .or_else(|| accounting.active_vetkd_master())
                                    || a.target_height != enqueued_h
                                    || a.resolved_height != new_height
                                    || a.resolved_timestamp_unix_ms != timestamp_unix_ms
                                    || *a.sk_digest != sk_digest
                                    || *a.seed_set_root != actual_seed_set_root
                                    || !a.slashed_contributors.windows(2).all(|w| w[0] < w[1])
                                    || a.slashed_contributors
                                        .iter()
                                        .any(|id| !staged_beacon_buffer.contains_key(&(round, *id)))
                                {
                                    return Err("BEACON_REPLAY_SETTLEMENT_MISMATCH".into());
                                }
                                Some(a)
                            } else {
                                None
                            };
                            let decrypt = |rec: &BeaconSeedCommitmentRecord| {
                                let pt = zeroize::Zeroizing::new(
                                    crate::pq_vetkd::vetkd_ibe_decrypt(
                                        &master,
                                        &sk_beacon,
                                        rec.ciphertext.as_deref()?,
                                    )
                                    .ok()?,
                                );
                                <[u8; 32]>::try_from(pt.as_slice())
                                    .ok()
                                    .map(zeroize::Zeroizing::new)
                            };
                            // Indexed parallel iteration preserves the overlay's AccountId order.
                            let decoded: Vec<_> = if pruned {
                                Vec::new()
                            } else if round_commits.len() >= 4 {
                                round_commits.par_iter().map(decrypt).collect()
                            } else {
                                round_commits.iter().map(decrypt).collect()
                            };
                            let mut slashed_contributors = Vec::new();
                            for (i, rec) in round_commits.iter().enumerate() {
                                let key = (round, rec.contributor);
                                staged_beacon_buffer.remove(&key);
                                tx_dirty.beacon_buffer.insert(key);
                                let invalid = match archived {
                                    Some(a) => a
                                        .slashed_contributors
                                        .binary_search(&rec.contributor)
                                        .is_ok(),
                                    None => decoded[i].is_none(),
                                };
                                if invalid {
                                    Self::slash_validator_stake_on_staged(
                                        staged_rewards.g0.as_deref_mut(),
                                        &mut staged_stake,
                                        stake_time,
                                        false,
                                        &mut staged_accounts,
                                        self.insurance_pool_account,
                                        rec.contributor,
                                        SLASH_BPS_BEACON_GARBAGE,
                                        &mut block_slashed_uqtn,
                                        &mut block_slash_burned_uqtn,
                                    )?;
                                    tx_dirty.accounts.insert(rec.contributor);
                                    tx_dirty.accounts.insert(self.insurance_pool_account);
                                    slashed_contributors.push(rec.contributor);
                                }
                            }
                            let contributor_count =
                                total_distinct_committers - slashed_contributors.len() as u32;
                            let min_contributors =
                                self.max_beacon_seed_contributors_on(&staged_accounts) as u32;
                            let weak = contributor_count == 0
                                || total_distinct_committers < min_contributors;
                            let beacon_output: Hash256 = if let Some(a) = archived {
                                if a.weak != weak
                                    || a.min_contributors != min_contributors
                                    || a.contributor_count != contributor_count
                                {
                                    return Err("BEACON_REPLAY_CONTRIBUTOR_MISMATCH".into());
                                }
                                *a.beacon_output
                            } else {
                                use sha3::Digest;
                                let mut bh = Sha3_256::new();
                                bh.update(b"QTN-STRONG-BEACON-V1|");
                                bh.update((self.chain_id.len() as u32).to_be_bytes());
                                bh.update(self.chain_id.as_bytes());
                                bh.update(round.to_be_bytes());
                                bh.update(staged_latest_strong_beacon);
                                bh.update(contributor_count.to_be_bytes());
                                for (rec, seed) in round_commits.iter().zip(decoded) {
                                    if let Some(seed) = seed {
                                        bh.update(rec.contributor.as_bytes());
                                        bh.update(seed.as_slice());
                                    }
                                }
                                bh.finalize().into()
                            };
                            let target_height = enqueued_h;
                            let bkey = beacon_round_state_key(round);
                            if staged_beacon_entries.contains_key(&bkey) {
                                return Err("BEACON_ROUND_ALREADY_SETTLED".into());
                            }
                            staged_beacon_entries.insert(
                                bkey,
                                BeaconNamespaceEntry::StrongBeacon {
                                    strong_beacon: StrongBeaconRecord {
                                        round,
                                        target_height,
                                        resolved_height: new_height,
                                        resolved_timestamp_unix_ms: timestamp_unix_ms,
                                        contributor_count,
                                        beacon_output: ByteArray::new(beacon_output),
                                        sk_digest: ByteArray::new(sk_digest),
                                        slashed_contributors,
                                        weak,
                                        min_contributors,
                                        seed_set_root: ByteArray::new(actual_seed_set_root),
                                        master_key_id: registered_key
                                            .or_else(|| accounting.active_vetkd_master()),
                                    },
                                },
                            );
                            tx_dirty.beacon_entries.insert(bkey);
                            if round > staged_latest_strong_beacon_round {
                                staged_latest_strong_beacon_round = round;
                                if !weak {
                                    staged_latest_strong_beacon = beacon_output;
                                }
                                // `B04` & `R2-TB-03`: Always start the next round's collection
                                // window fresh from this settlement height/slot so downtime never
                                // produces zero-seed backlog catch-up rounds!
                                staged_active_round_start_height = new_height;
                                staged_active_round_start_slot = effective_slot;
                            }
                        } else if let Some(unlock_unix_secs) =
                            parse_chain_timelock_utc_scope(&self.chain_id, enforced_scope)
                        {
                            if identity.is_empty()
                                || identity == crate::pq_vetkd::DEFAULT_PUBLIC_TIMELOCK_IDENTITY
                            {
                                let (pub_tpk, pub_tsk) =
                                    crate::pq_vetkd::derive_public_transport_keypair(
                                        &self.chain_id,
                                        enforced_scope,
                                        identity,
                                    );
                                if *tpk == pub_tpk {
                                    let tl_key = registered_key.map_or_else(
                                        || timelock_utc_state_key(unlock_unix_secs),
                                        |key| {
                                            timelock_utc_key_scoped_state_key(
                                                &key,
                                                unlock_unix_secs,
                                            )
                                        },
                                    );
                                    if !staged_beacon_entries.contains_key(&tl_key) {
                                        let sk_tl = match crate::pq_vetkd::client_recover_and_verify_identity_key(
                                            &master,
                                            &pub_tsk,
                                            enforced_scope,
                                            identity,
                                            aggregated_share,
                                        ) {
                                            Ok(sk) => sk,
                                            Err(e) if !simplex => {
                                                delivered_receipts.push(
                                                    ThresholdSyscallReceipt::SyscallFailed {
                                                        debited_account: call.caller_account(),
                                                        call_id: call.call_id(),
                                                        completed_height: new_height,
                                                        caller_account: call.caller_account(),
                                                        error: truncate_error(&format!(
                                                            "TIMELOCK_KEY_RECOVERY_FAILED: {e}"
                                                        )),
                                                        refunded_gas: 0,
                                                    },
                                                );
                                                continue;
                                            }
                                            Err(e) => return Err(e),
                                        };
                                        if let Some(key) = registered_key {
                                            let marker = crate::state_delta::spent_pulse_state_key(
                                                &key,
                                                unlock_unix_secs,
                                            );
                                            if staged_beacon_entries.remove(&marker).is_some() {
                                                tx_dirty.beacon_entries.insert(marker);
                                            }
                                        }
                                        let packed_cbor = sk_tl.to_compact_cbor_bytes()?;
                                        staged_beacon_entries.insert(
                                            tl_key,
                                            BeaconNamespaceEntry::PublicTimelockKey {
                                                timelock_key: PublicTimelockKeyRecord {
                                                    unlock_unix_secs,
                                                    resolved_height: new_height,
                                                    resolved_timestamp_unix_ms: timestamp_unix_ms,
                                                    mpk_digest: ByteArray::new(sk_tl.mpk_digest),
                                                    packed_sk_cbor: ByteBuf::from(packed_cbor),
                                                    master_key_id: registered_key,
                                                },
                                            },
                                        );
                                        tx_dirty.beacon_entries.insert(tl_key);
                                    }
                                }
                            }
                        }
                    }
                    delivered_receipts.push(rec)
                }
                Err(e) => {
                    let caller = call.caller_account();
                    let payer = call.execution().map_or(caller, |e| e.debited_account);
                    let refunded = call.refundable_gas()?;
                    if refunded > 0 {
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
                        staged_total_gas_supply = staged_total_gas_supply
                            .checked_add(refunded)
                            .ok_or("gas supply overflow")?;
                        block_gas_refunded = block_gas_refunded
                            .checked_add(refunded)
                            .ok_or("block refund overflow")?;
                        tx_dirty.accounts.insert(payer);
                        let open_h = staged_gas_rate.window_open_height.max(
                            if self.genesis_unix_ms == 0 {
                                staged_gas_rate.window_index * GAS_RATE_WINDOW_BLOCKS
                            } else {
                                0
                            },
                        );
                        if call.enqueued_height() >= open_h {
                            staged_gas_rate.window_gas_consumed = staged_gas_rate
                                .window_gas_consumed
                                .checked_sub(refunded)
                                .ok_or("refund exceeds window consumption")?;
                        }
                    }
                    // Keep the serial reserved. Never publish unissued serials
                    // on the CRL or replace an explicit cancellation reason.
                    if let (
                        Some(smt_key),
                        QueuedThresholdSyscall::ThresholdX509Sign { serial_be, .. },
                    ) = (pending_key, call)
                    {
                        staged_cert_owners.remove(serial_be.as_slice());
                        tx_dirty.certs.insert(smt_key);
                        if !revoked {
                            staged_smt.revoke_certificate_at(
                                &smt_key,
                                5,
                                &block_time_utc,
                                new_height,
                            )?;
                            tx_dirty
                                .ct_events
                                .push(staged_smt.records[&smt_key].clone());
                        }
                    }
                    if let Some((round, frozen_root)) = call
                        .execution()
                        .and_then(|ex| ex.beacon_round.map(|r| (r, ex.beacon_seed_set_root)))
                    {
                        self.retire_failed_strong_beacon_round(
                            call.execution()
                                .and_then(|ex| ex.registered_hold.map(|_| ex.context.key_id))
                                .or_else(|| accounting.active_vetkd_master()),
                            round,
                            call.enqueued_height(),
                            frozen_root,
                            new_height,
                            timestamp_unix_ms,
                            effective_slot,
                            &staged_accounts,
                            &mut staged_beacon_buffer,
                            &mut staged_beacon_entries,
                            &mut tx_dirty,
                            staged_latest_strong_beacon,
                            &mut staged_latest_strong_beacon_round,
                            &mut staged_active_round_start_height,
                            &mut staged_active_round_start_slot,
                        );
                    }
                    if simplex && e == "ORDER_EXPIRED" {
                        delivered_receipts.push(ThresholdSyscallReceipt::Expired {
                            call_id: call.call_id(),
                            completed_height: new_height,
                            caller_account: caller,
                            debited_account: payer,
                            refunded_gas: refunded,
                        });
                        continue;
                    }
                    delivered_receipts.push(ThresholdSyscallReceipt::SyscallFailed {
                        call_id: call.call_id(),
                        completed_height: new_height,
                        caller_account: caller,
                        debited_account: payer,
                        error: truncate_error(&e),
                        refunded_gas: refunded,
                    });
                }
            }
        }

        // =========================================================================

        if simplex {
            use crate::threshold::*;
            // CRL refresh is independent of the user queue and never consumes
            // user Gas. Queue at most one current version per issuer.
            if accounting.signed_genesis {
                for slot in [ThresholdKeySlot::Ica, ThresholdKeySlot::Root] {
                    let Some(issuer) = staged_committee_epochs.get(&slot) else {
                        continue;
                    };
                    if !accounting.active(slot, issuer.epoch) {
                        continue;
                    }
                    if newly_queued_syscalls.iter().any(|q| {
                        q.execution()
                            .is_some_and(|e| e.crl.is_some() && e.context.key_slot == slot)
                    }) {
                        continue;
                    }
                    let Ok(pk) = issuer.public_key_bytes.as_slice().try_into() else {
                        continue;
                    };
                    let ski = crate::x509::compute_ski_20(pk);
                    let now = timestamp_unix_ms / 1000;
                    let old = accounting.crls.get(&slot);
                    let recent = old
                        .filter(|v| now.saturating_sub(v.issued) < crate::orders::CRL_LIFETIME / 2);
                    let Some(entries) =
                        staged_smt.crl_entries_if_changed(&ski, recent.map(|v| v.revocations))?
                    else {
                        continue;
                    };
                    let Some(number) = old.map_or(0, |v| v.number).checked_add(1) else {
                        continue;
                    };
                    if staged_next_call_id >= VETKD_BASE_SESSION_LIMIT
                        || new_height.checked_add(TTL).is_none()
                    {
                        continue;
                    }
                    let dn = if slot == ThresholdKeySlot::Root {
                        crate::csr::root_crl_issuer(&self.root_cert_der, pk)?
                    } else {
                        self.ica_dn.clone()
                    };
                    let order = crate::orders::CrlOrder::prepare(&dn, ski, now, number, &entries)?;
                    let id = allocate_call_id(&mut staged_next_call_id)?;
                    newly_queued_syscalls.push(QueuedThresholdSyscall::enqueue_crl(
                        &self.chain_id,
                        id,
                        new_height,
                        slot,
                        &issuer.public_key_bytes,
                        order,
                    )?);
                    tx_dirty.syscalls.insert(id);
                }
            }
        }
        if (self.genesis_unix_ms > 0 && next_window > 0) || self.beacon_window_blocks > 0 {
            if staged_latest_strong_beacon != self.latest_strong_beacon {
                for k in &tx_dirty.beacon_entries {
                    if let Some(BeaconNamespaceEntry::TimestampAnchor { timestamp_anchor }) =
                        staged_beacon_entries.get_mut(k)
                    {
                        timestamp_anchor.latest_strong_beacon = ByteArray::new(staged_latest_strong_beacon);
                    }
                }
            }
            let next_round = staged_latest_strong_beacon_round.saturating_add(1);
            let ephemeral_batch_covers_next =
                self.active_beacon_batch_covers(&staged_beacon_entries, next_round);
            let beacon_key = if simplex && !ephemeral_batch_covers_next {
                self.beacon_master_for_round(next_round)
                    .map(|rec| rec.master_key_id)
            } else {
                None
            };
            let round_master = if ephemeral_batch_covers_next {
                None
            } else {
                beacon_key.or_else(|| accounting.active_vetkd_master())
            };
            let budget_ready = if beacon_key.is_some() {
                true
            } else if accounting.vetkd_due(new_height) {
                accounting
                    .vetkd_budget()?
                    .map(|b| b.free())
                    .transpose()?
                    .is_some_and(|f| f >= crate::pq_vetkd::lifecycle::ATTEMPTS)
            } else {
                true
            };
            let vetkd_ready = budget_ready
                && staged_committee_epochs
                    .get(&ThresholdKeySlot::VetKd)
                    .is_some_and(|st| {
                        (!accounting.signed_genesis
                            || accounting.active(ThresholdKeySlot::VetKd, st.epoch))
                            && match beacon_key {
                                Some(key) => staged_masters
                                    .get(&*key)
                                    .is_some_and(|rec| rec.beacon_ready(next_round, st)),
                                None => {
                                    !accounting.master.retired
                                        && accounting.master.used < accounting.master.limit
                                        && accounting.vetkd_epoch_remaining_slots(st.epoch) > 0
                                }
                            }
                    });
            let already_pending = newly_queued_syscalls.iter().any(|q| {
                q.execution().is_some_and(|e| e.beacon_round.is_some())
                    || matches!(
                        q,
                        QueuedThresholdSyscall::VetKdDerive {
                            enforced_scope,
                            identity,
                            ..
                        } if identity == crate::pq_vetkd::DEFAULT_STRONG_BEACON_IDENTITY
                            && parse_chain_beacon_round_scope(&self.chain_id, enforced_scope)
                                .is_some()
                    )
            });
            // `B04` & `R2-TB-03`: While `vetkd_ready` is false (e.g. L2 offline or perturbation
            // pool exhausted) and no seeds are buffered yet, keep sliding the collection window
            // origin forward so the moment L2 recovers, `next_round` gets a full fresh window.
            let buffered_for_next: Vec<(&AccountId, &BeaconSeedCommitmentRecord)> =
                staged_beacon_buffer
                    .iter()
                    .filter(|((r, _), _)| *r == next_round)
                    .map(|((_, acct), rec)| (acct, rec))
                    .collect();
            let empty_fast_path =
                (beacon_key.is_some() || accounting.vetkd_active()) && buffered_for_next.is_empty();
            if !empty_fast_path
                && !vetkd_ready
                && !ephemeral_batch_covers_next
                && !already_pending
                && buffered_for_next.is_empty()
            {
                staged_active_round_start_height = new_height;
                staged_active_round_start_slot = effective_slot;
            }
            let (use_slots, target) = self.beacon_target(
                next_round,
                staged_active_round_start_height,
                staged_active_round_start_slot,
                next_window,
            );
            let window_reached = if use_slots {
                effective_slot >= target
            } else {
                new_height >= target
            };
            let (elapsed, window) = if use_slots {
                (
                    effective_slot.saturating_sub(staged_active_round_start_slot),
                    next_window,
                )
            } else {
                (
                    new_height.saturating_sub(staged_active_round_start_height),
                    self.beacon_window_blocks,
                )
            };
            // A round which never entered the queue has no syscall TTL to release its bonds.
            // Only an actually empty frozen set may bypass extraction (MP12) or ephemeral
            // settlement: either way it could only resolve weak, so retire it at the window
            // instead of waiting `max(4W, TTL)`. Frozen rounds accept no further seeds.
            if (empty_fast_path || ephemeral_batch_covers_next && buffered_for_next.is_empty())
                && !already_pending
                && window_reached
            {
                // The legacy weak-round path also commits its canonical empty root.
                self.retire_failed_strong_beacon_round(
                    round_master,
                    next_round,
                    new_height,
                    None,
                    new_height,
                    timestamp_unix_ms,
                    effective_slot,
                    &staged_accounts,
                    &mut staged_beacon_buffer,
                    &mut staged_beacon_entries,
                    &mut tx_dirty,
                    staged_latest_strong_beacon,
                    &mut staged_latest_strong_beacon_round,
                    &mut staged_active_round_start_height,
                    &mut staged_active_round_start_slot,
                );
            } else if (!vetkd_ready && !buffered_for_next.is_empty() || ephemeral_batch_covers_next)
                && !already_pending
                && elapsed >= window.saturating_mul(4).max(crate::threshold::TTL)
            {
                self.retire_failed_strong_beacon_round(
                    round_master,
                    next_round,
                    new_height,
                    None,
                    new_height,
                    timestamp_unix_ms,
                    effective_slot,
                    &staged_accounts,
                    &mut staged_beacon_buffer,
                    &mut staged_beacon_entries,
                    &mut tx_dirty,
                    staged_latest_strong_beacon,
                    &mut staged_latest_strong_beacon_round,
                    &mut staged_active_round_start_height,
                    &mut staged_active_round_start_slot,
                );
            } else if !ephemeral_batch_covers_next
                && vetkd_ready
                && !already_pending
                && window_reached
                && staged_next_call_id < VETKD_BASE_SESSION_LIMIT
                && new_height.checked_add(crate::threshold::TTL).is_some()
            {
                let seed_set_root = compute_beacon_seed_set_root(next_round, &buffered_for_next);
                let id = allocate_call_id(&mut staged_next_call_id)?;
                let queued = if let Some(key) = beacon_key {
                    let master = staged_masters
                        .get_mut(&*key)
                        .ok_or("UNKNOWN_VETKD_MASTER")?;
                    let hold = crate::threshold::RegisteredHold::Scheduled;
                    hold.hold(&mut master.budget)?;
                    let mut call = QueuedThresholdSyscall::enqueue_strong_beacon(
                        &self.chain_id,
                        id,
                        new_height,
                        next_round,
                        seed_set_root,
                        &master.order_accounting(&accounting),
                    )?;
                    call.execution_mut()
                        .as_mut()
                        .ok_or("missing beacon execution")?
                        .registered_hold = Some(hold);
                    tx_dirty.vetkd_masters.insert(*key);
                    call
                } else if simplex {
                    accounting.hold_vetkd(new_height, false)?;
                    QueuedThresholdSyscall::enqueue_strong_beacon(
                        &self.chain_id,
                        id,
                        new_height,
                        next_round,
                        seed_set_root,
                        &accounting,
                    )?
                } else {
                    let enforced_scope = VetKdIdentityScope::BeaconRound { round: next_round }
                        .canonical_scope_for_chain(&self.chain_id);
                    let identity = crate::pq_vetkd::DEFAULT_STRONG_BEACON_IDENTITY.to_string();
                    let (tpk, _) = crate::pq_vetkd::derive_public_transport_keypair(
                        &self.chain_id,
                        &enforced_scope,
                        &identity,
                    );
                    QueuedThresholdSyscall::VetKdDerive {
                        app_guard_deps: vec![],
                        call_id: id,
                        enqueued_height: new_height,
                        caller_account: AccountId::GATEWAY_PROPOSER,
                        paid_gas: 0,
                        enforced_scope,
                        identity,
                        ciphertext: None,
                        tpk,
                        execution: None,
                    }
                };
                newly_queued_syscalls.push(queued);
                tx_dirty.syscalls.insert(id);
            }
        }
        if simplex {
            accounting.verify_vetkd_queue(new_height, &newly_queued_syscalls)?;
            let mut keys = tx_dirty.vetkd_masters.clone();
            if let Some(pre) = dirty_out.as_deref() {
                keys.extend(pre.vetkd_masters.iter().copied());
            }
            keys.extend(
                newly_queued_syscalls
                    .iter()
                    .filter_map(QueuedThresholdSyscall::execution)
                    .filter(|e| e.registered_hold.is_some())
                    .map(|e| *e.context.key_id),
            );
            crate::threshold::verify_registered_queue(
                keys.iter().filter_map(|key| staged_masters.get(key)),
                &newly_queued_syscalls,
            )?;
            newly_queued_syscalls.sort_by_key(QueuedThresholdSyscall::call_id);
            delivered_receipts.sort_by_key(ThresholdSyscallReceipt::call_id);
        }
        if let Some(block) = replay {
            // Pre-context receipts have a distinct committed encoding. Preserve that
            // encoding only when replaying an existing block. Live delivery always
            // records the execution roster, and a present context must match exactly.
            for (recorded, actual) in block.delivered_receipts.iter().zip(&mut delivered_receipts) {
                if let (
                    ThresholdSyscallReceipt::VetKdDerived {
                        delivery_epoch: None,
                        ..
                    },
                    ThresholdSyscallReceipt::VetKdDerived { delivery_epoch, .. },
                ) = (recorded, actual)
                {
                    *delivery_epoch = None;
                }
            }
            if block.delivered_receipts != delivered_receipts {
                return Err("REPLAY_DIVERGED: inconsistent threshold receipts".into());
            }
        }
        check_refund_headroom(
            &newly_queued_syscalls,
            staged_total_gas_supply,
            |id| staged_accounts.get(&id).map(|a| a.total_gas()),
            None,
        )?;

        // =========================================================================
        // STAGE 3: E-RoT 5-Pool PoS Split (35/40/15/7/3) + 30d EMA Burn Recycling + staking rewards
        // =========================================================================
        let settlement = match self.settle_five_pools_on(
            &mut staged_accounts,
            &mut staged_ema,
            &mut staged_rewards,
            Some(&mut tx_dirty.staking_rewards),
            effective_slot,
            emission_slots,
            block_gas_mint_burned_uqtn,
            block_slash_burned_uqtn,
        ) {
            Ok(v) => v,
            Err(e) => {
                return Err(e);
            }
        };
        if let Some(h) = staged_rewards.g0.as_mut() {
            h.finish_block(self, &mut staged_accounts, &tx_dirty.accounts)?;
        }
        let new_cum_slashed = match self.cumulative_slashed_uqtn.checked_add(block_slashed_uqtn) {
            Some(v) => v,
            None => {
                return Err("cumulative slash overflow".into());
            }
        };
        let cum = (
            self.cumulative_gas_minted.checked_add(block_gas_minted),
            self.cumulative_gas_consumed.checked_add(block_gas_consumed),
            self.cumulative_gas_refunded.checked_add(block_gas_refunded),
        );
        let (Some(new_cum_gas_minted), Some(new_cum_gas_consumed), Some(new_cum_gas_refunded)) = cum
        else {
            return Err("cumulative gas accounting overflow".into());
        };

        self.stage_dacme_checkpoints(
            next_dacme.as_deref().unwrap_or(&self.dacme_attestor_pks),
            &mut staged_beacon_entries,
            new_height,
            next_fast_beacon,
            staged_latest_strong_beacon,
        );

        // Detach all staged overlays BEFORE taking `&mut self.*` to satisfy disjoint field borrows
        let smt_delta = staged_smt.detach();
        let accounts_delta = staged_accounts.detach();
        let delegations_delta = staged_delegations.detach();
        let cert_owners_delta = staged_cert_owners.detach();
        let identities_delta = staged_identities.detach();
        let used_dacme_delta = staged_used_dacme.detach();
        let l2_signers_delta = staged_l2_signers.detach();
        let masters_delta = staged_masters.detach();
        let stake_delta = staged_stake.detach();
        tx_dirty
            .stake_rows
            .extend(stake_delta.changes().map(|(k, _)| *k));
        let apps_delta = staged_apps.detach();
        tx_dirty.app_rows.extend(apps_delta.changes().map(|(k, _)| *k));
        let committee_epochs_delta = staged_committee_epochs.detach();
        let processed_fraud_delta = staged_processed_fraud_proofs.detach();
        let reserve_votes_delta = staged_reserve_votes.detach();
        let rewards_delta = staged_rewards.detach();
        let beacon_buffer_delta = staged_beacon_buffer.detach();
        let beacon_entries_delta = staged_beacon_entries.detach();
        tx_dirty
            .beacon_entries
            .extend(beacon_entries_delta.changes().map(|(k, _)| *k));

        // Commit staged overlays atomically in O(|BlockMutations| log N)
        if let Some(undo_slot) = stage4_undo_out.as_deref_mut() {
            let (pending_mtc, smt_undo) = smt_delta.apply_reversible(&mut self.cert_registry)?;
            tx_dirty.mtc_entries.extend(pending_mtc);
            let accounts_undo = self.accounts.apply_reversible(accounts_delta);
            let delegations_undo = delegations_delta.apply_reversible(&mut self.delegations);
            let cert_owners_undo = cert_owners_delta.apply_reversible(&mut self.cert_owners);
            let identities_undo = identities_delta.apply_reversible(&mut self.identity_registry);
            let used_dacme_undo = used_dacme_delta.apply_reversible(&mut self.used_dacme_attestations);
            let l2_signers_undo = l2_signers_delta.apply_reversible(&mut self.l2_signers);
            let prev_history = std::mem::replace(&mut self.threshold_history, staged_history);
            let committee_epochs_undo =
                committee_epochs_delta.apply_reversible(&mut self.committee_epochs);
            let processed_fraud_undo =
                processed_fraud_delta.apply_reversible(&mut self.processed_fraud_proofs);
            let prev_next_call_id = std::mem::replace(&mut self.next_call_id, staged_next_call_id);
            let prev_accounting = std::mem::replace(&mut self.threshold_accounting, accounting);
            let prev_gas_rate = std::mem::replace(&mut self.gas_rate, staged_gas_rate);
            let prev_ema = std::mem::replace(&mut self.emission_ema, staged_ema);
            let reserve_votes_undo =
                reserve_votes_delta.apply_reversible(&mut self.reserve_rate_votes);
            let prev_total_gas = std::mem::replace(&mut self.total_gas_supply, staged_total_gas_supply);
            let prev_cum_minted = std::mem::replace(&mut self.cumulative_gas_minted, new_cum_gas_minted);
            let prev_cum_consumed =
                std::mem::replace(&mut self.cumulative_gas_consumed, new_cum_gas_consumed);
            let prev_cum_refunded =
                std::mem::replace(&mut self.cumulative_gas_refunded, new_cum_gas_refunded);
            let prev_cum_slashed = std::mem::replace(&mut self.cumulative_slashed_uqtn, new_cum_slashed);
            let prev_syscalls = std::mem::replace(&mut self.pending_syscalls, newly_queued_syscalls);
            let prev_supply = std::mem::replace(
                &mut self.total_liquid_and_locked_supply_uqtn,
                settlement.new_total_supply,
            );
            let prev_cum_burned =
                std::mem::replace(&mut self.cumulative_burned_uqtn, settlement.new_cum_burned);
            let rewards_undo = rewards_delta.apply_reversible(&mut self.staking_rewards);
            let beacon_buffer_undo = beacon_buffer_delta.apply_reversible(&mut self.beacon_buffer);
            let beacon_entries_undo =
                beacon_entries_delta.apply_reversible(&mut self.beacon_entries);
            let prev_fast_beacon = std::mem::replace(&mut self.fast_beacon, next_fast_beacon);
            let prev_latest_strong_beacon = std::mem::replace(
                &mut self.latest_strong_beacon,
                staged_latest_strong_beacon,
            );
            let prev_latest_strong_beacon_round = std::mem::replace(
                &mut self.latest_strong_beacon_round,
                staged_latest_strong_beacon_round,
            );
            let prev_active_round_start_height = std::mem::replace(
                &mut self.active_beacon_round_start_height,
                staged_active_round_start_height,
            );
            let prev_active_round_start_slot = std::mem::replace(
                &mut self.active_beacon_round_start_slot,
                staged_active_round_start_slot,
            );
            let mut prev_receipts = BTreeMap::new();
            for rec in &delivered_receipts {
                tx_dirty.receipts.insert(rec.call_id());
                let old = self.completed_receipts.insert(rec.call_id(), rec.clone());
                prev_receipts.entry(rec.call_id()).or_insert(old);
            }
            while self.completed_receipts.len() > MAX_COMPLETED_RECEIPTS {
                let Some(evicted_id) = self.completed_receipts.keys().copied().find(|id| {
                    !self
                        .threshold_accounting
                        .crls
                        .values()
                        .any(|v| v.call_id == *id)
                }) else {
                    break;
                };
                let old = self.completed_receipts.remove(&evicted_id);
                prev_receipts.entry(evicted_id).or_insert(old);
                tx_dirty.receipts.insert(evicted_id);
            }
            *undo_slot = Some(Stage4OverlayUndo {
                stake_undo: stake_delta.apply_reversible(&mut self.stake_rows),
                apps_undo: apps_delta.apply_reversible(&mut self.app_rows),
                prev_dacme_roster: next_dacme
                    .map(|k| self.install_dacme_roster(Arc::unwrap_or_clone(k))),
                prev_beacon_roster: next_beacon
                    .map(|v| std::mem::replace(&mut self.beacon_l1_validators, Arc::unwrap_or_clone(v))),
                prev_window: std::mem::replace(&mut self.beacon_window_slots, next_window),
                prev_qvsp: std::mem::replace(&mut self.qvsp, staged_qvsp),
                masters_undo: masters_delta.apply_reversible(&mut self.vetkd_masters),
                smt_undo,
                accounts_undo,
                delegations_undo,
                cert_owners_undo,
                identities_undo,
                used_dacme_undo,
                l2_signers_undo,
                prev_history,
                committee_epochs_undo,
                processed_fraud_undo,
                prev_next_call_id,
                prev_accounting,
                prev_gas_rate,
                prev_ema,
                reserve_votes_undo,
                prev_total_gas,
                prev_cum_minted,
                prev_cum_consumed,
                prev_cum_refunded,
                prev_cum_slashed,
                prev_syscalls,
                prev_supply,
                prev_cum_burned,
                rewards_undo,
                beacon_buffer_undo,
                beacon_entries_undo,
                prev_fast_beacon,
                prev_latest_strong_beacon,
                prev_latest_strong_beacon_round,
                prev_active_round_start_height,
                prev_active_round_start_slot,
                prev_receipts,
            });
        } else {
            let pending_mtc = smt_delta.apply(&mut self.cert_registry)?;
            tx_dirty.mtc_entries.extend(pending_mtc);
            self.accounts.apply(accounts_delta);
            delegations_delta.apply(&mut self.delegations);
            cert_owners_delta.apply(&mut self.cert_owners);
            identities_delta.apply(&mut self.identity_registry);
            used_dacme_delta.apply(&mut self.used_dacme_attestations);
            l2_signers_delta.apply(&mut self.l2_signers);
            self.threshold_history = staged_history;
            stake_delta.apply(&mut self.stake_rows);
            apps_delta.apply(&mut self.app_rows);
            self.qvsp = staged_qvsp;
            if let Some(k) = next_dacme {
                self.install_dacme_roster(Arc::unwrap_or_clone(k));
            }
            if let Some(v) = next_beacon {
                self.beacon_l1_validators = Arc::unwrap_or_clone(v);
            }
            self.beacon_window_slots = next_window;
            masters_delta.apply(&mut self.vetkd_masters);
            committee_epochs_delta.apply(&mut self.committee_epochs);
            processed_fraud_delta.apply(&mut self.processed_fraud_proofs);
            self.next_call_id = staged_next_call_id;
            self.threshold_accounting = accounting;
            self.gas_rate = staged_gas_rate;
            self.emission_ema = staged_ema;
            reserve_votes_delta.apply(&mut self.reserve_rate_votes);
            self.total_gas_supply = staged_total_gas_supply;
            self.cumulative_gas_minted = new_cum_gas_minted;
            self.cumulative_gas_consumed = new_cum_gas_consumed;
            self.cumulative_gas_refunded = new_cum_gas_refunded;
            self.cumulative_slashed_uqtn = new_cum_slashed;
            self.pending_syscalls = newly_queued_syscalls;
            self.total_liquid_and_locked_supply_uqtn = settlement.new_total_supply;
            self.cumulative_burned_uqtn = settlement.new_cum_burned;
            rewards_delta.apply(&mut self.staking_rewards);
            beacon_buffer_delta.apply(&mut self.beacon_buffer);
            beacon_entries_delta.apply(&mut self.beacon_entries);
            self.fast_beacon = next_fast_beacon;
            self.latest_strong_beacon = staged_latest_strong_beacon;
            self.latest_strong_beacon_round = staged_latest_strong_beacon_round;
            self.active_beacon_round_start_height = staged_active_round_start_height;
            self.active_beacon_round_start_slot = staged_active_round_start_slot;
            for rec in &delivered_receipts {
                tx_dirty.receipts.insert(rec.call_id());
                self.completed_receipts.insert(rec.call_id(), rec.clone());
            }
            while self.completed_receipts.len() > MAX_COMPLETED_RECEIPTS {
                let Some(evicted_id) = self.completed_receipts.keys().copied().find(|id| {
                    !self
                        .threshold_accounting
                        .crls
                        .values()
                        .any(|v| v.call_id == *id)
                }) else {
                    break;
                };
                self.completed_receipts.remove(&evicted_id);
                tx_dirty.receipts.insert(evicted_id);
            }
        }
        for pool in [
            self.validator_pool_account,
            self.signer_pool_account,
            self.archive_pool_account,
            self.treasury_pool_account,
            self.insurance_pool_account,
        ] {
            tx_dirty.accounts.insert(pool);
        }
        if let Some(out) = dirty_out.as_deref_mut() {
            out.extend(tx_dirty);
        }

        let _ = simplex_slot;
        let _ = replay;
        let economic_epoch = effective_slot / EPOCH_BLOCKS;
        let note = format!("passkey-txs:{}", applied_txs.len());
        Ok(BlockSealInputs {
            canonical_header_digest: None,
            proposer_account,
            new_height,
            economic_epoch,
            timestamp_unix_ms,
            prev_block_hash,
            txs: applied_txs,
            gateway_fee: None,
            block_entropy,
            delivered_receipts,
            gas_minted: block_gas_minted,
            gas_consumed: block_gas_consumed,
            gas_refunded: block_gas_refunded,
            gas_mint_burned_uqtn: block_gas_mint_burned_uqtn,
            gas_mint_rate_uqtn: active_rate,
            reserve_rate_uqtn: active_reserve,
            emission_slots,
            settlement,
            randao_reveal,
            next_randao_commit,
            note,
        })
    }

    fn slash_validator_stake_on_staged<A: MapWrite<AccountId, PasskeyAccountState>>(
        g0: Option<&mut G0Header>,
        rows: &mut StakeRows<'_>,
        now: StakeTime,
        l2: bool,
        staged_accounts: &mut A,
        insurance_pool_account: AccountId,
        culprit: AccountId,
        bps: u64,
        block_slashed_uqtn: &mut u64,
        block_slash_burned_uqtn: &mut u64,
    ) -> Result<u64, String> {
        let Some(acct) = staged_accounts.map_get(&culprit) else {
            return Ok(0);
        };
        let (from_bond, from_unbonding, slash_uqtn, burned, to_insurance) =
            stake_slash_split(acct, bps, l2)?;
        if slash_uqtn == 0 {
            return Ok(0);
        }
        let new_ins = staged_accounts
            .map_get(&insurance_pool_account)
            .ok_or("insurance pool account missing")?
            .liquid_uqtn
            .checked_add(to_insurance)
            .ok_or("insurance pool overflow")?;
        let new_block_slashed = block_slashed_uqtn
            .checked_add(slash_uqtn)
            .ok_or("block slash sum overflow")?;
        let new_block_burn = block_slash_burned_uqtn
            .checked_add(burned)
            .ok_or("block slash burn overflow")?;
        if let Some(a) = staged_accounts.map_get_mut(&culprit) {
            a.apply_slash(g0, rows, now, l2, from_bond, from_unbonding)?;
        }
        staged_accounts
            .map_get_mut(&insurance_pool_account)
            .unwrap()
            .liquid_uqtn = new_ins;
        *block_slashed_uqtn = new_block_slashed;
        *block_slash_burned_uqtn = new_block_burn;
        Ok(slash_uqtn)
    }

    /// Slashes `bps` basis points of `culprit`'s slashable stake (`locked_bond + unbonding`) on
    /// staged block state (50% permanently burned, 50% credited to `INSURANCE_POOL`) and marks its
    /// `L2SignerRegistration` inactive while keeping `is_l2_signer = true` (preserving the 28-day
    /// unbonding cooldown).
    fn slash_account_on_staged<
        A: MapWrite<AccountId, PasskeyAccountState>,
        S: MapWrite<AccountId, L2SignerRegistration>,
    >(
        g0: Option<&mut G0Header>,
        rows: &mut StakeRows<'_>,
        now: StakeTime,
        l2: bool,
        staged_accounts: &mut A,
        staged_l2_signers: &mut S,
        insurance_pool_account: AccountId,
        culprit: AccountId,
        bps: u64,
        block_slashed_uqtn: &mut u64,
        block_slash_burned_uqtn: &mut u64,
    ) -> Result<u64, String> {
        if l2 {
            if let Some(reg) = staged_l2_signers.map_get_mut(&culprit) {
                reg.active = false;
            }
        }
        Self::slash_validator_stake_on_staged(
            g0,
            rows,
            now,
            l2,
            staged_accounts,
            insurance_pool_account,
            culprit,
            bps,
            block_slashed_uqtn,
            block_slash_burned_uqtn,
        )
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
        match &blk.gateway_fee {
            Some(fee) => {
                self.execute_fee_block(blk.pos_seal.proposer_account, fee.clone(), None, Some(blk))?;
            }
            None => {
                self.execute_tx_block(blk.pos_seal.proposer_account, blk.txs.clone(), Some(blk))?;
            }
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
                .is_some_and(|a| a.signer_bond() >= MIN_L2_SIGNER_BOND_UQTN);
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
    pub delegations: BTreeSet<(AccountId, AccountId)>,
    pub reserve_rate_votes: BTreeSet<AccountId>,
    pub certs: BTreeSet<Hash256>,
    pub identities: BTreeSet<String>,
    pub dacme_attestations: BTreeSet<Hash256>,
    pub l2_signers: BTreeSet<AccountId>,
    pub committee_epochs: BTreeSet<ThresholdKeySlot>,
    pub threshold_history: BTreeSet<ByteArray<32>>,
    pub new_fraud_slashes: BTreeSet<(ThresholdKeySlot, u64, u32, AccountId)>,
    pub staking_rewards: BTreeSet<AccountId>,
    pub syscalls: BTreeSet<u64>,
    pub receipts: BTreeSet<u64>,
    pub pending_sysop_indices: BTreeSet<u64>,
    pub beacon_buffer: BTreeSet<(u64, AccountId)>,
    pub beacon_entries: BTreeSet<Hash256>,
    pub vetkd_masters: BTreeSet<Hash256>,
    pub vetkd_directory_dirty: bool,
    pub ct_events: Vec<CtCertRecord>,
    pub mtc_entries: Vec<(MtcCaTrack, MtcLogEntry)>,
}

impl DirtyStateTracker {
    fn extend(&mut self, other: Self) {
        self.stake_rows.extend(other.stake_rows);
        self.app_rows.extend(other.app_rows);
        self.accounts.extend(other.accounts);
        self.delegations.extend(other.delegations);
        self.reserve_rate_votes.extend(other.reserve_rate_votes);
        self.certs.extend(other.certs);
        self.identities.extend(other.identities);
        self.dacme_attestations.extend(other.dacme_attestations);
        self.l2_signers.extend(other.l2_signers);
        self.committee_epochs.extend(other.committee_epochs);
        self.threshold_history.extend(other.threshold_history);
        self.new_fraud_slashes.extend(other.new_fraud_slashes);
        self.staking_rewards.extend(other.staking_rewards);
        self.syscalls.extend(other.syscalls);
        self.receipts.extend(other.receipts);
        self.pending_sysop_indices.extend(other.pending_sysop_indices);
        self.beacon_buffer.extend(other.beacon_buffer);
        self.beacon_entries.extend(other.beacon_entries);
        self.vetkd_masters.extend(other.vetkd_masters);
        self.vetkd_directory_dirty |= other.vetkd_directory_dirty;
        self.ct_events.extend(other.ct_events);
        self.mtc_entries.extend(other.mtc_entries);
    }
}

/// Maximum in-flight sequential transactions per sender accepted at lock-free mempool admission.
pub const MAX_MEMPOOL_NONCE_AHEAD: u64 = 64;

struct PreverifiedStage1Input {
    tx_digest: Hash256,
    tx_sig_ok: Option<(u64, CosePasskeyAlg)>,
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
/// carrying the unsealed block inputs and exact [`StateDelta`] ready for speculative `QtnStateDb`
/// and `CtMmb` merkleization (`RFC-002 §4.1`).
pub struct PreparedSimplexBlock {
    seal_inputs: BlockSealInputs,
    system_ops: Vec<SystemOp>,
    simplex_view_round: Option<u64>,
    delta: StateDelta,
    pending_syscalls_root: Hash256,
    total_active_stake_uqtn: u64,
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

    /// Seals a speculatively prepared Simplex block without needing a cloned `QuantumTrustChain` (`MT-01`).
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
        let tx_digests = block_tx_digests(i.new_height, &i.txs, i.gateway_fee.as_ref());
        let tx_merkle_root = compute_tx_subtree_root(&tx_digests);
        let receipts_root = compute_receipts_subtree_root(&i.delivered_receipts);
        let view_round = self.simplex_view_round.unwrap_or(0);
        let st = &i.settlement;
        let pos_seal = ServiceStakedPosSeal {
            proposer_account: i.proposer_account,
            epoch: i.economic_epoch,
            view_round,
            total_active_stake_uqtn: self.total_active_stake_uqtn,
            base_emission_uqtn: st.base_emission,
            randao_reveal: ByteArray::new(i.randao_reveal),
            next_randao_commit: ByteArray::new(i.next_randao_commit),
        };
        let accounting_root = FinalizedPublicBlock::compute_accounting_root(&BlockAccountingInputs {
            pos_seal: &pos_seal,
            tx_count: tx_digests.len(),
            gas_minted: i.gas_minted,
            gas_consumed: i.gas_consumed,
            gas_mint_burned_uqtn: i.gas_mint_burned_uqtn,
            insurance_overflow_burned_uqtn: st.insurance_overflow_burned_uqtn,
            burned_uqtn: st.burned_uqtn,
            burn_recycled_uqtn: st.burn_recycled_uqtn,
            validator_pool_uqtn: st.validator_pool_uqtn,
            signer_pool_uqtn: st.signer_pool_uqtn,
            archive_pool_uqtn: st.archive_pool_uqtn,
            treasury_pool_uqtn: st.treasury_pool_uqtn,
            insurance_pool_uqtn: st.insurance_pool_uqtn,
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
            total_supply_uqtn: st.new_total_supply,
            cumulative_burned_uqtn: st.new_cum_burned,
            total_gas_supply: self.total_gas_supply,
            gas_mint_rate_uqtn: i.gas_mint_rate_uqtn,
            reserve_rate_uqtn: i.reserve_rate_uqtn,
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
            gas_mint_rate_uqtn: i.gas_mint_rate_uqtn,
            reserve_rate_uqtn: i.reserve_rate_uqtn,
            total_gas_supply: self.total_gas_supply,
            gas_mint_burned_uqtn: i.gas_mint_burned_uqtn,
            insurance_overflow_burned_uqtn: st.insurance_overflow_burned_uqtn,
            burned_uqtn: st.burned_uqtn,
            burn_recycled_uqtn: st.burn_recycled_uqtn,
            validator_pool_uqtn: st.validator_pool_uqtn,
            signer_pool_uqtn: st.signer_pool_uqtn,
            archive_pool_uqtn: st.archive_pool_uqtn,
            treasury_pool_uqtn: st.treasury_pool_uqtn,
            insurance_pool_uqtn: st.insurance_pool_uqtn,
            total_supply_uqtn: st.new_total_supply,
            cumulative_burned_uqtn: st.new_cum_burned,
            pos_seal,
            fast_plane_finality_sig,
            delivered_receipts: i.delivered_receipts,
            timestamp_unix_ms: i.timestamp_unix_ms,
            gas_refunded: i.gas_refunded,
            emission_slots: i.emission_slots,
            txs: i.txs,
            system_ops,
            system_ops_root,
            gateway_fee: i.gateway_fee,
            block_entropy: i.block_entropy,
        };
        Ok((blk, self.delta))
    }
}

struct Stage4OverlayUndo {
    prev_beacon_roster: Option<BTreeSet<AccountId>>,
    prev_window: u64,
    stake_undo: crate::mtc_plants::OverlayMapDelta<StakeKey, StakeRow>,
    apps_undo: crate::mtc_plants::OverlayMapDelta<Hash256, crate::qvsp::AppValue>,
    prev_dacme_roster: Option<crate::qvsp::DacmeMap>,
    prev_qvsp: Option<crate::qvsp::QvspEconomics>,
    masters_undo: crate::mtc_plants::OverlayMapDelta<Hash256, VetKdMasterRecord>,
    smt_undo: crate::mtc_plants::CertRegistryUndo,
    accounts_undo: crate::mtc_plants::OverlayMapDelta<AccountId, PasskeyAccountState>,
    delegations_undo: crate::mtc_plants::OverlayMapDelta<(AccountId, AccountId), u64>,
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
    prev_fast_beacon: Hash256,
    prev_latest_strong_beacon: Hash256,
    prev_latest_strong_beacon_round: u64,
    prev_active_round_start_height: u64,
    prev_active_round_start_slot: u64,
    prev_receipts: BTreeMap<u64, Option<ThresholdSyscallReceipt>>,
}

impl Stage4OverlayUndo {
    fn rollback(self, c: &mut QuantumTrustChain) -> Result<(), String> {
        let smt_res = self.smt_undo.rollback(&mut c.cert_registry);
        c.accounts.apply(self.accounts_undo);
        self.delegations_undo.apply(&mut c.delegations);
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
        c.qvsp = self.prev_qvsp;
        self.masters_undo.apply(&mut c.vetkd_masters);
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
        c.cumulative_slashed_uqtn = self.prev_cum_slashed;
        c.pending_syscalls = self.prev_syscalls;
        c.total_liquid_and_locked_supply_uqtn = self.prev_supply;
        c.cumulative_burned_uqtn = self.prev_cum_burned;
        self.rewards_undo.rollback(&mut c.staking_rewards);
        self.beacon_buffer_undo.apply(&mut c.beacon_buffer);
        self.beacon_entries_undo.apply(&mut c.beacon_entries);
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
    total_liquid_and_locked_supply_uqtn: u64,
    cumulative_burned_uqtn: u64,
    cumulative_slashed_uqtn: u64,
    total_gas_supply: u64,
    cumulative_gas_minted: u64,
    cumulative_gas_consumed: u64,
    cumulative_gas_refunded: u64,
    gas_rate: GasRateState,
    emission_ema: EmissionEmaState,
    validator_carry_uqtn: u64,
    signer_carry_uqtn: u64,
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
    vetkd_directory: Option<VetKdDirectorySummary>,
}

/// Reversible `O(Δ)` undo token returned by [`QuantumTrustChain::apply_state_delta_reversible`] (`MT-01`, `R2-MT-01`).
pub struct SimplexStateUndo {
    prev_scalars: SimplexScalarUndo,
    mtc_undo: crate::mtc_plants::tiled_log::MtcDualTrackUndo,
    prev_accounts: BTreeMap<AccountId, Option<PasskeyAccountState>>,
    prev_delegations: BTreeMap<(AccountId, AccountId), Option<u64>>,
    prev_reserve_votes: BTreeMap<AccountId, Option<u64>>,
    prev_certs: BTreeMap<Hash256, (Option<CtCertRecord>, Option<String>)>,
    prev_cert_owners: BTreeMap<Vec<u8>, Option<AccountId>>,
    prev_identities: BTreeMap<String, Option<IdentityRegistration>>,
    prev_dacme: BTreeMap<Hash256, Option<u64>>,
    prev_l2_signers: BTreeMap<AccountId, Option<L2SignerRegistration>>,
    prev_committee_epochs: BTreeMap<ThresholdKeySlot, Option<CommitteeEpochState>>,
    prev_threshold_history: crate::threshold_history::History,
    added_fraud_slashes: Vec<(ThresholdKeySlot, u64, u32, AccountId)>,
    prev_staking_rewards: BTreeMap<AccountId, Option<StakingRewardBalance>>,
    prev_pending_syscalls: Vec<QueuedThresholdSyscall>,
    prev_completed_receipts: BTreeMap<u64, Option<ThresholdSyscallReceipt>>,
    prev_pending_system_ops: Vec<SystemOp>,
    prev_beacon_buffer: BTreeMap<(u64, AccountId), Option<BeaconSeedCommitmentRecord>>,
    prev_beacon_entries: BTreeMap<Hash256, Option<BeaconNamespaceEntry>>,
    prev_stake_rows: BTreeMap<StakeKey, Option<StakeRow>>,
    prev_g0: Option<Box<G0Header>>,
    prev_app_rows: BTreeMap<Hash256, Option<crate::qvsp::AppValue>>,
    prev_dacme_roster: Option<crate::qvsp::DacmeMap>,
    prev_qvsp: Option<crate::qvsp::QvspEconomics>,
    prev_vetkd_masters: BTreeMap<Hash256, Option<VetKdMasterRecord>>,
    pushed_summary: bool,
}

impl SimplexStateUndo {
    pub fn rollback(self, c: &mut QuantumTrustChain) -> Result<(), String> {
        if self.pushed_summary {
            c.block_summaries.pop();
        }
        let mtc_res = c
            .cert_registry
            .mtc_logs
            .rollback_dual_track_undo(self.mtc_undo);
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
        for (pair, opt) in self.prev_delegations {
            match opt {
                Some(v) => {
                    c.delegations.insert(pair, v);
                }
                None => {
                    c.delegations.remove(&pair);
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
        for (acct, opt) in self.prev_staking_rewards {
            match opt {
                Some(bal) => {
                    c.staking_rewards.pending.insert(acct, bal);
                }
                None => {
                    c.staking_rewards.pending.remove(&acct);
                }
            }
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
            match opt {
                Some(entry) => {
                    c.beacon_entries.insert(k, entry);
                }
                None => {
                    c.beacon_entries.remove(&k);
                }
            }
        }
        if let Some(pks) = self.prev_dacme_roster {
            c.dacme_attestor_pks = pks;
        }
        c.qvsp = self.prev_qvsp;
        c.staking_rewards.g0 = self.prev_g0;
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
        for (k, opt) in self.prev_vetkd_masters {
            match opt {
                Some(rec) => {
                    c.vetkd_masters.insert(k, rec);
                }
                None => {
                    c.vetkd_masters.remove(&k);
                }
            }
        }

        let s = self.prev_scalars;
        c.height = s.height;
        c.last_block_timestamp_ms = s.last_block_timestamp_ms;
        c.last_block_header_hash = s.last_block_header_hash;
        c.header_log_frontier = s.header_log_frontier;
        c.total_liquid_and_locked_supply_uqtn = s.total_liquid_and_locked_supply_uqtn;
        c.cumulative_burned_uqtn = s.cumulative_burned_uqtn;
        c.cumulative_slashed_uqtn = s.cumulative_slashed_uqtn;
        c.total_gas_supply = s.total_gas_supply;
        c.cumulative_gas_minted = s.cumulative_gas_minted;
        c.cumulative_gas_consumed = s.cumulative_gas_consumed;
        c.cumulative_gas_refunded = s.cumulative_gas_refunded;
        c.gas_rate = s.gas_rate;
        c.emission_ema = s.emission_ema;
        c.staking_rewards.validator_carry_uqtn = s.validator_carry_uqtn;
        c.staking_rewards.signer_carry_uqtn = s.signer_carry_uqtn;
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
        c.vetkd_directory = s.vetkd_directory;
        mtc_res
    }
}
