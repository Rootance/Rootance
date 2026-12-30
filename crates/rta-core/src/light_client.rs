//! Light-client verification of Clean-Slate `V8` unified state proofs (`RFC-002`) served by
//! `GET /chain/account/{id}/proof` and `GET /chain/state/proof`.
//!
//! A bundle is accepted only if all four links of the chain of custody hold:
//! 1. the state key derives deterministically via `Sha256("RTA-STATE-V8|<NS>|" || canonical_id)`
//!    and (for inclusion proofs) the decoded record hashes/matches the committed `StateDb` value,
//! 2. the `V8StateProof` (inclusion or adjacent-key exclusion) verifies against `stateRootHex`,
//! 3. the block header fields (`stateRootHex`, `blockMmbRootHex`, `ctMmbRootHex`, and accounting)
//!    recompute the `V8` `blockStateRootHex`, and
//! 4. the 43-of-64 fast-plane `BlockFinality` signature over `(height, block_state_root)` verifies
//!    under the consensus public key.

use crate::block::{
    verify_tx_inclusion_proof, CanonicalSysOpEntry, CanonicalTxEntry, CanonicalTxPayload,
    L1LandmarkAuthProof, L1LandmarkRecord, SimplexAncestryProof, SimplexHeader,
    SIMPLEX_HEADER_VERSION,
};
use crate::chain_kernel::{
    bft_quorum, derive_onchain_randomness, derive_strong_beacon_round_randomness, AccountId,
    AccountState, FinalizedPublicBlock, SignedPasskeyTx, StateRootInputs, SystemPrimitivePayload,
};
use crate::committee::{
    derive_simplex_namespace, rta_simplex_vote_payload, RTA_COMMONWARE_MLDSA65_CTX,
};
use crate::fast_plane::{ConsensusBlockSignature, ConsensusPublicKey, ConsensusPurpose};
use crate::mtc_plants::{evaluate_subtree_inclusion_proof, Hash256};
use crate::ring::{ct_eq_bytes, PK_BYTES, SIG_BYTES};
use crate::state_delta::{
    acct_state_key, beacon_round_state_key, decode_state_db_entry, global_state_key,
    tsa_digest_state_key, verify_standalone_v8_state_proof, BeaconNamespaceEntry,
    DecodedStateEntry, StrongBeaconRecord, V8StateProof,
};
use crate::system_ops::SystemOp;
use crate::wire_codec::{self, WireFormat};
use cbor2::Cbor;
use fips204::traits::Verifier as FipsVerifier;
use serde_bytes::{ByteArray, ByteBuf};
use serde_json::Value;
use sha2::Sha256;
use std::collections::BTreeSet;

/// A successfully verified account proof.
#[derive(Clone, Debug)]
pub struct VerifiedAccountProof {
    pub account: AccountState,
    pub chain_id: String,
    pub height: u64,
    pub timestamp_unix_ms: u64,
    pub state_root: Hash256,
    pub block_state_root: Hash256,
    pub consensus_pk_digest: Hash256,
    /// `false` = the consensus key was taken from the bundle itself (trust on first use).
    pub consensus_pk_pinned: bool,
}

/// A successfully verified unified `V8` state inclusion or exclusion proof.
#[derive(Clone, Debug)]
pub struct VerifiedV8StateProof {
    pub state_key: Hash256,
    pub entry: Option<DecodedStateEntry>,
    pub chain_id: String,
    pub height: u64,
    pub timestamp_unix_ms: u64,
    pub state_root: Hash256,
    pub block_state_root: Hash256,
    pub consensus_pk_digest: Hash256,
    pub consensus_pk_pinned: bool,
}

/// Verifies an account-proof bundle (`GET /chain/account/{id}/proof` or `/rpc/account/{id}/proof`)
/// encoded in either `application/json` or `application/cbor`.
pub fn verify_account_proof_wire(
    format: WireFormat,
    raw: &[u8],
    expected_account: Option<&AccountId>,
    trust: &SimplexVerifierTrust<'_>,
) -> Result<VerifiedAccountLookupProof, String> {
    let env: AccountProofResponse =
        wire_codec::decode(format, raw).map_err(|e| format!("ACCOUNT_PROOF_MALFORMED: {e}"))?;
    env.verify(expected_account, trust)
}

/// Verifies an account-proof JSON value (`GET /chain/account/{id}/proof`).
pub fn verify_account_proof_json(
    bundle: &Value,
    expected_account: Option<&AccountId>,
    pinned_consensus_pk_digest: Option<&Hash256>,
) -> Result<VerifiedAccountProof, String> {
    let env: AccountProofResponse = wire_codec::from_json_value(bundle.clone())
        .map_err(|e| format!("ACCOUNT_PROOF_MALFORMED: {e}"))?;
    env.verify_existing(expected_account, pinned_consensus_pk_digest)
}

/// Verifies a unified `V8` / `Simplex` state inclusion or exclusion proof bundle
/// (`GET /chain/state/proof/{key}` or `/rpc/state/proof/{key}`) in JSON or CBOR.
pub fn verify_state_proof_wire(
    format: WireFormat,
    raw: &[u8],
    expected_state_key: Option<&Hash256>,
    trust: &SimplexVerifierTrust<'_>,
) -> Result<VerifiedV8StateProof, String> {
    let env: StateProofEnvelope =
        wire_codec::decode(format, raw).map_err(|e| format!("V8_STATE_PROOF_MALFORMED: {e}"))?;
    env.verify_entry(expected_state_key, trust)
}

/// Verifies a unified `V8` / `Simplex` state inclusion or exclusion proof JSON bundle.
pub fn verify_v8_state_proof_json(
    bundle: &Value,
    expected_state_key: Option<&Hash256>,
    pinned_consensus_pk_digest: Option<&Hash256>,
) -> Result<VerifiedV8StateProof, String> {
    let env: StateProofEnvelope = wire_codec::from_json_value(bundle.clone())
        .map_err(|e| format!("V8_STATE_PROOF_MALFORMED: {e}"))?;
    let trust = SimplexVerifierTrust {
        allow_unpinned: pinned_consensus_pk_digest.is_none(),
        pinned_validator_set_digest: pinned_consensus_pk_digest,
        ..Default::default()
    };
    env.verify_entry(expected_state_key, &trust)
}

/// Verify the standalone or Simplex `K0` directory in JSON or CBOR against [`SimplexVerifierTrust`].
pub fn verify_tkd_legacy_key_status_wire(
    format: WireFormat,
    raw: &[u8],
    chain: &str,
    minimum_height: u64,
    trust: &SimplexVerifierTrust<'_>,
    expected_key: &Hash256,
) -> Result<(u64, bool, crate::pq_tkd::ValidatedTkdMpk), String> {
    let resp: TkdKeysResponse =
        wire_codec::decode(format, raw).map_err(|e| format!("TKD_KEYS_DECODE_FAILED: {e}"))?;
    resp.verify_legacy_key_status(chain, minimum_height, trust, expected_key)
}

/// Verify the standalone or Simplex `K0` directory JSON response against [`SimplexVerifierTrust`].
pub fn verify_tkd_legacy_key_status_json_with_trust(
    bundle: &Value,
    chain: &str,
    minimum_height: u64,
    trust: &SimplexVerifierTrust<'_>,
    expected_key: &Hash256,
) -> Result<(u64, bool, crate::pq_tkd::ValidatedTkdMpk), String> {
    let resp: TkdKeysResponse = wire_codec::from_json_value(bundle.clone())
        .map_err(|e| format!("TKD_KEYS_DECODE_FAILED: {e}"))?;
    resp.verify_legacy_key_status(chain, minimum_height, trust, expected_key)
}

/// Verify the standalone or Simplex `K0` directory against a full [`SimplexVerifierTrust`] context.
pub fn verify_tkd_legacy_key_json_with_trust(
    bundle: &Value,
    chain: &str,
    minimum_height: u64,
    trust: &SimplexVerifierTrust<'_>,
    expected_key: &Hash256,
) -> Result<(u64, crate::pq_tkd::ValidatedTkdMpk), String> {
    let (height, _retired, mpk) = verify_tkd_legacy_key_status_json_with_trust(
        bundle,
        chain,
        minimum_height,
        trust,
        expected_key,
    )?;
    Ok((height, mpk))
}

/// Verify the standalone or Simplex `K0` directory against a pinned consensus key / validator-set digest.
pub fn verify_tkd_legacy_key_json(
    bundle: &Value,
    chain: &str,
    minimum_height: u64,
    pinned_consensus_pk_digest: &Hash256,
    expected_key: &Hash256,
) -> Result<(u64, crate::pq_tkd::ValidatedTkdMpk), String> {
    let trust = SimplexVerifierTrust {
        pinned_validator_set_digest: Some(pinned_consensus_pk_digest),
        ..Default::default()
    };
    verify_tkd_legacy_key_json_with_trust(bundle, chain, minimum_height, &trust, expected_key)
}

/// Verifies a finalized state proof for the bounded on-chain multi-master `PQ-TKD`
/// directory (`GET /pki/tkd/keys`) in JSON or CBOR against `trust`.
pub fn verify_tkd_directory_wire(
    format: WireFormat,
    raw: &[u8],
    chain: &str,
    minimum_height: u64,
    trust: &SimplexVerifierTrust<'_>,
) -> Result<(u64, crate::state_delta::TkdDirectorySummary), String> {
    let resp: TkdKeysResponse =
        wire_codec::decode(format, raw).map_err(|e| format!("TKD_KEYS_DECODE_FAILED: {e}"))?;
    resp.verify_directory(chain, minimum_height, trust)
}

/// Verifies a finalized state proof for the bounded on-chain multi-master `PQ-TKD`
/// directory (`GET /pki/tkd/keys`) against `trust`.
pub fn verify_tkd_directory_json_with_trust(
    bundle: &Value,
    chain: &str,
    minimum_height: u64,
    trust: &SimplexVerifierTrust<'_>,
) -> Result<(u64, crate::state_delta::TkdDirectorySummary), String> {
    let resp: TkdKeysResponse = wire_codec::from_json_value(bundle.clone())
        .map_err(|e| format!("TKD_KEYS_DECODE_FAILED: {e}"))?;
    resp.verify_directory(chain, minimum_height, trust)
}

/// Verifies a finalized state proof for the bounded on-chain multi-master `PQ-TKD`
/// directory (`GET /pki/tkd/keys`) against a pinned validator-set / consensus key digest.
pub fn verify_tkd_directory_json(
    bundle: &Value,
    chain: &str,
    minimum_height: u64,
    pinned_consensus_pk_digest: &Hash256,
) -> Result<(u64, crate::state_delta::TkdDirectorySummary), String> {
    let trust = SimplexVerifierTrust {
        pinned_validator_set_digest: Some(pinned_consensus_pk_digest),
        ..Default::default()
    };
    verify_tkd_directory_json_with_trust(bundle, chain, minimum_height, &trust)
}

/// A proven identity key may remain usable for existing envelopes after rotation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AppMasterUse {
    Encrypt,
    Extract,
}

pub type VerifiedTkdMaster = (
    u64,
    crate::state_delta::TkdMasterRecord,
    crate::pq_tkd::ValidatedTkdMpk,
);

/// Require pinned finality and the identity directory at the very same state root (JSON or CBOR).
pub fn verify_app_master_wire(
    format: WireFormat,
    raw: &[u8],
    chain: &str,
    minimum_height: u64,
    trust: &SimplexVerifierTrust<'_>,
    expected_key: &Hash256,
    usage: AppMasterUse,
) -> Result<VerifiedTkdMaster, String> {
    let resp: TkdKeysResponse =
        wire_codec::decode(format, raw).map_err(|e| format!("TKD_KEYS_DECODE_FAILED: {e}"))?;
    resp.verify_app_master(chain, minimum_height, trust, expected_key, usage)
}

/// Require pinned finality and the identity directory at the very same state root.
pub fn verify_app_master_json_with_trust(
    bundle: &Value,
    chain: &str,
    minimum_height: u64,
    trust: &SimplexVerifierTrust<'_>,
    expected_key: &Hash256,
    usage: AppMasterUse,
) -> Result<VerifiedTkdMaster, String> {
    let resp: TkdKeysResponse = wire_codec::from_json_value(bundle.clone())
        .map_err(|e| format!("TKD_KEYS_DECODE_FAILED: {e}"))?;
    resp.verify_app_master(chain, minimum_height, trust, expected_key, usage)
}

/// Verifies a finalized state proof for a specific registered `PQ-TKD` master key record
/// (`GET /pki/tkd/keys/{keyId}`) in JSON or CBOR against `trust`.
pub fn verify_tkd_master_wire(
    format: WireFormat,
    raw: &[u8],
    chain: &str,
    minimum_height: u64,
    trust: &SimplexVerifierTrust<'_>,
    expected_key: &Hash256,
) -> Result<VerifiedTkdMaster, String> {
    let resp: TkdKeysResponse =
        wire_codec::decode(format, raw).map_err(|e| format!("TKD_KEYS_DECODE_FAILED: {e}"))?;
    resp.verify_master(chain, minimum_height, trust, expected_key)
}

/// Verifies a finalized state proof for a specific registered `PQ-TKD` master key record
/// (`GET /pki/tkd/keys/{keyId}`) against `trust`.
pub fn verify_tkd_master_json_with_trust(
    bundle: &Value,
    chain: &str,
    minimum_height: u64,
    trust: &SimplexVerifierTrust<'_>,
    expected_key: &Hash256,
) -> Result<VerifiedTkdMaster, String> {
    let resp: TkdKeysResponse = wire_codec::from_json_value(bundle.clone())
        .map_err(|e| format!("TKD_KEYS_DECODE_FAILED: {e}"))?;
    resp.verify_master(chain, minimum_height, trust, expected_key)
}

/// Verifies a finalized state proof for a specific registered `PQ-TKD` master key record
/// (`GET /pki/tkd/keys/{keyId}`) against a pinned validator-set / consensus key digest.
pub fn verify_tkd_master_json(
    bundle: &Value,
    chain: &str,
    minimum_height: u64,
    pinned_consensus_pk_digest: &Hash256,
    expected_key: &Hash256,
) -> Result<VerifiedTkdMaster, String> {
    let trust = SimplexVerifierTrust {
        pinned_validator_set_digest: Some(pinned_consensus_pk_digest),
        ..Default::default()
    };
    verify_tkd_master_json_with_trust(bundle, chain, minimum_height, &trust, expected_key)
}

/// Wire-compatible pure-Rust mirror of `rta_node::consensus_node::SimplexBlock` allowing
/// offline verification of multi-host `simplex-mldsa65-v1` finality proofs in `rta-core` and
/// `rta-cli` with **zero** `commonware-*` dependencies (`R2-TB-04`, `B10`, `B11`).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct PortableSimplexBlock {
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
    pub system_ops: Vec<SystemOp>,
    #[cbor(key = 11)]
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
    #[cbor(key = 16)]
    #[serde(default)]
    pub latest_strong_beacon: ByteArray<32>,
    #[cbor(key = 17)]
    #[serde(default)]
    pub latest_strong_beacon_round: u64,
    #[cbor(key = 18)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settled_strong_beacon: Option<StrongBeaconRecord>,
    /// Authoritative `chain_id` committed inside the finalized Simplex block digest (`R2-TB-04`).
    #[cbor(key = 19)]
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub chain_id: String,
}

impl PortableSimplexBlock {
    /// Exact SHA-256 commitment matching `SimplexBlock::digest()` (`"RTA-SIMPLEX-BLOCK-V1|" || cbor`).
    pub fn digest_of_raw_cbor(raw_cbor: &[u8]) -> Hash256 {
        use sha2::Digest;
        let mut h = Sha256::new();
        h.update(b"RTA-SIMPLEX-BLOCK-V1|");
        h.update(raw_cbor);
        h.finalize().into()
    }
}

/// Computes the canonical `SHA3-256` trust-pin digest over a sorted multi-host L1 Simplex
/// validator set (`"RTA-SIMPLEX-VALIDATOR-SET-V1|" || n_be32 || pk_0 || ... || pk_{n-1}`).
pub fn compute_simplex_validator_set_digest(sorted_pks: &[[u8; PK_BYTES]]) -> Hash256 {
    use sha3::{Digest, Sha3_256};
    let mut h = Sha3_256::new();
    h.update(b"RTA-SIMPLEX-VALIDATOR-SET-V1|");
    h.update((sorted_pks.len() as u32).to_be_bytes());
    for pk in sorted_pks {
        h.update(pk);
    }
    h.finalize().into()
}

fn encode_commonware_varint_u64(mut val: u64, out: &mut Vec<u8>) {
    while val >= 0x80 {
        out.push(((val as u8) & 0x7F) | 0x80);
        val >>= 7;
    }
    out.push(val as u8);
}

/// Offline verification result for `GET /chain/randomness/{latest,{height},round/{round}}`
/// across both standalone `V8` and multi-host 3-tier Simplex finality.
#[derive(Clone, Debug)]
pub struct VerifiedRandomnessBeaconProof {
    pub kind: String,
    pub chain_id: String,
    pub height: u64,
    /// Height of the finalizing / proof-carrying block (may be `>= height` for `"round"` queries).
    pub proof_height: u64,
    pub timestamp_unix_ms: u64,
    pub fast_beacon: Hash256,
    pub latest_strong_beacon: Hash256,
    pub strong_beacon_round: u64,
    /// `true` when `latest_strong_beacon` & `strong_beacon_round` are cryptographically proven
    /// at `height` (always `true` for `"latest"` / `"round"` / Simplex; may be `false` for
    /// historical standalone `"height"` proofs without archived GLOBAL state proof).
    pub strong_beacon_verified: bool,
    /// `true` if a `"round"` record failed the `min_contributors` threshold (`R2-TB-03`).
    pub weak: bool,
    pub contributor_count: Option<u32>,
    pub min_contributors: Option<u32>,
    pub derived_randomness: Option<Hash256>,
    pub state_root: Hash256,
    pub block_state_root: Hash256,
    pub consensus_pk_digest: Hash256,
    pub consensus_pk_pinned: bool,
}

/// Offline verification result for `POST /pki/tsa/timestamp` and `GET /pki/tsa/timestamp/{digest}` tokens.
#[derive(Clone, Debug)]
pub struct VerifiedTimestampToken {
    pub digest: Hash256,
    pub submitter: AccountId,
    pub anchored_height: u64,
    pub anchored_timestamp_unix_ms: u64,
    pub fast_beacon: Hash256,
    pub latest_strong_beacon: Hash256,
    pub chain_id: String,
    pub proven_at_height: u64,
    pub state_root: Hash256,
    pub block_state_root: Hash256,
    pub consensus_pk_digest: Hash256,
    pub consensus_pk_pinned: bool,
}

/// Verifies a randomness beacon proof (`GET /chain/randomness/*` or `/rpc/randomness/*`)
/// encoded in either `application/json` or `application/cbor`.
pub fn verify_randomness_beacon_proof_wire(
    format: WireFormat,
    raw: &[u8],
    trust: &SimplexVerifierTrust<'_>,
    derive_domain_and_context: Option<(&str, &[u8])>,
) -> Result<VerifiedRandomnessBeaconProof, String> {
    let env: BeaconProofEnvelope =
        wire_codec::decode(format, raw).map_err(|e| format!("BEACON_PROOF_MALFORMED: {e}"))?;
    env.verify(trust, derive_domain_and_context)
}

/// Verifies a randomness beacon proof JSON value (`GET /chain/randomness/*` or `/rpc/randomness/*`).
pub fn verify_randomness_beacon_proof_json(
    bundle: &Value,
    pinned_consensus_pk_digest: Option<&Hash256>,
    derive_domain_and_context: Option<(&str, &[u8])>,
) -> Result<VerifiedRandomnessBeaconProof, String> {
    let env: BeaconProofEnvelope = wire_codec::from_json_value(bundle.clone())
        .map_err(|e| format!("BEACON_PROOF_MALFORMED: {e}"))?;
    let trust = SimplexVerifierTrust {
        allow_unpinned: pinned_consensus_pk_digest.is_none(),
        pinned_validator_set_digest: pinned_consensus_pk_digest,
        ..Default::default()
    };
    env.verify(&trust, derive_domain_and_context)
}

/// Closed-fail variant of [`verify_randomness_beacon_proof_json`] requiring an explicit pinned
/// 32-byte consensus key / validator-set digest (never accepts TOFU/unpinned bundles).
pub fn verify_randomness_beacon_proof_json_pinned(
    bundle: &Value,
    pinned_consensus_pk_digest: &Hash256,
    derive_domain_and_context: Option<(&str, &[u8])>,
) -> Result<VerifiedRandomnessBeaconProof, String> {
    let env: BeaconProofEnvelope = wire_codec::from_json_value(bundle.clone())
        .map_err(|e| format!("BEACON_PROOF_MALFORMED: {e}"))?;
    let trust = SimplexVerifierTrust {
        allow_unpinned: false,
        pinned_validator_set_digest: Some(pinned_consensus_pk_digest),
        ..Default::default()
    };
    let verified = env.verify(&trust, derive_domain_and_context)?;
    if !verified.consensus_pk_pinned {
        return Err("BEACON_PROOF_UNPINNED".into());
    }
    Ok(verified)
}

/// Computes `SHA3-256(data)` for offline CLI document hashing (`POST /pki/tsa/timestamp`).
pub fn sha3_256_digest(data: &[u8]) -> Hash256 {
    use sha3::{Digest, Sha3_256};
    Sha3_256::digest(data).into()
}

/// Verifies a PQ Timestamp Authority token (`POST /pki/tsa/timestamp`, `GET /pki/tsa/timestamp/{digest}`,
/// or multi-host `GET /rpc/tsa/{digest}`) encoded in either `application/json` or `application/cbor`.
pub fn verify_timestamp_token_wire(
    format: WireFormat,
    raw: &[u8],
    expected_digest: Option<&Hash256>,
    trust: &SimplexVerifierTrust<'_>,
) -> Result<VerifiedTimestampToken, String> {
    let env: TimestampTokenEnvelope =
        wire_codec::decode(format, raw).map_err(|e| format!("TSA_TOKEN_MALFORMED: {e}"))?;
    env.verify(expected_digest, trust)
}

/// Verifies a PQ Timestamp Authority token JSON value.
pub fn verify_timestamp_token_json(
    bundle: &Value,
    expected_digest: Option<&Hash256>,
    pinned_consensus_pk_digest: Option<&Hash256>,
) -> Result<VerifiedTimestampToken, String> {
    let env: TimestampTokenEnvelope = wire_codec::from_json_value(bundle.clone())
        .map_err(|e| format!("TSA_TOKEN_MALFORMED: {e}"))?;
    let trust = SimplexVerifierTrust {
        allow_unpinned: pinned_consensus_pk_digest.is_none(),
        pinned_validator_set_digest: pinned_consensus_pk_digest,
        ..Default::default()
    };
    env.verify(expected_digest, &trust)
}

/// Closed-fail variant of [`verify_timestamp_token_json`] requiring an explicit pinned
/// 32-byte consensus key / validator-set digest (never accepts TOFU/unpinned tokens).
pub fn verify_timestamp_token_json_pinned(
    bundle: &Value,
    expected_digest: Option<&Hash256>,
    pinned_consensus_pk_digest: &Hash256,
) -> Result<VerifiedTimestampToken, String> {
    let env: TimestampTokenEnvelope = wire_codec::from_json_value(bundle.clone())
        .map_err(|e| format!("TSA_TOKEN_MALFORMED: {e}"))?;
    let trust = SimplexVerifierTrust {
        allow_unpinned: false,
        pinned_validator_set_digest: Some(pinned_consensus_pk_digest),
        ..Default::default()
    };
    let verified = env.verify(expected_digest, &trust)?;
    if !verified.consensus_pk_pinned {
        return Err("TSA_TOKEN_UNPINNED".into());
    }
    Ok(verified)
}

// =========================================================================
// Wave L1-3 (`RFC-004` §4.2): Three-Tier Offline Proof Envelopes (`Accept: application/cbor`)
//   1. `"simplex-landmark"` — `0` signatures, `0` STARKs, `~1.0–1.3 KB` CBOR, `< 5 µs` verify!
//   2. `"simplex-stark"`    — `1` 58-query Proven Johnson-Bound `FinalityAggregateAir` STARK (`< 8 ms`).
//   3. `"simplex-mldsa65"`  — `43` attributable `ML-DSA-65` sigs (supports pinned validator set, `0 B` PK list).
// =========================================================================

/// Client-cached `80 B` trusted L1 Landmark anchor (`GET /chain/tlog/landmarks`).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct TrustedLandmarkAnchor {
    #[cbor(key = 1)]
    pub chain_id: String,
    #[cbor(key = 2)]
    pub landmark_id: u64,
    #[cbor(key = 3)]
    pub tree_size: u64,
    #[cbor(key = 4)]
    pub post_header_log_root: ByteArray<32>,
}

impl TrustedLandmarkAnchor {
    /// Verifies in `< 5 µs` (`0` signatures!) that `target_header` (`1 <= H <= tree_size`) is
    /// committed inside `self.post_header_log_root`.
    pub fn verify_target_header(
        &self,
        target_header: &SimplexHeader,
        inclusion_proof: &[u8],
    ) -> Result<(), String> {
        if target_header.version != SIMPLEX_HEADER_VERSION {
            return Err("SIMPLEX_LANDMARK_UNSUPPORTED_HEADER_VERSION".into());
        }
        if target_header.chain_id != self.chain_id {
            return Err("SIMPLEX_LANDMARK_CHAIN_ID_MISMATCH".into());
        }
        if target_header.height == 0 || target_header.height > self.tree_size {
            return Err("SIMPLEX_LANDMARK_TARGET_HEIGHT_OUT_OF_RANGE".into());
        }
        let root = evaluate_subtree_inclusion_proof(
            0,
            self.tree_size,
            target_header.height - 1,
            &target_header.header_leaf_hash(),
            inclusion_proof,
        )
        .map_err(|e| format!("SIMPLEX_LANDMARK_INCLUSION_INVALID: {e}"))?;
        if !ct_eq_bytes(&root, &*self.post_header_log_root) {
            return Err("SIMPLEX_LANDMARK_HEADER_LOG_ROOT_MISMATCH".into());
        }
        Ok(())
    }
}

/// Cryptographically verifies a published [`L1LandmarkRecord`] against either a pinned
pub use rta_zk::FinalityCheckpointStatement;

/// Computes the 32-byte light-client WOTS validator-set trust anchor binding both the raw
/// Poseidon2 `validator_merkle_root` and the exact active `validator_count` (`1..=256`).
pub fn compute_simplex_wots_anchor(
    validator_merkle_root: &Hash256,
    validator_count: u32,
) -> Hash256 {
    rta_zk::compute_wots_validator_set_anchor(validator_merkle_root, validator_count)
}

/// Verifies a standalone [`L1LandmarkRecord`] offline against either a pinned 32-byte
/// `wots_validator_set_root` (`L1LandmarkAuthProof::Stark`) or a pinned sorted `validator_pks`
/// roster (`L1LandmarkAuthProof::QuorumCert`), returning a reusable [`TrustedLandmarkAnchor`].
pub fn verify_l1_landmark_record(
    record: &L1LandmarkRecord,
    validator_pks: Option<&[[u8; PK_BYTES]]>,
    pinned_wots_validator_root: Option<&Hash256>,
) -> Result<TrustedLandmarkAnchor, String> {
    record.verify_frontier_step()?;
    if let Some(pks) = validator_pks {
        if pks.is_empty() || pks.len() > 256 || pks.windows(2).any(|w| w[0] >= w[1]) {
            return Err("L1_LANDMARK_INVALID_VALIDATOR_SET".into());
        }
        if !matches!(&record.auth, L1LandmarkAuthProof::QuorumCert { certified_epoch, .. } if *certified_epoch != record.epoch)
            && record.header.proposer_validator_idx as usize >= pks.len()
        {
            return Err("L1_LANDMARK_PROPOSER_OUT_OF_RANGE".into());
        }
    }
    match &record.auth {
        L1LandmarkAuthProof::Stark {
            statement,
            stark_proof,
        } => {
            let pin =
                pinned_wots_validator_root.ok_or("L1_LANDMARK_MISSING_WOTS_VALIDATOR_SET_ROOT")?;
            if !(1..=8).contains(&statement.tree_depth) {
                return Err("L1_LANDMARK_INVALID_TREE_DEPTH".into());
            }
            let capacity = 1usize << statement.tree_depth;
            let stmt_count = statement.validator_count as usize;
            if stmt_count == 0 || stmt_count > 256 {
                return Err("L1_LANDMARK_INVALID_VALIDATOR_COUNT".into());
            }
            if let Some(pks) = validator_pks {
                if pks.len() != stmt_count {
                    return Err("L1_LANDMARK_VALIDATOR_COUNT_MISMATCH".into());
                }
            }
            let expected_anchor = rta_zk::compute_wots_validator_set_anchor(
                &statement.validator_set_root,
                statement.validator_count,
            );
            if !ct_eq_bytes(pin, &expected_anchor) {
                return Err("L1_LANDMARK_UNTRUSTED_WOTS_VALIDATOR_SET_ROOT".into());
            }
            if (record.header.proposer_validator_idx as usize) >= stmt_count {
                return Err("L1_LANDMARK_PROPOSER_OUT_OF_RANGE".into());
            }
            if stmt_count.next_power_of_two().max(2) != capacity
                || (statement.quorum_threshold as usize) < bft_quorum(stmt_count)
                || (statement.quorum_threshold as usize) > stmt_count
            {
                return Err("L1_LANDMARK_INVALID_QUORUM".into());
            }
            let expected_slot =
                rta_zk::landmark_checkpoint_slot(record.epoch, record.epoch_landmark_idx);
            if statement.checkpoint_slot != expected_slot
                || statement.epoch_landmark_idx != record.epoch_landmark_idx
                || statement.slot_tree_depth != rta_zk::WOTS_SLOT_TREE_DEPTH
            {
                return Err("L1_LANDMARK_STARK_SLOT_BINDING_MISMATCH".into());
            }
            let expected_digest = rta_zk::compute_landmark_checkpoint_digest(
                &record.header.chain_id,
                record.epoch,
                record.landmark_id,
                record.epoch_landmark_idx,
                record.tree_size,
                &record.header.simplex_digest(),
                &record.post_header_log_root,
                &record.header.state_root,
                &record.header.ct_mmb_root,
                &record.header.latest_strong_beacon,
                &statement.validator_set_root,
            );
            if !ct_eq_bytes(&expected_digest, &*statement.checkpoint_digest) {
                return Err("L1_LANDMARK_STARK_CHECKPOINT_DIGEST_MISMATCH".into());
            }
            rta_zk::verify_finality_aggregate(statement, stark_proof)?;
        }
        L1LandmarkAuthProof::QuorumCert {
            certified_epoch,
            certified_view,
            certified_parent_view,
            certified_digest,
            ancestry_proof,
            signatures,
        } => {
            let pks = validator_pks
                .ok_or("L1_LANDMARK_MISSING_PINNED_VALIDATOR_PKS_FOR_QUORUM_CERT")?;
            if let Some(anc) = ancestry_proof {
                if (anc.certified_header.proposer_validator_idx as usize) >= pks.len()
                    || anc.certified_header.view <= anc.certified_header.parent_view
                {
                    return Err("L1_LANDMARK_CERTIFIED_HEADER_INVALID".into());
                }
                anc.verify_target(&record.header)?;
                if !ct_eq_bytes(&anc.certified_header.simplex_digest(), &**certified_digest)
                    || anc.certified_header.epoch != *certified_epoch
                    || anc.certified_header.view != *certified_view
                    || anc.certified_header.parent_view != *certified_parent_view
                {
                    return Err("L1_LANDMARK_CERTIFIED_SUBJECT_MISMATCH".into());
                }
            } else if !ct_eq_bytes(&record.header.simplex_digest(), &**certified_digest)
                || record.header.epoch != *certified_epoch
                || record.header.view != *certified_view
                || record.header.parent_view != *certified_parent_view
            {
                return Err("L1_LANDMARK_DIRECT_SUBJECT_MISMATCH".into());
            }
            verify_raw_simplex_quorum_signatures(
                &record.header.chain_id,
                pks,
                *certified_epoch,
                *certified_view,
                *certified_parent_view,
                certified_digest,
                signatures,
            )?;
        }
    }
    Ok(TrustedLandmarkAnchor {
        chain_id: record.header.chain_id.clone(),
        landmark_id: record.landmark_id,
        tree_size: record.tree_size,
        post_header_log_root: record.post_header_log_root,
    })
}

#[allow(clippy::too_many_arguments)]
fn verify_raw_simplex_quorum_signatures(
    chain_id: &str,
    raw_pks: &[[u8; PK_BYTES]],
    epoch: u64,
    view: u64,
    parent_view: u64,
    certified_digest: &[u8; 32],
    signatures: &[(u16, ByteBuf)],
) -> Result<(), String> {
    if chain_id.is_empty() {
        return Err("SIMPLEX_PROOF_MALFORMED: missing chain_id".into());
    }
    let mut parsed_pks = Vec::with_capacity(raw_pks.len());
    for (i, raw) in raw_pks.iter().enumerate() {
        let pk = crate::chain_kernel::cached_ml_dsa_65_pk(raw)
            .map_err(|_| format!("SIMPLEX_PROOF_MALFORMED: validator PK[{i}] invalid"))?;
        parsed_pks.push(pk);
    }
    let val_set_digest = compute_simplex_validator_set_digest(raw_pks);
    let mut finalize_ns = derive_simplex_namespace(chain_id, &val_set_digest, None);
    finalize_ns.extend_from_slice(b"_FINALIZE");
    let mut msg = Vec::with_capacity(64);
    encode_commonware_varint_u64(epoch, &mut msg);
    encode_commonware_varint_u64(view, &mut msg);
    encode_commonware_varint_u64(parent_view, &mut msg);
    msg.extend_from_slice(certified_digest);

    let required_quorum = bft_quorum(parsed_pks.len());
    let mut seen = BTreeSet::new();
    for (idx_u16, sig_buf) in signatures {
        let idx = *idx_u16 as usize;
        if idx >= parsed_pks.len() {
            return Err(format!("SIMPLEX_PROOF_INVALID: signerIndex {idx} out of bounds"));
        }
        if !seen.insert(idx) {
            return Err(format!("SIMPLEX_PROOF_INVALID: duplicate signerIndex {idx}"));
        }
        let sig_arr: [u8; SIG_BYTES] = sig_buf
            .as_slice()
            .try_into()
            .map_err(|_| "SIMPLEX_PROOF_MALFORMED: signature must be 3309 B".to_string())?;
        if !crate::ring::sig_within_sample_in_ball_limit(&sig_arr) {
            return Err(format!(
                "SIMPLEX_PROOF_INVALID: signature for validator {idx} exceeds 256 B SampleInBall bound"
            ));
        }
        let payload = rta_simplex_vote_payload(&finalize_ns, idx as u32, &msg);
        if !parsed_pks[idx].verify(&payload, &sig_arr, RTA_COMMONWARE_MLDSA65_CTX) {
            return Err(format!(
                "SIMPLEX_PROOF_INVALID: ML-DSA-65 finality signature failed for validator {idx}"
            ));
        }
    }
    if seen.len() < required_quorum {
        return Err(format!(
            "SIMPLEX_PROOF_INVALID: insufficient quorum {}/{}",
            seen.len(),
            required_quorum
        ));
    }
    Ok(())
}

/// Three-tier binary CBOR finality authentication envelope (`Accept: application/cbor`, `RFC-004` §4.2).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub enum SimplexProofAuthCbor {
    /// Tier 1 (`"simplex-landmark"`): `0` signatures, `0` STARKs, `< 5 µs` verification!
    Landmark {
        #[cbor(key = 1)]
        landmark_id: u64,
        #[cbor(key = 2)]
        landmark_tree_size: u64,
        #[cbor(key = 3)]
        inclusion_proof: ByteBuf,
    },
    /// Tier 2 (`"simplex-stark"`): single 58-query Proven Johnson-Bound Landmark STARK + `< 640 B` path.
    Stark {
        #[cbor(key = 4)]
        landmark: Box<L1LandmarkRecord>,
        #[cbor(key = 3)]
        inclusion_proof: ByteBuf,
    },
    /// Tier 3 (`"simplex-mldsa65"`): real-time tip finality (`validator_pks` omitted when pinned!).
    Mldsa65 {
        #[cbor(key = 6)]
        validator_set_digest: ByteArray<32>,
        #[cbor(key = 7)]
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        validator_pks: Vec<ByteBuf>,
        #[cbor(key = 8)]
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ancestry_proof: Option<SimplexAncestryProof>,
        #[cbor(key = 9)]
        signatures: Vec<(u16, ByteBuf)>,
    },
}

/// Trust context supplied by an offline verifier (`rta-cli` / light client) when checking binary CBOR proofs.
#[derive(Default)]
pub struct SimplexVerifierTrust<'a> {
    /// Explicit diagnostic opt-in. A mismatched pin is always rejected.
    pub allow_unpinned: bool,
    pub pinned_validator_set_digest: Option<&'a Hash256>,
    pub cached_validator_pks: Option<&'a [[u8; PK_BYTES]]>,
    pub pinned_wots_validator_root: Option<&'a Hash256>,
    pub trusted_landmarks: Option<&'a std::collections::BTreeMap<u64, TrustedLandmarkAnchor>>,
}

impl SimplexProofAuthCbor {
    /// Verifies `target_header` against `trust`, returning `(proof_height, trust_anchor_digest, is_pinned)`.
    pub fn verify_header(
        &self,
        target_header: &SimplexHeader,
        trust: &SimplexVerifierTrust<'_>,
    ) -> Result<(u64, Hash256, bool), String> {
        if target_header.version != SIMPLEX_HEADER_VERSION {
            return Err("SIMPLEX_CBOR_PROOF_UNSUPPORTED_HEADER_VERSION".into());
        }
        if target_header.view <= target_header.parent_view || target_header.height == 0 {
            return Err("SIMPLEX_CBOR_PROOF_INVALID_TARGET_HEADER_VIEW_OR_HEIGHT".into());
        }
        if !trust.allow_unpinned
            && match self {
                Self::Landmark { .. } => false,
                Self::Stark { .. } => trust.pinned_wots_validator_root.is_none(),
                Self::Mldsa65 { .. } => trust.pinned_validator_set_digest.is_none(),
            }
        {
            return Err("SIMPLEX_PROOF_UNPINNED".into());
        }
        match self {
            Self::Landmark {
                landmark_id,
                landmark_tree_size,
                inclusion_proof,
            } => {
                let anchor = trust
                    .trusted_landmarks
                    .and_then(|m| m.get(landmark_id))
                    .ok_or_else(|| {
                        format!("SIMPLEX_LANDMARK_UNKNOWN_ANCHOR: landmark #{landmark_id} not in trusted cache")
                    })?;
                if anchor.tree_size != *landmark_tree_size {
                    return Err("SIMPLEX_LANDMARK_TREE_SIZE_MISMATCH".into());
                }
                anchor.verify_target_header(target_header, inclusion_proof)?;
                Ok((anchor.tree_size, *anchor.post_header_log_root, true))
            }
            Self::Stark {
                landmark,
                inclusion_proof,
            } => {
                let L1LandmarkAuthProof::Stark { statement, .. } = &landmark.auth else {
                    return Err("SIMPLEX_STARK_PROOF_MISSING_STARK_AUTH".into());
                };
                // Inline proofs report whether the caller actually supplied a pin, while always
                // verifying the STARK proof and exact quorum bound cryptographically.
                let unpinned_anchor = rta_zk::compute_wots_validator_set_anchor(
                    &statement.validator_set_root,
                    statement.validator_count,
                );
                let anchor = verify_l1_landmark_record(
                    landmark,
                    trust.cached_validator_pks,
                    Some(
                        trust
                            .pinned_wots_validator_root
                            .unwrap_or(&unpinned_anchor),
                    ),
                )?;
                landmark.verify_header_inclusion(target_header, inclusion_proof)?;
                Ok((
                    anchor.tree_size,
                    unpinned_anchor,
                    trust.pinned_wots_validator_root.is_some(),
                ))
            }
            Self::Mldsa65 {
                validator_set_digest,
                validator_pks,
                ancestry_proof,
                signatures,
            } => {
                let owned_pks: Vec<[u8; PK_BYTES]>;
                let pks_slice: &[[u8; PK_BYTES]] = if !validator_pks.is_empty() {
                    let mut v = Vec::with_capacity(validator_pks.len());
                    for b in validator_pks {
                        let arr: [u8; PK_BYTES] = b
                            .as_slice()
                            .try_into()
                            .map_err(|_| "SIMPLEX_CBOR_PROOF_BAD_PK_LEN".to_string())?;
                        v.push(arr);
                    }
                    owned_pks = v;
                    &owned_pks
                } else {
                    trust
                        .cached_validator_pks
                        .ok_or("SIMPLEX_CBOR_PROOF_MISSING_VALIDATOR_PKS")?
                };
                for w in pks_slice.windows(2) {
                    if w[0] >= w[1] {
                        return Err("SIMPLEX_CBOR_PROOF_UNSORTED_VALIDATOR_PKS".into());
                    }
                }
                let computed_digest = compute_simplex_validator_set_digest(pks_slice);
                if !ct_eq_bytes(&computed_digest, &**validator_set_digest) {
                    return Err("SIMPLEX_CBOR_PROOF_VALIDATOR_SET_DIGEST_MISMATCH".into());
                }
                if let Some(pin) = trust.pinned_validator_set_digest {
                    if !ct_eq_bytes(pin, &computed_digest) {
                        return Err("SIMPLEX_CBOR_PROOF_UNTRUSTED_VALIDATOR_SET".into());
                    }
                }
                if ancestry_proof
                    .as_ref()
                    .is_none_or(|anc| anc.certified_header.epoch == target_header.epoch)
                    && (target_header.proposer_validator_idx as usize) >= pks_slice.len()
                {
                    return Err("SIMPLEX_CBOR_PROOF_PROPOSER_IDX_OUT_OF_RANGE".into());
                }
                let (ep, vw, pvw, cert_h, cert_d) = if let Some(anc) = ancestry_proof {
                    if (anc.certified_header.proposer_validator_idx as usize) >= pks_slice.len()
                        || anc.certified_header.view <= anc.certified_header.parent_view
                    {
                        return Err("SIMPLEX_CBOR_PROOF_INVALID_CERTIFIED_HEADER".into());
                    }
                    anc.verify_target(target_header)?;
                    let ch = &anc.certified_header;
                    (
                        ch.epoch,
                        ch.view,
                        ch.parent_view,
                        ch.height,
                        ch.simplex_digest(),
                    )
                } else {
                    (
                        target_header.epoch,
                        target_header.view,
                        target_header.parent_view,
                        target_header.height,
                        target_header.simplex_digest(),
                    )
                };
                verify_raw_simplex_quorum_signatures(
                    &target_header.chain_id,
                    pks_slice,
                    ep,
                    vw,
                    pvw,
                    &cert_d,
                    signatures,
                )?;
                Ok((
                    cert_h,
                    computed_digest,
                    trust.pinned_validator_set_digest.is_some(),
                ))
            }
        }
    }
}

/// Single-validator simulation fixture shared by the RPC and offline CLI tests.
/// Signs the first header of a test chain with a deterministic test-only key.
#[cfg(feature = "dev-single-host")]
#[doc(hidden)]
pub fn test_stark_landmark(header: &SimplexHeader) -> (L1LandmarkRecord, Hash256) {
    use rta_zk::{ValidatorWotsEpochTree, WOTS_SLOT_TREE_DEPTH};
    assert_eq!(header.height, 1);
    let epoch = header.epoch;
    let seed = [0x53; 32];
    let tree =
        ValidatorWotsEpochTree::build_from_seed(&seed, 0, epoch, WOTS_SLOT_TREE_DEPTH).unwrap();
    let roots = [tree.wots_epoch_root];
    let (root, depth, _) = rta_zk::build_validator_merkle_tree(&roots).unwrap();
    let post_root = header.header_leaf_hash();
    let digest = rta_zk::compute_landmark_checkpoint_digest(
        &header.chain_id,
        epoch,
        1,
        0,
        1,
        &header.simplex_digest(),
        &post_root,
        &header.state_root,
        &header.ct_mmb_root,
        &header.latest_strong_beacon,
        &root,
    );
    let (salt, _) = rta_zk::find_target_sum_salt(&digest, &root);
    let share = tree
        .sign_landmark_share(&seed, 1, 0, 1, &digest, &root, salt)
        .unwrap();
    let statement = FinalityCheckpointStatement {
        checkpoint_slot: rta_zk::landmark_checkpoint_slot(epoch, 0),
        quorum_threshold: 1,
        tree_depth: depth,
        checkpoint_digest: digest.into(),
        validator_set_root: root.into(),
        slot_tree_depth: WOTS_SLOT_TREE_DEPTH,
        epoch_landmark_idx: 0,
        validator_count: 1,
    };
    let proof =
        rta_zk::prove_landmark_finality_aggregate(&statement, &roots, &[share], salt).unwrap();
    let landmark = L1LandmarkRecord {
        landmark_id: 1,
        epoch,
        epoch_landmark_idx: 0,
        tree_size: 1,
        post_header_log_root: post_root.into(),
        header: header.clone(),
        prev_frontier_peaks: vec![],
        auth: L1LandmarkAuthProof::Stark {
            statement,
            stark_proof: proof.into(),
        },
    };
    (
        landmark,
        rta_zk::compute_wots_validator_set_anchor(&root, 1),
    )
}

mod qmdb;
#[cfg(feature = "dev-single-host")]
#[doc(hidden)]
pub use qmdb::{test_single_leaf_qmdb_exclusion_proof, test_single_leaf_qmdb_inclusion_proof};
pub use qmdb::{
    decode_fixed_state_leaf_v1, encode_fixed_state_leaf_v1,
    verify_external_value_against_fixed_leaf, verify_qmdb_verifiable_state_proof_cbor,
    DecodedFixedStateLeaf, QmdbStateProof, FIXED_STATE_INLINE_MAX_BYTES, FIXED_STATE_LEAF_BYTES,
};

pub type SimplexProofAuth = SimplexProofAuthCbor;

/// QMDB state inclusion/exclusion plus portable Simplex finality (isomorphic across JSON and CBOR).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct SimplexStateProof {
    #[cbor(key = 1)]
    pub state_key: ByteArray<32>,
    #[cbor(key = 2)]
    pub proof: QmdbStateProof,
    #[cbor(key = 3)]
    pub target_header: SimplexHeader,
    #[cbor(key = 4)]
    pub auth: SimplexProofAuthCbor,
}

pub type SimplexStateProofCbor = SimplexStateProof;

impl SimplexStateProof {
    pub fn from_json(body: &Value) -> Result<Self, String> {
        crate::wire_codec::from_json_value(body.clone())
    }

    /// Verifies finality and the embedded [`QmdbStateProof`] directly in `rta-core`.
    pub fn verify_qmdb(
        &self,
        expected_key: &Hash256,
        trust: &SimplexVerifierTrust<'_>,
    ) -> Result<(Option<Vec<u8>>, Hash256, bool), String> {
        if *self.state_key != *expected_key {
            return Err("SIMPLEX_STATE_KEY_MISMATCH".into());
        }
        let (_, digest, pinned) = self.auth.verify_header(&self.target_header, trust)?;
        if !pinned && !trust.allow_unpinned {
            return Err("SIMPLEX_PROOF_UNPINNED".into());
        }
        let value = self.proof.verify(expected_key, &self.target_header.state_root)?;
        Ok((value, digest, pinned))
    }

    /// Return the authenticated QMDB result, finality trust anchor digest and pin status.
    pub fn verify<T>(
        &self,
        expected_key: &Hash256,
        trust: &SimplexVerifierTrust<'_>,
        verify_qmdb: impl FnOnce(&Hash256, &Hash256, &QmdbStateProof) -> Result<T, String>,
    ) -> Result<(T, Hash256, bool), String> {
        if *self.state_key != *expected_key {
            return Err("SIMPLEX_STATE_KEY_MISMATCH".into());
        }
        let (_, digest, pinned) = self.auth.verify_header(&self.target_header, trust)?;
        if !pinned && !trust.allow_unpinned {
            return Err("SIMPLEX_PROOF_UNPINNED".into());
        }
        let value = verify_qmdb(expected_key, &self.target_header.state_root, &self.proof)?;
        Ok((value, digest, pinned))
    }
}

/// Isomorphic standalone (`rta-core --serve`) finalized block header committed by [`StandaloneFinalityAnchor`].
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct StandaloneFinalityHeader {
    #[cbor(key = 1)]
    pub chain_id: String,
    #[cbor(key = 2)]
    pub height: u64,
    #[cbor(key = 3)]
    pub timestamp_unix_ms: u64,
    #[cbor(key = 4)]
    pub prev_block_hash: ByteArray<32>,
    #[cbor(key = 5)]
    pub state_root: ByteArray<32>,
    #[cbor(key = 6)]
    pub block_mmb_root: ByteArray<32>,
    #[cbor(key = 7)]
    pub ct_mmb_root: ByteArray<32>,
    #[cbor(key = 8)]
    pub tx_merkle_root: ByteArray<32>,
    #[cbor(key = 9)]
    pub pending_syscalls_root: ByteArray<32>,
    #[cbor(key = 10)]
    pub receipts_root: ByteArray<32>,
    #[cbor(key = 11)]
    pub total_supply_urta: u64,
    #[cbor(key = 12)]
    pub cumulative_burned_urta: u64,
    #[cbor(key = 13)]
    pub total_gas_supply: u64,
    #[cbor(key = 14)]
    pub gas_price_urta: u64,
    #[cbor(key = 16)]
    pub gas_refunded: u64,
    #[cbor(key = 17)]
    pub emission_slots: u64,
    #[cbor(key = 18)]
    pub system_ops_root: ByteArray<32>,
    #[cbor(key = 19)]
    pub block_entropy: ByteArray<32>,
    #[cbor(key = 20)]
    pub accounting_root: ByteArray<32>,
    #[cbor(key = 21)]
    pub block_state_root: ByteArray<32>,
}

impl StandaloneFinalityHeader {
    pub fn from_finalized_block(blk: &FinalizedPublicBlock) -> Self {
        Self {
            chain_id: blk.chain_id.clone(),
            height: blk.height,
            timestamp_unix_ms: blk.timestamp_unix_ms,
            prev_block_hash: ByteArray::new(blk.prev_block_hash),
            state_root: ByteArray::new(blk.state_root),
            block_mmb_root: ByteArray::new(blk.block_mmb_root),
            ct_mmb_root: ByteArray::new(blk.ct_mmb_root),
            tx_merkle_root: ByteArray::new(blk.tx_merkle_root),
            pending_syscalls_root: ByteArray::new(blk.pending_syscalls_root),
            receipts_root: ByteArray::new(blk.receipts_root),
            total_supply_urta: blk.total_supply_urta,
            cumulative_burned_urta: blk.cumulative_burned_urta,
            total_gas_supply: blk.total_gas_supply,
            gas_price_urta: blk.gas_price_urta,
            gas_refunded: blk.gas_refunded,
            emission_slots: blk.emission_slots,
            system_ops_root: ByteArray::new(blk.system_ops_root),
            block_entropy: ByteArray::new(blk.block_entropy),
            accounting_root: ByteArray::new(blk.accounting_root()),
            block_state_root: ByteArray::new(blk.block_state_root),
        }
    }

    pub fn recompute_block_state_root(&self) -> Hash256 {
        FinalizedPublicBlock::compute_state_root(&StateRootInputs {
            chain_id: &self.chain_id,
            height: self.height,
            timestamp_unix_ms: self.timestamp_unix_ms,
            prev_block_hash: &self.prev_block_hash,
            state_root: &self.state_root,
            block_mmb_root: &self.block_mmb_root,
            ct_mmb_root: &self.ct_mmb_root,
            tx_merkle_root: &self.tx_merkle_root,
            pending_syscalls_root: &self.pending_syscalls_root,
            receipts_root: &self.receipts_root,
            total_supply_urta: self.total_supply_urta,
            cumulative_burned_urta: self.cumulative_burned_urta,
            total_gas_supply: self.total_gas_supply,
            gas_price_urta: self.gas_price_urta,
            gas_refunded: self.gas_refunded,
            emission_slots: self.emission_slots,
            system_ops_root: &self.system_ops_root,
            block_entropy: &self.block_entropy,
            accounting_root: &self.accounting_root,
        })
    }
}

/// Isomorphic standalone (`rta-core --serve`) `43-of-64` fast-plane finality anchor.
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct StandaloneFinalityAnchor {
    #[cbor(key = 1)]
    pub header: StandaloneFinalityHeader,
    #[cbor(key = 2)]
    pub consensus_public_key: ConsensusPublicKey,
    #[cbor(key = 3)]
    pub finality_signature: ConsensusBlockSignature,
    #[cbor(key = 4)]
    pub consensus_pk_digest: ByteArray<32>,
}

impl StandaloneFinalityAnchor {
    pub fn from_chain_block(blk: &FinalizedPublicBlock, pk: &ConsensusPublicKey) -> Self {
        Self {
            header: StandaloneFinalityHeader::from_finalized_block(blk),
            consensus_public_key: pk.clone(),
            finality_signature: blk.fast_plane_finality_sig.clone(),
            consensus_pk_digest: ByteArray::new(pk.digest()),
        }
    }

    pub fn verify(
        &self,
        pinned_consensus_pk_digest: Option<&Hash256>,
    ) -> Result<(String, u64, u64, Hash256, Hash256, Hash256, bool), String> {
        let block_state_root = self.header.recompute_block_state_root();
        if !ct_eq_bytes(&block_state_root, &*self.header.block_state_root) {
            return Err(
                "ACCOUNT_PROOF_INVALID: block fields do not recompute block_state_root".into(),
            );
        }
        let digest = self.consensus_public_key.digest();
        if !ct_eq_bytes(&digest, &*self.consensus_pk_digest) {
            return Err(
                "ACCOUNT_PROOF_INVALID: consensus_pk_digest does not match consensus_public_key"
                    .into(),
            );
        }
        if let Some(pin) = pinned_consensus_pk_digest {
            if !ct_eq_bytes(pin, &digest) {
                return Err(format!(
                    "ACCOUNT_PROOF_UNTRUSTED_KEY: consensus key digest {} does not match the pinned {}",
                    hex::encode(digest),
                    hex::encode(pin)
                ));
            }
        }
        if self.finality_signature.block_height != self.header.height
            || !ct_eq_bytes(&*self.finality_signature.state_root, &block_state_root)
        {
            return Err("ACCOUNT_PROOF_INVALID: finality signature covers a different block".into());
        }
        if !self
            .finality_signature
            .verify_for(&self.consensus_public_key, ConsensusPurpose::BlockFinality)
        {
            return Err(
                "ACCOUNT_PROOF_INVALID: 43-of-64 BlockFinality signature does not verify".into(),
            );
        }
        Ok((
            self.header.chain_id.clone(),
            self.header.height,
            self.header.timestamp_unix_ms,
            *self.header.state_root,
            block_state_root,
            digest,
            pinned_consensus_pk_digest.is_some(),
        ))
    }
}

/// Isomorphic standalone `V8` state inclusion or exclusion proof (`GET /chain/state/proof/{key}`).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct StandaloneStateProof {
    #[cbor(key = 1)]
    pub state_key: ByteArray<32>,
    #[cbor(key = 2)]
    pub proof: V8StateProof,
    #[cbor(key = 3)]
    pub finality: StandaloneFinalityAnchor,
}

impl StandaloneStateProof {
    pub fn verify(
        &self,
        expected_state_key: Option<&Hash256>,
        pinned_consensus_pk_digest: Option<&Hash256>,
    ) -> Result<VerifiedV8StateProof, String> {
        let state_key = *self.state_key;
        if let Some(exp) = expected_state_key {
            if !ct_eq_bytes(exp, &state_key) {
                return Err("V8_STATE_PROOF_INVALID: state_key does not match expected key".into());
            }
        }
        let (
            chain_id,
            height,
            timestamp_unix_ms,
            state_root,
            block_state_root,
            consensus_pk_digest,
            consensus_pk_pinned,
        ) = self.finality.verify(pinned_consensus_pk_digest)?;
        let entry = match verify_standalone_v8_state_proof(&self.proof, &state_key, &state_root)? {
            Some(raw) => Some(decode_state_db_entry(&state_key, raw)?),
            None => None,
        };
        Ok(VerifiedV8StateProof {
            state_key,
            entry,
            chain_id,
            height,
            timestamp_unix_ms,
            state_root,
            block_state_root,
            consensus_pk_digest,
            consensus_pk_pinned,
        })
    }
}

/// Unified isomorphic state proof (`GET /chain/state/proof/{key}` & `/rpc/state/proof/{key}`)
/// across both multi-host Simplex and single-host Standalone deployments.
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub enum StateProofEnvelope {
    Simplex(SimplexStateProof),
    Standalone(StandaloneStateProof),
}

impl StateProofEnvelope {
    pub fn state_key(&self) -> Hash256 {
        match self {
            Self::Simplex(s) => *s.state_key,
            Self::Standalone(s) => *s.state_key,
        }
    }

    pub fn is_simplex(&self) -> bool {
        matches!(self, Self::Simplex(_))
    }

    /// Verifies finality and state inclusion/exclusion against `trust`.
    /// Returns `(chain_id, height, timestamp_unix_ms, state_root, block_state_root, trust_digest, pinned, opt_raw_value)`.
    #[allow(clippy::type_complexity)]
    pub fn verify_raw(
        &self,
        expected_key: Option<&Hash256>,
        trust: &SimplexVerifierTrust<'_>,
    ) -> Result<
        (
            String,
            u64,
            u64,
            Hash256,
            Hash256,
            Hash256,
            bool,
            Option<Vec<u8>>,
        ),
        String,
    > {
        match self {
            Self::Simplex(env) => {
                let key = expected_key.copied().unwrap_or(*env.state_key);
                let (opt_bytes, digest, pinned) = env.verify_qmdb(&key, trust)?;
                Ok((
                    env.target_header.chain_id.clone(),
                    env.target_header.height,
                    env.target_header.timestamp_unix_ms,
                    *env.target_header.state_root,
                    *env.target_header.block_state_root,
                    digest,
                    pinned,
                    opt_bytes,
                ))
            }
            Self::Standalone(env) => {
                if !trust.allow_unpinned && trust.pinned_validator_set_digest.is_none() {
                    return Err("V8_STATE_PROOF_UNPINNED".into());
                }
                let key = expected_key.copied().unwrap_or(*env.state_key);
                if !ct_eq_bytes(&key, &*env.state_key) {
                    return Err("V8_STATE_PROOF_INVALID: state_key mismatch".into());
                }
                let (chain_id, height, ts, state_root, block_state_root, digest, pinned) =
                    env.finality.verify(trust.pinned_validator_set_digest)?;
                let opt_bytes =
                    verify_standalone_v8_state_proof(&env.proof, &key, &state_root)?
                        .map(<[u8]>::to_vec);
                Ok((
                    chain_id,
                    height,
                    ts,
                    state_root,
                    block_state_root,
                    digest,
                    pinned,
                    opt_bytes,
                ))
            }
        }
    }

    pub fn verify_entry(
        &self,
        expected_key: Option<&Hash256>,
        trust: &SimplexVerifierTrust<'_>,
    ) -> Result<VerifiedV8StateProof, String> {
        let state_key = expected_key.copied().unwrap_or_else(|| self.state_key());
        let (
            chain_id,
            height,
            timestamp_unix_ms,
            state_root,
            block_state_root,
            consensus_pk_digest,
            consensus_pk_pinned,
            opt_raw,
        ) = self.verify_raw(Some(&state_key), trust)?;
        let entry = match opt_raw {
            Some(raw) => Some(decode_state_db_entry(&state_key, &raw)?),
            None => None,
        };
        Ok(VerifiedV8StateProof {
            state_key,
            entry,
            chain_id,
            height,
            timestamp_unix_ms,
            state_root,
            block_state_root,
            consensus_pk_digest,
            consensus_pk_pinned,
        })
    }
}

/// Leaf-only sibling proof sharing the finalized `(height, state_root)` of an outer [`StateProofEnvelope`].
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub enum SubStateProof {
    Simplex {
        #[cbor(key = 1)]
        state_key: ByteArray<32>,
        #[cbor(key = 2)]
        proof: QmdbStateProof,
    },
    Standalone {
        #[cbor(key = 1)]
        state_key: ByteArray<32>,
        #[cbor(key = 2)]
        proof: V8StateProof,
    },
}

impl SubStateProof {
    pub fn verify_at_root(
        &self,
        expected_key: &Hash256,
        state_root: &Hash256,
        expect_simplex: bool,
    ) -> Result<Option<DecodedStateEntry>, String> {
        let opt_raw = match (self, expect_simplex) {
            (Self::Simplex { state_key, proof }, true) => {
                if !ct_eq_bytes(&**state_key, expected_key) {
                    return Err("SIMPLEX_SUBPROOF_KEY_MISMATCH".into());
                }
                proof.verify(expected_key, state_root)?
            }
            (Self::Standalone { state_key, proof }, false) => {
                if !ct_eq_bytes(&**state_key, expected_key) {
                    return Err("STANDALONE_SUBPROOF_KEY_MISMATCH".into());
                }
                verify_standalone_v8_state_proof(proof, expected_key, state_root)?
                    .map(<[u8]>::to_vec)
            }
            _ => return Err("SUBPROOF_FINALITY_KIND_MISMATCH".into()),
        };
        opt_raw
            .map(|raw| decode_state_db_entry(expected_key, &raw))
            .transpose()
    }
}

/// Verified outcome of an [`AccountProofResponse`] (inclusion or proven absence).
#[derive(Clone, Debug)]
pub struct VerifiedAccountLookupProof {
    pub account_id: AccountId,
    pub account: Option<AccountState>,
    pub chain_id: String,
    pub height: u64,
    pub timestamp_unix_ms: u64,
    pub state_root: Hash256,
    pub block_state_root: Hash256,
    pub consensus_pk_digest: Hash256,
    pub consensus_pk_pinned: bool,
}

/// Isomorphic `GET /chain/account/{id}/proof` (`/rpc/account/{id}/proof`) response.
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct AccountProofResponse {
    #[cbor(key = 1)]
    pub account_id: AccountId,
    #[cbor(key = 2)]
    pub exists: bool,
    #[cbor(key = 3)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account: Option<AccountState>,
    #[cbor(key = 4)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_state_hash: Option<ByteArray<32>>,
    #[cbor(key = 5)]
    pub proof: StateProofEnvelope,
}

impl AccountProofResponse {
    pub fn verify(
        &self,
        expected_account: Option<&AccountId>,
        trust: &SimplexVerifierTrust<'_>,
    ) -> Result<VerifiedAccountLookupProof, String> {
        if let Some(exp) = expected_account {
            if *exp != self.account_id {
                return Err(format!(
                    "ACCOUNT_PROOF_INVALID: proof is for {}, expected {}",
                    self.account_id, exp
                ));
            }
        }
        let expected_key = acct_state_key(&self.account_id);
        let (
            chain_id,
            height,
            timestamp_unix_ms,
            state_root,
            block_state_root,
            consensus_pk_digest,
            consensus_pk_pinned,
            opt_raw,
        ) = self.proof.verify_raw(Some(&expected_key), trust)?;
        let proven_acct = match opt_raw {
            Some(bytes) => Some(crate::state_delta::decode_acct_value(
                &self.account_id,
                &bytes,
            )?),
            None => None,
        };
        if self.exists != proven_acct.is_some() {
            return Err("ACCOUNT_PROOF_INVALID: exists flag disagrees with proven state".into());
        }
        match (&proven_acct, &self.account) {
            (Some(proven), Some(reported)) => {
                if reported.account_id != self.account_id
                    || reported
                        .credentials
                        .iter()
                        .any(|(cid, cred)| cid != &cred.cred_id)
                {
                    return Err("ACCOUNT_PROOF_INVALID: malformed reported account".into());
                }
                let proven_hash = proven.canonical_hash();
                if reported != proven || reported.canonical_hash() != proven_hash {
                    return Err(
                        "ACCOUNT_PROOF_INVALID: reported account disagrees with proven state leaf"
                            .into(),
                    );
                }
                if let Some(rep_hash) = &self.account_state_hash {
                    if !ct_eq_bytes(&**rep_hash, &proven_hash) {
                        return Err(
                            "ACCOUNT_PROOF_INVALID: account_state_hash mismatches proven account"
                                .into(),
                        );
                    }
                }
            }
            (Some(_), None) => {
                // Allowed if display fields were omitted; authoritative `proven_acct` is returned.
                if self.account_state_hash.is_some() {
                    let proven_hash = proven_acct.as_ref().unwrap().canonical_hash();
                    if !ct_eq_bytes(&**self.account_state_hash.as_ref().unwrap(), &proven_hash) {
                        return Err(
                            "ACCOUNT_PROOF_INVALID: account_state_hash mismatches proven account"
                                .into(),
                        );
                    }
                }
            }
            (None, Some(_)) => {
                return Err(
                    "ACCOUNT_PROOF_INVALID: exclusion proof accompanied by non-empty account"
                        .into(),
                );
            }
            (None, None) => {
                if self.account_state_hash.is_some() {
                    return Err(
                        "ACCOUNT_PROOF_INVALID: exclusion proof accompanied by account_state_hash"
                            .into(),
                    );
                }
            }
        }
        Ok(VerifiedAccountLookupProof {
            account_id: self.account_id,
            account: proven_acct,
            chain_id,
            height,
            timestamp_unix_ms,
            state_root,
            block_state_root,
            consensus_pk_digest,
            consensus_pk_pinned,
        })
    }

    pub fn verify_existing(
        &self,
        expected_account: Option<&AccountId>,
        pinned_consensus_pk_digest: Option<&Hash256>,
    ) -> Result<VerifiedAccountProof, String> {
        let trust = SimplexVerifierTrust {
            allow_unpinned: pinned_consensus_pk_digest.is_none(),
            pinned_validator_set_digest: pinned_consensus_pk_digest,
            ..Default::default()
        };
        let res = self.verify(expected_account, &trust)?;
        let account = res
            .account
            .ok_or("ACCOUNT_PROOF_INVALID: exclusion proof supplied for existing account")?;
        Ok(VerifiedAccountProof {
            account,
            chain_id: res.chain_id,
            height: res.height,
            timestamp_unix_ms: res.timestamp_unix_ms,
            state_root: res.state_root,
            block_state_root: res.block_state_root,
            consensus_pk_digest: res.consensus_pk_digest,
            consensus_pk_pinned: res.consensus_pk_pinned,
        })
    }
}

/// Isomorphic `GET /chain/cert/{smt_key_hex}/proof` (`/rpc/cert/{smt_key_hex}/proof`) response.
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct CertProofResponse {
    #[cbor(key = 1)]
    pub smt_key: ByteArray<32>,
    #[cbor(key = 2)]
    pub status: String,
    #[cbor(key = 3)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revocation_reason_code: Option<u8>,
    #[cbor(key = 4)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_account_id: Option<AccountId>,
    #[cbor(key = 5)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub record: Option<crate::mtc_plants::CtCertRecord>,
    #[cbor(key = 6)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revocation_date: Option<String>,
    #[cbor(key = 7)]
    pub proof: StateProofEnvelope,
}

/// Isomorphic `GET /chain/threshold/{call_id}` (`/rpc/threshold/{call_id}`) status & delivery proof.
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct ThresholdStatusResponse {
    #[cbor(key = 1)]
    pub call_id: u64,
    /// `"pending"` or `"receipt"`
    #[cbor(key = 2)]
    #[serde(rename = "type", alias = "kind")]
    pub kind: String,
    #[cbor(key = 3)]
    pub proof: StateProofEnvelope,
}

impl ThresholdStatusResponse {
    pub fn verify(
        &self,
        expected_call_id: u64,
        expected_chain: &str,
        trust: &SimplexVerifierTrust<'_>,
    ) -> Result<(u64, DecodedStateEntry, Hash256, bool), String> {
        if self.call_id != expected_call_id || !(1..1 << 56).contains(&self.call_id) {
            return Err("THRESHOLD_STATUS_CALL_ID_MISMATCH".into());
        }
        let expected_key = match self.kind.as_str() {
            "pending" => crate::state_delta::syscall_state_key(self.call_id),
            "receipt" => crate::state_delta::receipt_state_key(self.call_id),
            _ => return Err("THRESHOLD_STATUS_INVALID_KIND".into()),
        };
        let (chain_id, height, _, _, _, digest, pinned, opt_raw) =
            self.proof.verify_raw(Some(&expected_key), trust)?;
        if chain_id != expected_chain {
            return Err("THRESHOLD_STATUS_CHAIN_MISMATCH".into());
        }
        let raw = opt_raw.ok_or("THRESHOLD_STATUS_EXCLUSION_UNEXPECTED")?;
        let decoded = decode_state_db_entry(&expected_key, &raw)?;
        match (&decoded, self.kind.as_str()) {
            (DecodedStateEntry::PendingSyscall(c), "pending")
                if c.call_id() == self.call_id
                    && c.execution().is_none_or(|e| {
                        e.context.chain_id == expected_chain
                            && e.context.enqueued_height <= height
                            && height < e.context.expires_at_height
                    }) => {}
            (DecodedStateEntry::CompletedReceipt(r), "receipt")
                if r.call_id() == self.call_id && r.completed_height() <= height => {}
            _ => return Err("THRESHOLD_STATUS_VALUE_MISMATCH".into()),
        }
        Ok((height, decoded, digest, pinned))
    }
}

/// Isomorphic standalone (`rta-core --serve`) randomness beacon proof.
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct StandaloneBeaconProof {
    #[cbor(key = 1)]
    pub beacon_kind: String,
    #[cbor(key = 2)]
    pub chain_id: String,
    #[cbor(key = 3)]
    pub height: u64,
    #[cbor(key = 4)]
    pub timestamp_unix_ms: u64,
    /// Absent for `"round"`, whose record commits to no `FastBeacon`.
    #[cbor(key = 5)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fast_beacon: Option<ByteArray<32>>,
    #[cbor(key = 6)]
    pub strong_beacon_included: bool,
    #[cbor(key = 7)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latest_strong_beacon: Option<ByteArray<32>>,
    #[cbor(key = 8)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub strong_beacon_round: Option<u64>,
    #[cbor(key = 9)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub randao_reveal: Option<ByteArray<32>>,
    #[cbor(key = 10)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_randao_commit: Option<ByteArray<32>>,
    #[cbor(key = 11)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub strong_beacon: Option<StrongBeaconRecord>,
    #[cbor(key = 12)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub beacon_window_blocks: Option<u64>,
    #[cbor(key = 13)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub beacon_window_slots: Option<u64>,
    #[cbor(key = 14)]
    #[serde(default)]
    pub threshold_entropy: bool,
    #[cbor(key = 15)]
    pub finality: StandaloneFinalityAnchor,
    #[cbor(key = 16)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state_key: Option<ByteArray<32>>,
    #[cbor(key = 17)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state_proof: Option<V8StateProof>,
}

impl StandaloneBeaconProof {
    pub fn verify(
        &self,
        pinned_consensus_pk_digest: Option<&Hash256>,
        derive_domain_and_context: Option<(&str, &[u8])>,
    ) -> Result<VerifiedRandomnessBeaconProof, String> {
        let (
            chain_id,
            block_height,
            block_ts_ms,
            state_root,
            block_state_root,
            consensus_pk_digest,
            consensus_pk_pinned,
        ) = self.finality.verify(pinned_consensus_pk_digest)?;
        if self.chain_id != chain_id {
            return Err("BEACON_PROOF_INVALID: chain_id mismatch".into());
        }
        let block_entropy = *self.finality.header.block_entropy;
        let (
            target_height,
            target_ts_ms,
            fast_beacon,
            latest_strong_beacon,
            strong_beacon_round,
            strong_beacon_verified,
            weak,
            contributor_count,
            min_contributors,
        ) = match self.beacon_kind.as_str() {
            "latest" => {
                let fast = *self
                    .fast_beacon
                    .ok_or("BEACON_PROOF_MALFORMED: missing fast_beacon")?;
                let strong = *self
                    .latest_strong_beacon
                    .ok_or("BEACON_PROOF_MALFORMED: missing latest_strong_beacon")?;
                let round = self
                    .strong_beacon_round
                    .ok_or("BEACON_PROOF_MALFORMED: missing strong_beacon_round")?;
                if !self.strong_beacon_included
                    || self.strong_beacon.is_some()
                    || self.randao_reveal.is_some()
                    || self.next_randao_commit.is_some()
                {
                    return Err(
                        "BEACON_PROOF_INVALID: latest bundle carries inconsistent summary flags or unexpected fields"
                            .into(),
                    );
                }
                if self.height != block_height
                    || self.timestamp_unix_ms != block_ts_ms
                    || !ct_eq_bytes(&fast, &block_entropy)
                {
                    return Err(
                        "BEACON_PROOF_INVALID: latest height, timestamp or fast_beacon mismatches finalized block header"
                            .into(),
                    );
                }
                let expected_key = global_state_key();
                if let Some(sk) = &self.state_key {
                    if !ct_eq_bytes(&**sk, &expected_key) {
                        return Err(
                            "BEACON_PROOF_INVALID: state_key does not match GLOBAL V8 key".into(),
                        );
                    }
                }
                let proof = self
                    .state_proof
                    .as_ref()
                    .ok_or("BEACON_PROOF_MALFORMED: missing GLOBAL state_proof")?;
                let raw = verify_standalone_v8_state_proof(proof, &expected_key, &state_root)?
                    .ok_or("BEACON_PROOF_INVALID: exclusion proof supplied for GLOBAL state")?;
                let DecodedStateEntry::Global(g) = decode_state_db_entry(&expected_key, raw)?
                else {
                    return Err("BEACON_PROOF_INVALID: state entry is not Global".into());
                };
                let expected_threshold_entropy = round > 0 && strong != [0u8; 32];
                if g.height != block_height
                    || !ct_eq_bytes(&*g.fast_beacon, &fast)
                    || !ct_eq_bytes(&*g.latest_strong_beacon, &strong)
                    || g.latest_strong_beacon_round != round
                    || self.threshold_entropy != expected_threshold_entropy
                    || self
                        .beacon_window_blocks
                        .is_some_and(|w| w != g.beacon_window_blocks)
                    || self
                        .beacon_window_slots
                        .is_some_and(|w| w != g.beacon_window_slots)
                {
                    return Err(
                        "BEACON_PROOF_INVALID: GlobalEconomicsState fields mismatch reported beacon"
                            .into(),
                    );
                }
                (
                    block_height,
                    block_ts_ms,
                    fast,
                    strong,
                    round,
                    true,
                    false,
                    None,
                    None,
                )
            }
            "height" => {
                let fast = *self
                    .fast_beacon
                    .ok_or("BEACON_PROOF_MALFORMED: missing fast_beacon")?;
                if self.strong_beacon.is_some() {
                    return Err(
                        "BEACON_PROOF_INVALID: height bundle must not carry a StrongBeaconRecord"
                            .into(),
                    );
                }
                if self.height != block_height
                    || self.timestamp_unix_ms != block_ts_ms
                    || !ct_eq_bytes(&fast, &block_entropy)
                {
                    return Err(
                        "BEACON_PROOF_INVALID: historical block header mismatches height/timestamp/fast_beacon"
                            .into(),
                    );
                }
                if let Some(proof) = &self.state_proof {
                    if !self.strong_beacon_included {
                        return Err(
                            "BEACON_PROOF_INVALID: height bundle with GLOBAL state_proof must set strong_beacon_included"
                                .into(),
                        );
                    }
                    let strong = *self
                        .latest_strong_beacon
                        .ok_or("BEACON_PROOF_MALFORMED: missing latest_strong_beacon")?;
                    let round = self
                        .strong_beacon_round
                        .ok_or("BEACON_PROOF_MALFORMED: missing strong_beacon_round")?;
                    let expected_key = global_state_key();
                    if let Some(sk) = &self.state_key {
                        if !ct_eq_bytes(&**sk, &expected_key) {
                            return Err(
                                "BEACON_PROOF_INVALID: state_key does not match GLOBAL V8 key"
                                    .into(),
                            );
                        }
                    }
                    let raw = verify_standalone_v8_state_proof(proof, &expected_key, &state_root)?
                        .ok_or("BEACON_PROOF_INVALID: exclusion proof supplied for GLOBAL state")?;
                    let DecodedStateEntry::Global(g) = decode_state_db_entry(&expected_key, raw)?
                    else {
                        return Err("BEACON_PROOF_INVALID: state entry is not Global".into());
                    };
                    let expected_threshold_entropy = round > 0 && strong != [0u8; 32];
                    if g.height != self.height
                        || !ct_eq_bytes(&*g.fast_beacon, &fast)
                        || !ct_eq_bytes(&*g.latest_strong_beacon, &strong)
                        || g.latest_strong_beacon_round != round
                        || self.threshold_entropy != expected_threshold_entropy
                        || self
                            .beacon_window_blocks
                            .is_some_and(|w| w != g.beacon_window_blocks)
                        || self
                            .beacon_window_slots
                            .is_some_and(|w| w != g.beacon_window_slots)
                    {
                        return Err(
                            "BEACON_PROOF_INVALID: GlobalEconomicsState mismatches tip height proof"
                                .into(),
                        );
                    }
                    (
                        self.height,
                        self.timestamp_unix_ms,
                        fast,
                        strong,
                        round,
                        true,
                        false,
                        None,
                        None,
                    )
                } else {
                    if self.strong_beacon_included
                        || self.latest_strong_beacon.is_some()
                        || self.strong_beacon_round.is_some()
                        || self.threshold_entropy
                    {
                        return Err(
                            "BEACON_PROOF_MISSING_STRONG_BEACON_PROOF: latest_strong_beacon supplied without GLOBAL state_proof"
                                .into(),
                        );
                    }
                    if self.state_key.is_some()
                        || self.beacon_window_blocks.is_some()
                        || self.beacon_window_slots.is_some()
                    {
                        return Err(
                            "BEACON_PROOF_INVALID: unverified state metadata supplied without GLOBAL state_proof"
                                .into(),
                        );
                    }
                    (
                        self.height,
                        self.timestamp_unix_ms,
                        fast,
                        [0u8; 32],
                        0,
                        false,
                        false,
                        None,
                        None,
                    )
                }
            }
            "round" => {
                let sb_claim = self
                    .strong_beacon
                    .as_ref()
                    .ok_or("BEACON_PROOF_MALFORMED: missing strong_beacon record")?;
                let round = sb_claim.round;
                if self.strong_beacon_round != Some(round) {
                    return Err("BEACON_PROOF_MALFORMED: strong_beacon_round mismatch".into());
                }
                let expected_key = beacon_round_state_key(round);
                if let Some(sk) = &self.state_key {
                    if !ct_eq_bytes(&**sk, &expected_key) {
                        return Err(
                            "BEACON_PROOF_INVALID: state_key does not match BEACON round key"
                                .into(),
                        );
                    }
                }
                let proof = self
                    .state_proof
                    .as_ref()
                    .ok_or("BEACON_PROOF_MALFORMED: missing round state_proof")?;
                let raw = verify_standalone_v8_state_proof(proof, &expected_key, &state_root)?
                    .ok_or(
                        "BEACON_PROOF_INVALID: exclusion proof supplied for StrongBeacon round",
                    )?;
                let DecodedStateEntry::BeaconEntry(BeaconNamespaceEntry::StrongBeacon {
                    strong_beacon,
                }) = decode_state_db_entry(&expected_key, raw)?
                else {
                    return Err("BEACON_PROOF_INVALID: state entry is not StrongBeacon".into());
                };
                if &strong_beacon != sb_claim
                    || self.height != strong_beacon.resolved_height
                    || self.timestamp_unix_ms != strong_beacon.resolved_timestamp_unix_ms
                    || self.latest_strong_beacon != Some(strong_beacon.beacon_output)
                    || !self.strong_beacon_included
                    || self.fast_beacon.is_some()
                    || self.randao_reveal.is_some()
                    || self.next_randao_commit.is_some()
                    || self.beacon_window_blocks.is_some()
                    || self.beacon_window_slots.is_some()
                    || self.threshold_entropy
                        != (!strong_beacon.weak && strong_beacon.contributor_count > 0)
                {
                    return Err(
                        "BEACON_PROOF_INVALID: proven StrongBeaconRecord mismatches bundle".into(),
                    );
                }
                if strong_beacon.resolved_height > block_height {
                    return Err(
                        "BEACON_PROOF_INVALID: StrongBeacon resolved_height exceeds proving block height"
                            .into(),
                    );
                }
                (
                    strong_beacon.resolved_height,
                    strong_beacon.resolved_timestamp_unix_ms,
                    [0u8; 32],
                    *strong_beacon.beacon_output,
                    round,
                    true,
                    strong_beacon.weak,
                    Some(strong_beacon.contributor_count),
                    Some(strong_beacon.min_contributors),
                )
            }
            other => {
                return Err(format!(
                    "BEACON_PROOF_MALFORMED: unknown beacon_kind '{other}'"
                ))
            }
        };

        let derived_randomness = match derive_domain_and_context {
            Some((domain, ctx)) => {
                if self.beacon_kind == "round" {
                    if weak {
                        return Err(
                            "BEACON_ROUND_WEAK: refusing application randomness derivation from under-threshold StrongBeacon round"
                                .into(),
                        );
                    }
                    Some(derive_strong_beacon_round_randomness(
                        &chain_id,
                        strong_beacon_round,
                        target_height,
                        &latest_strong_beacon,
                        domain,
                        ctx,
                    ))
                } else {
                    if !strong_beacon_verified {
                        return Err(
                            "BEACON_PROOF_MISSING_STRONG_BEACON_PROOF: cannot derive combined randomness without an authenticated GLOBAL state proof at target height"
                                .into(),
                        );
                    }
                    Some(derive_onchain_randomness(
                        &chain_id,
                        target_height,
                        &fast_beacon,
                        &latest_strong_beacon,
                        domain,
                        ctx,
                    ))
                }
            }
            None => None,
        };

        Ok(VerifiedRandomnessBeaconProof {
            kind: self.beacon_kind.clone(),
            chain_id,
            height: target_height,
            proof_height: block_height,
            timestamp_unix_ms: target_ts_ms,
            fast_beacon,
            latest_strong_beacon,
            strong_beacon_round,
            strong_beacon_verified,
            weak,
            contributor_count,
            min_contributors,
            derived_randomness,
            state_root,
            block_state_root,
            consensus_pk_digest,
            consensus_pk_pinned,
        })
    }
}

/// Unified isomorphic randomness beacon proof (`GET /chain/randomness/*`) across Simplex and Standalone.
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub enum BeaconProofEnvelope {
    Simplex(SimplexBeaconProofCbor),
    Standalone(StandaloneBeaconProof),
}

impl BeaconProofEnvelope {
    pub fn verify(
        &self,
        trust: &SimplexVerifierTrust<'_>,
        derive_domain_and_context: Option<(&str, &[u8])>,
    ) -> Result<VerifiedRandomnessBeaconProof, String> {
        match self {
            Self::Simplex(env) => env.verify(trust, derive_domain_and_context),
            Self::Standalone(env) => {
                if !trust.allow_unpinned && trust.pinned_validator_set_digest.is_none() {
                    return Err("BEACON_PROOF_UNPINNED".into());
                }
                env.verify(trust.pinned_validator_set_digest, derive_domain_and_context)
            }
        }
    }
}

/// Isomorphic standalone (`rta-core --serve`) PQ Timestamp Authority token.
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct StandaloneTsaToken {
    #[cbor(key = 1)]
    pub digest: ByteArray<32>,
    #[cbor(key = 2)]
    pub submitter: AccountId,
    #[cbor(key = 3)]
    pub anchored_height: u64,
    #[cbor(key = 4)]
    pub anchored_timestamp_unix_ms: u64,
    #[cbor(key = 5)]
    pub fast_beacon: ByteArray<32>,
    #[cbor(key = 6)]
    pub latest_strong_beacon: ByteArray<32>,
    #[cbor(key = 7)]
    #[serde(default)]
    pub idempotent_retry: bool,
    #[cbor(key = 8)]
    #[serde(default)]
    pub already_anchored: bool,
    #[cbor(key = 9)]
    pub state_proof: StandaloneStateProof,
}

impl StandaloneTsaToken {
    pub fn verify(
        &self,
        expected_digest: Option<&Hash256>,
        pinned_consensus_pk_digest: Option<&Hash256>,
    ) -> Result<VerifiedTimestampToken, String> {
        let digest = *self.digest;
        if let Some(exp) = expected_digest {
            if !ct_eq_bytes(exp, &digest) {
                return Err(format!(
                    "TSA_TOKEN_INVALID: token covers digest {}, expected {}",
                    hex::encode(digest),
                    hex::encode(exp)
                ));
            }
        }
        let expected_key = tsa_digest_state_key(&digest);
        let verified_proof = self
            .state_proof
            .verify(Some(&expected_key), pinned_consensus_pk_digest)?;
        let proven_at_height = verified_proof.height;
        let block_ts_ms = verified_proof.timestamp_unix_ms;
        if self.anchored_height > proven_at_height {
            return Err(format!(
                "TSA_TOKEN_INVALID: anchored_height {} exceeds proving block height {}",
                self.anchored_height, proven_at_height
            ));
        }
        if self.anchored_height == proven_at_height {
            if self.anchored_timestamp_unix_ms != block_ts_ms {
                return Err(format!(
                    "TSA_TOKEN_INVALID: anchored_timestamp_unix_ms {} != finalized anchoring block timestamp {}",
                    self.anchored_timestamp_unix_ms, block_ts_ms
                ));
            }
        } else if self.anchored_timestamp_unix_ms > block_ts_ms {
            return Err(format!(
                "TSA_TOKEN_INVALID: anchored_timestamp_unix_ms {} > later proving block timestamp {}",
                self.anchored_timestamp_unix_ms, block_ts_ms
            ));
        }
        let Some(DecodedStateEntry::BeaconEntry(BeaconNamespaceEntry::TimestampAnchor {
            timestamp_anchor,
        })) = verified_proof.entry
        else {
            return Err("TSA_TOKEN_INVALID: state entry is not TimestampAnchor".into());
        };
        if !ct_eq_bytes(&*timestamp_anchor.digest, &digest)
            || timestamp_anchor.submitter != self.submitter
            || timestamp_anchor.anchored_height != self.anchored_height
            || timestamp_anchor.timestamp_unix_ms != self.anchored_timestamp_unix_ms
            || !ct_eq_bytes(&*timestamp_anchor.fast_beacon, &*self.fast_beacon)
            || !ct_eq_bytes(
                &*timestamp_anchor.latest_strong_beacon,
                &*self.latest_strong_beacon,
            )
        {
            return Err(
                "TSA_TOKEN_INVALID: proven TimestampAnchorRecord mismatches token metadata".into(),
            );
        }
        Ok(VerifiedTimestampToken {
            digest,
            submitter: self.submitter,
            anchored_height: self.anchored_height,
            anchored_timestamp_unix_ms: self.anchored_timestamp_unix_ms,
            fast_beacon: *self.fast_beacon,
            latest_strong_beacon: *self.latest_strong_beacon,
            chain_id: verified_proof.chain_id,
            proven_at_height,
            state_root: verified_proof.state_root,
            block_state_root: verified_proof.block_state_root,
            consensus_pk_digest: verified_proof.consensus_pk_digest,
            consensus_pk_pinned: verified_proof.consensus_pk_pinned,
        })
    }
}

/// Unified isomorphic PQ Timestamp Authority token (`GET|POST /pki/tsa/timestamp*` & `/rpc/tsa/*`).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub enum TimestampTokenEnvelope {
    Simplex(SimplexTsaProofCbor),
    Standalone(StandaloneTsaToken),
}

impl TimestampTokenEnvelope {
    pub fn verify(
        &self,
        expected_digest: Option<&Hash256>,
        trust: &SimplexVerifierTrust<'_>,
    ) -> Result<VerifiedTimestampToken, String> {
        match self {
            Self::Simplex(env) => env.verify(expected_digest, trust),
            Self::Standalone(env) => {
                if !trust.allow_unpinned && trust.pinned_validator_set_digest.is_none() {
                    return Err("TSA_TOKEN_UNPINNED".into());
                }
                env.verify(expected_digest, trust.pinned_validator_set_digest)
            }
        }
    }
}

/// Isomorphic `GET /pki/tkd/keys` & `GET /pki/tkd/keys/{keyId}` directory and master proof response.
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct TkdKeysResponse {
    #[cbor(key = 1)]
    pub legacy_master_key_id: ByteArray<32>,
    #[cbor(key = 2)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub master_key_id: Option<ByteArray<32>>,
    #[cbor(key = 3)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mpk: Option<crate::pq_tkd::TkdIbeMasterPublicKeyV3>,
    #[cbor(key = 4)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub directory: Option<crate::state_delta::TkdDirectorySummary>,
    #[cbor(key = 5)]
    pub primary_proof: StateProofEnvelope,
    #[cbor(key = 6)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub directory_proof: Option<SubStateProof>,
    #[cbor(key = 7)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub budget_proof: Option<SubStateProof>,
}

impl TkdKeysResponse {
    pub fn verify_directory(
        &self,
        chain: &str,
        minimum_height: u64,
        trust: &SimplexVerifierTrust<'_>,
    ) -> Result<(u64, crate::state_delta::TkdDirectorySummary), String> {
        let is_simplex = self.primary_proof.is_simplex();
        let (chain_id, height, _, state_root, _, _, _, opt_raw) = self
            .primary_proof
            .verify_raw(Some(&crate::state_delta::global_state_key()), trust)?;
        let Some(raw) = opt_raw else {
            return Err("MISSING_GLOBAL_STATE".into());
        };
        let DecodedStateEntry::Global(g) =
            decode_state_db_entry(&crate::state_delta::global_state_key(), &raw)?
        else {
            return Err("MISSING_GLOBAL_STATE".into());
        };
        if chain_id != chain || height < minimum_height || height != g.height {
            return Err("TKD_DIRECTORY_HEIGHT_MISMATCH".into());
        }
        let dir_sub = self
            .directory_proof
            .as_ref()
            .ok_or("MISSING_TKD_DIRECTORY")?;
        let entry = dir_sub.verify_at_root(
            &crate::state_delta::tkd_directory_state_key(),
            &state_root,
            is_simplex,
        )?;
        let summary = match entry {
            Some(DecodedStateEntry::TkdDirectory(summary)) => summary,
            None => crate::state_delta::TkdDirectorySummary::default(),
            Some(_) => return Err("MISSING_TKD_DIRECTORY".into()),
        };
        if summary.entries.len() > crate::state_delta::MAX_TKD_DIRECTORY_MASTERS {
            return Err("TKD_DIRECTORY_MISMATCH".into());
        }
        if let Some(reported) = &self.directory {
            if reported != &summary {
                return Err("TKD_DIRECTORY_MISMATCH".into());
            }
        }
        Ok((height, summary))
    }

    pub fn verify_legacy_key_status(
        &self,
        chain: &str,
        minimum_height: u64,
        trust: &SimplexVerifierTrust<'_>,
        expected_key: &Hash256,
    ) -> Result<(u64, bool, crate::pq_tkd::ValidatedTkdMpk), String> {
        let (chain_id, height, ts_ms, _, _, _, _, opt_raw) = self
            .primary_proof
            .verify_raw(Some(&crate::state_delta::global_state_key()), trust)?;
        let Some(raw) = opt_raw else {
            return Err("MISSING_TKD_DIRECTORY".into());
        };
        let DecodedStateEntry::Global(g) =
            decode_state_db_entry(&crate::state_delta::global_state_key(), &raw)?
        else {
            return Err("MISSING_TKD_DIRECTORY".into());
        };
        if chain_id != chain
            || height < minimum_height
            || height != g.height
            || ts_ms != g.last_block_timestamp_ms
            || *self.legacy_master_key_id != *expected_key
            || *g.threshold_accounting.master.master_key_id != *expected_key
        {
            return Err("TKD_DIRECTORY_MISMATCH".into());
        }
        let raw_mpk = self.mpk.clone().ok_or("MISSING_TKD_MPK")?;
        if raw_mpk.master_key_id()? != *expected_key {
            return Err("UNKNOWN_MASTER".into());
        }
        let mpk = crate::pq_tkd::ValidatedTkdMpk::try_new(raw_mpk)?;
        Ok((height, g.threshold_accounting.master.retired, mpk))
    }

    pub fn verify_legacy_key(
        &self,
        chain: &str,
        minimum_height: u64,
        trust: &SimplexVerifierTrust<'_>,
        expected_key: &Hash256,
    ) -> Result<(u64, crate::pq_tkd::ValidatedTkdMpk), String> {
        let (h, _, mpk) =
            self.verify_legacy_key_status(chain, minimum_height, trust, expected_key)?;
        Ok((h, mpk))
    }

    pub fn verify_master(
        &self,
        chain: &str,
        minimum_height: u64,
        trust: &SimplexVerifierTrust<'_>,
        expected_key: &Hash256,
    ) -> Result<VerifiedTkdMaster, String> {
        self.verify_master_internal(chain, minimum_height, trust, expected_key, None)
    }

    pub fn verify_app_master(
        &self,
        chain: &str,
        minimum_height: u64,
        trust: &SimplexVerifierTrust<'_>,
        expected_key: &Hash256,
        usage: AppMasterUse,
    ) -> Result<VerifiedTkdMaster, String> {
        if trust.allow_unpinned {
            return Err("application master requires pinned finality".into());
        }
        self.verify_master_internal(chain, minimum_height, trust, expected_key, Some(usage))
    }

    fn verify_master_internal(
        &self,
        chain: &str,
        minimum_height: u64,
        trust: &SimplexVerifierTrust<'_>,
        expected_key: &Hash256,
        usage: Option<AppMasterUse>,
    ) -> Result<VerifiedTkdMaster, String> {
        let is_simplex = self.primary_proof.is_simplex();
        let master_state_key = crate::state_delta::tkd_master_state_key(expected_key);
        let (chain_id, height, _, state_root, _, _, _, opt_raw) = self
            .primary_proof
            .verify_raw(Some(&master_state_key), trust)?;
        let Some(raw) = opt_raw else {
            return Err("MISSING_TKD_MASTER_RECORD".into());
        };
        let DecodedStateEntry::TkdMaster(rec) = decode_state_db_entry(&master_state_key, &raw)?
        else {
            return Err("MISSING_TKD_MASTER_RECORD".into());
        };
        if chain_id != chain || height < minimum_height || *rec.master_key_id != *expected_key {
            return Err("TKD_MASTER_MISMATCH".into());
        }
        if let Some(reported_id) = &self.master_key_id {
            if **reported_id != *expected_key {
                return Err("TKD_MASTER_MISMATCH".into());
            }
        }
        if let Some(budget_sub) = &self.budget_proof {
            let b_entry = budget_sub
                .verify_at_root(
                    &crate::state_delta::tkd_budget_state_key(expected_key),
                    &state_root,
                    is_simplex,
                )
                .map_err(|_| "TKD_MASTER_BUDGET_PROOF_MISMATCH")?;
            let Some(DecodedStateEntry::TkdBudget(b)) = b_entry else {
                return Err("TKD_MASTER_BUDGET_PROOF_MISMATCH".into());
            };
            if b != rec.budget {
                return Err("TKD_MASTER_BUDGET_PROOF_MISMATCH".into());
            }
        }
        if let Some(usage) = usage {
            use crate::pq_tkd::lifecycle::MasterLifecycleStatus;
            let dir_sub = self
                .directory_proof
                .as_ref()
                .ok_or("missing application directory proof")?;
            let dir_entry = dir_sub
                .verify_at_root(
                    &crate::state_delta::tkd_directory_state_key(),
                    &state_root,
                    is_simplex,
                )
                .map_err(|_| "application master directory mismatch")?;
            let Some(DecodedStateEntry::TkdDirectory(directory)) = dir_entry else {
                return Err("missing application directory".into());
            };
            if rec.activated_height > height
                || !rec.purpose.is_identity()
                || directory.rho_a != rec.mpk.rho_a
                || !directory.entries.iter().any(|e| {
                    e.master_key_id == rec.master_key_id
                        && e.purpose == rec.purpose
                        && e.generation == rec.generation
                        && e.status == rec.status
                        && e.activated_epoch == rec.activated_epoch
                        && e.mpk_digest == rec.mpk.mpk_digest
                })
            {
                return Err("application master directory mismatch".into());
            }
            match rec.status {
                MasterLifecycleStatus::Active
                    if directory.is_active_identity_master(&rec) => {}
                MasterLifecycleStatus::ExtractOnly { sunset_height }
                    if usage == AppMasterUse::Extract && height.saturating_add(1) < sunset_height =>
                {}
                _ => return Err("application master unavailable for selected operation".into()),
            }
        }
        let mpk = if let Some(authority) = &rec.authority {
            rec.mpk.with_authenticated_roster(
                *rec.master_key_id,
                authority
                    .threshold
                    .try_into()
                    .map_err(|_| "invalid threshold")?,
                authority.members.len(),
            )?
        } else {
            rec.mpk.clone()
        };
        let validated = crate::pq_tkd::ValidatedTkdMpk::try_new(mpk)?;
        Ok((height, rec, validated))
    }
}

/// Isomorphic `GET /chain/timelock/utc/{unlock_unix_secs}` (`/rpc/timelock/utc/{unlock_unix_secs}`) response.
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct PublicTimelockKeyResponse {
    #[cbor(key = 1)]
    pub status: String,
    #[cbor(key = 2)]
    pub unlock_unix_secs: u64,
    #[cbor(key = 3)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub master_key_id: Option<ByteArray<32>>,
    #[cbor(key = 4)]
    pub extracted_height: u64,
    #[cbor(key = 5)]
    pub extracted_timestamp_unix_ms: u64,
    #[cbor(key = 6)]
    pub mpk_digest: ByteArray<32>,
    #[cbor(key = 7)]
    pub enforced_scope: String,
    #[cbor(key = 8)]
    pub identity: String,
    #[cbor(key = 9)]
    pub packed_sk: crate::pq_tkd::PackedTkdIdentityKeyV3,
    #[cbor(key = 10)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proof: Option<StateProofEnvelope>,
}

/// Compact randomness beacon proof (`SimplexHeader` + 3-tier `SimplexProofAuth`, isomorphic in JSON & CBOR).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct SimplexBeaconProofCbor {
    #[cbor(key = 1)]
    pub version: u8,
    #[cbor(key = 2)]
    pub beacon_kind: String,
    #[cbor(key = 3)]
    pub target_header: SimplexHeader,
    #[cbor(key = 4)]
    pub auth: SimplexProofAuthCbor,
}

fn verify_tsa_leaf(
    hdr: &SimplexHeader,
    digest: &Hash256,
    submitter: AccountId,
    ordinal: u64,
    tx: Option<&CanonicalTxEntry>,
    op: Option<&CanonicalSysOpEntry>,
    proof: &[u8],
) -> Result<(), String> {
    let invalid = |e: String| format!("TSA_TOKEN_INVALID: {e}");
    match (tx, op) {
        (Some(entry), None) => {
            entry.payload.validate_canonical().map_err(invalid)?;
            if entry.sender != submitter
                || entry.chain_id != hdr.chain_id
                || !matches!(
                    &entry.payload,
                    CanonicalTxPayload::Standard {
                        payload: SystemPrimitivePayload::AnchorTimestampDigest { digest: d }
                    } if ct_eq_bytes(&**d, digest)
                )
            {
                return Err("TSA_TOKEN_INVALID: transaction mismatch".into());
            }
            verify_tx_inclusion_proof(
                &hdr.tx_subtree_root,
                hdr.tx_count as u64,
                ordinal,
                &entry.tx_id(),
                proof,
            )
        }
        (None, Some(entry)) => {
            entry.validate_canonical().map_err(invalid)?;
            if ordinal >= hdr.system_op_count as u64
                || !matches!(
                    entry,
                    CanonicalSysOpEntry::Standard {
                        op: SystemOp::AnchorTimestampDigest { digest: d, height, timestamp_unix_ms, owner }
                    } if ct_eq_bytes(&**d, digest) && *owner == submitter
                        && *height == hdr.height && *timestamp_unix_ms == hdr.timestamp_unix_ms
                )
            {
                return Err("TSA_TOKEN_INVALID: system operation mismatch".into());
            }
            let root = evaluate_subtree_inclusion_proof(
                0,
                hdr.system_op_count as u64,
                ordinal,
                &entry.leaf_hash(),
                proof,
            )
            .map_err(invalid)?;
            if root != *hdr.system_ops_subtree_root {
                return Err("TSA_TOKEN_INVALID: system operation root mismatch".into());
            }
            Ok(())
        }
        _ => Err("TSA_TOKEN_MALFORMED: exactly one anchoring entry required".into()),
    }
}

/// Compact binary CBOR PQ Timestamp Authority token (`Accept: application/cbor`, `~1.1 KB` under `"simplex-landmark"`).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct SimplexTsaProofCbor {
    #[cbor(key = 1)]
    pub version: u8,
    #[cbor(key = 2)]
    pub digest: ByteArray<32>,
    #[cbor(key = 3)]
    pub submitter: AccountId,
    #[cbor(key = 4)]
    pub target_header: SimplexHeader,
    #[cbor(key = 5)]
    pub tx_ordinal: u32,
    #[cbor(key = 6)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tx_entry: Option<CanonicalTxEntry>,
    #[cbor(key = 7)]
    pub tx_inclusion_proof: ByteBuf,
    #[cbor(key = 8)]
    pub auth: SimplexProofAuthCbor,
    /// Mutually exclusive with key 6. Keys 5 and 7 are relative to the selected subtree.
    #[cbor(key = 9)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sysop_entry: Option<CanonicalSysOpEntry>,
}

/// Compact binary CBOR transaction inclusion proof (`GET /rpc/tx/{height}/{ordinal}/proof`).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct SimplexTxProofCbor {
    #[cbor(key = 1)]
    pub version: u8,
    #[cbor(key = 2)]
    pub target_header: SimplexHeader,
    #[cbor(key = 3)]
    pub tx_ordinal: u32,
    #[cbor(key = 4)]
    pub tx_entry: CanonicalTxEntry,
    #[cbor(key = 5)]
    pub tx_inclusion_proof: ByteBuf,
    #[cbor(key = 6)]
    pub auth: SimplexProofAuthCbor,
}

pub type SimplexBeaconProof = SimplexBeaconProofCbor;
pub type SimplexTsaProof = SimplexTsaProofCbor;
pub type SimplexTxProof = SimplexTxProofCbor;

impl SimplexBeaconProofCbor {
    pub fn verify(
        &self,
        trust: &SimplexVerifierTrust<'_>,
        derive_domain_and_context: Option<(&str, &[u8])>,
    ) -> Result<VerifiedRandomnessBeaconProof, String> {
        if self.version != 1 {
            return Err("BEACON_CBOR_UNSUPPORTED_VERSION".into());
        }
        let (proof_height, consensus_pk_digest, consensus_pk_pinned) =
            self.auth.verify_header(&self.target_header, trust)?;
        let hdr = &self.target_header;
        let (target_h, target_ts, fast, strong, round, weak, contrib, min_c) =
            match self.beacon_kind.as_str() {
                "latest" | "height" => (
                    hdr.height,
                    hdr.timestamp_unix_ms,
                    *hdr.block_entropy,
                    *hdr.latest_strong_beacon,
                    hdr.latest_strong_beacon_round,
                    false,
                    None,
                    None,
                ),
                "round" => {
                    let sb = hdr
                        .settled_strong_beacon
                        .as_ref()
                        .ok_or("BEACON_CBOR_MISSING_SETTLED_STRONG_BEACON")?;
                    if sb.resolved_height != hdr.height
                        || sb.resolved_timestamp_unix_ms != hdr.timestamp_unix_ms
                    {
                        return Err("BEACON_CBOR_SETTLED_RECORD_MISMATCH".into());
                    }
                    (
                        sb.resolved_height,
                        sb.resolved_timestamp_unix_ms,
                        *hdr.block_entropy,
                        *sb.beacon_output,
                        sb.round,
                        sb.weak,
                        Some(sb.contributor_count),
                        Some(sb.min_contributors),
                    )
                }
                other => return Err(format!("BEACON_CBOR_UNKNOWN_KIND: {other}")),
            };
        let derived_randomness = match derive_domain_and_context {
            Some((domain, ctx)) => {
                if self.beacon_kind == "round" {
                    if weak {
                        return Err("BEACON_ROUND_WEAK".into());
                    }
                    Some(derive_strong_beacon_round_randomness(
                        &hdr.chain_id,
                        round,
                        target_h,
                        &strong,
                        domain,
                        ctx,
                    ))
                } else {
                    Some(derive_onchain_randomness(
                        &hdr.chain_id,
                        target_h,
                        &fast,
                        &strong,
                        domain,
                        ctx,
                    ))
                }
            }
            None => None,
        };
        Ok(VerifiedRandomnessBeaconProof {
            kind: self.beacon_kind.clone(),
            chain_id: hdr.chain_id.clone(),
            height: target_h,
            proof_height,
            timestamp_unix_ms: target_ts,
            fast_beacon: fast,
            latest_strong_beacon: strong,
            strong_beacon_round: round,
            strong_beacon_verified: true,
            weak,
            contributor_count: contrib,
            min_contributors: min_c,
            derived_randomness,
            state_root: *hdr.state_root,
            block_state_root: *hdr.block_state_root,
            consensus_pk_digest,
            consensus_pk_pinned,
        })
    }
}

impl SimplexTsaProofCbor {
    pub fn verify(
        &self,
        expected_digest: Option<&Hash256>,
        trust: &SimplexVerifierTrust<'_>,
    ) -> Result<VerifiedTimestampToken, String> {
        if self.version != 1 {
            return Err("TSA_CBOR_UNSUPPORTED_VERSION".into());
        }
        if let Some(exp) = expected_digest {
            if !ct_eq_bytes(exp, &*self.digest) {
                return Err("TSA_CBOR_DIGEST_MISMATCH".into());
            }
        }
        let (proven_at_height, consensus_pk_digest, consensus_pk_pinned) =
            self.auth.verify_header(&self.target_header, trust)?;
        verify_tsa_leaf(
            &self.target_header,
            &self.digest,
            self.submitter,
            self.tx_ordinal as u64,
            self.tx_entry.as_ref(),
            self.sysop_entry.as_ref(),
            &self.tx_inclusion_proof,
        )?;
        Ok(VerifiedTimestampToken {
            digest: *self.digest,
            submitter: self.submitter,
            anchored_height: self.target_header.height,
            anchored_timestamp_unix_ms: self.target_header.timestamp_unix_ms,
            fast_beacon: *self.target_header.block_entropy,
            latest_strong_beacon: *self.target_header.latest_strong_beacon,
            chain_id: self.target_header.chain_id.clone(),
            proven_at_height,
            state_root: *self.target_header.state_root,
            block_state_root: *self.target_header.block_state_root,
            consensus_pk_digest,
            consensus_pk_pinned,
        })
    }
}

impl SimplexTxProofCbor {
    pub fn verify(
        &self,
        trust: &SimplexVerifierTrust<'_>,
    ) -> Result<(SimplexHeader, u32, CanonicalTxEntry, u64), String> {
        if self.version != 1 {
            return Err("TX_PROOF_CBOR_UNSUPPORTED_VERSION".into());
        }
        let (proven_at_height, _, pinned) = self.auth.verify_header(&self.target_header, trust)?;
        if !pinned {
            return Err("TX_PROOF_UNPINNED".into());
        }
        self.tx_entry.payload.validate_canonical()?;
        if self.tx_entry.chain_id != self.target_header.chain_id {
            return Err("TX_PROOF_CBOR_CHAIN_ID_MISMATCH".into());
        }
        verify_tx_inclusion_proof(
            &self.target_header.tx_subtree_root,
            self.target_header.tx_count as u64,
            self.tx_ordinal as u64,
            &self.tx_entry.tx_id(),
            &self.tx_inclusion_proof,
        )?;
        Ok((
            self.target_header.clone(),
            self.tx_ordinal,
            self.tx_entry.clone(),
            proven_at_height,
        ))
    }
}

/// Verifies a binary CBOR randomness beacon proof (`Accept: application/cbor`) offline (`< 5 µs` on Landmark).
pub fn verify_randomness_beacon_proof_cbor(
    raw_cbor: &[u8],
    trust: &SimplexVerifierTrust<'_>,
    derive_domain_and_context: Option<(&str, &[u8])>,
) -> Result<VerifiedRandomnessBeaconProof, String> {
    if let Ok(env) = wire_codec::decode::<BeaconProofEnvelope>(WireFormat::Cbor, raw_cbor) {
        return env.verify(trust, derive_domain_and_context);
    }
    let env: SimplexBeaconProofCbor = wire_codec::decode(WireFormat::Cbor, raw_cbor)
        .map_err(|e| format!("BEACON_CBOR_DECODE_FAILED: {e}"))?;
    env.verify(trust, derive_domain_and_context)
}

/// Verifies a binary CBOR PQ Timestamp Authority token (`Accept: application/cbor`, `~1.1 KB`, `< 5 µs` on Landmark).
pub fn verify_timestamp_token_cbor(
    raw_cbor: &[u8],
    expected_digest: Option<&Hash256>,
    trust: &SimplexVerifierTrust<'_>,
) -> Result<VerifiedTimestampToken, String> {
    if let Ok(env) = wire_codec::decode::<TimestampTokenEnvelope>(WireFormat::Cbor, raw_cbor) {
        return env.verify(expected_digest, trust);
    }
    let env: SimplexTsaProofCbor = wire_codec::decode(WireFormat::Cbor, raw_cbor)
        .map_err(|e| format!("TSA_CBOR_DECODE_FAILED: {e}"))?;
    env.verify(expected_digest, trust)
}

/// Verifies a transaction inclusion proof (`GET /rpc/tx/{height}/{ordinal}/proof`) in JSON or CBOR.
pub fn verify_tx_proof_wire(
    format: WireFormat,
    raw: &[u8],
    trust: &SimplexVerifierTrust<'_>,
) -> Result<(SimplexHeader, u32, CanonicalTxEntry, u64), String> {
    let env: SimplexTxProofCbor =
        wire_codec::decode(format, raw).map_err(|e| format!("TX_PROOF_DECODE_FAILED: {e}"))?;
    env.verify(trust)
}

/// Verifies a binary CBOR transaction inclusion proof (`GET /rpc/tx/{height}/{ordinal}/proof`) offline.
pub fn verify_tx_proof_cbor(
    raw_cbor: &[u8],
    trust: &SimplexVerifierTrust<'_>,
) -> Result<(SimplexHeader, u32, CanonicalTxEntry, u64), String> {
    verify_tx_proof_wire(WireFormat::Cbor, raw_cbor, trust)
}

#[test]
fn light_client_unpinned_cbor_is_not_a_trust_anchor() {
    let header = crate::block::epoch_test_header();
    let auth = SimplexProofAuthCbor::Mldsa65 {
        validator_set_digest: [0; 32].into(),
        validator_pks: vec![],
        signatures: vec![],
        ancestry_proof: None,
    };
    let mut trust = SimplexVerifierTrust::default();
    assert_eq!(
        auth.verify_header(&header, &trust).unwrap_err(),
        "SIMPLEX_PROOF_UNPINNED"
    );
    trust.allow_unpinned = true;
    assert_eq!(
        auth.verify_header(&header, &trust).unwrap_err(),
        "SIMPLEX_CBOR_PROOF_MISSING_VALIDATOR_PKS"
    );
}

#[cfg(all(test, feature = "dev-single-host"))]
#[test]
fn tkd_master_proof_rejects_exclusion_or_mismatched_budget_subproof() {
    use crate::pq_tkd::lifecycle::{MasterBudget, MasterLifecycleStatus, Purpose};
    use crate::pq_tkd::run_pq_tkd_dkg_with_rho;
    use crate::shamir::setup_pairwise_prf_network;
    use crate::state_delta::{
        encode_tkd_budget_value, encode_tkd_master_value, tkd_budget_state_key,
        tkd_master_state_key, TkdMasterRecord,
    };
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    let mut rng = ChaCha20Rng::from_seed([0x41; 32]);
    let books = setup_pairwise_prf_network(3, &mut rng);
    let (mpk, _) =
        run_pq_tkd_dkg_with_rho(1, 2, &[1, 2, 3], 1, &books, [0x42; 32], &mut rng).unwrap();
    let key_id = mpk.master_key_id().unwrap();
    let rec = TkdMasterRecord {
        master_key_id: key_id.into(),
        generation: 1,
        purpose: Purpose::Identity,
        status: MasterLifecycleStatus::Active,
        plan_id: [0x21; 32].into(),
        activated_height: 1,
        activated_epoch: 1,
        mpk,
        anchor_commitments: Default::default(),
        budget: MasterBudget::prepare(key_id.into(), Purpose::Identity).unwrap(),
        epoch_slots_used: Default::default(),
        epoch_pool_capacity: [(1, 4)].into(),
        pair_commitments: Default::default(),
        prior_anchor_generations: Default::default(),
        retired_effective_height: None,
        authority: None,
    };
    let master_key = tkd_master_state_key(&key_id);
    let master_val = encode_tkd_master_value(&rec).unwrap();
    let (master_root, master_proof) =
        test_single_leaf_qmdb_inclusion_proof(&master_key, &master_val);

    let mut header = crate::block::epoch_test_header();
    header.height = 1;
    header.parent_header_log_root = crate::mtc_plants::MtcSingleLogFrontier::new(1)
        .root_hash()
        .into();
    header.state_root = master_root.into();
    let (lm, wots_pin) = test_stark_landmark(&header);
    let auth = SimplexProofAuthCbor::Stark {
        landmark: Box::new(lm),
        inclusion_proof: vec![].into(),
    };
    let trust = SimplexVerifierTrust {
        pinned_wots_validator_root: Some(&wots_pin),
        ..Default::default()
    };

    let base_resp = TkdKeysResponse {
        legacy_master_key_id: [0x11; 32].into(),
        master_key_id: Some(key_id.into()),
        mpk: Some(rec.mpk.clone()),
        directory: None,
        primary_proof: StateProofEnvelope::Simplex(SimplexStateProof {
            state_key: master_key.into(),
            proof: master_proof,
            target_header: header.clone(),
            auth,
        }),
        directory_proof: None,
        budget_proof: None,
    };
    for fmt in [WireFormat::Json, WireFormat::Cbor] {
        let encoded = wire_codec::encode(fmt, &base_resp).unwrap();
        let (h, verified_rec, _) =
            verify_tkd_master_wire(fmt, &encoded, &header.chain_id, 1, &trust, &key_id).unwrap();
        assert_eq!(h, 1);
        assert_eq!(verified_rec, rec);
    }

    // 1. An `Exclusion` `budget_proof` must be rejected (`P2-4`).
    let budget_key = tkd_budget_state_key(&key_id);
    let (_, excl_proof) = test_single_leaf_qmdb_exclusion_proof(&budget_key);
    let mut with_exclusion = base_resp.clone();
    with_exclusion.budget_proof = Some(SubStateProof::Simplex {
        state_key: budget_key.into(),
        proof: excl_proof,
    });
    for fmt in [WireFormat::Json, WireFormat::Cbor] {
        let encoded = wire_codec::encode(fmt, &with_exclusion).unwrap();
        assert_eq!(
            verify_tkd_master_wire(fmt, &encoded, &header.chain_id, 1, &trust, &key_id)
                .unwrap_err(),
            "TKD_MASTER_BUDGET_PROOF_MISMATCH"
        );
    }

    // 2. An `Inclusion` `budget_proof` with matching budget value, but from a different
    // `state_root`, must also be rejected (`P2-4`).
    let budget_val = encode_tkd_budget_value(&rec.budget).unwrap();
    let (b_root, b_proof) = test_single_leaf_qmdb_inclusion_proof(&budget_key, &budget_val);
    assert_ne!(b_root, master_root);
    let mut with_diff_root = base_resp;
    with_diff_root.budget_proof = Some(SubStateProof::Simplex {
        state_key: budget_key.into(),
        proof: b_proof,
    });
    for fmt in [WireFormat::Json, WireFormat::Cbor] {
        let encoded = wire_codec::encode(fmt, &with_diff_root).unwrap();
        assert_eq!(
            verify_tkd_master_wire(fmt, &encoded, &header.chain_id, 1, &trust, &key_id)
                .unwrap_err(),
            "TKD_MASTER_BUDGET_PROOF_MISMATCH"
        );
    }
}
