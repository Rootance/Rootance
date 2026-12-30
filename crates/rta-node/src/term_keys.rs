//! Term-Scoped L1 Consensus Vote-Key Rotation, Post-Finality `T = N - f` Turn Attestations,
//! and Dual-Store Snapshot-Rollback Guard.
//!
//! Defends Rootance's L1 Simplex `ML-DSA-65` validators against three lifecycle/custody failures:
//! 1. **Forward-secure term vote-key rotation (`VoteKeyPost` & `TermTransitionPlan`)**:
//!    Separates a validator's long-term P2P identity key from its per-term Simplex consensus vote
//!    key. Each `VoteKeyPost` must be signed by the validator's **active term vote key** (never the
//!    long-term identity key) AND include a proof-of-possession (`PoP`) under the new vote key so no
//!    peer can copy another validator's public key. [`TermTransitionPlan::resolve`] enforces that at
//!    most `f = (N - 1) / 3` validators carry an unchanged vote key into the next term.
//! 2. **Post-finality `T = N - f` [`TurnHandoverCertificate`] (Skipped-Block Stray-Finalize defense)**:
//!    In Simplex, a proposal at the turn boundary can collect up to `N - f - 1` `Finalize` votes
//!    (`f` Byzantine + `N - 2f - 1` honest votes cast before a timeout nullifies that view) and
//!    still be skipped. If `f + 1` honest validators retired and leaked their old vote keys after
//!    only an `f + 1` certificate or pre-finality header witness, an adversary could forge the
//!    remaining `Finalize` signatures on the skipped block! [`LocalFinalityLedger`] therefore emits
//!    a [`TurnAttestation`] **strictly after local finality** (enforcing a single finalized block
//!    digest per height), and [`TurnHandoverCertificate`] requires a full **`T = N - f` quorum**
//!    under the current term's indexed vote keys before crossing the turn and erasing old keys.
//! 3. **Ping-pong [`TermVoteKeyStore`] & [`verify_validator_startup_rollback`]**:
//!    Persists rotated and pending term vote seeds encrypted under `ChaCha20-Poly1305` (keyed via
//!    `SHAKE256` from the operator's off-disk validator seed) in an integrity-checked dual-slot
//!    (`left`/`right`, `0600`) key store. The validator key that the operator supplies at start is
//!    never written to disk.
//!    Tracks coupled monotonic sequence numbers (`write_seq` vs `chain_seq`) across the vote key
//!    store and chain storage directory so wiping or restoring a stale VM/disk snapshot of either
//!    one is caught at startup before a single double-vote can be signed. Both are only independent
//!    if `RTA_VOTE_KEYSTORE_DIR` names a different volume: by default the key store lies inside
//!    `--data-dir`, and restoring or wiping that whole directory goes unnoticed.

use crate::mldsa_scheme::{MlDsa65PrivateKey, MlDsa65PublicKey, MlDsa65SimplexScheme, MLDSA65_SEED_LEN};
use chacha20poly1305::{
    aead::{Aead as _, KeyInit as _, Payload},
    ChaCha20Poly1305,
};
use commonware_cryptography::{certificate::Roster as _, Signer as _};
use commonware_utils::ordered::Set;
use rand::rngs::SysRng;
use rand::TryRng as _;
use rta_core::{
    light_client::compute_simplex_validator_set_digest,
    ring::{sig_within_sample_in_ball_limit, PK_BYTES, SIG_BYTES},
};
use serde::{Deserialize, Serialize};
use serde_bytes::{ByteArray, ByteBuf};
use sha3::{Digest as _, Sha3_256};
use shake::{ExtendableOutput as _, Shake256, XofReader as _};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::Write as _,
    path::{Path, PathBuf},
};
use zeroize::{Zeroize as _, Zeroizing};

const VOTE_KEY_POST_DOMAIN: &[u8] = b"RTA-SIMPLEX-VOTE-KEY-POST-V1|";
const VOTE_KEY_POP_DOMAIN: &[u8] = b"RTA-SIMPLEX-VOTE-KEY-POP-V1|";
const TURN_DIGEST_DOMAIN: &[u8] = b"RTA-SIMPLEX-TURN-DIGEST-V1|";
const TURN_ATTEST_DOMAIN: &[u8] = b"RTA-SIMPLEX-TURN-ATTEST-V1|";
const KEYSTORE_FILE_MAGIC: &[u8; 24] = b"RTA-TERM-VOTE-KEYSTORE02";
const KEYSTORE_AEAD_KDF_DOMAIN: &[u8] = b"RTA-TERM-KEYSTORE-AEAD-V2|";
const CHAIN_SEQ_FILE_MAGIC: &[u8; 16] = b"RTA-CHAIN-SEQ-01";
const CHAIN_SEQ_FILENAME: &str = "rta-chain-consensus-seq-v1";

/// Computes the deterministic 32-byte `turn_digest` identifying a committee term handover.
pub fn compute_turn_digest(
    chain_id: &str,
    prev_turn_digest: Option<&[u8; 32]>,
    turn_height: u64,
    turn_block_digest: &[u8; 32],
    next_validator_set_digest: &[u8; 32],
) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(TURN_DIGEST_DOMAIN);
    h.update((chain_id.len() as u32).to_be_bytes());
    h.update(chain_id.as_bytes());
    match prev_turn_digest {
        Some(prev) => {
            h.update([1u8]);
            h.update(prev);
        }
        None => h.update([0u8]),
    }
    h.update(turn_height.to_be_bytes());
    h.update(turn_block_digest);
    h.update(next_validator_set_digest);
    h.finalize().into()
}

fn vote_key_post_payload(
    chain_id: &str,
    current_validator_set_digest: &[u8; 32],
    current_turn_digest: Option<&[u8; 32]>,
    validator_index: u32,
    next_vote_pk: &[u8; PK_BYTES],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(VOTE_KEY_POST_DOMAIN.len() + chain_id.len() + 96 + PK_BYTES);
    out.extend_from_slice(VOTE_KEY_POST_DOMAIN);
    out.extend_from_slice(&(chain_id.len() as u32).to_be_bytes());
    out.extend_from_slice(chain_id.as_bytes());
    out.extend_from_slice(current_validator_set_digest);
    match current_turn_digest {
        Some(td) => {
            out.push(1);
            out.extend_from_slice(td);
        }
        None => out.push(0),
    }
    out.extend_from_slice(&validator_index.to_be_bytes());
    out.extend_from_slice(next_vote_pk);
    out
}

fn vote_key_pop_payload(
    chain_id: &str,
    current_validator_set_digest: &[u8; 32],
    current_turn_digest: Option<&[u8; 32]>,
    validator_index: u32,
    current_vote_pk: &[u8; PK_BYTES],
    next_vote_pk: &[u8; PK_BYTES],
) -> Vec<u8> {
    let mut out =
        Vec::with_capacity(VOTE_KEY_POP_DOMAIN.len() + chain_id.len() + 96 + 2 * PK_BYTES);
    out.extend_from_slice(VOTE_KEY_POP_DOMAIN);
    out.extend_from_slice(&(chain_id.len() as u32).to_be_bytes());
    out.extend_from_slice(chain_id.as_bytes());
    out.extend_from_slice(current_validator_set_digest);
    match current_turn_digest {
        Some(td) => {
            out.push(1);
            out.extend_from_slice(td);
        }
        None => out.push(0),
    }
    out.extend_from_slice(&validator_index.to_be_bytes());
    out.extend_from_slice(current_vote_pk);
    out.extend_from_slice(next_vote_pk);
    out
}

/// Validator's signed announcement rotating its current term vote key to `next_vote_pk`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VoteKeyPost {
    pub validator_index: u32,
    pub current_vote_pk: ByteArray<PK_BYTES>,
    pub next_vote_pk: ByteArray<PK_BYTES>,
    pub current_vote_sig: ByteBuf,
    pub next_key_pop_sig: ByteBuf,
}

impl VoteKeyPost {
    /// Signs a valid [`VoteKeyPost`] using the validator's **active term vote key** AND proves
    /// possession of `next_vote_sk`.
    pub fn sign(
        chain_id: &str,
        current_validator_set_digest: &[u8; 32],
        current_turn_digest: Option<&[u8; 32]>,
        validator_index: u32,
        current_vote_sk: &MlDsa65PrivateKey,
        next_vote_sk: &MlDsa65PrivateKey,
    ) -> Result<Self, &'static str> {
        if chain_id.is_empty() {
            return Err("VOTE_KEY_POST_EMPTY_CHAIN_ID");
        }
        let current_pk = *current_vote_sk.raw_pk_bytes();
        let next_pk = *next_vote_sk.raw_pk_bytes();
        let post_msg = vote_key_post_payload(
            chain_id,
            current_validator_set_digest,
            current_turn_digest,
            validator_index,
            &next_pk,
        );
        let pop_msg = vote_key_pop_payload(
            chain_id,
            current_validator_set_digest,
            current_turn_digest,
            validator_index,
            &current_pk,
            &next_pk,
        );
        let sig_cur = current_vote_sk
            .try_sign_payload_checked(&post_msg)
            .ok_or("VOTE_KEY_POST_CURRENT_SIGN_FAULT")?;
        let sig_pop = next_vote_sk
            .try_sign_payload_checked(&pop_msg)
            .ok_or("VOTE_KEY_POST_POP_SIGN_FAULT")?;
        Ok(Self {
            validator_index,
            current_vote_pk: ByteArray::new(current_pk),
            next_vote_pk: ByteArray::new(next_pk),
            current_vote_sig: ByteBuf::from(sig_cur.as_array().to_vec()),
            next_key_pop_sig: ByteBuf::from(sig_pop.as_array().to_vec()),
        })
    }

    /// Verifies that this post was signed by `expected_current_vote_pk` (the active vote key at
    /// `validator_index`, NOT a separate identity key) and carries a valid `PoP` under `next_vote_pk`.
    pub fn verify(
        &self,
        chain_id: &str,
        current_participants: &Set<MlDsa65PublicKey>,
        current_validator_set_digest: &[u8; 32],
        current_turn_digest: Option<&[u8; 32]>,
    ) -> Result<MlDsa65PublicKey, &'static str> {
        let seat_pk = current_participants
            .get(self.validator_index as usize)
            .ok_or("VOTE_KEY_POST_INDEX_OUT_OF_RANGE")?;
        if seat_pk.as_array() != &*self.current_vote_pk {
            return Err("VOTE_KEY_POST_SIGNER_NOT_ACTIVE_VOTE_KEY");
        }
        let cur_sig: &[u8; SIG_BYTES] = self
            .current_vote_sig
            .as_slice()
            .try_into()
            .map_err(|_| "VOTE_KEY_POST_MALFORMED_CURRENT_SIG")?;
        let pop_sig: &[u8; SIG_BYTES] = self
            .next_key_pop_sig
            .as_slice()
            .try_into()
            .map_err(|_| "VOTE_KEY_POST_MALFORMED_POP_SIG")?;
        if !sig_within_sample_in_ball_limit(cur_sig) || !sig_within_sample_in_ball_limit(pop_sig) {
            return Err("VOTE_KEY_POST_SAMPLE_IN_BALL_LIMIT");
        }
        let next_pk = MlDsa65PublicKey::from_bytes(*self.next_vote_pk)
            .map_err(|_| "VOTE_KEY_POST_INVALID_NEXT_PK")?;

        let post_msg = vote_key_post_payload(
            chain_id,
            current_validator_set_digest,
            current_turn_digest,
            self.validator_index,
            &self.next_vote_pk,
        );
        if !seat_pk.verify_raw_payload(&post_msg, cur_sig) {
            return Err("VOTE_KEY_POST_INVALID_CURRENT_SIG");
        }
        let pop_msg = vote_key_pop_payload(
            chain_id,
            current_validator_set_digest,
            current_turn_digest,
            self.validator_index,
            &self.current_vote_pk,
            &self.next_vote_pk,
        );
        if !next_pk.verify_raw_payload(&pop_msg, pop_sig) {
            return Err("VOTE_KEY_POST_INVALID_POP_SIG");
        }
        Ok(next_pk)
    }
}

/// Resolved next-term validator vote-key roster and bounded carried-key audit.
#[derive(Clone, Debug)]
pub struct TermTransitionPlan {
    pub next_participants: Set<MlDsa65PublicKey>,
    pub next_validator_set_digest: [u8; 32],
    pub next_turn_digest: [u8; 32],
    pub carried_key_count: usize,
    pub max_allowed_carried_keys: usize,
}

impl TermTransitionPlan {
    /// Resolves the next term's `Set<MlDsa65PublicKey>` from finalized [`VoteKeyPost`]s at
    /// `(turn_height, turn_block_digest)`, enforcing:
    /// - valid active-vote-key + PoP signatures on every post,
    /// - no duplicate posts per validator seat and no colliding `next_vote_pk` across seats,
    /// - no cross-seat reuse of another validator's current vote key,
    /// - **`carried_key_count <= f = (N - 1) / 3`** so at least `N - f` validators rotate to fresh
    ///   term-isolated vote keys before a new term opens.
    pub fn resolve(
        chain_id: &str,
        current_participants: &Set<MlDsa65PublicKey>,
        current_turn_digest: Option<&[u8; 32]>,
        turn_height: u64,
        turn_block_digest: &[u8; 32],
        posts: &[VoteKeyPost],
    ) -> Result<Self, &'static str> {
        let n = current_participants.len();
        if n == 0 {
            return Err("TERM_TRANSITION_EMPTY_COMMITTEE");
        }
        let faults = (n - 1) / 3;
        let current_raw: Vec<[u8; PK_BYTES]> =
            current_participants.iter().map(|p| *p.as_array()).collect();
        let current_set_digest = compute_simplex_validator_set_digest(&current_raw);

        let mut rotated_by_seat: BTreeMap<usize, MlDsa65PublicKey> = BTreeMap::new();
        for post in posts {
            let idx = post.validator_index as usize;
            if rotated_by_seat.contains_key(&idx) {
                return Err("VOTE_KEY_POST_DUPLICATE_SEAT");
            }
            let next_pk = post.verify(
                chain_id,
                current_participants,
                &current_set_digest,
                current_turn_digest,
            )?;
            // Forbid taking another seat's current vote key.
            for (other_idx, cur_pk) in current_participants.iter().enumerate() {
                if other_idx != idx && cur_pk == &next_pk {
                    return Err("VOTE_KEY_POST_CROSS_SEAT_CARRY_FORBIDDEN");
                }
            }
            rotated_by_seat.insert(idx, next_pk);
        }

        let mut next_keys = Vec::with_capacity(n);
        let mut carried_key_count = 0usize;
        for (idx, cur_pk) in current_participants.iter().enumerate() {
            match rotated_by_seat.remove(&idx) {
                Some(next_pk) if &next_pk != cur_pk => next_keys.push(next_pk),
                _ => {
                    carried_key_count += 1;
                    next_keys.push(cur_pk.clone());
                }
            }
        }
        if carried_key_count > faults {
            return Err("CARRIED_VOTE_KEYS_EXCEED_FAULT_BUDGET");
        }
        let next_participants = Set::from_iter_dedup(next_keys);
        if next_participants.len() != n {
            return Err("VOTE_KEY_POST_DUPLICATE_NEXT_KEY");
        }
        let next_raw: Vec<[u8; PK_BYTES]> =
            next_participants.iter().map(|p| *p.as_array()).collect();
        let next_validator_set_digest = compute_simplex_validator_set_digest(&next_raw);
        let next_turn_digest = compute_turn_digest(
            chain_id,
            current_turn_digest,
            turn_height,
            turn_block_digest,
            &next_validator_set_digest,
        );
        Ok(Self {
            next_participants,
            next_validator_set_digest,
            next_turn_digest,
            carried_key_count,
            max_allowed_carried_keys: faults,
        })
    }
}

fn turn_attestation_payload(
    chain_id: &str,
    current_validator_set_digest: &[u8; 32],
    current_turn_digest: Option<&[u8; 32]>,
    signer_index: u32,
    turn_height: u64,
    turn_block_digest: &[u8; 32],
    next_validator_set_digest: &[u8; 32],
    next_turn_digest: &[u8; 32],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(TURN_ATTEST_DOMAIN.len() + chain_id.len() + 160);
    out.extend_from_slice(TURN_ATTEST_DOMAIN);
    out.extend_from_slice(&(chain_id.len() as u32).to_be_bytes());
    out.extend_from_slice(chain_id.as_bytes());
    out.extend_from_slice(current_validator_set_digest);
    match current_turn_digest {
        Some(td) => {
            out.push(1);
            out.extend_from_slice(td);
        }
        None => out.push(0),
    }
    out.extend_from_slice(&signer_index.to_be_bytes());
    out.extend_from_slice(&turn_height.to_be_bytes());
    out.extend_from_slice(turn_block_digest);
    out.extend_from_slice(next_validator_set_digest);
    out.extend_from_slice(next_turn_digest);
    out
}

/// Tracks locally finalized `(height -> block_digest)` headers (enforcing at most one finalized
/// block per height) and gates [`TurnAttestation`] signing strictly to post-finality blocks.
#[derive(Clone, Debug, Default)]
pub struct LocalFinalityLedger {
    finalized_by_height: BTreeMap<u64, [u8; 32]>,
    attested_turns: BTreeMap<u64, [u8; 32]>,
}

impl LocalFinalityLedger {
    pub fn new() -> Self {
        Self::default()
    }

    /// Records a block that has achieved local Simplex finality (`Finalization` certificate or
    /// verified finalized batch). Rejects conflicting digests at an already finalized height.
    pub fn record_finalized_block(
        &mut self,
        height: u64,
        block_digest: [u8; 32],
    ) -> Result<(), &'static str> {
        if let Some(existing) = self.finalized_by_height.get(&height) {
            if existing != &block_digest {
                return Err("CONFLICTING_FINALIZED_BLOCK_AT_HEIGHT");
            }
            return Ok(());
        }
        self.finalized_by_height.insert(height, block_digest);
        while self.finalized_by_height.len() > 1024 {
            let oldest = *self.finalized_by_height.keys().next().expect("non-empty");
            self.finalized_by_height.remove(&oldest);
        }
        Ok(())
    }

    /// Signs a post-finality [`TurnAttestation`] for `turn_height` ONLY if `(turn_height,
    /// turn_block_digest)` is already locally finalized in this ledger.
    ///
    /// Unfinalized / merely notarized proposals are strictly rejected so a skipped proposal can
    /// never accumulate post-turn handover attestations.
    pub fn sign_post_finality_turn_attestation(
        &mut self,
        scheme: &MlDsa65SimplexScheme,
        turn_height: u64,
        turn_block_digest: [u8; 32],
        plan: &TermTransitionPlan,
    ) -> Result<TurnAttestation, &'static str> {
        let finalized_digest = self
            .finalized_by_height
            .get(&turn_height)
            .ok_or("TURN_BLOCK_NOT_LOCALLY_FINALIZED")?;
        if finalized_digest != &turn_block_digest {
            return Err("TURN_BLOCK_DIGEST_MISMATCH_WITH_FINALIZED");
        }
        if let Some(prev) = self.attested_turns.get(&turn_height) {
            if prev != &plan.next_turn_digest {
                return Err("CONFLICTING_TURN_ATTESTATION_AT_HEIGHT");
            }
        }
        let vote_sk = scheme.signing_key().ok_or("SCHEME_HAS_NO_LIVE_VOTE_KEY")?;
        let vote_pk = vote_sk.public_key();
        let signer_idx = scheme
            .participants()
            .iter()
            .position(|p| p == &vote_pk)
            .ok_or("VOTE_KEY_NOT_IN_PARTICIPANTS")? as u32;

        let expected_turn_digest = compute_turn_digest(
            scheme.chain_id(),
            scheme.turn_digest(),
            turn_height,
            &turn_block_digest,
            &plan.next_validator_set_digest,
        );
        if expected_turn_digest != plan.next_turn_digest {
            return Err("TURN_PLAN_DIGEST_MISMATCH");
        }
        let payload = turn_attestation_payload(
            scheme.chain_id(),
            scheme.validator_set_digest(),
            scheme.turn_digest(),
            signer_idx,
            turn_height,
            &turn_block_digest,
            &plan.next_validator_set_digest,
            &plan.next_turn_digest,
        );
        let sig = vote_sk
            .try_sign_payload_checked(&payload)
            .ok_or("TURN_ATTESTATION_SIGN_FAULT")?;
        self.attested_turns
            .insert(turn_height, plan.next_turn_digest);
        Ok(TurnAttestation {
            signer_index: signer_idx,
            turn_height,
            turn_block_digest: ByteArray::new(turn_block_digest),
            next_validator_set_digest: ByteArray::new(plan.next_validator_set_digest),
            next_turn_digest: ByteArray::new(plan.next_turn_digest),
            signature: ByteBuf::from(sig.as_array().to_vec()),
        })
    }
}

/// Single validator's post-finality attestation over a committee term boundary.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TurnAttestation {
    pub signer_index: u32,
    pub turn_height: u64,
    pub turn_block_digest: ByteArray<32>,
    pub next_validator_set_digest: ByteArray<32>,
    pub next_turn_digest: ByteArray<32>,
    pub signature: ByteBuf,
}

/// `T = N - f` quorum certificate of post-finality [`TurnAttestation`]s authorizing validators
/// and light clients to cross into `next_turn_digest` and erase retired term vote keys.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TurnHandoverCertificate {
    pub chain_id: String,
    pub turn_height: u64,
    pub turn_block_digest: ByteArray<32>,
    pub prev_turn_digest: Option<ByteArray<32>>,
    pub next_validator_set_digest: ByteArray<32>,
    pub next_turn_digest: ByteArray<32>,
    /// Sorted `(signer_index, signature)` pairs (`len >= N - f`).
    pub signatures: Vec<(u32, ByteBuf)>,
}

impl TurnHandoverCertificate {
    /// Assembles and verifies a `T = N - f` [`TurnHandoverCertificate`] from individual
    /// [`TurnAttestation`]s. Rejects `f + 1` partial subsets!
    pub fn assemble(
        chain_id: &str,
        current_participants: &Set<MlDsa65PublicKey>,
        prev_turn_digest: Option<[u8; 32]>,
        attestations: &[TurnAttestation],
    ) -> Result<Self, &'static str> {
        let first = attestations.first().ok_or("EMPTY_TURN_ATTESTATIONS")?;
        let mut by_signer: BTreeMap<u32, ByteBuf> = BTreeMap::new();
        for att in attestations {
            if att.turn_height != first.turn_height
                || att.turn_block_digest != first.turn_block_digest
                || att.next_validator_set_digest != first.next_validator_set_digest
                || att.next_turn_digest != first.next_turn_digest
            {
                return Err("MISMATCHED_TURN_ATTESTATION_SUBJECT");
            }
            by_signer
                .entry(att.signer_index)
                .or_insert_with(|| att.signature.clone());
        }
        let cert = Self {
            chain_id: chain_id.to_string(),
            turn_height: first.turn_height,
            turn_block_digest: first.turn_block_digest,
            prev_turn_digest: prev_turn_digest.map(ByteArray::new),
            next_validator_set_digest: first.next_validator_set_digest,
            next_turn_digest: first.next_turn_digest,
            signatures: by_signer.into_iter().collect(),
        };
        cert.verify(chain_id, current_participants, prev_turn_digest.as_ref())?;
        Ok(cert)
    }

    /// Verifies that at least **`T = N - f`** distinct members of `current_participants` signed
    /// the exact post-finality handover statement under `(chain_id, prev_turn_digest)`.
    pub fn verify(
        &self,
        expected_chain_id: &str,
        current_participants: &Set<MlDsa65PublicKey>,
        expected_prev_turn_digest: Option<&[u8; 32]>,
    ) -> Result<(), &'static str> {
        let n = current_participants.len();
        if n == 0 {
            return Err("TURN_CERT_EMPTY_COMMITTEE");
        }
        if self.chain_id != expected_chain_id || expected_chain_id.is_empty() {
            return Err("TURN_CERT_CHAIN_ID_MISMATCH");
        }
        let cert_prev = self.prev_turn_digest.as_ref().map(|b| &**b);
        if cert_prev != expected_prev_turn_digest {
            return Err("TURN_CERT_PREV_TURN_DIGEST_MISMATCH");
        }
        let faults = (n - 1) / 3;
        let quorum = n - faults;
        if self.signatures.len() < quorum {
            return Err("TURN_CERT_BELOW_BFT_QUORUM");
        }
        let expected_next_turn = compute_turn_digest(
            expected_chain_id,
            expected_prev_turn_digest,
            self.turn_height,
            &self.turn_block_digest,
            &self.next_validator_set_digest,
        );
        if *self.next_turn_digest != expected_next_turn {
            return Err("TURN_CERT_NEXT_TURN_DIGEST_INVALID");
        }
        let raw_pks: Vec<[u8; PK_BYTES]> =
            current_participants.iter().map(|p| *p.as_array()).collect();
        let current_set_digest = compute_simplex_validator_set_digest(&raw_pks);

        let mut seen = BTreeSet::new();
        for (signer_idx, sig_buf) in &self.signatures {
            if !seen.insert(*signer_idx) {
                return Err("TURN_CERT_DUPLICATE_SIGNER");
            }
            let pk = current_participants
                .get(*signer_idx as usize)
                .ok_or("TURN_CERT_SIGNER_OUT_OF_RANGE")?;
            let sig_arr: &[u8; SIG_BYTES] = sig_buf
                .as_slice()
                .try_into()
                .map_err(|_| "TURN_CERT_MALFORMED_SIGNATURE")?;
            if !sig_within_sample_in_ball_limit(sig_arr) {
                return Err("TURN_CERT_SAMPLE_IN_BALL_LIMIT");
            }
            let payload = turn_attestation_payload(
                expected_chain_id,
                &current_set_digest,
                expected_prev_turn_digest,
                *signer_idx,
                self.turn_height,
                &self.turn_block_digest,
                &self.next_validator_set_digest,
                &self.next_turn_digest,
            );
            if !pk.verify_raw_payload(&payload, sig_arr) {
                return Err("TURN_CERT_INVALID_SIGNATURE");
            }
        }
        Ok(())
    }
}

#[derive(Serialize, Deserialize)]
struct KeystoreSlotHeader {
    write_seq: u64,
    last_chain_seq: u64,
    chain_id: String,
    genesis_digest: ByteArray<32>,
    identity_pk: ByteArray<PK_BYTES>,
    term_index: u64,
    active_turn_digest: Option<ByteArray<32>>,
    voted_in_active_term: bool,
    attested_turn_height: Option<u64>,
}

#[derive(Serialize, Deserialize)]
enum PersistedActiveSeed {
    /// Active vote key is the operator-supplied initial key (never written to disk).
    OperatorSupplied,
    /// Active vote key is a term-rotated seed (AEAD-encrypted at rest).
    Rotated(ByteArray<MLDSA65_SEED_LEN>),
    /// Validator rotated out of the consensus committee; no active vote key exists.
    RotatedOut,
}

#[derive(Serialize, Deserialize)]
struct KeystoreSecretPayload {
    active_seed: PersistedActiveSeed,
    pending_next_vote_seed: Option<ByteArray<MLDSA65_SEED_LEN>>,
}

impl Drop for KeystoreSecretPayload {
    fn drop(&mut self) {
        if let PersistedActiveSeed::Rotated(ref mut seed) = self.active_seed {
            seed.zeroize();
        }
        if let Some(ref mut seed) = self.pending_next_vote_seed {
            seed.zeroize();
        }
    }
}

/// Dual-slot (`left`/`right` ping-pong, `0600` permissions, `SHA3-256` outer integrity seal +
/// `ChaCha20-Poly1305` AEAD encryption of rotated/pending seeds) persistent term vote-key store
/// with atomic retired-key erasure and chain-directory rollback detection.
pub struct TermVoteKeyStore {
    key_dir: PathBuf,
    chain_dir: PathBuf,
    write_seq: u64,
    last_chain_seq: u64,
    chain_id: String,
    genesis_digest: [u8; 32],
    identity_pk: [u8; PK_BYTES],
    term_index: u64,
    active_turn_digest: Option<[u8; 32]>,
    /// The key that the operator supplies at every start (never written to disk).
    operator_vote_seed: Zeroizing<[u8; MLDSA65_SEED_LEN]>,
    /// `None` after the validator rotates out of the consensus committee.
    active_vote_seed: Option<Zeroizing<[u8; MLDSA65_SEED_LEN]>>,
    pending_next_vote_seed: Option<Zeroizing<[u8; MLDSA65_SEED_LEN]>>,
    voted_in_active_term: bool,
    attested_turn_height: Option<u64>,
}

fn write_restricted_file(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let tmp = path.with_extension("tmp");
    {
        let mut opts = fs::OpenOptions::new();
        opts.create(true).truncate(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp).map_err(|e| e.to_string())?;
        f.write_all(bytes).map_err(|e| e.to_string())?;
        f.sync_all().map_err(|e| e.to_string())?;
    }
    fs::rename(&tmp, path).map_err(|e| e.to_string())?;
    if let Some(parent) = path.parent() {
        if let Ok(dir_f) = fs::File::open(parent) {
            let _ = dir_f.sync_all();
        }
    }
    Ok(())
}

fn derive_keystore_wrapping_key(
    chain_id: &str,
    genesis_digest: &[u8; 32],
    identity_pk: &[u8; PK_BYTES],
    operator_vote_seed: &[u8; MLDSA65_SEED_LEN],
) -> Zeroizing<[u8; 32]> {
    use shake::Update as _;
    let mut xof = Shake256::default();
    xof.update(KEYSTORE_AEAD_KDF_DOMAIN);
    xof.update(&(chain_id.len() as u32).to_be_bytes());
    xof.update(chain_id.as_bytes());
    xof.update(genesis_digest);
    xof.update(identity_pk);
    xof.update(operator_vote_seed);
    let mut key = Zeroizing::new([0u8; 32]);
    xof.finalize_xof().read(key.as_mut_slice());
    key
}

fn encode_sealed_keystore_slot(
    header: &KeystoreSlotHeader,
    secret: &KeystoreSecretPayload,
    wrapping_key: &[u8; 32],
) -> Result<Zeroizing<Vec<u8>>, String> {
    let mut nonce = [0u8; 12];
    SysRng
        .try_fill_bytes(&mut nonce)
        .map_err(|e| format!("OS CSPRNG failure: {e}"))?;
    let header_cbor = cbor2::to_canonical_vec(header).map_err(|e| e.to_string())?;
    let header_len = u32::try_from(header_cbor.len()).map_err(|_| "keystore header too large")?;
    let secret_cbor = Zeroizing::new(cbor2::to_canonical_vec(secret).map_err(|e| e.to_string())?);

    let mut aad = Vec::with_capacity(KEYSTORE_FILE_MAGIC.len() + 12 + 4 + header_cbor.len());
    aad.extend_from_slice(KEYSTORE_FILE_MAGIC);
    aad.extend_from_slice(&nonce);
    aad.extend_from_slice(&header_len.to_be_bytes());
    aad.extend_from_slice(&header_cbor);

    let cipher =
        ChaCha20Poly1305::new_from_slice(wrapping_key).map_err(|e| format!("AEAD init: {e}"))?;
    let ciphertext = cipher
        .encrypt(
            (&nonce).into(),
            Payload {
                msg: secret_cbor.as_slice(),
                aad: aad.as_slice(),
            },
        )
        .map_err(|_| "keystore AEAD encryption failed".to_string())?;

    let mut h = Sha3_256::new();
    h.update(&aad);
    h.update(&ciphertext);
    let tag: [u8; 32] = h.finalize().into();

    let mut out = Zeroizing::new(Vec::with_capacity(
        KEYSTORE_FILE_MAGIC.len() + 32 + 12 + 4 + header_cbor.len() + ciphertext.len(),
    ));
    out.extend_from_slice(KEYSTORE_FILE_MAGIC);
    out.extend_from_slice(&tag);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&header_len.to_be_bytes());
    out.extend_from_slice(&header_cbor);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

struct SealedSlotEnvelope {
    header: KeystoreSlotHeader,
    nonce: [u8; 12],
    aad: Vec<u8>,
    ciphertext: Vec<u8>,
}

fn decode_sealed_keystore_envelope(raw: &[u8]) -> Result<SealedSlotEnvelope, String> {
    let prefix_len = KEYSTORE_FILE_MAGIC.len() + 32;
    let fixed_len = prefix_len + 12 + 4;
    if raw.len() <= fixed_len || &raw[..KEYSTORE_FILE_MAGIC.len()] != KEYSTORE_FILE_MAGIC {
        return Err("invalid vote keystore magic".into());
    }
    let expected_tag = &raw[KEYSTORE_FILE_MAGIC.len()..prefix_len];
    let body = &raw[prefix_len..];
    let mut h = Sha3_256::new();
    h.update(KEYSTORE_FILE_MAGIC);
    h.update(body);
    let actual_tag: [u8; 32] = h.finalize().into();
    if actual_tag.as_slice() != expected_tag {
        return Err("corrupted vote keystore slot checksum".into());
    }
    let nonce: [u8; 12] = body[..12].try_into().unwrap();
    let header_len = u32::from_be_bytes(body[12..16].try_into().unwrap()) as usize;
    let header_end = 16usize
        .checked_add(header_len)
        .ok_or("keystore header length overflow")?;
    if body.len() <= header_end {
        return Err("truncated vote keystore ciphertext".into());
    }
    let header_cbor = &body[16..header_end];
    let header: KeystoreSlotHeader =
        cbor2::from_slice(header_cbor).map_err(|e| format!("decode vote keystore header: {e}"))?;
    let mut aad = Vec::with_capacity(KEYSTORE_FILE_MAGIC.len() + header_end);
    aad.extend_from_slice(KEYSTORE_FILE_MAGIC);
    aad.extend_from_slice(&body[..header_end]);
    let ciphertext = body[header_end..].to_vec();
    Ok(SealedSlotEnvelope {
        header,
        nonce,
        aad,
        ciphertext,
    })
}

fn decrypt_keystore_secret(
    envelope: &SealedSlotEnvelope,
    wrapping_key: &[u8; 32],
) -> Result<KeystoreSecretPayload, String> {
    let cipher =
        ChaCha20Poly1305::new_from_slice(wrapping_key).map_err(|e| format!("AEAD init: {e}"))?;
    let pt = Zeroizing::new(
        cipher
            .decrypt(
                (&envelope.nonce).into(),
                Payload {
                    msg: envelope.ciphertext.as_slice(),
                    aad: envelope.aad.as_slice(),
                },
            )
            .map_err(|_| {
                "VALIDATOR_KEYSTORE_DECRYPT_FAILED: operator vote seed mismatch or tampered keystore ciphertext".to_string()
            })?,
    );
    cbor2::from_slice(pt.as_slice()).map_err(|e| format!("decode vote keystore secret cbor: {e}"))
}

fn read_chain_seq_file(chain_dir: &Path) -> Result<Option<(u64, [u8; 32])>, String> {
    let path = chain_dir.join(CHAIN_SEQ_FILENAME);
    if !path.exists() {
        return Ok(None);
    }
    let raw = fs::read(&path).map_err(|e| e.to_string())?;
    if raw.len() != 16 + 8 + 32 + 32 || &raw[..16] != CHAIN_SEQ_FILE_MAGIC {
        return Err("corrupted rta-chain-consensus-seq-v1 file".into());
    }
    let mut h = Sha3_256::new();
    h.update(&raw[..56]);
    let actual: [u8; 32] = h.finalize().into();
    if actual.as_slice() != &raw[56..88] {
        return Err("rta-chain-consensus-seq-v1 checksum mismatch".into());
    }
    let seq = u64::from_be_bytes(raw[16..24].try_into().unwrap());
    let genesis: [u8; 32] = raw[24..56].try_into().unwrap();
    Ok(Some((seq, genesis)))
}

fn write_chain_seq_file(chain_dir: &Path, seq: u64, genesis: &[u8; 32]) -> Result<(), String> {
    fs::create_dir_all(chain_dir).map_err(|e| e.to_string())?;
    let mut buf = [0u8; 88];
    buf[..16].copy_from_slice(CHAIN_SEQ_FILE_MAGIC);
    buf[16..24].copy_from_slice(&seq.to_be_bytes());
    buf[24..56].copy_from_slice(genesis);
    let mut h = Sha3_256::new();
    h.update(&buf[..56]);
    let tag: [u8; 32] = h.finalize().into();
    buf[56..88].copy_from_slice(&tag);
    write_restricted_file(&chain_dir.join(CHAIN_SEQ_FILENAME), &buf)
}

impl TermVoteKeyStore {
    fn left_path(key_dir: &Path) -> PathBuf {
        key_dir.join("term_vote_keys.left")
    }

    fn right_path(key_dir: &Path) -> PathBuf {
        key_dir.join("term_vote_keys.right")
    }

    /// Encodes the active vote-key state without ever writing `operator_vote_seed` to disk.
    fn persisted_active_seed(
        &self,
        seed: Option<&Zeroizing<[u8; MLDSA65_SEED_LEN]>>,
    ) -> PersistedActiveSeed {
        match seed {
            None => PersistedActiveSeed::RotatedOut,
            Some(s) if **s == *self.operator_vote_seed => PersistedActiveSeed::OperatorSupplied,
            Some(s) => PersistedActiveSeed::Rotated(ByteArray::new(**s)),
        }
    }

    fn wrapping_key(&self) -> Zeroizing<[u8; 32]> {
        derive_keystore_wrapping_key(
            &self.chain_id,
            &self.genesis_digest,
            &self.identity_pk,
            &self.operator_vote_seed,
        )
    }

    fn snapshot_parts(&self) -> (KeystoreSlotHeader, KeystoreSecretPayload) {
        let header = KeystoreSlotHeader {
            write_seq: self.write_seq,
            last_chain_seq: self.last_chain_seq,
            chain_id: self.chain_id.clone(),
            genesis_digest: ByteArray::new(self.genesis_digest),
            identity_pk: ByteArray::new(self.identity_pk),
            term_index: self.term_index,
            active_turn_digest: self.active_turn_digest.map(ByteArray::new),
            voted_in_active_term: self.voted_in_active_term,
            attested_turn_height: self.attested_turn_height,
        };
        let secret = KeystoreSecretPayload {
            active_seed: self.persisted_active_seed(self.active_vote_seed.as_ref()),
            pending_next_vote_seed: self
                .pending_next_vote_seed
                .as_ref()
                .map(|s| ByteArray::new(**s)),
        };
        (header, secret)
    }

    /// Writes to the next ping-pong slot (`write_seq % 2`). When `wipe_both_slots == true` (on
    /// retired-key erasure), overwrites **both** `left` and `right` files so no stale copy of a
    /// retired term vote seed remains on disk in the inactive ping-pong slot!
    fn persist(&mut self, wipe_both_slots: bool) -> Result<(), String> {
        fs::create_dir_all(&self.key_dir).map_err(|e| e.to_string())?;
        self.write_seq = self.write_seq.checked_add(1).ok_or("keystore write_seq overflow")?;
        let (header, secret) = self.snapshot_parts();
        let wrap_key = self.wrapping_key();
        let bytes = encode_sealed_keystore_slot(&header, &secret, &wrap_key)?;
        let primary = if self.write_seq % 2 == 1 {
            Self::left_path(&self.key_dir)
        } else {
            Self::right_path(&self.key_dir)
        };
        write_restricted_file(&primary, &bytes)?;
        if wipe_both_slots {
            let secondary = if self.write_seq % 2 == 1 {
                Self::right_path(&self.key_dir)
            } else {
                Self::left_path(&self.key_dir)
            };
            write_restricted_file(&secondary, &bytes)?;
        }
        Ok(())
    }

    /// Opens an existing [`TermVoteKeyStore`] or initializes a fresh one, verifying dual-store
    /// monotonic sequence consistency against `chain_dir` to catch any undeclared VM/disk snapshot
    /// rollback or wiped chain directory before voting!
    ///
    /// `initial_vote_seed` is the operator's key. It is the active vote key until the first rotation
    /// and is needed at every start, since only a rotated seed is stored.
    pub fn open_or_init_checked(
        key_dir: impl AsRef<Path>,
        chain_dir: impl AsRef<Path>,
        chain_id: &str,
        genesis_digest: [u8; 32],
        identity_pk: [u8; PK_BYTES],
        initial_vote_seed: [u8; MLDSA65_SEED_LEN],
    ) -> Result<Self, String> {
        let operator_vote_seed = Zeroizing::new(initial_vote_seed);
        let key_dir = key_dir.as_ref().to_path_buf();
        let chain_dir = chain_dir.as_ref().to_path_buf();
        let left = Self::left_path(&key_dir);
        let right = Self::right_path(&key_dir);

        let mut any_slot_file_exists = false;
        let mut loaded_slots = Vec::new();
        for path in [&left, &right] {
            if path.exists() {
                any_slot_file_exists = true;
                let raw = Zeroizing::new(fs::read(path).map_err(|e| e.to_string())?);
                if let Ok(slot) = decode_sealed_keystore_envelope(&raw) {
                    loaded_slots.push(slot);
                }
            }
        }
        if any_slot_file_exists && loaded_slots.is_empty() {
            return Err(
                "VALIDATOR_KEYSTORE_CORRUPTED: existing vote keystore slots failed integrity check"
                    .into(),
            );
        }
        let chain_seq_opt = read_chain_seq_file(&chain_dir)?;
        if let Some((_, recorded_genesis)) = chain_seq_opt {
            if recorded_genesis != genesis_digest {
                return Err("VALIDATOR_ROLLBACK_DETECTED: chain_seq genesis digest mismatch".into());
            }
        }

        if loaded_slots.is_empty() {
            // If `chain_dir` already recorded consensus progress under an earlier key store while
            // `key_dir` was wiped or rolled back, refuse to start!
            if let Some((chain_seq, _)) = chain_seq_opt {
                if chain_seq > 1 {
                    return Err(format!(
                        "VALIDATOR_ROLLBACK_DETECTED: vote keystore is missing/wiped while chain directory is at sequence {chain_seq}"
                    ));
                }
            }
            let mut store = Self {
                key_dir,
                chain_dir: chain_dir.clone(),
                write_seq: 0,
                last_chain_seq: 1,
                chain_id: chain_id.to_string(),
                genesis_digest,
                identity_pk,
                term_index: 0,
                active_turn_digest: None,
                active_vote_seed: Some(operator_vote_seed.clone()),
                operator_vote_seed,
                pending_next_vote_seed: None,
                voted_in_active_term: false,
                attested_turn_height: None,
            };
            write_chain_seq_file(&chain_dir, 1, &genesis_digest)?;
            store.persist(true)?;
            return Ok(store);
        }

        // Select the intact ping-pong slot with the highest `write_seq`.
        loaded_slots.sort_by_key(|s| s.header.write_seq);
        let newest_env = loaded_slots.pop().expect("non-empty");
        let newest = &newest_env.header;
        if newest.chain_id != chain_id
            || *newest.genesis_digest != genesis_digest
            || *newest.identity_pk != identity_pk
        {
            return Err(
                "VALIDATOR_KEYSTORE_IDENTITY_MISMATCH: chain_id, genesis_digest, or identity_pk differs"
                    .into(),
            );
        }
        let wrap_key = derive_keystore_wrapping_key(
            chain_id,
            &genesis_digest,
            &identity_pk,
            &operator_vote_seed,
        );
        let secret = decrypt_keystore_secret(&newest_env, &wrap_key)?;

        match chain_seq_opt {
            None => {
                // Chain directory has no sequence marker (`chain_seq == 0`), e.g. wiped `--data-dir`!
                if newest.voted_in_active_term || newest.last_chain_seq > 1 || newest.term_index > 0
                {
                    return Err(format!(
                        "VALIDATOR_ROLLBACK_DETECTED: vote keystore has already progressed (term={}, chain_seq={}, voted={}) but chain directory was wiped or rolled back",
                        newest.term_index, newest.last_chain_seq, newest.voted_in_active_term
                    ));
                }
                write_chain_seq_file(&chain_dir, newest.last_chain_seq.max(1), &genesis_digest)?;
            }
            Some((chain_seq, _)) => {
                // Allow at most 1 step of crash-window skew between the two atomic writes; any larger
                // backward jump in either store indicates an undeclared snapshot restore!
                if chain_seq + 1 < newest.last_chain_seq {
                    return Err(format!(
                        "VALIDATOR_ROLLBACK_DETECTED: chain directory rolled back to seq {chain_seq} behind vote keystore seq {}",
                        newest.last_chain_seq
                    ));
                }
                if newest.last_chain_seq + 1 < chain_seq {
                    return Err(format!(
                        "VALIDATOR_ROLLBACK_DETECTED: vote keystore rolled back to seq {} behind chain directory seq {chain_seq}",
                        newest.last_chain_seq
                    ));
                }
                // Re-synchronize any 1-step crash skew monotonically upward before resuming.
                let synced = chain_seq.max(newest.last_chain_seq);
                if synced > chain_seq {
                    write_chain_seq_file(&chain_dir, synced, &genesis_digest)?;
                }
            }
        }

        let synced_chain_seq = chain_seq_opt
            .map(|(s, _)| s)
            .unwrap_or(1)
            .max(newest.last_chain_seq);
        let active_vote_seed = match &secret.active_seed {
            PersistedActiveSeed::OperatorSupplied => Some(operator_vote_seed.clone()),
            PersistedActiveSeed::Rotated(rotated) => Some(Zeroizing::new(**rotated)),
            PersistedActiveSeed::RotatedOut => None,
        };
        let mut store = Self {
            key_dir,
            chain_dir,
            write_seq: newest.write_seq,
            last_chain_seq: synced_chain_seq,
            chain_id: chain_id.to_string(),
            genesis_digest: *newest.genesis_digest,
            identity_pk: *newest.identity_pk,
            term_index: newest.term_index,
            active_turn_digest: newest.active_turn_digest.map(|b| *b),
            operator_vote_seed,
            active_vote_seed,
            pending_next_vote_seed: secret
                .pending_next_vote_seed
                .as_ref()
                .map(|s| Zeroizing::new(**s)),
            voted_in_active_term: newest.voted_in_active_term,
            attested_turn_height: newest.attested_turn_height,
        };
        if store.last_chain_seq != newest.last_chain_seq {
            store.persist(false)?;
        }
        Ok(store)
    }

    /// Returns the active term's [`MlDsa65PrivateKey`], or `None` once this validator has rotated
    /// out of the consensus committee.
    pub fn active_vote_key(&self) -> Option<MlDsa65PrivateKey> {
        self.active_vote_seed
            .as_ref()
            .map(|seed| MlDsa65PrivateKey::from_seed_bytes(**seed))
    }

    /// Returns the active term index (`0` at genesis).
    pub fn term_index(&self) -> u64 {
        self.term_index
    }

    /// Returns the active term's `turn_digest` (`None` at genesis term `0`).
    pub fn active_turn_digest(&self) -> Option<[u8; 32]> {
        self.active_turn_digest
    }

    /// Records consensus voting activity and advances both the chain-store and key-store monotonic
    /// sequence counters so a subsequent snapshot rollback of either volume is caught on boot.
    pub fn record_voting_checkpoint(&mut self) -> Result<(), String> {
        let next_seq = self
            .last_chain_seq
            .checked_add(1)
            .ok_or("chain_seq overflow")?;
        // Write chain marker first, then keystore slot: if a crash interrupts between the two,
        // `chain_seq == last_chain_seq + 1` is within the 1-step crash tolerance and reconciles
        // upward on reboot without false positives.
        write_chain_seq_file(&self.chain_dir, next_seq, &self.genesis_digest)?;
        self.last_chain_seq = next_seq;
        self.voted_in_active_term = true;
        self.persist(false)
    }

    /// Generates and persists a hedged next-term vote key seed (mixing OS CSPRNG + current store
    /// state + identity + finalized tip digest via `SHAKE256`), then signs a [`VoteKeyPost`] with
    /// the **current active term vote key** + `PoP` under the new vote key.
    pub fn prepare_and_sign_next_vote_key_post(
        &mut self,
        current_participants: &Set<MlDsa65PublicKey>,
        tip_block_digest: &[u8; 32],
    ) -> Result<VoteKeyPost, String> {
        let active_seed_bytes = self
            .active_vote_seed
            .as_ref()
            .map(|s| Zeroizing::new(**s))
            .ok_or_else(|| {
                "validator has rotated out of committee and holds no active vote key".to_string()
            })?;
        let active_sk = MlDsa65PrivateKey::from_seed_bytes(*active_seed_bytes);
        let active_pk = active_sk.public_key();
        let validator_idx = current_participants
            .iter()
            .position(|p| p == &active_pk)
            .ok_or_else(|| "active vote key is not in current_participants".to_string())?
            as u32;

        let next_seed = if let Some(existing) = &self.pending_next_vote_seed {
            existing.clone()
        } else {
            let mut os_entropy = Zeroizing::new([0u8; 32]);
            SysRng
                .try_fill_bytes(os_entropy.as_mut_slice())
                .map_err(|e| format!("OS CSPRNG failure: {e}"))?;
            use shake::Update as _;
            let mut xof = Shake256::default();
            xof.update(b"RTA-TERM-VOTE-KEYGEN-V1|");
            xof.update(os_entropy.as_slice());
            xof.update(&active_seed_bytes[..]);
            xof.update(&self.identity_pk);
            xof.update(&self.write_seq.to_be_bytes());
            xof.update(&self.term_index.to_be_bytes());
            xof.update(tip_block_digest);
            let mut derived = Zeroizing::new([0u8; MLDSA65_SEED_LEN]);
            xof.finalize_xof().read(derived.as_mut_slice());
            self.pending_next_vote_seed = Some(derived.clone());
            self.persist(false)?;
            derived
        };

        let next_sk = MlDsa65PrivateKey::from_seed_bytes(*next_seed);
        let raw_pks: Vec<[u8; PK_BYTES]> =
            current_participants.iter().map(|p| *p.as_array()).collect();
        let current_set_digest = compute_simplex_validator_set_digest(&raw_pks);
        VoteKeyPost::sign(
            &self.chain_id,
            &current_set_digest,
            self.active_turn_digest.as_ref(),
            validator_idx,
            &active_sk,
            &next_sk,
        )
        .map_err(str::to_string)
    }

    /// Atomically verifies a `T = N - f` post-finality [`TurnHandoverCertificate`], erases the
    /// retired term vote key from `active_scheme` in RAM AND overwrites **both** ping-pong files on
    /// disk, and activates the new term's `MlDsa65SimplexScheme`.
    pub fn atomic_erase_and_enter_next_term(
        &mut self,
        cert: &TurnHandoverCertificate,
        current_participants: &Set<MlDsa65PublicKey>,
        next_participants: Set<MlDsa65PublicKey>,
        active_scheme: &MlDsa65SimplexScheme,
    ) -> Result<MlDsa65SimplexScheme, String> {
        cert.verify(
            &self.chain_id,
            current_participants,
            self.active_turn_digest.as_ref(),
        )
        .map_err(str::to_string)?;

        let next_raw: Vec<[u8; PK_BYTES]> =
            next_participants.iter().map(|p| *p.as_array()).collect();
        let actual_next_set_digest = compute_simplex_validator_set_digest(&next_raw);
        if actual_next_set_digest != *cert.next_validator_set_digest {
            return Err("NEXT_PARTICIPANTS_DIGEST_MISMATCH".into());
        }

        let pending_match = self.pending_next_vote_seed.as_ref().and_then(|seed| {
            let sk = MlDsa65PrivateKey::from_seed_bytes(**seed);
            let pk = sk.public_key();
            next_participants
                .iter()
                .any(|p| p == &pk)
                .then_some((seed.clone(), sk))
        });
        let (next_seed_opt, next_signer_sk) = if let Some((seed, sk)) = pending_match {
            (Some(seed), Some(sk))
        } else if let Some(cur_seed) = &self.active_vote_seed {
            let cur_sk = MlDsa65PrivateKey::from_seed_bytes(**cur_seed);
            let cur_pk = cur_sk.public_key();
            if next_participants.iter().any(|p| p == &cur_pk) {
                (Some(cur_seed.clone()), Some(cur_sk))
            } else {
                // Rotated out of committee: clear active vote key instead of fabricating a zero seed.
                (None, None)
            }
        } else {
            (None, None)
        };
        let next_turn = *cert.next_turn_digest;
        let next_scheme = match next_signer_sk {
            Some(sk) => MlDsa65SimplexScheme::signer_for_term(
                &self.chain_id,
                Some(next_turn),
                next_participants.clone(),
                sk,
            )
            .expect("verified membership in next_participants"),
            None => MlDsa65SimplexScheme::verifier_for_term(
                &self.chain_id,
                Some(next_turn),
                next_participants,
            ),
        };

        // 1. Advance coupled dual-store sequence & overwrite BOTH ping-pong slots on disk first so
        //    the retired seed is wiped cleanly and disk errors do not leave RAM half-mutated.
        let next_chain_seq = self
            .last_chain_seq
            .checked_add(1)
            .ok_or("chain_seq overflow")?;
        let next_write_seq = self
            .write_seq
            .checked_add(1)
            .ok_or("keystore write_seq overflow")?;
        let next_header = KeystoreSlotHeader {
            write_seq: next_write_seq,
            last_chain_seq: next_chain_seq,
            chain_id: self.chain_id.clone(),
            genesis_digest: ByteArray::new(self.genesis_digest),
            identity_pk: ByteArray::new(self.identity_pk),
            term_index: self.term_index.saturating_add(1),
            active_turn_digest: Some(ByteArray::new(next_turn)),
            voted_in_active_term: false,
            attested_turn_height: Some(cert.turn_height),
        };
        let next_secret = KeystoreSecretPayload {
            active_seed: self.persisted_active_seed(next_seed_opt.as_ref()),
            pending_next_vote_seed: None,
        };
        let wrap_key = self.wrapping_key();
        let slot_bytes = encode_sealed_keystore_slot(&next_header, &next_secret, &wrap_key)?;
        fs::create_dir_all(&self.key_dir).map_err(|e| e.to_string())?;
        write_chain_seq_file(&self.chain_dir, next_chain_seq, &self.genesis_digest)?;
        let primary = if next_write_seq % 2 == 1 {
            Self::left_path(&self.key_dir)
        } else {
            Self::right_path(&self.key_dir)
        };
        let secondary = if next_write_seq % 2 == 1 {
            Self::right_path(&self.key_dir)
        } else {
            Self::left_path(&self.key_dir)
        };
        write_restricted_file(&primary, &slot_bytes)?;
        write_restricted_file(&secondary, &slot_bytes)?;

        // 2. Erase retired vote key in RAM across all actors holding `active_scheme` and commit
        //    in-memory keystore state.
        active_scheme.erase_vote_key();
        self.write_seq = next_write_seq;
        self.last_chain_seq = next_chain_seq;
        self.active_vote_seed = next_seed_opt;
        self.pending_next_vote_seed = None;
        self.term_index = self.term_index.saturating_add(1);
        self.active_turn_digest = Some(next_turn);
        self.voted_in_active_term = false;
        self.attested_turn_height = Some(cert.turn_height);

        Ok(next_scheme)
    }
}

/// Startup helper called by `rta-validator` right after `bind_validator_directory`: resolves the
/// vote keystore directory (`RTA_VOTE_KEYSTORE_DIR` if set for physical dual-volume isolation, or
/// `<data_dir>/vote-keystore` by default), verifies no snapshot rollback occurred across the two
/// stores, and records the new boot checkpoint.
pub fn verify_validator_startup_rollback(
    chain_data_dir: &Path,
    chain_id: &str,
    genesis_digest: [u8; 32],
    validator_sk: &MlDsa65PrivateKey,
) -> Result<TermVoteKeyStore, String> {
    let key_dir = std::env::var("RTA_VOTE_KEYSTORE_DIR")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| chain_data_dir.join("vote-keystore"));
    let mut store = TermVoteKeyStore::open_or_init_checked(
        &key_dir,
        chain_data_dir,
        chain_id,
        genesis_digest,
        *validator_sk.raw_pk_bytes(),
        *validator_sk.seed_bytes(),
    )?;
    store.record_voting_checkpoint()?;
    Ok(store)
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_consensus::{
        simplex::types::{Finalize, Proposal},
        types::{Epoch, Round, View},
    };
    use commonware_cryptography::sha256::Digest as Sha256Digest;
    use commonware_parallel::Sequential;
    use commonware_utils::TryCollect as _;
    use rand::SeedableRng as _;
    use rand_chacha::ChaCha20Rng;

    fn make_committee(base_seed: u8, n: usize) -> (Vec<MlDsa65PrivateKey>, Set<MlDsa65PublicKey>) {
        let sks: Vec<MlDsa65PrivateKey> = (0..n)
            .map(|i| MlDsa65PrivateKey::from_seed_bytes([base_seed.wrapping_add(i as u8); 32]))
            .collect();
        let pks: Set<MlDsa65PublicKey> = sks
            .iter()
            .map(MlDsa65PrivateKey::public_key)
            .try_collect()
            .unwrap();
        (sks, pks)
    }

    #[test]
    fn vote_key_post_rejects_identity_key_rogue_pop_and_excess_carried_keys() {
        let chain_id = "rta-term-test-1";
        // Sort keys by public key order so seat indices match `sks` 1:1.
        let (raw_sks, participants) = make_committee(0x21, 4);
        let sks: Vec<MlDsa65PrivateKey> = participants
            .iter()
            .map(|pk| {
                raw_sks
                    .iter()
                    .find(|sk| &sk.public_key() == pk)
                    .unwrap()
                    .clone()
            })
            .collect();
        let raw_pks: Vec<[u8; PK_BYTES]> = participants.iter().map(|p| *p.as_array()).collect();
        let set_digest = compute_simplex_validator_set_digest(&raw_pks);

        // Separate long-term identity key (NOT the active vote key) MUST be rejected if used to sign VoteKeyPost!
        let separate_identity_sk = MlDsa65PrivateKey::from_seed_bytes([0xEE; 32]);
        let fresh_next_0 = MlDsa65PrivateKey::from_seed_bytes([0x91; 32]);
        let identity_signed = VoteKeyPost::sign(
            chain_id,
            &set_digest,
            None,
            0,
            &separate_identity_sk,
            &fresh_next_0,
        )
        .unwrap();
        assert_eq!(
            identity_signed.verify(chain_id, &participants, &set_digest, None),
            Err("VOTE_KEY_POST_SIGNER_NOT_ACTIVE_VOTE_KEY")
        );

        // Rogue-key copy without valid PoP under `next_vote_sk` MUST be rejected!
        let mut bad_pop =
            VoteKeyPost::sign(chain_id, &set_digest, None, 0, &sks[0], &fresh_next_0).unwrap();
        let other_next = MlDsa65PrivateKey::from_seed_bytes([0x92; 32]);
        bad_pop.next_vote_pk = ByteArray::new(*other_next.raw_pk_bytes());
        assert!(bad_pop
            .verify(chain_id, &participants, &set_digest, None)
            .is_err());

        // With N = 4 (`f = 1`), carrying 2 keys (`> f = 1`) MUST be rejected!
        let post_0 =
            VoteKeyPost::sign(chain_id, &set_digest, None, 0, &sks[0], &fresh_next_0).unwrap();
        let post_1 =
            VoteKeyPost::sign(chain_id, &set_digest, None, 1, &sks[1], &other_next).unwrap();
        assert_eq!(
            TermTransitionPlan::resolve(
                chain_id,
                &participants,
                None,
                100,
                &[0xAB; 32],
                &[post_0.clone(), post_1.clone()]
            )
            .unwrap_err(),
            "CARRIED_VOTE_KEYS_EXCEED_FAULT_BUDGET"
        );

        // Rotating 3 of 4 keys (`carried = 1 <= f = 1`) succeeds!
        let fresh_next_2 = MlDsa65PrivateKey::from_seed_bytes([0x93; 32]);
        let post_2 =
            VoteKeyPost::sign(chain_id, &set_digest, None, 2, &sks[2], &fresh_next_2).unwrap();
        let plan = TermTransitionPlan::resolve(
            chain_id,
            &participants,
            None,
            100,
            &[0xAB; 32],
            &[post_0, post_1, post_2],
        )
        .expect("3 rotated + 1 carried <= f=1 must succeed");
        assert_eq!(plan.carried_key_count, 1);
    }

    #[test]
    fn post_finality_turn_handover_defeats_skipped_block_stray_finalize_attack() {
        let chain_id = "rta-stray-finalize-defense";
        // N = 7 => f = 2, quorum T = N - f = 5.
        let (raw_sks, participants) = make_committee(0x40, 7);
        let sks: Vec<MlDsa65PrivateKey> = participants
            .iter()
            .map(|pk| {
                raw_sks
                    .iter()
                    .find(|sk| &sk.public_key() == pk)
                    .unwrap()
                    .clone()
            })
            .collect();
        let schemes: Vec<MlDsa65SimplexScheme> = sks
            .iter()
            .map(|sk| MlDsa65SimplexScheme::signer(chain_id, participants.clone(), sk.clone()).unwrap())
            .collect();
        let raw_pks: Vec<[u8; PK_BYTES]> = participants.iter().map(|p| *p.as_array()).collect();
        let set_digest = compute_simplex_validator_set_digest(&raw_pks);

        // Prepare fresh next-term keys for all 7 validators.
        let next_sks: Vec<MlDsa65PrivateKey> = (0..7u8)
            .map(|i| MlDsa65PrivateKey::from_seed_bytes([0xB0 + i; 32]))
            .collect();
        let posts: Vec<VoteKeyPost> = (0..7)
            .map(|i| {
                VoteKeyPost::sign(chain_id, &set_digest, None, i as u32, &sks[i], &next_sks[i])
                    .unwrap()
            })
            .collect();
        let canonical_turn_block = [0xCC; 32];
        let skipped_rival_block = [0xDD; 32];
        let plan = TermTransitionPlan::resolve(
            chain_id,
            &participants,
            None,
            50,
            &canonical_turn_block,
            &posts,
        )
        .unwrap();

        // Simulate the Skipped-Block Stray-Finalize scenario:
        // Before view 50 timed out and finalized `canonical_turn_block` in view 51, `skipped_rival_block`
        // gathered `N - f - 1 = 4` Finalize votes (`2` Byzantine validators 0..2 + `2` honest validators 2..4).
        let rival_prop = Proposal::new(
            Round::new(Epoch::new(0), View::new(50)),
            View::new(49),
            Sha256Digest::from(skipped_rival_block),
        );
        let stray_votes: Vec<_> = (0..4)
            .map(|i| Finalize::sign(&schemes[i], rival_prop.clone()).unwrap())
            .collect();
        assert_eq!(stray_votes.len(), 4); // 1 short of 5-of-7 quorum!

        // 1. An unfinalized ledger MUST refuse to sign a TurnAttestation for `skipped_rival_block`.
        let mut honest_ledger = LocalFinalityLedger::new();
        let rival_plan = TermTransitionPlan::resolve(
            chain_id,
            &participants,
            None,
            50,
            &skipped_rival_block,
            &posts,
        )
        .unwrap();
        assert_eq!(
            honest_ledger
                .sign_post_finality_turn_attestation(&schemes[4], 50, skipped_rival_block, &rival_plan)
                .unwrap_err(),
            "TURN_BLOCK_NOT_LOCALLY_FINALIZED"
        );

        // 2. Even after `f + 1 = 3` validators finalize `canonical_turn_block` and sign TurnAttestations,
        //    `TurnHandoverCertificate::assemble` MUST reject `3 < T = 5` so honest validators do NOT
        //    retire/expose old keys prematurely!
        let mut attestations = Vec::new();
        for i in 0..7 {
            let mut ledger = LocalFinalityLedger::new();
            ledger
                .record_finalized_block(50, canonical_turn_block)
                .unwrap();
            assert_eq!(
                ledger.record_finalized_block(50, skipped_rival_block),
                Err("CONFLICTING_FINALIZED_BLOCK_AT_HEIGHT")
            );
            attestations.push(
                ledger
                    .sign_post_finality_turn_attestation(
                        &schemes[i],
                        50,
                        canonical_turn_block,
                        &plan,
                    )
                    .unwrap(),
            );
        }
        assert_eq!(
            TurnHandoverCertificate::assemble(chain_id, &participants, None, &attestations[..3])
                .unwrap_err(),
            "TURN_CERT_BELOW_BFT_QUORUM"
        );

        // 3. Full `T = N - f = 5` quorum succeeds, and crossing the turn atomically erases the old
        //    term vote key in RAM so `schemes[4]` can NEVER sign a 5th Finalize vote on `skipped_rival_block`!
        let cert =
            TurnHandoverCertificate::assemble(chain_id, &participants, None, &attestations[..5])
                .expect("5-of-7 post-finality TurnHandoverCertificate must verify");

        let tmp_dir = std::env::temp_dir().join(format!(
            "rta-term-keystore-test-{}-{}",
            std::process::id(),
            ChaCha20Rng::seed_from_u64(99).next_u64_helper()
        ));
        let _ = fs::remove_dir_all(&tmp_dir);
        let key_dir = tmp_dir.join("keys");
        let chain_dir = tmp_dir.join("chain");
        let mut store = TermVoteKeyStore::open_or_init_checked(
            &key_dir,
            &chain_dir,
            chain_id,
            [0x11; 32],
            *sks[4].raw_pk_bytes(),
            *sks[4].seed_bytes(),
        )
        .unwrap();
        store.pending_next_vote_seed = Some(Zeroizing::new(*next_sks[4].seed_bytes()));

        let next_scheme = store
            .atomic_erase_and_enter_next_term(
                &cert,
                &participants,
                plan.next_participants.clone(),
                &schemes[4],
            )
            .expect("atomic term handover");

        // Old scheme vote key is wiped in memory and refuses to sign `rival_prop`!
        assert!(!schemes[4].is_vote_key_live());
        assert!(Finalize::sign(&schemes[4], rival_prop.clone()).is_none());

        // Neither ping-pong file on disk contains the retired seed OR the rotated seed in plaintext!
        for slot_path in [
            key_dir.join("term_vote_keys.left"),
            key_dir.join("term_vote_keys.right"),
        ] {
            let disk_bytes = fs::read(&slot_path).unwrap();
            assert!(
                !disk_bytes
                    .windows(32)
                    .any(|w| w == sks[4].seed_bytes().as_slice()),
                "retired term vote seed must be overwritten in both ping-pong slots"
            );
            assert!(
                !disk_bytes
                    .windows(32)
                    .any(|w| w == next_sks[4].seed_bytes().as_slice()),
                "rotated active term vote seed must be AEAD-encrypted at rest on disk"
            );
        }

        // Reopening with the wrong operator seed fails AEAD authentication immediately.
        let wrong_seed_err = TermVoteKeyStore::open_or_init_checked(
            &key_dir,
            &chain_dir,
            chain_id,
            [0x11; 32],
            *sks[4].raw_pk_bytes(),
            [0xFE; 32],
        )
        .err()
        .expect("wrong operator vote seed must fail AEAD authentication");
        assert!(wrong_seed_err.contains("VALIDATOR_KEYSTORE_DECRYPT_FAILED"));

        // A restart keeps voting with the rotated key, not with the one the operator supplies.
        let reopened = TermVoteKeyStore::open_or_init_checked(
            &key_dir,
            &chain_dir,
            chain_id,
            [0x11; 32],
            *sks[4].raw_pk_bytes(),
            *sks[4].seed_bytes(),
        )
        .unwrap();
        assert_eq!(
            reopened.active_vote_key().unwrap().raw_pk_bytes(),
            next_sks[4].raw_pk_bytes()
        );

        // And the new term scheme signs under `Some(next_turn_digest)` — which is domain-incompatible
        // with term 0's `None` turn_digest!
        let mut rng = ChaCha20Rng::seed_from_u64(77);
        let new_term_vote = Finalize::sign(&next_scheme, rival_prop).unwrap();
        assert!(!new_term_vote.verify(&mut rng, &schemes[0], &Sequential));

        // 4. Carried-key case: if a validator prepared a pending seed that was NOT included in the
        //    finalized `next_participants` (so its current key was carried), handover must keep the
        //    carried signing key live and discard the uncommitted pending seed.
        let carried_plan = TermTransitionPlan::resolve(
            chain_id,
            &participants,
            None,
            50,
            &canonical_turn_block,
            &posts[..5], // validator 5 & 6 carried (2 <= f=2)
        )
        .unwrap();
        let mut carried_atts = Vec::new();
        for i in [0usize, 1, 2, 3, 5] {
            let mut l = LocalFinalityLedger::new();
            l.record_finalized_block(50, canonical_turn_block).unwrap();
            carried_atts.push(
                l.sign_post_finality_turn_attestation(
                    &schemes[i],
                    50,
                    canonical_turn_block,
                    &carried_plan,
                )
                .unwrap(),
            );
        }
        let carried_cert =
            TurnHandoverCertificate::assemble(chain_id, &participants, None, &carried_atts)
                .unwrap();
        let carried_dir = tmp_dir.join("carried");
        let mut carried_store = TermVoteKeyStore::open_or_init_checked(
            carried_dir.join("keys"),
            carried_dir.join("chain"),
            chain_id,
            [0x11; 32],
            *sks[5].raw_pk_bytes(),
            *sks[5].seed_bytes(),
        )
        .unwrap();
        carried_store.pending_next_vote_seed = Some(Zeroizing::new(*next_sks[5].seed_bytes()));
        let carried_scheme = carried_store
            .atomic_erase_and_enter_next_term(
                &carried_cert,
                &participants,
                carried_plan.next_participants.clone(),
                &schemes[5],
            )
            .expect("carried key handover");
        assert!(carried_scheme.is_vote_key_live());
        assert_eq!(
            carried_store.active_vote_key().unwrap().raw_pk_bytes(),
            sks[5].raw_pk_bytes()
        );
        assert!(carried_store.pending_next_vote_seed.is_none());

        // 5. Rotated-out case: a validator absent from `next_participants` with no pending seed
        //    must have its retired seed zeroized across both ping-pong disk slots and return `None`
        //    from `active_vote_key()` both immediately and across restarts!
        let out_dir = tmp_dir.join("rotated-out");
        let mut out_store = TermVoteKeyStore::open_or_init_checked(
            out_dir.join("keys"),
            out_dir.join("chain"),
            chain_id,
            [0x11; 32],
            *sks[6].raw_pk_bytes(),
            *sks[6].seed_bytes(),
        )
        .unwrap();
        let out_scheme = out_store
            .atomic_erase_and_enter_next_term(
                &cert,
                &participants,
                plan.next_participants.clone(),
                &schemes[6],
            )
            .expect("rotated-out handover");
        assert!(!out_scheme.is_vote_key_live());
        assert!(out_store.active_vote_key().is_none());
        assert!(out_store
            .prepare_and_sign_next_vote_key_post(&plan.next_participants, &[0x99; 32])
            .is_err());
        for slot_path in [
            out_dir.join("keys/term_vote_keys.left"),
            out_dir.join("keys/term_vote_keys.right"),
        ] {
            let disk_bytes = fs::read(&slot_path).unwrap();
            assert!(
                !disk_bytes
                    .windows(32)
                    .any(|w| w == sks[6].seed_bytes().as_slice() || w == [0u8; 32]),
                "rotated-out validator's retired seed and all-zero seed must never appear in disk slots"
            );
        }
        let reopened_out = TermVoteKeyStore::open_or_init_checked(
            out_dir.join("keys"),
            out_dir.join("chain"),
            chain_id,
            [0x11; 32],
            *sks[6].raw_pk_bytes(),
            *sks[6].seed_bytes(),
        )
        .unwrap();
        assert!(reopened_out.active_vote_key().is_none());

        let _ = fs::remove_dir_all(&tmp_dir);
    }

    /// The operator's key comes from the environment. A copy of the data directory, such as a
    /// backup, must not reveal it.
    #[test]
    fn operator_supplied_vote_key_is_not_written_to_disk() {
        let sk = MlDsa65PrivateKey::from_seed_bytes([0x5C; 32]);
        let base = std::env::temp_dir().join(format!("rta-operator-key-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let (key_dir, chain_dir) = (base.join("keys"), base.join("chain"));
        for _ in 0..2 {
            let mut store = TermVoteKeyStore::open_or_init_checked(
                &key_dir,
                &chain_dir,
                "rta-operator-key-test",
                [0xAB; 32],
                *sk.raw_pk_bytes(),
                *sk.seed_bytes(),
            )
            .unwrap();
            store.record_voting_checkpoint().unwrap();
            assert_eq!(
                store.active_vote_key().unwrap().raw_pk_bytes(),
                sk.raw_pk_bytes()
            );
            for slot in [
                TermVoteKeyStore::left_path(&key_dir),
                TermVoteKeyStore::right_path(&key_dir),
            ] {
                let bytes = fs::read(slot).unwrap();
                assert!(!bytes.windows(32).any(|w| w == sk.seed_bytes().as_slice()));
            }
        }
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn dual_store_rollback_guard_catches_wiped_or_restored_chain_and_key_snapshots() {
        let chain_id = "rta-rollback-guard-test";
        let sk = MlDsa65PrivateKey::from_seed_bytes([0x55; 32]);
        let genesis = [0xAA; 32];
        let base = std::env::temp_dir().join(format!("rta-rollback-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let key_dir = base.join("keystore-vol");
        let chain_dir = base.join("chain-vol");

        // Initial boot + 2 voting checkpoints (`chain_seq` advances to 3).
        {
            let mut store = TermVoteKeyStore::open_or_init_checked(
                &key_dir,
                &chain_dir,
                chain_id,
                genesis,
                *sk.raw_pk_bytes(),
                *sk.seed_bytes(),
            )
            .unwrap();
            store.record_voting_checkpoint().unwrap();
            store.record_voting_checkpoint().unwrap();
        }

        // Normal restart with intact volumes succeeds!
        {
            let store = TermVoteKeyStore::open_or_init_checked(
                &key_dir,
                &chain_dir,
                chain_id,
                genesis,
                *sk.raw_pk_bytes(),
                *sk.seed_bytes(),
            )
            .expect("clean restart must succeed");
            assert_eq!(store.last_chain_seq, 3);
        }

        // Attack 1: Operator wipes `chain_dir` (or restores pre-vote empty chain dir) while keeping `key_dir`.
        fs::remove_dir_all(&chain_dir).unwrap();
        fs::create_dir_all(&chain_dir).unwrap();
        let err_wiped_chain = TermVoteKeyStore::open_or_init_checked(
            &key_dir,
            &chain_dir,
            chain_id,
            genesis,
            *sk.raw_pk_bytes(),
            *sk.seed_bytes(),
        )
        .err()
        .expect("wiped chain directory after voting must be rejected");
        assert!(err_wiped_chain.contains("VALIDATOR_ROLLBACK_DETECTED"));

        // Attack 2: Restore `chain_dir` to an older snapshot (`seq = 1` vs `keystore seq = 3`).
        write_chain_seq_file(&chain_dir, 1, &genesis).unwrap();
        let err_stale_chain = TermVoteKeyStore::open_or_init_checked(
            &key_dir,
            &chain_dir,
            chain_id,
            genesis,
            *sk.raw_pk_bytes(),
            *sk.seed_bytes(),
        )
        .err()
        .expect("rolled-back chain snapshot must be rejected");
        assert!(err_stale_chain.contains("VALIDATOR_ROLLBACK_DETECTED"));

        // Attack 3: Advance `chain_dir` to `seq = 6` and wipe `key_dir` (restoring fresh keystore!).
        write_chain_seq_file(&chain_dir, 6, &genesis).unwrap();
        fs::remove_dir_all(&key_dir).unwrap();
        let err_wiped_keys = TermVoteKeyStore::open_or_init_checked(
            &key_dir,
            &chain_dir,
            chain_id,
            genesis,
            *sk.raw_pk_bytes(),
            *sk.seed_bytes(),
        )
        .err()
        .expect("wiped keystore behind advanced chain must be rejected");
        assert!(err_wiped_keys.contains("VALIDATOR_ROLLBACK_DETECTED"));

        // Attack 4: Both keystore slot files exist on disk yet are corrupted -> fail closed even at seq = 1!
        write_chain_seq_file(&chain_dir, 1, &genesis).unwrap();
        fs::create_dir_all(&key_dir).unwrap();
        fs::write(key_dir.join("term_vote_keys.left"), b"corrupt-left").unwrap();
        fs::write(key_dir.join("term_vote_keys.right"), b"corrupt-right").unwrap();
        let err_corrupt_keys = TermVoteKeyStore::open_or_init_checked(
            &key_dir,
            &chain_dir,
            chain_id,
            genesis,
            *sk.raw_pk_bytes(),
            *sk.seed_bytes(),
        )
        .err()
        .expect("corrupted keystore slots must fail closed");
        assert!(err_corrupt_keys.contains("VALIDATOR_KEYSTORE_CORRUPTED"));

        // Attack 5: Runtime landmark-interval checkpoints detect restoring an earlier post-boot
        // chain snapshot after a long-running validator crash (without an intervening restart).
        let rt_base = base.join("runtime-landmark-checkpoints");
        let rt_keys = rt_base.join("keys");
        let rt_chain = rt_base.join("chain");
        let snap_chain = rt_base.join("chain-post-boot-snapshot");
        let mut live_store = TermVoteKeyStore::open_or_init_checked(
            &rt_keys,
            &rt_chain,
            chain_id,
            genesis,
            *sk.raw_pk_bytes(),
            *sk.seed_bytes(),
        )
        .unwrap();
        live_store.record_voting_checkpoint().unwrap(); // boot checkpoint (seq = 2)
        fs::create_dir_all(&snap_chain).unwrap();
        fs::copy(
            rt_chain.join(CHAIN_SEQ_FILENAME),
            snap_chain.join(CHAIN_SEQ_FILENAME),
        )
        .unwrap();
        // Simulate 3 committed L1 landmark boundaries during long-running operation (`seq = 5`).
        for _ in 0..3 {
            live_store.record_voting_checkpoint().unwrap();
        }
        drop(live_store);
        // Operator restores the earlier post-boot `chain` snapshot (`seq = 2` vs keystore `seq = 5`).
        let err_post_boot_snap = TermVoteKeyStore::open_or_init_checked(
            &rt_keys,
            &snap_chain,
            chain_id,
            genesis,
            *sk.raw_pk_bytes(),
            *sk.seed_bytes(),
        )
        .err()
        .expect("earlier post-boot chain snapshot must be caught after runtime landmark checkpoints");
        assert!(err_post_boot_snap.contains("VALIDATOR_ROLLBACK_DETECTED"));

        let _ = fs::remove_dir_all(&base);
    }

    trait RngU64Helper {
        fn next_u64_helper(&mut self) -> u64;
    }
    impl RngU64Helper for ChaCha20Rng {
        fn next_u64_helper(&mut self) -> u64 {
            use rand::Rng as _;
            self.next_u64()
        }
    }
}
