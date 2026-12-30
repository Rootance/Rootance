//! `FastBeacon`-Seeded `ARCHIVE_POOL` State & Block Proof-of-Retrievability (`Phase 4B`, `F-10`).
//!
//! Archive nodes earning from `ARCHIVE_POOL` (`15%` Proof-of-Service split, `ARCHIVE_POOL_CAP_BPS = 200`)
//! must prove on demand — under unpredictable on-chain `FastBeacon` / `StrongBeacon` randomness —
//! that they genuinely store **both**:
//! 1. Full cold canonical block bodies (`ColdCanonicalArchive`, verified against each block's
//!    `SimplexHeader.{tx_subtree_root, system_ops_subtree_root}` AND proven inside
//!    `L1HeaderTiledLog::root_hash()` at `leaf_idx = height - 1`); and
//! 2. Both `StateDb` (`64 B` `FixedStateLeafV1` MMB + grafted activity bitmap) **and**
//!    `ExternalValueStore` (`Freezer` uncompressed preimage blobs): for each statelessly derived
//!    `256-bit` random keyspace probe `k_j`, the prover either proves direct `Inclusion` of `k_j`
//!    or proves the unique cyclic predecessor gap `(prev_active_key, next_active_key)` via
//!    `StateExclusionProof::KeyValue` **plus** full-value `Inclusion` of `prev_active_key`
//!    (including `decode_state_db_entry` structural preimage verification!).
//!
//! Consequently, a challenger needs **zero** prior list of active keys, yet a dishonest archive
//! node that pruned `BlockArchive`, truncated `L1HeaderTiledLog`, pruned `StateDb`, or deleted
//! `ExternalValueStore` (`Freezer`) blobs cannot pass [`ArchiveRetrievabilityProof::verify`].

use super::{
    ArchiveMode, CommitAnchor, L1HeaderInclusionProof, StateExclusionProof, StorageEngine,
    StoredBlockRecord, VerifiableStateProof, MAX_DECODED_PROOF_DIGESTS,
};
use bytes::Bytes;
use cbor2::Cbor;
use commonware_codec::Decode as _;
use commonware_cryptography::sha256::Digest as Sha256Digest;
use commonware_parallel::Strategy;
use commonware_runtime::{Spawner, Supervisor};
use commonware_storage::Context as StorageContext;
use rta_core::{
    account_id::AccountId,
    block::{
        compute_tx_subtree_root, verify_canonical_sysops_root, SimplexHeader,
        SIMPLEX_HEADER_VERSION,
    },
    light_client::encode_fixed_state_leaf_v1,
    mtc_plants::{evaluate_subtree_inclusion_proof, l1_header_leaf_hash},
    ring::ct_eq_bytes,
    state_delta::decode_state_db_entry,
};
use serde_bytes::{ByteArray, ByteBuf};
use sha3::{Digest as _, Sha3_256};

/// Maximum block + state samples allowed in a single [`ArchiveRetrievabilityChallenge`].
pub const MAX_RETRIEVABILITY_SAMPLES: usize = 32;

/// Deterministic, statelessly derived `ARCHIVE_POOL` Proof-of-Retrievability challenge (`Phase 4B`).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct ArchiveRetrievabilityChallenge {
    #[cbor(key = 1)]
    pub chain_id: String,
    #[cbor(key = 2)]
    pub challenge_slot: u64,
    #[cbor(key = 3)]
    pub beacon_seed: ByteArray<32>,
    #[cbor(key = 4)]
    pub archive_node_account: AccountId,
    #[cbor(key = 5)]
    pub target_height: u64,
    #[cbor(key = 6)]
    pub sample_count: u8,
}

impl ArchiveRetrievabilityChallenge {
    pub fn validate(&self) -> Result<usize, String> {
        if self.chain_id.is_empty() || self.chain_id.len() > 128 {
            return Err("ARCHIVE_POR_INVALID_CHAIN_ID".into());
        }
        if self.target_height == 0 {
            return Err("ARCHIVE_POR_ZERO_TARGET_HEIGHT".into());
        }
        let count = usize::from(self.sample_count);
        if !(1..=MAX_RETRIEVABILITY_SAMPLES).contains(&count) {
            return Err(format!(
                "ARCHIVE_POR_INVALID_SAMPLE_COUNT: {count} (expected 1..={MAX_RETRIEVABILITY_SAMPLES})"
            ));
        }
        Ok(count)
    }

    fn sample_digest(&self, domain: &[u8], idx: u8) -> [u8; 32] {
        let mut h = Sha3_256::new();
        h.update(domain);
        h.update((self.chain_id.len() as u32).to_be_bytes());
        h.update(self.chain_id.as_bytes());
        h.update(self.challenge_slot.to_be_bytes());
        h.update(self.beacon_seed.as_slice());
        h.update(self.archive_node_account.as_bytes());
        h.update(self.target_height.to_be_bytes());
        h.update([idx]);
        h.finalize().into()
    }

    /// Deterministically derives `sample_count` challenged historical block heights in
    /// `1..=self.target_height` using integer-only 128-bit reduction (`< 2^-64` bias).
    pub fn challenged_block_heights(&self) -> Result<Vec<u64>, String> {
        let count = self.validate()?;
        let modulus = u128::from(self.target_height);
        let mut heights = Vec::with_capacity(count);
        for idx in 0..self.sample_count {
            let d = self.sample_digest(b"RTA-ARCHIVE-POR-BLOCK-V1|", idx);
            let wide = u128::from_be_bytes(d[0..16].try_into().unwrap());
            let h = 1u64 + (wide % modulus) as u64;
            heights.push(h);
        }
        Ok(heights)
    }

    /// Deterministically derives `sample_count` uniform `256-bit` `StateDb` keyspace probes.
    pub fn challenged_state_probes(&self) -> Result<Vec<[u8; 32]>, String> {
        let count = self.validate()?;
        let mut probes = Vec::with_capacity(count);
        for idx in 0..self.sample_count {
            probes.push(self.sample_digest(b"RTA-ARCHIVE-POR-STATE-V1|", idx));
        }
        Ok(probes)
    }
}

/// Retrievability proof for one challenged historical block height (`ColdCanonicalArchive` + `L1HeaderTiledLog`).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct ArchiveBlockSampleProof {
    #[cbor(key = 1)]
    pub height: u64,
    #[cbor(key = 2)]
    pub cold_simplex_block_cbor: ByteBuf,
    #[cbor(key = 3)]
    pub header_inclusion_proof: L1HeaderInclusionProof,
}

/// Retrievability proof for one challenged `256-bit` `StateDb` probe + its active predecessor's
/// full `ExternalValueStore` (`Freezer`) payload.
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct ArchiveStateSampleProof {
    #[cbor(key = 1)]
    pub probe_key: ByteArray<32>,
    #[cbor(key = 2)]
    pub probe_proof: VerifiableStateProof,
    #[cbor(key = 3)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub predecessor_inclusion: Option<(ByteArray<32>, VerifiableStateProof)>,
}

/// Complete `ARCHIVE_POOL` Proof-of-Retrievability bundle anchored to [`CommitAnchor`] (`Phase 4B`).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct ArchiveRetrievabilityProof {
    #[cbor(key = 1)]
    pub anchor: CommitAnchor,
    #[cbor(key = 2)]
    pub block_samples: Vec<ArchiveBlockSampleProof>,
    #[cbor(key = 3)]
    pub state_samples: Vec<ArchiveStateSampleProof>,
}

/// Decodes and validates a canonical, witness-free cold `SimplexBlock` CBOR payload against
/// `(expected_chain_id, expected_height)` and its own `SimplexHeader` tx/sysop subtree roots.
pub(super) fn verify_cold_simplex_block_body(
    raw_cbor: &[u8],
    expected_chain_id: &str,
    expected_height: u64,
) -> Result<SimplexHeader, String> {
    let blk: crate::consensus_node::SimplexBlock = cbor2::from_slice(raw_cbor).map_err(|e| {
        format!("ARCHIVE_POR_INVALID_COLD_SIMPLEX_BLOCK at #{expected_height}: {e}")
    })?;
    if blk.detached_witnesses.is_some() {
        return Err(format!(
            "ARCHIVE_POR_UNSTRIPPED_DETACHED_WITNESSES at #{expected_height}"
        ));
    }
    let reencoded = cbor2::to_canonical_vec(&blk)
        .map_err(|e| format!("ARCHIVE_POR_REENCODE_FAILED at #{expected_height}: {e}"))?;
    if reencoded != raw_cbor {
        return Err(format!(
            "ARCHIVE_POR_NONCANONICAL_COLD_BLOCK_CBOR at #{expected_height}"
        ));
    }
    let hdr = blk
        .header
        .as_ref()
        .ok_or("ARCHIVE_POR_MISSING_SIMPLEX_HEADER")?;
    if hdr.version != SIMPLEX_HEADER_VERSION
        || blk.epoch != hdr.epoch
        || blk.view != hdr.view
        || blk.parent_view != hdr.parent_view
        || blk.parent_digest != hdr.parent_digest
        || blk.proposer_account != hdr.proposer_account
        || blk.height != hdr.height
        || blk.timestamp_unix_ms != hdr.timestamp_unix_ms
        || blk.block_entropy != hdr.block_entropy
        || blk.expected_block_state_root != hdr.block_state_root
        || blk.expected_header_hash != hdr.header_hash
        || blk.randao_reveal != hdr.randao_reveal
        || blk.next_randao_commit != hdr.next_randao_commit
        || blk.latest_strong_beacon != hdr.latest_strong_beacon
        || blk.latest_strong_beacon_round != hdr.latest_strong_beacon_round
        || blk.settled_strong_beacon != hdr.settled_strong_beacon
        || blk.chain_id != hdr.chain_id
        || !blk.txs.is_empty()
        || !blk.system_ops.is_empty()
    {
        return Err(format!(
            "ARCHIVE_POR_OUTER_SIMPLEX_BLOCK_ENVELOPE_MISMATCH at #{expected_height}"
        ));
    }
    if hdr.chain_id != expected_chain_id || hdr.height != expected_height {
        return Err(format!(
            "ARCHIVE_POR_BLOCK_HEADER_MISMATCH at #{expected_height}"
        ));
    }
    if blk.canonical_txs.len() != hdr.tx_count as usize {
        return Err(format!(
            "ARCHIVE_POR_TX_COUNT_MISMATCH at #{expected_height}"
        ));
    }
    for tx in &blk.canonical_txs {
        tx.payload.validate_canonical()?;
    }
    if compute_tx_subtree_root(&blk.tx_ids()) != *hdr.tx_subtree_root {
        return Err(format!(
            "ARCHIVE_POR_TX_SUBTREE_MISMATCH at #{expected_height}"
        ));
    }
    if blk.canonical_sys_ops.len() != hdr.system_op_count as usize {
        return Err(format!(
            "ARCHIVE_POR_SYSOP_COUNT_MISMATCH at #{expected_height}"
        ));
    }
    for op in &blk.canonical_sys_ops {
        op.validate_canonical()?;
    }
    if !verify_canonical_sysops_root(&blk.canonical_sys_ops, &hdr.system_ops_subtree_root) {
        return Err(format!(
            "ARCHIVE_POR_SYSOP_SUBTREE_MISMATCH at #{expected_height}"
        ));
    }
    Ok(hdr.clone())
}

impl StoredBlockRecord {
    /// The cold archive serves summary fields independently of the block body. Match
    /// its coordinates and commitments to the header before trusting those fields.
    pub(super) fn check_cold_summary(&self, header: &SimplexHeader) -> Result<(), String> {
        let s = &self.summary;
        if self.block_mmb_leaf_index.checked_add(1) != Some(header.height)
            || !self.simplex_finality_cert.is_empty()
            || *self.simplex_digest != header.simplex_digest()
            || s.chain_id != header.chain_id
            || s.height != header.height
            || s.timestamp_unix_ms != header.timestamp_unix_ms
            || s.tx_count != header.tx_count as usize
            || s.header_hash_hex != hex::encode(*header.header_hash)
            || s.state_root_hex != hex::encode(*header.state_root)
            || s.block_mmb_root_hex != hex::encode(*header.parent_header_log_root)
            || s.block_state_root_hex != hex::encode(*header.block_state_root)
            || s.ct_mmb_root_hex != hex::encode(*header.ct_mmb_root)
            || s.system_ops_root_hex != hex::encode(*header.system_ops_subtree_root)
        {
            return Err(format!(
                "COLD_ARCHIVE_SUMMARY_MISMATCH at #{}",
                header.height
            ));
        }
        Ok(())
    }
}

impl ArchiveRetrievabilityProof {
    /// Cryptographically verifies all challenged historical cold blocks and all challenged
    /// `StateDb` + `ExternalValueStore` (`Freezer`) keyspace probes against an independently
    /// trusted `(expected_state_root, expected_header_log_root, expected_header_log_leaves)`.
    pub fn verify(
        &self,
        challenge: &ArchiveRetrievabilityChallenge,
        expected_state_root: &[u8; 32],
        expected_header_log_root: &[u8; 32],
        expected_header_log_leaves: u64,
    ) -> Result<(), String> {
        let expected_heights = challenge.challenged_block_heights()?;
        let expected_probes = challenge.challenged_state_probes()?;

        if !ct_eq_bytes(self.anchor.state_root.as_slice(), expected_state_root) {
            return Err("ARCHIVE_POR_STATE_ROOT_MISMATCH".into());
        }
        if !ct_eq_bytes(
            self.anchor.block_mmb_root.as_slice(),
            expected_header_log_root,
        ) || self.anchor.block_mmb_leaves != expected_header_log_leaves
        {
            return Err("ARCHIVE_POR_HEADER_LOG_ROOT_MISMATCH".into());
        }
        if self.anchor.height != expected_header_log_leaves {
            return Err("ARCHIVE_POR_ANCHOR_HEIGHT_MISMATCH".into());
        }
        if expected_header_log_leaves < challenge.target_height {
            return Err("ARCHIVE_POR_COMMITTED_HEIGHT_BELOW_TARGET".into());
        }
        if self.block_samples.len() != expected_heights.len()
            || self.state_samples.len() != expected_probes.len()
        {
            return Err("ARCHIVE_POR_SAMPLE_COUNT_MISMATCH".into());
        }

        // 1. Verify all `K` challenged cold canonical block bodies & `L1HeaderTiledLog` inclusion proofs:
        for (sample, expected_h) in self.block_samples.iter().zip(expected_heights) {
            if sample.height != expected_h
                || sample.header_inclusion_proof.tree_size != expected_header_log_leaves
                || sample.header_inclusion_proof.leaf_idx != expected_h - 1
            {
                return Err(format!(
                    "ARCHIVE_POR_BLOCK_SAMPLE_COORDINATE_MISMATCH at #{expected_h}"
                ));
            }
            let hdr = verify_cold_simplex_block_body(
                &sample.cold_simplex_block_cbor,
                &challenge.chain_id,
                expected_h,
            )?;

            let leaf_hash = l1_header_leaf_hash(&hdr.simplex_digest());
            let computed_hdr_root = evaluate_subtree_inclusion_proof(
                0,
                expected_header_log_leaves,
                expected_h - 1,
                &leaf_hash,
                &sample.header_inclusion_proof.proof_bytes,
            )
            .map_err(|e| format!("ARCHIVE_POR_HEADER_INCLUSION_INVALID at #{expected_h}: {e}"))?;
            if !ct_eq_bytes(&computed_hdr_root, expected_header_log_root) {
                return Err(format!("ARCHIVE_POR_HEADER_ROOT_MISMATCH at #{expected_h}"));
            }
        }

        // 2. Verify all `K` challenged `StateDb` probes + active predecessor `ExternalValueStore` preimages:
        let state_root_digest = Sha256Digest::from(*expected_state_root);
        for (sample, expected_probe) in self.state_samples.iter().zip(expected_probes) {
            if *sample.probe_key != expected_probe {
                return Err("ARCHIVE_POR_PROBE_KEY_MISMATCH".into());
            }
            match sample.probe_proof.verify(&expected_probe, &state_root_digest)? {
                Some(raw) => {
                    if sample.predecessor_inclusion.is_some() {
                        return Err("ARCHIVE_POR_UNEXPECTED_PREDECESSOR_ON_DIRECT_HIT".into());
                    }
                    let _ = decode_state_db_entry(&expected_probe, raw)?;
                }
                None => {
                    let VerifiableStateProof::Exclusion { ref proof_bytes } = sample.probe_proof
                    else {
                        return Err("ARCHIVE_POR_EXPECTED_EXCLUSION_PROOF".into());
                    };
                    let excl = StateExclusionProof::decode_cfg(
                        Bytes::copy_from_slice(proof_bytes.as_slice()),
                        &(MAX_DECODED_PROOF_DIGESTS, (), ()),
                    )
                    .map_err(|e| format!("ARCHIVE_POR_DECODE_EXCLUSION_FAILED: {e}"))?;
                    match excl {
                        StateExclusionProof::KeyValue(_, update) => {
                            let (pred_kb, pred_proof) = sample
                                .predecessor_inclusion
                                .as_ref()
                                .ok_or("ARCHIVE_POR_MISSING_PREDECESSOR_INCLUSION")?;
                            if !ct_eq_bytes(pred_kb.as_slice(), update.key.as_ref()) {
                                return Err("ARCHIVE_POR_PREDECESSOR_KEY_MISMATCH".into());
                            }
                            let pred_raw = pred_proof
                                .verify(pred_kb, &state_root_digest)?
                                .ok_or("ARCHIVE_POR_PREDECESSOR_NOT_INCLUDED")?;
                            let recomputed_leaf = encode_fixed_state_leaf_v1(pred_raw);
                            if !ct_eq_bytes(&recomputed_leaf, update.value.as_ref()) {
                                return Err("ARCHIVE_POR_PREDECESSOR_LEAF_MISMATCH".into());
                            }
                            let _ = decode_state_db_entry(pred_kb, pred_raw)?;
                        }
                        StateExclusionProof::Commit(_, _) => {
                            if sample.predecessor_inclusion.is_some() {
                                return Err("ARCHIVE_POR_UNEXPECTED_PREDECESSOR_ON_EMPTY_DB".into());
                            }
                        }
                    }
                }
            }
        }
        Ok(())
    }
}

impl<E: StorageContext + Spawner + Supervisor, S: Strategy> StorageEngine<E, S> {
    /// Produces a complete [`ArchiveRetrievabilityProof`] answering `challenge` from cold
    /// `BlockArchive`, `L1HeaderTiledLog`, `StateDb`, and `ExternalValueStore` (`Freezer`) (`Phase 4B`).
    pub async fn build_archive_retrievability_proof(
        &self,
        challenge: &ArchiveRetrievabilityChallenge,
    ) -> Result<ArchiveRetrievabilityProof, String> {
        self.check_not_poisoned()?;
        if !matches!(self.profile.archive_mode(), ArchiveMode::FullImmutable) {
            return Err(
                "ARCHIVE_POR_DISABLED: node is not running in full immutable --archive-mode".into(),
            );
        }
        let anchor = self
            .commit_anchor
            .clone()
            .ok_or_else(|| "store has no committed anchor yet".to_string())?;
        if anchor.height < challenge.target_height
            || anchor.block_mmb_leaves < challenge.target_height
        {
            return Err(format!(
                "ARCHIVE_POR_HEIGHT_NOT_COMMITTED: committed={} < target={}",
                anchor.height, challenge.target_height
            ));
        }

        let heights = challenge.challenged_block_heights()?;
        let probes = challenge.challenged_state_probes()?;

        let mut block_samples = Vec::with_capacity(heights.len());
        for h in heights {
            let rec = self.get_cold_block_record(h).await?.ok_or_else(|| {
                format!(
                    "ARCHIVE_POR_MISSING_COLD_BLOCK: height #{h} has been pruned or is absent"
                )
            })?;
            let proof_bytes = self
                .header_log
                .build_inclusion_proof_at_size(anchor.block_mmb_leaves, h - 1)?;
            block_samples.push(ArchiveBlockSampleProof {
                height: h,
                cold_simplex_block_cbor: rec.simplex_block,
                header_inclusion_proof: L1HeaderInclusionProof {
                    tree_size: anchor.block_mmb_leaves,
                    leaf_idx: h - 1,
                    proof_bytes: ByteBuf::from(proof_bytes),
                },
            });
        }

        let mut state_samples = Vec::with_capacity(probes.len());
        for probe in probes {
            let (root, probe_proof) = self.prove_state_key(&probe).await?;
            if <[u8; 32]>::from(root) != *anchor.state_root {
                return Err("StateDb::root() mutated during retrievability proof assembly".into());
            }
            let predecessor_inclusion = match &probe_proof {
                VerifiableStateProof::Inclusion { .. } => None,
                VerifiableStateProof::Exclusion { proof_bytes } => {
                    let excl = StateExclusionProof::decode_cfg(
                        Bytes::copy_from_slice(proof_bytes.as_slice()),
                        &(MAX_DECODED_PROOF_DIGESTS, (), ()),
                    )
                    .map_err(|e| format!("decode generated ExclusionProof: {e}"))?;
                    match excl {
                        StateExclusionProof::KeyValue(_, update) => {
                            let pred_key: [u8; 32] = update
                                .key
                                .as_ref()
                                .try_into()
                                .map_err(|_| "predecessor key length != 32".to_string())?;
                            let (r2, pred_proof) = self.prove_state_key(&pred_key).await?;
                            if <[u8; 32]>::from(r2) != *anchor.state_root {
                                return Err(
                                    "StateDb::root() mutated during predecessor proof assembly"
                                        .into(),
                                );
                            }
                            Some((ByteArray::new(pred_key), pred_proof))
                        }
                        StateExclusionProof::Commit(_, _) => None,
                    }
                }
            };
            state_samples.push(ArchiveStateSampleProof {
                probe_key: ByteArray::new(probe),
                probe_proof,
                predecessor_inclusion,
            });
        }

        Ok(ArchiveRetrievabilityProof {
            anchor,
            block_samples,
            state_samples,
        })
    }
}
