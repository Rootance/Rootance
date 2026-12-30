//! Deterministic single-leaf QMDB and Plonky3 STARK landmark proof fixtures for offline
//! light-client, validator RPC, and CLI unit tests.

use rta_core::block::{L1LandmarkAuthProof, L1LandmarkRecord, SimplexHeader};
use rta_core::light_client::QmdbStateProof;
use rta_core::mtc_plants::Hash256;
use rta_zk::FinalityCheckpointStatement;
use sha2::{Digest, Sha256};

/// Deterministic 1-leaf QMDB inclusion proof fixture for offline light-client and CLI unit tests.
pub fn test_single_leaf_qmdb_inclusion_proof(
    key: &Hash256,
    value: &[u8],
) -> (Hash256, QmdbStateProof) {
    let mut bitmap = [0u8; 32];
    bitmap[0] = 1;
    let mut proof = vec![0]; // loc = 0
    proof.extend_from_slice(&bitmap);
    proof.extend_from_slice(&[1, 0, 0, 0, 1]); // leaves=1, inactive=0, n=0, pending=None, partial=Some
    proof.extend_from_slice(&Sha256::digest(bitmap));
    proof.extend_from_slice(&[8u8; 32]); // ops_root
    proof.extend_from_slice(key); // next_key wraps to key
    let qmdb_proof = QmdbStateProof::Inclusion {
        encoded_value: value.to_vec().into(),
        proof_bytes: proof.into(),
    };
    let root = qmdb_proof
        .compute_verified_root(key)
        .expect("1-leaf inclusion proof");
    (root, qmdb_proof)
}

/// Deterministic 1-leaf QMDB empty-commit exclusion proof fixture for offline light-client unit tests.
pub fn test_single_leaf_qmdb_exclusion_proof(key: &Hash256) -> (Hash256, QmdbStateProof) {
    let mut bitmap = [0u8; 32];
    bitmap[0] = 1;
    let mut proof = vec![1, 0]; // Claim::Empty, loc = 0
    proof.extend_from_slice(&bitmap);
    proof.extend_from_slice(&[1, 0, 0, 0, 1]);
    proof.extend_from_slice(&Sha256::digest(bitmap));
    proof.extend_from_slice(&[8u8; 32]);
    proof.push(0);
    let qmdb_proof = QmdbStateProof::Exclusion {
        proof_bytes: proof.into(),
    };
    let root = qmdb_proof
        .compute_verified_root(key)
        .expect("1-leaf exclusion proof");
    (root, qmdb_proof)
}

/// Single-validator simulation fixture shared by the RPC and offline CLI tests.
/// Signs the first header of a test chain with a deterministic test-only key.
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
