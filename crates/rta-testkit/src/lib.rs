//! Internal Rootance (`rta-testkit`) Test & Adversarial Verification Kit (`publish = false`).
//!
//! Physically isolates all single-process simulation harnesses, light-client proof fixtures,
//! cross-epoch single-host TKD resharing helpers, protocol traffic meters, and one-rule-dropped
//! adversarial exploit harnesses outside production crates (`rta-core`, `rta-mpc`, `rta-node`,
//! `rta-cli`) so production binaries compile with zero simulation or dealer feature flags.

pub mod dkg;
pub mod meter;
pub mod profile_p2;
pub mod qmdb_landmark;
pub mod shamir_mpc;
pub mod tkd_fixtures;

pub use dkg::{run_profile_p2_dkg, run_profile_p2_dkg_for_ids, ProfileP2DkgOutput};
pub use profile_p2::{
    mpc_sign_bundle_private, ProfileP2BundleOutput, ProfileP2NoncePreprocessor,
    ProfileP2RejectionEvaluator,
};
pub use qmdb_landmark::{
    test_single_leaf_qmdb_exclusion_proof, test_single_leaf_qmdb_inclusion_proof,
    test_stark_landmark,
};
pub use tkd_fixtures::{
    replenish_tkd_perturbation_pool_dev, reshare_pq_tkd_committee,
    reshare_pq_tkd_committee_with_ids,
};
