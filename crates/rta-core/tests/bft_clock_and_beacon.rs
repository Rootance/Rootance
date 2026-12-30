//! Integration tests for `RTA-BFT-CLOCK-BEACON-V1`:
//! 1. Simplex BFT bounded monotonic wall-clock (`wall_slot_emission_slots`, `0`-emission burst blocks)
//!    & physical wall-clock unbonding cooldown (`unlock_unix_ms`).
//! 2. Stateless-seed `RANDAO` (`FastBeacon`, `INVALID_RANDAO_REVEAL`, `replay_simplex_block`).
//! 3. `PQ-TKD` public transport keypair (`tpk_pub`), compact 20-bit `PackedTkdIdentityKeyV3`,
//!    subset-invariant `StrongBeacon` resolution, garbage-ciphertext slashing (`100 bps`),
//!    immediate `NS_BEACON_BUF` deletion + `V8StateProof` exclusion, `TimeLockUnixSec`, and PQ TSA.

use fips204::ml_dsa_65;
use fips204::traits::{KeyGen, SerDes};
use rta_core::account_id::AccountId;
use rta_core::block::verify_finalized_block_with_clock;
use rta_core::chain_kernel::{
    compute_randao_commit, derive_account_id, derive_onchain_randomness, derive_randao_step,
    derive_strong_beacon_round_randomness, derive_validator_randao_master_seed,
    select_dacme_attestor_subset, sign_passkey_tx, CosePasskeyAlg, PasskeyCredential,
    Chain, SystemPrimitivePayload, DEFAULT_STRONG_BEACON_WINDOW_SLOTS, EPOCH_BLOCKS,
    MICRO_RTA, UNBOND_COOLDOWN_MS,
};
use rta_core::clock::{ChainClock, MonotonicWallClock};
use rta_core::committee::{CommitteeEpochState, L2SignerRegistration, ThresholdKeySlot};
use rta_core::dkg::run_distributed_keygen;
use rta_core::fast_plane::FastConsensusPlane;
use rta_core::light_client::{
    compute_simplex_validator_set_digest, verify_randomness_beacon_proof_json,
    verify_timestamp_token_json, BeaconProofEnvelope, StandaloneBeaconProof,
    StandaloneFinalityAnchor, StandaloneStateProof, StandaloneTsaToken, StateProofEnvelope,
    SubStateProof, TimestampTokenEnvelope, TkdKeysResponse,
};
use rta_core::mtc_plants::CertRegistryLedger;
use rta_core::p2p_node::NetworkedP2pCluster;
use rta_core::pq_tkd::{
    aggregate_encrypted_tkd_shares, client_recover_and_verify_identity_key,
    derive_public_transport_keypair, derive_quorum_encrypted_tkd_shares, pq_tkd_encrypt,
    run_pq_tkd_dkg_with_ids, tkd_ibe_decrypt, TkdDerivedIdentityKeyV3, TkdIdentityScope,
    DEFAULT_PUBLIC_TIMELOCK_IDENTITY, DEFAULT_STRONG_BEACON_IDENTITY,
    TKD_PACKED_SK_22BIT_BYTES,
};
use rta_core::shamir::setup_pairwise_prf_network;
use rta_core::state_delta::{
    beacon_buf_state_key, beacon_round_state_key, global_state_key, timelock_utc_state_key,
    tsa_digest_state_key, verify_standalone_v8_state_proof, BeaconNamespaceEntry,
};
use rta_core::system_ops::SystemOp;
use rta_core::x509::DistinguishedName;
use rand::{RngExt, SeedableRng};
use rand_chacha::ChaCha20Rng;
use serde_bytes::{ByteArray, ByteBuf};
use serde_json::{json, Value};
use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;

fn build_headless_test_chain(seed: u64) -> (Box<Chain>, ChaCha20Rng) {
    let (chain, rng, _) = headless_chain_with_slots(seed, 1);
    (chain, rng)
}

fn headless_chain_with_shares(
    seed: u64,
) -> (
    Box<Chain>,
    ChaCha20Rng,
    BTreeMap<u32, rta_core::pq_tkd::ReplicaTkdShare>,
) {
    headless_chain_with_slots(seed, 8)
}

fn headless_chain_with_slots(
    seed: u64,
    pool_slots: usize,
) -> (
    Box<Chain>,
    ChaCha20Rng,
    BTreeMap<u32, rta_core::pq_tkd::ReplicaTkdShare>,
) {
    let mut rng = ChaCha20Rng::seed_from_u64(seed);
    let fast = FastConsensusPlane::bootstrap(2, 3, &mut rng);
    let (ica_tr, _) = run_distributed_keygen("rta-test-ica", 2, 3, &mut rng);
    let prf = setup_pairwise_prf_network(4, &mut rng);
    let (tkd_mpk, shares) =
        run_pq_tkd_dkg_with_ids(1, 2, &[1, 2, 3, 4], pool_slots, &prf, &mut rng).unwrap();
    let empty_cluster = Arc::new(NetworkedP2pCluster::new(
        BTreeMap::new(),
        BTreeMap::new(),
        [0u8; ml_dsa_65::SK_LEN],
    ));
    let mut chain = Box::new(Chain::new(
        CertRegistryLedger::new(),
        fast,
        empty_cluster,
        ica_tr,
        DistinguishedName {
            country: "US".into(),
            organization: "Rootance Test".into(),
            common_name: "Rootance Test ICA".into(),
        },
        [0x42; 20],
        Vec::new(),
        Vec::new(),
        tkd_mpk,
        VecDeque::new(),
    ));
    chain.clock = ChainClock::Manual;
    (chain, rng, shares)
}

fn register_pq_account(
    chain: &mut Chain,
    rng: &mut ChaCha20Rng,
    cred_id: &str,
    bond_urta: u64,
    liquid_urta: u64,
) -> (AccountId, [u8; ml_dsa_65::PK_LEN], ml_dsa_65::PrivateKey) {
    let mut xi = [0u8; 32];
    rng.fill(&mut xi);
    let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&xi);
    let pk_bytes = pk.into_bytes();
    let acct = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, &pk_bytes, 0);
    chain
        .apply_system_op(SystemOp::RegisterAccount {
            account: acct,
            add_bond_urta: bond_urta,
            add_liquid_urta: liquid_urta,
            credential: PasskeyCredential {
                webauthn_rp_id_sha256: None,
                cred_id: cred_id.into(),
                alg: CosePasskeyAlg::MlDsa65PostQuantum,
                public_key_bytes: ByteBuf::from(pk_bytes.to_vec()),
            },
            derivation_nonce: 0,
            pq_lock: true,
        })
        .unwrap();
    (acct, pk_bytes, sk)
}

fn build_standalone_state_proof(chain: &Chain, state_key: &[u8; 32]) -> StandaloneStateProof {
    let blk = chain.finalized_chain.last().expect("finalized block");
    let proof = chain.v8_state_proof(state_key).unwrap();
    StandaloneStateProof {
        state_key: ByteArray::new(*state_key),
        proof,
        finality: StandaloneFinalityAnchor::from_chain_block(blk, &chain.fast_consensus.pk),
    }
}

fn build_standalone_subproof(chain: &Chain, state_key: &[u8; 32]) -> SubStateProof {
    SubStateProof::Standalone {
        state_key: ByteArray::new(*state_key),
        proof: chain.v8_state_proof(state_key).unwrap(),
    }
}

fn build_standalone_tkd_directory_bundle(chain: &Chain) -> Value {
    let resp = TkdKeysResponse {
        legacy_master_key_id: chain.threshold_accounting.master.master_key_id,
        master_key_id: None,
        mpk: Some(chain.tkd_mpk.clone()),
        directory: chain.tkd_directory.clone(),
        primary_proof: StateProofEnvelope::Standalone(build_standalone_state_proof(
            chain,
            &global_state_key(),
        )),
        directory_proof: Some(build_standalone_subproof(
            chain,
            &rta_core::state_delta::tkd_directory_state_key(),
        )),
        budget_proof: None,
    };
    rta_core::wire_codec::to_json_value(&resp).unwrap()
}

fn build_standalone_tkd_master_bundle(
    chain: &Chain,
    key_id: &[u8; 32],
    include_dir: bool,
) -> Value {
    let mpk = chain.tkd_masters.get(key_id).map(|r| r.mpk.clone());
    let resp = TkdKeysResponse {
        legacy_master_key_id: chain.threshold_accounting.master.master_key_id,
        master_key_id: Some(ByteArray::new(*key_id)),
        mpk,
        directory: include_dir.then(|| chain.tkd_directory.clone()).flatten(),
        primary_proof: StateProofEnvelope::Standalone(build_standalone_state_proof(
            chain,
            &rta_core::state_delta::tkd_master_state_key(key_id),
        )),
        directory_proof: include_dir.then(|| {
            build_standalone_subproof(chain, &rta_core::state_delta::tkd_directory_state_key())
        }),
        budget_proof: Some(build_standalone_subproof(
            chain,
            &rta_core::state_delta::tkd_budget_state_key(key_id),
        )),
    };
    rta_core::wire_codec::to_json_value(&resp).unwrap()
}

fn setup_2_of_4_l2_committee(
    chain: &mut Chain,
    rng: &mut ChaCha20Rng,
) -> (
    BTreeMap<u32, [u8; 32]>,
    BTreeMap<u32, [u8; ml_dsa_65::PK_LEN]>,
) {
    let mpk_cbor = cbor2::to_canonical_vec(&chain.tkd_mpk).unwrap();
    let mut seeds = BTreeMap::new();
    let mut auth_pks = BTreeMap::new();
    let mut members = BTreeMap::new();
    let mut share_coms = BTreeMap::new();
    for i in 1..=4u32 {
        let mut seed = [0u8; 32];
        rng.fill(&mut seed);
        let (pk, _) = ml_dsa_65::KG::keygen_from_seed(&seed);
        let pk_bytes = pk.into_bytes();
        let acct = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, &pk_bytes, 0);
        chain
            .apply_system_op(SystemOp::RegisterAccount {
                account: acct,
                add_bond_urta: 5_000 * MICRO_RTA,
                add_liquid_urta: 0,
                credential: PasskeyCredential {
                    webauthn_rp_id_sha256: None,
                    cred_id: format!("l2-p4-{i}"),
                    alg: CosePasskeyAlg::MlDsa65PostQuantum,
                    public_key_bytes: ByteBuf::from(pk_bytes.to_vec()),
                },
                derivation_nonce: 0,
                pq_lock: true,
            })
            .unwrap();
        chain
            .move_genesis_l1_bond_to_l2_signer(acct, 5_000 * MICRO_RTA)
            .unwrap();
        let ek = rta_zk::kem_delivery::ml_kem_768_keygen_from_seed([i as u8; 32], [i as u8; 32]).0;
        chain.l2_signers.insert(
            acct,
            L2SignerRegistration {
                account: acct,
                auth_pk: ByteArray::new(pk_bytes),
                kem_ek: ByteBuf::from(ek.to_vec()),
                endpoint_hint: format!("127.0.0.1:{}", 34_000 + i),
                registered_height: chain.height,
                active: true,
                key_lock_until_height: 0,
            },
        );
        members.insert(i, acct);
        share_coms.insert(i, ByteArray::new([i as u8; 32]));
        seeds.insert(i, seed);
        auth_pks.insert(i, pk_bytes);
    }
    chain
        .bootstrap_committee_epoch(CommitteeEpochState {
            key_slot: ThresholdKeySlot::Tkd,
            epoch: 1,
            threshold: 3,
            public_key_bytes: ByteBuf::from(mpk_cbor),
            members,
            share_commitments: share_coms,
            pending_reshare: None,
            transport_keys: BTreeMap::new(),
            pair_versions: BTreeMap::new(),
            pairwise_seed_commitments: BTreeMap::new(),
            active_signing_disputes: BTreeMap::new(),
        })
        .unwrap();
    chain.clear_genesis_system_ops();
    (seeds, auth_pks)
}

fn handover_key(
    chain: &str,
    challenge: &[u8; 32],
    shares: &std::collections::BTreeMap<u32, rta_core::pq_tkd::ReplicaTkdShare>,
    rng: &mut ChaCha20Rng,
) -> rta_core::pq_tkd::PackedTkdIdentityKeyV3 {
    use rta_core::pq_tkd::*;
    use rta_testkit::replenish_tkd_perturbation_pool_dev;
    // Generate separate fixture material so no user slot is ever used for a test.
    let mut dedicated = shares.clone();
    let slot = replenish_tkd_perturbation_pool_dev(&mut dedicated, 1, rng).unwrap()[0];
    let scope = format!("chain:{chain}|tkd-handover:2");
    let identity = hex::encode(challenge);
    let (tpk, tsk) = derive_public_transport_keypair(chain, &scope, &identity);
    let (outputs, _) = derive_quorum_encrypted_tkd_shares(
        &dedicated,
        &[1, 2, 3],
        901,
        slot,
        &scope,
        &identity,
        None,
        &tpk,
        rng,
    )
    .unwrap();
    let agg = aggregate_encrypted_tkd_shares(&outputs, 3).unwrap();
    let key =
        client_recover_and_verify_identity_key(&shares[&1].mpk, &tsk, &scope, &identity, &agg)
            .unwrap();
    PackedTkdIdentityKeyV3::from_derived_key(&key).unwrap()
}


#[path = "bft_clock_and_beacon/beacon.rs"]
mod beacon;
#[path = "bft_clock_and_beacon/clock.rs"]
mod clock;
#[path = "bft_clock_and_beacon/dacme.rs"]
mod dacme;
#[path = "bft_clock_and_beacon/directory.rs"]
mod directory;
#[path = "bft_clock_and_beacon/ephemeral.rs"]
mod ephemeral;
#[path = "bft_clock_and_beacon/handover.rs"]
mod handover;
#[path = "bft_clock_and_beacon/orders.rs"]
mod orders;
#[path = "bft_clock_and_beacon/reshare.rs"]
mod reshare;
#[path = "bft_clock_and_beacon/timelock.rs"]
mod timelock;
