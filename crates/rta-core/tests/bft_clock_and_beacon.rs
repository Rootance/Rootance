//! Integration tests for `QTN-BFT-CLOCK-BEACON-V1`:
//! 1. Simplex BFT bounded monotonic wall-clock (`wall_slot_emission_slots`, `0`-emission burst blocks)
//!    & physical wall-clock unbonding cooldown (`unbond_unlock_unix_ms`).
//! 2. Stateless-seed `RANDAO` (`FastBeacon`, `INVALID_RANDAO_REVEAL`, `replay_simplex_block`).
//! 3. `PQ-vetKD` public transport keypair (`tpk_pub`), compact 22-bit `PackedVetKdIdentityKeyV3`,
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
    QuantumTrustChain, SystemPrimitivePayload, DEFAULT_STRONG_BEACON_WINDOW_SLOTS, EPOCH_BLOCKS,
    MICRO_QTN, UNBOND_COOLDOWN_MS,
};
use rta_core::clock::{ChainClock, MonotonicWallClock};
use rta_core::committee::{CommitteeEpochState, L2SignerRegistration, ThresholdKeySlot};
use rta_core::dkg::run_distributed_keygen;
use rta_core::fast_plane::FastConsensusPlane;
use rta_core::light_client::{
    compute_simplex_validator_set_digest, verify_randomness_beacon_proof_json,
    verify_timestamp_token_json, PortableSimplexBlock,
};
use rta_core::mtc_plants::CertRegistryLedger;
use rta_core::p2p_node::NetworkedP2pCluster;
use rta_core::pq_vetkd::{
    aggregate_encrypted_vetkd_shares, client_recover_and_verify_identity_key,
    derive_public_transport_keypair, derive_quorum_encrypted_vetkd_shares, pq_vetkd_encrypt,
    run_pq_vetkd_dkg_with_ids, vetkd_ibe_decrypt, VetKdDerivedIdentityKeyV3, VetKdIdentityScope,
    DEFAULT_PUBLIC_TIMELOCK_IDENTITY, DEFAULT_STRONG_BEACON_IDENTITY,
    VETKD_PACKED_SK_22BIT_BYTES,
};
use rta_core::shamir::setup_pairwise_prf_network;
use rta_core::state_delta::{
    beacon_buf_state_key, beacon_round_state_key, global_state_key, timelock_utc_state_key,
    tsa_digest_state_key, verify_standalone_v8_state_proof, BeaconNamespaceEntry, V8StateProof,
};
use rta_core::system_ops::SystemOp;
use rta_core::x509::DistinguishedName;
use rand::{RngExt, SeedableRng};
use rand_chacha::ChaCha20Rng;
use serde_bytes::{ByteArray, ByteBuf};
use serde_json::{json, Value};
use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;

fn build_headless_test_chain(seed: u64) -> (Box<QuantumTrustChain>, ChaCha20Rng) {
    let (chain, rng, _) = headless_chain_with_slots(seed, 1);
    (chain, rng)
}

fn headless_chain_with_shares(
    seed: u64,
) -> (
    Box<QuantumTrustChain>,
    ChaCha20Rng,
    BTreeMap<u32, rta_core::pq_vetkd::ReplicaVetKdShare>,
) {
    headless_chain_with_slots(seed, 8)
}

fn headless_chain_with_slots(
    seed: u64,
    pool_slots: usize,
) -> (
    Box<QuantumTrustChain>,
    ChaCha20Rng,
    BTreeMap<u32, rta_core::pq_vetkd::ReplicaVetKdShare>,
) {
    let mut rng = ChaCha20Rng::seed_from_u64(seed);
    let fast = FastConsensusPlane::bootstrap(2, 3, &mut rng);
    let (ica_tr, _) = run_distributed_keygen("qtn-test-ica", 2, 3, &mut rng);
    let prf = setup_pairwise_prf_network(4, &mut rng);
    let (vetkd_mpk, shares) =
        run_pq_vetkd_dkg_with_ids(1, 2, &[1, 2, 3, 4], pool_slots, &prf, &mut rng).unwrap();
    let empty_cluster = Arc::new(NetworkedP2pCluster::new(
        BTreeMap::new(),
        BTreeMap::new(),
        [0u8; ml_dsa_65::SK_LEN],
    ));
    let mut chain = Box::new(QuantumTrustChain::new(
        CertRegistryLedger::new(),
        fast,
        empty_cluster,
        ica_tr,
        DistinguishedName {
            country: "US".into(),
            organization: "QuantumTrust Test".into(),
            common_name: "QuantumTrust Test ICA".into(),
        },
        [0x42; 20],
        Vec::new(),
        Vec::new(),
        vetkd_mpk,
        VecDeque::new(),
    ));
    chain.clock = ChainClock::Manual;
    (chain, rng, shares)
}

fn register_pq_account(
    chain: &mut QuantumTrustChain,
    rng: &mut ChaCha20Rng,
    cred_id: &str,
    bond_uqtn: u64,
    liquid_uqtn: u64,
) -> (AccountId, [u8; ml_dsa_65::PK_LEN], ml_dsa_65::PrivateKey) {
    let mut xi = [0u8; 32];
    rng.fill(&mut xi);
    let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&xi);
    let pk_bytes = pk.into_bytes();
    let acct = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, &pk_bytes, 0);
    chain
        .apply_system_op(SystemOp::RegisterAccount {
            account: acct,
            add_bond_uqtn: bond_uqtn,
            add_liquid_uqtn: liquid_uqtn,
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

fn build_standalone_proof_bundle(chain: &QuantumTrustChain, state_key: &[u8; 32]) -> Value {
    let blk = chain.finalized_chain.last().expect("finalized block");
    let proof = chain.v8_state_proof(state_key).unwrap();
    let kind = match &proof {
        V8StateProof::Inclusion(_) => "inclusion",
        V8StateProof::Exclusion { .. } => "exclusion",
    };
    let proof_cbor = cbor2::to_canonical_vec(&proof).unwrap();
    let sig_cbor = cbor2::to_canonical_vec(&blk.fast_plane_finality_sig).unwrap();
    let pk_cbor = cbor2::to_canonical_vec(&chain.fast_consensus.pk).unwrap();
    json!({
        "proofFormat": "standalone-v8",
        "kind": kind,
        "stateKeyHex": hex::encode(state_key),
        "stateProofCborHex": hex::encode(proof_cbor),
        "block": {
            "chainId": blk.chain_id,
            "height": blk.height,
            "timestampUnixMs": blk.timestamp_unix_ms,
            "prevBlockHashHex": hex::encode(blk.prev_block_hash),
            "stateRootHex": hex::encode(blk.state_root),
            "blockMmbRootHex": hex::encode(blk.block_mmb_root),
            "ctMmbRootHex": hex::encode(blk.ct_mmb_root),
            "txMerkleRootHex": hex::encode(blk.tx_merkle_root),
            "pendingSyscallsRootHex": hex::encode(blk.pending_syscalls_root),
            "receiptsRootHex": hex::encode(blk.receipts_root),
            "systemOpsRootHex": hex::encode(blk.system_ops_root),
            "blockEntropyHex": hex::encode(blk.block_entropy),
            "accountingRootHex": hex::encode(blk.accounting_root()),
            "blockStateRootHex": hex::encode(blk.block_state_root),
            "totalSupplyUqtn": blk.total_supply_uqtn,
            "cumulativeBurnedUqtn": blk.cumulative_burned_uqtn,
            "totalGasSupply": blk.total_gas_supply,
            "gasMintRateUqtn": blk.gas_mint_rate_uqtn,
            "reserveRateUqtn": blk.reserve_rate_uqtn,
            "gasRefunded": blk.gas_refunded,
            "emissionSlots": blk.emission_slots,
        },
        "finalitySignatureCborHex": hex::encode(sig_cbor),
        "consensusPublicKeyCborHex": hex::encode(pk_cbor),
        "consensusPkDigestHex": hex::encode(chain.fast_consensus.pk.digest()),
    })
}

fn setup_2_of_4_l2_committee(
    chain: &mut QuantumTrustChain,
    rng: &mut ChaCha20Rng,
) -> (
    BTreeMap<u32, [u8; 32]>,
    BTreeMap<u32, [u8; ml_dsa_65::PK_LEN]>,
) {
    let mpk_cbor = cbor2::to_canonical_vec(&chain.vetkd_mpk).unwrap();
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
                add_bond_uqtn: 5_000 * MICRO_QTN,
                add_liquid_uqtn: 0,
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
        chain.accounts.get_mut(&acct).unwrap().is_l2_signer = true;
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
            key_slot: ThresholdKeySlot::VetKd,
            epoch: 1,
            threshold: 2,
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
    chain.pending_system_ops.clear();
    (seeds, auth_pks)
}

fn handover_key(
    chain: &str,
    challenge: &[u8; 32],
    shares: &std::collections::BTreeMap<u32, rta_core::pq_vetkd::ReplicaVetKdShare>,
    rng: &mut ChaCha20Rng,
) -> rta_core::pq_vetkd::PackedVetKdIdentityKeyV3 {
    use rta_core::pq_vetkd::*;
    // Generate separate fixture material so no user slot is ever used for a test.
    let mut dedicated = shares.clone();
    let slot = replenish_vetkd_perturbation_pool_dev(&mut dedicated, 1, rng).unwrap()[0];
    let scope = format!("chain:{chain}|vetkd-handover:2");
    let identity = hex::encode(challenge);
    let (tpk, tsk) = derive_public_transport_keypair(chain, &scope, &identity);
    let (outputs, _) = derive_quorum_encrypted_vetkd_shares(
        &dedicated,
        &[1, 2],
        901,
        slot,
        &scope,
        &identity,
        None,
        &tpk,
        rng,
    )
    .unwrap();
    let agg = aggregate_encrypted_vetkd_shares(&outputs, 2).unwrap();
    let key =
        client_recover_and_verify_identity_key(&shares[&1].mpk, &tsk, &scope, &identity, &agg)
            .unwrap();
    PackedVetKdIdentityKeyV3::from_derived_key(&key).unwrap()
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
