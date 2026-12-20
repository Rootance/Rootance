//! Integration tests for `QTN-BFT-CLOCK-BEACON-V1`:
//! 1. Simplex BFT bounded monotonic wall-clock (`wall_slot_emission_slots`, `0`-emission burst blocks)
//!    & physical wall-clock unbonding cooldown (`unbond_unlock_unix_ms`).
//! 2. Stateless-seed `RANDAO` (`FastBeacon`, `INVALID_RANDAO_REVEAL`, `replay_simplex_block`).
//! 3. `PQ-vetKD` public transport keypair (`tpk_pub`), compact 22-bit `PackedVetKdIdentityKeyV3`,
//!    subset-invariant `StrongBeacon` resolution, garbage-ciphertext slashing (`100 bps`),
//!    immediate `NS_BEACON_BUF` deletion + `V8StateProof` exclusion, `TimeLockUnixSec`, and PQ TSA.

use fips204::ml_dsa_65;
use fips204::traits::{KeyGen, SerDes};
use qtn_core::account_id::AccountId;
use qtn_core::block::verify_finalized_block_with_clock;
use qtn_core::chain_kernel::{
    compute_randao_commit, derive_account_id, derive_onchain_randomness, derive_randao_step,
    derive_strong_beacon_round_randomness, derive_validator_randao_master_seed,
    select_dacme_attestor_subset, sign_passkey_tx, CosePasskeyAlg, PasskeyCredential,
    QuantumTrustChain, SystemPrimitivePayload, DEFAULT_STRONG_BEACON_WINDOW_SLOTS, EPOCH_BLOCKS,
    MICRO_QTN, UNBOND_COOLDOWN_MS,
};
use qtn_core::clock::{ChainClock, MonotonicWallClock};
use qtn_core::committee::{CommitteeEpochState, L2SignerRegistration, ThresholdKeySlot};
use qtn_core::dkg::run_distributed_keygen;
use qtn_core::fast_plane::FastConsensusPlane;
use qtn_core::light_client::{
    compute_simplex_validator_set_digest, verify_randomness_beacon_proof_json,
    verify_timestamp_token_json, PortableSimplexBlock,
};
use qtn_core::mtc_plants::CertRegistryLedger;
use qtn_core::p2p_node::NetworkedP2pCluster;
use qtn_core::pq_vetkd::{
    aggregate_encrypted_vetkd_shares, client_recover_and_verify_identity_key,
    derive_public_transport_keypair, derive_quorum_encrypted_vetkd_shares, pq_vetkd_encrypt,
    run_pq_vetkd_dkg_with_ids, vetkd_ibe_decrypt, VetKdDerivedIdentityKeyV3, VetKdIdentityScope,
    DEFAULT_PUBLIC_TIMELOCK_IDENTITY, DEFAULT_STRONG_BEACON_IDENTITY,
    VETKD_PACKED_SK_22BIT_BYTES,
};
use qtn_core::shamir::setup_pairwise_prf_network;
use qtn_core::state_delta::{
    beacon_buf_state_key, beacon_round_state_key, global_state_key, timelock_utc_state_key,
    tsa_digest_state_key, verify_standalone_v8_state_proof, BeaconNamespaceEntry, V8StateProof,
};
use qtn_core::system_ops::SystemOp;
use qtn_core::x509::DistinguishedName;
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
    BTreeMap<u32, qtn_core::pq_vetkd::ReplicaVetKdShare>,
) {
    headless_chain_with_slots(seed, 8)
}

fn headless_chain_with_slots(
    seed: u64,
    pool_slots: usize,
) -> (
    Box<QuantumTrustChain>,
    ChaCha20Rng,
    BTreeMap<u32, qtn_core::pq_vetkd::ReplicaVetKdShare>,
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

#[test]
fn bft_wall_clock_same_slot_burst_emission_unbond_cooldown_and_randao_enforcement() {
    let (mut chain, mut rng) = build_headless_test_chain(0xBF7C_10C4);
    let genesis_ms = 1_750_000_000_000u64;
    chain.genesis_unix_ms = genesis_ms;
    chain.last_block_timestamp_ms = genesis_ms;

    let (val1, _, val1_sk) =
        register_pq_account(&mut chain, &mut rng, "val1", 500 * MICRO_QTN, 20 * MICRO_QTN);
    chain.pending_system_ops.clear();

    let val1_seed = derive_validator_randao_master_seed(&[0xA1; 32]);
    let (r0, _) = derive_randao_step(&val1_seed, &chain.chain_id, val1, 0);
    let c0 = compute_randao_commit(&chain.chain_id, val1, 0, &r0);
    chain.accounts.get_mut(&val1).unwrap().randao_commit = ByteArray::new(c0);

    let mint_rate = chain.next_block_gas_mint_rate_uqtn();
    let burn_tx = sign_passkey_tx(
        val1,
        "val1",
        1,
        SystemPrimitivePayload::BurnQtnForGas {
            recipient: val1,
            gas_amount: 40,
            max_burn_uqtn: 50 * mint_rate,
        },
        Some(&val1_sk),
        None,
    );

    let genesis_snap = chain.export_ledger_snapshot();

    // 1. Omitting RANDAO reveal or flipping 1 bit MUST fail with `INVALID_RANDAO_REVEAL`!
    let omit_err = chain
        .execute_simplex_block(val1, 1, genesis_ms + 2_000, 1, [0x11; 32], vec![], vec![])
        .unwrap_err();
    assert!(
        omit_err.contains("INVALID_RANDAO_REVEAL"),
        "expected INVALID_RANDAO_REVEAL on omitted reveal, got: {omit_err}"
    );
    let (mut bad_r0, c1_bad) = derive_randao_step(&val1_seed, &chain.chain_id, val1, 0);
    bad_r0[7] ^= 0x01;
    let flip_err = chain
        .execute_simplex_block_with_randao(
            val1,
            1,
            genesis_ms + 2_000,
            1,
            [0x11; 32],
            Some((bad_r0, c1_bad)),
            vec![],
            vec![],
        )
        .unwrap_err();
    assert!(
        flip_err.contains("INVALID_RANDAO_REVEAL"),
        "expected INVALID_RANDAO_REVEAL on bit flip, got: {flip_err}"
    );

    // 2. Five burst blocks inside slot 1 (`+2000, +2100, +2200, +2300, +2400 ms`):
    //    total emission across all 5 blocks equals ONE single 2-second slot!
    let mut burst_blocks = Vec::new();
    for i in 0..5u64 {
        let nonce = chain.accounts[&val1].randao_nonce;
        let (rk, ck_next) = derive_randao_step(&val1_seed, &chain.chain_id, val1, nonce);
        let txs = if i == 0 {
            vec![burn_tx.clone()]
        } else {
            vec![]
        };
        let blk = chain
            .execute_simplex_block_with_randao(
                val1,
                i + 1,
                genesis_ms + 2_000 + i * 100,
                i + 1,
                [0u8; 32],
                Some((rk, ck_next)),
                vec![],
                txs,
            )
            .unwrap();
        if i == 0 {
            assert_eq!(blk.emission_slots, 1);
            assert!(blk.pos_seal.base_emission_uqtn > 0);
        } else {
            assert_eq!(
                blk.emission_slots, 0,
                "same-slot burst block #{} must emit 0 slots",
                blk.height
            );
            assert_eq!(blk.pos_seal.base_emission_uqtn, 0);
        }
        assert_eq!(blk.block_entropy, chain.fast_beacon);
        burst_blocks.push(blk);
    }
    assert_eq!(burst_blocks.iter().map(|b| b.emission_slots).sum::<u64>(), 1);

    let post_burst_snap = chain.export_ledger_snapshot();
    chain.restore_ledger_snapshot(genesis_snap).unwrap();
    for blk in &burst_blocks {
        chain.replay_simplex_block(blk).unwrap();
        assert_eq!(chain.v8_state_root(), blk.state_root);
    }
    assert_eq!(
        chain.export_ledger_snapshot().last_block_header_hash,
        post_burst_snap.last_block_header_hash
    );

    let mut tampered = burst_blocks.last().unwrap().clone();
    tampered.pos_seal.randao_reveal[0] ^= 0x80;
    assert_ne!(tampered.recompute_state_root(), tampered.block_state_root);

    // 3. Physical wall-clock unbonding cooldown (`unbond_unlock_unix_ms`):
    let unbond_ts = genesis_ms + 4_000;
    let (rk5, ck6) = derive_randao_step(&val1_seed, &chain.chain_id, val1, 5);
    let unbond_tx = sign_passkey_tx(
        val1,
        "val1",
        2,
        SystemPrimitivePayload::InitiateUnbond {
            amount_uqtn: 100 * MICRO_QTN,
        },
        Some(&val1_sk),
        None,
    );
    chain
        .execute_simplex_block_with_randao(
            val1,
            6,
            unbond_ts,
            6,
            [0; 32],
            Some((rk5, ck6)),
            vec![],
            vec![unbond_tx],
        )
        .unwrap();
    assert_eq!(
        chain.accounts[&val1].unbond_unlock_unix_ms,
        unbond_ts + UNBOND_COOLDOWN_MS
    );

    let claim_unbonded = sign_passkey_tx(
        val1,
        "val1",
        3,
        SystemPrimitivePayload::ClaimUnbonded,
        Some(&val1_sk),
        None,
    );
    let (rk6, ck7) = derive_randao_step(&val1_seed, &chain.chain_id, val1, 6);
    let early_err = chain
        .execute_simplex_block_with_randao(
            val1,
            7,
            unbond_ts + UNBOND_COOLDOWN_MS - 1,
            7,
            [0; 32],
            Some((rk6, ck7)),
            vec![],
            vec![claim_unbonded.clone()],
        )
        .unwrap_err();
    assert!(
        early_err.contains("UNBOND_COOLDOWN_ACTIVE"),
        "got: {early_err}"
    );

    let liq_before = chain.accounts[&val1].liquid_uqtn;
    let blk_unlocked = chain
        .execute_simplex_block_with_randao(
            val1,
            7,
            unbond_ts + UNBOND_COOLDOWN_MS,
            7,
            [0; 32],
            Some((rk6, ck7)),
            vec![],
            vec![claim_unbonded],
        )
        .unwrap();
    assert_eq!(blk_unlocked.height, 7);
    assert_eq!(
        chain.accounts[&val1].liquid_uqtn,
        liq_before + 100 * MICRO_QTN
    );

    // 4. Unbiased Fisher-Yates dACME attestor subset selection determinism & uniqueness:
    let candidates: Vec<u32> = (1..=32).collect();
    let sub1 = select_dacme_attestor_subset(
        &candidates,
        13,
        &chain.chain_id,
        7,
        &chain.fast_beacon,
        &chain.latest_strong_beacon,
        b"example.com",
    );
    let sub2 = select_dacme_attestor_subset(
        &candidates,
        13,
        &chain.chain_id,
        7,
        &chain.fast_beacon,
        &chain.latest_strong_beacon,
        b"other.example.com",
    );
    assert_eq!(sub1.len(), 13);
    assert_ne!(sub1, sub2);
}

#[test]
fn pq_vetkd_public_tpk_subset_invariant_strong_beacon_slashing_timelock_and_tsa() {
    let mut rng = ChaCha20Rng::seed_from_u64(0x57B0_0021);
    let (_addr, shared_st) =
        qtn_core::acme_server::start_cached_test_qtn_acme_cluster("127.0.0.1:0", 19998, 0, false);
    let mut chain = Box::new(shared_st.lock().unwrap().detach_chain_for_test());
    chain.clock = ChainClock::Manual;
    chain.genesis_unix_ms = 1_750_000_000_000;
    chain.last_block_timestamp_ms = 1_750_000_000_000;
    chain.beacon_window_blocks = 3;
    chain.beacon_window_slots = 0;
    chain.active_beacon_round_start_height = chain.height;
    let trigger_height = chain.height + 3;
    chain.set_local_randao_seed_from_genesis(&[0x77; 32]);

    // Register 13 L2 signers in `chain.l2_signers` + bootstrap `CommitteeEpochState(VetKd)`.
    let mpk_cbor = cbor2::to_canonical_vec(&chain.vetkd_mpk).unwrap();
    let mut members = BTreeMap::new();
    let mut share_coms = BTreeMap::new();
    for i in 1..=13u32 {
        let (s_acct, s_pk, _) =
            register_pq_account(&mut chain, &mut rng, &format!("l2-{i}"), 5_000 * MICRO_QTN, 0);
        chain.accounts.get_mut(&s_acct).unwrap().is_l2_signer = true;
        let ek = qtn_zk::kem_delivery::ml_kem_768_keygen_from_seed([i as u8; 32], [i as u8; 32]).0;
        chain.l2_signers.insert(
            s_acct,
            L2SignerRegistration {
                account: s_acct,
                auth_pk: ByteArray::new(s_pk),
                kem_ek: ByteBuf::from(ek.to_vec()),
                endpoint_hint: format!("127.0.0.1:{}", 29000 + i),
                registered_height: 0,
                active: true,
                key_lock_until_height: 0,
            },
        );
        members.insert(i, s_acct);
        share_coms.insert(i, ByteArray::new([i as u8; 32]));
    }
    chain
        .bootstrap_committee_epoch(CommitteeEpochState {
            key_slot: ThresholdKeySlot::VetKd,
            epoch: 1,
            threshold: 9,
            public_key_bytes: mpk_cbor.into(),
            members,
            share_commitments: share_coms,
            pending_reshare: None,
            transport_keys: BTreeMap::new(),
            pair_versions: BTreeMap::new(),
            pairwise_seed_commitments: BTreeMap::new(),
            active_signing_disputes: BTreeMap::new(),
        })
        .unwrap();

    let (val1, _, _) =
        register_pq_account(&mut chain, &mut rng, "honest-v1", 400 * MICRO_QTN, 5 * MICRO_QTN);
    let (val2, _, _) =
        register_pq_account(&mut chain, &mut rng, "honest-v2", 400 * MICRO_QTN, 5 * MICRO_QTN);
    let (bad_val, _, _) =
        register_pq_account(&mut chain, &mut rng, "garbage-v3", 400 * MICRO_QTN, 5 * MICRO_QTN);
    let mut l1_roster = std::collections::BTreeSet::from([val1, val2, bad_val]);
    // Lightweight local roster only. K = floor((67 - 1) / 3) + 1 = 23.
    let mut extra_accounts = Vec::new();
    for extra in 4..=23u32 {
        let (v, _, _) = register_pq_account(
            &mut chain,
            &mut rng,
            &format!("honest-v{extra}"),
            400 * MICRO_QTN,
            5 * MICRO_QTN,
        );
        l1_roster.insert(v);
        extra_accounts.push(v);
    }
    for id in 24..=67 {
        l1_roster.insert(AccountId::from_u128((1u128 << 64) + id));
    }
    chain.beacon_l1_validators = l1_roster;
    assert_eq!(chain.max_beacon_seed_contributors(), 23);
    chain.pending_system_ops.clear();

    let r1_scope =
        VetKdIdentityScope::BeaconRound { round: 1 }.canonical_scope_for_chain(&chain.chain_id);

    // 1. Prove subset-invariance of FO-IBE decrypted seeds across distinct t-of-n subsets `[1, 2]` vs `[2, 3]`!
    let (tpk_pub, tsk_pub) = derive_public_transport_keypair(
        &chain.chain_id,
        &r1_scope,
        DEFAULT_STRONG_BEACON_IDENTITY,
    );
    {
        let prf3 = setup_pairwise_prf_network(3, &mut rng);
        let (mpk3, reps3) =
            run_pq_vetkd_dkg_with_ids(1, 2, &[1, 2, 3], 4, &prf3, &mut rng).unwrap();
        let sub_ct = pq_vetkd_encrypt(
            &mpk3,
            &r1_scope,
            DEFAULT_STRONG_BEACON_IDENTITY,
            &[0xA5; 32],
            &mut rng,
        );
        let (sh12, _) = derive_quorum_encrypted_vetkd_shares(
            &reps3,
            &[1, 2],
            101,
            1,
            &r1_scope,
            DEFAULT_STRONG_BEACON_IDENTITY,
            None,
            &tpk_pub,
            &mut rng,
        )
        .unwrap();
        let (sh23, _) = derive_quorum_encrypted_vetkd_shares(
            &reps3,
            &[2, 3],
            102,
            2,
            &r1_scope,
            DEFAULT_STRONG_BEACON_IDENTITY,
            None,
            &tpk_pub,
            &mut rng,
        )
        .unwrap();
        let agg12 = aggregate_encrypted_vetkd_shares(&sh12, 2).unwrap();
        let agg23 = aggregate_encrypted_vetkd_shares(&sh23, 2).unwrap();
        let sk12 = client_recover_and_verify_identity_key(
            &mpk3,
            &tsk_pub,
            &r1_scope,
            DEFAULT_STRONG_BEACON_IDENTITY,
            &agg12,
        )
        .unwrap();
        let sk23 = client_recover_and_verify_identity_key(
            &mpk3,
            &tsk_pub,
            &r1_scope,
            DEFAULT_STRONG_BEACON_IDENTITY,
            &agg23,
        )
        .unwrap();
        assert_ne!(sk12.canonical_sk_digest(), sk23.canonical_sk_digest());
        assert_eq!(
            vetkd_ibe_decrypt(&mpk3, &sk12, &sub_ct).unwrap(),
            vetkd_ibe_decrypt(&mpk3, &sk23, &sub_ct).unwrap()
        );

        // Verify 22-bit compact packing (`29,568 B` payload) roundtrips losslessly!
        let compact = sk12.to_compact_cbor_bytes().unwrap();
        assert!(compact.len() >= VETKD_PACKED_SK_22BIT_BYTES && compact.len() < 30_000);
        let unpacked = VetKdDerivedIdentityKeyV3::from_cbor_bytes(&mpk3, &compact).unwrap();
        assert_eq!(
            unpacked.canonical_sk_digest().unwrap(),
            sk12.canonical_sk_digest().unwrap()
        );
    }

    // 2. Submit 22 honest validator encrypted seeds and one malformed ciphertext.
    for (i, account) in extra_accounts.into_iter().enumerate() {
        let ciphertext = pq_vetkd_encrypt(
            &chain.vetkd_mpk,
            &r1_scope,
            DEFAULT_STRONG_BEACON_IDENTITY,
            &[i as u8 + 64; 32],
            &mut rng,
        );
        chain
            .apply_system_op(SystemOp::SubmitBeaconSeed {
                round: 1,
                account,
                ciphertext,
            })
            .unwrap();
    }
    let ct1 = pq_vetkd_encrypt(
        &chain.vetkd_mpk,
        &r1_scope,
        DEFAULT_STRONG_BEACON_IDENTITY,
        &[0x11; 32],
        &mut rng,
    );
    let ct2 = pq_vetkd_encrypt(
        &chain.vetkd_mpk,
        &r1_scope,
        DEFAULT_STRONG_BEACON_IDENTITY,
        &[0x22; 32],
        &mut rng,
    );
    let mut bad_ct = pq_vetkd_encrypt(
        &chain.vetkd_mpk,
        &r1_scope,
        DEFAULT_STRONG_BEACON_IDENTITY,
        &[0x33; 32],
        &mut rng,
    );
    bad_ct.encrypted_payload[0] ^= 0xFF;

    for (acct, ct) in [(val1, ct1), (val2, ct2), (bad_val, bad_ct)] {
        chain
            .apply_system_op(SystemOp::SubmitBeaconSeed {
                round: 1,
                account: acct,
                ciphertext: ct,
            })
            .unwrap();
    }

    while chain.height < trigger_height {
        chain
            .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![])
            .unwrap();
    }
    assert_eq!(chain.height, trigger_height);
    assert_eq!(chain.beacon_buffer.len(), 23);
    assert_eq!(chain.pending_syscalls.len(), 1);

    let bad_bond_before = chain.accounts[&bad_val].locked_bond_uqtn;
    let frozen = chain.export_ledger_snapshot();
    let started = std::time::Instant::now();
    let blk4 = chain
        .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![])
        .unwrap();
    eprintln!(
        "23-seed settlement including local L2 extraction: {:?}",
        started.elapsed()
    );
    let after = chain.export_ledger_snapshot();
    let pk = chain.fast_consensus.pk.clone();
    chain.restore_ledger_snapshot(frozen).unwrap();
    let started = std::time::Instant::now();
    chain.replay_block(&blk4, &pk).unwrap();
    let elapsed = started.elapsed();
    eprintln!("23-seed settlement replay with recorded receipt: {elapsed:?}");
    assert!(!elapsed.is_zero());
    assert_eq!(chain.v8_state_root(), blk4.state_root);
    assert_eq!(chain.latest_strong_beacon, *after.latest_strong_beacon);
    assert_eq!(chain.latest_strong_beacon_round, 1);
    assert_ne!(chain.latest_strong_beacon, [0u8; 32]);
    assert!(chain.beacon_buffer.is_empty());
    assert_eq!(
        chain.accounts[&bad_val].locked_bond_uqtn,
        bad_bond_before - bad_bond_before / 100,
        "garbage ciphertext contributor must be slashed 1% (100 bps)"
    );
    assert_eq!(chain.accounts[&val1].locked_bond_uqtn, 400 * MICRO_QTN);
    assert_eq!(chain.accounts[&val2].locked_bond_uqtn, 400 * MICRO_QTN);

    let deleted_buf_key = beacon_buf_state_key(1, &val1);
    let excl = chain.v8_state_proof(&deleted_buf_key).unwrap();
    assert!(verify_standalone_v8_state_proof(&excl, &deleted_buf_key, &blk4.state_root)
        .unwrap()
        .is_none());

    // 3. Test `TimeLockUnixSec` archival + `AnchorTimestampDigest` + offline light-client verifiers!
    let unlock_secs = chain.last_block_timestamp_ms / 1_000;
    let tl_scope = VetKdIdentityScope::TimeLockUnixSec {
        unlock_unix_secs: unlock_secs,
    }
    .canonical_scope_for_chain(&chain.chain_id);
    let tl_ct = pq_vetkd_encrypt(
        &chain.vetkd_mpk,
        &tl_scope,
        DEFAULT_PUBLIC_TIMELOCK_IDENTITY,
        b"sealed-until-utc",
        &mut rng,
    );
    let (tl_tpk, tl_tsk) =
        derive_public_transport_keypair(&chain.chain_id, &tl_scope, DEFAULT_PUBLIC_TIMELOCK_IDENTITY);
    let tl_agg = chain
        .p2p_cluster
        .derive_vetkd_with_live_quorum_optional_ct(
            9001,
            &tl_scope,
            DEFAULT_PUBLIC_TIMELOCK_IDENTITY,
            9,
            None,
            &tl_tpk,
        )
        .unwrap();
    let tl_sk = client_recover_and_verify_identity_key(
        &chain.vetkd_mpk,
        &tl_tsk,
        &tl_scope,
        DEFAULT_PUBLIC_TIMELOCK_IDENTITY,
        &tl_agg,
    )
    .unwrap();
    let tl_compact = tl_sk.to_compact_cbor_bytes().unwrap();

    let next_h = chain.height + 1;
    assert!(chain
        .apply_system_op(SystemOp::ArchivePublicTimelockKey {
            unlock_unix_secs: unlock_secs + 100,
            height: next_h,
            timestamp_unix_ms: unlock_secs * 1_000,
            packed_sk_cbor: tl_compact.clone().into(),
            master_key_id: None,
        })
        .unwrap_err()
        .contains("TIMELOCK_LOCKED"));

    chain
        .apply_system_op(SystemOp::ArchivePublicTimelockKey {
            unlock_unix_secs: unlock_secs,
            height: next_h,
            timestamp_unix_ms: chain.last_block_timestamp_ms + 1_000,
            packed_sk_cbor: tl_compact.into(),
            master_key_id: None,
        })
        .unwrap();
    let doc_digest = [0xD0; 32];
    chain
        .apply_system_op(SystemOp::AnchorTimestampDigest {
            digest: ByteArray::new(doc_digest),
            height: next_h,
            timestamp_unix_ms: chain.last_block_timestamp_ms + 1_000,
            owner: val1,
        })
        .unwrap();
    let blk5 = chain
        .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![])
        .unwrap();
    assert_eq!(blk5.height, next_h);

    let Some(BeaconNamespaceEntry::PublicTimelockKey { timelock_key }) =
        chain.beacon_entries.get(&timelock_utc_state_key(unlock_secs))
    else {
        panic!("missing archived PublicTimelockKeyRecord");
    };
    let timelock_key = timelock_key.clone();
    let loaded_tl_sk =
        VetKdDerivedIdentityKeyV3::from_cbor_bytes(&chain.vetkd_mpk, &timelock_key.packed_sk_cbor)
            .unwrap();
    assert_eq!(
        vetkd_ibe_decrypt(&chain.vetkd_mpk, &loaded_tl_sk, &tl_ct).unwrap(),
        b"sealed-until-utc"
    );

    let pk_pin = chain.fast_consensus.pk.digest();
    let mut latest_bundle = build_standalone_proof_bundle(&chain, &global_state_key());
    latest_bundle["beaconKind"] = json!("latest");
    latest_bundle["chainId"] = json!(chain.chain_id);
    latest_bundle["height"] = json!(chain.height);
    latest_bundle["timestampUnixMs"] = json!(chain.last_block_timestamp_ms);
    latest_bundle["fastBeaconHex"] = json!(hex::encode(chain.fast_beacon));
    latest_bundle["latestStrongBeaconHex"] = json!(hex::encode(chain.latest_strong_beacon));
    latest_bundle["strongBeaconRound"] = json!(chain.latest_strong_beacon_round);
    let v_latest = verify_randomness_beacon_proof_json(
        &latest_bundle,
        Some(&pk_pin),
        Some(("raffle-v1", b"ctx")),
    )
    .unwrap();
    assert!(v_latest.consensus_pk_pinned);
    assert_eq!(
        v_latest.derived_randomness.unwrap(),
        derive_onchain_randomness(
            &chain.chain_id,
            chain.height,
            &chain.fast_beacon,
            &chain.latest_strong_beacon,
            "raffle-v1",
            b"ctx",
        )
    );

    let round_key = beacon_round_state_key(1);
    let Some(BeaconNamespaceEntry::StrongBeacon { strong_beacon: sb1 }) =
        chain.beacon_entries.get(&round_key)
    else {
        unreachable!()
    };
    let sb1 = sb1.clone();
    assert_eq!(sb1.contributor_count, 22);
    assert_eq!(sb1.slashed_contributors, vec![bad_val]);
    let mut round_bundle = build_standalone_proof_bundle(&chain, &round_key);
    round_bundle["beaconKind"] = json!("round");
    round_bundle["strongBeaconRound"] = json!(1);
    round_bundle["resolvedHeight"] = json!(sb1.resolved_height);
    round_bundle["resolvedTimestampUnixMs"] = json!(sb1.resolved_timestamp_unix_ms);
    round_bundle["strongBeaconHex"] = json!(hex::encode(*sb1.beacon_output));
    let v_round = verify_randomness_beacon_proof_json(&round_bundle, Some(&pk_pin), None).unwrap();
    assert_eq!(v_round.latest_strong_beacon, chain.latest_strong_beacon);

    let tsa_key = tsa_digest_state_key(&doc_digest);
    let Some(BeaconNamespaceEntry::TimestampAnchor { timestamp_anchor }) =
        chain.beacon_entries.get(&tsa_key)
    else {
        panic!("missing TimestampAnchorRecord");
    };
    let mut tsa_bundle = build_standalone_proof_bundle(&chain, &tsa_key);
    tsa_bundle["digestHex"] = json!(hex::encode(doc_digest));
    tsa_bundle["submitter"] = json!(val1.to_string());
    tsa_bundle["anchoredHeight"] = json!(timestamp_anchor.anchored_height);
    tsa_bundle["anchoredTimestampUnixMs"] = json!(timestamp_anchor.timestamp_unix_ms);
    tsa_bundle["fastBeaconHex"] = json!(hex::encode(*timestamp_anchor.fast_beacon));
    tsa_bundle["latestStrongBeaconHex"] =
        json!(hex::encode(*timestamp_anchor.latest_strong_beacon));
    let v_tsa =
        verify_timestamp_token_json(&tsa_bundle, Some(&doc_digest), Some(&pk_pin)).unwrap();
    assert_eq!(v_tsa.anchored_height, blk5.height);
    assert_eq!(v_tsa.anchored_timestamp_unix_ms, blk5.timestamp_unix_ms);

    // Write-once archive guard (`R2-TB-05`, `B18`): re-archiving the same UTC second MUST fail.
    assert!(chain
        .apply_system_op(SystemOp::ArchivePublicTimelockKey {
            unlock_unix_secs: unlock_secs,
            height: blk5.height + 1,
            timestamp_unix_ms: blk5.timestamp_unix_ms + 2_000,
            packed_sk_cbor: timelock_key.packed_sk_cbor.clone(),
            master_key_id: None,
        })
        .unwrap_err()
        .contains("TIMELOCK_ALREADY_ARCHIVED"));

    // Historical `"height"` proof MUST NOT accept an unverified strong beacon claim (`B02`).
    let blk1 = &chain.finalized_chain[0];
    let mut hist_bundle = json!({
        "beaconKind": "height",
        "proofFormat": "standalone-v8",
        "chainId": blk1.chain_id,
        "height": blk1.height,
        "timestampUnixMs": blk1.timestamp_unix_ms,
        "fastBeaconHex": hex::encode(blk1.block_entropy),
        "latestStrongBeaconHex": hex::encode([0xAAu8; 32]),
        "strongBeaconRound": 99,
        "block": {
            "chainId": blk1.chain_id,
            "height": blk1.height,
            "timestampUnixMs": blk1.timestamp_unix_ms,
            "prevBlockHashHex": hex::encode(blk1.prev_block_hash),
            "stateRootHex": hex::encode(blk1.state_root),
            "blockMmbRootHex": hex::encode(blk1.block_mmb_root),
            "ctMmbRootHex": hex::encode(blk1.ct_mmb_root),
            "txMerkleRootHex": hex::encode(blk1.tx_merkle_root),
            "pendingSyscallsRootHex": hex::encode(blk1.pending_syscalls_root),
            "receiptsRootHex": hex::encode(blk1.receipts_root),
            "systemOpsRootHex": hex::encode(blk1.system_ops_root),
            "blockEntropyHex": hex::encode(blk1.block_entropy),
            "accountingRootHex": hex::encode(blk1.accounting_root()),
            "blockStateRootHex": hex::encode(blk1.block_state_root),
            "totalSupplyUqtn": blk1.total_supply_uqtn,
            "cumulativeBurnedUqtn": blk1.cumulative_burned_uqtn,
            "totalGasSupply": blk1.total_gas_supply,
            "gasMintRateUqtn": blk1.gas_mint_rate_uqtn,
            "reserveRateUqtn": blk1.reserve_rate_uqtn,
            "gasRefunded": blk1.gas_refunded,
            "emissionSlots": blk1.emission_slots,
        },
        "finalitySignatureCborHex": hex::encode(cbor2::to_canonical_vec(&blk1.fast_plane_finality_sig).unwrap()),
        "consensusPublicKeyCborHex": hex::encode(cbor2::to_canonical_vec(&chain.fast_consensus.pk).unwrap()),
        "consensusPkDigestHex": hex::encode(pk_pin),
    });
    assert!(
        verify_randomness_beacon_proof_json(&hist_bundle, Some(&pk_pin), None)
            .unwrap_err()
            .contains("BEACON_PROOF_MISSING_STRONG_BEACON_PROOF")
    );
    hist_bundle.as_object_mut().unwrap().remove("latestStrongBeaconHex");
    hist_bundle.as_object_mut().unwrap().remove("strongBeaconRound");
    let v_hist = verify_randomness_beacon_proof_json(&hist_bundle, Some(&pk_pin), None).unwrap();
    assert!(!v_hist.strong_beacon_verified);
    assert_eq!(v_hist.fast_beacon, blk1.block_entropy);

    // `"round"` proof derives immutable randomness independent of proof height (`B03`).
    let v_round_derived = verify_randomness_beacon_proof_json(
        &round_bundle,
        Some(&pk_pin),
        Some(("lottery-v1", b"draw-1")),
    )
    .unwrap();
    assert!(!v_round_derived.weak);
    assert_eq!(v_round_derived.min_contributors, Some(23));
    assert_eq!(v_round_derived.contributor_count, Some(22));
    assert_eq!(
        v_round_derived.derived_randomness.unwrap(),
        derive_strong_beacon_round_randomness(
            &chain.chain_id,
            1,
            sb1.resolved_height,
            &*sb1.beacon_output,
            "lottery-v1",
            b"draw-1",
        )
    );
}

#[test]
fn r2_tb_strong_beacon_sybil_frozen_window_weak_round_and_unbond_lock() {
    let mut rng = ChaCha20Rng::seed_from_u64(0x57B0_0099);
    let (_addr, shared_st) =
        qtn_core::acme_server::start_cached_test_qtn_acme_cluster("127.0.0.1:0", 21050, 0, false);
    let mut chain = Box::new(shared_st.lock().unwrap().detach_chain_for_test());
    chain.clock = ChainClock::Manual;
    chain.genesis_unix_ms = 1_750_000_000_000;
    chain.last_block_timestamp_ms = 1_750_000_000_000;
    chain.beacon_window_blocks = 3;
    chain.beacon_window_slots = 0; // block-cadence test first
    chain.active_beacon_round_start_height = chain.height;
    let trigger_height = chain.height + 3;
    chain.set_local_randao_seed_from_genesis(&[0x55; 32]);

    // Bootstrap VetKd committee epoch (9-of-13).
    let mpk_cbor = cbor2::to_canonical_vec(&chain.vetkd_mpk).unwrap();
    let mut members = BTreeMap::new();
    let mut share_coms = BTreeMap::new();
    for i in 1..=13u32 {
        let (s_acct, s_pk, _) =
            register_pq_account(&mut chain, &mut rng, &format!("l2w-{i}"), 5_000 * MICRO_QTN, 0);
        chain.accounts.get_mut(&s_acct).unwrap().is_l2_signer = true;
        let ek = qtn_zk::kem_delivery::ml_kem_768_keygen_from_seed([i as u8; 32], [i as u8; 32]).0;
        chain.l2_signers.insert(
            s_acct,
            L2SignerRegistration {
                account: s_acct,
                auth_pk: ByteArray::new(s_pk),
                kem_ek: ByteBuf::from(ek.to_vec()),
                endpoint_hint: format!("127.0.0.1:{}", 29100 + i),
                registered_height: 0,
                active: true,
                key_lock_until_height: 0,
            },
        );
        members.insert(i, s_acct);
        share_coms.insert(i, ByteArray::new([i as u8; 32]));
    }
    chain
        .bootstrap_committee_epoch(CommitteeEpochState {
            key_slot: ThresholdKeySlot::VetKd,
            epoch: 1,
            threshold: 9,
            public_key_bytes: mpk_cbor.into(),
            members,
            share_commitments: share_coms,
            pending_reshare: None,
            transport_keys: BTreeMap::new(),
            pair_versions: BTreeMap::new(),
            pairwise_seed_commitments: BTreeMap::new(),
            active_signing_disputes: BTreeMap::new(),
        })
        .unwrap();

    // Certified 4-validator L1 roster (`n = 4 -> f = 1 -> K = min_contributors = 2`).
    let mut l1_roster = std::collections::BTreeSet::new();
    let mut l1_accounts = Vec::new();
    for i in 0..4u32 {
        let (acct, _, sk) =
            register_pq_account(&mut chain, &mut rng, &format!("l1-{i}"), 500 * MICRO_QTN, 50 * MICRO_QTN);
        l1_roster.insert(acct);
        l1_accounts.push((acct, sk));
    }
    // Non-L1 1-µQTN Sybil account (`R2-TB-02`, `B05`).
    let (sybil, _, sybil_sk) = register_pq_account(&mut chain, &mut rng, "sybil", 1, 50 * MICRO_QTN);
    chain.beacon_l1_validators = l1_roster;
    chain.pending_system_ops.clear();

    let r1_scope =
        VetKdIdentityScope::BeaconRound { round: 1 }.canonical_scope_for_chain(&chain.chain_id);
    let sybil_ct = pq_vetkd_encrypt(
        &chain.vetkd_mpk,
        &r1_scope,
        DEFAULT_STRONG_BEACON_IDENTITY,
        &[0x99; 32],
        &mut rng,
    );
    let sybil_err = chain
        .apply_system_op(SystemOp::SubmitBeaconSeed {
            round: 1,
            account: sybil,
            ciphertext: sybil_ct.clone(),
        })
        .unwrap_err();
    assert!(
        sybil_err.contains("NOT_CERTIFIED_L1_BEACON_VALIDATOR"),
        "expected non-L1 Sybil rejection, got: {sybil_err}"
    );
    let _ = sybil_sk;

    // Only 1 L1 validator commits before round 1 closes (`1 < min_contributors = 2`) ->
    // 1) ClaimUnbonded MUST be blocked while seed sits in `NS_BEACON_BUF` (`B05`),
    // 2) Frozen collection window at height 3 rejects late seeds (`R2-TB-01`, `V07`),
    // 3) Settlement marks `weak = true`, preserves `latest_strong_beacon == [0; 32]`, and
    //    `verify_randomness_beacon_proof_json` refuses `--domain` derivation on `weak = true` (`R2-TB-03`)!
    let (v0, ref v0_sk) = l1_accounts[0];
    let (v1, _) = l1_accounts[1];
    let ct0 = pq_vetkd_encrypt(
        &chain.vetkd_mpk,
        &r1_scope,
        DEFAULT_STRONG_BEACON_IDENTITY,
        &[0x12; 32],
        &mut rng,
    );
    let ct1 = pq_vetkd_encrypt(
        &chain.vetkd_mpk,
        &r1_scope,
        DEFAULT_STRONG_BEACON_IDENTITY,
        &[0x34; 32],
        &mut rng,
    );
    let mint_rate = chain.next_block_gas_mint_rate_uqtn();
    let gas_tx = sign_passkey_tx(
        v0,
        "l1-0",
        1,
        SystemPrimitivePayload::BurnQtnForGas {
            recipient: v0,
            gas_amount: 10,
            max_burn_uqtn: 20 * mint_rate,
        },
        Some(v0_sk),
        None,
    );
    let unbond_tx = sign_passkey_tx(
        v0,
        "l1-0",
        2,
        SystemPrimitivePayload::InitiateUnbond {
            amount_uqtn: 100 * MICRO_QTN,
        },
        Some(v0_sk),
        None,
    );
    chain
        .apply_system_op(SystemOp::SubmitBeaconSeed {
            round: 1,
            account: v0,
            ciphertext: ct0,
        })
        .unwrap();
    chain
        .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![gas_tx, unbond_tx])
        .unwrap();
    // Force unlock timestamp into the past to verify the `NS_BEACON_BUF` unbond guard triggers independently!
    chain.accounts.get_mut(&v0).unwrap().unbond_unlock_unix_ms = 1;
    chain.accounts.get_mut(&v0).unwrap().unbond_unlock_height = 0;
    let claim_tx = sign_passkey_tx(
        v0,
        "l1-0",
        3,
        SystemPrimitivePayload::ClaimUnbonded,
        Some(v0_sk),
        None,
    );
    let unbond_lock_err = chain
        .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![claim_tx])
        .unwrap_err();
    assert!(
        unbond_lock_err.contains("BEACON_SEED_UNSETTLED_BOND_LOCKED"),
        "expected BEACON_SEED_UNSETTLED_BOND_LOCKED while unsettled seed exists, got: {unbond_lock_err}"
    );

    // Advance to `trigger_height` so round 1 freezes and enqueues its threshold derivation.
    while chain.height < trigger_height {
        chain
            .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![])
            .unwrap();
    }
    assert_eq!(chain.pending_syscalls.len(), 1);
    assert!(
        chain
            .apply_system_op(SystemOp::SubmitBeaconSeed {
                round: 1,
                account: v1,
                ciphertext: ct1,
            })
            .unwrap_err()
            .contains("BEACON_ROUND_COLLECTION_FROZEN"),
        "post-freeze seed must be rejected"
    );

    // Settle round 1 at height 4: only 1 committer < min_contributors=2 => `weak = true`!
    chain
        .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![])
        .unwrap();
    assert_eq!(chain.latest_strong_beacon_round, 1);
    assert_eq!(
        chain.latest_strong_beacon, [0u8; 32],
        "weak round must NOT advance latest_strong_beacon"
    );
    let r1_key = beacon_round_state_key(1);
    let Some(BeaconNamespaceEntry::StrongBeacon { strong_beacon: sb1 }) =
        chain.beacon_entries.get(&r1_key)
    else {
        panic!("missing round 1 record");
    };
    assert!(sb1.weak, "round 1 with 1/2 contributors must be marked weak");
    assert_eq!(sb1.min_contributors, 2);

    let pk_pin = chain.fast_consensus.pk.digest();
    let mut weak_bundle = build_standalone_proof_bundle(&chain, &r1_key);
    weak_bundle["beaconKind"] = json!("round");
    weak_bundle["strongBeaconRound"] = json!(1);
    weak_bundle["resolvedHeight"] = json!(sb1.resolved_height);
    weak_bundle["resolvedTimestampUnixMs"] = json!(sb1.resolved_timestamp_unix_ms);
    weak_bundle["strongBeaconHex"] = json!(hex::encode(*sb1.beacon_output));
    let weak_derive_err = verify_randomness_beacon_proof_json(
        &weak_bundle,
        Some(&pk_pin),
        Some(("raffle", b"1")),
    )
    .unwrap_err();
    assert!(
        weak_derive_err.contains("BEACON_ROUND_WEAK"),
        "expected BEACON_ROUND_WEAK, got: {weak_derive_err}"
    );
    let v_weak = verify_randomness_beacon_proof_json(&weak_bundle, Some(&pk_pin), None).unwrap();
    assert!(v_weak.weak);

    // Wall-slot cadence & downtime recovery check (`R2-TB-08`): switch to `DEFAULT_STRONG_BEACON_WINDOW_SLOTS` (30),
    // simulate a 30-slot downtime gap (60 s), and confirm the very next block triggers round 2 cleanly!
    chain.beacon_window_slots = DEFAULT_STRONG_BEACON_WINDOW_SLOTS;
    chain.last_block_timestamp_ms += DEFAULT_STRONG_BEACON_WINDOW_SLOTS * 2_000;
    chain
        .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![])
        .unwrap();
    assert!(
        chain.latest_strong_beacon_round >= 2 || !chain.pending_syscalls.is_empty(),
        "wall-slot StrongBeacon cadence must trigger round 2 immediately after 30-slot gap"
    );
}

#[test]
fn r2_tb_clock_jump_recovery_wall_block_verify_cross_day_burn_and_portable_simplex_proofs() {
    // 1. `MonotonicWallClock` forward-jump recovery (`R2-TB-07`, `B22`).
    let mut clk = MonotonicWallClock::new(1_750_000_000_000, 0);
    // Anomalous +20 s forward UTC jump detected:
    let (spiked, jumped1) = clk.sample(1_750_000_020_000, 1_000);
    assert!(jumped1 && spiked == 1_750_000_020_000);
    // NTP corrects host clock back down to true time (`+2_000 ms` steady): MUST NOT stay pinned at `+20_000 ms`!
    let (recovered, jumped2) = clk.sample(1_750_000_002_000, 2_000);
    assert!(jumped2 && recovered == 1_750_000_002_000);
    assert_eq!(clk.jump_events(), 2);

    // 2. Wall-clock `verify_finalized_block_with_clock` + cross-day burn recycling (`B01`, `B13`, `B14`, `R2-TB-10`).
    let (mut chain, mut rng) = build_headless_test_chain(0xB13B_1401);
    let genesis_ms = 1_750_000_000_000u64;
    chain.genesis_unix_ms = genesis_ms;
    chain.last_block_timestamp_ms = genesis_ms;
    let (alice, _, alice_sk) =
        register_pq_account(&mut chain, &mut rng, "alice", 500 * MICRO_QTN, 200 * MICRO_QTN);
    chain.pending_system_ops.clear();
    let mint_rate = chain.next_block_gas_mint_rate_uqtn();
    let burn_tx = sign_passkey_tx(
        alice,
        "alice",
        1,
        SystemPrimitivePayload::BurnQtnForGas {
            recipient: alice,
            gas_amount: 50,
            max_burn_uqtn: 60 * mint_rate,
        },
        Some(&alice_sk),
        None,
    );
    let anchor_digest = [0xAB; 32];
    let tsa_tx = sign_passkey_tx(
        alice,
        "alice",
        2,
        SystemPrimitivePayload::AnchorTimestampDigest {
            digest: ByteArray::new(anchor_digest),
        },
        Some(&alice_sk),
        None,
    );
    let blk1 = chain
        .execute_simplex_block(
            alice,
            1,
            genesis_ms + 2_000,
            1,
            [0; 32],
            vec![],
            vec![burn_tx, tsa_tx.clone()],
        )
        .unwrap();
    // Verify `AnchorTimestampDigest` tx anchored at exact block timestamp & charged 1 Gas (`R2-TB-06`, `B11`).
    let Some(BeaconNamespaceEntry::TimestampAnchor { timestamp_anchor }) =
        chain.beacon_entries.get(&tsa_digest_state_key(&anchor_digest))
    else {
        panic!("AnchorTimestampDigest tx did not write NS_BEACON");
    };
    assert_eq!(timestamp_anchor.anchored_height, 1);
    assert_eq!(timestamp_anchor.timestamp_unix_ms, blk1.timestamp_unix_ms);
    assert_eq!(timestamp_anchor.submitter, alice);

    // Cross-day jump across `EPOCH_BLOCKS` boundary (`B13`) verifies clean integer emission & EMA roll!
    // Step 1: move right before the day boundary (capped at `MAX_EMISSION_SLOTS_PER_BLOCK = 1_800`).
    let pre_day = chain
        .execute_simplex_block(
            alice,
            2,
            genesis_ms + (EPOCH_BLOCKS - 5) * 2_000,
            2,
            [0; 32],
            vec![],
            vec![],
        )
        .unwrap();
    assert_eq!(pre_day.pos_seal.epoch, 0);
    assert_eq!(pre_day.emission_slots, qtn_core::clock::MAX_EMISSION_SLOTS_PER_BLOCK);
    // Step 2: cross `EPOCH_BLOCKS` by 10 slots (`5` in day 0 + `5` in day 1) so `B13` splits cleanly!
    let blk2 = chain
        .execute_simplex_block(
            alice,
            3,
            genesis_ms + (EPOCH_BLOCKS + 5) * 2_000,
            3,
            [0; 32],
            vec![],
            vec![],
        )
        .unwrap();
    assert_eq!(blk2.pos_seal.epoch, 1, "economic epoch must reflect wall-slot day 1 (B01)");
    assert_eq!(
        blk2.emission_slots,
        10,
        "cross-day block must emit exact 10 wall slots (5 in day 0 + 5 in day 1)"
    );

    // Wall-clock standalone verifier (`R2-TB-10`, `B14`): valid block passes, forged emission fails!
    let blk_standalone = chain
        .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![])
        .unwrap();
    verify_finalized_block_with_clock(
        &blk_standalone,
        Some(&blk2),
        &chain.fast_consensus.pk,
        genesis_ms,
    )
    .unwrap();
    let mut forged = blk_standalone.clone();
    forged.pos_seal.base_emission_uqtn += 1;
    assert!(verify_finalized_block_with_clock(
        &forged,
        Some(&blk2),
        &chain.fast_consensus.pk,
        genesis_ms,
    )
    .is_err());

    // 3. Portable `"simplex-mldsa65-v1"` multi-host offline verifier for Randomness Beacon & TSA (`B10`, `B11`, `R2-TB-04`)!
    use fips204::traits::Signer as FipsSigner;
    let mut vals: Vec<([u8; ml_dsa_65::PK_LEN], ml_dsa_65::PrivateKey)> = (0..4u8)
        .map(|i| {
            let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&[0xC0 + i; 32]);
            (pk.into_bytes(), sk)
        })
        .collect();
    vals.sort_by_key(|(pk, _)| *pk);
    let sorted_pks: Vec<[u8; ml_dsa_65::PK_LEN]> = vals.iter().map(|(pk, _)| *pk).collect();
    let val_set_digest = compute_simplex_validator_set_digest(&sorted_pks);

    let pblock = PortableSimplexBlock {
        epoch: 0,
        view: 1,
        parent_view: 0,
        parent_digest: ByteArray::new([0u8; 32]),
        proposer_pk: ByteArray::new(sorted_pks[0]),
        proposer_account: alice,
        height: 1,
        timestamp_unix_ms: blk1.timestamp_unix_ms,
        block_entropy: ByteArray::new(blk1.block_entropy),
        system_ops: vec![],
        txs: vec![tsa_tx],
        expected_block_state_root: ByteArray::new(blk1.block_state_root),
        expected_header_hash: ByteArray::new(blk1.header_hash()),
        randao_reveal: ByteArray::new(*blk1.pos_seal.randao_reveal),
        next_randao_commit: ByteArray::new(*blk1.pos_seal.next_randao_commit),
        latest_strong_beacon: ByteArray::new([0x77; 32]),
        latest_strong_beacon_round: 2,
        settled_strong_beacon: None,
        chain_id: chain.chain_id.clone(),
    };
    let pblock_cbor = cbor2::to_canonical_vec(&pblock).unwrap();
    let pblock_digest = PortableSimplexBlock::digest_of_raw_cbor(&pblock_cbor);
    // Construct Commonware Simplex FINALIZE certificate (`base_ns || b"_FINALIZE"`, `leb128(epoch) || leb128(view) || leb128(parent_view) || digest`).
    let base_ns = b"QTN-SIMPLEX-TEST";
    let mut fin_ns = base_ns.to_vec();
    fin_ns.extend_from_slice(b"_FINALIZE");
    let mut fin_msg = Vec::new();
    fin_msg.push(0u8); // epoch = 0
    fin_msg.push(1u8); // view = 1
    fin_msg.push(0u8); // parent_view = 0
    fin_msg.extend_from_slice(&pblock_digest);
    let fin_payload = qtn_core::committee::qtn_mldsa65_namespaced_payload(&fin_ns, &fin_msg);
    // Sign by 3 of 4 validators (`quorum = 3 >= 2f+1`).
    let mut sigs_json = Vec::new();
    for (idx, (_, sk)) in vals.iter().take(3).enumerate() {
        let sig = sk
            .try_sign(&fin_payload, qtn_core::committee::QTN_COMMONWARE_MLDSA65_CTX)
            .unwrap();
        sigs_json.push(json!({
            "signerIndex": idx,
            "signatureHex": hex::encode(sig),
        }));
    }
    let validator_pks_hex: Vec<String> = sorted_pks.iter().map(hex::encode).collect();

    let simplex_beacon_bundle = json!({
        "proofFormat": "simplex-mldsa65-v1",
        "beaconKind": "latest",
        "chainId": chain.chain_id,
        "height": 1,
        "timestampUnixMs": blk1.timestamp_unix_ms,
        "fastBeaconHex": hex::encode(blk1.block_entropy),
        "latestStrongBeaconHex": hex::encode([0x77u8; 32]),
        "strongBeaconRound": 2,
        "simplexBlockCborHex": hex::encode(&pblock_cbor),
        "simplexNamespaceHex": hex::encode(base_ns),
        "certificateSignatures": sigs_json,
        "validatorPublicKeysHex": validator_pks_hex,
        "validatorSetDigestHex": hex::encode(val_set_digest),
    });
    let sv_beacon = verify_randomness_beacon_proof_json(
        &simplex_beacon_bundle,
        Some(&val_set_digest),
        Some(("multi-host-raffle", b"r1")),
    )
    .unwrap();
    assert!(sv_beacon.consensus_pk_pinned);
    assert!(sv_beacon.strong_beacon_verified);
    assert_eq!(sv_beacon.latest_strong_beacon, [0x77; 32]);
    assert_eq!(sv_beacon.strong_beacon_round, 2);
    let mut spoofed_chain_bundle = simplex_beacon_bundle.clone();
    spoofed_chain_bundle["chainId"] = json!("spoofed-chain-id");
    assert!(verify_randomness_beacon_proof_json(
        &spoofed_chain_bundle,
        Some(&val_set_digest),
        Some(("multi-host-raffle", b"r1")),
    )
    .is_err());

    let simplex_tsa_bundle = json!({
        "proofFormat": "simplex-mldsa65-v1",
        "chainId": chain.chain_id,
        "digestHex": hex::encode(anchor_digest),
        "submitter": alice.to_string(),
        "anchoredHeight": 1,
        "anchoredTimestampUnixMs": blk1.timestamp_unix_ms,
        "fastBeaconHex": hex::encode(blk1.block_entropy),
        "latestStrongBeaconHex": hex::encode([0x77u8; 32]),
        "simplexBlockCborHex": hex::encode(&pblock_cbor),
        "simplexNamespaceHex": hex::encode(base_ns),
        "certificateSignatures": sigs_json,
        "validatorPublicKeysHex": validator_pks_hex,
        "validatorSetDigestHex": hex::encode(val_set_digest),
    });
    let sv_tsa = verify_timestamp_token_json(
        &simplex_tsa_bundle,
        Some(&anchor_digest),
        Some(&val_set_digest),
    )
    .unwrap();
    assert!(sv_tsa.consensus_pk_pinned);
    assert_eq!(sv_tsa.anchored_height, 1);
    assert_eq!(sv_tsa.submitter, alice);
}

#[test]
fn test_frontier_only_mtc_ledger_undo_and_expired_strong_beacon_retirement() {
    use qtn_core::mtc_plants::{
        encode_mtc_serial, leaf_or_mtc_cert_smt_key, CertLifecycleStatus, CtCertRecord, MtcCaTrack,
        MtcLogEntry, TbsCertLogEntryParams, DER_ALG_ID_ML_DSA_65, QTN_DEFAULT_PEN,
    };

    let (mut full_chain, mut rng) = build_headless_test_chain(0x862D_BE21);
    let (mut frontier_chain, _) = build_headless_test_chain(0x862D_BE21);
    let genesis_ms = 1_780_000_000_000u64;
    full_chain.genesis_unix_ms = genesis_ms;
    full_chain.last_block_timestamp_ms = genesis_ms;
    frontier_chain.genesis_unix_ms = genesis_ms;
    frontier_chain.last_block_timestamp_ms = genesis_ms;

    let (alice_pk, _alice_sk) = ml_dsa_65::KG::keygen_from_seed(&rng.random());
    let alice = derive_account_id(
        CosePasskeyAlg::MlDsa65PostQuantum,
        &alice_pk.into_bytes(),
        0,
    );

    frontier_chain.cert_registry.mtc_logs = frontier_chain
        .cert_registry
        .mtc_logs
        .to_frontier_only_clone();
    assert!(frontier_chain.cert_registry.mtc_logs.is_frontier_only());

    // Build 2 Track A MTC entries and apply across 2 consecutive Simplex blocks (`prev_size == 1`
    // on block #2 exercises `LedgerUndo::capture` on a non-empty `frontier_only` MTC log, plus an
    // explicit failed block rollback at `prev_size == 1` to exercise `LedgerUndo::restore`!).
    let track_a = MtcCaTrack::TrackAPublicWebPki;
    for idx in 0..2u64 {
        let h = idx + 1;
        let nb = 1_780_000_000u64;
        let na = nb + 2_000 - 1; // lifetime_secs = 2_000 -> expected_expires = h + 1_000
        let spki_hash = [0x40 + idx as u8; 32];
        let cn = format!("undo-{idx}.example.com");
        let tbs_entry = (TbsCertLogEntryParams {
            issuer_ca_id: track_a.ca_id(QTN_DEFAULT_PEN),
            track: track_a,
            not_before_unix: nb,
            not_after_unix: na,
            common_name: cn.clone(),
            dns_sans: vec![cn.clone()],
            ip_sans: vec![],
            uri_sans: vec![],
            email_sans: vec![],
            spki_alg_tlv: DER_ALG_ID_ML_DSA_65.to_vec(),
            spki_sha256: spki_hash,
            subject_key_id: None,
            authority_key_id: None,
            aia_ca_issuers_url: None,
        })
        .encode_entry()
        .unwrap();
        let entry_tls = MtcLogEntry::new_tbs_cert(tbs_entry).encode().unwrap();
        let serial_be = encode_mtc_serial(1, idx).unwrap().to_be_bytes();
        let smt_key = leaf_or_mtc_cert_smt_key(&full_chain.ica_ski, QTN_DEFAULT_PEN, &serial_be);
        let op = SystemOp::AppendMtcLogEntry {
            track: track_a,
            expected_log_number: 1,
            expected_index: idx,
            entry_tls: ByteBuf::from(entry_tls),
            record_key: ByteArray::new(smt_key),
            height: h,
            record: CtCertRecord {
                serial_bytes: ByteBuf::from(serial_be.to_vec()),
                subject_dn: format!("CN={cn}"),
                spki_sha256: ByteArray::new(spki_hash),
                logged_at_height: h,
                updated_at_height: h,
                expires_at_height: h + 1_000,
                status: CertLifecycleStatus::Active,
                expires_at_unix_secs: na,
            },
            owner: alice,
        };
        let ts = genesis_ms + h * 2_000;
        if idx == 1 {
            // Exercise `LedgerUndo::restore` when `frontier_only` Track A already has `prev_size == 1`:
            let bad_follow_op = SystemOp::RevokeCertRecord {
                record_key: ByteArray::new([0xFF; 32]),
                height: h,
                reason_code: 1,
                revocation_utc: "20260601000000Z".into(),
            };
            assert!(frontier_chain
                .prepare_simplex_block(
                    AccountId::GATEWAY_PROPOSER,
                    h,
                    ts,
                    h,
                    [0x99; 32],
                    vec![op.clone(), bad_follow_op],
                    vec![],
                )
                .is_err());
            assert_eq!(
                frontier_chain.cert_registry.mtc_logs.current_log(track_a).tree_size(),
                1
            );
        }
        let prep_full = full_chain
            .prepare_simplex_block(
                AccountId::GATEWAY_PROPOSER,
                h,
                ts,
                h,
                [0x20 + idx as u8; 32],
                vec![op.clone()],
                vec![],
            )
            .unwrap();
        let (blk_full, _) = full_chain
            .finalize_prepared_simplex_block(prep_full, None)
            .unwrap();

        let prep_fo = frontier_chain
            .prepare_simplex_block(
                AccountId::GATEWAY_PROPOSER,
                h,
                ts,
                h,
                [0x20 + idx as u8; 32],
                vec![op],
                vec![],
            )
            .unwrap();
        let (blk_fo, _) = frontier_chain
            .finalize_prepared_simplex_block(prep_fo, None)
            .unwrap();
        assert_eq!(blk_fo.ct_mmb_root, blk_full.ct_mmb_root);
        assert_eq!(blk_fo.block_state_root, blk_full.block_state_root);
    }

    // Verify `StrongBeacon` syscall expiry retires `round = 1` as `weak = true`, purges
    // `beacon_buffer`, leaves `latest_strong_beacon` unchanged, and advances to `round = 2`!
    let (mut bchain, mut brng) = build_headless_test_chain(0x862D_BE22);
    bchain.genesis_unix_ms = genesis_ms;
    bchain.last_block_timestamp_ms = genesis_ms;
    bchain.beacon_window_slots = 2;
    let mpk_cbor = cbor2::to_canonical_vec(&bchain.vetkd_mpk).unwrap();
    let mut members = BTreeMap::new();
    let mut share_coms = BTreeMap::new();
    for i in 1..=13u32 {
        let (s_acct, s_pk, _) =
            register_pq_account(&mut bchain, &mut brng, &format!("bl2-{i}"), 5_000 * MICRO_QTN, 0);
        bchain.accounts.get_mut(&s_acct).unwrap().is_l2_signer = true;
        let ek = qtn_zk::kem_delivery::ml_kem_768_keygen_from_seed([i as u8; 32], [i as u8; 32]).0;
        bchain.l2_signers.insert(
            s_acct,
            L2SignerRegistration {
                account: s_acct,
                auth_pk: ByteArray::new(s_pk),
                kem_ek: ByteBuf::from(ek.to_vec()),
                endpoint_hint: format!("127.0.0.1:{}", 31000 + i),
                registered_height: 0,
                active: true,
                key_lock_until_height: 0,
            },
        );
        members.insert(i, s_acct);
        share_coms.insert(i, ByteArray::new([i as u8; 32]));
    }
    bchain
        .bootstrap_committee_epoch(CommitteeEpochState {
            key_slot: ThresholdKeySlot::VetKd,
            epoch: 1,
            threshold: 9,
            public_key_bytes: mpk_cbor.into(),
            members,
            share_commitments: share_coms,
            pending_reshare: None,
            transport_keys: BTreeMap::new(),
            pair_versions: BTreeMap::new(),
            pairwise_seed_commitments: BTreeMap::new(),
            active_signing_disputes: BTreeMap::new(),
        })
        .unwrap();
    let (val, _, vsk) =
        register_pq_account(&mut bchain, &mut brng, "val-1", 20 * MICRO_QTN, 50 * MICRO_QTN);
    bchain.beacon_l1_validators = vec![val].into_iter().collect();
    let round1_scope = VetKdIdentityScope::BeaconRound { round: 1 }
        .canonical_scope_for_chain(&bchain.chain_id);
    let ct1 = pq_vetkd_encrypt(
        &bchain.vetkd_mpk,
        &round1_scope,
        DEFAULT_STRONG_BEACON_IDENTITY,
        &[0x55u8; 32],
        &mut brng,
    );
    let burn_tx = qtn_core::chain_kernel::sign_passkey_tx_for_chain(
        &bchain.chain_id,
        val,
        "val-1",
        1,
        SystemPrimitivePayload::BurnQtnForGas {
            recipient: val,
            gas_amount: 60,
            max_burn_uqtn: 5 * MICRO_QTN,
        },
        Some(&vsk),
        None,
    );
    let seed_tx = qtn_core::chain_kernel::sign_passkey_tx_for_chain(
        &bchain.chain_id,
        val,
        "val-1",
        2,
        SystemPrimitivePayload::SubmitBeaconSeed {
            beacon_round: 1,
            ciphertext: ct1,
        },
        Some(&vsk),
        None,
    );
    // Block #1 at +2s seals pending genesis accounts + commits seed for round 1:
    let _ = bchain
        .execute_simplex_block(
            AccountId::GATEWAY_PROPOSER,
            1,
            genesis_ms + 2_000,
            1,
            [1; 32],
            vec![],
            vec![burn_tx, seed_tx],
        )
        .unwrap();
    assert_eq!(bchain.beacon_buffer.len(), 1);
    let orig_strong = bchain.latest_strong_beacon;
    // Block #2 at +6s (`effective_slot = 3 >= 2`) enqueues StrongBeacon syscall for round 1:
    let _ = bchain
        .execute_simplex_block(
            AccountId::GATEWAY_PROPOSER,
            2,
            genesis_ms + 6_000,
            2,
            [2; 32],
            vec![],
            vec![],
        )
        .unwrap();
    assert_eq!(bchain.pending_syscalls.len(), 1);
    let round1_call_id = bchain.pending_syscalls[0].call_id();
    let exp_h = bchain.pending_syscalls[0]
        .execution()
        .unwrap()
        .context
        .expires_at_height;
    // Advance strictly past `exp_h` (`exp_h + 1`) without delivering threshold receipt -> round 1 expires cleanly!
    for h in 3..=(exp_h + 1) {
        let _ = bchain
            .execute_simplex_block(
                AccountId::GATEWAY_PROPOSER,
                h,
                genesis_ms + (h + 4) * 2_000,
                h,
                [3; 32],
                vec![],
                vec![],
            )
            .unwrap();
    }
    assert!(
        bchain.pending_syscalls.iter().all(|c| c.call_id() != round1_call_id),
        "expired round 1 StrongBeacon syscall must be retired"
    );
    assert!(
        bchain.beacon_buffer.is_empty(),
        "expired StrongBeacon round must purge NS_BEACON_BUF"
    );
    assert_eq!(bchain.latest_strong_beacon_round, 1);
    assert_eq!(bchain.latest_strong_beacon, orig_strong);
    let Some(BeaconNamespaceEntry::StrongBeacon { strong_beacon }) =
        bchain.beacon_entries.get(&beacon_round_state_key(1))
    else {
        panic!("expected retired weak StrongBeaconRecord for round 1");
    };
    assert!(strong_beacon.weak);
    assert_eq!(strong_beacon.contributor_count, 0);
}

#[test]
fn gateway_burn_tracks_wall_slots_across_bursts_and_idle_days() {
    use qtn_core::chain_kernel::{EPOCH_BLOCKS, GAS_RATE_WINDOW_BLOCKS};
    let (mut chain, mut rng) = build_headless_test_chain(0xDEC7);
    let (payer, _, _) =
        register_pq_account(&mut chain, &mut rng, "burn", 50 * MICRO_QTN, 10 * MICRO_QTN);
    chain.genesis_unix_ms = 1_750_000_000_000;
    let burn = SystemOp::MintGasByBurn {
        payer,
        recipient: payer,
        gas_amount: 2,
        max_burn_uqtn: MICRO_QTN,
    };
    chain.height = EPOCH_BLOCKS;
    chain.last_block_timestamp_ms = chain.genesis_unix_ms + 250;
    chain.apply_system_op(burn.clone()).unwrap();
    assert_eq!(
        (chain.gas_rate.window_index, chain.emission_ema.ema_epoch),
        (0, 0)
    );
    chain.height += 1;
    chain.last_block_timestamp_ms = chain.genesis_unix_ms + 2 * EPOCH_BLOCKS * 2_000;
    chain.apply_system_op(burn).unwrap();
    assert_eq!(
        chain.gas_rate.window_index,
        2 * EPOCH_BLOCKS / GAS_RATE_WINDOW_BLOCKS
    );
    assert_eq!(chain.gas_rate.window_open_height, chain.height);
    assert_eq!(chain.gas_rate.window_gas_minted, 2);
    assert_eq!(chain.emission_ema.ema_epoch, 2);
}

#[test]
fn public_transport_cold_and_cached_derivation() {
    use std::time::Instant;
    let scope = "chain:bench|beacon-round:7";
    let derive = || derive_public_transport_keypair("bench", scope, "seed");
    let start = Instant::now();
    let (pk, sk) = derive();
    let cold = start.elapsed();
    let start = Instant::now();
    for _ in 0..10_000 {
        std::hint::black_box(derive());
    }
    let hit = start.elapsed() / 10_000;
    eprintln!("public transport cold {cold:?}, average cache hit {hit:?}");
    // Relative to the cold RLWE keygen, so scheduler noise on shared CI hosts cannot flip it.
    assert!(hit * 100 < cold, "cache hit {hit:?} vs cold {cold:?}");
    let (again, _) = derive();
    assert!(Arc::ptr_eq(&pk.b_tpk_packed, &again.b_tpk_packed));
    qtn_core::pq_vetkd::verify_transport_keypair(&pk, &sk).unwrap();
}

#[test]
fn pruned_beacon_seeds_replay_and_stalled_window_releases_bonds() {
    use qtn_core::block::{StoredCanonicalBlock, SysOpWitnessEntry};
    let (mut chain, mut rng) = build_headless_test_chain(0xBEC0);
    let genesis = 1_750_000_000_000;
    chain.genesis_unix_ms = genesis;
    chain.last_block_timestamp_ms = genesis;
    chain.beacon_window_slots = 2;
    let (val, _, sk) =
        register_pq_account(&mut chain, &mut rng, "val", 50 * MICRO_QTN, 10 * MICRO_QTN);
    let (leader, _, _) = register_pq_account(&mut chain, &mut rng, "leader", 50 * MICRO_QTN, 0);
    chain.set_beacon_l1_validators([
        val,
        leader,
        AccountId::from_u128(1 << 64),
        AccountId::from_u128(2 << 64),
    ]);
    chain.pending_system_ops.clear();
    let snapshot = chain.export_ledger_snapshot();
    let scope =
        VetKdIdentityScope::BeaconRound { round: 1 }.canonical_scope_for_chain(&chain.chain_id);
    let mut seed = |byte| {
        pq_vetkd_encrypt(
            &chain.vetkd_mpk,
            &scope,
            DEFAULT_STRONG_BEACON_IDENTITY,
            &[byte; 32],
            &mut rng,
        )
    };
    let op = SystemOp::SubmitBeaconSeed {
        round: 1,
        account: leader,
        ciphertext: seed(9),
    };
    let sign = |nonce, payload| sign_passkey_tx(val, "val", nonce, payload, Some(&sk), None);
    let fallback = sign(
        2,
        SystemPrimitivePayload::SubmitBeaconSeed {
            beacon_round: 1,
            ciphertext: seed(8),
        },
    );
    let (canon, mut w) = fallback.split_witness();
    assert_eq!(canon.tx_id(), fallback.signing_digest());
    assert_eq!(canon.reattach_witness(&w).unwrap(), fallback);
    w.beacon_seed.as_mut().unwrap().encrypted_payload[0] ^= 1;
    assert!(canon.reattach_witness(&w).is_err());
    let (sys, mut sw) = op.split_witness();
    assert_eq!(sys.reattach_witness(&sw).unwrap(), op);
    let SysOpWitnessEntry::BeaconSeed { ciphertext } = &mut sw else {
        panic!()
    };
    ciphertext.kem_packed[0] ^= 1;
    assert!(sys.reattach_witness(&sw).is_err());
    assert!(chain
        .apply_system_op(sys.into_witness_free_sysop().unwrap())
        .is_err());
    let txs = vec![
        sign(
            1,
            SystemPrimitivePayload::BurnQtnForGas {
                recipient: val,
                gas_amount: 60,
                max_burn_uqtn: 5 * MICRO_QTN,
            },
        ),
        fallback,
        sign(
            3,
            SystemPrimitivePayload::InitiateUnbond {
                amount_uqtn: MICRO_QTN,
            },
        ),
    ];
    let first = chain
        .execute_simplex_block(leader, 1, genesis + 2_000, 1, [1; 32], vec![op], txs)
        .unwrap();
    assert_eq!(first.gas_consumed, 52);
    assert_eq!(chain.beacon_buffer.len(), 2);
    let first_header = first.to_standalone_simplex_header(chain.latest_strong_beacon, 0, None);
    let cold = StoredCanonicalBlock::from_finalized(first_header, &first, "cold");
    assert!(cbor2::serialized_size(&cold).unwrap() < 4096);
    let mut replay = build_headless_test_chain(0xBEC0).0;
    replay.restore_ledger_snapshot(snapshot).unwrap();
    replay.replay_canonical_block(&cold, None).unwrap();
    assert_eq!(replay.v8_state_root(), chain.v8_state_root());
    assert!(replay
        .beacon_buffer
        .values()
        .all(|r| r.ciphertext.is_none()));
    let bond = chain.accounts[&val].locked_bond_uqtn;
    let ts = genesis + UNBOND_COOLDOWN_MS + 4_000;
    let claim = sign(4, SystemPrimitivePayload::ClaimUnbonded);
    assert!(chain
        .execute_simplex_block(leader, 2, ts, 2, [2; 32], vec![], vec![claim.clone()])
        .unwrap_err()
        .contains("BEACON_SEED_UNSETTLED_BOND_LOCKED"));
    let retired = chain
        .execute_simplex_block(leader, 2, ts, 2, [2; 32], vec![], vec![])
        .unwrap();
    assert!(chain.beacon_buffer.is_empty());
    assert_eq!(chain.accounts[&val].locked_bond_uqtn, bond);
    let BeaconNamespaceEntry::StrongBeacon {
        strong_beacon: result,
    } = &chain.beacon_entries[&beacon_round_state_key(1)]
    else {
        panic!()
    };
    assert!(result.weak && result.slashed_contributors.is_empty());
    assert_eq!(chain.latest_strong_beacon, [0; 32]);
    let header =
        retired.to_standalone_simplex_header(chain.latest_strong_beacon, 1, Some(result.clone()));
    replay
        .replay_canonical_block(
            &StoredCanonicalBlock::from_finalized(header, &retired, "cold"),
            None,
        )
        .unwrap();
    assert_eq!(chain.v8_state_root(), replay.v8_state_root());
    assert_eq!(chain.header_log_frontier.root_hash(), replay.header_log_frontier.root_hash());
    chain
        .execute_simplex_block(leader, 3, ts + 1, 3, [3; 32], vec![], vec![claim])
        .unwrap();
    assert_eq!(chain.accounts[&val].unbonding_uqtn, 0);
}

#[test]
fn dacme_large_roster_uses_one_signed_sampling_height_per_name() {
    use qtn_core::pki_chain::DAcmeReplicaAttestation;
    let (mut chain, mut rng) = build_headless_test_chain(0xDAC0);
    let (who, _, _) = register_pq_account(&mut chain, &mut rng, "dacme", MICRO_QTN, 0);
    chain.pending_system_ops.clear();
    let mut keys = BTreeMap::new();
    for id in 1..=22 {
        let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&[id as u8; 32]);
        chain.dacme_attestor_pks.insert(id, pk.into_bytes());
        keys.insert(id, sk);
    }
    let domain = "sample.example";
    let drawn = chain.dacme_subset_at(0, domain).unwrap();
    let outsider = *keys.keys().find(|id| !drawn.contains(id)).unwrap();
    let sign = |id, h| {
        DAcmeReplicaAttestation::sign_bound(
            id,
            domain.into(),
            true,
            true,
            [3; 32],
            who,
            h,
            20,
            4,
            &keys[&id],
        )
    };
    let mut quorum: Vec<_> = drawn
        .iter()
        .take(chain.dacme_quorum())
        .map(|&id| sign(id, 0))
        .collect();
    quorum.sort_by_key(|a| a.validator_id);
    chain
        .execute_simplex_block(
            AccountId::GATEWAY_PROPOSER,
            1,
            2_000,
            1,
            [0; 32],
            vec![],
            vec![],
        )
        .unwrap();
    assert_eq!(drawn, chain.dacme_subset_at(0, domain).unwrap());
    let count = |atts: &[DAcmeReplicaAttestation]| {
        chain
            .dacme_attestors_for(domain, &[3; 32], who, 2, atts)
            .len()
    };
    assert_eq!(count(&quorum), chain.dacme_quorum());
    quorum.push(sign(outsider, 0));
    assert_eq!(count(&quorum), 0);
    quorum.pop();
    quorum[0] = sign(quorum[0].validator_id, 1);
    assert_eq!(count(&quorum), 0);
    assert!(chain.dacme_subset_at(2, domain).is_err());
}

#[test]
fn permanent_timelock_replays_from_canonical_gateway_block() {
    use qtn_core::block::{CanonicalSysOpEntry, StoredCanonicalBlock, SysOpWitnessEntry};
    use qtn_core::chain_kernel::GatewayOperation;
    let (mut chain, mut rng, shares) = headless_chain_with_shares(501);
    let (payer, _, _) =
        register_pq_account(&mut chain, &mut rng, "payer", 20 * MICRO_QTN, 5 * MICRO_QTN);
    chain.pending_system_ops.clear();
    let scope = VetKdIdentityScope::TimeLockUnixSec {
        unlock_unix_secs: 1,
    }
    .canonical_scope_for_chain(&chain.chain_id);
    let id = DEFAULT_PUBLIC_TIMELOCK_IDENTITY;
    let (pk, sk) = derive_public_transport_keypair(&chain.chain_id, &scope, id);
    let (parts, _) = derive_quorum_encrypted_vetkd_shares(
        &shares,
        &[1, 2],
        101,
        1,
        &scope,
        id,
        None,
        &pk,
        &mut rng,
    )
    .unwrap();
    let agg = aggregate_encrypted_vetkd_shares(&parts, 2).unwrap();
    let packed = client_recover_and_verify_identity_key(&chain.vetkd_mpk, &sk, &scope, id, &agg)
        .unwrap()
        .to_compact_cbor_bytes()
        .unwrap();
    let parent = chain.export_ledger_snapshot();
    let operation = |height, bytes: Vec<u8>| GatewayOperation {
        payer_account: payer,
        sponsor: Some((payer, "test".into())),
        gas_cost: 50,
        note: "archive".into(),
        ops: vec![SystemOp::ArchivePublicTimelockKey {
            unlock_unix_secs: 1,
            height,
            timestamp_unix_ms: 1_000,
            packed_sk_cbor: bytes.into(),
            master_key_id: None,
        }],
        at_height: Some(height),
    };
    let balance = chain.accounts[&payer].clone();
    let gas = chain.cumulative_gas_consumed;
    for rejected in [operation(1, vec![0]), operation(2, packed.clone())] {
        assert!(chain
            .settle_gateway_operation(AccountId::GATEWAY_PROPOSER, rejected)
            .is_err());
        assert_eq!(chain.accounts[&payer], balance);
        assert_eq!((chain.height, chain.cumulative_gas_consumed), (0, gas));
        assert!(!chain
            .beacon_entries
            .contains_key(&timelock_utc_state_key(1)));
    }
    let (block, _) = chain
        .settle_gateway_operation(AccountId::GATEWAY_PROPOSER, operation(1, packed.clone()))
        .unwrap();
    let (entry, witness) = block.system_ops[0].split_witness();
    assert!(matches!(entry, CanonicalSysOpEntry::Standard { .. }));
    assert_eq!(witness, SysOpWitnessEntry::None);
    assert_eq!(
        entry.into_witness_free_sysop().unwrap(),
        block.system_ops[0]
    );
    let header = block.to_standalone_simplex_header(chain.latest_strong_beacon, 0, None);
    let stored = StoredCanonicalBlock::from_finalized(header, &block, "archive");
    let bytes = cbor2::to_canonical_vec(&stored).unwrap();
    assert!(
        bytes.len() < packed.len() + 4096,
        "key must be stored only once"
    );
    let stored: StoredCanonicalBlock = cbor2::from_slice(&bytes).unwrap();
    let expected_log = chain.header_log_frontier.root_hash();
    let expected_balance = chain.accounts[&payer].liquid_uqtn;
    chain.restore_ledger_snapshot(parent).unwrap();
    let mut tampered = stored.clone();
    tampered.gateway_fee.as_mut().unwrap().gas_cost = 0;
    assert!(chain.replay_canonical_block(&tampered, None).is_err());
    let (replayed, delta) = chain.replay_canonical_block(&stored, None).unwrap();
    assert_eq!(replayed.gateway_fee, block.gateway_fee);
    assert_eq!(chain.v8_state_root(), block.state_root);
    assert_eq!(chain.header_log_frontier.root_hash(), expected_log);
    assert_eq!(chain.accounts[&payer].liquid_uqtn, expected_balance);
    assert_eq!(
        delta.accounts[&payer].as_ref().unwrap().liquid_uqtn,
        expected_balance
    );
    let key = timelock_utc_state_key(1);
    let Some(BeaconNamespaceEntry::PublicTimelockKey { timelock_key }) =
        &delta.beacon_entries[&key]
    else {
        panic!("missing public key delta")
    };
    assert_eq!(timelock_key.packed_sk_cbor.as_slice(), packed);
}

#[test]
fn dacme_checkpoints_cover_ttl_expansion_restore_and_expiry() {
    use qtn_core::chain_kernel::GatewayOperation;
    use qtn_core::pki_chain::{DAcmeReplicaAttestation, DACME_ATTESTATION_MAX_TTL_BLOCKS as TTL};
    use qtn_core::state_delta::{dacme_anchor_state_key, DACME_CHECKPOINT_BLOCKS as STEP};
    let (mut chain, mut rng) = build_headless_test_chain(0xDAC1);
    let (who, _, _) = register_pq_account(&mut chain, &mut rng, "dacme", MICRO_QTN, 0);
    chain.pending_system_ops.clear();
    let genesis = qtn_core::clock::unix_now_ms() - (TTL + 512) * 2_000;
    chain.clock = ChainClock::WallClock {
        genesis_unix_ms: genesis,
    };
    chain.genesis_unix_ms = genesis;
    chain.last_block_timestamp_ms = genesis;
    let advance = |chain: &mut QuantumTrustChain, h| {
        chain
            .settle_gateway_operation(
                AccountId::GATEWAY_PROPOSER,
                GatewayOperation {
                    payer_account: who,
                    at_height: Some(h),
                    ..Default::default()
                },
            )
            .unwrap();
    };
    let mut keys = BTreeMap::new();
    let mut add = |c: &mut QuantumTrustChain, id| {
        let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&[id as u8; 32]);
        c.dacme_attestor_pks.insert(id, pk.into_bytes());
        keys.insert(id, sk);
    };
    for id in 1..=13 {
        add(&mut chain, id);
    }
    let name = "ttl.example";
    advance(&mut chain, 1);
    let first = chain.dacme_subset_at(1, name).unwrap();
    assert_eq!(first.len(), 13);
    add(&mut chain, 14);
    assert_eq!(chain.dacme_quorum(), 10);
    assert_eq!(chain.dacme_subset_at(1, name).unwrap().len(), 14);
    advance(&mut chain, STEP - 1);
    add(&mut chain, 15);
    add(&mut chain, 16);
    assert_eq!(chain.dacme_subset_at(1, name).unwrap(), first);
    let ts = chain.last_block_timestamp_ms + 1;
    let staged = chain
        .prepare_simplex_block_speculative(
            AccountId::GATEWAY_PROPOSER,
            STEP,
            ts,
            1,
            [0; 32],
            vec![],
            vec![],
            false,
        )
        .unwrap();
    let k = dacme_anchor_state_key(STEP);
    assert!(staged.state_delta().beacon_entries[&k].is_some());
    assert!(!chain.beacon_entries.contains_key(&k));
    chain
        .execute_simplex_block(
            AccountId::GATEWAY_PROPOSER,
            STEP,
            ts,
            1,
            [0; 32],
            vec![],
            vec![],
        )
        .unwrap();
    let drawn = chain.dacme_subset_at(STEP, name).unwrap();
    assert_eq!(drawn.len(), 15);
    let sign = |ids: &[u32], h| {
        ids.iter()
            .map(|&id| {
                DAcmeReplicaAttestation::sign_bound(
                    id,
                    name.into(),
                    true,
                    true,
                    [3; 32],
                    who,
                    h,
                    h + TTL,
                    3,
                    &keys[&id],
                )
            })
            .collect::<Vec<_>>()
    };
    let prior = sign(&first, 1);
    let atts = sign(&drawn, STEP);
    advance(&mut chain, 10 * STEP);
    assert_eq!(
        chain
            .dacme_attestors_for(name, &[3; 32], who, chain.height + 1, &prior)
            .len(),
        13
    );
    assert_eq!(chain.dacme_subset_at(STEP, name).unwrap(), drawn);
    let snapshot = chain.export_ledger_snapshot();
    chain.restore_ledger_snapshot(snapshot).unwrap();
    assert_eq!(chain.dacme_subset_at(STEP, name).unwrap(), drawn);
    let entries = chain
        .export_full_state_delta()
        .to_kv_writes()
        .unwrap()
        .into_iter()
        .filter_map(|(k, val)| Some((k, val?)));
    let static_anchor = chain.export_genesis_static_anchor();
    chain
        .restore_from_state_entries(&static_anchor, chain.last_block_header_hash, entries)
        .unwrap();
    assert_eq!(chain.dacme_subset_at(STEP, name).unwrap(), drawn);
    assert!(
        chain
            .export_global_economics_state()
            .to_canonical_bytes()
            .unwrap()
            .len()
            < 512
    );
    advance(&mut chain, STEP + TTL - 1);
    assert_eq!(
        chain
            .dacme_attestors_for(name, &[3; 32], who, STEP + TTL, &atts)
            .len(),
        15
    );
    assert!(chain
        .dacme_attestors_for(name, &[3; 32], who, STEP + TTL + 1, &atts)
        .is_empty());
    advance(&mut chain, 2 * STEP + TTL);
    assert!(!chain.beacon_entries.contains_key(&k));
    assert!(chain.dacme_subset_at(STEP, name).is_err());
}
#[test]
fn vetkd_directory_requires_a_pinned_finalized_key_and_fresh_height() {
    use qtn_core::acme_server::{KeyedVetKdDeriveHttpRequest, VetKdDeriveHttpRequest};
    use qtn_core::light_client::verify_vetkd_legacy_key_json;
    use qtn_core::pq_vetkd::TransportKeyRef;
    let (mut chain, _) = build_headless_test_chain(5314);
    chain
        .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![])
        .unwrap();
    let mut bundle = build_standalone_proof_bundle(&chain, &global_state_key());
    let key = chain.vetkd_mpk.master_key_id().unwrap();
    let pin = chain.fast_consensus.pk.digest();
    bundle["legacyMasterKeyId"] = json!(hex::encode(key));
    bundle["mpkCborHex"] = json!(hex::encode(
        cbor2::to_canonical_vec(&chain.vetkd_mpk).unwrap()
    ));
    let check = |body: &Value, height, digest| {
        verify_vetkd_legacy_key_json(body, &chain.chain_id, height, &digest, &key)
    };
    assert_eq!(
        check(&bundle, chain.height, pin).unwrap().1.master_key_id(),
        key
    );
    assert!(check(&bundle, chain.height + 1, pin).is_err());
    assert!(check(&bundle, chain.height, [0; 32]).is_err());
    bundle["legacyMasterKeyId"] = json!(hex::encode([1; 32]));
    assert!(check(&bundle, chain.height, pin).is_err());
    let request = KeyedVetKdDeriveHttpRequest {
        master_key_id: hex::encode(key),
        scope: VetKdIdentityScope::TimeLockUnixSec {
            unlock_unix_secs: 600,
        },
        identity_suffix: String::new(),
        transport: TransportKeyRef::PublicDeterministic,
    };
    let bytes = serde_json::to_vec(&request).unwrap();
    assert!(bytes.len() < 300);
    let decoded: KeyedVetKdDeriveHttpRequest = serde_json::from_slice(&bytes).unwrap();
    assert!(decoded.clone().resolve(&chain.chain_id, &[2; 32]).is_err());
    let legacy = decoded.resolve(&chain.chain_id, &key).unwrap();
    assert_eq!(
        legacy.transport_public_key,
        derive_public_transport_keypair(
            &chain.chain_id,
            &request.scope.canonical_scope_for_chain(&chain.chain_id),
            "public"
        )
        .0
    );
    let mut mixed = serde_json::to_value(legacy).unwrap();
    mixed["master_key_id"] = json!(hex::encode(key));
    assert!(serde_json::from_value::<VetKdDeriveHttpRequest>(mixed.clone()).is_err());
    assert!(serde_json::from_value::<KeyedVetKdDeriveHttpRequest>(mixed).is_err());
    let mut private = request;
    private.scope = VetKdIdentityScope::AccountPrivate {
        owner: AccountId::from_bytes([4; 16]),
    };
    private.identity_suffix = "private".to_string();
    assert!(private.resolve(&chain.chain_id, &key).is_err());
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
        let ek = qtn_zk::kem_delivery::ml_kem_768_keygen_from_seed([i as u8; 32], [i as u8; 32]).0;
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

#[test]
fn ephemeral_beacon_batch_1round_settle_zero_mp12_usage_slash_and_replay() {
    use fips204::traits::Signer;
    use qtn_core::beacon_pke::{
        beacon_pke_encrypt, reconstruct_beacon_round_secret, run_beacon_batch_keygen,
        sign_beacon_batch_manifest, verify_beacon_reveal_share, BeaconPkBatchRecord,
        BEACON_PKE_CT_KEM_BYTES,
    };
    use qtn_core::state_delta::beacon_batch_state_key;

    let (mut chain, mut rng) = build_headless_test_chain(0xBE4C_004A);
    let genesis_ms = 1_760_000_000_000u64;
    chain.genesis_unix_ms = genesis_ms;
    chain.last_block_timestamp_ms = genesis_ms;
    chain.beacon_window_blocks = 4;
    chain.beacon_window_slots = 0;
    chain.active_beacon_round_start_height = 0;

    let (l2_seeds, l2_auth_pks) = setup_2_of_4_l2_committee(&mut chain, &mut rng);

    let (val1, _, _) =
        register_pq_account(&mut chain, &mut rng, "val1", 1_000 * MICRO_QTN, 0);
    let (val2, _, _) =
        register_pq_account(&mut chain, &mut rng, "val2", 1_000 * MICRO_QTN, 0);
    let (val3, _, _) =
        register_pq_account(&mut chain, &mut rng, "val3", 1_000 * MICRO_QTN, 0);
    let mut l1_roster: std::collections::BTreeSet<AccountId> = [val1, val2, val3].into_iter().collect();
    // 7-validator roster -> f = 2, K = f + 1 = 3 commitments per round.
    for extra in 4..=7u128 {
        l1_roster.insert(AccountId::from_u128((1u128 << 64) + extra));
    }
    chain.beacon_l1_validators = l1_roster;
    assert_eq!(chain.max_beacon_seed_contributors(), 3);
    chain.pending_system_ops.clear();

    // Advance height 1 baseline so pre-batch snapshot has genesis state.
    chain.last_block_timestamp_ms = genesis_ms + 2_000;
    chain
        .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![])
        .unwrap();
    let pre_batch_snap = chain.export_ledger_snapshot();
    let mut recorded_blocks = Vec::new();

    // 0. Guardrails: forged wrong-epoch batch must be rejected before registering valid batch 1.
    let (bad_ep_manifest, _, _) =
        run_beacon_batch_keygen(&chain.chain_id, 99, 99, 1, 4, 2, &[1, 2, 3, 4], &mut rng).unwrap();
    let mut bad_ep_sigs = BTreeMap::new();
    for nid in [1u32, 2] {
        bad_ep_sigs.insert(
            nid,
            sign_beacon_batch_manifest(&chain.chain_id, &bad_ep_manifest, &l2_seeds[&nid]).unwrap(),
        );
    }
    assert!(chain
        .apply_system_op(SystemOp::RegisterBeaconPkBatch {
            batch: BeaconPkBatchRecord {
                manifest: bad_ep_manifest,
                committee_signatures: bad_ep_sigs,
                round_pks: Vec::new(),
            },
        })
        .unwrap_err()
        .contains("BEACON_BATCH_EPOCH_MISMATCH"));

    // 1. Dealerless 2-of-4 batch keygen for rounds 1..=4 (zero MP12 interaction).
    let (manifest, round_pks, vaults) =
        run_beacon_batch_keygen(&chain.chain_id, 1, 1, 1, 4, 2, &[1, 2, 3, 4], &mut rng).unwrap();
    let mut batch_sigs = BTreeMap::new();
    for nid in [1u32, 2] {
        batch_sigs.insert(
            nid,
            sign_beacon_batch_manifest(&chain.chain_id, &manifest, &l2_seeds[&nid]).unwrap(),
        );
    }
    let batch_record = BeaconPkBatchRecord {
        manifest: manifest.clone(),
        committee_signatures: batch_sigs,
        round_pks: round_pks.values().map(|(pk, _)| pk.pk_packed.clone()).collect(),
    };
    chain
        .apply_system_op(SystemOp::RegisterBeaconPkBatch {
            batch: batch_record,
        })
        .unwrap();
    let b1 = chain
        .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![])
        .unwrap();
    recorded_blocks.push(b1);
    assert_eq!(chain.active_beacon_batch_id, Some(1));
    assert!(chain
        .beacon_entries
        .contains_key(&beacon_batch_state_key(1)));

    // 2. Submit 2 honest compact 4.7 KiB ephemeral seeds (val1, val2) + 1 garbage seed (val3).
    let (ref pk1, ref pk1_proof) = round_pks[&1];
    let seed1 = [0x11u8; 32];
    let seed2 = [0x22u8; 32];
    let ct1 = beacon_pke_encrypt(&chain.chain_id, pk1, &seed1, &mut rng).unwrap();
    let ct2 = beacon_pke_encrypt(&chain.chain_id, pk1, &seed2, &mut rng).unwrap();
    assert_eq!(ct1.kem_packed.len(), BEACON_PKE_CT_KEM_BYTES);
    let mut ct3_bad = beacon_pke_encrypt(&chain.chain_id, pk1, &[0x33u8; 32], &mut rng).unwrap();
    ct3_bad.aead_tag[0] ^= 0xFF;

    // Guardrail: legacy MP12 SubmitBeaconSeed MUST be rejected while ephemeral batch covers round 1!
    let legacy_scope = VetKdIdentityScope::BeaconRound { round: 1 }
        .canonical_scope_for_chain(&chain.chain_id);
    let legacy_ct = pq_vetkd_encrypt(
        &chain.vetkd_mpk,
        &legacy_scope,
        DEFAULT_STRONG_BEACON_IDENTITY,
        &seed1,
        &mut rng,
    );
    assert_eq!(
        chain
            .apply_system_op(SystemOp::SubmitBeaconSeed {
                round: 1,
                account: val1,
                ciphertext: legacy_ct,
            })
            .unwrap_err(),
        "USE_EPHEMERAL_BEACON_SEED_FOR_ACTIVE_BATCH"
    );

    chain
        .apply_system_op(SystemOp::SubmitEphemeralBeaconSeed {
            round: 1,
            account: val1,
            ephemeral_ciphertext: ct1,
        })
        .unwrap();
    // Guardrail: cannot switch batches mid-round once commitments are buffered for round 1!
    let (mid_manifest, mid_pks, _) =
        run_beacon_batch_keygen(&chain.chain_id, 2, 1, 1, 4, 2, &[1, 2, 3, 4], &mut rng).unwrap();
    let mut mid_sigs = BTreeMap::new();
    for nid in [1u32, 2] {
        mid_sigs.insert(
            nid,
            sign_beacon_batch_manifest(&chain.chain_id, &mid_manifest, &l2_seeds[&nid]).unwrap(),
        );
    }
    assert!(chain
        .apply_system_op(SystemOp::RegisterBeaconPkBatch {
            batch: BeaconPkBatchRecord {
                manifest: mid_manifest,
                committee_signatures: mid_sigs,
                round_pks: mid_pks.values().map(|(pk, _)| pk.pk_packed.clone()).collect(),
            },
        })
        .unwrap_err()
        .contains("BEACON_BATCH_SWITCH_MID_ROUND_FORBIDDEN"));
    // `P1-3` / `P1-5`: From the very first buffered seed (BEFORE freeze!), `GlobalEconomicsState`
    // MUST expose `seeded_beacon_round == Some((1, 1))` while `frozen_beacon` is still `None`!
    {
        let g_seeded = chain.export_global_economics_state();
        assert_eq!(g_seeded.seeded_beacon_round, Some((1, 1)));
        assert!(g_seeded.frozen_beacon.is_none());
    }
    // `P1-3` / `P1-5`: Even if the VetKd committee rotates (`epoch 1 -> 2`) while round 1 already
    // has `>= 1` buffered seed under epoch-1 batch 1, additional seeds for round 1 MUST STILL be
    // accepted so round 1 finishes collecting seeds and settles cleanly at full security!
    let saved_vetkd_epoch = chain
        .committee_epochs
        .get(&ThresholdKeySlot::VetKd)
        .map(|s| s.epoch);
    if let Some(st) = chain.committee_epochs.get_mut(&ThresholdKeySlot::VetKd) {
        st.epoch += 1;
    }
    chain
        .apply_system_op(SystemOp::SubmitEphemeralBeaconSeed {
            round: 1,
            account: val2,
            ephemeral_ciphertext: ct2,
        })
        .unwrap();
    if let (Some(st), Some(ep)) = (
        chain.committee_epochs.get_mut(&ThresholdKeySlot::VetKd),
        saved_vetkd_epoch,
    ) {
        st.epoch = ep;
    }
    chain
        .apply_system_op(SystemOp::SubmitEphemeralBeaconSeed {
            round: 1,
            account: val3,
            ephemeral_ciphertext: ct3_bad,
        })
        .unwrap();
    let b2 = chain
        .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![])
        .unwrap();
    recorded_blocks.push(b2);

    // At height 3 (window = 3), collection freezes — verify ZERO MP12 StrongBeacon syscall was enqueued!
    assert!(
        chain.pending_syscalls.is_empty(),
        "ephemeral beacon batch must NOT enqueue MP12 vetKD StrongBeacon syscalls"
    );

    // 3. 1-round reveal: corrupt node 3's share and re-sign to verify 0-STARK linear attribution!
    let r1 = vaults[&1]
        .reveal_round(&chain.chain_id, 1, &l2_seeds[&1])
        .unwrap();
    let r2 = vaults[&2]
        .reveal_round(&chain.chain_id, 1, &l2_seeds[&2])
        .unwrap();
    let mut r3_bad = vaults[&3]
        .reveal_round(&chain.chain_id, 1, &l2_seeds[&3])
        .unwrap();
    r3_bad.s_share_packed[0] ^= 0x01;
    let d3 = r3_bad.signing_digest(&chain.chain_id);
    let (_, sk3) = ml_dsa_65::KG::keygen_from_seed(&l2_seeds[&3]);
    r3_bad.auth_sig = ByteBuf::from(
        sk3.try_sign(&d3, b"QTN-BEACON-PKE-REVEAL-SIG-V1")
            .unwrap()
            .to_vec(),
    );
    assert!(verify_beacon_reveal_share(&chain.chain_id, &manifest, &r3_bad, &l2_auth_pks[&3])
        .unwrap_err()
        .starts_with("BEACON_REVEAL_INVALID_SHARE_ATTRIBUTED"));

    let (sk1, bad_members) = reconstruct_beacon_round_secret(
        &chain.chain_id,
        &manifest,
        pk1,
        pk1_proof,
        &[r1, r2, r3_bad],
        &l2_auth_pks,
    )
    .unwrap();
    assert_eq!(bad_members, vec![3]);

    // 4. Settle round 1 on-chain via 1-round `SettleEphemeralBeaconRound`.
    let val1_bond_before = chain.accounts[&val1].locked_bond_uqtn;
    let val2_bond_before = chain.accounts[&val2].locked_bond_uqtn;
    let val3_bond_before = chain.accounts[&val3].locked_bond_uqtn;
    let settlement = |c: &QuantumTrustChain| SystemOp::SettleEphemeralBeaconRound {
        round: 1,
        height: c.next_block_height().unwrap(),
        timestamp_unix_ms: c.last_block_timestamp_ms + 2_000,
        pk: pk1.clone(),
        pk_proof: pk1_proof.clone(),
        sk_s_packed: sk1.pack_s().into(),
        sk_e_packed: sk1.pack_e().into(),
    };
    let prior = (chain.active_beacon_round_start_slot,chain.beacon_window_slots);
    let certified_slot = qtn_core::clock::wall_slot(chain.genesis_unix_ms,chain.last_block_timestamp_ms);
    chain.active_beacon_round_start_slot = certified_slot;
    chain.beacon_window_slots = 2;
    assert!(chain.is_beacon_round_frozen_at(1,chain.height+1,certified_slot+2));
    assert!(chain.export_global_economics_state().frozen_beacon.is_none());
    (chain.active_beacon_round_start_slot,chain.beacon_window_slots) = prior;
    assert!(chain.frozen_ephemeral_beacon().is_none());
    assert_eq!(
        chain.apply_system_op(settlement(&chain)).unwrap_err(),
        "BEACON_FREEZE_NOT_FINALIZED"
    );
    recorded_blocks.push(
        chain
            .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![])
            .unwrap(),
    );
    let g = chain.export_global_economics_state();
    let (batch, round, root) = g.frozen_beacon.unwrap();
    g.require_frozen_beacon(chain.height, batch, round, root)
        .unwrap();
    assert!(g
        .require_frozen_beacon(chain.height, batch, round, [0; 32].into())
        .is_err());
    assert!(g
        .require_frozen_beacon(chain.height - 1, batch, round, root)
        .is_err());
    assert!(g
        .require_frozen_beacon(chain.height, batch, round + 1, root)
        .is_err());
    let op = settlement(&chain);
    let commit = chain.beacon_buffer[&(1, val1)].clone();
    chain
        .beacon_buffer
        .get_mut(&(1, val1))
        .unwrap()
        .ephemeral_ciphertext = None;
    assert_eq!(
        chain.apply_system_op(op.clone()).unwrap_err(),
        "BEACON_SEED_WITNESS_MISSING"
    );
    let other = chain.beacon_buffer[&(1, val2)].ephemeral_ciphertext.clone();
    chain
        .beacon_buffer
        .get_mut(&(1, val1))
        .unwrap()
        .ephemeral_ciphertext = other;
    assert_eq!(
        chain.apply_system_op(op.clone()).unwrap_err(),
        "BEACON_EPHEMERAL_SEED_WITNESS_MISMATCH"
    );
    assert_eq!(chain.accounts[&val1].locked_bond_uqtn, val1_bond_before);
    assert_eq!(chain.beacon_buffer.len(), 3);
    chain.beacon_buffer.insert((1, val1), commit);
    chain.apply_system_op(op).unwrap();
    let b3 = chain
        .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![])
        .unwrap();
    recorded_blocks.push(b3);

    assert_eq!(chain.latest_strong_beacon_round, 1);
    assert_ne!(chain.latest_strong_beacon, [0u8; 32]);
    assert_eq!(
        chain.threshold_accounting.master.used, 0,
        "ephemeral StrongBeacon settlement MUST consume 0 MP12 trapdoor derivations"
    );
    assert_eq!(chain.accounts[&val1].locked_bond_uqtn, val1_bond_before);
    assert_eq!(chain.accounts[&val2].locked_bond_uqtn, val2_bond_before);
    assert_eq!(
        chain.accounts[&val3].locked_bond_uqtn,
        val3_bond_before - val3_bond_before / 100
    );
    assert!(chain.beacon_buffer.is_empty());
    assert_eq!(
        chain.export_global_economics_state().seeded_beacon_round,
        None,
        "settling round 1 must clear seeded_beacon_round"
    );
    // `P1-3` / `P1-5`: Once round 1 settles and round 2 has `0` seeds, if the VetKd committee has
    // rotated to `epoch 2` while `active_beacon_batch_id` is still epoch-1 batch 1, opening a
    // brand-new round 2 under the stale epoch-1 batch MUST be rejected so rotation is not starved!
    {
        let st = chain
            .committee_epochs
            .get_mut(&ThresholdKeySlot::VetKd)
            .expect("VetKd committee epoch present");
        st.epoch += 1;
        let (pk2, _) = round_pks.get(&2).unwrap();
        let ct_r2 = beacon_pke_encrypt(&chain.chain_id, pk2, &[0x22; 32], &mut rng).unwrap();
        let err = chain
            .apply_system_op(SystemOp::SubmitEphemeralBeaconSeed {
                round: 2,
                account: val1,
                ephemeral_ciphertext: ct_r2,
            })
            .unwrap_err();
        chain
            .committee_epochs
            .get_mut(&ThresholdKeySlot::VetKd)
            .unwrap()
            .epoch -= 1;
        assert!(
            err.contains("STALE_EPOCH_BEACON_BATCH_NEW_ROUND_FORBIDDEN"),
            "expected stale-epoch new-round rejection, got: {err}"
        );
    }
    let Some(BeaconNamespaceEntry::StrongBeacon { strong_beacon }) =
        chain.beacon_entries.get(&beacon_round_state_key(1))
    else {
        panic!("missing settled StrongBeacon record for round 1");
    };
    assert!(!strong_beacon.weak);
    assert_eq!(strong_beacon.contributor_count, 2);
    assert_eq!(strong_beacon.slashed_contributors, vec![val3]);
    assert_eq!(strong_beacon.master_key_id, None);

    // 5. Replay EVERY recorded block from pre-batch snapshot and assert bit-exact state roots!
    let expected_root = chain.v8_state_root();
    let expected_beacon = chain.latest_strong_beacon;
    let exported_entries: Vec<([u8; 32], Vec<u8>)> = chain
        .export_full_state_delta()
        .to_kv_writes()
        .unwrap()
        .into_iter()
        .filter_map(|(k, v)| Some((k, v?)))
        .collect();
    let static_anchor = chain.export_genesis_static_anchor();
    let last_hdr = chain.last_block_header_hash;

    let fast_pk = chain.fast_consensus.pk.clone();
    chain.restore_ledger_snapshot(pre_batch_snap).unwrap();
    for blk in &recorded_blocks {
        chain.replay_block(blk, &fast_pk).unwrap();
        assert_eq!(chain.v8_state_root(), blk.state_root);
    }
    assert_eq!(chain.v8_state_root(), expected_root);
    assert_eq!(chain.latest_strong_beacon, expected_beacon);

    // 6. Cold restore from raw V8 KV entries reproduces `active_beacon_batch_id` & `EphemeralBatch`.
    let (mut restored, _) = build_headless_test_chain(0xBE4C_004A);
    restored
        .restore_from_state_entries(&static_anchor, last_hdr, exported_entries)
        .unwrap();
    assert_eq!(restored.v8_state_root(), expected_root);
    assert_eq!(restored.active_beacon_batch_id, Some(1));
    assert_eq!(restored.latest_strong_beacon, expected_beacon);
    assert!(restored
        .beacon_entries
        .contains_key(&beacon_batch_state_key(1)));
}

#[test]
fn key_scoped_timelock_utc_archive_isolation_and_replay() {
    use fips204::traits::Signer;
    use qtn_core::pq_vetkd::lifecycle::{MasterBudget, MasterLifecycleStatus, Purpose};
    use qtn_core::pq_vetkd::run_pq_vetkd_dkg_with_rho;
    use qtn_core::state_delta::{timelock_utc_key_scoped_state_key, VetKdMasterRecord};

    let (mut chain, mut rng, k0_shares) = headless_chain_with_shares(0x71E1_0C4B);
    let unlock_secs = 1_800_000_000u64; // 2027-01-15 UTC (inside 2027..2057 UtcLong)
    let genesis_ms = (unlock_secs + 2) * 1_000;
    chain.genesis_unix_ms = genesis_ms;
    chain.last_block_timestamp_ms = genesis_ms;
    chain.beacon_window_blocks = 0;
    chain.beacon_window_slots = 0;

    let (l2_seeds, _) = setup_2_of_4_l2_committee(&mut chain, &mut rng);

    // Derive K_1 sharing `rho_a = chain.vetkd_mpk.rho_a` for 30-year tiered `UtcLong`.
    let prf = setup_pairwise_prf_network(4, &mut rng);
    let (k1_mpk, k1_shares) = run_pq_vetkd_dkg_with_rho(
        1,
        2,
        &[1, 2, 3, 4],
        4,
        &prf,
        *chain.vetkd_mpk.rho_a,
        &mut rng,
    )
    .unwrap();
    let k1_id = k1_mpk.master_key_id().unwrap();
    let mut k1_anchors = BTreeMap::new();
    for (&nid, sh) in &k1_shares {
        k1_anchors.insert(
            nid,
            ByteArray::new(sh.public_anchor.anchor_commitment(sh.epoch, sh.node_id).unwrap()),
        );
    }
    let k1_purpose = Purpose::UtcLong {
        first_year: 2027,
        span_years: 30,
        tiered: true,
    };
    let k1_pairs: BTreeMap<_, _> = [(1, 2), (1, 3), (2, 3), (1, 4), (2, 4), (3, 4)]
        .into_iter()
        .map(|(i, j)| {
            (
                (i, j),
                qtn_core::pq_vetkd::protocol::epoch_pair_commitment(
                    &chain.chain_id,
                    &k1_id,
                    1,
                    (i, j),
                    1,
                    prf[&i].peer_seed(j).unwrap(),
                )
                .unwrap()
                .into(),
            )
        })
        .collect();
    let k1_rec = VetKdMasterRecord {
        master_key_id: ByteArray::new(k1_id),
        generation: 1,
        purpose: k1_purpose,
        status: MasterLifecycleStatus::Active,
        mpk: k1_mpk.clone(),
        budget: MasterBudget::prepare(k1_id.into(), k1_purpose).unwrap(),
        activated_epoch: 1,
        activated_height: chain.next_block_height().unwrap(),
        anchor_commitments: k1_anchors,
        epoch_slots_used: BTreeMap::new(),
        epoch_pool_capacity: [(1, 64)].into(),
        pair_commitments: k1_pairs,
        prior_anchor_generations: BTreeMap::new(),
        retired_effective_height: None,
        authority: None,
        plan_id: ByteArray::new([0xAA; 32]),
    };
    let ready_digest =
        QuantumTrustChain::vetkd_master_readiness_digest(&chain.chain_id, &k1_rec).unwrap();
    let mut ready_sigs = BTreeMap::new();
    for nid in [1u32, 2] {
        let (_, sk) = ml_dsa_65::KG::keygen_from_seed(&l2_seeds[&nid]);
        ready_sigs.insert(
            nid,
            ByteBuf::from(
                sk.try_sign(&ready_digest, b"QTN-VETKD-MASTER-READY-SIG-V1")
                    .unwrap()
                    .to_vec(),
            ),
        );
    }

    let pre_snap = chain.export_ledger_snapshot();
    let mut blocks = Vec::new();
    chain
        .apply_system_op(SystemOp::RegisterVetKdMaster {
            master_record: k1_rec,
            readiness_signatures: ready_sigs,
        })
        .unwrap();
    blocks.push(
        chain
            .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![])
            .unwrap(),
    );

    // Encrypt two distinct plaintexts to the SAME `unlock_secs`, one under K0 and one under K1.
    let scope = VetKdIdentityScope::TimeLockUnixSec {
        unlock_unix_secs: unlock_secs,
    };
    let canister_scope = scope.canonical_scope_for_chain(&chain.chain_id);
    let ct_k0 = pq_vetkd_encrypt(
        &chain.vetkd_mpk,
        &canister_scope,
        DEFAULT_PUBLIC_TIMELOCK_IDENTITY,
        b"legacy-k0-secret",
        &mut rng,
    );
    let ct_k1 = pq_vetkd_encrypt(
        &k1_mpk,
        &canister_scope,
        DEFAULT_PUBLIC_TIMELOCK_IDENTITY,
        b"long-horizon-k1-secret",
        &mut rng,
    );

    // Derive and archive BOTH K0 (legacy key) and K1 (key-scoped `"TL2|"`) at the exact same unlock_secs!
    let (tpk, tsk) = derive_public_transport_keypair(
        &chain.chain_id,
        &canister_scope,
        DEFAULT_PUBLIC_TIMELOCK_IDENTITY,
    );
    let derive_packed = |mpk: &qtn_core::pq_vetkd::VetKdIbeMasterPublicKeyV3,
                         shares: &BTreeMap<u32, qtn_core::pq_vetkd::ReplicaVetKdShare>,
                         sid: u64,
                         r: &mut ChaCha20Rng| {
        let (enc_shares, _) = derive_quorum_encrypted_vetkd_shares(
            shares,
            &[1, 2],
            sid,
            1,
            &canister_scope,
            DEFAULT_PUBLIC_TIMELOCK_IDENTITY,
            None,
            &tpk,
            r,
        )
        .unwrap();
        let agg = aggregate_encrypted_vetkd_shares(&enc_shares, 2).unwrap();
        let sk = client_recover_and_verify_identity_key(
            mpk,
            &tsk,
            &canister_scope,
            DEFAULT_PUBLIC_TIMELOCK_IDENTITY,
            &agg,
        )
        .unwrap();
        ByteBuf::from(sk.to_compact_cbor_bytes().unwrap())
    };
    let packed_k0 = derive_packed(&chain.vetkd_mpk, &k0_shares, 101, &mut rng);
    let packed_k1 = derive_packed(&k1_mpk, &k1_shares, 102, &mut rng);

    let archive_h = chain.next_block_height().unwrap();
    let archive_ts = chain.last_block_timestamp_ms + 2_000;
    // Guardrail: legacy K0 archive MUST use `master_key_id: None`, never `Some(k0_id)`.
    let k0_id = chain.vetkd_mpk.master_key_id().unwrap();
    assert_eq!(
        chain
            .apply_system_op(SystemOp::ArchivePublicTimelockKey {
                unlock_unix_secs: unlock_secs,
                height: archive_h,
                timestamp_unix_ms: archive_ts,
                packed_sk_cbor: packed_k0.clone(),
                master_key_id: Some(ByteArray::new(k0_id)),
            })
            .unwrap_err(),
        "USE_LEGACY_ARCHIVE_FOR_K0"
    );
    chain
        .apply_system_op(SystemOp::ArchivePublicTimelockKey {
            unlock_unix_secs: unlock_secs,
            height: archive_h,
            timestamp_unix_ms: archive_ts,
            packed_sk_cbor: packed_k0,
            master_key_id: None,
        })
        .unwrap();
    chain
        .apply_system_op(SystemOp::ArchivePublicTimelockKey {
            unlock_unix_secs: unlock_secs,
            height: archive_h,
            timestamp_unix_ms: archive_ts,
            packed_sk_cbor: packed_k1,
            master_key_id: Some(ByteArray::new(k1_id)),
        })
        .unwrap();
    blocks.push(
        chain
            .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![])
            .unwrap(),
    );

    // Verify both entries coexist cleanly without colliding and decrypt strictly their own ciphertexts!
    let k0_entry = chain.beacon_entries.get(&timelock_utc_state_key(unlock_secs)).unwrap();
    let k1_entry = chain
        .beacon_entries
        .get(&timelock_utc_key_scoped_state_key(&k1_id, unlock_secs))
        .unwrap();
    let BeaconNamespaceEntry::PublicTimelockKey { timelock_key: tl0 } = k0_entry else {
        panic!("expected K0 timelock");
    };
    let BeaconNamespaceEntry::PublicTimelockKey { timelock_key: tl1 } = k1_entry else {
        panic!("expected K1 timelock");
    };
    assert_eq!(tl0.master_key_id, None);
    assert_eq!(tl1.master_key_id, Some(ByteArray::new(k1_id)));
    let rec_sk0 =
        VetKdDerivedIdentityKeyV3::from_cbor_bytes(&chain.vetkd_mpk, &tl0.packed_sk_cbor).unwrap();
    let rec_sk1 =
        VetKdDerivedIdentityKeyV3::from_cbor_bytes(&k1_mpk, &tl1.packed_sk_cbor).unwrap();
    assert_eq!(
        vetkd_ibe_decrypt(&chain.vetkd_mpk, &rec_sk0, &ct_k0).unwrap(),
        b"legacy-k0-secret"
    );
    assert_eq!(
        vetkd_ibe_decrypt(&k1_mpk, &rec_sk1, &ct_k1).unwrap(),
        b"long-horizon-k1-secret"
    );
    // Cross-master decryption MUST fail!
    assert!(vetkd_ibe_decrypt(&k1_mpk, &rec_sk1, &ct_k0).is_err());
    assert!(vetkd_ibe_decrypt(&chain.vetkd_mpk, &rec_sk0, &ct_k1).is_err());
    assert!(k1_purpose.check_scope(&scope).is_ok());

    // Replay & cold restore verify bit-identical V8 roots.
    let expected_root = chain.v8_state_root();
    let exported_entries: Vec<([u8; 32], Vec<u8>)> = chain
        .export_full_state_delta()
        .to_kv_writes()
        .unwrap()
        .into_iter()
        .filter_map(|(k, v)| Some((k, v?)))
        .collect();
    let static_anchor = chain.export_genesis_static_anchor();
    let last_hdr = chain.last_block_header_hash;
    let fast_pk = chain.fast_consensus.pk.clone();

    chain.restore_ledger_snapshot(pre_snap).unwrap();
    for blk in &blocks {
        chain.replay_block(blk, &fast_pk).unwrap();
        assert_eq!(chain.v8_state_root(), blk.state_root);
    }
    assert_eq!(chain.v8_state_root(), expected_root);

    let (mut restored, _) = build_headless_test_chain(0x71E1_0C4B);
    restored
        .restore_from_state_entries(&static_anchor, last_hdr, exported_entries)
        .unwrap();
    assert_eq!(restored.v8_state_root(), expected_root);
    assert!(restored
        .beacon_entries
        .contains_key(&timelock_utc_state_key(unlock_secs)));
    assert!(restored
        .beacon_entries
        .contains_key(&timelock_utc_key_scoped_state_key(&k1_id, unlock_secs)));
    assert!(restored.vetkd_masters.contains_key(&k1_id));
}

#[test]
fn registered_master_signed_order_authorization_delivery_archive_and_replay() {
    exercise_registered_master(false, false);
}

#[test]
fn registered_beacon_with_exhausted_k0_settles_and_replays() {
    exercise_registered_master(true, false);
}

#[test]
fn qvsp_guarded_identity_delivery_after_deletion_and_historical_challenge() {
    exercise_registered_master(false, true);
}

fn exercise_registered_master(beacon: bool, app: bool) {
    use qtn_core::qvsp::{
        AppBlueprint, BondAccountingMode, CollectionDraft, CollectionPolicy, CollectionRef,
        GuardNode, MutationMode, NamespaceOwner, QvspAction, QvspRequest, SubjectRef, VerifyGuard,
    };
    use fips204::traits::Signer;
    use qtn_core::{
        p2p_node::sign_threshold_vote,
        pq_vetkd::{
            lifecycle::{MasterBudget, MasterLifecycleStatus, Purpose},
            protocol::{epoch_pair_commitment, Session},
            run_pq_vetkd_dkg_with_rho, run_quorum_distributed_sample_g, TransportKeyRef,
        },
        state_delta::{timelock_utc_key_scoped_state_key, VetKdMasterRecord},
        threshold::{Action, Command, RegisteredHold, Roster, VetKdAggregatedReceipt, VetKdPolicy},
    };
    use qtn_zk::threshold::hash;
    let (mut c, mut rng, genesis_shares) = headless_chain_with_shares(0x40c1);
    let utc = Purpose::UtcLong {
        first_year: 2027,
        span_years: 2,
        tiered: true,
    };
    if app {
        let mut start = c.export_ledger_snapshot();
        start.schedule_qvsp(1).unwrap();
        start.schedule_qvsp_q1(1).unwrap();
        start.schedule_qvsp_q2(1, false).unwrap();
        c.restore_ledger_snapshot(start).unwrap();
    }
    let purpose = if app {
        Purpose::Identity
    } else if beacon {
        Purpose::Beacon { first: 1 }
    } else {
        utc
    };
    let tau = utc.range().unwrap().unwrap().start;
    c.genesis_unix_ms = tau * 1000;
    c.last_block_timestamp_ms = c.genesis_unix_ms;
    c.beacon_window_blocks = if beacon { 3 } else { 0 };
    c.beacon_window_slots = 0;
    let (seeds, keys) = setup_2_of_4_l2_committee(&mut c, &mut rng);
    let genesis_key = c.vetkd_mpk.master_key_id().unwrap();
    let genesis_committee = c
        .committee_epochs
        .get_mut(&ThresholdKeySlot::VetKd)
        .unwrap();
    for (&id, rep) in &genesis_shares {
        genesis_committee.share_commitments.insert(
            id,
            rep.public_anchor.anchor_commitment(1, id).unwrap().into(),
        );
        for j in 1..id {
            genesis_committee.pair_versions.insert((j, id), 1);
            let root = epoch_pair_commitment(
                &c.chain_id,
                &genesis_key,
                1,
                (j, id),
                1,
                rep.prf_book.peer_seed(j).unwrap(),
            )
            .unwrap();
            genesis_committee
                .pairwise_seed_commitments
                .insert((j, id), root.into());
        }
    }
    let (alice, _, sk) =
        register_pq_account(&mut c, &mut rng, "alice", 5_000 * MICRO_QTN, MICRO_QTN);
    c.apply_system_op(SystemOp::FaucetCredit {
        account: alice,
        opening: None,
        add_bond_uqtn: 0,
        add_liquid_uqtn: 0,
        add_gas: 1_000,
    })
    .unwrap();
    c.pending_system_ops.clear();
    c.threshold_accounting.vetkd_policy = Some(VetKdPolicy::at_height(1).unwrap());
    c.threshold_accounting.signed_genesis = true;
    c.threshold_accounting.master.used = qtn_core::threshold::MASTER_LIMIT;
    c.threshold_accounting.ceremonies.insert(
        ThresholdKeySlot::VetKd,
        qtn_core::threshold::CeremonyState {
            active_epoch: 1,
            sequence: 1,
            passed_rotation: None,
        },
    );
    let randao_seed = [42; 32];
    let reveal = derive_randao_step(&randao_seed, &c.chain_id, alice, 0).0;
    let initial = compute_randao_commit(&c.chain_id, alice, 0, &reveal);
    c.accounts.get_mut(&alice).unwrap().randao_commit = initial.into();
    let books = setup_pairwise_prf_network(4, &mut rng);
    let (mpk, shares) =
        run_pq_vetkd_dkg_with_rho(1, 2, &[1, 2, 3, 4], 2, &books, *c.vetkd_mpk.rho_a, &mut rng)
            .unwrap();
    let key = mpk.master_key_id().unwrap();
    let anchors: BTreeMap<_, _> = shares
        .iter()
        .map(|(&id, sh)| {
            (
                id,
                sh.public_anchor.anchor_commitment(1, id).unwrap().into(),
            )
        })
        .collect();
    let pair_roots = [(1, 2), (1, 3), (2, 3), (1, 4), (2, 4), (3, 4)]
        .map(|(i, j)| {
            (
                (i, j),
                epoch_pair_commitment(
                    &c.chain_id,
                    &key,
                    1,
                    (i, j),
                    1,
                    books[&i].peer_seed(j).unwrap(),
                )
                .unwrap()
                .into(),
            )
        })
        .into_iter()
        .collect();
    let budget = MasterBudget::prepare(key.into(), purpose).unwrap();
    let rec = VetKdMasterRecord {
        master_key_id: key.into(),
        generation: 1,
        purpose,
        status: MasterLifecycleStatus::Active,
        plan_id: [1; 32].into(),
        activated_height: 1,
        activated_epoch: 1,
        mpk: mpk.clone(),
        anchor_commitments: anchors.clone(),
        budget: budget.clone(),
        epoch_slots_used: BTreeMap::new(),
        epoch_pool_capacity: [(1, 2)].into(),
        pair_commitments: pair_roots,
        prior_anchor_generations: BTreeMap::new(),
        retired_effective_height: None,
        authority: None,
    };
    let h = QuantumTrustChain::vetkd_master_readiness_digest(&c.chain_id, &rec).unwrap();
    let signatures = [1, 2]
        .map(|i| {
            (
                i,
                ByteBuf::from(
                    ml_dsa_65::KG::keygen_from_seed(&seeds[&i])
                        .1
                        .try_sign(&h, b"QTN-VETKD-MASTER-READY-SIG-V1")
                        .unwrap()
                        .to_vec(),
                ),
            )
        })
        .into_iter()
        .collect();
    if beacon {
        c.set_beacon_l1_validators([alice]);
    }
    let start = c.export_ledger_snapshot();
    let next = |c: &mut QuantumTrustChain,
                ops: Vec<SystemOp>,
                txs: Vec<qtn_core::chain_kernel::SignedPasskeyTx>| {
        let h = c.height + 1;
        let randao = derive_randao_step(
            &randao_seed,
            &c.chain_id,
            alice,
            c.accounts[&alice].randao_nonce,
        );
        let projected = if !ops.is_empty() || !txs.is_empty() {
            let before = c.v8_state_root();
            let candidate = c
                .prepare_simplex_block_speculative_with_randao(
                    alice,
                    h,
                    c.genesis_unix_ms + h * 2000,
                    h,
                    [h as u8; 32],
                    Some(randao),
                    ops.clone(),
                    txs.clone(),
                    true,
                )
                .unwrap();
            assert_eq!(
                c.v8_state_root(),
                before,
                "speculation changed the committed tip"
            );
            candidate
                .state_delta()
                .vetkd_masters
                .get(&key)
                .cloned()
                .flatten()
        } else {
            None
        };
        let block = c
            .execute_simplex_block_with_randao(
                alice,
                h,
                c.genesis_unix_ms + h * 2000,
                h,
                [h as u8; 32],
                Some(randao),
                ops,
                txs,
            )
            .unwrap();
        if let Some(master) = projected {
            assert_eq!(master, c.vetkd_masters[&key]);
        }
        block
    };
    let target = CollectionRef {
        ns_owner: NamespaceOwner::Account {
            owner_account: alice,
        },
        collection_slug: "docs".into(),
        expected_instance_id: 1,
        expected_policy_seq: 1,
    };
    let app_tx = |nonce, target, action| {
        let request = QvspRequest {
            target,
            action,
            projection: Default::default(),
            read_collections: vec![],
            max_debit_gas: 100,
        };
        sign_passkey_tx(
            alice,
            "alice",
            nonce,
            SystemPrimitivePayload::Qvsp {
                request: Box::new(request),
            },
            Some(&sk),
            None,
        )
    };
    let scope = if app {
        VetKdIdentityScope::from(target.clone())
    } else if beacon {
        VetKdIdentityScope::BeaconRound { round: 1 }
    } else {
        VetKdIdentityScope::TimeLockUnixSec {
            unlock_unix_secs: tau,
        }
    };
    let tag = scope.canonical_scope_for_chain(&c.chain_id);
    let sub = if app {
        "team/doc"
    } else if beacon {
        "seed"
    } else {
        "public"
    };
    let (tpk, tsk) = if app {
        qtn_core::pq_vetkd::generate_transport_keypair(&mut rng)
    } else {
        derive_public_transport_keypair(&c.chain_id, &tag, sub)
    };
    let plaintext: &[u8] = if beacon {
        &[17; 32]
    } else {
        b"online delivery"
    };
    let mut ct = pq_vetkd_encrypt(&mpk, &tag, sub, plaintext, &mut rng);
    let register = SystemOp::RegisterVetKdMaster {
        master_record: rec,
        readiness_signatures: signatures,
    };
    let mut blocks = Vec::new();
    if beacon {
        blocks.push(next(&mut c, vec![register], vec![]));
        assert_eq!(*c.beacon_master_for_round(1).unwrap().master_key_id, key);
        let seed = |ct| SystemOp::SubmitBeaconSeed {
            round: 1,
            account: alice,
            ciphertext: ct,
        };
        assert!(c
            .apply_system_op(seed(ct.clone()))
            .unwrap_err()
            .contains("BEACON_SEED_MASTER_MISMATCH"));
        ct = qtn_core::pq_vetkd::ValidatedVetKdMpk::try_new(mpk.clone())
            .unwrap()
            .encrypt_registered_beacon_seed(&c.chain_id, 1, &[17; 32], &mut rng)
            .unwrap();
        blocks.push(next(&mut c, vec![seed(ct.clone())], vec![]));
        let change = SystemOp::TransitionVetKdMasterStatus {
            target_master_key_id: key.into(),
            new_status: MasterLifecycleStatus::ExtractOnly { sunset_height: 200 },
            height: c.height + 1,
            readiness_signatures: Default::default(),
        };
        assert!(c
            .apply_system_op(change)
            .unwrap_err()
            .contains("BEACON_MASTER_ROUND_IN_PROGRESS"));
        blocks.push(next(&mut c, vec![], vec![]));
    } else {
        let mut txs = vec![];
        if app {
            let doc = CollectionDraft {
                slug: "docs".into(),
                mutation_mode: MutationMode::MonotonicSeq,
                bond_mode: BondAccountingMode::RecordCreatorPayer,
                initial_vault_gas: 0,
                max_record_bytes: 4096,
                policy: CollectionPolicy {
                    write: VerifyGuard::owner(alice),
                    revoke_or_delete: Some(VerifyGuard::owner(alice)),
                    veto: None,
                    vetkd_read_guard: Some(VerifyGuard {
                        nodes: vec![
                            GuardNode::CallerMatches {
                                subject: SubjectRef::PinnedAccount { account: alice },
                            },
                            GuardNode::DepRecordActive {
                                dep_idx: 0,
                                expected_ns_owner: None,
                                expected_collection_slug: "docs".into(),
                                expected_instance_id: 0,
                                expected_policy_seq: 0,
                                pinned_record_key: Some(b"disabled".to_vec().into()),
                                expected_schema_id: None,
                            },
                            GuardNode::Not { child: 1 },
                            GuardNode::AllOf {
                                children: vec![0, 2],
                            },
                        ],
                    }),
                },
            };
            txs.push(app_tx(
                1,
                CollectionRef {
                    expected_instance_id: 0,
                    expected_policy_seq: 0,
                    ..target.clone()
                },
                QvspAction::ApplyAppBlueprint {
                    blueprint: AppBlueprint {
                        collections: vec![doc],
                        initial_records: vec![],
                    },
                },
            ));
        }
        let tx = sign_passkey_tx(
            alice,
            "alice",
            if app { 2 } else { 1 },
            SystemPrimitivePayload::DeriveVetKdByKey {
                app_read_deps: if app {
                    vec![target
                        .record_key(qtn_core::qvsp::FORMAL_SLOT, b"disabled")
                        .unwrap()
                        .into()]
                } else {
                    vec![]
                },
                master_key_id: key.into(),
                scope: scope.clone(),
                sub_identity: if app { sub.into() } else { String::new() },
                transport: if app {
                    TransportKeyRef::Inline { tpk: tpk.clone() }
                } else {
                    TransportKeyRef::PublicDeterministic
                },
            },
            Some(&sk),
            None,
        );
        assert_eq!(tx.split_witness().0.tx_id(), tx.signing_digest());
        if app {
            let mut other = tx.clone();
            let SystemPrimitivePayload::DeriveVetKdByKey { app_read_deps, .. } = &mut other.payload
            else {
                unreachable!()
            };
            app_read_deps.clear();
            assert_ne!(other.signing_digest(), tx.signing_digest());
        }
        txs.push(tx);
        blocks.push(next(&mut c, vec![register], txs));
    }
    let call = c.pending_syscalls[0].clone();
    let e = call.execution().unwrap();
    assert_eq!(e.context.key_id.as_slice(), key);
    if app {
        assert_eq!(
            call.app_derivation(&c.chain_id)
                .unwrap()
                .unwrap()
                .deps
                .len(),
            1
        );
    }
    assert_eq!(
        e.registered_hold,
        Some(if app {
            RegisteredHold::NewIdentity
        } else if beacon {
            RegisteredHold::Scheduled
        } else {
            RegisteredHold::Pooled
        })
    );
    assert_eq!(c.vetkd_masters[&key].budget.pending, 5);
    assert_eq!(
        c.vetkd_masters[&key].budget.retry_pool,
        budget.retry_pool - if beacon || app { 0 } else { 4 }
    );
    let k0 = c.threshold_accounting.clone();
    assert_eq!(k0.vetkd_budget().unwrap().unwrap().pending, 0);
    let st = c.vetkd_masters[&key]
        .order_committee(&c.committee_epochs[&ThresholdKeySlot::VetKd])
        .unwrap();
    let ids = vec![1, 2];
    let roster = Roster {
        state: &st,
        registrations: &c.l2_signers,
    };
    let auth = e
        .authorization(&roster, &(&ids, roster.pair_root().unwrap()))
        .unwrap();
    let votes = |stage: &str, msg: &[u8; 32]| {
        [1, 2]
            .map(|i| {
                (
                    i,
                    sign_threshold_vote(
                        i,
                        stage,
                        msg,
                        &ml_dsa_65::KG::keygen_from_seed(&seeds[&i]).1.into_bytes(),
                    )
                    .unwrap(),
                )
            })
            .into_iter()
            .collect()
    };
    let cmd = |action| SystemOp::Threshold {
        command: Command {
            call_id: call.call_id(),
            action,
        },
    };
    let authorize = cmd(Action::AuthorizeVetKdAttempt {
        signers: ids.clone(),
        votes: votes("AuthorizeVetKdAttempt", &auth.authorization_id),
    });
    let delete = || app_tx(3, target.clone(), QvspAction::DeleteAppCollection);
    if app {
        let before = c.export_ledger_snapshot();
        next(&mut c, vec![], vec![delete()]);
        let h = c.height + 1;
        let err = c
            .execute_simplex_block_with_randao(
                alice,
                h,
                c.genesis_unix_ms + h * 2000,
                h,
                [h as u8; 32],
                Some(derive_randao_step(
                    &randao_seed,
                    &c.chain_id,
                    alice,
                    c.accounts[&alice].randao_nonce,
                )),
                vec![authorize.clone()],
                vec![],
            )
            .unwrap_err();
        assert!(err.contains("missing application collection"), "{err}");
        c.restore_ledger_snapshot(before).unwrap();
    }
    blocks.push(next(&mut c, vec![authorize], vec![]));
    let pending = c.export_ledger_snapshot();
    c.restore_ledger_snapshot(pending.clone()).unwrap();
    let mut bad_source = pending.clone();
    let qtn_core::chain_kernel::QueuedThresholdSyscall::VetKdDerive {
        execution: Some(bad_execution), ..
    } = &mut bad_source.pending_syscalls[0]
    else {
        panic!("expected a pending derivation")
    };
    bad_execution.registered_hold = Some(RegisteredHold::Recovery);
    assert!(c.restore_ledger_snapshot(bad_source).is_err());
    let mut bad = pending.clone();
    bad.vetkd_masters[0].budget.pending += 1;
    assert!(c.restore_ledger_snapshot(bad).is_err());
    let d = c.pending_syscalls[0]
        .execution()
        .unwrap()
        .derivation
        .clone()
        .unwrap();
    assert_eq!((d.slot_id, d.use_index), (0, 1));
    let session = Session {
        chain: &c.chain_id,
        epoch: 1,
        sid: d.session_id,
        use_index: 1,
        slot_id: 0,
        decision: hash("VetKdDecision", &d).unwrap(),
        request: *e.context.request_digest,
        signers: &ids,
        master: &mpk,
        scope: &tag,
        identity: sub,
        ct: None,
        tpk: &tpk,
        versions: &st.pair_versions,
    };
    let (delta, _) =
        run_quorum_distributed_sample_g(&shares, &ids, d.session_id, 0, &tag, sub, &mut rng)
            .unwrap();
    let contributions: Vec<_> = ids
        .iter()
        .map(|i| {
            session
                .check_local_roots(&shares[i], &st.pairwise_seed_commitments)
                .unwrap();
            session
                .contribute(
                    &shares[i],
                    &delta,
                    &ml_dsa_65::KG::keygen_from_seed(&seeds[i]).1.into_bytes(),
                )
                .unwrap()
        })
        .collect();
    let aggregate = session.aggregate(&contributions, &keys, &anchors).unwrap();
    let identity =
        client_recover_and_verify_identity_key(&mpk, &tsk, &tag, sub, &aggregate).unwrap();
    assert_eq!(vetkd_ibe_decrypt(&mpk, &identity, &ct).unwrap(), plaintext);
    if app {
        let verified = qtn_core::pq_vetkd::ValidatedVetKdMpk::try_new(mpk.clone()).unwrap();
        let envelope = verified
            .seal(&c.chain_id, scope.clone(), sub, plaintext, &mut rng)
            .unwrap();
        assert_eq!(
            verified.open(&c.chain_id, &identity, envelope).unwrap(),
            plaintext
        );
        // Release happened under a live grant. The aggregate can settle after deletion.
        blocks.push(next(&mut c, vec![], vec![delete()]));
        assert!(c.app_row(&target.key().unwrap()).is_none());
        c.restore_ledger_snapshot(c.export_ledger_snapshot())
            .unwrap();
    }
    let output_digests: BTreeMap<_, _> = contributions
        .iter()
        .map(|c| (c.node, c.claim().unwrap().output_digest))
        .collect();
    let contributions_root = ByteArray::new(hash("VetKdContributions", &contributions).unwrap());
    let sig_hash = hash(
        "VetKdAggregatedReceipt",
        &(&d, contributions_root, &output_digests, &aggregate),
    )
    .unwrap();
    blocks.push(next(
        &mut c,
        vec![cmd(Action::DeliverVetKdReceipt {
            derivation: VetKdAggregatedReceipt {
                aggregate,
                contributions_root,
                output_digests,
                witnesses: votes("VetKdAggregatedReceipt", &sig_hash),
            },
        })],
        vec![],
    ));
    assert!(c.pending_syscalls.is_empty());
    if beacon {
        // Settlement restored the entire unused hold and opened the original seed under K1.
        assert_eq!(c.threshold_accounting, k0);
        let budget1 = &c.vetkd_masters[&key].budget;
        assert_eq!(
            (budget1.used, budget1.pending, budget1.scheduled),
            (1, 0, budget.scheduled - 5)
        );
        let BeaconNamespaceEntry::StrongBeacon {
            strong_beacon: settled,
        } = &c.beacon_entries[&qtn_core::state_delta::beacon_round_state_key(1)]
        else {
            panic!("missing round")
        };
        let settled = settled.clone();
        assert_eq!(settled.master_key_id, Some(key.into()));
        assert_eq!(settled.contributor_count, 1);
        assert!(!settled.weak && settled.slashed_contributors.is_empty());
        assert!(c.beacon_buffer.is_empty());
        let digest = c.latest_strong_beacon;
        let end = c.v8_state_root();
        c.restore_ledger_snapshot(start.clone()).unwrap();
        let old_head = c.latest_strong_beacon;
        for block in &blocks {
            c.replay_simplex_block(block).unwrap();
            assert_eq!(c.v8_state_root(), block.state_root);
        }
        c.restore_ledger_snapshot(start).unwrap();
        for block in &blocks {
            let header = if block.height == settled.resolved_height {
                block.to_standalone_simplex_header(digest, 1, Some(settled.clone()))
            } else {
                block.to_standalone_simplex_header(old_head, 0, None)
            };
            let cold = qtn_core::block::StoredCanonicalBlock::from_finalized(
                header,
                block,
                "registered beacon",
            );
            c.replay_canonical_block(&cold, None).unwrap();
        }
        assert_eq!(c.v8_state_root(), end);

        // An ExtractOnly Beacon master no longer routes active rounds; retiring it
        // after sunset must succeed even while K0 has buffered seeds for round 2.
        let sign_status = |chain_id: &str, status: MasterLifecycleStatus, height: u64| {
            let digest = QuantumTrustChain::vetkd_master_status_transition_digest(
                chain_id, &key, status, height,
            )
            .unwrap();
            let sigs = [1, 2]
                .map(|i| {
                    (
                        i,
                        ByteBuf::from(
                            ml_dsa_65::KG::keygen_from_seed(&seeds[&i])
                                .1
                                .try_sign(&digest, b"QTN-VETKD-MASTER-STATUS-SIG-V1")
                                .unwrap()
                                .to_vec(),
                        ),
                    )
                })
                .into_iter()
                .collect();
            SystemOp::TransitionVetKdMasterStatus {
                target_master_key_id: key.into(),
                new_status: status,
                height,
                readiness_signatures: sigs,
            }
        };
        let sunset_h = c.height + 2;
        let to_extract_only = sign_status(
            &c.chain_id,
            MasterLifecycleStatus::ExtractOnly {
                sunset_height: sunset_h,
            },
            c.height + 1,
        );
        next(&mut c, vec![to_extract_only], vec![]);
        assert!(c.beacon_master_for_round(2).is_none());
        let r2_scope = VetKdIdentityScope::BeaconRound { round: 2 }
            .canonical_scope_for_chain(&c.chain_id);
        let k0_seed = pq_vetkd_encrypt(&c.vetkd_mpk, &r2_scope, "seed", &[29; 32], &mut rng);
        next(
            &mut c,
            vec![SystemOp::SubmitBeaconSeed {
                round: 2,
                account: alice,
                ciphertext: k0_seed,
            }],
            vec![],
        );
        assert!(c.beacon_buffer.contains_key(&(2, alice)));
        let retire_op = sign_status(
            &c.chain_id,
            MasterLifecycleStatus::Retired {
                retired_height: sunset_h,
            },
            sunset_h,
        );
        let preflight = c.capture_beacon_op_preflight(&retire_op).unwrap();
        preflight.verify(&retire_op).unwrap();
        next(&mut c, vec![retire_op], vec![]);
        assert_eq!(
            c.vetkd_masters[&key].status,
            MasterLifecycleStatus::Retired {
                retired_height: sunset_h,
            }
        );
        assert!(c.beacon_buffer.contains_key(&(2, alice)));
        return;
    }
    let (derivation_anchor, aggregate_digest) = c
        .threshold_history
        .iter()
        .find_map(|(_, record)| match &record.body {
            qtn_core::threshold_history::EvidenceRecord::VetKdDelivery {
                derivation_anchor,
                aggregate_digest,
                ..
            } => Some((*derivation_anchor, *aggregate_digest)),
            _ => None,
        })
        .unwrap();
    let qtn_core::chain_kernel::ThresholdSyscallReceipt::VetKdDerived {
        aggregated_share,
        delivery_epoch: Some(delivery_epoch),
        ..
    } = &c.completed_receipts[&call.call_id()]
    else {
        panic!("expected a delivered key")
    };
    assert_eq!(delivery_epoch.master_key_id, d.attempt.order.key_id);
    assert_eq!(delivery_epoch.epoch, d.attempt.exec_epoch);
    assert_eq!(delivery_epoch.roster_root, d.attempt.roster_root);
    assert_eq!((delivery_epoch.threshold, delivery_epoch.members), (2, 4));
    let input = qtn_core::pq_vetkd::protocol::ShareInput::from_call(&call, &d).unwrap();
    assert_eq!(
        qtn_core::threshold_history::verify_vetkd_invalid_delivery_refund_proof(
            &c.chain_id,
            c.height,
            &c.threshold_history,
            derivation_anchor,
            aggregate_digest,
            &c.vetkd_mpk,
            &input,
            aggregated_share,
            &tsk.to_cbor_bytes().unwrap(),
        )
        .unwrap_err(),
        "VETKD_DELIVERED_AGGREGATE_IS_VALID",
    );
    assert_eq!(c.threshold_accounting, k0);
    let b = &c.vetkd_masters[&key].budget;
    if app {
        assert_eq!((b.used, b.pending, b.pending_new), (1, 0, 0));
        assert!(!c
            .beacon_entries
            .contains_key(&timelock_utc_key_scoped_state_key(&key, tau)));
        let delivery_anchor = qtn_core::threshold_history::vetkd_delivery_anchor_id(
            derivation_anchor,
            contributions_root,
        )
        .unwrap();
        let challenge = sign_passkey_tx(
            alice,
            "alice",
            4,
            SystemPrimitivePayload::ChallengeDeliveredVetKd { delivery_anchor },
            Some(&sk),
            None,
        );
        blocks.push(next(&mut c, vec![], vec![challenge]));
        assert!(c
            .threshold_history
            .open_vetkd_challenge_ids()
            .any(|id| id == &delivery_anchor));
    } else {
        assert_eq!(
            (b.used, b.pending, b.scheduled, b.retry_pool),
            (1, 0, budget.scheduled - 1, budget.retry_pool)
        );
        let archive = &c.beacon_entries[&timelock_utc_key_scoped_state_key(&key, tau)];
        let BeaconNamespaceEntry::PublicTimelockKey { timelock_key } = archive else {
            panic!("missing archive")
        };
        assert_eq!(timelock_key.master_key_id, Some(key.into()));
        assert_eq!(
            timelock_key.packed_sk_cbor.as_slice(),
            identity.to_compact_cbor_bytes().unwrap()
        );
        assert!(!c.beacon_entries.contains_key(&timelock_utc_state_key(tau)));
    }
    let anchor = c.export_genesis_static_anchor();
    let final_root = c.v8_state_root();
    c.restore_from_state_entries(
        &anchor,
        c.last_block_header_hash,
        c.build_standalone_v8_kv_map().unwrap(),
    )
    .unwrap();
    assert_eq!(c.v8_state_root(), final_root);
    c.restore_ledger_snapshot(start.clone()).unwrap();
    for block in &blocks {
        c.replay_simplex_block(block).unwrap();
        assert_eq!(c.v8_state_root(), block.state_root);
    }
    c.restore_ledger_snapshot(start).unwrap();
    for block in &blocks {
        let header = block.to_standalone_simplex_header(c.latest_strong_beacon, 0, None);
        let cold = qtn_core::block::StoredCanonicalBlock::from_finalized(
            header,
            block,
            "registered master",
        );
        c.replay_canonical_block(&cold, None).unwrap();
        assert_eq!(c.v8_state_root(), block.state_root);
    }
    // An interrupted authorized delivery must not charge another UTC instant's scheduled reserve.
    c.restore_ledger_snapshot(pending).unwrap();
    let expiry = c.pending_syscalls[0]
        .execution()
        .unwrap()
        .context
        .expires_at_height;
    while c.height < expiry {
        next(&mut c, vec![], vec![]);
    }
    assert!(c.pending_syscalls.is_empty());
    if app {
        assert_eq!(c.accounts[&alice].received_gas, 40);
        assert_eq!(c.vetkd_masters[&key].budget.pending, 0);
        return;
    }
    assert!(c
        .beacon_entries
        .contains_key(&qtn_core::state_delta::spent_pulse_state_key(&key, tau)));
    let retry = sign_passkey_tx(
        alice,
        "alice",
        2,
        SystemPrimitivePayload::DeriveVetKdByKey {
            app_read_deps: vec![],
            master_key_id: key.into(),
            scope,
            sub_identity: "public".into(),
            transport: TransportKeyRef::PublicDeterministic,
        },
        Some(&sk),
        None,
    );
    next(&mut c, vec![], vec![retry]);
    assert_eq!(
        c.pending_syscalls[0].execution().unwrap().registered_hold,
        Some(RegisteredHold::Free)
    );
    assert_eq!(c.vetkd_masters[&key].budget.scheduled, budget.scheduled - 1);
}

fn handover_key(
    chain: &str,
    challenge: &[u8; 32],
    shares: &std::collections::BTreeMap<u32, qtn_core::pq_vetkd::ReplicaVetKdShare>,
    rng: &mut ChaCha20Rng,
) -> qtn_core::pq_vetkd::PackedVetKdIdentityKeyV3 {
    use qtn_core::pq_vetkd::*;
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

#[test]
fn multi_master_directory_lifecycle_batch_handover_light_client_and_replay() {
    use fips204::traits::Signer;
    use qtn_core::light_client::{verify_vetkd_directory_json, verify_vetkd_master_json};
    use qtn_core::pq_vetkd::lifecycle::{MasterBudget, MasterLifecycleStatus, Purpose};
    use qtn_core::pq_vetkd::run_pq_vetkd_dkg_with_rho;
    use qtn_core::state_delta::{
        vetkd_directory_state_key, vetkd_master_state_key, VetKdMasterRecord,
    };

    let (mut chain, mut rng) = build_headless_test_chain(0x5A5E_0005);
    let genesis_ms = 1_780_000_000_000u64;
    chain.genesis_unix_ms = genesis_ms;
    chain.last_block_timestamp_ms = genesis_ms;
    chain.beacon_window_blocks = 0;
    chain.beacon_window_slots = 0;

    let (l2_seeds, _) = setup_2_of_4_l2_committee(&mut chain, &mut rng);
    let rho = *chain.vetkd_mpk.rho_a;
    let chain_id_for_master = chain.chain_id.clone();
    let prf_e1 = setup_pairwise_prf_network(4, &mut rng);

    let sign_quorum = |digest: &[u8; 32], domain: &[u8]| -> BTreeMap<u32, ByteBuf> {
        let mut sigs = BTreeMap::new();
        for nid in [1u32, 2] {
            let (_, sk) = ml_dsa_65::KG::keygen_from_seed(&l2_seeds[&nid]);
            sigs.insert(
                nid,
                ByteBuf::from(sk.try_sign(digest, domain).unwrap().to_vec()),
            );
        }
        sigs
    };
    let make_master = |gen: u64,
                       purpose: Purpose,
                       activated_height: u64,
                       rho_val: [u8; 32],
                       r: &mut ChaCha20Rng| {
        let (mpk, shares) =
            run_pq_vetkd_dkg_with_rho(1, 2, &[1, 2, 3, 4], 2, &prf_e1, rho_val, r).unwrap();
        let kid = mpk.master_key_id().unwrap();
        let anchors: BTreeMap<u32, ByteArray<32>> = shares
            .iter()
            .map(|(&nid, sh)| {
                (
                    nid,
                    ByteArray::new(sh.public_anchor.anchor_commitment(1, nid).unwrap()),
                )
            })
            .collect();
        let pair_roots: BTreeMap<_, _> = [(1, 2), (1, 3), (2, 3), (1, 4), (2, 4), (3, 4)]
            .into_iter()
            .map(|(i, j)| {
                (
                    (i, j),
                    qtn_core::pq_vetkd::protocol::epoch_pair_commitment(
                        &chain_id_for_master,
                        &kid,
                        1,
                        (i, j),
                        1,
                        prf_e1[&i].peer_seed(j).unwrap(),
                    )
                    .unwrap()
                    .into(),
                )
            })
            .collect();
        let rec = VetKdMasterRecord {
            master_key_id: ByteArray::new(kid),
            generation: gen,
            purpose,
            status: MasterLifecycleStatus::Active,
            mpk,
            budget: MasterBudget::prepare(kid.into(), purpose).unwrap(),
            activated_epoch: 1,
            activated_height,
            anchor_commitments: anchors,
            epoch_slots_used: BTreeMap::new(),
            epoch_pool_capacity: [(1, 64)].into(),
            pair_commitments: pair_roots,
            prior_anchor_generations: BTreeMap::new(),
            retired_effective_height: None,
            authority: None,
            plan_id: ByteArray::new([gen as u8; 32]),
        };
        (kid, rec, shares)
    };

    let pre_snap = chain.export_ledger_snapshot();
    let mut blocks = Vec::new();

    // 1. Register K1 (30-year tiered UtcLong) and K2 (Identity gen 2).
    let next_h = chain.next_block_height().unwrap();
    let (k1_id, k1_rec, k1_shares) = make_master(
        1,
        Purpose::UtcLong {
            first_year: 2027,
            span_years: 30,
            tiered: true,
        },
        next_h,
        rho,
        &mut rng,
    );
    let (k2_id, k2_rec, k2_shares) = make_master(2, Purpose::Identity, next_h, rho, &mut rng);

    // A smaller active pool must not invalidate past attempts on replay.
    let mut history = k1_rec.clone();
    history.activated_epoch = 2;
    history.budget.used = 100;
    history.epoch_slots_used.insert(1, 100);
    history.epoch_pool_capacity = [(1, 128), (2, 64)].into();
    assert_eq!(history.pool_capacity(), 64);
    let view = history.order_accounting(&chain.threshold_accounting);
    assert_eq!(view.vetkd_epoch_capacity[&1], 128);
    assert_eq!(view.vetkd_epoch_capacity[&2], 64);
    let decode = |record: &qtn_core::state_delta::VetKdMasterRecord| {
        use qtn_core::state_delta::{decode_state_db_entry, encode_vetkd_master_value, vetkd_master_state_key};
        decode_state_db_entry(&vetkd_master_state_key(&record.master_key_id), &encode_vetkd_master_value(record).unwrap())
    };
    decode(&history).unwrap();
    history.epoch_pool_capacity.insert(1, 99);
    assert!(decode(&history).is_err());

    let mut malformed = k1_rec.clone();
    malformed.retired_effective_height = Some(42);
    let bad = SystemOp::RegisterVetKdMaster {
        master_record: malformed,
        readiness_signatures: BTreeMap::new(),
    };
    assert_eq!(
        chain
            .capture_beacon_op_preflight(&bad)
            .unwrap()
            .verify(&bad)
            .unwrap_err(),
        "INVALID_INITIAL_VETKD_EPOCH_SLOTS"
    );
    assert_eq!(
        chain.apply_system_op(bad).unwrap_err(),
        "INVALID_INITIAL_VETKD_EPOCH_SLOTS"
    );

    let d1 = QuantumTrustChain::vetkd_master_readiness_digest(&chain.chain_id, &k1_rec).unwrap();
    let d2 = QuantumTrustChain::vetkd_master_readiness_digest(&chain.chain_id, &k2_rec).unwrap();
    chain
        .apply_system_op(SystemOp::RegisterVetKdMaster {
            master_record: k1_rec,
            readiness_signatures: sign_quorum(&d1, b"QTN-VETKD-MASTER-READY-SIG-V1"),
        })
        .unwrap();
    chain
        .apply_system_op(SystemOp::RegisterVetKdMaster {
            master_record: k2_rec,
            readiness_signatures: sign_quorum(&d2, b"QTN-VETKD-MASTER-READY-SIG-V1"),
        })
        .unwrap();
    blocks.push(
        chain
            .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![])
            .unwrap(),
    );

    let dir = chain.vetkd_directory.as_ref().unwrap();
    assert_eq!(dir.entries.len(), 2);
    assert_eq!(dir.active_identity_key, Some(ByteArray::new(k2_id)));

    // 2. Reject overlapping UTC range, premature Identity switch, and mismatched rho_a!
    let next_h2 = chain.next_block_height().unwrap();
    let (_, overlap_rec, _) = make_master(
        3,
        Purpose::Utc { first_year: 2030 },
        next_h2,
        rho,
        &mut rng,
    );
    let do_ov =
        QuantumTrustChain::vetkd_master_readiness_digest(&chain.chain_id, &overlap_rec).unwrap();
    assert_eq!(
        chain
            .apply_system_op(SystemOp::RegisterVetKdMaster {
                master_record: overlap_rec,
                readiness_signatures: sign_quorum(&do_ov, b"QTN-VETKD-MASTER-READY-SIG-V1"),
            })
            .unwrap_err(),
        "OVERLAPPING_VETKD_MASTER_RANGE"
    );

    let (_, mut stale, _) =
        make_master(1, Purpose::Utc { first_year: 2058 }, next_h2, rho, &mut rng);
    let valid = QuantumTrustChain::vetkd_master_readiness_digest(&chain.chain_id, &stale).unwrap();
    assert_eq!(
        chain
            .apply_system_op(SystemOp::RegisterVetKdMaster {
                master_record: stale.clone(),
                readiness_signatures: sign_quorum(&valid, b"QTN-VETKD-MASTER-READY-SIG-V1")
            })
            .unwrap_err(),
        "STALE_VETKD_DIRECTORY"
    );
    stale.generation = 7;
    stale.purpose = Purpose::Utc { first_year: 2023 };
    stale.budget = MasterBudget::prepare(stale.master_key_id, stale.purpose).unwrap();
    let valid = QuantumTrustChain::vetkd_master_readiness_digest(&chain.chain_id, &stale).unwrap();
    assert_eq!(
        chain
            .apply_system_op(SystemOp::RegisterVetKdMaster {
                master_record: stale,
                readiness_signatures: sign_quorum(&valid, b"QTN-VETKD-MASTER-READY-SIG-V1")
            })
            .unwrap_err(),
        "OVERLAPPING_VETKD_MASTER_RANGE"
    );

    let (k3_id, k3_rec, k3_shares) = make_master(3, Purpose::Identity, next_h2, rho, &mut rng);
    let d3 = QuantumTrustChain::vetkd_master_readiness_digest(&chain.chain_id, &k3_rec).unwrap();
    assert_eq!(
        chain
            .apply_system_op(SystemOp::RegisterVetKdMaster {
                master_record: k3_rec.clone(),
                readiness_signatures: sign_quorum(&d3, b"QTN-VETKD-MASTER-READY-SIG-V1"),
            })
            .unwrap_err(),
        "PREMATURE_IDENTITY_MASTER_SWITCH"
    );

    let mut bad_rho = rho;
    bad_rho[0] ^= 0xFF;
    let (_, bad_rho_rec, _) = make_master(
        4,
        Purpose::Height {
            start: 1000,
            end: 2000,
        },
        next_h2,
        bad_rho,
        &mut rng,
    );
    let d_bad =
        QuantumTrustChain::vetkd_master_readiness_digest(&chain.chain_id, &bad_rho_rec).unwrap();
    assert_eq!(
        chain
            .apply_system_op(SystemOp::RegisterVetKdMaster {
                master_record: bad_rho_rec,
                readiness_signatures: sign_quorum(&d_bad, b"QTN-VETKD-MASTER-READY-SIG-V1"),
            })
            .unwrap_err(),
        "VETKD_MASTER_KEY_OR_RHO_MISMATCH"
    );

    // 3. Unauthorized status transition MUST fail; quorum-signed Active -> ExtractOnly succeeds,
    //    allowing K3 (Identity gen 3) to register as the new active identity master!
    let sunset_h = next_h2 + 2;
    let extract_only = MasterLifecycleStatus::ExtractOnly {
        sunset_height: sunset_h,
    };
    assert!(chain
        .apply_system_op(SystemOp::TransitionVetKdMasterStatus {
            target_master_key_id: ByteArray::new(k2_id),
            new_status: extract_only,
            height: next_h2,
            readiness_signatures: BTreeMap::new(),
        })
        .unwrap_err()
        .contains("VETKD_COMMITTEE_QUORUM_INSUFFICIENT"));

    let t_digest = QuantumTrustChain::vetkd_master_status_transition_digest(
        &chain.chain_id,
        &k2_id,
        extract_only,
        next_h2,
    )
    .unwrap();
    chain
        .apply_system_op(SystemOp::TransitionVetKdMasterStatus {
            target_master_key_id: ByteArray::new(k2_id),
            new_status: extract_only,
            height: next_h2,
            readiness_signatures: sign_quorum(&t_digest, b"QTN-VETKD-MASTER-STATUS-SIG-V1"),
        })
        .unwrap();
    // K2 in ExtractOnly is still permitted for extraction!
    let id_scope = VetKdIdentityScope::AccountPrivate {
        owner: AccountId::from_bytes([7; 16]),
    };
    assert!(chain
        .resolve_vetkd_master_for_extraction(&k2_id, &id_scope)
        .is_ok());

    // Now K3 can activate as Identity gen 3!
    chain
        .apply_system_op(SystemOp::RegisterVetKdMaster {
            master_record: k3_rec,
            readiness_signatures: sign_quorum(&d3, b"QTN-VETKD-MASTER-READY-SIG-V1"),
        })
        .unwrap();
    blocks.push(
        chain
            .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![])
            .unwrap(),
    );
    assert_eq!(
        chain.vetkd_directory.as_ref().unwrap().active_identity_key,
        Some(ByteArray::new(k3_id))
    );
    assert_eq!(chain.vetkd_directory.as_ref().unwrap().entries.len(), 3);

    // This is the last head at which the next block can extract under the old master.
    let app_scope = VetKdIdentityScope::AppStateGuarded {
        ns_owner: qtn_core::qvsp::NamespaceOwner::Account {
            owner_account: AccountId::from_bytes([7; 16]),
        },
        collection_slug: "docs".into(),
        expected_instance_id: 2,
        expected_policy_seq: 1,
    };
    let old = chain
        .resolve_vetkd_master_for_extraction(&k2_id, &app_scope)
        .unwrap();
    assert_eq!(old.master_key_id.as_slice(), k2_id);
    let mut original = build_standalone_proof_bundle(&chain, &vetkd_master_state_key(&k2_id));
    original["directoryProof"] =
        build_standalone_proof_bundle(&chain, &vetkd_directory_state_key());
    let original_pin = chain.fast_consensus.pk.digest();
    let trust = SimplexVerifierTrust {
        pinned_validator_set_digest: Some(&original_pin),
        ..Default::default()
    };
    let verify = |usage| verify_app_master_json_with_trust(
        &original, &chain.chain_id, chain.height, &trust, &k2_id, usage,
    );
    assert!(verify(AppMasterUse::Encrypt).is_err());
    assert!(verify(AppMasterUse::Extract).is_ok());
    assert_eq!(chain.height + 2, sunset_h);

    // 4. Cross-epoch batch handover (epoch 1 -> epoch 2) across ALL 3 live masters (K1, K2, K3).
    // Canonical 8-limb KoalaBear Poseidon2 digests (`< 2,130,706,433` per limb, `P1-6`).
    let make_epoch2_anchors = |tag: u8| -> BTreeMap<u32, ByteArray<32>> {
        [1u32, 2, 3, 4]
            .into_iter()
            .map(|nid| {
                let d = qtn_zk::vetkd_air::pair::derive(&[tag; 32], &[nid as u8; 32]);
                (nid, ByteArray::new(d))
            })
            .collect()
    };
    let mut full_anchors = BTreeMap::new();
    full_anchors.insert(ByteArray::new(k1_id), make_epoch2_anchors(0xA0));
    full_anchors.insert(ByteArray::new(k2_id), make_epoch2_anchors(0xB0));
    full_anchors.insert(ByteArray::new(k3_id), make_epoch2_anchors(0xC0));

    let pairs: BTreeMap<_, _> = full_anchors
        .keys()
        .map(|&k| {
            (
                k,
                BTreeMap::from([
                    ((1, 2), [1; 32].into()),
                    ((1, 3), [2; 32].into()),
                    ((2, 3), [3; 32].into()),
                    ((1, 4), [4; 32].into()),
                    ((2, 4), [5; 32].into()),
                    ((3, 4), [6; 32].into()),
                ]),
            )
        })
        .collect();
    let capacities: BTreeMap<_, _> = full_anchors
        .keys()
        .map(|&k| (k, if *k == k1_id { 3 } else { 64 }))
        .collect();
    let dh = QuantumTrustChain::vetkd_batch_handover_digest(
        &chain.chain_id,
        2,
        &full_anchors,
        &pairs,
        &capacities,
        &chain.vetkd_handover_roster_root().unwrap(),
    )
    .unwrap();
    assert_eq!(
        chain
            .apply_system_op(SystemOp::CompleteVetKdBatchHandover {
                target_epoch: 2,
                master_anchors: full_anchors.clone(),
                master_pairs: pairs.clone(),
                master_capacities: capacities.clone(),
                outgoing_signatures: sign_quorum(&dh, b"QTN-VETKD-HANDOVER-OUTGOING-V1"),
                test_keys: BTreeMap::new(),
                readiness_signatures: sign_quorum(&dh, b"QTN-VETKD-BATCH-HANDOVER-SIG-V1"),
            })
            .unwrap_err(),
        "INVALID_HANDOVER_EPOCH"
    );
    let premature_retirement = MasterLifecycleStatus::Retired {
        retired_height: sunset_h,
    };
    let digest = QuantumTrustChain::vetkd_master_status_transition_digest(
        &chain.chain_id,
        &k2_id,
        premature_retirement,
        sunset_h,
    )
    .unwrap();
    assert!(chain
        .apply_system_op(SystemOp::TransitionVetKdMasterStatus {
            target_master_key_id: k2_id.into(),
            new_status: premature_retirement,
            height: sunset_h,
            readiness_signatures: sign_quorum(&digest, b"QTN-VETKD-MASTER-STATUS-SIG-V1")
        })
        .is_err());
    // Replay the epoch-one prefix before installing a fixture for the independently activated target committee.
    let end = chain.v8_state_root();
    let pk = chain.fast_consensus.pk.clone();
    chain.restore_ledger_snapshot(pre_snap).unwrap();
    for block in blocks.drain(..) {
        chain.replay_block(&block, &pk).unwrap();
    }
    assert_eq!(chain.v8_state_root(), end);
    chain
        .committee_epochs
        .get_mut(&ThresholdKeySlot::VetKd)
        .unwrap()
        .epoch = 2;
    let pre_snap = chain.export_ledger_snapshot();
    assert!(chain
        .apply_system_op(SystemOp::CompleteVetKdBatchHandover {
            target_epoch: 2,
            master_anchors: full_anchors.clone(),
            master_pairs: pairs.clone(),
            master_capacities: capacities.clone(),
            outgoing_signatures: sign_quorum(&dh, b"QTN-VETKD-HANDOVER-OUTGOING-V1"),
            test_keys: BTreeMap::new(),
            readiness_signatures: sign_quorum(&dh, b"QTN-VETKD-BATCH-HANDOVER-SIG-V1"),
        })
        .is_err());
    let (_, mut extra, _) = make_master(
        4,
        Purpose::Height {
            start: 5000,
            end: 8000,
        },
        chain.next_block_height().unwrap(),
        rho,
        &mut rng,
    );
    extra.activated_epoch = 2;
    extra.epoch_pool_capacity = [(2, 64)].into();
    let early_register = SystemOp::RegisterVetKdMaster {
        master_record: extra,
        readiness_signatures: BTreeMap::new(),
    };
    assert!(
        matches!(chain.capture_beacon_op_preflight(&early_register), Err(e) if e == "VETKD_PREVIOUS_HANDOVER_INCOMPLETE")
    );
    assert_eq!(
        chain.apply_system_op(early_register).unwrap_err(),
        "VETKD_PREVIOUS_HANDOVER_INCOMPLETE"
    );
    // Incomplete handover (missing K3) MUST fail!
    let mut partial_anchors = full_anchors.clone();
    partial_anchors.remove(&ByteArray::new(k3_id));
    let dp = QuantumTrustChain::vetkd_batch_handover_digest(
        &chain.chain_id,
        2,
        &partial_anchors,
        &pairs,
        &capacities,
        &chain.vetkd_handover_roster_root().unwrap(),
    )
    .unwrap();
    assert_eq!(
        chain
            .apply_system_op(SystemOp::CompleteVetKdBatchHandover {
                target_epoch: 2,
                master_anchors: partial_anchors,
                master_pairs: pairs.clone(),
                master_capacities: capacities.clone(),
                outgoing_signatures: sign_quorum(&dp, b"QTN-VETKD-HANDOVER-OUTGOING-V1"),
                test_keys: BTreeMap::new(),
                readiness_signatures: sign_quorum(&dp, b"QTN-VETKD-BATCH-HANDOVER-SIG-V1"),
            })
            .unwrap_err(),
        "INCOMPLETE_VETKD_BATCH_HANDOVER"
    );

    let dh = QuantumTrustChain::vetkd_batch_handover_digest(
        &chain.chain_id,
        2,
        &full_anchors,
        &pairs,
        &capacities,
        &chain.vetkd_handover_roster_root().unwrap(),
    )
    .unwrap();
    let test_keys = [
        (
            k1_id.into(),
            handover_key(&chain.chain_id, &dh, &k1_shares, &mut rng),
        ),
        (
            k2_id.into(),
            handover_key(&chain.chain_id, &dh, &k2_shares, &mut rng),
        ),
        (
            k3_id.into(),
            handover_key(&chain.chain_id, &dh, &k3_shares, &mut rng),
        ),
    ]
    .into();
    let ready = QuantumTrustChain::vetkd_handover_readiness_digest(&dh, &test_keys).unwrap();
    let handover = SystemOp::CompleteVetKdBatchHandover {
        target_epoch: 2,
        master_anchors: full_anchors.clone(),
        master_pairs: pairs.clone(),
        master_capacities: capacities.clone(),
        outgoing_signatures: sign_quorum(&dh, b"QTN-VETKD-HANDOVER-OUTGOING-V1"),
        test_keys,
        readiness_signatures: sign_quorum(&ready, b"QTN-VETKD-BATCH-HANDOVER-SIG-V2"),
    };
    assert!(!chain.is_beacon_pool_op_stale(&handover));
    let mut stale = handover.clone();
    if let SystemOp::CompleteVetKdBatchHandover { master_anchors, .. } = &mut stale {
        master_anchors.remove(&ByteArray::new(k3_id));
    }
    assert!(chain.is_beacon_pool_op_stale(&stale));
    // A still slashable outgoing signer can authorize the handover. Only the
    // bonded signers count for readiness on the incoming side.
    let outgoing = chain.vetkd_masters[&k1_id]
        .authority
        .as_ref()
        .unwrap()
        .members[&1]
        .0;
    let bond = chain.accounts[&outgoing].locked_bond_uqtn;
    {
        let mut a = chain.accounts.get_mut(&outgoing).unwrap();
        a.locked_bond_uqtn = 0;
        a.unbonding_uqtn += bond;
    }
    let old_deadlines = {
        let mut a = chain.accounts.get_mut(&outgoing).unwrap();
        let original = (a.unbond_unlock_height, a.unbond_unlock_unix_ms, a.unbonding_uqtn);
        a.unbond_unlock_height = u64::MAX;
        a.unbond_unlock_unix_ms = u64::MAX;
        a.unbonding_uqtn = qtn_core::chain_kernel::MIN_L2_SIGNER_BOND_UQTN;
        original
    };
    let (_, outgoing_sk) = ml_dsa_65::KG::keygen_from_seed(&l2_seeds[&1]);
    let claim = sign_passkey_tx(
        outgoing,
        "l2-p4-1",
        1,
        SystemPrimitivePayload::ClaimUnbonded,
        Some(&outgoing_sk),
        None,
    );
    let before_gas = chain.accounts[&outgoing].minted_gas;
    chain.accounts.get_mut(&outgoing).unwrap().minted_gas = 100;
    let err = chain
        .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![claim])
        .unwrap_err();
    assert!(err.contains("VETKD_HANDOVER_BOND_LOCKED"), "{err}");
    {
        let mut a = chain.accounts.get_mut(&outgoing).unwrap();
        (a.unbond_unlock_height, a.unbond_unlock_unix_ms, a.unbonding_uqtn) = old_deadlines;
    }
    // Pending authority also pins the registration after the signer exits
    // the active roster and its ordinary key-change cooldown has elapsed.
    let member = chain
        .committee_epochs
        .get_mut(&ThresholdKeySlot::VetKd)
        .unwrap()
        .members
        .remove(&1)
        .unwrap();
    assert_eq!(outgoing, member);
    let replacement =
        &chain.l2_signers[&chain.committee_epochs[&ThresholdKeySlot::VetKd].members[&2]];
    let rotate = sign_passkey_tx(
        outgoing,
        "l2-p4-1",
        1,
        SystemPrimitivePayload::RegisterL2Signer {
            auth_pk: replacement.auth_pk,
            kem_ek: replacement.kem_ek.clone(),
            endpoint_hint: replacement.endpoint_hint.clone(),
        },
        Some(&outgoing_sk),
        None,
    );
    {
        let mut a = chain.accounts.get_mut(&outgoing).unwrap();
        a.locked_bond_uqtn = bond;
        a.unbonding_uqtn -= bond;
    }
    let err = chain
        .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![rotate])
        .unwrap_err();
    assert!(err.contains("L2_SIGNER_KEYS_LOCKED"), "{err}");
    chain
        .committee_epochs
        .get_mut(&ThresholdKeySlot::VetKd)
        .unwrap()
        .members
        .insert(1, member);
    // P2 #7 regression: an outgoing signer whose unbonding cooldown + 24h handover grace have
    // expired (`unbond_unlock == 0`, so `handover_reserve == 0` and stake is immediately
    // withdrawable) MUST NOT count as a slashable outgoing handover endorser; once within the
    // cooldown/grace window, `handover_reserve` protects their stake and endorsement succeeds.
    {
        let mut a = chain.accounts.get_mut(&outgoing).unwrap();
        a.minted_gas = before_gas;
        a.locked_bond_uqtn = 0;
        a.unbonding_uqtn += bond;
        a.unbond_unlock_height = 0;
        a.unbond_unlock_unix_ms = 0;
    }
    let mut pending_exit = handover.clone();
    if let SystemOp::CompleteVetKdBatchHandover {
        readiness_signatures,
        ..
    } = &mut pending_exit
    {
        readiness_signatures.remove(&1);
        let (_, sk) = ml_dsa_65::KG::keygen_from_seed(&l2_seeds[&3]);
        readiness_signatures.insert(
            3,
            ByteBuf::from(
                sk.try_sign(&ready, b"QTN-VETKD-BATCH-HANDOVER-SIG-V2")
                    .unwrap()
                    .to_vec(),
            ),
        );
    }
    assert!(
        chain
            .capture_beacon_op_preflight(&pending_exit)
            .unwrap()
            .verify(&pending_exit)
            .is_err(),
        "expired-grace unbonding signer must not endorse handover with zero handover_reserve"
    );
    {
        let mut a = chain.accounts.get_mut(&outgoing).unwrap();
        a.unbond_unlock_height = u64::MAX;
        a.unbond_unlock_unix_ms = u64::MAX;
    }
    chain
        .capture_beacon_op_preflight(&pending_exit)
        .unwrap()
        .verify(&pending_exit)
        .unwrap();
    {
        let mut a = chain.accounts.get_mut(&outgoing).unwrap();
        a.locked_bond_uqtn = bond;
        a.unbonding_uqtn -= bond;
        (a.unbond_unlock_height, a.unbond_unlock_unix_ms, _) = old_deadlines;
    }
    let mut invalid = handover.clone();
    if let SystemOp::CompleteVetKdBatchHandover {
        outgoing_signatures,
        ..
    } = &mut invalid
    {
        outgoing_signatures.clear();
    }
    assert!(chain
        .capture_beacon_op_preflight(&invalid)
        .unwrap()
        .verify(&invalid)
        .is_err());
    assert!(chain
        .apply_system_op(invalid)
        .unwrap_err()
        .contains("QUORUM_INSUFFICIENT"));
    let mut stale_readiness = handover.clone();
    if let SystemOp::CompleteVetKdBatchHandover {
        readiness_signatures,
        ..
    } = &mut stale_readiness
    {
        *readiness_signatures = sign_quorum(&dh, b"QTN-VETKD-BATCH-HANDOVER-SIG-V2");
    }
    assert!(chain
        .capture_beacon_op_preflight(&stale_readiness)
        .unwrap()
        .verify(&stale_readiness)
        .unwrap_err()
        .contains("INVALID_VETKD_QUORUM_SIG"));
    let mut wrong_test = handover.clone();
    if let SystemOp::CompleteVetKdBatchHandover { test_keys, .. } = &mut wrong_test {
        test_keys.values_mut().next().unwrap().identity.push('0');
    }
    assert_eq!(
        chain.apply_system_op(wrong_test).unwrap_err(),
        "INVALID_VETKD_HANDOVER_CHALLENGE"
    );
    assert_eq!(chain.vetkd_masters[&k1_id].budget.used, 0);
    chain
        .capture_beacon_op_preflight(&handover)
        .unwrap()
        .verify(&handover)
        .unwrap();
    chain.apply_system_op(handover).unwrap();
    assert_eq!(chain.vetkd_masters[&k1_id].budget.used, 1);
    blocks.push(
        chain
            .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![])
            .unwrap(),
    );
    for id in [k1_id, k2_id, k3_id] {
        assert_eq!(chain.vetkd_masters[&id].activated_epoch, 2);
        assert_eq!(
            chain.vetkd_masters[&id].anchor_commitments,
            full_anchors[&ByteArray::new(id)]
        );
    }

    assert_eq!(chain.vetkd_masters[&k1_id].pool_capacity(), 3);
    // 5. Retire K2 via bounded transition window (`signed_h < retire_h <= signed_h + 64`, `[P1-5]`),
    //    verify `Opt-4` retired `b_packed` pruning, and replenish K3's pool online (`[P1-3]`)!
    let retire_h = chain.next_block_height().unwrap();
    assert_eq!(retire_h, sunset_h);
    // Advance 2 extra blocks first so `signed_h = sunset_h` is strictly `< next_block_height()`
    // while still within `VETKD_MASTER_OP_HEIGHT_WINDOW_BLOCKS = 64`!
    for _ in 0..2 {
        blocks.push(
            chain
                .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![])
                .unwrap(),
        );
    }
    let stale_h = chain.next_block_height().unwrap().saturating_add(70);
    let retired_stale = MasterLifecycleStatus::Retired {
        retired_height: stale_h,
    };
    let stale_digest = QuantumTrustChain::vetkd_master_status_transition_digest(
        &chain.chain_id,
        &k2_id,
        retired_stale,
        stale_h,
    )
    .unwrap();
    assert_eq!(
        chain
            .apply_system_op(SystemOp::TransitionVetKdMasterStatus {
                target_master_key_id: ByteArray::new(k2_id),
                new_status: retired_stale,
                height: stale_h,
                readiness_signatures: sign_quorum(&stale_digest, b"QTN-VETKD-MASTER-STATUS-SIG-V1"),
            })
            .unwrap_err(),
        "INVALID_TRANSITION_HEIGHT"
    );

    // `[P2-12]`: `retired_height` earlier than `signed_height` (`retire_h - 1 >= sunset_h` when
    // advancing 1 block, or mismatching `signed_height`) MUST be rejected so tombstones always
    // distinguish exact `signed_height` from `retired_effective_height`!
    blocks.push(
        chain
            .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![])
            .unwrap(),
    );
    let signed_retire_h = chain.next_block_height().unwrap();
    let backdated_retired = MasterLifecycleStatus::Retired {
        retired_height: retire_h,
    };
    let backdated_d = QuantumTrustChain::vetkd_master_status_transition_digest(
        &chain.chain_id,
        &k2_id,
        backdated_retired,
        signed_retire_h,
    )
    .unwrap();
    assert_eq!(
        chain
            .apply_system_op(SystemOp::TransitionVetKdMasterStatus {
                target_master_key_id: ByteArray::new(k2_id),
                new_status: backdated_retired,
                height: signed_retire_h,
                readiness_signatures: sign_quorum(&backdated_d, b"QTN-VETKD-MASTER-STATUS-SIG-V1"),
            })
            .unwrap_err(),
        "VETKD_MASTER_BEFORE_SUNSET"
    );

    let retired_status = MasterLifecycleStatus::Retired {
        retired_height: signed_retire_h,
    };
    let r_digest = QuantumTrustChain::vetkd_master_status_transition_digest(
        &chain.chain_id,
        &k2_id,
        retired_status,
        signed_retire_h,
    )
    .unwrap();
    chain
        .apply_system_op(SystemOp::TransitionVetKdMasterStatus {
            target_master_key_id: ByteArray::new(k2_id),
            new_status: retired_status,
            height: signed_retire_h,
            readiness_signatures: sign_quorum(&r_digest, b"QTN-VETKD-MASTER-STATUS-SIG-V1"),
        })
        .unwrap();
    // `[P1-8]` & `[P2-12]`: Retired master preserves read-only `mpk.b_packed` for historical
    // timelock verification while clearing mutable epoch anchors/pairs and recording effective height!
    assert!(!chain.vetkd_masters[&k2_id].mpk.b_packed.is_empty());
    assert!(chain.vetkd_masters[&k2_id].anchor_commitments.is_empty());
    assert!(chain.vetkd_masters[&k2_id].pair_commitments.is_empty());
    assert_eq!(
        chain.vetkd_masters[&k2_id].retired_effective_height,
        Some(signed_retire_h)
    );

    // `[P1-6]`: Non-canonical Poseidon2 anchor bytes (`0xFF >= Q_KOALA`) MUST be rejected!
    let bad_poseidon_anchors: BTreeMap<u32, ByteArray<32>> = [1u32, 2, 3, 4]
        .into_iter()
        .map(|nid| (nid, ByteArray::new([0xFF; 32])))
        .collect();
    let bad_repl_d = QuantumTrustChain::vetkd_master_pool_replenish_digest(
        &chain.chain_id,
        &k3_id,
        2,
        160,
        &bad_poseidon_anchors,
    )
    .unwrap();
    assert_eq!(
        chain
            .apply_system_op(SystemOp::ReplenishVetKdMasterPool {
                target_master_key_id: ByteArray::new(k3_id),
                target_epoch: 2,
                new_pool_slots: 160,
                anchor_commitments: bad_poseidon_anchors,
                readiness_signatures: sign_quorum(
                    &bad_repl_d,
                    b"QTN-VETKD-MASTER-REPLENISH-SIG-V1",
                ),
            })
            .unwrap_err(),
        "INVALID_VETKD_MASTER_ANCHORS"
    );

    // `[P1-6]`: Online intra-epoch perturbation pool replenishment for K3 (`32 -> 160` slots)
    // with canonical Poseidon2 anchor commitments!
    let repl_anchors = make_epoch2_anchors(0xD8);
    let repl_digest = QuantumTrustChain::vetkd_master_pool_replenish_digest(
        &chain.chain_id,
        &k3_id,
        2,
        160,
        &repl_anchors,
    )
    .unwrap();
    chain
        .apply_system_op(SystemOp::ReplenishVetKdMasterPool {
            target_master_key_id: ByteArray::new(k3_id),
            target_epoch: 2,
            new_pool_slots: 160,
            anchor_commitments: repl_anchors.clone(),
            readiness_signatures: sign_quorum(
                &repl_digest,
                b"QTN-VETKD-MASTER-REPLENISH-SIG-V1",
            ),
        })
        .unwrap();
    assert_eq!(chain.vetkd_masters[&k3_id].pool_capacity(), 160);
    assert_eq!(chain.vetkd_masters[&k3_id].anchor_commitments, repl_anchors);

    // `[P1-4]`: Unconditional `validate_pair_roots` rejects empty `pair_commitments`!
    let (_, mut bad_pair_rec, _) = make_master(
        6,
        Purpose::Height {
            start: 7000,
            end: 8000,
        },
        chain.next_block_height().unwrap(),
        rho,
        &mut rng,
    );
    bad_pair_rec.activated_epoch = 2;
    bad_pair_rec.epoch_pool_capacity = [(2, 64)].into();
    bad_pair_rec.pair_commitments.clear();
    let bad_pair_d =
        QuantumTrustChain::vetkd_master_readiness_digest(&chain.chain_id, &bad_pair_rec).unwrap();
    assert_eq!(
        chain
            .apply_system_op(SystemOp::RegisterVetKdMaster {
                master_record: bad_pair_rec,
                readiness_signatures: sign_quorum(&bad_pair_d, b"QTN-VETKD-MASTER-READY-SIG-V1"),
            })
            .unwrap_err(),
        "INVALID_VETKD_MASTER_PAIR_ROOTS"
    );

    blocks.push(
        chain
            .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![])
            .unwrap(),
    );
    assert_eq!(chain.vetkd_directory.as_ref().unwrap().entries.len(), 2);
    assert_eq!(
        chain
            .resolve_vetkd_master_for_extraction(&k2_id, &id_scope)
            .unwrap_err(),
        "VETKD_MASTER_RETIRED"
    );

    // 6. Verify light-client V8 state proofs for directory (`/pki/vetkd/keys`) and master (`/pki/vetkd/keys/{K3}`)!
    let pin = chain.fast_consensus.pk.digest();
    let mut dir_outer = build_standalone_proof_bundle(&chain, &global_state_key());
    dir_outer["directoryProof"] =
        build_standalone_proof_bundle(&chain, &vetkd_directory_state_key());
    let (dir_h, verified_dir) =
        verify_vetkd_directory_json(&dir_outer, &chain.chain_id, chain.height, &pin).unwrap();
    assert_eq!(dir_h, chain.height);
    assert_eq!(verified_dir.entries.len(), 2);
    assert_eq!(verified_dir.active_identity_key, Some(ByteArray::new(k3_id)));
    assert!(verify_vetkd_directory_json(&dir_outer, &chain.chain_id, chain.height, &[0u8; 32]).is_err());

    let mut k3_bundle = build_standalone_proof_bundle(&chain, &vetkd_master_state_key(&k3_id));
    k3_bundle["masterKeyId"] = json!(hex::encode(k3_id));
    let (m_h, verified_rec, validated_mpk) =
        verify_vetkd_master_json(&k3_bundle, &chain.chain_id, chain.height, &pin, &k3_id).unwrap();
    assert_eq!(m_h, chain.height);
    assert_eq!(verified_rec.activated_epoch, 2);
    assert_eq!(validated_mpk.master_key_id(), k3_id);
    use qtn_core::light_client::{
        verify_app_master_json_with_trust, AppMasterUse, SimplexVerifierTrust,
    };
    let app_trust = SimplexVerifierTrust {
        pinned_validator_set_digest: Some(&pin),
        ..Default::default()
    };
    let app_master = |proof: &serde_json::Value, key: &[u8; 32], usage| {
        verify_app_master_json_with_trust(
            proof,
            &chain.chain_id,
            chain.height,
            &app_trust,
            key,
            usage,
        )
    };
    assert!(app_master(&k3_bundle, &k3_id, AppMasterUse::Encrypt).is_err());
    k3_bundle["directoryProof"] = dir_outer["directoryProof"].clone();
    assert!(app_master(&k3_bundle, &k3_id, AppMasterUse::Encrypt).is_ok());
    assert!(app_master(&k3_bundle, &k2_id, AppMasterUse::Extract).is_err());
    let mut mixed = k3_bundle.clone();
    mixed["directoryProof"] = original["directoryProof"].clone();
    assert!(app_master(&mixed, &k3_id, AppMasterUse::Encrypt).is_err());
    assert!(
        verify_vetkd_master_json(&k3_bundle, &chain.chain_id, chain.height, &pin, &k1_id).is_err()
    );

    // `[P1-8]`: Retired master `k2_id` remains light-client verifiable and returns its full
    // read-only `ValidatedVetKdMpk` for historical timelock decryption!
    let mut k2_bundle = build_standalone_proof_bundle(&chain, &vetkd_master_state_key(&k2_id));
    k2_bundle["masterKeyId"] = json!(hex::encode(k2_id));
    k2_bundle["directoryProof"] = dir_outer["directoryProof"].clone();
    assert!(app_master(&k2_bundle, &k2_id, AppMasterUse::Extract).is_err());
    let (k2_h, k2_verified_rec, k2_validated_mpk) =
        verify_vetkd_master_json(&k2_bundle, &chain.chain_id, chain.height, &pin, &k2_id).unwrap();
    assert_eq!(k2_h, chain.height);
    assert_eq!(
        k2_verified_rec.status,
        MasterLifecycleStatus::Retired {
            retired_height: signed_retire_h
        }
    );
    assert_eq!(k2_validated_mpk.master_key_id(), k2_id);

    // 7. Replay EVERY block & cold restore from raw KV entries — assert bit-exact V8 roots!
    let expected_root = chain.v8_state_root();
    let expected_dir = chain.vetkd_directory.clone();
    let exported_entries: Vec<([u8; 32], Vec<u8>)> = chain
        .export_full_state_delta()
        .to_kv_writes()
        .unwrap()
        .into_iter()
        .filter_map(|(k, v)| Some((k, v?)))
        .collect();
    let static_anchor = chain.export_genesis_static_anchor();
    let last_hdr = chain.last_block_header_hash;
    let fast_pk = chain.fast_consensus.pk.clone();

    chain.restore_ledger_snapshot(pre_snap).unwrap();
    for blk in &blocks {
        chain.replay_block(blk, &fast_pk).unwrap();
        assert_eq!(chain.v8_state_root(), blk.state_root);
    }
    assert_eq!(chain.v8_state_root(), expected_root);
    assert_eq!(chain.vetkd_directory, expected_dir);

    // Guardrail: Simplex proposal filter under `signed_genesis = true` MUST accept
    // Phase 4-5 quorum-signed `SystemOp`s (not silently drop them).
    let (k4_id, mut k4_rec, _) = make_master(
        5,
        Purpose::Height {
            start: 5000,
            end: 6000,
        },
        chain.next_block_height().unwrap(),
        rho,
        &mut rng,
    );
    k4_rec.activated_epoch = chain.committee_epochs[&ThresholdKeySlot::VetKd].epoch;
    k4_rec.epoch_pool_capacity = [(k4_rec.activated_epoch, 64)].into();
    let d4 = QuantumTrustChain::vetkd_master_readiness_digest(&chain.chain_id, &k4_rec).unwrap();
    let reg_k4_op = SystemOp::RegisterVetKdMaster {
        master_record: k4_rec,
        readiness_signatures: sign_quorum(&d4, b"QTN-VETKD-MASTER-READY-SIG-V1"),
    };
    let proposer = *chain
        .accounts
        .keys()
        .find(|id| !id.is_system_reserved())
        .unwrap();
    let prev_randao_commit = chain.accounts[&proposer].randao_commit;
    let randao_nonce = chain.accounts[&proposer].randao_nonce;
    let randao_reveal = [0x55; 32];
    let randao_c0 = compute_randao_commit(&chain.chain_id, proposer, randao_nonce, &randao_reveal);
    chain.accounts.get_mut(&proposer).unwrap().randao_commit = ByteArray::new(randao_c0);
    let prev_signed_gen = chain.threshold_accounting.signed_genesis;
    chain.threshold_accounting.signed_genesis = true;
    let filt = chain
        .prepare_simplex_block_filtered_with_randao(
            proposer,
            chain.next_block_height().unwrap(),
            chain.last_block_timestamp_ms + 2_000,
            1,
            [0x44; 32],
            Some((randao_reveal, [0x66; 32])),
            vec![reg_k4_op],
            vec![],
            vec![],
            vec![],
            false,
        )
        .unwrap();
    chain.threshold_accounting.signed_genesis = prev_signed_gen;
    chain.accounts.get_mut(&proposer).unwrap().randao_commit = prev_randao_commit;
    assert!(
        filt.rejected_pre_sys_ops.is_empty(),
        "Simplex filter must accept RegisterVetKdMaster under signed_genesis=true"
    );
    assert!(
        filt.prepared.state_delta().vetkd_masters.contains_key(&k4_id),
        "Simplex filter delta must include newly registered multi-master"
    );

    let (mut restored, _) = build_headless_test_chain(0x5A5E_0005);
    restored
        .restore_from_state_entries(&static_anchor, last_hdr, exported_entries)
        .unwrap();
    assert_eq!(restored.v8_state_root(), expected_root);
    assert_eq!(restored.vetkd_directory, expected_dir);
    assert_eq!(restored.vetkd_masters.len(), 3);
    assert_eq!(restored.vetkd_masters[&k3_id].activated_epoch, 2);
    assert_eq!(restored.vetkd_masters[&k3_id].pool_capacity(), 160);
    assert!(!restored.vetkd_masters[&k2_id].mpk.b_packed.is_empty());
    assert!(restored.vetkd_masters[&k2_id].retired_effective_height.is_some());
}

#[test]
fn reshare_ceremony_preserves_inflight_multi_master_orders_across_batch_handover() {
    use fips204::traits::Signer;
    use qtn_core::{
        committee::{CommitteeEpochPhase, ReshareSession},
        p2p_node::sign_threshold_vote,
        pq_vetkd::{
            lifecycle::{MasterBudget, MasterLifecycleStatus, Purpose},
            protocol::{epoch_pair_commitment, Session},
            run_pq_vetkd_dkg_with_rho, run_quorum_distributed_sample_g, TransportKeyRef,
        },
        state_delta::{timelock_utc_key_scoped_state_key, VetKdMasterRecord},
        threshold::{
            Action, CeremonyState, Command, Id, RotationPass, Roster, TestTarget,
            VetKdAggregatedReceipt,
        },
    };
    use qtn_zk::threshold::hash;

    let (mut c, mut rng, genesis_shares) = headless_chain_with_shares(0x40c2);
    let purpose = Purpose::UtcLong {
        first_year: 2027,
        span_years: 2,
        tiered: true,
    };
    let tau_a = purpose.range().unwrap().unwrap().start;
    let tau_b = tau_a + 3600;
    c.genesis_unix_ms = tau_b * 1000;
    c.last_block_timestamp_ms = c.genesis_unix_ms;
    c.beacon_window_blocks = 0;
    c.beacon_window_slots = 0;
    let (seeds, keys) = setup_2_of_4_l2_committee(&mut c, &mut rng);
    let genesis_key = c.vetkd_mpk.master_key_id().unwrap();
    let genesis_committee = c
        .committee_epochs
        .get_mut(&ThresholdKeySlot::VetKd)
        .unwrap();
    for (&id, rep) in &genesis_shares {
        genesis_committee.share_commitments.insert(
            id,
            rep.public_anchor.anchor_commitment(1, id).unwrap().into(),
        );
        for j in 1..id {
            genesis_committee.pair_versions.insert((j, id), 1);
            let root = epoch_pair_commitment(
                &c.chain_id,
                &genesis_key,
                1,
                (j, id),
                1,
                rep.prf_book.peer_seed(j).unwrap(),
            )
            .unwrap();
            genesis_committee
                .pairwise_seed_commitments
                .insert((j, id), root.into());
        }
    }
    let (alice, _, sk_a) =
        register_pq_account(&mut c, &mut rng, "alice", 5_000 * MICRO_QTN, MICRO_QTN);
    let (bob, _, sk_b) =
        register_pq_account(&mut c, &mut rng, "bob", 5_000 * MICRO_QTN, MICRO_QTN);
    for acct in [alice, bob] {
        c.apply_system_op(SystemOp::FaucetCredit {
            account: acct,
            opening: None,
            add_bond_uqtn: 0,
            add_liquid_uqtn: 0,
            add_gas: 1_000,
        })
        .unwrap();
    }
    c.pending_system_ops.clear();
    // `[P0-2]` regression: keep `vetkd_policy == None` (legacy `K_0` unprovisioned!) while
    // `signed_genesis = true` so registered multi-masters `K_1..K_16` operate purely on their own budget!
    c.threshold_accounting.vetkd_policy = None;
    c.threshold_accounting.signed_genesis = true;
    c.threshold_accounting.ceremonies.insert(
        ThresholdKeySlot::VetKd,
        CeremonyState {
            active_epoch: 1,
            sequence: 1,
            passed_rotation: None,
        },
    );
    let randao_seed = [0x77; 32];
    let reveal0 = derive_randao_step(&randao_seed, &c.chain_id, alice, 0).0;
    c.accounts.get_mut(&alice).unwrap().randao_commit =
        compute_randao_commit(&c.chain_id, alice, 0, &reveal0).into();

    let books1 = setup_pairwise_prf_network(4, &mut rng);
    let (mpk, shares1) = run_pq_vetkd_dkg_with_rho(
        1,
        2,
        &[1, 2, 3, 4],
        3,
        &books1,
        *c.vetkd_mpk.rho_a,
        &mut rng,
    )
    .unwrap();
    let key = mpk.master_key_id().unwrap();
    let anchors1: BTreeMap<_, _> = shares1
        .iter()
        .map(|(&id, sh)| {
            (
                id,
                sh.public_anchor.anchor_commitment(1, id).unwrap().into(),
            )
        })
        .collect();
    let pairs1: BTreeMap<_, _> = [(1, 2), (1, 3), (2, 3), (1, 4), (2, 4), (3, 4)]
        .into_iter()
        .map(|(i, j)| {
            (
                (i, j),
                epoch_pair_commitment(
                    &c.chain_id,
                    &key,
                    1,
                    (i, j),
                    1,
                    books1[&i].peer_seed(j).unwrap(),
                )
                .unwrap()
                .into(),
            )
        })
        .collect();
    let rec = VetKdMasterRecord {
        master_key_id: key.into(),
        generation: 1,
        purpose,
        status: MasterLifecycleStatus::Active,
        plan_id: [0x21; 32].into(),
        activated_height: 1,
        activated_epoch: 1,
        mpk: mpk.clone(),
        anchor_commitments: anchors1,
        budget: MasterBudget::prepare(key.into(), purpose).unwrap(),
        epoch_slots_used: BTreeMap::new(),
        epoch_pool_capacity: [(1, 3)].into(),
        pair_commitments: pairs1,
        prior_anchor_generations: BTreeMap::new(),
        retired_effective_height: None,
        authority: None,
    };
    let ready_d = QuantumTrustChain::vetkd_master_readiness_digest(&c.chain_id, &rec).unwrap();
    let sign_quorum = |msg: &[u8], ctx: &[u8]| -> BTreeMap<u32, ByteBuf> {
        [1u32, 2]
            .into_iter()
            .map(|i| {
                (
                    i,
                    ByteBuf::from(
                        ml_dsa_65::KG::keygen_from_seed(&seeds[&i])
                            .1
                            .try_sign(msg, ctx)
                            .unwrap()
                            .to_vec(),
                    ),
                )
            })
            .collect()
    };
    let votes = |stage: &str, msg: &[u8; 32]| {
        [1u32, 2]
            .into_iter()
            .map(|i| {
                (
                    i,
                    sign_threshold_vote(
                        i,
                        stage,
                        msg,
                        &ml_dsa_65::KG::keygen_from_seed(&seeds[&i]).1.into_bytes(),
                    )
                    .unwrap(),
                )
            })
            .collect()
    };
    let next = |c: &mut QuantumTrustChain,
                ops: Vec<SystemOp>,
                txs: Vec<qtn_core::chain_kernel::SignedPasskeyTx>| {
        let h = c.height + 1;
        let randao = derive_randao_step(
            &randao_seed,
            &c.chain_id,
            alice,
            c.accounts[&alice].randao_nonce,
        );
        c.execute_simplex_block_with_randao(
            alice,
            h,
            c.genesis_unix_ms + h * 2000,
            h,
            [h as u8; 32],
            Some(randao),
            ops,
            txs,
        )
        .unwrap()
    };
    let start_snap = c.export_ledger_snapshot();
    let mut blocks = Vec::new();

    // Block 1: Register K1 + enqueue Order A (Alice, tau_a) & Order B (Bob, tau_b) with `vetkd_policy == None`!
    let scope_a = VetKdIdentityScope::TimeLockUnixSec {
        unlock_unix_secs: tau_a,
    };
    let scope_b = VetKdIdentityScope::TimeLockUnixSec {
        unlock_unix_secs: tau_b,
    };
    let tx_a = sign_passkey_tx(
        alice,
        "alice",
        1,
        SystemPrimitivePayload::DeriveVetKdByKey {
            app_read_deps: vec![],
            master_key_id: key.into(),
            scope: scope_a.clone(),
            sub_identity: String::new(),
            transport: TransportKeyRef::PublicDeterministic,
        },
        Some(&sk_a),
        None,
    );
    let tx_b = sign_passkey_tx(
        bob,
        "bob",
        1,
        SystemPrimitivePayload::DeriveVetKdByKey {
            app_read_deps: vec![],
            master_key_id: key.into(),
            scope: scope_b.clone(),
            sub_identity: String::new(),
            transport: TransportKeyRef::PublicDeterministic,
        },
        Some(&sk_b),
        None,
    );
    blocks.push(next(
        &mut c,
        vec![SystemOp::RegisterVetKdMaster {
            master_record: rec,
            readiness_signatures: sign_quorum(&ready_d, b"QTN-VETKD-MASTER-READY-SIG-V1"),
        }],
        vec![tx_a, tx_b],
    ));
    assert_eq!(c.pending_syscalls.len(), 2);
    let call_a_id = c.pending_syscalls[0].call_id();

    // Block 2: Authorize Order A under Epoch 1 (so Order A has an open attempt while Order B is unauthorized).
    let st1 = c.vetkd_masters[&key]
        .order_committee(&c.committee_epochs[&ThresholdKeySlot::VetKd])
        .unwrap();
    let ids = vec![1u32, 2];
    let roster1 = Roster {
        state: &st1,
        registrations: &c.l2_signers,
    };
    let auth1 = c.pending_syscalls[0]
        .execution()
        .unwrap()
        .authorization(&roster1, &(&ids, roster1.pair_root().unwrap()))
        .unwrap();
    blocks.push(next(
        &mut c,
        vec![SystemOp::Threshold {
            command: Command {
                call_id: call_a_id,
                action: Action::AuthorizeVetKdAttempt {
                    signers: ids.clone(),
                    votes: votes("AuthorizeVetKdAttempt", &auth1.authorization_id),
                },
            },
        }],
        vec![],
    ));
    assert!(c.pending_syscalls[0].execution().unwrap().current().is_some());

    // Block 3 (`[P0-1]` regression!): Activate Epoch 2 BEFORE `CompleteVetKdBatchHandover(2)`!
    // Stage a finalized SelfTest rotation on `ThresholdKeySlot::VetKd` and execute `ActivateResharedEpoch`.
    let books2 = setup_pairwise_prf_network(4, &mut rng);
    let shares2: BTreeMap<_, _> = shares1
        .iter()
        .map(|(&id, sh)| {
            let mut s2 = sh.clone();
            s2.epoch = 2;
            s2.prf_book = books2[&id].clone();
            *s2.runtime_slots.lock().unwrap() = Default::default();
            (id, s2)
        })
        .collect();
    let rotation_id = Id::new([0x5E; 32]);
    {
        let st = c
            .committee_epochs
            .get_mut(&ThresholdKeySlot::VetKd)
            .unwrap();
        let mut target_pairs = BTreeMap::new();
        let mut target_pair_versions = BTreeMap::new();
        for (i, j) in [(1u32, 2u32), (1, 3), (2, 3), (1, 4), (2, 4), (3, 4)] {
            target_pair_versions.insert((i, j), 2);
            target_pairs.insert(
                (i, j),
                epoch_pair_commitment(
                    &c.chain_id,
                    &genesis_key,
                    2,
                    (i, j),
                    2,
                    books2[&i].peer_seed(j).unwrap(),
                )
                .unwrap()
                .into(),
            );
        }
        let transport_keys = st
            .members
            .iter()
            .map(|(&id, acct)| (id, c.l2_signers[acct].kem_ek.clone()))
            .collect();
        st.pending_reshare = Some(ReshareSession {
            rotation_id: Some(rotation_id),
            target_epoch: 2,
            target_threshold: 2,
            target_members: st.members.clone(),
            transport_keys,
            phase: CommitteeEpochPhase::SelfTest {
                deadline_height: 100,
            },
            attempt: 0,
            dealings: BTreeMap::new(),
            qualified_dealers: Vec::new(),
            complaints: Vec::new(),
            new_share_commitments: st.share_commitments.clone(),
            target_pairs,
            target_pair_versions,
            test_message_digest: Id::new([0x99; 32]),
        });
    }
    let next_h = c.height + 1;
    let target = TestTarget::next(
        &c.chain_id,
        &c.threshold_accounting,
        &c.committee_epochs[&ThresholdKeySlot::VetKd],
        &c.l2_signers,
        next_h,
    )
    .unwrap();
    let pass_receipt = Id::new([0xAA; 32]);
    {
        let cer = c
            .threshold_accounting
            .ceremonies
            .get_mut(&ThresholdKeySlot::VetKd)
            .unwrap();
        cer.sequence = target.sequence;
        cer.passed_rotation = Some(RotationPass {
            target,
            receipt: pass_receipt,
        });
    }
    // Re-snapshot right before Block 3 since `pending_reshare` & `passed_rotation` were seeded directly.
    let pre_act_snap = c.export_ledger_snapshot();
    let mut post_act_blocks = Vec::new();

    let act_tx = sign_passkey_tx(
        alice,
        "alice",
        2,
        SystemPrimitivePayload::ActivateResharedEpoch {
            rotation_id,
            key_slot: ThresholdKeySlot::VetKd,
            target_epoch: 2,
            test_msg_sig: ByteBuf::from(pass_receipt.as_slice().to_vec()),
        },
        Some(&sk_a),
        None,
    );
    post_act_blocks.push(next(&mut c, vec![], vec![act_tx]));

    // CRITICAL `[P0-1]` assertions:
    assert_eq!(c.committee_epochs[&ThresholdKeySlot::VetKd].epoch, 2);
    assert_eq!(c.vetkd_masters[&key].activated_epoch, 1);
    assert_eq!(
        c.pending_syscalls.len(),
        2,
        "BOTH in-flight multi-master orders MUST survive ActivateResharedEpoch before batch handover!"
    );
    assert!(
        c.pending_syscalls[0].execution().unwrap().current().is_none(),
        "Order A's stale epoch-1 attempt must close cleanly for epoch-2 re-authorization"
    );
    assert!(
        !c.beacon_entries
            .contains_key(&timelock_utc_key_scoped_state_key(&key, tau_a)),
        "NO premature SpentPublicPulse may be written before delivery!"
    );
    assert!(
        !c.beacon_entries
            .contains_key(&timelock_utc_key_scoped_state_key(&key, tau_b)),
        "NO premature SpentPublicPulse may be written before delivery!"
    );

    // Filtered Simplex block before handover MUST defer premature threshold commands instead of killing orders!
    let dummy_cmd = Command {
        call_id: call_a_id,
        action: Action::AuthorizeVetKdAttempt {
            signers: ids.clone(),
            votes: BTreeMap::new(),
        },
    };
    let randao_peek = derive_randao_step(
        &randao_seed,
        &c.chain_id,
        alice,
        c.accounts[&alice].randao_nonce,
    );
    let filt = c
        .prepare_simplex_block_filtered_with_randao(
            alice,
            c.height + 1,
            c.genesis_unix_ms + (c.height + 1) * 2000,
            c.height + 1,
            [0xEE; 32],
            Some(randao_peek),
            vec![],
            vec![dummy_cmd.clone()],
            vec![],
            vec![],
            false,
        )
        .unwrap();
    assert_eq!(
        filt.deferred_threshold_keys,
        vec![dummy_cmd.pool_key()],
        "threshold commands before CompleteVetKdBatchHandover must defer, not evict or fail the order"
    );

    // Block 4: CompleteVetKdBatchHandover(2) updates K1 to Epoch 2!
    let anchors2: BTreeMap<_, _> = shares2
        .iter()
        .map(|(&id, sh)| {
            (
                id,
                sh.public_anchor.anchor_commitment(2, id).unwrap().into(),
            )
        })
        .collect();
    let pairs2: BTreeMap<_, _> = [(1u32, 2u32), (1, 3), (2, 3), (1, 4), (2, 4), (3, 4)]
        .into_iter()
        .map(|(i, j)| {
            (
                (i, j),
                epoch_pair_commitment(
                    &c.chain_id,
                    &key,
                    2,
                    (i, j),
                    2,
                    books2[&i].peer_seed(j).unwrap(),
                )
                .unwrap()
                .into(),
            )
        })
        .collect();
    let master_anchors = BTreeMap::from([(ByteArray::new(key), anchors2.clone())]);
    let master_pairs = BTreeMap::from([(ByteArray::new(key), pairs2)]);
    let dh = QuantumTrustChain::vetkd_batch_handover_digest(
        &c.chain_id,
        2,
        &master_anchors,
        &master_pairs,
        &[(ByteArray::new(key), 3)].into(),
        &c.vetkd_handover_roster_root().unwrap(),
    )
    .unwrap();
    let test_key = handover_key(&c.chain_id, &dh, &shares2, &mut rng);
    let test_keys = [(key.into(), test_key)].into();
    let ready = QuantumTrustChain::vetkd_handover_readiness_digest(&dh, &test_keys).unwrap();
    post_act_blocks.push(next(
        &mut c,
        vec![SystemOp::CompleteVetKdBatchHandover {
            target_epoch: 2,
            master_anchors,
            master_pairs,
            master_capacities: [(ByteArray::new(key), 3)].into(),
            outgoing_signatures: sign_quorum(&dh, b"QTN-VETKD-HANDOVER-OUTGOING-V1"),
            test_keys,
            readiness_signatures: sign_quorum(&ready, b"QTN-VETKD-BATCH-HANDOVER-SIG-V2"),
        }],
        vec![],
    ));
    assert_eq!(c.vetkd_masters[&key].activated_epoch, 2);

    // Block 5 & 6: Re-authorize and deliver Order A under Epoch 2!
    let st2 = c.vetkd_masters[&key]
        .order_committee(&c.committee_epochs[&ThresholdKeySlot::VetKd])
        .unwrap();
    let roster2 = Roster {
        state: &st2,
        registrations: &c.l2_signers,
    };
    let auth2 = c.pending_syscalls[0]
        .execution()
        .unwrap()
        .authorization(&roster2, &(&ids, roster2.pair_root().unwrap()))
        .unwrap();
    post_act_blocks.push(next(
        &mut c,
        vec![SystemOp::Threshold {
            command: Command {
                call_id: call_a_id,
                action: Action::AuthorizeVetKdAttempt {
                    signers: ids.clone(),
                    votes: votes("AuthorizeVetKdAttempt", &auth2.authorization_id),
                },
            },
        }],
        vec![],
    ));
    let d2 = c.pending_syscalls[0]
        .execution()
        .unwrap()
        .derivation
        .clone()
        .unwrap();
    assert_eq!(d2.attempt.exec_epoch, 2);
    let tag_a = scope_a.canonical_scope_for_chain(&c.chain_id);
    let (tpk_a, tsk_a) = derive_public_transport_keypair(&c.chain_id, &tag_a, "public");
    let session2 = Session {
        chain: &c.chain_id,
        epoch: 2,
        sid: d2.session_id,
        use_index: d2.use_index,
        slot_id: d2.slot_id,
        decision: hash("VetKdDecision", &d2).unwrap(),
        request: *c.pending_syscalls[0].execution().unwrap().context.request_digest,
        signers: &ids,
        master: &mpk,
        scope: &tag_a,
        identity: "public",
        ct: None,
        tpk: &tpk_a,
        versions: &st2.pair_versions,
    };
    let (delta2, _) = run_quorum_distributed_sample_g(
        &shares2,
        &ids,
        d2.session_id,
        d2.slot_id,
        &tag_a,
        "public",
        &mut rng,
    )
    .unwrap();
    let contributions2: Vec<_> = ids
        .iter()
        .map(|i| {
            session2
                .contribute(
                    &shares2[i],
                    &delta2,
                    &ml_dsa_65::KG::keygen_from_seed(&seeds[i]).1.into_bytes(),
                )
                .unwrap()
        })
        .collect();
    let aggregate2 = session2
        .aggregate(&contributions2, &keys, &anchors2)
        .unwrap();
    let _ =
        client_recover_and_verify_identity_key(&mpk, &tsk_a, &tag_a, "public", &aggregate2).unwrap();
    let output_digests2: BTreeMap<_, _> = contributions2
        .iter()
        .map(|c| (c.node, c.claim().unwrap().output_digest))
        .collect();
    let contributions_root2 = ByteArray::new(hash("VetKdContributions", &contributions2).unwrap());
    let sig_hash2 = hash(
        "VetKdAggregatedReceipt",
        &(&d2, contributions_root2, &output_digests2, &aggregate2),
    )
    .unwrap();
    post_act_blocks.push(next(
        &mut c,
        vec![SystemOp::Threshold {
            command: Command {
                call_id: call_a_id,
                action: Action::DeliverVetKdReceipt {
                    derivation: VetKdAggregatedReceipt {
                        aggregate: aggregate2,
                        contributions_root: contributions_root2,
                        output_digests: output_digests2,
                        witnesses: votes("VetKdAggregatedReceipt", &sig_hash2),
                    },
                },
            },
        }],
        vec![],
    ));
    assert_eq!(c.pending_syscalls.len(), 1, "Order A delivered, Order B still live");

    // `[P1-1]`, `[P1-5]` & `[P1-6]` end-to-end verification:
    // 1. Authorize Order B (`slot_id = 1`, leaving `slot_id = 2` unallocated in `pool_slots = 3`!).
    let call_b_id = c.pending_syscalls[0].call_id();
    let roster2_b = Roster {
        state: &st2,
        registrations: &c.l2_signers,
    };
    let auth_b = c.pending_syscalls[0]
        .execution()
        .unwrap()
        .authorization(&roster2_b, &(&ids, roster2_b.pair_root().unwrap()))
        .unwrap();
    post_act_blocks.push(next(
        &mut c,
        vec![SystemOp::Threshold {
            command: Command {
                call_id: call_b_id,
                action: Action::AuthorizeVetKdAttempt {
                    signers: ids.clone(),
                    votes: votes("AuthorizeVetKdAttempt", &auth_b.authorization_id),
                },
            },
        }],
        vec![],
    ));
    let d_b = c.pending_syscalls[0]
        .execution()
        .unwrap()
        .derivation
        .clone()
        .unwrap();
    assert_eq!(d_b.slot_id, 1);

    // 2. Compute Order B's shares BEFORE replenishment (bound to pre-replenishment `anchors2`),
    //    then replenish the SAME master key (`2 -> 4` slots) on chain WHILE Order B is in flight!
    let tag_b = scope_b.canonical_scope_for_chain(&c.chain_id);
    let (tpk_b, tsk_b) = derive_public_transport_keypair(&c.chain_id, &tag_b, "public");
    let session_b = Session {
        chain: &c.chain_id,
        epoch: 2,
        sid: d_b.session_id,
        use_index: d_b.use_index,
        slot_id: d_b.slot_id,
        decision: hash("VetKdDecision", &d_b).unwrap(),
        request: *c.pending_syscalls[0].execution().unwrap().context.request_digest,
        signers: &ids,
        master: &mpk,
        scope: &tag_b,
        identity: "public",
        ct: None,
        tpk: &tpk_b,
        versions: &st2.pair_versions,
    };
    let (delta_b, _) = run_quorum_distributed_sample_g(
        &shares2,
        &ids,
        d_b.session_id,
        d_b.slot_id,
        &tag_b,
        "public",
        &mut rng,
    )
    .unwrap();
    let contributions_b: Vec<_> = ids
        .iter()
        .map(|i| {
            session_b
                .contribute(
                    &shares2[i],
                    &delta_b,
                    &ml_dsa_65::KG::keygen_from_seed(&seeds[i]).1.into_bytes(),
                )
                .unwrap()
        })
        .collect();
    let aggregate_b = session_b
        .aggregate(&contributions_b, &keys, &anchors2)
        .unwrap();
    let _ =
        client_recover_and_verify_identity_key(&mpk, &tsk_b, &tag_b, "public", &aggregate_b)
            .unwrap();

    let mut shares2_repl = shares2.clone();
    let added = qtn_core::pq_vetkd::replenish_vetkd_perturbation_pool_dev(
        &mut shares2_repl,
        2,
        &mut rng,
    )
    .unwrap();
    assert_eq!(added, vec![3, 4]);
    let anchors2_repl1: BTreeMap<_, _> = shares2_repl
        .iter()
        .map(|(&id, sh)| (id, sh.public_anchor.anchor_commitment(2, id).unwrap().into()))
        .collect();
    let repl_d1 = QuantumTrustChain::vetkd_master_pool_replenish_digest(
        &c.chain_id,
        &key,
        2,
        5,
        &anchors2_repl1,
    )
    .unwrap();
    // Back-to-back second early replenishment (`5 -> 6`) with zero authorizations in between
    // (`epoch_slots_used == 2`) must preserve `anchors2` at cutoff `2` without clobbering it!
    let added2 = qtn_core::pq_vetkd::replenish_vetkd_perturbation_pool_dev(
        &mut shares2_repl,
        1,
        &mut rng,
    )
    .unwrap();
    assert_eq!(added2, vec![5]);
    let anchors2_repl: BTreeMap<_, _> = shares2_repl
        .iter()
        .map(|(&id, sh)| (id, sh.public_anchor.anchor_commitment(2, id).unwrap().into()))
        .collect();
    let repl_d2 = QuantumTrustChain::vetkd_master_pool_replenish_digest(
        &c.chain_id,
        &key,
        2,
        6,
        &anchors2_repl,
    )
    .unwrap();
    // Also enqueue Order C (which will be authorized AFTER replenishment on `slot_id = 2`,
    // testing the exact `P1-1` low-water boundary where `slot_id = 2 < old_pool_slots = 3`!).
    let tau_c = tau_b + 5;
    let scope_c = VetKdIdentityScope::TimeLockUnixSec {
        unlock_unix_secs: tau_c,
    };
    let (tag_c, _) = scope_c.extraction_input(&c.chain_id, "").unwrap();
    let (tpk_c, tsk_c) =
        qtn_core::pq_vetkd::derive_public_transport_keypair(&c.chain_id, &tag_c, "public");
    let tx_c = sign_passkey_tx(
        alice,
        "alice",
        c.accounts[&alice].tx_nonce + 1,
        SystemPrimitivePayload::DeriveVetKdByKey {
            app_read_deps: vec![],
            master_key_id: key.into(),
            scope: scope_c,
            sub_identity: String::new(),
            transport: TransportKeyRef::PublicDeterministic,
        },
        Some(&sk_a),
        None,
    );
    post_act_blocks.push(next(
        &mut c,
        vec![
            SystemOp::ReplenishVetKdMasterPool {
                target_master_key_id: key.into(),
                target_epoch: 2,
                new_pool_slots: 5,
                anchor_commitments: anchors2_repl1,
                readiness_signatures: sign_quorum(&repl_d1, b"QTN-VETKD-MASTER-REPLENISH-SIG-V1"),
            },
            SystemOp::ReplenishVetKdMasterPool {
                target_master_key_id: key.into(),
                target_epoch: 2,
                new_pool_slots: 6,
                anchor_commitments: anchors2_repl.clone(),
                readiness_signatures: sign_quorum(&repl_d2, b"QTN-VETKD-MASTER-REPLENISH-SIG-V1"),
            },
        ],
        vec![tx_c],
    ));
    assert_eq!(c.vetkd_masters[&key].pool_capacity(), 6);
    assert_eq!(
        c.vetkd_masters[&key].prior_anchor_generations.get(&2),
        Some(&anchors2),
        "P1-1: prior_anchor_generations must be keyed by epoch_slots_used=2 (not old pool_slots=3) and preserved across back-to-back refills"
    );
    assert!(!c.vetkd_masters[&key].prior_anchor_generations.contains_key(&3));

    // 3. `[P1-5]`: Deliver Order B AFTER `ReplenishVetKdMasterPool` — MUST NOT hit `stale attempt`!
    //    AND simultaneously authorize Order C on newly replenished `slot_id = 2`!
    let call_c_id = c.pending_syscalls[1].call_id();
    let st2_repl = c.vetkd_masters[&key]
        .order_committee(&c.committee_epochs[&ThresholdKeySlot::VetKd])
        .unwrap();
    let roster2_repl = Roster {
        state: &st2_repl,
        registrations: &c.l2_signers,
    };
    let auth_c = c.pending_syscalls[1]
        .execution()
        .unwrap()
        .authorization(&roster2_repl, &(&ids, roster2_repl.pair_root().unwrap()))
        .unwrap();
    let out_digests_b: BTreeMap<_, _> = contributions_b
        .iter()
        .map(|ch| (ch.node, ch.claim().unwrap().output_digest))
        .collect();
    let contrib_root_b = ByteArray::new(hash("VetKdContributions", &contributions_b).unwrap());
    let sig_hash_b = hash(
        "VetKdAggregatedReceipt",
        &(&d_b, contrib_root_b, &out_digests_b, &aggregate_b),
    )
    .unwrap();
    post_act_blocks.push(next(
        &mut c,
        vec![
            SystemOp::Threshold {
                command: Command {
                    call_id: call_b_id,
                    action: Action::DeliverVetKdReceipt {
                        derivation: VetKdAggregatedReceipt {
                            aggregate: aggregate_b,
                            contributions_root: contrib_root_b,
                            output_digests: out_digests_b,
                            witnesses: votes("VetKdAggregatedReceipt", &sig_hash_b),
                        },
                    },
                },
            },
            SystemOp::Threshold {
                command: Command {
                    call_id: call_c_id,
                    action: Action::AuthorizeVetKdAttempt {
                        signers: ids.clone(),
                        votes: votes("AuthorizeVetKdAttempt", &auth_c.authorization_id),
                    },
                },
            },
        ],
        vec![],
    ));
    assert_eq!(c.pending_syscalls.len(), 1, "Order B delivered post-replenishment; Order C authorized");

    // 4. `[P1-6]`: Extract & deliver Order C using newly replenished `slot_id = 2` on the SAME master key!
    let d_c = c.pending_syscalls[0]
        .execution()
        .unwrap()
        .derivation
        .clone()
        .unwrap();
    assert_eq!(d_c.slot_id, 2);
    let session_c = Session {
        chain: &c.chain_id,
        epoch: 2,
        sid: d_c.session_id,
        use_index: d_c.use_index,
        slot_id: d_c.slot_id,
        decision: hash("VetKdDecision", &d_c).unwrap(),
        request: *c.pending_syscalls[0].execution().unwrap().context.request_digest,
        signers: &ids,
        master: &mpk,
        scope: &tag_c,
        identity: "public",
        ct: None,
        tpk: &tpk_c,
        versions: &st2_repl.pair_versions,
    };
    let (delta_c, _) = run_quorum_distributed_sample_g(
        &shares2_repl,
        &ids,
        d_c.session_id,
        d_c.slot_id,
        &tag_c,
        "public",
        &mut rng,
    )
    .unwrap();
    let contributions_c: Vec<_> = ids
        .iter()
        .map(|i| {
            session_c
                .contribute(
                    &shares2_repl[i],
                    &delta_c,
                    &ml_dsa_65::KG::keygen_from_seed(&seeds[i]).1.into_bytes(),
                )
                .unwrap()
        })
        .collect();
    let aggregate_c = session_c
        .aggregate(&contributions_c, &keys, &anchors2_repl)
        .unwrap();
    let _ =
        client_recover_and_verify_identity_key(&mpk, &tsk_c, &tag_c, "public", &aggregate_c)
            .unwrap();
    let out_digests_c: BTreeMap<_, _> = contributions_c
        .iter()
        .map(|ch| (ch.node, ch.claim().unwrap().output_digest))
        .collect();
    let contrib_root_c = ByteArray::new(hash("VetKdContributions", &contributions_c).unwrap());
    let sig_hash_c = hash(
        "VetKdAggregatedReceipt",
        &(&d_c, contrib_root_c, &out_digests_c, &aggregate_c),
    )
    .unwrap();
    post_act_blocks.push(next(
        &mut c,
        vec![SystemOp::Threshold {
            command: Command {
                call_id: call_c_id,
                action: Action::DeliverVetKdReceipt {
                    derivation: VetKdAggregatedReceipt {
                        aggregate: aggregate_c,
                        contributions_root: contrib_root_c,
                        output_digests: out_digests_c,
                        witnesses: votes("VetKdAggregatedReceipt", &sig_hash_c),
                    },
                },
            },
        }],
        vec![],
    ));
    assert!(c.pending_syscalls.is_empty());

    // Verify full Simplex replay & cold KV restore reproduce bit-exact V8 state roots!
    let expected_root = c.v8_state_root();
    let exported_entries: Vec<([u8; 32], Vec<u8>)> = c
        .export_full_state_delta()
        .to_kv_writes()
        .unwrap()
        .into_iter()
        .filter_map(|(k, v)| Some((k, v?)))
        .collect();
    let static_anchor = c.export_genesis_static_anchor();
    let last_hdr = c.last_block_header_hash;

    c.restore_ledger_snapshot(start_snap).unwrap();
    for blk in &blocks {
        c.replay_simplex_block(blk).unwrap();
        assert_eq!(c.v8_state_root(), blk.state_root);
    }
    c.restore_ledger_snapshot(pre_act_snap).unwrap();
    for blk in &post_act_blocks {
        c.replay_simplex_block(blk).unwrap();
        assert_eq!(c.v8_state_root(), blk.state_root);
    }
    assert_eq!(c.v8_state_root(), expected_root);

    let (mut restored, _) = build_headless_test_chain(0x40c2);
    restored
        .restore_from_state_entries(&static_anchor, last_hdr, exported_entries)
        .unwrap();
    assert_eq!(restored.v8_state_root(), expected_root);
}

#[test]
fn ephemeral_batch_switch_prunes_superseded_batch_and_supports_rollback() {
    use qtn_core::beacon_pke::{
        run_beacon_batch_keygen, sign_beacon_batch_manifest, BeaconPkBatchRecord,
    };
    use qtn_core::state_delta::beacon_batch_state_key;

    let (mut chain, mut rng) = build_headless_test_chain(0xBE4C_9001);
    chain.beacon_window_blocks = 3;
    chain.beacon_window_slots = 0;
    let (l2_seeds, _) = setup_2_of_4_l2_committee(&mut chain, &mut rng);
    let chain_id = chain.chain_id.clone();

    let make_batch = |batch_id: u64, rng: &mut ChaCha20Rng| {
        let (manifest, pks, _) =
            run_beacon_batch_keygen(&chain_id, batch_id, 1, 1, 4, 2, &[1, 2, 3, 4], rng).unwrap();
        let mut sigs = BTreeMap::new();
        for nid in [1u32, 2, 3] {
            sigs.insert(
                nid,
                sign_beacon_batch_manifest(&chain_id, &manifest, &l2_seeds[&nid]).unwrap(),
            );
        }
        BeaconPkBatchRecord {
            manifest,
            committee_signatures: sigs,
            round_pks: pks.values().map(|(pk, _)| pk.pk_packed.clone()).collect(),
        }
    };

    let pre_snap = chain.export_ledger_snapshot();
    let batch1 = make_batch(1, &mut rng);
    chain
        .apply_system_op(SystemOp::RegisterBeaconPkBatch { batch: batch1 })
        .unwrap();
    let b1 = chain
        .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![])
        .unwrap();
    assert_eq!(chain.active_beacon_batch_id, Some(1));
    assert!(chain.beacon_entries.contains_key(&beacon_batch_state_key(1)));

    // Speculative Simplex filter registering batch 2 must emit a Delete (`None`) for batch 1
    // AND roll `chain` cleanly back to batch 1 when speculative execution returns!
    let batch2 = make_batch(2, &mut rng);
    let mut premature = batch2.clone();
    let (manifest, pks, _) =
        run_beacon_batch_keygen(&chain_id, 2, 1, 2, 4, 2, &[1, 2, 3, 4], &mut rng).unwrap();
    premature.manifest = manifest;
    premature.round_pks = pks.values().map(|(pk, _)| pk.pk_packed.clone()).collect();
    for (nid, sig) in &mut premature.committee_signatures {
        *sig = sign_beacon_batch_manifest(&chain_id, &premature.manifest, &l2_seeds[nid]).unwrap();
    }
    let op = SystemOp::RegisterBeaconPkBatch { batch: premature };
    // The first batch and a batch replacing an old epoch have identical coverage requirements.
    chain.active_beacon_batch_id = None;
    assert_eq!(
        chain
            .capture_beacon_op_preflight(&op)
            .unwrap()
            .verify(&op)
            .unwrap_err(),
        "BEACON_BATCH_SWITCH_TOO_EARLY"
    );
    assert_eq!(
        chain.apply_system_op(op.clone()).unwrap_err(),
        "BEACON_BATCH_SWITCH_TOO_EARLY"
    );
    chain.active_beacon_batch_id = Some(1);
    assert_eq!(
        chain
            .capture_beacon_op_preflight(&op)
            .unwrap()
            .verify(&op)
            .unwrap_err(),
        "BEACON_BATCH_SWITCH_TOO_EARLY"
    );
    assert_eq!(
        chain.apply_system_op(op).unwrap_err(),
        "BEACON_BATCH_SWITCH_TOO_EARLY"
    );
    let member = chain.committee_epochs[&qtn_core::committee::ThresholdKeySlot::VetKd].members[&1];
    let bond = chain.accounts[&member].locked_bond_uqtn;
    chain.accounts.get_mut(&member).unwrap().locked_bond_uqtn = 0;
    assert!(!chain.l2_committee_auth_pks().contains_key(&1));
    chain.accounts.get_mut(&member).unwrap().locked_bond_uqtn = bond;
    let mut subset = batch2.clone();
    subset.manifest.member_share_roots.remove(&3);
    let op = SystemOp::RegisterBeaconPkBatch { batch: subset };
    assert_eq!(
        chain.apply_system_op(op).unwrap_err(),
        "BEACON_BATCH_MEMBER_NOT_IN_COMMITTEE"
    );
    let proposer = *chain
        .accounts
        .keys()
        .find(|id| !id.is_system_reserved())
        .unwrap();
    let filt = chain
        .prepare_simplex_block_filtered_with_randao(
            proposer,
            chain.next_block_height().unwrap(),
            chain.last_block_timestamp_ms + 2_000,
            1,
            [0x22; 32],
            None,
            vec![SystemOp::RegisterBeaconPkBatch {
                batch: batch2.clone(),
            }],
            vec![],
            vec![],
            vec![],
            false,
        )
        .unwrap();
    assert!(filt.rejected_pre_sys_ops.is_empty());
    assert_eq!(
        filt.prepared
            .state_delta()
            .beacon_entries
            .get(&beacon_batch_state_key(1)),
        Some(&None),
        "StateDelta must explicitly delete superseded batch 1 on batch switch"
    );
    assert!(
        filt.prepared
            .state_delta()
            .beacon_entries
            .get(&beacon_batch_state_key(2))
            .is_some_and(Option::is_some),
        "StateDelta must insert active batch 2"
    );
    // Rollback verified: `chain` still holds batch 1 and NOT batch 2.
    assert_eq!(chain.active_beacon_batch_id, Some(1));
    assert!(chain.beacon_entries.contains_key(&beacon_batch_state_key(1)));
    assert!(!chain.beacon_entries.contains_key(&beacon_batch_state_key(2)));

    // Now actually apply and finalize batch 2: batch 1 must be pruned from live `beacon_entries`.
    chain
        .apply_system_op(SystemOp::RegisterBeaconPkBatch { batch: batch2 })
        .unwrap();
    let b2 = chain
        .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![])
        .unwrap();
    assert_eq!(chain.active_beacon_batch_id, Some(2));
    assert!(!chain.beacon_entries.contains_key(&beacon_batch_state_key(1)));
    assert!(chain.beacon_entries.contains_key(&beacon_batch_state_key(2)));

    // Replay and V8 cold restore reproduce bit-exact roots with only batch 2 present.
    let expected_root = chain.v8_state_root();
    let exported_entries: Vec<([u8; 32], Vec<u8>)> = chain
        .export_full_state_delta()
        .to_kv_writes()
        .unwrap()
        .into_iter()
        .filter_map(|(k, v)| Some((k, v?)))
        .collect();
    let static_anchor = chain.export_genesis_static_anchor();
    let last_hdr = chain.last_block_header_hash;
    let fast_pk = chain.fast_consensus.pk.clone();
    chain.restore_ledger_snapshot(pre_snap).unwrap();
    for blk in [&b1, &b2] {
        chain.replay_block(blk, &fast_pk).unwrap();
        assert_eq!(chain.v8_state_root(), blk.state_root);
    }
    assert_eq!(chain.v8_state_root(), expected_root);
    assert!(!chain.beacon_entries.contains_key(&beacon_batch_state_key(1)));

    let (mut restored, _) = build_headless_test_chain(0xBE4C_9001);
    restored
        .restore_from_state_entries(&static_anchor, last_hdr, exported_entries)
        .unwrap();
    assert_eq!(restored.v8_state_root(), expected_root);
    assert_eq!(restored.active_beacon_batch_id, Some(2));
    assert!(!restored.beacon_entries.contains_key(&beacon_batch_state_key(1)));
    assert!(restored.beacon_entries.contains_key(&beacon_batch_state_key(2)));
}
