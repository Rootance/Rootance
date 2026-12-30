//! Integration tests exercising `rta-core` light-client and `PQ-TKD` cross-epoch / pool-spill
//! invariants via isolated `rta-testkit` fixtures (zero `dev-single-host` feature flags on `rta-core`).

use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;
use rta_core::account_id::AccountId;
use rta_core::block::{SimplexHeader, SIMPLEX_HEADER_VERSION};
use rta_core::light_client::{
    verify_tkd_master_wire, SimplexProofAuthCbor, SimplexStateProof, SimplexVerifierTrust,
    StateProofEnvelope, SubStateProof, TkdKeysResponse,
};
use rta_core::mtc_plants::MtcSingleLogFrontier;
use rta_core::pq_tkd::lifecycle::{MasterBudget, MasterLifecycleStatus, Purpose};
use rta_core::pq_tkd::{
    aggregate_encrypted_tkd_shares, client_decrypt_with_tkd_share,
    client_recover_and_verify_identity_key, derive_quorum_encrypted_tkd_shares,
    generate_transport_keypair, replica_prove_standalone_tkd_share_with_delta,
    replica_tkd_share_from_vault_u64, replica_tkd_share_to_vault_bytes,
    replica_tkd_share_to_vault_u64, run_pq_tkd_dkg_with_ids, run_pq_tkd_dkg_with_rho,
    run_quorum_distributed_sample_g, sample_unit_gauss_cdt_q20, tkd_ibe_encrypt,
    try_tkd_ibe_encrypt, verify_replica_tkd_share_proof_with_delta,
    verify_tkd_vault_bytes_and_anchor_commitment, ReplicaTkdShare, TkdRatchetSession,
    ValidatedTkdMpk, MAX_IN_RAM_PERTURB_SLOTS, Q_MP12,
};
use rta_core::shamir::{setup_pairwise_prf_network, NodeId, PairwisePrfBook};
use rta_core::state_delta::{
    encode_tkd_budget_value, encode_tkd_master_value, tkd_budget_state_key, tkd_master_state_key,
    TkdMasterRecord,
};
use rta_core::wire_codec::{self, WireFormat};
use rta_testkit::{
    replenish_tkd_perturbation_pool_dev, reshare_pq_tkd_committee_with_ids,
    test_single_leaf_qmdb_exclusion_proof, test_single_leaf_qmdb_inclusion_proof,
    test_stark_landmark,
};
use serde_bytes::ByteArray;
use shake::{ExtendableOutput, Shake256, Update};
use std::collections::BTreeMap;
use std::sync::Arc;

#[test]
fn tkd_master_proof_rejects_exclusion_or_mismatched_budget_subproof() {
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

    let header = SimplexHeader {
        version: SIMPLEX_HEADER_VERSION,
        chain_id: "epoch-test".into(),
        epoch: 1,
        view: 999,
        parent_view: 998,
        parent_digest: ByteArray::new([0; 32]),
        proposer_validator_idx: 0,
        proposer_account: AccountId::from_u128(1 << 40),
        height: 1,
        timestamp_unix_ms: 999,
        block_state_root: ByteArray::new([0; 32]),
        header_hash: ByteArray::new([0; 32]),
        state_root: master_root.into(),
        parent_header_log_root: MtcSingleLogFrontier::new(1).root_hash().into(),
        ct_mmb_root: ByteArray::new([0; 32]),
        tx_subtree_root: ByteArray::new([0; 32]),
        system_ops_subtree_root: ByteArray::new([0; 32]),
        receipts_subtree_root: ByteArray::new([0; 32]),
        witness_subtree_root: ByteArray::new([0; 32]),
        tx_count: 0,
        system_op_count: 0,
        block_entropy: ByteArray::new([0; 32]),
        randao_reveal: ByteArray::new([0; 32]),
        next_randao_commit: ByteArray::new([0; 32]),
        latest_strong_beacon: ByteArray::new([0; 32]),
        latest_strong_beacon_round: 0,
        settled_strong_beacon: None,
    };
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

#[test]
fn dynamic_9_of_13_to_11_of_16_with_node_id_gt_20_preserves_mpk_and_verifies_stark() {
    let mut rng = ChaCha20Rng::seed_from_u64(0x2026_03A3);
    let epoch1_ids: Vec<NodeId> = (1..=13).collect();
    let prf1 = BTreeMap::new();
    let (mpk1, reps1) = run_pq_tkd_dkg_with_ids(1, 9, &epoch1_ids, 4, &prf1, &mut rng).unwrap();

    let scope = "dacme:https://vault.rta.network";
    let identity = "epoch1-sealed-record";
    let ct_epoch1 = tkd_ibe_encrypt(&mpk1, scope, identity, b"cross-epoch-mp12-secret", &mut rng);

    let old_quorum: BTreeMap<NodeId, ReplicaTkdShare> = [1u32, 2, 4, 5, 7, 8, 10, 11, 13]
        .into_iter()
        .map(|id| (id, reps1[&id].clone()))
        .collect();
    let epoch2_ids: Vec<NodeId> = vec![
        2, 4, 7, 10, 13, 15, 18, 21, 22, 23, 24, 25, 26, 27, 28, 29,
    ];
    assert_eq!(epoch2_ids.len(), 16);
    let (mpk2, reps2) = reshare_pq_tkd_committee_with_ids(
        &old_quorum,
        2,
        11,
        &epoch2_ids,
        4,
        &BTreeMap::new(),
        &mut rng,
    )
    .unwrap();

    assert_eq!(mpk1.rho_a, mpk2.rho_a);
    assert_eq!(mpk1.b_packed, mpk2.b_packed);
    assert_eq!(mpk1.mpk_digest, mpk2.mpk_digest);
    assert_eq!(mpk1.master_key_id().unwrap(), mpk2.master_key_id().unwrap());
    assert_eq!(
        (mpk2.threshold, mpk2.num_parties, mpk2.dealer_count),
        (11, 16, 9)
    );

    let (tpk, tsk) = generate_transport_keypair(&mut rng);
    let quorum2: Vec<NodeId> = vec![2, 7, 13, 18, 21, 22, 24, 25, 27, 28, 29];
    assert_eq!(quorum2.len(), 11);

    let (enc_shares, delta_z_packed) = derive_quorum_encrypted_tkd_shares(
        &reps2,
        &quorum2,
        202,
        1,
        scope,
        identity,
        Some(&ct_epoch1),
        &tpk,
        &mut rng,
    )
    .unwrap();

    assert!(
        run_quorum_distributed_sample_g(
            &reps2,
            &quorum2,
            203,
            1,
            scope,
            "different-identity",
            &mut rng,
        )
        .is_err(),
        "perturbation slot reuse across distinct sessions must be rejected"
    );

    let anchor_com27 = reps2[&27].public_anchor.anchor_commitment(2, 27).unwrap();
    let dispute_share27 = replica_prove_standalone_tkd_share_with_delta(
        &reps2[&27],
        &quorum2,
        202,
        1,
        scope,
        identity,
        Some(&ct_epoch1),
        &tpk,
        &delta_z_packed,
        &mut rng,
    )
    .unwrap();
    let opt_share27 = enc_shares.iter().find(|s| s.node_id == 27).unwrap();
    assert_eq!(dispute_share27.u_packed, opt_share27.u_packed);
    assert_eq!(dispute_share27.v_packed, opt_share27.v_packed);
    verify_replica_tkd_share_proof_with_delta(
        &mpk2,
        2,
        &anchor_com27,
        &quorum2,
        202,
        1,
        scope,
        identity,
        &tpk,
        &delta_z_packed,
        &dispute_share27,
    )
    .unwrap();

    let agg = aggregate_encrypted_tkd_shares(&enc_shares, 11).unwrap();
    let pt = client_decrypt_with_tkd_share(&mpk2, &tsk, &ct_epoch1, &agg).unwrap();
    assert_eq!(pt, b"cross-epoch-mp12-secret");

    let vault_words = replica_tkd_share_to_vault_u64(&reps2[&27]);
    let restored = replica_tkd_share_from_vault_u64(
        27,
        2,
        &mpk2,
        &vault_words,
        PairwisePrfBook {
            peer_seeds: BTreeMap::new(),
        },
    )
    .unwrap();
    assert_eq!(
        restored.public_anchor.anchor_commitment(2, 27).unwrap(),
        reps2[&27].public_anchor.anchor_commitment(2, 27).unwrap()
    );

    let mut tampered_rep = reps2[&27].clone();
    tampered_rep.r_trap_share[0][0][0] = (tampered_rep.r_trap_share[0][0][0] + 1) % Q_MP12;
    let tampered_bytes = replica_tkd_share_to_vault_bytes(&tampered_rep);
    assert!(
        verify_tkd_vault_bytes_and_anchor_commitment(2, 27, &tampered_bytes).is_err(),
        "vault loader must reject trapdoor share that contradicts embedded Y_R/Z_R anchor"
    );
    let mut bad_mpk = mpk2.clone();
    Arc::make_mut(&mut bad_mpk.b_packed).as_mut()[0] ^= 0x01;
    assert!(bad_mpk.validate().is_err());
    assert!(try_tkd_ibe_encrypt(&bad_mpk, scope, identity, b"x", &mut rng).is_err());
}

#[test]
fn vk03_vk11_vk12_pool_replenish_spill_45_extractions_cdt_kurtosis_and_ratchet() {
    let mut rng = ChaCha20Rng::seed_from_u64(0x2026_04B2);

    let mut h = Shake256::default();
    h.update(b"cdt-kurtosis-audit");
    let mut xof = h.finalize_xof();
    let n_samples = 40_000usize;
    let mut m2 = 0.0f64;
    let mut m4 = 0.0f64;
    for _ in 0..n_samples {
        let x = (sample_unit_gauss_cdt_q20(&mut xof) as f64) / ((1u64 << 20) as f64);
        let x2 = x * x;
        m2 += x2;
        m4 += x2 * x2;
    }
    m2 /= n_samples as f64;
    m4 /= n_samples as f64;
    let excess_kurtosis = (m4 / (m2 * m2)) - 3.0;
    assert!((m2 - 1.0).abs() < 0.03, "CDT variance {m2} drifted from 1.0");
    assert!(
        excess_kurtosis.abs() < 0.08,
        "CDT excess kurtosis {excess_kurtosis} too large"
    );

    let spill_root = std::env::temp_dir().join(format!(
        "rta_tkd_spill_test_{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&spill_root);
    let prf = setup_pairwise_prf_network(4, &mut rng);
    let (mpk, mut reps) = run_pq_tkd_dkg_with_ids(1, 3, &[1, 2, 3, 4], 8, &prf, &mut rng).unwrap();
    let v_mpk = ValidatedTkdMpk::try_new(mpk.clone()).unwrap();
    for (&id, rep) in reps.iter_mut() {
        rep.attach_perturbation_spill_dir(spill_root.join(format!("node-{id}")))
            .unwrap();
    }
    let added = replenish_tkd_perturbation_pool_dev(&mut reps, 40, &mut rng).unwrap();
    assert_eq!(added.len(), 40);
    for rep in reps.values() {
        assert!(rep.perturbation_pool.len() <= MAX_IN_RAM_PERTURB_SLOTS);
        assert_eq!(rep.available_perturbation_slots(), 48);
    }

    let (tpk, tsk) = generate_transport_keypair(&mut rng);
    let quorum = [1u32, 2, 4];
    const FULL_EXTRACT_SLOTS: [u64; 6] = [0, 15, 16, 17, 32, 44];
    let mut last_sk = None;
    for slot_id in 0..45u64 {
        if FULL_EXTRACT_SLOTS.contains(&slot_id) {
            let id_str = format!("msg/{slot_id}");
            let ct = v_mpk
                .encrypt("self:vk03", &id_str, b"spilled-slot-ok", &mut rng)
                .unwrap();
            let (shares, _) = derive_quorum_encrypted_tkd_shares(
                &reps,
                &quorum,
                1000 + slot_id,
                slot_id,
                "self:vk03",
                &id_str,
                Some(&ct),
                &tpk,
                &mut rng,
            )
            .unwrap();
            let agg = aggregate_encrypted_tkd_shares(&shares, 3).unwrap();
            let sk = client_recover_and_verify_identity_key(&mpk, &tsk, "self:vk03", &id_str, &agg)
                .unwrap();
            assert_eq!(v_mpk.decrypt(&sk, &ct).unwrap(), b"spilled-slot-ok");
            if slot_id == 44 {
                last_sk = Some(sk);
            }
        } else {
            for &id in &quorum {
                let rep = &reps[&id];
                let loaded = rep.load_slot_clone(slot_id).unwrap();
                assert_eq!(loaded.slot_id, slot_id);
                let mut rt = rep.runtime_slots.lock().unwrap();
                assert!(rt.loaded_spill_cache.len() <= MAX_IN_RAM_PERTURB_SLOTS);
                rt.consumed_slots
                    .insert(slot_id, (1000 + slot_id, [slot_id as u8; 32]));
            }
        }
    }
    assert_eq!(reps[&1].available_perturbation_slots(), 3);
    let _ = std::fs::remove_dir_all(&spill_root);

    let sk44 = last_sk.unwrap();
    let mut sender_ratchet = TkdRatchetSession::from_derived_identity_key(&sk44, b"chat-v1");
    let mut recv_ratchet = TkdRatchetSession::from_derived_identity_key(&sk44, b"chat-v1");
    drop(sk44);

    let (s0, c0) = sender_ratchet.seal_next(b"hdr0", b"first-secret").unwrap();
    let (s1, c1) = sender_ratchet.seal_next(b"hdr1", b"second-secret").unwrap();
    assert_eq!(
        recv_ratchet.open_next(s0, b"hdr0", &c0).unwrap(),
        b"first-secret"
    );
    assert!(recv_ratchet.open_next(s0, b"hdr0", &c0).is_err());
    assert_eq!(
        recv_ratchet.open_next(s1, b"hdr1", &c1).unwrap(),
        b"second-secret"
    );
}
