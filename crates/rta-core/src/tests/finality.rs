use super::*;

#[test]
fn test_fast_plane_43_of_64_128bit_pq_ntt_and_tamper_resistance() {
    let mut rng = ChaCha20Rng::seed_from_u64(64_43_2026);
    let fast_plane = FastConsensusPlane::bootstrap(43, 64, &mut rng);
    // Must use >= f + 1 = 22 dealers for 43-of-64!
    assert_eq!(fast_plane.pk.dealer_count, 22);
    assert_eq!(fast_plane.pk.t_pub.len(), 10);

    let mut kv_map = BTreeMap::new();
    let issuer_ski = [0xAA; 20];
    let all_validators: Vec<u32> = (1..=64).collect();

    for height in 1..=3u64 {
        let mut quorum = all_validators.clone();
        quorum.shuffle(&mut rng);
        quorum.truncate(43);
        quorum.sort_unstable();

        let serial = vec![0x40, 0, 0, 0, 0, 0, 0, height as u8];
        let smt_key = crate::mtc_plants::leaf_or_mtc_cert_smt_key(
            &issuer_ski,
            crate::mtc_plants::QTN_DEFAULT_PEN,
            &serial,
        );
        let uri = format!("did:qtn:agent-{}", height);
        let spki_hash = [height as u8; 32];
        let expires = height + DEFAULT_LEAF_VALIDITY_BLOCKS;
        let rec = CtCertRecord {
            serial_bytes: serial.clone().into(),
            subject_dn: uri.clone(),
            spki_sha256: spki_hash.into(),
            logged_at_height: height,
            updated_at_height: height,
            expires_at_height: expires,
            status: CertLifecycleStatus::Active,
            expires_at_unix_secs: 0,
        };
        let v8_key = crate::state_delta::cert_state_key(&smt_key);
        let persisted = crate::state_delta::PersistedCertState {
            record: rec,
            revocation_date: None,
            owner: None,
        };
        kv_map.insert(
            v8_key,
            crate::state_delta::encode_cert_value(&smt_key, &persisted).unwrap(),
        );
        let root = crate::state_delta::compute_standalone_v8_state_root(&kv_map);
        let crate::state_delta::V8StateProof::Inclusion(v8_cert_proof) =
            crate::state_delta::prove_standalone_v8_state_key(&kv_map, &v8_key)
        else {
            panic!("expected V8 inclusion proof");
        };

        let session = ConsensusSession {
            purpose: ConsensusPurpose::SmtRootCertification,
            height,
            view_round: 2,
            state_root: root,
        };
        let r1 = fast_plane.preprocess_round1(&quorum, session, &mut rng);
        let blk_sig = fast_plane.certify(r1);
        assert!(blk_sig.verify(&fast_plane.pk));
        assert!(blk_sig.verify_for(&fast_plane.pk, ConsensusPurpose::SmtRootCertification));
        assert!(!blk_sig.verify_for(&fast_plane.pk, ConsensusPurpose::BlockFinality));
        // Relabelling the purpose breaks the challenge binding (domain separation).
        let mut relabelled = blk_sig.clone();
        relabelled.purpose = ConsensusPurpose::BlockFinality as u8;
        assert!(!relabelled.verify(&fast_plane.pk));
        let mut unknown = blk_sig.clone();
        unknown.purpose = 7;
        assert!(!unknown.verify(&fast_plane.pk));
        // Same height + view, different purpose => different masks/challenge, both valid.
        let r1b = fast_plane.preprocess_round1(
            &quorum,
            ConsensusSession {
                purpose: ConsensusPurpose::BlockFinality,
                ..session
            },
            &mut rng,
        );
        let fin_sig = fast_plane.certify(r1b);
        assert!(fin_sig.verify_for(&fast_plane.pk, ConsensusPurpose::BlockFinality));
        assert_ne!(fin_sig.c_tilde, blk_sig.c_tilde);

        // Regression: mutating signer_count MUST fail verify()!
        let mut bad_count = blk_sig.clone();
        bad_count.signer_count = 64;
        assert!(!bad_count.verify(&fast_plane.pk));

        // Regression: truncated polynomial MUST return false (NOT panic)!
        let mut bad_len = blk_sig.clone();
        bad_len.z_resp[0].0.pop();
        assert!(!bad_len.verify(&fast_plane.pk));

        let cred = PqIccsaCredential {
            identity_uri: uri,
            record_serial: serial.clone().into(),
            spki_sha256: spki_hash.into(),
            logged_at_height: height,
            updated_at_height: height,
            expires_at_height: expires,
            is_active: true,
            v8_cert_proof,
            block_consensus_sig: blk_sig,
        };
        assert!(cred.verify_offline(&fast_plane.pk, &issuer_ski));
        // Freshness: the relying party's known height bounds the proof age.
        let pk = &fast_plane.pk;
        assert!(cred.verify_offline_fresh(pk, &issuer_ski, height, 10));
        assert!(cred.verify_offline_fresh(pk, &issuer_ski, height + 10, 10));
        assert!(!cred.verify_offline_fresh(pk, &issuer_ski, height + 11, 10));
        assert!(!cred.verify_offline_fresh(pk, &issuer_ski, height.saturating_sub(1), 10));
        assert!(!cred.verify_offline_fresh(pk, &issuer_ski, expires + 1, u64::MAX));
    }
}

#[test]
fn test_pq_vetkd_zk_rejects_cross_scope_replay_transplanted_proofs_and_tampering() {
    let mut rng = ChaCha20Rng::seed_from_u64(888_999_2026);
    let prf_books = setup_pairwise_prf_network(13, &mut rng);
    let ids_13: Vec<NodeId> = (1..=13).collect();
    let (mpk, rep_shares) =
        run_pq_vetkd_dkg_with_ids(1, 9, &ids_13, 4, &prf_books, &mut rng).unwrap();
    assert_eq!(mpk.dealer_count, 5);

    let secret_vault_key = b"dMsg-PQ-Recovery-Seed-2026-SGT!!";
    let ct = pq_vetkd_encrypt(
        &mpk,
        "sys:vetkd::timelock-seal",
        "unlock_height:100",
        secret_vault_key,
        &mut rng,
    );
    let (tpk, tsk) = generate_transport_keypair(&mut rng);
    let signer_set: Vec<NodeId> = vec![1, 2, 4, 5, 7, 8, 10, 11, 13];

    // 1. Regression (v0.2.1 2-query cross-contract check):
    // Replaying ciphertext under mismatched scope MUST be rejected BEFORE share release!
    let cross_err = derive_quorum_encrypted_vetkd_shares(
        &rep_shares,
        &signer_set,
        10,
        0,
        "sys:vetkd::dmsg-vault",
        "attacker:a",
        Some(&ct),
        &tpk,
        &mut rng,
    )
    .unwrap_err();
    assert!(cross_err.contains("VETKD_SCOPE_MISMATCH"));

    // 2. Truncated or malformed KEM header is rejected before share derivation:
    let mut bad_kem_ct = ct.clone();
    bad_kem_ct.kem_packed = serde_bytes::ByteBuf::from(vec![0u8; 64]);
    assert!(bad_kem_ct
        .validate_structure("sys:vetkd::timelock-seal", "unlock_height:100")
        .is_err());
    assert!(derive_quorum_encrypted_vetkd_shares(
        &rep_shares,
        &signer_set,
        11,
        0,
        "sys:vetkd::timelock-seal",
        "unlock_height:100",
        Some(&bad_kem_ct),
        &tpk,
        &mut rng,
    )
    .is_err());

    // 3. Tampered payload / KEM ciphertext is rejected by FO IND-CCA2 on client decrypt!
    let mut tampered_ct = ct.clone();
    tampered_ct.encrypted_payload.as_mut()[0] ^= 0xFF;

    // 4. Legitimate 9-of-13 decryption via 3-step Distributed Secret `SampleG` succeeds with 0% error!
    let (enc_shares, _) = derive_quorum_encrypted_vetkd_shares(
        &rep_shares,
        &signer_set,
        12,
        0,
        "sys:vetkd::timelock-seal",
        "unlock_height:100",
        Some(&ct),
        &tpk,
        &mut rng,
    )
    .unwrap();
    let agg = aggregate_encrypted_vetkd_shares(&enc_shares, 9).unwrap();
    assert!(client_decrypt_with_vetkd_share(&mpk, &tsk, &tampered_ct, &agg).is_err());
    let recovered = client_decrypt_with_vetkd_share(&mpk, &tsk, &ct, &agg).unwrap();
    assert_eq!(recovered.as_slice(), secret_vault_key);
}
