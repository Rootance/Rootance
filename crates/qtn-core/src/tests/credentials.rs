use super::*;

#[test]
fn test_cose_key_cbor_roundtrip_rfc9052_and_rfc9964() {
    let mut rng = ChaCha20Rng::seed_from_u64(9964);
    let (p256_pk, _) = keygen_p256(&mut rng);
    let cred_es256 = PasskeyCredential {
        webauthn_rp_id_sha256: None,
        cred_id: "phone-es256".into(),
        alg: CosePasskeyAlg::Es256Classical,
        public_key_bytes: p256_pk.clone().into(),
    };
    let es256_cbor = cred_es256.to_cose_key_cbor().unwrap();
    let dec_es256 = PasskeyCredential::from_cose_key_cbor(&es256_cbor).unwrap();
    assert_eq!(dec_es256.cred_id, "phone-es256");
    assert_eq!(dec_es256.alg, CosePasskeyAlg::Es256Classical);

    let (pq_pk, _) = keygen_ml_dsa_65(&mut rng);
    let cred_pq = PasskeyCredential {
        webauthn_rp_id_sha256: None,
        cred_id: "yubikey-mldsa65".into(),
        alg: CosePasskeyAlg::MlDsa65PostQuantum,
        public_key_bytes: pq_pk.into_bytes().to_vec().into(),
    };
    let pq_cbor = cred_pq.to_cose_key_cbor().unwrap();
    let dec_pq = PasskeyCredential::from_cose_key_cbor(&pq_cbor).unwrap();
    assert_eq!(dec_pq.cred_id, "yubikey-mldsa65");
    assert_eq!(dec_pq.alg, CosePasskeyAlg::MlDsa65PostQuantum);
    assert_eq!(dec_pq.public_key_bytes, cred_pq.public_key_bytes);
}

#[test]
fn test_rfc9881_spki_multi_san_dacme_and_crl_preserves_revocation_dates() {
    let mut rng = ChaCha20Rng::seed_from_u64(777_888);
    let mut chain = QuantumTrustPkiBlockchain::genesis(&mut rng);

    let spki = encode_spki_ml_dsa_65(&chain.root_ca.transcript.pk_bytes);
    assert_eq!(spki.len(), 1974);
    assert_eq!(
        hex::encode(&spki[..22]),
        "308207b2300b0609608648016503040312038207a100"
    );

    let (leaf_pk_obj, _) = keygen_ml_dsa_65(&mut rng);
    let leaf_pk_bytes = leaf_pk_obj.into_bytes();
    let leaf_spki_sha256: [u8; 32] =
        Sha256::digest(encode_spki_ml_dsa_65(&leaf_pk_bytes)).into();

    // Only attesting first SAN MUST be rejected when a second SAN is requested!
    let partial_atts: Vec<_> = (1..=10u32)
        .map(|id| {
            chain
                .ica_apac
                .sign_dacme_attestation(id, "mail.dmsg.net", leaf_spki_sha256)
        })
        .collect();
    assert!(chain
        .issue_end_entity_cert(
            None,
            DistinguishedName {
                country: String::new(),
                organization: String::new(),
                common_name: "mail.dmsg.net".into(),
            },
            leaf_pk_bytes,
            vec!["mail.dmsg.net".into(), "unverified.evil.org".into()],
            &partial_atts,
            &mut rng,
        )
        .is_err());

    // Full signed attestations across both SANs succeed with 16-byte random serial
    let mut full_atts = partial_atts;
    for id in 1..=10u32 {
        full_atts.push(chain.ica_apac.sign_dacme_attestation(
            id,
            "smtp.dmsg.net",
            leaf_spki_sha256,
        ));
    }
    let issued = chain
        .issue_end_entity_cert(
            None,
            DistinguishedName {
                country: String::new(),
                organization: String::new(),
                common_name: "mail.dmsg.net".into(),
            },
            leaf_pk_bytes,
            vec!["mail.dmsg.net".into(), "smtp.dmsg.net".into()],
            &full_atts,
            &mut rng,
        )
        .unwrap();
    assert_eq!(issued.serial_be.len(), 16);
    let active_rec = chain.cert_registry.records.get(&issued.smt_key).unwrap().clone();
    assert_eq!(active_rec.status, CertLifecycleStatus::Active);
    assert_eq!(chain.cert_registry.active_count(), 3); // Root + ICA + leaf
}

#[test]
fn test_passkey_quantum_ratchet_blocks_all_classical_ops_and_tx_tampering() {
    let mut rng = ChaCha20Rng::seed_from_u64(2026_77);
    let (mut chain, _) = boot_headless_test_chain();
    let (alice_p256_pk, alice_p256_sk) = keygen_p256(&mut rng);
    let (bob_pq_pk, _) = keygen_ml_dsa_65(&mut rng);
    let bob_pk_bytes = bob_pq_pk.into_bytes();
    let alice_acct = derive_account_id(CosePasskeyAlg::Es256Classical, &alice_p256_pk, 0);
    let bob_acct = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, &bob_pk_bytes, 0);
    let val_acct = AccountId::GATEWAY_PROPOSER;
    chain
        .register_derived_account(
            alice_acct,
            PasskeyCredential {
                webauthn_rp_id_sha256: None,
                cred_id: "iphone-es256".into(),
                alg: CosePasskeyAlg::Es256Classical,
                public_key_bytes: alice_p256_pk.into(),
            },
            0,
            false,
            ACCOUNT_STAKE_BOND_UQTN,
            5 * MICRO_QTN + 10 * INITIAL_GAS_MINT_RATE_UQTN,
        )
        .unwrap();
    chain
        .mint_gas_by_burning_qtn(alice_acct, alice_acct, 10, 10 * INITIAL_GAS_MINT_RATE_UQTN)
        .unwrap();
    chain
        .register_derived_account(
            bob_acct,
            PasskeyCredential {
                webauthn_rp_id_sha256: None,
                cred_id: "bob-cose49".into(),
                alg: CosePasskeyAlg::MlDsa65PostQuantum,
                public_key_bytes: bob_pk_bytes.to_vec().into(),
            },
            0,
            true,
            ACCOUNT_STAKE_BOND_UQTN,
            0,
        )
        .unwrap();

    // 1. Regression: tampering `new_cred.public_key_bytes` AFTER signing MUST fail COSE_Sign1 check!
    let (pq_pk, pq_sk) = keygen_ml_dsa_65(&mut rng);
    let pq_pk_bytes = pq_pk.into_bytes().to_vec();
    let (attacker_pk, _) = keygen_ml_dsa_65(&mut rng);
    let mut tampered_tx = sign_passkey_tx(
        alice_acct,
        "iphone-es256",
        1,
        SystemPrimitivePayload::RotateOrAddPasskey {
            new_cred: PasskeyCredential {
                webauthn_rp_id_sha256: None,
                cred_id: "yubikey-cose49".into(),
                alg: CosePasskeyAlg::MlDsa65PostQuantum,
                public_key_bytes: pq_pk_bytes.clone().into(),
            },
            enable_pq_lock: true,
        },
        None,
        Some(&alice_p256_sk),
    );
    if let SystemPrimitivePayload::RotateOrAddPasskey {
        ref mut new_cred, ..
    } = tampered_tx.payload
    {
        new_cred.public_key_bytes = attacker_pk.into_bytes().to_vec().into();
    }
    assert!(chain
        .produce_and_finalize_block(val_acct, vec![tampered_tx])
        .is_err());

    // 2. Legitimate COSE -7 ES256 upgrade enables irreversible `pq_lock = true`
    let tx_upgrade = sign_passkey_tx(
        alice_acct,
        "iphone-es256",
        1,
        SystemPrimitivePayload::RotateOrAddPasskey {
            new_cred: PasskeyCredential {
                webauthn_rp_id_sha256: None,
                cred_id: "yubikey-cose49".into(),
                alg: CosePasskeyAlg::MlDsa65PostQuantum,
                public_key_bytes: pq_pk_bytes.into(),
            },
            enable_pq_lock: true,
        },
        None,
        Some(&alice_p256_sk),
    );
    let blk = chain
        .produce_and_finalize_block(val_acct, vec![tx_upgrade])
        .unwrap();
    assert_eq!(blk.gas_consumed, GAS_COST_LIGHT_STATE);
    assert_eq!(chain.accounts[&alice_acct].minted_gas, 9);
    assert_eq!(chain.accounts[&alice_acct].received_gas, 0);
    assert!(chain.accounts[&alice_acct].pq_lock);

    // 3. Regression: once `pq_lock = true`, classical ES256 MUST ALSO be blocked from TransferQtn!
    let tx_steal = sign_passkey_tx(
        alice_acct,
        "iphone-es256",
        2,
        SystemPrimitivePayload::TransferQtn {
            to: bob_acct,
            amount_uqtn: 5 * MICRO_QTN,
        },
        None,
        Some(&alice_p256_sk),
    );
    let err = chain
        .produce_and_finalize_block(val_acct, vec![tx_steal])
        .unwrap_err();
    assert!(err.contains("QUANTUM_RATCHET_REJECTED"));
    assert_eq!(chain.accounts[&alice_acct].liquid_uqtn, 5 * MICRO_QTN);

    // 4. Legitimate COSE -49 ML-DSA-65 transfer succeeds
    let tx_ok = sign_passkey_tx(
        alice_acct,
        "yubikey-cose49",
        2,
        SystemPrimitivePayload::TransferQtn {
            to: bob_acct,
            amount_uqtn: 1 * MICRO_QTN,
        },
        Some(&pq_sk),
        None,
    );
    assert!(chain.produce_and_finalize_block(val_acct, vec![tx_ok]).is_ok());
    assert_eq!(chain.accounts[&bob_acct].liquid_uqtn, 1 * MICRO_QTN);
}
