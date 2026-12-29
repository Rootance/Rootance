use super::*;

#[test]
fn test_chain_kernel_v4_bond_delegate_revoke_key_lockout_guard_and_register_account() {
    let mut rng = ChaCha20Rng::seed_from_u64(40_404);
    let (mut chain, _) = boot_headless_test_chain();
    let (a_pk1, a_sk1) = keygen_ml_dsa_65(&mut rng);
    let (a_pk2, a_sk2) = keygen_ml_dsa_65(&mut rng);
    let (a_es_pk, _) = keygen_p256(&mut rng);
    let (v_pk, _) = keygen_ml_dsa_65(&mut rng);
    let (b_pk, b_sk) = keygen_ml_dsa_65(&mut rng);
    let a_pk1_bytes = a_pk1.into_bytes().to_vec();
    let v_pk_bytes = v_pk.into_bytes().to_vec();
    let b_pk_bytes = b_pk.into_bytes().to_vec();
    let a_sk1 = Box::new(a_sk1);
    let a_sk2 = Box::new(a_sk2);
    let b_sk = Box::new(b_sk);
    let alice = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, &a_pk1_bytes, 0);
    let val = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, &v_pk_bytes, 0);
    let bob_nonce: u128 = 42_000_000_000_000_000_000_000_007;
    let bob = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, &b_pk_bytes, bob_nonce);

    chain
        .register_derived_account(
            alice,
            PasskeyCredential {
                webauthn_rp_id_sha256: None,
                cred_id: "pq-1".into(),
                alg: CosePasskeyAlg::MlDsa65PostQuantum,
                public_key_bytes: a_pk1_bytes.into(),
            },
            0,
            true,
            10 * MICRO_RTA,
            100 * MICRO_RTA + 50 * INITIAL_GAS_MINT_RATE_URTA,
        )
        .unwrap();
    chain
        .mint_gas_by_burning_rta(alice, alice, 50, 50 * INITIAL_GAS_MINT_RATE_URTA)
        .unwrap();
    chain
        .register_derived_account(
            val,
            PasskeyCredential {
                webauthn_rp_id_sha256: None,
                cred_id: "val-1".into(),
                alg: CosePasskeyAlg::MlDsa65PostQuantum,
                public_key_bytes: v_pk_bytes.into(),
            },
            0,
            true,
            50 * MICRO_RTA,
            0,
        )
        .unwrap();

    // 1. Lockout guard: cannot revoke last remaining Passkey credential!
    let tx_bad_rev = sign_passkey_tx(
        alice,
        "pq-1",
        1,
        SystemPrimitivePayload::RevokePasskey {
            cred_id: "pq-1".into(),
        },
        Some(&a_sk1),
        None,
    );
    assert!(chain
        .produce_and_finalize_block(val, vec![tx_bad_rev])
        .unwrap_err()
        .contains("LOCKOUT_GUARD"));

    // 2. Classical ES256 keys can not even be ADDED to a pq_lock account (ratchet), and the
    //    last COSE -49 key still can not be revoked.
    let tx_add_es = sign_passkey_tx(
        alice,
        "pq-1",
        1,
        SystemPrimitivePayload::RotateOrAddPasskey {
            new_cred: PasskeyCredential {
                webauthn_rp_id_sha256: None,
                cred_id: "legacy-es".into(),
                alg: CosePasskeyAlg::Es256Classical,
                public_key_bytes: a_es_pk.into(),
            },
            enable_pq_lock: false,
        },
        Some(&a_sk1),
        None,
    );
    assert!(chain
        .produce_and_finalize_block(val, vec![tx_add_es])
        .unwrap_err()
        .contains("QUANTUM_RATCHET_REJECTED"));
    // (consume nonce 1 with a benign transaction to keep the nonce sequence below)
    let tx_noop = sign_passkey_tx(
        alice,
        "pq-1",
        1,
        SystemPrimitivePayload::SetGuardianRecovery {
            guardian_policy_ref: None,
            guardian_account: None,
        },
        Some(&a_sk1),
        None,
    );
    chain.produce_and_finalize_block(val, vec![tx_noop]).unwrap();
    let tx_bad_rev_pq = sign_passkey_tx(
        alice,
        "pq-1",
        2,
        SystemPrimitivePayload::RevokePasskey {
            cred_id: "pq-1".into(),
        },
        Some(&a_sk1),
        None,
    );
    assert!(chain
        .produce_and_finalize_block(val, vec![tx_bad_rev_pq])
        .unwrap_err()
        .contains("LOCKOUT_GUARD"));

    // 3. Add backup PQ key -> revoke old PQ key -> BondStake -> Delegate -> Undelegate -> RegisterAccount -> SponsorBurn
    let mut batch_txs = Vec::with_capacity(8);
    batch_txs.push(sign_passkey_tx(
        alice,
        "pq-1",
        2,
        SystemPrimitivePayload::RotateOrAddPasskey {
            new_cred: PasskeyCredential {
                webauthn_rp_id_sha256: None,
                cred_id: "pq-2".into(),
                alg: CosePasskeyAlg::MlDsa65PostQuantum,
                public_key_bytes: a_pk2.into_bytes().to_vec().into(),
            },
            enable_pq_lock: true,
        },
        Some(&a_sk1),
        None,
    ));
    batch_txs.push(sign_passkey_tx(
        alice,
        "pq-2",
        3,
        SystemPrimitivePayload::RevokePasskey {
            cred_id: "pq-1".into(),
        },
        Some(&a_sk2),
        None,
    ));
    batch_txs.push(sign_passkey_tx(
        alice,
        "pq-2",
        4,
        SystemPrimitivePayload::BondStake {
            amount_urta: 15 * MICRO_RTA,
        },
        Some(&a_sk2),
        None,
    ));
    batch_txs.push(sign_passkey_tx(
        alice,
        "pq-2",
        5,
        SystemPrimitivePayload::DelegateStake {
            validator_account: val,
            amount_urta: 20 * MICRO_RTA,
            max_commission_bps: 2_000,
        },
        Some(&a_sk2),
        None,
    ));
    batch_txs.push(sign_passkey_tx(
        alice,
        "pq-2",
        6,
        SystemPrimitivePayload::UndelegateStake {
            validator_account: val,
            amount_urta: 5 * MICRO_RTA,
        },
        Some(&a_sk2),
        None,
    ));
    let bob_pop = sign_account_registration_pop(
        DEFAULT_CHAIN_ID,
        bob,
        bob_nonce,
        "bob-pq",
        true,
        Some(&b_sk),
        None,
    );
    batch_txs.push(sign_passkey_tx(
        alice,
        "pq-2",
        7,
        SystemPrimitivePayload::RegisterAccount {
            new_account_id: bob,
            initial_cred: PasskeyCredential {
                webauthn_rp_id_sha256: None,
                cred_id: "bob-pq".into(),
                alg: CosePasskeyAlg::MlDsa65PostQuantum,
                public_key_bytes: b_pk_bytes.into(),
            },
            derivation_nonce: bob_nonce,
            initial_pop: bob_pop.into(),
            pq_lock: true,
            initial_bond_urta: 10 * MICRO_RTA,
            initial_liquid_urta: 5 * MICRO_RTA,
        },
        Some(&a_sk2),
        None,
    ));
    batch_txs.push(sign_passkey_tx(
        alice,
        "pq-2",
        8,
        SystemPrimitivePayload::SetGuardianRecovery {
            guardian_policy_ref: None,
            guardian_account: Some(bob),
        },
        Some(&a_sk2),
        None,
    ));
    batch_txs.push(sign_passkey_tx(
        alice,
        "pq-2",
        9,
        SystemPrimitivePayload::TransferGas {
            to: bob,
            amount: 12,
        },
        Some(&a_sk2),
        None,
    ));

    let blk = chain.produce_and_finalize_block(val, batch_txs).unwrap();
    assert_eq!(blk.tx_count, 8);
    assert_eq!(chain.accounts[&alice].validator_bond(), 25 * MICRO_RTA);
    assert_eq!(chain.accounts[&alice].outbound_delegated(), 15 * MICRO_RTA);
    assert_eq!(chain.accounts[&alice].unbonding_total(), 5 * MICRO_RTA);
    assert_eq!(chain.accounts[&alice].guardian_account(), Some(bob));
    assert!(!chain.accounts[&alice].credentials.contains_key("pq-1"));
    assert_eq!(chain.validator_delegated_stake_urta(&val), 15 * MICRO_RTA);
    assert_eq!(chain.accounts[&bob].validator_bond(), 10 * MICRO_RTA);
    assert_eq!(chain.accounts[&bob].liquid_urta, 5 * MICRO_RTA);
    assert_eq!(chain.accounts[&bob].minted_gas, 0);
    assert_eq!(chain.accounts[&bob].received_gas, 12);

    // Strict total supply conservation across every account & pool!
    let sum_all: u64 = chain
        .accounts
        .values()
        .map(|a| a.own_total_urta().unwrap())
        .sum();
    assert_eq!(sum_all, chain.total_liquid_and_locked_supply_urta);
    let sum_gas: u64 = chain.accounts.values().map(|a| a.total_gas()).sum();
    assert_eq!(sum_gas, chain.total_gas_supply);

    // Verify SignedPasskeyTx canonical CBOR roundtrip via cbor2!
    let cbor_tx = sign_passkey_tx(
        alice,
        "pq-2",
        10,
        SystemPrimitivePayload::TransferRta {
            to: bob,
            amount_urta: MICRO_RTA,
        },
        Some(&a_sk2),
        None,
    );
    let wire = cbor2::to_canonical_vec(&cbor_tx).unwrap();
    let decoded: crate::chain_kernel::SignedPasskeyTx = cbor2::from_slice(&wire).unwrap();
    assert!(chain.produce_and_finalize_block(val, vec![decoded]).is_ok());
}

#[test]
fn test_credential_guardrails_block_overwrite_ratchet_bypass_and_lockout() {
    use crate::chain_kernel::{
        check_credential_invariants, validate_credential_addition, MAX_PASSKEY_CREDENTIALS,
    };
    let mut rng = ChaCha20Rng::seed_from_u64(73_001);
    let (mut chain, _) = boot_headless_test_chain();
    let val_acct = AccountId::GATEWAY_PROPOSER;
    let (pk, sk) = keygen_ml_dsa_65(&mut rng);
    let pk_bytes = pk.into_bytes();
    let user = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, &pk_bytes, 0);
    chain
        .register_derived_account(
            user,
            PasskeyCredential {
                webauthn_rp_id_sha256: None,
                cred_id: "k1".into(),
                alg: CosePasskeyAlg::MlDsa65PostQuantum,
                public_key_bytes: pk_bytes.to_vec().into(),
            },
            0,
            true,
            0,
            MICRO_RTA,
        )
        .unwrap();
    chain.accounts.get_mut(&user).unwrap().minted_gas = 20;
    chain.total_gas_supply += 20;
    let (es_pk, _) = keygen_p256(&mut rng);
    let rotate = |cred_id: &str, alg, key: Vec<u8>, lock: bool| {
        sign_passkey_tx(
            user,
            "k1",
            1,
            SystemPrimitivePayload::RotateOrAddPasskey {
                new_cred: PasskeyCredential {
                    webauthn_rp_id_sha256: None,
                    cred_id: cred_id.into(),
                    alg,
                    public_key_bytes: key.into(),
                },
                enable_pq_lock: lock,
            },
            Some(&sk),
            None,
        )
    };
    // 1. Overwriting the only ML-DSA credential with ES256 under the same id (review E3).
    let err = chain
        .produce_and_finalize_block(val_acct, vec![rotate("k1", CosePasskeyAlg::Es256Classical, es_pk.clone(), false)])
        .unwrap_err();
    assert!(err.contains("CREDENTIAL_EXISTS"), "{err}");
    // 2. Adding a classical key to a pq_lock account is refused outright.
    let err = chain
        .produce_and_finalize_block(val_acct, vec![rotate("e1", CosePasskeyAlg::Es256Classical, es_pk.clone(), false)])
        .unwrap_err();
    assert!(err.contains("QUANTUM_RATCHET_REJECTED"), "{err}");
    // 3. The same public key can not be bound twice; ids must be visible ASCII.
    let err = chain
        .produce_and_finalize_block(val_acct, vec![rotate("k1-copy", CosePasskeyAlg::MlDsa65PostQuantum, pk_bytes.to_vec(), false)])
        .unwrap_err();
    assert!(err.contains("CREDENTIAL_EXISTS"), "{err}");
    let (pk2, _) = keygen_ml_dsa_65(&mut rng);
    let pk2_bytes = pk2.into_bytes().to_vec();
    assert!(chain
        .produce_and_finalize_block(val_acct, vec![rotate("k\n2", CosePasskeyAlg::MlDsa65PostQuantum, pk2_bytes.clone(), false)])
        .is_err());
    // 4. A fresh ML-DSA credential under a new id works.
    chain
        .produce_and_finalize_block(val_acct, vec![rotate("k2", CosePasskeyAlg::MlDsa65PostQuantum, pk2_bytes, false)])
        .unwrap();
    assert_eq!(chain.accounts[&user].credentials.len(), 2);
    assert_eq!(chain.accounts[&user].credentials["k1"].public_key_bytes.as_slice(), &pk_bytes[..]);

    // 5. Credential cap + invariants (pure functions).
    let mut acct = chain.accounts[&user].clone();
    while acct.credentials.len() < MAX_PASSKEY_CREDENTIALS {
        let (p, _) = keygen_ml_dsa_65(&mut rng);
        let id = format!("extra-{}", acct.credentials.len());
        acct.credentials.insert(
            id.clone(),
            PasskeyCredential {
                webauthn_rp_id_sha256: None,
                cred_id: id,
                alg: CosePasskeyAlg::MlDsa65PostQuantum,
                public_key_bytes: p.into_bytes().to_vec().into(),
            },
        );
    }
    check_credential_invariants(&acct).unwrap();
    let (p, _) = keygen_ml_dsa_65(&mut rng);
    let one_more = PasskeyCredential {
        webauthn_rp_id_sha256: None,
        cred_id: "one-more".into(),
        alg: CosePasskeyAlg::MlDsa65PostQuantum,
        public_key_bytes: p.into_bytes().to_vec().into(),
    };
    assert!(validate_credential_addition(&acct, &one_more, false)
        .unwrap_err()
        .contains("CREDENTIAL_LIMIT"));
    let mut bricked = chain.accounts[&user].clone();
    bricked.credentials.retain(|_, c| c.alg != CosePasskeyAlg::MlDsa65PostQuantum);
    bricked.credentials.insert(
        "e1".into(),
        PasskeyCredential {
            webauthn_rp_id_sha256: None,
            cred_id: "e1".into(),
            alg: CosePasskeyAlg::Es256Classical,
            public_key_bytes: es_pk.clone().into(),
        },
    );
    assert!(check_credential_invariants(&bricked).unwrap_err().contains("LOCKOUT_GUARD"));

    // 6. Gateway ACME keyChange path: same guardrails, never overwrites, never bricks.
    assert!(chain
        .rotate_credential_from_gateway(user, CosePasskeyAlg::Es256Classical, es_pk, false, None)
        .unwrap_err()
        .contains("QUANTUM_RATCHET_REJECTED"));
    let (p3, _) = keygen_ml_dsa_65(&mut rng);
    let cid = chain
        .rotate_credential_from_gateway(
            user,
            CosePasskeyAlg::MlDsa65PostQuantum,
            p3.into_bytes().to_vec(),
            true,
            Some("k1"),
        )
        .unwrap();
    let acct = &chain.accounts[&user];
    assert!(acct.credentials.contains_key(&cid) && !acct.credentials.contains_key("k1"));
    assert!(acct.credentials.contains_key("k2"));
    check_credential_invariants(acct).unwrap();
}
