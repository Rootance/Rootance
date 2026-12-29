use super::*;

#[test]
fn test_revocation_inputs_block_time_and_crl_reason_encoding() {
    use crate::time_util::{format_x509_time_from_unix, parse_x509_time, unix_now_secs};
    use crate::x509::{build_tbs_crl_der, RevokedEntry};
    // Strict RFC 5280 time parsing (exactly what the CA emits).
    for (ts, unix) in [
        ("700101000000Z", 0u64),
        ("491231235959Z", 2_524_607_999),
        ("20500101000000Z", 2_524_608_000),
        ("280229120000Z", 1_835_438_400),
    ] {
        assert_eq!(parse_x509_time(ts), Some(unix), "{ts}");
        assert_eq!(format_x509_time_from_unix(unix), ts);
    }
    for bad in [
        "",
        "2026-12-07T00:00:00Z",
        "NOT-A-TIME\r\n<script>",
        "270229120000Z",
        "261301000000Z",
        "261231246000Z",
        "20261231000000Z",
        "261231000000",
        "26123100000Z",
        "600101000000Z",
    ] {
        assert_eq!(parse_x509_time(bad), None, "{bad}");
    }

    let mut rng = ChaCha20Rng::seed_from_u64(73_002);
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
                cred_id: "r1".into(),
                alg: CosePasskeyAlg::MlDsa65PostQuantum,
                public_key_bytes: pk_bytes.to_vec().into(),
            },
            0,
            true,
            0,
            MICRO_RTA,
        )
        .unwrap();
    chain.accounts.get_mut(&user).unwrap().minted_gas = 50;
    chain.total_gas_supply += 50;
    let reg = sign_passkey_tx(
        user,
        "r1",
        1,
        SystemPrimitivePayload::RegisterMtcCert {
            root_track: crate::pki_chain::RootTrack::SovereignNative,
            identity_uri: format!("rta://{}/revoke-me", user),
            spki_sha256: [0x42; 32].into(),
            dacme_attestations: vec![],
            shortlived: false,
            spki_der: None,
        },
        Some(&sk),
        None,
    );
    chain.produce_and_finalize_block(val_acct, vec![reg]).unwrap();
    let serial = chain
        .cert_owners
        .iter()
        .find(|(_, o)| **o == user)
        .map(|(s, _)| s.clone())
        .unwrap();
    let revoke = |reason: u8, date: &str| {
        sign_passkey_tx(
            user,
            "r1",
            2,
            SystemPrimitivePayload::RevokeCert {
                serial_be: serial.clone().into(),
                reason_code: reason,
                revocation_utc: date.into(),
            },
            Some(&sk),
            None,
        )
    };
    // Review E4: arbitrary reason codes / injected dates are refused.
    for reason in [2u8, 6, 7, 8, 10, 255] {
        let err = chain
            .produce_and_finalize_block(val_acct, vec![revoke(reason, "")])
            .unwrap_err();
        assert!(err.contains("INVALID_REVOCATION_REASON"), "{reason}: {err}");
    }
    let err = chain
        .produce_and_finalize_block(val_acct, vec![revoke(1, "NOT-A-TIME\r\n<script>")])
        .unwrap_err();
    assert!(err.contains("INVALID_REVOCATION_TIME"), "{err}");
    // A well-formed but bogus caller date is ignored: the kernel stamps the block time.
    let before = unix_now_secs();
    chain
        .produce_and_finalize_block(val_acct, vec![revoke(5, "991231235959Z")])
        .unwrap();
    let key = crate::mtc_plants::leaf_or_mtc_cert_smt_key(
        &chain.ica_ski,
        crate::mtc_plants::RTA_DEFAULT_PEN,
        &serial,
    );
    let stored = parse_x509_time(&chain.cert_registry.revocation_dates[&key]).unwrap();
    assert!(stored >= before && stored <= unix_now_secs() + 1);

    // CRL encoding: `unspecified(0)` omits the reasonCode extension entirely.
    let entries = vec![
        RevokedEntry {
            serial_be: vec![0x11; 16],
            revocation_utc: "261207000000Z".into(),
            reason_code: 0,
        },
        RevokedEntry {
            serial_be: vec![0x22; 16],
            revocation_utc: "261207000000Z".into(),
            reason_code: 1,
        },
    ];
    let tbs = build_tbs_crl_der(
        &chain.ica_dn,
        &chain.ica_ski,
        "261207000000Z",
        "261214000000Z",
        7,
        &entries,
    );
    let reason_oid = [0x06u8, 0x03, 0x55, 0x1D, 0x15];
    let hits = tbs.windows(reason_oid.len()).filter(|w| *w == reason_oid).count();
    assert_eq!(hits, 1);
}

#[test]
fn test_identity_registry_blocks_impersonation_and_supersedes_rotations() {
    use crate::mtc_plants::CertLifecycleStatus;
    let mut rng = ChaCha20Rng::seed_from_u64(73_003);
    let (mut chain, attestor_sks) = boot_headless_test_chain();
    let val_acct = AccountId::GATEWAY_PROPOSER;
    let mut open = |cred: &str| {
        let (pk, sk) = keygen_ml_dsa_65(&mut rng);
        let pk_bytes = pk.into_bytes();
        let id = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, &pk_bytes, 0);
        chain
            .register_derived_account(
                id,
                PasskeyCredential {
                    webauthn_rp_id_sha256: None,
                    cred_id: cred.into(),
                    alg: CosePasskeyAlg::MlDsa65PostQuantum,
                    public_key_bytes: pk_bytes.to_vec().into(),
                },
                0,
                true,
                0,
                MICRO_RTA,
            )
            .unwrap();
        chain.accounts.get_mut(&id).unwrap().minted_gas = 100;
        chain.total_gas_supply += 100;
        (id, sk)
    };
    let (alice, alice_sk) = open("a1");
    let (mallory, mallory_sk) = open("m1");
    let mtc = |who: AccountId, cred: &str, sk: &ml_dsa_65::PrivateKey, nonce: u64, uri: &str, spki: [u8; 32], atts| {
        sign_passkey_tx(
            who,
            cred,
            nonce,
            SystemPrimitivePayload::RegisterMtcCert {
                root_track: crate::pki_chain::RootTrack::SovereignNative,
                identity_uri: uri.into(),
                spki_sha256: spki.into(),
                dacme_attestations: atts,
                shortlived: false,
                spki_der: None,
            },
            Some(sk),
            None,
        )
    };
    let bank = "spiffe://bank.example/payments";
    // 1. Review E4: an arbitrary account can no longer claim somebody else's DNS identity.
    let err = chain
        .produce_and_finalize_block(val_acct, vec![mtc(mallory, "m1", &mallory_sk, 1, bank, [0x66; 32], vec![])])
        .unwrap_err();
    assert!(err.contains("IDENTITY_DNS_PROOF_REQUIRED"), "{err}");
    // Attestations for the wrong name, wrong key, wrong account, expired height, or unbound do not count.
    let cur_h = chain.height;
    let atts_for = |domain: &str, spki: [u8; 32], requester: AccountId, nonce: u64| -> Vec<_> {
        (1..=9u32)
            .map(|id| {
                DAcmeReplicaAttestation::sign_bound(
                    id,
                    domain.into(),
                    true,
                    true,
                    spki,
                    requester,
                    cur_h,
                    cur_h + 100,
                    nonce,
                    &attestor_sks[&id],
                )
            })
            .collect()
    };
    assert!(chain
        .produce_and_finalize_block(val_acct, vec![mtc(mallory, "m1", &mallory_sk, 1, bank, [0x66; 32], atts_for("evil.example", [0x66; 32], mallory, 1))])
        .is_err());
    assert!(chain
        .produce_and_finalize_block(val_acct, vec![mtc(mallory, "m1", &mallory_sk, 1, bank, [0x66; 32], atts_for("bank.example", [0x67; 32], mallory, 2))])
        .is_err());
    // Bound to Alice -> Mallory cannot redeem it!
    let alice_atts = atts_for("bank.example", [0x77; 32], alice, 3);
    assert!(chain
        .produce_and_finalize_block(val_acct, vec![mtc(mallory, "m1", &mallory_sk, 1, bank, [0x77; 32], alice_atts.clone())])
        .is_err());
    // 2. A fresh account-bound dACME quorum for bank.example is accepted ONCE (replay blocked).
    chain
        .produce_and_finalize_block(val_acct, vec![mtc(alice, "a1", &alice_sk, 1, bank, [0x77; 32], alice_atts.clone())])
        .unwrap();
    assert_eq!(chain.identity_registry[bank].owner, alice);
    assert!(
        chain
            .produce_and_finalize_block(val_acct, vec![mtc(alice, "a1", &alice_sk, 2, bank, [0x77; 32], alice_atts)])
            .is_err(),
        "replayed dACME attestations must be rejected"
    );

    // 3. Opaque identities: first come, owner only.
    let urn = "urn:dmsg:alice:v1";
    chain
        .produce_and_finalize_block(val_acct, vec![mtc(alice, "a1", &alice_sk, 2, urn, [0x01; 32], vec![])])
        .unwrap();
    let first_key = *chain.identity_registry[urn].record_key;
    let err = chain
        .produce_and_finalize_block(val_acct, vec![mtc(mallory, "m1", &mallory_sk, 1, urn, [0x02; 32], vec![])])
        .unwrap_err();
    assert!(err.contains("IDENTITY_OWNED_BY_ANOTHER_ACCOUNT"), "{err}");
    // 4. Rotation by the owner supersedes (revokes, reason 4) the previous record.
    chain
        .produce_and_finalize_block(val_acct, vec![mtc(alice, "a1", &alice_sk, 3, urn, [0x03; 32], vec![])])
        .unwrap();
    let reg = chain.identity_registry[urn].clone();
    assert_ne!(*reg.record_key, first_key);
    assert_eq!(reg.owner, alice);
    assert!(reg.registered_height < reg.updated_height);
    assert_eq!(
        chain.cert_registry.records[&first_key].status,
        CertLifecycleStatus::Revoked { reason_code: 4 }
    );
    assert_eq!(chain.cert_registry.records[&*reg.record_key].status, CertLifecycleStatus::Active);

    // 5. Account-scoped and reserved namespaces.
    let scoped = format!("rta://{}/agent", alice);
    let err = chain
        .produce_and_finalize_block(val_acct, vec![mtc(mallory, "m1", &mallory_sk, 1, &scoped, [0x04; 32], vec![])])
        .unwrap_err();
    assert!(err.contains("IDENTITY_ACCOUNT_SCOPE_MISMATCH"), "{err}");
    for bad in [
        "dns:bank.example",
        "mailto:ceo@bank.example",
        "spiffe://Bank.example/x",
        "did:WEB:bank.example",
        "did:Web:bank.example:users:alice",
        "urn:DMSG:alice:v1",
    ] {
        assert!(chain
            .produce_and_finalize_block(val_acct, vec![mtc(mallory, "m1", &mallory_sk, 1, bad, [0x05; 32], vec![])])
            .unwrap_err()
            .contains("INVALID_IDENTITY_URI"));
    }

    // 6. The registry survives a snapshot round trip.
    let snap = chain.export_ledger_snapshot();
    let bytes = crate::stable_codec::to_canonical_compact_vec(&snap).unwrap();
    let back: crate::chain_kernel::ChainLedgerSnapshot =
        crate::stable_codec::from_compact_slice(&bytes).unwrap();
    assert_eq!(back.identity_registry.len(), chain.identity_registry.len());
    let (mut chain2, _) = boot_headless_test_chain();
    chain2.tkd_mpk = chain.tkd_mpk.clone();
    chain2.restore_ledger_snapshot(back).unwrap();
    assert_eq!(chain2.identity_registry, chain.identity_registry);
}

#[test]
fn test_v5_unified_account_id_pop_reserved_guards_and_full_128bit_tkd() {
    let mut rng = ChaCha20Rng::seed_from_u64(50_505);
    let (mut chain, _) = boot_test_sovereign_chain();
    let (a_pk, a_sk) = keygen_ml_dsa_65(&mut rng);
    let a_pk_b = a_pk.into_bytes();
    let alice = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, &a_pk_b, 0);
    chain
        .register_derived_account(
            alice,
            PasskeyCredential {
                webauthn_rp_id_sha256: None,
                cred_id: "alice-pq".into(),
                alg: CosePasskeyAlg::MlDsa65PostQuantum,
                public_key_bytes: a_pk_b.to_vec().into(),
            },
            0,
            true,
            50 * MICRO_RTA,
            100 * MICRO_RTA + 100 * INITIAL_GAS_MINT_RATE_URTA,
        )
        .unwrap();
    chain
        .mint_gas_by_burning_rta(alice, alice, 100, 100 * INITIAL_GAS_MINT_RATE_URTA)
        .unwrap();

    // 1. Direct registration & faucet MUST reject system reserved IDs (0..=u32::MAX)
    for reserved in [
        AccountId::ZERO,
        AccountId::SIGNER_POOL,
        AccountId::ARCHIVE_POOL,
        AccountId::INSURANCE_POOL,
        AccountId::TREASURY_POOL,
        AccountId::from_system_u32(0x8000_0001),
        AccountId::SYSTEM_RESERVED_MAX_ID,
    ] {
        let (pk, _) = keygen_ml_dsa_65(&mut rng);
        let err = chain
            .register_passkey_account(
                reserved,
                PasskeyCredential {
                    webauthn_rp_id_sha256: None,
                    cred_id: "bad".into(),
                    alg: CosePasskeyAlg::MlDsa65PostQuantum,
                    public_key_bytes: pk.into_bytes().to_vec().into(),
                },
                true,
                0,
                0,
            )
            .unwrap_err();
        assert!(err.contains("ACCOUNT_ID_SYSTEM_RESERVED"), "got {}", err);
    }

    // 2. Non-canonical 65-byte uncompressed ES256 public key MUST be rejected on-chain
    let (es_comp_pk, es_sk) = keygen_p256(&mut rng);
    let es_uncomp_pk = es_sk.verifying_key().to_sec1_point(false).as_bytes().to_vec();
    assert_eq!(es_uncomp_pk.len(), 65);
    let es_id = derive_account_id(CosePasskeyAlg::Es256Classical, &es_comp_pk, 7);
    assert!(chain
        .register_derived_account(
            es_id,
            PasskeyCredential {
                webauthn_rp_id_sha256: None,
                cred_id: "es-uncomp".into(),
                alg: CosePasskeyAlg::Es256Classical,
                public_key_bytes: es_uncomp_pk.into(),
            },
            7,
            false,
            0,
            0,
        )
        .unwrap_err()
        .contains("non-canonical public key"));

    // 3. Decision 1: RegisterAccount MUST reject missing PoP, wrong-key PoP, tampered pq_lock PoP, and wrong nonce
    let (b_pk, b_sk) = keygen_ml_dsa_65(&mut rng);
    let b_pk_b = b_pk.into_bytes();
    let b_nonce = 12345u128;
    let bob = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, &b_pk_b, b_nonce);
    let b_cred = PasskeyCredential {
        webauthn_rp_id_sha256: None,
        cred_id: "bob-1".into(),
        alg: CosePasskeyAlg::MlDsa65PostQuantum,
        public_key_bytes: b_pk_b.to_vec().into(),
    };

    // 3a. Empty PoP
    let tx_no_pop = sign_passkey_tx(
        alice,
        "alice-pq",
        1,
        SystemPrimitivePayload::RegisterAccount {
            new_account_id: bob,
            initial_cred: b_cred.clone(),
            derivation_nonce: b_nonce,
            initial_pop: vec![].into(),
            pq_lock: true,
            initial_bond_urta: 0,
            initial_liquid_urta: MICRO_RTA,
        },
        Some(&a_sk),
        None,
    );
    assert!(chain
        .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![tx_no_pop])
        .unwrap_err()
        .contains("INVALID_ACCOUNT_POP"));

    // 3b. PoP signed by wrong key (Alice instead of Bob)
    let wrong_pop = sign_account_registration_pop(
        DEFAULT_CHAIN_ID,
        bob,
        b_nonce,
        "bob-1",
        true,
        Some(&a_sk),
        None,
    );
    let tx_wrong_pop = sign_passkey_tx(
        alice,
        "alice-pq",
        1,
        SystemPrimitivePayload::RegisterAccount {
            new_account_id: bob,
            initial_cred: b_cred.clone(),
            derivation_nonce: b_nonce,
            initial_pop: wrong_pop.into(),
            pq_lock: true,
            initial_bond_urta: 0,
            initial_liquid_urta: MICRO_RTA,
        },
        Some(&a_sk),
        None,
    );
    assert!(chain
        .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![tx_wrong_pop])
        .unwrap_err()
        .contains("INVALID_ACCOUNT_POP"));

    // 3c. PoP signed for pq_lock=false, attacker flips pq_lock=true
    let flipped_pop = sign_account_registration_pop(
        DEFAULT_CHAIN_ID,
        bob,
        b_nonce,
        "bob-1",
        false,
        Some(&b_sk),
        None,
    );
    let tx_flip_pop = sign_passkey_tx(
        alice,
        "alice-pq",
        1,
        SystemPrimitivePayload::RegisterAccount {
            new_account_id: bob,
            initial_cred: b_cred.clone(),
            derivation_nonce: b_nonce,
            initial_pop: flipped_pop.into(),
            pq_lock: true,
            initial_bond_urta: 0,
            initial_liquid_urta: MICRO_RTA,
        },
        Some(&a_sk),
        None,
    );
    assert!(chain
        .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![tx_flip_pop])
        .unwrap_err()
        .contains("INVALID_ACCOUNT_POP"));

    // 3d. Wrong derivation_nonce (mismatch)
    let tx_bad_nonce = sign_passkey_tx(
        alice,
        "alice-pq",
        1,
        SystemPrimitivePayload::RegisterAccount {
            new_account_id: bob,
            initial_cred: b_cred.clone(),
            derivation_nonce: b_nonce + 1,
            initial_pop: vec![1, 2, 3].into(),
            pq_lock: true,
            initial_bond_urta: 0,
            initial_liquid_urta: MICRO_RTA,
        },
        Some(&a_sk),
        None,
    );
    assert!(chain
        .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![tx_bad_nonce])
        .unwrap_err()
        .contains("ACCOUNT_ID_DERIVATION_MISMATCH"));

    // 3e. Valid RegisterAccount roundtrips cleanly through canonical CBOR and JSON!
    let valid_pop = sign_account_registration_pop(
        DEFAULT_CHAIN_ID,
        bob,
        b_nonce,
        "bob-1",
        true,
        Some(&b_sk),
        None,
    );
    let tx_ok = sign_passkey_tx(
        alice,
        "alice-pq",
        1,
        SystemPrimitivePayload::RegisterAccount {
            new_account_id: bob,
            initial_cred: b_cred,
            derivation_nonce: b_nonce,
            initial_pop: valid_pop.into(),
            pq_lock: true,
            initial_bond_urta: 10 * MICRO_RTA,
            initial_liquid_urta: MICRO_RTA,
        },
        Some(&a_sk),
        None,
    );
    let j_rt: crate::chain_kernel::SignedPasskeyTx =
        serde_json::from_slice(&serde_json::to_vec(&tx_ok).unwrap()).unwrap();
    let c_rt: crate::chain_kernel::SignedPasskeyTx =
        cbor2::from_slice(&cbor2::to_canonical_vec(&j_rt).unwrap()).unwrap();
    chain
        .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![c_rt])
        .unwrap();
    assert_eq!(chain.accounts[&bob].liquid_urta, MICRO_RTA);

    // 4. Decision 3: TransferRta, SetGuardianRecovery, DelegateStake MUST reject system reserved IDs
    for pool in [
        AccountId::ZERO,
        AccountId::SIGNER_POOL,
        AccountId::ARCHIVE_POOL,
        AccountId::INSURANCE_POOL,
        AccountId::TREASURY_POOL,
    ] {
        let tx_xfer_sys = sign_passkey_tx(
            alice,
            "alice-pq",
            2,
            SystemPrimitivePayload::TransferRta {
                to: pool,
                amount_urta: MICRO_RTA,
            },
            Some(&a_sk),
            None,
        );
        assert!(chain
            .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![tx_xfer_sys])
            .unwrap_err()
            .contains("ACCOUNT_ID_SYSTEM_RESERVED"));
    }
    let tx_guard_sys = sign_passkey_tx(
        alice,
        "alice-pq",
        2,
        SystemPrimitivePayload::SetGuardianRecovery {
            guardian_policy_ref: None,
            guardian_account: Some(AccountId::SIGNER_POOL),
        },
        Some(&a_sk),
        None,
    );
    assert!(chain
        .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![tx_guard_sys])
        .unwrap_err()
        .contains("ACCOUNT_ID_SYSTEM_RESERVED"));
    let tx_del_sys = sign_passkey_tx(
        alice,
        "alice-pq",
        2,
        SystemPrimitivePayload::DelegateStake {
            validator_account: AccountId::SIGNER_POOL,
            amount_urta: MICRO_RTA,
            max_commission_bps: 2_000,
        },
        Some(&a_sk),
        None,
    );
    assert!(chain
        .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![tx_del_sys])
        .unwrap_err()
        .contains("ACCOUNT_ID_SYSTEM_RESERVED"));

    // 5. Full 128-bit (22-char Base64URL) `TKD` identity binding in `CallAppVaultDerive`
    let scope = compute_kernel_tkd_scope("dmsg-vault");
    let full_id = format!("{}:vault-1", alice);
    assert_eq!(alice.to_base64url().len(), 22);
    let secret = b"Full128BitAccountIdTkdSecret!";
    let ct = pq_tkd_encrypt(&chain.tkd_mpk, &scope, &full_id, secret, &mut rng);
    let (tpk, tsk) = generate_transport_keypair(&mut rng);
    let tx_vk = sign_passkey_tx(
        alice,
        "alice-pq",
        2,
        SystemPrimitivePayload::CallAppVaultDerive {
            identity_suffix: "vault-1".into(),
            ciphertext: ct.clone(),
            tpk,
        },
        Some(&a_sk),
        None,
    );
    chain
        .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![tx_vk])
        .unwrap();
    let blk_rec = chain
        .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![])
        .unwrap();
    let ThresholdSyscallReceipt::TkdDerived {
        aggregated_share,
        identity,
        ..
    } = &blk_rec.delivered_receipts[0]
    else {
        panic!("expected TkdDerived");
    };
    assert_eq!(identity, &full_id);
    let pt =
        client_decrypt_with_tkd_share(&chain.tkd_mpk, &tsk, &ct, aggregated_share).unwrap();
    assert_eq!(pt.as_slice(), secret);
}
