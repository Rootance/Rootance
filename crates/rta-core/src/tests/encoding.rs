use super::*;

#[test]
fn test_compact_cbor_keys_and_bstr_encoding_across_state_and_wire() {
    use crate::acme_server::{
        AcmeAccountMeta, AcmeAccountStatus, AcmeAuthz, AcmeOrder, CertAriMeta,
        GatewayPersistentSnapshot,
    };
    use crate::chain_kernel::{QueuedThresholdSyscall, SignedPasskeyTx};
    use crate::p2p_node::SignedNodeAcmeAttestation;
    use crate::pq_vetkd::AggregatedEncryptedVetKdShare;
    use crate::stable_codec::{
        from_compact_slice, to_canonical_compact_vec, AccountStateRepr,
        AggregatedVetKdShareRepr, GatewaySnapshotRepr, QueuedThresholdSyscallRepr,
        StableCodec, ThresholdSyscallReceiptRepr,
    };
    use crate::storage::{DevnetKeystoreFile, STORAGE_SCHEMA_VERSION};
    use crate::x509::to_pem;
    use cbor2::Value as CborValue;
    use serde_bytes::{ByteArray, ByteBuf};

    fn assert_int_map_keys<'a>(val: &'a CborValue, label: &str) -> Vec<(i128, &'a CborValue)> {
        let CborValue::Map(entries) = val else {
            panic!("{label}: expected CBOR map, got {val:?}");
        };
        entries
            .iter()
            .map(|(k, v)| match k {
                CborValue::Integer(i) => (i128::from(*i), v),
                other => panic!("{label}: expected integer map key, got {other:?}"),
            })
            .collect()
    }

    fn find_key<'a>(entries: &[(i128, &'a CborValue)], key: i128, label: &str) -> &'a CborValue {
        entries
            .iter()
            .find(|(k, _)| *k == key)
            .map(|(_, v)| *v)
            .unwrap_or_else(|| panic!("{label}: missing CBOR key {key}"))
    }

    let mut rng = ChaCha20Rng::seed_from_u64(424242);

    // 1. DevnetKeystoreFile: integer keys + bstr(32) genesis_seed (not u8 array!)
    let ks = DevnetKeystoreFile {
        schema_version: STORAGE_SCHEMA_VERSION,
        warning: "devnet-only".into(),
        genesis_seed: ByteArray::new([0xABu8; 32]),
        root_cert_der: ByteBuf::new(),
        ica_cert_der: ByteBuf::new(),
    };
    let ks_cbor = to_canonical_compact_vec(&ks).unwrap();
    let ks_val: CborValue = cbor2::from_slice(&ks_cbor).unwrap();
    let ks_entries = assert_int_map_keys(&ks_val, "DevnetKeystoreRepr");
    assert_eq!(
        find_key(&ks_entries, 3, "DevnetKeystoreRepr"),
        &CborValue::Bytes(vec![0xABu8; 32])
    );
    let ks_back: DevnetKeystoreFile = from_compact_slice(&ks_cbor).unwrap();
    assert_eq!(ks_back.schema_version, STORAGE_SCHEMA_VERSION);
    assert_eq!(*ks_back.genesis_seed, [0xABu8; 32]);

    // 2. Sample blocks for GatewayPersistentSnapshot compact CBOR roundtrip
    let sample_blocks = PkiBlockchain::genesis(&mut rng).blocks;

    // 3. SignedPasskeyTx with RequestThresholdX509Cert (verifies ByteArray<1952> roundtrip, fixing old serde_pk_bytes bug!)
    let (sender_pk, sender_sk) = keygen_ml_dsa_65(&mut rng);
    let sender_pk_b = sender_pk.into_bytes();
    let sender_id = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, &sender_pk_b, 0);
    let (sub_pk, _) = keygen_ml_dsa_65(&mut rng);
    let sub_pk_b = sub_pk.into_bytes();
    let spki_h: [u8; 32] = Sha256::digest(encode_spki_ml_dsa_65(&sub_pk_b)).into();
    let att = DAcmeReplicaAttestation::sign_new(1, "cbor.example".into(), true, true, spki_h, &sender_sk);
    let tx = sign_passkey_tx(
        sender_id,
        "k1",
        1,
        SystemPrimitivePayload::RequestThresholdX509Cert {
            org_claim_ref: None,
            validity_days_override: None,
            profile: crate::x509::CertProfile::EndEntityTlsServer,
            uri_sans: vec![],
            email_sans: vec![],
            common_name: "cbor.example".into(),
            dns_sans: vec!["cbor.example".into()],
            subject_pk: ByteArray::new(sub_pk_b),
            dacme_attestations: vec![att],
            shortlived: false,
        },
        Some(&sender_sk),
        None,
    );
    let tx_cbor = cbor2::to_canonical_vec(&tx).unwrap();
    let tx_val: CborValue = cbor2::from_slice(&tx_cbor).unwrap();
    let tx_entries = assert_int_map_keys(&tx_val, "SignedPasskeyTx");
    assert!(matches!(find_key(&tx_entries, 2, "tx"), CborValue::Bytes(b) if b.len() == 16));
    assert!(matches!(find_key(&tx_entries, 6, "tx"), CborValue::Bytes(b) if b.len() > SIG_BYTES));
    let tx_back: SignedPasskeyTx = cbor2::from_slice(&tx_cbor).unwrap();
    assert_eq!(tx_back, tx);
    // JSON roundtrip preserves field names too, and wire_codec serializes byte fields as hex!
    let tx_json_val: serde_json::Value = serde_json::to_value(&tx).unwrap();
    assert!(tx_json_val.get("chain_id").is_some());
    let tx_json_back: SignedPasskeyTx = serde_json::from_value(tx_json_val).unwrap();
    assert_eq!(tx_json_back, tx);
    let tx_wire_json = crate::wire_codec::WireFormat::Json.encode(&tx).unwrap();
    let tx_wire_val: serde_json::Value = serde_json::from_slice(&tx_wire_json).unwrap();
    assert!(tx_wire_val["cose_sign1"].is_string());
    let tx_wire_back: SignedPasskeyTx =
        crate::wire_codec::WireFormat::Json.decode(&tx_wire_json).unwrap();
    assert_eq!(tx_wire_back, tx);

    // 3b. AuthenticatedP2pRpcEnvelope + WirePublicBundle use integer keys + bstr (not u8 arrays)
    let wire_pub = WirePublicBundle {
        bundle_id: 9,
        bundle_width: 2,
        slots_w1_encoded: vec![ByteBuf::from(vec![0xCCu8; 768]), ByteBuf::from(vec![0xDDu8; 768])],
        nonce_poseidon_commitments: Vec::new(),
    };
    let rpc_req = P2pRpcRequest::SignThresholdTbs {
        pub_bundle: wire_pub,
        signer_set: vec![1, 2, 3],
        tbs_der: ByteBuf::from(vec![0x30u8; 128]),
    };
    let sender_sk_open = sender_sk.clone();
    let env = AuthenticatedP2pRpcEnvelope::sign(&sender_sk.into_bytes(), 42, &rpc_req).unwrap();
    let env_cbor = cbor2::to_canonical_vec(&env).unwrap();
    let env_val: CborValue = cbor2::from_slice(&env_cbor).unwrap();
    let env_entries = assert_int_map_keys(&env_val, "AuthenticatedP2pRpcEnvelope");
    assert!(matches!(find_key(&env_entries, 2, "env"), CborValue::Bytes(b) if b.len() > SIG_BYTES));
    let verified_req = env.verify(&sender_pk_b).unwrap();
    assert!(matches!(
        verified_req,
        P2pRpcRequest::SignThresholdTbs { tbs_der, pub_bundle, .. }
            if tbs_der.len() == 128 && pub_bundle.slots_w1_encoded.len() == 2
    ));

    // 4. AggregatedEncryptedVetKdShare 52-bit packing (1,664 B * 11 = 18,304 B) + non-canonical fallback
    let prf = setup_pairwise_prf_network(4, &mut rng);
    let (mpk, shares_map) =
        run_pq_vetkd_dkg_with_ids(1, 3, &[1, 2, 3, 4], 2, &prf, &mut rng).unwrap();
    let ct = pq_vetkd_encrypt(&mpk, "sys:vetkd::test", "id-1", b"secret-msg", &mut rng);
    let (tpk, tsk) = generate_transport_keypair(&mut rng);
    let q_set = vec![1u32, 2, 3];
    let (enc_shares, _) = derive_quorum_encrypted_vetkd_shares(
        &shares_map,
        &q_set,
        1,
        0,
        "sys:vetkd::test",
        "id-1",
        Some(&ct),
        &tpk,
        &mut rng,
    )
    .unwrap();
    let agg = aggregate_encrypted_vetkd_shares(&enc_shares, 3).unwrap();
    let agg_repr = agg.to_repr().unwrap();
    assert_eq!(agg_repr.u_sum_packed.len(), VETKD_SHARE_U_PACKED_BYTES);
    assert_eq!(agg_repr.v_sum_packed.len(), VETKD_SHARE_V_PACKED_BYTES);
    assert_eq!(agg_repr.share_count, 3);
    let agg_cbor = to_canonical_compact_vec(&agg).unwrap();
    let agg_back: AggregatedEncryptedVetKdShare = from_compact_slice(&agg_cbor).unwrap();
    assert_eq!(agg_back, agg);
    assert_eq!(
        client_decrypt_with_vetkd_share(&mpk, &tsk, &ct, &agg_back).unwrap(),
        b"secret-msg"
    );

    // 5. Full GatewayPersistentSnapshot + pending_syscalls + leaf-DER PEM chain reconstruction
    let (mut chain, _sks) = boot_test_sovereign_chain();
    let opening = test_faucet_opening(
        &chain.chain_id.clone(),
        sender_id,
        "k1",
        &sender_pk_b,
        &sender_sk_open,
        true,
    );
    chain
        .faucet_credit_devnet(sender_id, Some(opening), 0, 500 * MICRO_QTN, 2_000)
        .unwrap();
    chain
        .pending_syscalls
        .push(QueuedThresholdSyscall::VetKdDerive {
            app_guard_deps: vec![],
            call_id: 77,
            execution: None,
            enqueued_height: chain.height,
            caller_account: sender_id,
            enforced_scope: "sys:vetkd::test".into(),
            identity: "id-1".into(),
            ciphertext: Some(ct.clone()),
            tpk: tpk.clone(),
            paid_gas: 50,
        });
    chain
        .pending_syscalls
        .push(QueuedThresholdSyscall::ThresholdX509Sign {
            call_id: 78,
            execution: None,
            enqueued_height: chain.height,
            caller_account: sender_id,
            signer_quorum: vec![1, 2, 3, 4, 5, 6, 7, 8, 9],
            serial_be: ByteBuf::from(vec![0x12, 0x34, 0x56, 0x78]),
            tbs_der: ByteBuf::from(vec![0x30, 0x82, 0x01, 0x02]),
            paid_gas: 120,
        });
    chain.completed_receipts.insert(
        75,
        ThresholdSyscallReceipt::VetKdDerived {
            call_id: 75,
            completed_height: chain.height,
            enforced_scope: "sys:vetkd::test".into(),
            identity: "id-1".into(),
            delivery_epoch: None,
            aggregated_share: agg.clone(),
        },
    );
    chain.completed_receipts.insert(
        76,
        ThresholdSyscallReceipt::X509CertificateIssued {
            call_id: 76,
            completed_height: chain.height,
            serial_hex: "deadbeef".into(),
            cert_der: ByteBuf::from(vec![0x30, 0x03, 0x01, 0x01, 0xFF]),
            winning_slot: 4,
        },
    );
    let leaf_der = vec![0x30u8, 0x82, 0x00, 0x10, 0xAA, 0xBB, 0xCC, 0xDD];
    let full_chain_pem = format!(
        "{}{}{}",
        to_pem("CERTIFICATE", &leaf_der),
        to_pem("CERTIFICATE", &chain.ica_cert_der),
        to_pem("CERTIFICATE", &chain.root_cert_der)
    );
    let gw_snap = GatewayPersistentSnapshot {
        schema_version: STORAGE_SCHEMA_VERSION,
        root_cert_der: ByteBuf::from(chain.root_cert_der.clone()),
        ica_cert_der: ByteBuf::from(chain.ica_cert_der.clone()),
        latest_crl_der: ByteBuf::from(vec![0x30, 0x05, 0x02, 0x01, 0x01]),
        mtc_window_id: 3,
        next_vetkd_session: 9,
        last_crl_number: 1_765_000_042,
        crl_this_update_unix: 1_765_000_000,
        sponsor_accounts: vec![("sp-1".into(), sender_id)],
        blocks: sample_blocks,
        accounts: vec![AcmeAccountMeta {
            account_id: sender_id,
            active_cred_id: "k1".into(),
            thumbprint: "thumb".into(),
            contacts: vec!["mailto:ops@example.com".into()],
            status: AcmeAccountStatus::Deactivated,
            sponsor_id: Some("sp-1".into()),
        }],
        orders: vec![AcmeOrder {
            order_id: "ord-1".into(),
            account_id: sender_id,
            domains: vec!["cbor.example".into()],
            uri_sans: vec![],
            profile_name: "tls-server".into(),
            status: "valid".into(),
            expires_rfc3339: "2027-01-01T00:00:00Z".into(),
            authz_ids: vec!["authz-1".into()],
            cert_id: Some("cert-1".into()),
            cert_serial_hex: Some("12345678".into()),
            ari_cert_id: Some("aki.ser".into()),
        }],
        authzs: vec![AcmeAuthz {
            authz_id: "authz-1".into(),
            order_id: "ord-1".into(),
            account_id: sender_id,
            domain: "cbor.example".into(),
            wildcard: false,
            status: "valid".into(),
            http_chall_id: Some("ch-1".into()),
            dns_chall_id: "ch-2".into(),
            token: "tok".into(),
            http_chall_status: "valid".into(),
            dns_chall_status: "pending".into(),
            attestations: vec![SignedNodeAcmeAttestation {
                node_id: 1,
                order_id: "ord-1".into(),
                domain: "cbor.example".into(),
                verified_key_auth: "tok.thumb".into(),
                node_sig_hex: hex::encode(vec![0x5Au8; SIG_BYTES]),
            }],
            caa_checked_unix: 1_765_000_000,
        }],
        chall_to_authz: vec![
            ("ch-1".into(), ("authz-1".into(), "http-01".into())),
            ("ch-2".into(), ("authz-1".into(), "dns-01".into())),
        ],
        issued_certs_pem_chain: vec![("cert-1".into(), full_chain_pem.clone())],
        cert_id_to_account: vec![("cert-1".into(), sender_id)],
        cert_ari_meta: vec![CertAriMeta {
            serial_be: ByteBuf::from(vec![0x12, 0x34, 0x56, 0x78]),
            cert_id: "cert-1".into(),
            ari_cert_id: "aki.ser".into(),
            profile_name: "tls-server".into(),
            not_before_unix: 100,
            not_after_unix: 200,
            revoked: false,
        }],
        chain_snapshot: chain.export_ledger_snapshot(),
        issued_mtc_certs: Vec::new(),
        mtc_last_landmark_unix: Vec::new(),
        pending_settled_mtc_orders: Vec::new(),
    };

    let raw_domain_cbor = cbor2::to_canonical_vec(&gw_snap).unwrap();
    let compact_cbor = to_canonical_compact_vec(&gw_snap).unwrap();
    assert!(
        compact_cbor.len() + 3_000 < raw_domain_cbor.len(),
        "compact snapshot ({} B) should be >3 KB smaller than raw domain CBOR ({} B)",
        compact_cbor.len(),
        raw_domain_cbor.len()
    );
    // Verify compact repr stored only leaf DER (not fullchain PEM) and omitted duplicate account_id
    let repr_decoded: GatewaySnapshotRepr = cbor2::from_slice(&compact_cbor).unwrap();
    assert_eq!(repr_decoded.issued_certs_leaf_der["cert-1"].as_ref(), leaf_der.as_slice());
    assert!(repr_decoded
        .chain_snapshot
        .accounts
        .values()
        .all(|a| a.account_id.is_none()));

    let restored_gw: GatewayPersistentSnapshot = from_compact_slice(&compact_cbor).unwrap();
    assert_eq!(restored_gw.issued_certs_pem_chain[0].1, full_chain_pem);
    assert_eq!(restored_gw.accounts, gw_snap.accounts);
    assert_eq!(restored_gw.orders, gw_snap.orders);
    assert_eq!(restored_gw.authzs, gw_snap.authzs);
    assert_eq!(restored_gw.cert_ari_meta, gw_snap.cert_ari_meta);
    assert_eq!(
        restored_gw.chain_snapshot.pending_syscalls,
        gw_snap.chain_snapshot.pending_syscalls
    );
    assert_eq!(
        restored_gw.chain_snapshot.completed_receipts,
        gw_snap.chain_snapshot.completed_receipts
    );

    // Verify restore_ledger_snapshot rehydrates pending_syscalls cleanly for funded payer,
    // and rejects snapshots whose pending_syscalls reference an unknown refund payer (`A01`).
    let expected_pending = chain.pending_syscalls.clone();
    let mut missing_payer_snap = restored_gw.chain_snapshot.clone();
    missing_payer_snap
        .accounts
        .retain(|a| a.account_id != sender_id);
    let missing_err = chain.restore_ledger_snapshot(missing_payer_snap).unwrap_err();
    assert!(
        missing_err.contains("missing refund payer"),
        "expected missing refund payer error, got {missing_err}"
    );

    chain.pending_syscalls.clear();
    chain
        .restore_ledger_snapshot(restored_gw.chain_snapshot)
        .unwrap();
    assert_eq!(chain.pending_syscalls, expected_pending);

    // 6. Malformed repr codes return Err (never panic)
    let bad_receipt = ThresholdSyscallReceiptRepr {
        delivery_epoch: None,
        debited_account: None,
        kind: 99,
        call_id: 1,
        completed_height: 1,
        enforced_scope: None,
        identity: None,
        aggregated_share: None,
        serial_bytes: None,
        cert_der: None,
        winning_slot: None,
        caller_account: None,
        error: None,
        refunded_gas: 0,
    };
    assert!(ThresholdSyscallReceipt::from_repr(bad_receipt).is_err());

    let bad_syscall = QueuedThresholdSyscallRepr {
        app_guard_deps: vec![],
        execution: None,
        kind: 42,
        call_id: 1,
        enqueued_height: 1,
        caller_account: sender_id,
        enforced_scope: None,
        identity: None,
        ciphertext: None,
        tpk: None,
        signer_quorum: vec![],
        serial_be: None,
        tbs_der: None,
        paid_gas: 0,
    };
    assert!(QueuedThresholdSyscall::from_repr(bad_syscall).is_err());

    let bad_vetkd = AggregatedVetKdShareRepr {
        u_sum_packed: ByteBuf::new(),
        v_sum_packed: ByteBuf::new(),
        share_count: 0,
    };
    assert!(AggregatedEncryptedVetKdShare::from_repr(bad_vetkd).is_err());

    let bad_acct = AccountStateRepr {
        stake_sheet: None,
        locked_governance_gas: 0,
        locked_storage_gas: 0,
        account_id: None,
        credentials: BTreeMap::new(),
        pq_lock: false,
        key_epoch: 0,
        tx_nonce: 0,
        locked_bond_uqtn: 0,
        delegated_uqtn: 0,
        unbonding_uqtn: 0,
        unbond_unlock_height: 0,
        liquid_uqtn: 0,
        minted_gas: 0,
        received_gas: 0,
        guardian_account: None,
        guardian_policy_ref: None,
        pending_recovery: None,
        recovery_frozen_until_unix_ms: 0,
        is_l2_signer: false,
        randao_nonce: 0,
        randao_commit: ByteArray::new([0u8; 32]),
        unbond_unlock_unix_ms: 0,
    };
    assert!(crate::chain_kernel::AccountState::from_repr(bad_acct).is_err());
}
