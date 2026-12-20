use super::*;

#[test]
fn four_pillar_storage_survives_faulty_torn_writes_across_window_a_b_c_and_pruning() {
    use crate::signer_vault::{ConsumedNonceFrame, IsolatedSignerVault, SignerVaultData};
    use crate::storage_engine::{ArchiveMode, FinalizedBlockArchive, StorageProfile};
    use commonware_runtime::deterministic::{FaultConfig, PartialWriteMode, WriteConfig};
    use commonware_utils::probability;
    use fips204::ml_dsa_65;
    use fips204::traits::{KeyGen, SerDes};
    use qtn_core::{
        chain_kernel::{PasskeyCredential, MICRO_QTN},
        mtc_plants::{
            encode_mtc_serial, leaf_or_mtc_cert_smt_key, CertLifecycleStatus, CtCertRecord,
            MtcCaTrack,
            MtcLogEntry, TbsCertLogEntryParams, DER_ALG_ID_ML_DSA_65, QTN_DEFAULT_PEN,
        },
        state_delta::{acct_state_key, cert_state_key},
        system_ops::SystemOp,
    };
    use serde_bytes::{ByteArray, ByteBuf};

    let faults = FaultConfig::default().write(WriteConfig {
        failure_rate: probability!(0.0),
        retention_rate: probability!(0.5),
        mode: PartialWriteMode::Prefix,
    });
    let cfg = deterministic::Config::default()
        .with_seed(0xFA01_7002)
        .with_storage_fault_config(faults);

    // Aggressive pruning profile (`prune_interval_blocks = 2`, `retention_blocks = 2`) so
    // Window C `db.prune(db.sync_boundary())` + `BlockArchive::prune` execute repeatedly!
    let profile = StorageProfile::Simulation {
        archive_mode: ArchiveMode::ValidatorPrunable {
            retention_blocks: 2,
        },
        prune_interval_blocks: 2,
    };

    let (alice_pk, alice_sk) = ml_dsa_65::KG::keygen_from_seed(&[0xA1; 32]);
    let alice_pk_bytes = alice_pk.into_bytes();
    let alice = derive_account_id(
        CosePasskeyAlg::MlDsa65PostQuantum,
        &alice_pk_bytes,
        0,
    );
    let (prop_pk, _) = ml_dsa_65::KG::keygen_from_seed(&[0xB2; 32]);
    let prop_pk_bytes = prop_pk.into_bytes();
    let proposer = derive_account_id(
        CosePasskeyAlg::MlDsa65PostQuantum,
        &prop_pk_bytes,
        0,
    );

    let mut template = QtnGenesisTemplate::deterministic(
        qtn_core::chain_kernel::DEFAULT_CHAIN_ID,
        0x7700,
        1_750_000_000_000,
        BTreeMap::new(),
    );
    let mut genesis_chain = template
        .instantiate_chain(&template.genesis_snapshot)
        .unwrap();
    genesis_chain
        .apply_system_op(SystemOp::RegisterAccount {
            account: alice,
            add_bond_uqtn: 0,
            add_liquid_uqtn: 5_000 * MICRO_QTN,
            credential: PasskeyCredential {
                webauthn_rp_id_sha256: None,
                cred_id: "alice-0".into(),
                alg: CosePasskeyAlg::MlDsa65PostQuantum,
                public_key_bytes: alice_pk_bytes.to_vec().into(),
            },
            derivation_nonce: 0,
            pq_lock: true,
        })
        .unwrap();
    genesis_chain
        .apply_system_op(SystemOp::RegisterAccount {
            account: proposer,
            add_bond_uqtn: 1_000 * MICRO_QTN,
            add_liquid_uqtn: 50 * MICRO_QTN,
            credential: PasskeyCredential {
                webauthn_rp_id_sha256: None,
                cred_id: "prop-0".into(),
                alg: CosePasskeyAlg::MlDsa65PostQuantum,
                public_key_bytes: prop_pk_bytes.to_vec().into(),
            },
            derivation_nonce: 0,
            pq_lock: true,
        })
        .unwrap();
    template.set_genesis_state_from_chain(&mut genesis_chain);
    let genesis_digest: [u8; 32] = template
        .genesis_digest()
        .as_ref()
        .try_into()
        .expect("32-byte genesis digest");
    let ica_ski = genesis_chain.ica_ski;
    let track_a = MtcCaTrack::TrackAPublicWebPki;
    let mtc_entry = MtcLogEntry::new_tbs_cert(
        (TbsCertLogEntryParams {
            issuer_ca_id: track_a.ca_id(QTN_DEFAULT_PEN),
            track: track_a,
            not_before_unix: 1_750_000_000,
            not_after_unix: 1_750_600_000,
            common_name: "window-b.qtn.network".into(),
            dns_sans: vec!["window-b.qtn.network".into()],
            ip_sans: vec![],
            uri_sans: vec![],
            email_sans: vec![],
            spki_alg_tlv: DER_ALG_ID_ML_DSA_65.to_vec(),
            spki_sha256: [0x55; 32],
            subject_key_id: None,
            authority_key_id: None,
            aia_ca_issuers_url: None,
        })
        .encode_entry()
        .unwrap(),
    );
    let mtc_entry_tls = mtc_entry.encode().unwrap();
    let cert_serial = encode_mtc_serial(1, 0).unwrap().to_be_bytes().to_vec();
    let smt_key = leaf_or_mtc_cert_smt_key(&ica_ski, QTN_DEFAULT_PEN, &cert_serial);

    // =========================================================================
    // Crash 1 (Window A): Commit Block #1 cleanly, then write Block #2 into
    // BlockMmb + CtMmb + BlockArchive and cut power BEFORE QtnStateDb::commit!
    // Also run L2 SignerVault alongside with an unsynced tail frame on crash.
    // =========================================================================
    let ((b1_hdr, b1_state_root), ckpt1) =
        deterministic::Runner::new(cfg).start_and_recover(|context| {
            let template = template.clone();
            let alice_sk = alice_sk.clone();
            let cert_serial = cert_serial.clone();
            let mtc_entry_tls = mtc_entry_tls.clone();
            async move {
                let seeded_genesis_chain = template
                    .instantiate_chain(&template.genesis_snapshot)
                    .unwrap();
                let mut store = QtnStorageEngine::open(
                    context.child("store_r1"),
                    "faulty-val",
                    commonware_parallel::Sequential,
                    profile,
                )
                .await
                .unwrap();
                store
                    .seed_genesis_if_empty(&seeded_genesis_chain, genesis_digest)
                    .await
                    .unwrap();

                let signer_data = SignerVaultData::generate_fresh(
                    1,
                    ThresholdKeySlot::Ica,
                    1,
                    vec![31u64; 1280],
                    vec![13u64; 1536],
                    BTreeMap::new(),
                );
                let mut vault = IsolatedSignerVault::create_with_rounds(
                    context.child("signer_r1"),
                    "faulty-l2-signer",
                    signer_data,
                    b"faulty-pass",
                    40,
                )
                .await
                .unwrap();
                vault.consume_bundle(1001).await.unwrap();

                let mut chain = template
                    .instantiate_chain(&template.genesis_snapshot)
                    .unwrap();
                let tx1 = sign_passkey_tx(
                    alice,
                    "alice-0",
                    1,
                    SystemPrimitivePayload::BurnQtnForGas {
                        recipient: alice,
                        gas_amount: 20,
                        max_burn_uqtn: 5 * MICRO_QTN,
                    },
                    Some(&alice_sk),
                    None,
                );
                let prep1 = chain
                    .prepare_simplex_block(
                        proposer,
                        1,
                        1_750_000_002_000,
                        1,
                        [0x11; 32],
                        vec![],
                        vec![tx1],
                    )
                    .unwrap();
                let (tok1, comm1) = store
                    .prepare_speculative_block(genesis_digest, 1, prep1.state_delta())
                    .await
                    .unwrap();
                let (blk1, delta1) = chain
                    .finalize_prepared_simplex_block(prep1, Some(comm1))
                    .unwrap();
                let d1 = [0xD1; 32];
                store
                    .register_speculative_block(tok1, d1, blk1.header_hash())
                    .unwrap();
                let sum1 = store
                    .commit_block(
                        FinalizedBlockArchive {
                            ledger_block: &blk1,
                            simplex_digest: d1,
                            simplex_block: b"cbor-blk-1",
                            certificate: b"cert-1",
                            certified_digest: d1,
                        },
                        &delta1,
                    )
                    .await
                    .unwrap();

                // Now build the real finalized Block #2 (with a CT cert record) and crash in
                // Window A (after BlockMmb + CtMmb + BlockArchive synced, BEFORE QtnStateDb::commit)!
                let ct_rec = CtCertRecord {
                    serial_bytes: cert_serial.clone().into(),
                    subject_dn: "CN=window-b.qtn.network".into(),
                    spki_sha256: ByteArray::new([0x55; 32]),
                    logged_at_height: 2,
                    updated_at_height: 2,
                    expires_at_height: 300_002,
                    status: CertLifecycleStatus::Active,
                    expires_at_unix_secs: 0,
                };
                let prep2 = chain
                    .prepare_simplex_block(
                        proposer,
                        2,
                        1_750_000_004_000,
                        2,
                        [0x23; 32],
                        vec![SystemOp::AppendMtcLogEntry {
                            track: track_a,
                            expected_log_number: 1,
                            expected_index: 0,
                            entry_tls: ByteBuf::from(mtc_entry_tls),
                            record_key: ByteArray::new(smt_key),
                            height: 2,
                            record: ct_rec,
                            owner: alice,
                        }],
                        vec![],
                    )
                    .unwrap();
                let (_tok2, comm2) = store
                    .prepare_speculative_block(d1, 2, prep2.state_delta())
                    .await
                    .unwrap();
                let (blk2_uncommitted, delta2) = chain
                    .finalize_prepared_simplex_block(prep2, Some(comm2))
                    .unwrap();
                store
                    .simulate_window_a_partial_commit(
                        FinalizedBlockArchive {
                            ledger_block: &blk2_uncommitted,
                            simplex_digest: [0xD2; 32],
                            simplex_block: b"cbor-blk-2",
                            certificate: b"cert-2",
                            certified_digest: [0xD2; 32],
                        },
                        &delta2,
                    )
                    .await
                    .unwrap();
                assert_eq!(store.block_mmb_leaves(), 2);
                assert_eq!(store.ct_mmb_leaves(), 1);
                // Window-A visibility wall: uncommitted height #2 must remain invisible!
                assert!(store.get_block_record(2).await.unwrap().is_none());
                assert!(store
                    .get_block_record_by_simplex_digest(&[0xD2; 32])
                    .await
                    .unwrap()
                    .is_none());

                // Unsynced L2 WAL frame right before power loss:
                let _ = vault
                    .append_unsynced_frame_for_fault_test(
                        ConsumedNonceFrame::mldsa_bundle_slot(
                            ThresholdKeySlot::Ica,
                            1,
                            2002,
                            0,
                            [0xAA; 7],
                        ),
                    )
                    .await;

                (blk1.header_hash(), sum1.state_root)
            }
        });

    // =========================================================================
    // Crash 2 (Window B + Window C Pruning): Reopen after Window A crash!
    // `QtnStorageEngine::open` must truncate `BlockMmb` (2 -> 1) and `CtMmb` (1 -> 0)
    // back to Block #1, then cleanly commit real Blocks #2, #3 (triggers pruning!),
    // and execute Block #4 into Window B (`QtnStateDb::commit` durable, `HeadMeta` unsynced).
    // =========================================================================
    let (b4_expected_root, ckpt2) =
        deterministic::Runner::from(ckpt1).start_and_recover(|context| {
            context.storage_fault_config().write().write_rate = Some(WriteConfig {
                failure_rate: probability!(0.0),
                retention_rate: probability!(0.4),
                mode: PartialWriteMode::Subset,
            });
            let template = template.clone();
            let cert_serial = cert_serial.clone();
            let mtc_entry_tls = mtc_entry_tls.clone();
            async move {
                let mut store = QtnStorageEngine::open(
                    context.child("store_r2"),
                    "faulty-val",
                    commonware_parallel::Sequential,
                    profile,
                )
                .await
                .unwrap();

                // Window A verification: uncommitted MMB leaves were truncated back to Block #1
                // and uncommitted Block #2 stays hidden behind the visibility wall!
                assert_eq!(store.committed_height(), 1);
                assert_eq!(store.block_mmb_leaves(), 1);
                assert_eq!(store.ct_mmb_leaves(), 0);
                assert_eq!(store.state_root(), b1_state_root);
                assert!(store.get_block_record(2).await.unwrap().is_none());
                assert!(store
                    .get_block_record_by_simplex_digest(&[0xD2; 32])
                    .await
                    .unwrap()
                    .is_none());

                // L2 SignerVault verification: durable bundle 1001 is still tombstoned!
                let mut vault = IsolatedSignerVault::open_with_rounds(
                    context.child("signer_r2"),
                    "faulty-l2-signer",
                    b"faulty-pass",
                    40,
                )
                .await
                .unwrap();
                assert!(vault.is_bundle_consumed(1001));
                assert!(vault.consume_bundle(1001).await.is_err());
                vault.consume_bundle(1002).await.unwrap();

                let mut chain = template
                    .instantiate_chain(&template.genesis_snapshot)
                    .unwrap();
                let anchor1 = store.restore_chain_state(&mut chain).await.unwrap().unwrap();
                assert_eq!(anchor1.height, 1);
                assert_eq!(*anchor1.header_hash, b1_hdr);

                // Commit Block #2 (with CT cert record; triggers prune_interval_blocks = 2!)
                let ct_rec = CtCertRecord {
                    serial_bytes: cert_serial.clone().into(),
                    subject_dn: "CN=window-b.qtn.network".into(),
                    spki_sha256: ByteArray::new([0x55; 32]),
                    logged_at_height: 2,
                    updated_at_height: 2,
                    expires_at_height: 300_002,
                    status: CertLifecycleStatus::Active,
                    expires_at_unix_secs: 0,
                };
                let prep2 = chain
                    .prepare_simplex_block(
                        proposer,
                        2,
                        1_750_000_004_000,
                        2,
                        [0x23; 32],
                        vec![SystemOp::AppendMtcLogEntry {
                            track: track_a,
                            expected_log_number: 1,
                            expected_index: 0,
                            entry_tls: ByteBuf::from(mtc_entry_tls),
                            record_key: ByteArray::new(smt_key),
                            height: 2,
                            record: ct_rec,
                            owner: alice,
                        }],
                        vec![],
                    )
                    .unwrap();
                let (tok2, comm2) = store
                    .prepare_speculative_block([0xD1; 32], 2, prep2.state_delta())
                    .await
                    .unwrap();
                let (blk2, delta2) = chain
                    .finalize_prepared_simplex_block(prep2, Some(comm2))
                    .unwrap();
                let d2 = [0xD2; 32];
                store
                    .register_speculative_block(tok2, d2, blk2.header_hash())
                    .unwrap();
                // Conflicting digest at height #2 must be rejected loudly without poisoning!
                let mismatch = store
                    .commit_block(
                        FinalizedBlockArchive {
                            ledger_block: &blk2,
                            simplex_digest: [0xEE; 32],
                            simplex_block: b"conflicting-blk-2",
                            certificate: b"cert-bad",
                            certified_digest: [0xEE; 32],
                        },
                        &delta2,
                    )
                    .await
                    .unwrap_err();
                assert!(mismatch.contains("WINDOW_A_ARCHIVE_MISMATCH"), "{mismatch}");
                assert!(!store.is_poisoned());
                // Replaying the matching finalized Block #2 succeeds cleanly and exposes #2!
                store
                    .commit_block(
                        FinalizedBlockArchive {
                            ledger_block: &blk2,
                            simplex_digest: d2,
                            simplex_block: b"cbor-blk-2",
                            certificate: b"cert-2",
                            certified_digest: d2,
                        },
                        &delta2,
                    )
                    .await
                    .unwrap();
                let rec2 = store.get_block_record(2).await.unwrap().unwrap();
                assert_eq!(*rec2.simplex_digest, d2);
                assert_eq!(rec2.simplex_block.as_slice(), b"cbor-blk-2");
                let rec2_by_d = store
                    .get_block_record_by_simplex_digest(&d2)
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(rec2_by_d, rec2);

                // Commit Block #3 (revokes cert!)
                let prep3 = chain
                    .prepare_simplex_block(
                        proposer,
                        3,
                        1_750_000_006_000,
                        3,
                        [0x33; 32],
                        vec![SystemOp::RevokeCertRecord {
                            record_key: ByteArray::new(smt_key),
                            height: 3,
                            reason_code: 1,
                            revocation_utc: "261210000000Z".into(),
                        }],
                        vec![],
                    )
                    .unwrap();
                let (tok3, comm3) = store
                    .prepare_speculative_block(d2, 3, prep3.state_delta())
                    .await
                    .unwrap();
                let (blk3, delta3) = chain
                    .finalize_prepared_simplex_block(prep3, Some(comm3))
                    .unwrap();
                let d3 = [0xD3; 32];
                store
                    .register_speculative_block(tok3, d3, blk3.header_hash())
                    .unwrap();
                store
                    .commit_block(
                        FinalizedBlockArchive {
                            ledger_block: &blk3,
                            simplex_digest: d3,
                            simplex_block: b"cbor-blk-3",
                            certificate: b"cert-3",
                            certified_digest: d3,
                        },
                        &delta3,
                    )
                    .await
                    .unwrap();

                // Commit Block #4 into Window B (`QtnStateDb::commit` durable, `HeadMeta` still at #3)!
                let prep4 = chain
                    .prepare_simplex_block(
                        proposer,
                        4,
                        1_750_000_008_000,
                        4,
                        [0x44; 32],
                        vec![],
                        vec![],
                    )
                    .unwrap();
                let (_, comm4) = store
                    .prepare_speculative_block(d3, 4, prep4.state_delta())
                    .await
                    .unwrap();
                let (blk4, delta4) = chain
                    .finalize_prepared_simplex_block(prep4, Some(comm4))
                    .unwrap();
                store
                    .simulate_window_b_commit_without_head_meta_sync(
                        FinalizedBlockArchive {
                            ledger_block: &blk4,
                            simplex_digest: [0xD4; 32],
                            simplex_block: b"cbor-blk-4",
                            certificate: b"cert-4",
                            certified_digest: [0xD4; 32],
                        },
                        &delta4,
                    )
                    .await
                    .unwrap()
            }
        });

    // =========================================================================
    // Final Recovery: Reopen after Window B torn-write crash and verify 100%
    // alignment across all 4 pillars at Height #4 + KeyValueProof & ExclusionProof!
    // =========================================================================
    deterministic::Runner::from(ckpt2).start(|context| {
        *context.storage_fault_config().write() = FaultConfig::default();
        let template = template.clone();
        async move {
            let store = QtnStorageEngine::open(
                context.child("store_r3"),
                "faulty-val",
                commonware_parallel::Sequential,
                profile,
            )
            .await
            .unwrap();

            let mut chain = template
                .instantiate_chain(&template.genesis_snapshot)
                .unwrap();
            let anchor = store.restore_chain_state(&mut chain).await.unwrap().unwrap();

            // Window B roll-forward: zero data loss, all 4 pillars aligned at Height #4!
            assert_eq!(anchor.height, 4);
            assert_eq!(chain.height, 4);
            assert_eq!(*anchor.simplex_digest, [0xD4; 32]);
            assert_eq!(store.state_root(), b4_expected_root);
            assert_eq!(store.block_mmb_leaves(), 4);
            assert_eq!(store.ct_mmb_leaves(), 1); // 1 MTC issuance log entry; revocation lives in QtnStateDb CERT!
            assert_eq!(
                chain.cert_registry.root(),
                <[u8; 32]>::from(store.ct_mmb_root().unwrap())
            );
            let mtc_proof = store.prove_mtc_inclusion_anchored(track_a, 0).await.unwrap();
            assert_eq!(
                mtc_proof
                    .verify_against_ct_root(&anchor.ct_mmb_root)
                    .unwrap(),
                mtc_entry
            );

            // KeyValueProof for Alice's account & revoked certificate:
            let alice_key = acct_state_key(&alice);
            let (root, alice_proof) = store.prove_state_key(&alice_key).await.unwrap();
            assert_eq!(root, b4_expected_root);
            assert!(alice_proof.verify(&alice_key, &root).unwrap().is_some());

            let c_key = cert_state_key(&smt_key);
            let (_, cert_proof) = store.prove_state_key(&c_key).await.unwrap();
            assert!(cert_proof.verify(&c_key, &root).unwrap().is_some());
            let cert_state = store.get_cert_state(&smt_key).await.unwrap().unwrap();
            assert!(matches!(
                cert_state.record.status,
                CertLifecycleStatus::Revoked { reason_code: 1 }
            ));

            // ExclusionProof for a never-issued certificate serial:
            let missing_cert_key = cert_state_key(&[0x99; 32]);
            let (_, excl_proof) = store.prove_state_key(&missing_cert_key).await.unwrap();
            assert!(excl_proof.verify(&missing_cert_key, &root).unwrap().is_none());

            // Unified RFC 9162 L1HeaderTiledLog inclusion proof for Block #4 (`leaf_idx = 3`):
            let b4_rec = store.get_block_record(4).await.unwrap().unwrap();
            let b4_mmb_proof = store.prove_block_inclusion(3).await.unwrap();
            let b4_mmb_root = store.block_mmb_root().unwrap();
            assert!(
                QtnStorageEngine::<deterministic::Context>::verify_mmb_inclusion(
                    &b4_mmb_proof,
                    3,
                    &*b4_rec.simplex_digest,
                    &b4_mmb_root,
                )
            );

            // L2 SignerVault zero nonce reuse across both crashes:
            let mut vault = IsolatedSignerVault::open_with_rounds(
                context.child("signer_r3"),
                "faulty-l2-signer",
                b"faulty-pass",
                40,
            )
            .await
            .unwrap();
            assert!(vault.is_bundle_consumed(1001));
            assert!(vault.is_bundle_consumed(1002));
            assert!(vault.consume_bundle(1001).await.is_err());
            assert!(vault.consume_bundle(1002).await.is_err());
        }
    });
}

#[test]
fn four_pillar_storage_survives_nonzero_write_failure_rate_without_panicking() {
    use crate::storage_engine::{
        ArchiveMode, FinalizedBlockArchive, QtnStorageEngine, StorageProfile,
    };
    use commonware_runtime::deterministic::{FaultConfig, PartialWriteMode, WriteConfig};

    let val_pk = MlDsa65PrivateKey::from_seed_bytes([0x61; 32]).public_key();
    let proposer = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, val_pk.as_array(), 0);
    let template = QtnGenesisTemplate::deterministic(
        "qtn-io-fault-sim",
        0xF00D_7777,
        1_750_000_000_000,
        BTreeMap::from([(val_pk, proposer)]),
    );
    let genesis_digest: [u8; 32] = template.genesis_digest().as_ref().try_into().unwrap();
    let profile = StorageProfile::Simulation {
        archive_mode: ArchiveMode::ValidatorPrunable {
            retention_blocks: 16,
        },
        prune_interval_blocks: 2,
    };

    let cfg = deterministic::Config::default()
        .with_seed(0xF00D_8888)
        .with_storage_fault_config(FaultConfig::default());
    let (b1_root, ckpt) = deterministic::Runner::new(cfg).start_and_recover(|context| {
        let template = template.clone();
        async move {
            let mut store = QtnStorageEngine::open(
                context.child("io_run1"),
                "io-fault-val",
                commonware_parallel::Sequential,
                profile,
            )
            .await
            .unwrap();
            let mut chain = template
                .instantiate_chain(&template.genesis_snapshot)
                .unwrap();
            store
                .seed_genesis_if_empty(&chain, genesis_digest)
                .await
                .unwrap();

            // Commit Block #1 cleanly before injecting I/O faults.
            let prep1 = chain
                .prepare_simplex_block(
                    proposer,
                    1,
                    1_750_000_002_000,
                    1,
                    [0x11; 32],
                    vec![],
                    vec![],
                )
                .unwrap();
            let (tok1, c1) = store
                .prepare_speculative_block(genesis_digest, 1, prep1.state_delta())
                .await
                .unwrap();
            let (blk1, delta1) = chain
                .finalize_prepared_simplex_block(prep1, Some(c1))
                .unwrap();
            let d1 = [0xA1; 32];
            store
                .register_speculative_block(tok1, d1, blk1.header_hash())
                .unwrap();
            let sum1 = store
                .commit_block(
                    FinalizedBlockArchive {
                        ledger_block: &blk1,
                        simplex_digest: d1,
                        simplex_block: b"blk-1",
                        certificate: b"cert-1",
                        certified_digest: d1,
                    },
                    &delta1,
                )
                .await
                .unwrap();

            // Inject 100% write failure_rate and attempt Block #2 commit.
            let prep2 = chain
                .prepare_simplex_block(
                    proposer,
                    2,
                    1_750_000_004_000,
                    2,
                    [0x22; 32],
                    vec![],
                    vec![],
                )
                .unwrap();
            let (blk2, delta2) = chain.finalize_prepared_simplex_block(prep2, None).unwrap();
            *context.storage_fault_config().write() =
                FaultConfig::default().write(WriteConfig {
                    failure_rate: probability!(1.0),
                    retention_rate: probability!(0.0),
                    mode: PartialWriteMode::Subset,
                });
            let err = store
                .commit_block(
                    FinalizedBlockArchive {
                        ledger_block: &blk2,
                        simplex_digest: [0xA2; 32],
                        simplex_block: b"blk-2",
                        certificate: b"cert-2",
                        certified_digest: [0xA2; 32],
                    },
                    &delta2,
                )
                .await
                .unwrap_err();
            assert!(
                store.is_poisoned(),
                "write fault during commit_block must poison store cleanly (err={err})"
            );
            // Follow-up calls on the poisoned store MUST return Err instead of panicking!
            let follow_err = store.sync().await.unwrap_err();
            assert!(
                follow_err.contains("STORAGE_ENGINE_POISONED"),
                "expected STORAGE_ENGINE_POISONED, got: {follow_err}"
            );
            assert!(store.prove_state_key(&[0u8; 32]).await.is_err());
            sum1.state_root
        }
    });

    // Clear faults and reopen cleanly: durable Block #1 survived intact!
    deterministic::Runner::from(ckpt).start(|context| {
        *context.storage_fault_config().write() = FaultConfig::default();
        let template = template.clone();
        async move {
            let reopened = QtnStorageEngine::open(
                context.child("io_run2"),
                "io-fault-val",
                commonware_parallel::Sequential,
                profile,
            )
            .await
            .unwrap();
            assert!(!reopened.is_poisoned());
            assert_eq!(reopened.committed_height(), 1);
            assert_eq!(reopened.state_root(), b1_root);
            let mut chain = template
                .instantiate_chain(&template.genesis_snapshot)
                .unwrap();
            let anchor = reopened
                .restore_chain_state(&mut chain)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(anchor.height, 1);
            assert_eq!(chain.height, 1);
        }
    });
}
