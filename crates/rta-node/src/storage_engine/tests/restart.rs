use super::*;

#[test]
fn qvsp_qmdb_commits_mixed_vk_slots_and_cold_restarts() {
    use rta_core::qvsp::{
        BondAccountingMode, CollectionRef, MutationMode, NamespaceOwner, QvspAction,
        CollectionPolicy, GuardNode, QvspRequest, RecordInput, SubjectRef, VerifyGuard,
        FORMAL_SLOT, STAGED_SLOT,
    };
    use rta_core::state_delta::{vetkd_budget_state_key, TAG_APP_COLLECTION, TAG_APP_RECORD};
    use rta_core::threshold::VetKdPolicy;

    deterministic::Runner::seeded(0x90DB_C001).start(|context| async move {
        let mut chain = make_small_chain(46);
        let mut snap = chain.export_ledger_snapshot();
        snap.schedule_qvsp(1).unwrap();
        snap.schedule_qvsp_q1(1).unwrap();
        snap.schedule_qvsp_q2(1, true).unwrap();
        snap.threshold_accounting.vetkd_policy = Some(VetKdPolicy::at_height(1).unwrap());
        let budget = vetkd_budget_state_key(&snap.threshold_accounting.master.master_key_id);
        chain.restore_ledger_snapshot(snap).unwrap();

        let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&[0x5D; 32]);
        let pk = pk.into_bytes();
        let alg = CosePasskeyAlg::MlDsa65PostQuantum;
        let owner = derive_account_id(alg, &pk, 0);
        chain
            .apply_system_op(SystemOp::RegisterAccount {
                account: owner,
                add_bond_uqtn: 100 * MICRO_QTN,
                add_liquid_uqtn: 500 * MICRO_QTN,
                credential: PasskeyCredential {
                    webauthn_rp_id_sha256: None,
                    cred_id: "owner".into(),
                    alg,
                    public_key_bytes: pk.to_vec().into(),
                },
                derivation_nonce: 0,
                pq_lock: true,
            })
            .unwrap();
        let mut store = StorageEngine::open_simulation(context.child("q0"), "qvsp")
            .await
            .unwrap();
        let genesis = [0x35; 32];
        store.seed_genesis_if_empty(&chain, genesis).await.unwrap();
        let sign =
            |nonce, payload| sign_passkey_tx(owner, "owner", nonce, payload, Some(&sk), None);
        let mint = sign(
            1,
            SystemPrimitivePayload::BurnQtnForGas {
                recipient: owner,
                gas_amount: 200,
                max_burn_uqtn: 100 * MICRO_QTN,
            },
        );
        let reference = |slug: &str, id: u64| CollectionRef {
            ns_owner: NamespaceOwner::Account {
                owner_account: owner,
            },
            collection_slug: slug.to_owned(),
            expected_instance_id: id,
            expected_policy_seq: u64::from(id != 0),
        };
        let request = |nonce, slug, id, action| {
            sign(
                nonce,
                SystemPrimitivePayload::Qvsp {
                    request: Box::new(QvspRequest {
                        target: reference(slug, id),
                        action,
                        projection: Default::default(),
                        read_collections: vec![],
                        max_debit_gas: 200,
                    }),
                },
            )
        };
        let create = |mutation_mode| QvspAction::CreateAppCollection {
            org_template: None,
            mutation_mode,
            bond_mode: BondAccountingMode::RecordCreatorPayer,
            vault_bond_gas: 0,
        };
        let value = RecordInput {
            record_key: b"team:key".to_vec().into(),
            expected_seq_no: 0,
            schema_id: [1; 32].into(),
            expires_at_unix_ms: 0,
            attrs: vec![],
            body: vec![2; 250].into(),
        };
        let dep = reference("a", 1)
            .record_key(FORMAL_SLOT, b"team:key")
            .unwrap();
        // A proof that predates this block cannot satisfy a current guard.
        let (_, old_proof) = store.prove_state_key(&dep).await.unwrap();
        let uri = "urn:qvsp:reader";
        let read = VerifyGuard {
            nodes: vec![
                GuardNode::DepRecordActive {
                    dep_idx: 0,
                    expected_ns_owner: None,
                    expected_collection_slug: "a".into(),
                    expected_instance_id: 1,
                    expected_policy_seq: 1,
                    pinned_record_key: Some(b"team:key".to_vec().into()),
                    expected_schema_id: Some([1; 32].into()),
                },
                GuardNode::VetKdSubIdPrefixKey {
                    dep_idx: 0,
                    delimiter: b'/',
                    key_delimiter: b':',
                },
                GuardNode::AllOf {
                    children: vec![0, 1],
                },
                GuardNode::OwnsVerifiedIdentity {
                    subject: SubjectRef::TxSender,
                    identity_uri: uri.into(),
                },
                GuardNode::AnyOf {
                    children: vec![2, 3],
                },
            ],
        };
        let mut docs = reference("docs", 3);
        docs.expected_policy_seq = 2;
        let (tpk, _) = rta_core::pq_vetkd::generate_transport_keypair(
            &mut ChaCha20Rng::seed_from_u64(547),
        );
        let txs = vec![
            mint,
            request(2, "a", 0, create(MutationMode::MonotonicSeq)),
            request(
                3,
                "a",
                1,
                QvspAction::PutAppRecord {
                    value: value.clone(),
                },
            ),
            request(
                4,
                "b",
                0,
                create(MutationMode::TimelockStaged { delay_ms: 10_000 }),
            ),
            request(5, "b", 2, QvspAction::StageAppRecord { value }),
            request(6, "docs", 0, create(MutationMode::MonotonicSeq)),
            request(7, "docs", 3, QvspAction::UpdateAppPolicy {
                policy: CollectionPolicy {
                    write: VerifyGuard::owner(owner),
                    revoke_or_delete: None,
                    veto: None,
                    vetkd_read_guard: Some(read),
                },
            }),
            sign(8, SystemPrimitivePayload::DeriveVetKdIdentityKey {
                app_read_deps: vec![dep.into()],
                scope: docs.into(),
                sub_identity: "team/doc".into(),
                tpk,
                dacme_attestations: vec![],
            }),
        ];
        let prepared = chain
            .prepare_simplex_block(
                AccountId::GATEWAY_PROPOSER,
                1,
                2000,
                1,
                [9; 32],
                vec![],
                txs,
            )
            .unwrap();
        let (token, roots) = store
            .prepare_speculative_block(genesis, 1, prepared.state_delta())
            .await
            .unwrap();
        let (block, delta) = chain
            .finalize_prepared_simplex_block(prepared, Some(roots))
            .unwrap();
        let mut header = block.to_standalone_simplex_header([0; 32], 0, None);
        header.parent_header_log_root = ByteArray::new(store.header_log().root_hash());
        let digest = header.simplex_digest();
        store
            .register_speculative_block(token, digest, block.header_hash())
            .unwrap();
        store
            .commit_block(
                FinalizedBlockArchive {
                    ledger_block: &block,
                    simplex_digest: digest,
                    simplex_block: b"q0",
                    certificate: b"cert",
                    certified_digest: digest,
                },
                &delta,
            )
            .await
            .unwrap();
        drop(store);
        let reopened = StorageEngine::open_simulation(context.child("q0_reopen"), "qvsp")
            .await
            .unwrap();
        for (key, tag) in [
            (budget, 0x12),
            (reference("a", 1).key().unwrap(), TAG_APP_COLLECTION),
            (
                reference("a", 1)
                    .record_key(FORMAL_SLOT, b"team:key")
                    .unwrap(),
                TAG_APP_RECORD,
            ),
            (
                reference("b", 2)
                    .record_key(STAGED_SLOT, b"team:key")
                    .unwrap(),
                TAG_APP_RECORD,
            ),
        ] {
            let (root, proof) = reopened.prove_state_key(&key).await.unwrap();
            assert_eq!(<[u8; 32]>::from(root), block.state_root);
            let value = proof.verify(&key, &root).unwrap().unwrap();
            assert_eq!(value[0], tag);
            rta_core::state_delta::decode_state_db_entry(&key, value).unwrap();
        }
        let mut restored = make_small_chain(46);
        reopened
            .restore_chain_state(&mut restored)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(restored.v8_state_root(), chain.v8_state_root());
        assert_eq!(restored.qvsp_economics(), chain.qvsp_economics());
        assert!(restored.accounts[&owner].locked_storage_gas > 0);
        assert_eq!(restored.accounts[&owner], chain.accounts[&owner]);
        let call = &restored.pending_syscalls[0];
        let global = reopened.get_global_economics().await.unwrap().unwrap();
        let app = call.app_derivation(&restored.chain_id).unwrap().unwrap();
        let mut app_keys = Vec::new();
        reopened
            .extend_app_proof_keys(&app, &mut app_keys)
            .await
            .unwrap();
        let mut proofs = BTreeMap::new();
        for key in app_keys {
            proofs.insert(key, reopened.prove_state_key(&key).await.unwrap().1);
        }
        let head = crate::authorization::VerifiedHead::for_app_proof_test(
            restored.export_genesis_static_anchor(),
            None,
            block.height,
            block.state_root,
        );
        let check = |p: &BTreeMap<_, _>| head.check_app_release(call, &global, None, p);
        check(&proofs).unwrap();
        let uri_key = rta_core::state_delta::ident_state_key(uri);
        let excluded = proofs.remove(&uri_key).unwrap();
        assert!(
            check(&proofs).is_err(),
            "an absent proof is not an exclusion"
        );
        proofs.insert(uri_key, excluded);
        let current = proofs.insert(dep, old_proof).unwrap();
        assert!(check(&proofs).is_err(), "cannot mix state roots");
        proofs.insert(dep, current);
        proofs.remove(&reference("a", 1).key().unwrap());
        assert!(
            check(&proofs).is_err(),
            "missing dependency collection proof"
        );
    });
}

#[test]
fn four_pillar_storage_engine_speculative_pipeline_proofs_and_cold_restart() {
    let runner = deterministic::Runner::seeded(0x90DB_0002);
    runner.start(|context| async move {
        let mut chain = make_small_chain(42);
        let (alice_pk, alice_sk) = ml_dsa_65::KG::keygen_from_seed(&[0xA1; 32]);
        let alice_pk_bytes = alice_pk.into_bytes().to_vec();
        let alice = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, &alice_pk_bytes, 0);
        let proposer = AccountId::GATEWAY_PROPOSER;

        chain
            .apply_system_op(SystemOp::RegisterAccount {
                account: alice,
                add_bond_uqtn: 100 * MICRO_QTN,
                add_liquid_uqtn: 500 * MICRO_QTN,
                credential: PasskeyCredential {
                    webauthn_rp_id_sha256: None,
                    cred_id: "alice-0".into(),
                    alg: CosePasskeyAlg::MlDsa65PostQuantum,
                    public_key_bytes: alice_pk_bytes.into(),
                },
                derivation_nonce: 0,
                pq_lock: true,
            })
            .unwrap();

        let genesis_digest = [0x10u8; 32];
        let mut store =
            StorageEngine::open_simulation(context.child("store_run1"), "val-0")
                .await
                .unwrap();
        store
            .seed_genesis_if_empty(&chain, genesis_digest)
            .await
            .unwrap();

        // Block 1: Mint Gas + log a certificate record via speculative MerkleizedBatch pipeline.
        let quote = chain.gas_rate.quote_burn_uqtn(20).unwrap();
        let tx1 = sign_passkey_tx(
            alice,
            "alice-0",
            1,
            SystemPrimitivePayload::BurnQtnForGas {
                recipient: alice,
                gas_amount: 20,
                max_burn_uqtn: quote * 2,
            },
            Some(&alice_sk),
            None,
        );
        let track_a = MtcCaTrack::TrackAPublicWebPki;
        let tbs_a = (TbsCertLogEntryParams {
            issuer_ca_id: track_a.ca_id(QTN_DEFAULT_PEN),
            track: track_a,
            not_before_unix: 1_750_000_000,
            not_after_unix: 1_750_600_000,
            common_name: "storage.qtn.network".into(),
            dns_sans: vec!["storage.qtn.network".into()],
            ip_sans: vec![],
            uri_sans: vec![],
            email_sans: vec![],
            spki_alg_tlv: DER_ALG_ID_ML_DSA_65.to_vec(),
            spki_sha256: [0x33; 32],
            subject_key_id: None,
            authority_key_id: None,
            aia_ca_issuers_url: None,
        })
        .encode_entry()
        .unwrap();
        let entry_a = MtcLogEntry::new_tbs_cert(tbs_a);
        let serial_u64 = encode_mtc_serial(1, 0).unwrap();
        let serial = serial_u64.to_be_bytes().to_vec();
        let smt_key = leaf_or_mtc_cert_smt_key(&chain.ica_ski, QTN_DEFAULT_PEN, &serial);
        let ct_rec = CtCertRecord {
            serial_bytes: serial.clone().into(),
            subject_dn: "CN=storage.qtn.network".into(),
            spki_sha256: ByteArray::new([0x33; 32]),
            logged_at_height: 1,
            updated_at_height: 1,
            expires_at_height: 1 + (1_750_600_000 - 1_750_000_000 + 1) / 2,
            status: CertLifecycleStatus::Active,
            expires_at_unix_secs: 0,
        };
        let sys_ops = vec![SystemOp::AppendMtcLogEntry {
            track: track_a,
            expected_log_number: 1,
            expected_index: 0,
            entry_tls: ByteBuf::from(entry_a.encode().unwrap()),
            record_key: ByteArray::new(smt_key),
            height: 1,
            record: ct_rec.clone(),
            owner: alice,
        }];

        let prepared1 = chain
            .prepare_simplex_block(proposer, 1, 2_000, 1, [0x77; 32], sys_ops, vec![tx1])
            .unwrap();
        let (tok1, commitments1) = store
            .prepare_speculative_block(genesis_digest, 1, prepared1.state_delta())
            .await
            .unwrap();
        let (blk1, delta1) = chain
            .finalize_prepared_simplex_block(prepared1, Some(commitments1))
            .unwrap();
        // A real Simplex header digest lets block #1 anchor an `L1LandmarkRecord` below.
        let mut header1 = blk1.to_standalone_simplex_header([0u8; 32], 0, None);
        header1.parent_header_log_root = ByteArray::new(store.header_log().root_hash());
        let digest1 = header1.simplex_digest();
        store
            .register_speculative_block(tok1, digest1, blk1.header_hash())
            .unwrap();

        let summary1 = store
            .commit_block(
                FinalizedBlockArchive {
                    ledger_block: &blk1,
                    simplex_digest: digest1,
                    simplex_block: b"simplex-cbor-1",
                    certificate: b"cert-1",
                    certified_digest: digest1,
                },
                &delta1,
            )
            .await
            .unwrap();

        assert_eq!(<[u8; 32]>::from(summary1.state_root), blk1.state_root);
        assert_eq!(summary1.block_mmb_leaves, 1);
        assert_eq!(summary1.ct_mmb_leaves, 1);
        assert_eq!(<[u8; 32]>::from(summary1.ct_mmb_root), blk1.ct_mmb_root);

        // Verify KeyValueProof for Alice & active CERT, and ExclusionProof for unissued CERT!
        let (root, alice_proof) = store.prove_state_key(&acct_state_key(&alice)).await.unwrap();
        assert!(alice_proof
            .verify(&acct_state_key(&alice), &root)
            .unwrap()
            .is_some());

        let (_, cert_proof) = store.prove_state_key(&cert_state_key(&smt_key)).await.unwrap();
        let cert_bytes = cert_proof
            .verify(&cert_state_key(&smt_key), &root)
            .unwrap()
            .expect("issued certificate must have KeyValueProof");
        let decoded_cert = decode_cert_value(&smt_key, cert_bytes).unwrap();
        assert_eq!(decoded_cert.owner, Some(alice));
        assert_eq!(decoded_cert.record, ct_rec);

        let unissued_key = cert_smt_key(&chain.ica_ski, &[0xFE; 8]);
        let (_, excl_proof) = store
            .prove_state_key(&cert_state_key(&unissued_key))
            .await
            .unwrap();
        assert!(
            excl_proof
                .verify(&cert_state_key(&unissued_key), &root)
                .unwrap()
                .is_none(),
            "unissued certificate serial must produce valid ExclusionProof"
        );

        // Verify unified RFC 9162 L1HeaderTiledLog & Dual-Track MtcTiledLogStore inclusion proofs!
        let b_proof = store.prove_block_inclusion(0).await.unwrap();
        assert!(
            StorageEngine::<deterministic::Context>::verify_mmb_inclusion(
                &b_proof,
                0,
                &digest1,
                &summary1.block_mmb_root,
            )
        );
        let mtc_proof = store.prove_mtc_inclusion_anchored(track_a, 0).await.unwrap();
        let verified_entry = mtc_proof.verify_against_ct_root(&blk1.ct_mmb_root).unwrap();
        assert_eq!(verified_entry, entry_a);
        // Unified ct_mmb_root invariant: standalone chain.cert_registry.root() == Simplex ct_mmb_root!
        assert_eq!(chain.cert_registry.root(), blk1.ct_mmb_root);

        // Single-hop BlockArchive lookups by height & Simplex digest!
        let by_h = store.get_block_record(1).await.unwrap().unwrap();
        let by_d = store
            .get_block_record_by_simplex_digest(&digest1)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(by_h, by_d);

        // Permanent landmarks live in their own journal; records an earlier layout kept in
        // `HeadMeta` move there on the next open.
        let post_root = store.header_log().historical_root(1).unwrap();
        {
            use rta_core::light_client::{
                verify_qmdb_verifiable_state_proof_cbor, SimplexProofAuthCbor,
                SimplexStateProofCbor, SimplexVerifierTrust, TrustedLandmarkAnchor,
            };
            let anchors = BTreeMap::from([(
                1,
                TrustedLandmarkAnchor {
                    chain_id: header1.chain_id.clone(),
                    landmark_id: 1,
                    tree_size: 1,
                    post_header_log_root: post_root.into(),
                },
            )]);
            let trust = SimplexVerifierTrust {
                trusted_landmarks: Some(&anchors),
                ..Default::default()
            };
            let absent = acct_state_key(&AccountId::from_u128(1 << 99));
            let (_, missing) = store.prove_state_key(&absent).await.unwrap();
            let mut tampered = alice_proof.clone();
            let VerifiableStateProof::Inclusion { encoded_value, .. } = &mut tampered else {
                panic!("expected Alice inclusion");
            };
            encoded_value[0] ^= 1;
            let alice_key = acct_state_key(&alice);
            for (key, proof, valid) in [
                (alice_key, &alice_proof, true),
                (absent, &missing, true),
                (alice_key, &tampered, false),
            ] {
                let env = SimplexStateProofCbor {
                    state_key: key.into(),
                    verifiable_proof_cbor: cbor2::to_canonical_vec(proof).unwrap().into(),
                    target_header: header1.clone(),
                    auth: SimplexProofAuthCbor::Landmark {
                        landmark_id: 1,
                        landmark_tree_size: 1,
                        inclusion_proof: b_proof.proof_bytes.clone(),
                    },
                };
                let native = VerifiableStateProof::verify_portable(&env, &key, &trust);
                let portable =
                    env.verify(&key, &trust, verify_qmdb_verifiable_state_proof_cbor);
                assert_eq!(native.is_ok(), valid);
                assert_eq!(portable.is_ok(), valid);
                if valid {
                    let (value, digest, pinned) = portable.unwrap();
                    assert!(pinned);
                    assert_eq!(digest, post_root);
                    assert_eq!(value, native.unwrap());
                    assert_eq!(value.is_some(), key == alice_key);
                }
            }
        }
        let landmark = |landmark_id: u64| L1LandmarkRecord {
            landmark_id,
            epoch: header1.epoch,
            epoch_landmark_idx: (landmark_id - 1) as u32,
            tree_size: 1,
            post_header_log_root: ByteArray::new(post_root),
            header: header1.clone(),
            prev_frontier_peaks: Vec::new(),
            auth: L1LandmarkAuthProof::QuorumCert {
                certified_epoch: header1.epoch,
                certified_view: header1.view,
                certified_parent_view: header1.parent_view,
                certified_digest: ByteArray::new(digest1),
                ancestry_proof: None,
                signatures: Vec::new(),
            },
        };
        store.persist_l1_landmark(landmark(1)).await.unwrap();
        assert!(store
            .head_meta
            .as_ref()
            .unwrap()
            .get(&meta_landmark_record_key(1))
            .is_none());
        let legacy_index = PersistedLandmarkStoreMeta {
            latest_landmark_id: 2,
            hot_pruned_below_height: 0,
        };
        let mut meta = store.head_meta.take().unwrap();
        meta.put(
            meta_landmark_record_key(2),
            cbor2::to_canonical_vec(&landmark(2)).unwrap(),
        );
        meta.put(
            meta_landmark_index_key(),
            cbor2::to_canonical_vec(&legacy_index).unwrap(),
        );
        store.head_meta = Some(meta.sync().await.unwrap());

        // Cold restart & stream_range state reconstruction (zero ChainLedgerSnapshot on disk!).
        drop(store);
        let reopened =
            StorageEngine::open_simulation(context.child("store_run2"), "val-0")
                .await
                .unwrap();
        assert_eq!(reopened.state_root(), summary1.state_root);
        assert_eq!(reopened.block_mmb_root().unwrap(), summary1.block_mmb_root);
        assert_eq!(reopened.ct_mmb_root().unwrap(), summary1.ct_mmb_root);

        let mut restored_chain = make_small_chain(42);
        let anchor = reopened
            .restore_chain_state(&mut restored_chain)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(anchor.height, 1);
        assert_eq!(restored_chain.height, chain.height);
        assert_eq!(restored_chain.accounts[&alice], chain.accounts[&alice]);
        assert_eq!(restored_chain.v8_state_root(), chain.v8_state_root());
        assert_eq!(restored_chain.cert_registry.root(), chain.cert_registry.root());

        assert_eq!(reopened.landmarks_list().await, vec![landmark(1), landmark(2)]);
        let meta = reopened.head_meta.as_ref().unwrap();
        assert!(meta.get(&meta_landmark_record_key(2)).is_none());
        let index: PersistedLandmarkStoreMeta =
            cbor2::from_slice(meta.get(&meta_landmark_index_key()).unwrap()).unwrap();
        assert_eq!(index.latest_landmark_id, 0);
        drop(reopened);
        let third = StorageEngine::open_simulation(context.child("store_run3"), "val-0")
            .await
            .unwrap();
        assert_eq!(third.landmarks_list().await, vec![landmark(1), landmark(2)]);
        assert_eq!(third.landmark_journal_len(), 2);

        // Only the index is in memory, so it has to follow the records that compaction moves.
        let mut third = third;
        // Fills the first section of the journal (128 records), so that it can be deleted.
        for _ in 0..130 {
            third.persist_l1_landmark(landmark(2)).await.unwrap();
        }
        assert_eq!(third.landmark_journal_len(), 132);
        assert!(third.compact_landmark_journal_if_needed().await.unwrap());
        assert_eq!(third.landmark_journal_len(), 5);
        assert_eq!(third.landmarks_list().await, vec![landmark(1), landmark(2)]);
        assert_eq!(third.covering_landmark(1, 0), Some(1));
        assert_eq!(third.covering_landmark(2, 0), None);
        assert_eq!(third.read_landmark(3).await, Ok(None));
        let page = |after: &str| format!("landmarks{after}");
        for (path, expected) in [
            (page(""), vec![landmark(1), landmark(2)]),
            (page("?after=1"), vec![landmark(2)]),
        ] {
            let (_, _, body) = third.serve_l1_header_tlog(&path, true).await.unwrap();
            assert_eq!(
                cbor2::from_slice::<Vec<L1LandmarkRecord>>(&body).unwrap(),
                expected
            );
        }
        drop(third);
        let fourth = StorageEngine::open_simulation(context.child("store_run4"), "val-0")
            .await
            .unwrap();
        assert_eq!(fourth.landmarks_list().await, vec![landmark(1), landmark(2)]);
    });
}
