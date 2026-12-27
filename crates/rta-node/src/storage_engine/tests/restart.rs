use super::*;

#[test]
fn qvsp_qmdb_commits_mixed_vk_slots_and_cold_restarts() {
    use rta_core::qvsp::{
        BondAccountingMode, CollectionRef, MutationMode, NamespaceOwner, QvspAction,
        CollectionPolicy, GuardNode, QvspRequest, RecordInput, SubjectRef, VerifyGuard,
        FORMAL_SLOT, STAGED_SLOT,
    };
    use rta_core::state_delta::{tkd_budget_state_key, TAG_APP_COLLECTION, TAG_APP_RECORD};
    use rta_core::threshold::TkdPolicy;

    deterministic::Runner::seeded(0x90DB_C001).start(|context| async move {
        let mut chain = make_small_chain(46);
        let mut snap = chain.export_ledger_snapshot();
        snap.schedule_qvsp(1).unwrap();
        snap.schedule_qvsp_q1(1).unwrap();
        snap.schedule_qvsp_q2(1, true).unwrap();
        snap.threshold_accounting.tkd_policy = Some(TkdPolicy::at_height(1).unwrap());
        let budget = tkd_budget_state_key(&snap.threshold_accounting.master.master_key_id);
        chain.restore_ledger_snapshot(snap).unwrap();

        let mut extra_members = Vec::new();
        for seed in [0x61u8, 0x62u8, 0x63u8] {
            let (mpk, _) = ml_dsa_65::KG::keygen_from_seed(&[seed; 32]);
            let mpk_bytes = mpk.into_bytes();
            let mid = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, &mpk_bytes, 0);
            chain
                .apply_system_op(SystemOp::RegisterAccount {
                    account: mid,
                    add_bond_uqtn: 100 * MICRO_QTN,
                    add_liquid_uqtn: 100 * MICRO_QTN,
                    credential: PasskeyCredential {
                        webauthn_rp_id_sha256: None,
                        cred_id: "m".into(),
                        alg: CosePasskeyAlg::MlDsa65PostQuantum,
                        public_key_bytes: mpk_bytes.to_vec().into(),
                    },
                    derivation_nonce: 0,
                    pq_lock: true,
                })
                .unwrap();
            extra_members.push(mid);
        }
        chain.pending_system_ops.clear();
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
        chain.committee_epochs.insert(
            rta_core::committee::ThresholdKeySlot::Tkd,
            rta_core::committee::CommitteeEpochState {
                key_slot: rta_core::committee::ThresholdKeySlot::Tkd,
                epoch: 1,
                threshold: 3,
                public_key_bytes: cbor2::to_canonical_vec(&chain.tkd_mpk).unwrap().into(),
                members: BTreeMap::from([
                    (1, owner),
                    (2, extra_members[0]),
                    (3, extra_members[1]),
                    (4, extra_members[2]),
                ]),
                share_commitments: (1..=4).map(|i| (i, [i as u8; 32].into())).collect(),
                transport_keys: Default::default(),
                pending_reshare: None,
                pairwise_seed_commitments: Default::default(),
                pair_versions: Default::default(),
                active_signing_disputes: Default::default(),
            },
        );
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
        let read = VerifyGuard::new(vec![
            GuardNode::DepRecordActive {
                dep_idx: 0,
                expected_ns_owner: None,
                expected_collection_slug: "a".into(),
                expected_instance_id: 1,
                expected_policy_seq: 1,
                pinned_record_key: Some(b"team:key".to_vec().into()),
                expected_schema_id: Some([1; 32].into()),
            },
            GuardNode::TkdSubIdPrefixKey {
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
        ]);
        let mut docs = reference("docs", 3);
        docs.expected_policy_seq = 2;
        let (tpk, _) = rta_core::pq_tkd::generate_transport_keypair(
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
                    tkd_read_guard: Some(read),
                },
            }),
            sign(8, SystemPrimitivePayload::DeriveTkdIdentityKey {
                app_read_deps: vec![dep.into()],
                scope: docs.clone().into(),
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
        // S-04: `VerifiedHead::check_bundle` must accept `threshold_proofs` and reject any truncated Q2 `app_derivation` bundle!
        let (_, mut full_bundle) = reopened
            .threshold_proofs(
                rta_core::committee::ThresholdKeySlot::Tkd,
                call.call_id(),
                None,
            )
            .await
            .unwrap();
        head.check_bundle(
            rta_core::committee::ThresholdKeySlot::Tkd,
            call.call_id(),
            &full_bundle,
        )
        .unwrap();
        for required_q2_key in [
            docs.key().unwrap(),
            dep,
            reference("a", 1).key().unwrap(),
            uri_key,
        ] {
            let saved = full_bundle.remove(&required_q2_key).unwrap();
            assert!(
                head.check_bundle(
                    rta_core::committee::ThresholdKeySlot::Tkd,
                    call.call_id(),
                    &full_bundle,
                )
                .is_err(),
                "check_bundle must reject bundle missing Q2 key"
            );
            full_bundle.insert(required_q2_key, saved);
        }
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
                SimplexProofAuthCbor, SimplexStateProofCbor, SimplexVerifierTrust,
                TrustedLandmarkAnchor,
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
                    proof: proof.to_qmdb_proof(),
                    target_header: header1.clone(),
                    auth: SimplexProofAuthCbor::Landmark {
                        landmark_id: 1,
                        landmark_tree_size: 1,
                        inclusion_proof: b_proof.proof_bytes.clone(),
                    },
                };
                let native = VerifiableStateProof::verify_portable(&env, &key, &trust);
                let portable = env.verify(&key, &trust, |k, r, p| p.verify(k, r));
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
        // Exact live pruning (`commonware-storage` >= 2026.12.0) hides pruned dead frames immediately.
        assert_eq!(third.landmark_journal_len(), 2);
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
            let page: rta_core::wire_codec::L1LandmarksPage = cbor2::from_slice(&body).unwrap();
            assert_eq!(page.count, expected.len());
            assert_eq!(page.landmarks, expected);
        }
        drop(third);
        let fourth = StorageEngine::open_simulation(context.child("store_run4"), "val-0")
            .await
            .unwrap();
        assert_eq!(fourth.landmarks_list().await, vec![landmark(1), landmark(2)]);
    });
}

#[test]
fn qvsp_phase5_paged_qmdb_cache_fast_restart_and_bounded_memory_parity() {
    use fips204::{ml_dsa_65, traits::KeyGen};
    use rta_core::chain_kernel::{
        derive_account_id, sign_passkey_tx_for_chain, CosePasskeyAlg, PasskeyCredential,
        SystemPrimitivePayload,
    };
    use rta_core::qvsp::{
        AppBlueprint, BondAccountingMode, CollectionDraft, CollectionPolicy, CollectionRef,
        MAX_APP_RECORD_WIRE_BYTES, MutationMode, NamespaceOwner, QvspAction, QvspRequest,
        RecordInput, ScalarAttr, VerifyGuard,
    };

    let runner = deterministic::Runner::seeded(20261225);
    runner.start(|context| async move {
        let mut ref_chain = make_small_chain(77);
        let proposer = AccountId::GATEWAY_PROPOSER;
        let (owner_pk, owner_sk) = ml_dsa_65::KG::keygen_from_seed(&[0x44; 32]);
        let owner_cred = PasskeyCredential {
            cred_id: "k".into(),
            alg: CosePasskeyAlg::MlDsa65PostQuantum,
            public_key_bytes: owner_pk.into_bytes().to_vec().into(),
            webauthn_rp_id_sha256: None,
        };
        let owner = derive_account_id(
            CosePasskeyAlg::MlDsa65PostQuantum,
            &owner_cred.public_key_bytes,
            0,
        );
        ref_chain.genesis_unix_ms = 1_750_000_000_000;
        ref_chain.last_block_timestamp_ms = ref_chain.genesis_unix_ms;
        ref_chain
            .apply_system_op(SystemOp::RegisterAccount {
                account: owner,
                credential: owner_cred,
                derivation_nonce: 0,
                pq_lock: true,
                add_bond_uqtn: 100 * MICRO_QTN,
                add_liquid_uqtn: 1_000_000 * MICRO_QTN,
            })
            .unwrap();
        ref_chain.pending_system_ops.clear();
        let mut snap = ref_chain.export_ledger_snapshot();
        snap.set_target_gas_per_window(100_000).unwrap();
        snap.schedule_qvsp(1).unwrap();
        snap.schedule_qvsp_q1(1).unwrap();
        ref_chain.restore_ledger_snapshot(snap).unwrap();

        let mut store = StorageEngine::open_simulation(context.child("paged_run1"), "val-p5")
            .await
            .unwrap();
        let gen_digest = [0x10; 32];
        store
            .seed_genesis_if_empty(&ref_chain, gen_digest)
            .await
            .unwrap();

        let mut parent_digest = gen_digest;
        let prep_step = |chain: &mut Chain, txs: Vec<_>| {
            let h = chain.height + 1;
            let ts = chain.last_block_timestamp_ms + 2_000;
            let prep = chain
                .prepare_simplex_block(proposer, h, ts, h, [h as u8; 32], vec![], txs)
                .unwrap();
            (h, prep)
        };

        // Block 1: Mint plentiful Gas and create 2 collections ("hot-col", "cold-col").
        let burn_tx = sign_passkey_tx_for_chain(
            &ref_chain.chain_id,
            owner,
            "k",
            1,
            SystemPrimitivePayload::BurnQtnForGas {
                recipient: owner,
                gas_amount: 15_000,
                max_burn_uqtn: 500_000 * MICRO_QTN,
            },
            Some(&owner_sk),
            None,
        );
        let cid = ref_chain.chain_id.clone();
        let mk_create = |nonce: u64, slug: &str| {
            sign_passkey_tx_for_chain(
                &cid,
                owner,
                "k",
                nonce,
                SystemPrimitivePayload::Qvsp {
                    request: Box::new(QvspRequest {
                        target: CollectionRef {
                            ns_owner: NamespaceOwner::Account {
                                owner_account: owner,
                            },
                            collection_slug: slug.into(),
                            expected_instance_id: 0,
                            expected_policy_seq: 0,
                        },
                        action: QvspAction::ApplyAppBlueprint {
                            blueprint: AppBlueprint {
                                collections: vec![CollectionDraft {
                                    slug: slug.into(),
                                    mutation_mode: MutationMode::MonotonicSeq,
                                    bond_mode: BondAccountingMode::CollectionVault,
                                    initial_vault_gas: 3_000,
                                    max_record_bytes: MAX_APP_RECORD_WIRE_BYTES as u16,
                                    policy: CollectionPolicy {
                                        write: VerifyGuard::owner(owner),
                                        revoke_or_delete: Some(VerifyGuard::owner(owner)),
                                        veto: None,
                                        tkd_read_guard: None,
                                    },
                                }],
                                initial_records: vec![],
                            },
                        },
                        projection: Default::default(),
                        read_collections: vec![],
                        max_debit_gas: 3_500,
                    }),
                },
                Some(&owner_sk),
                None,
            )
        };
        let (h1, prep1) = prep_step(
            &mut ref_chain,
            vec![burn_tx, mk_create(2, "hot-col"), mk_create(3, "cold-col")],
        );
        let (tok1, comm1) = store
            .prepare_speculative_block(parent_digest, h1, prep1.state_delta())
            .await
            .unwrap();
        let (blk1, delta1) = ref_chain
            .finalize_prepared_simplex_block(prep1, Some(comm1))
            .unwrap();
        let sd1 = [0x21; 32];
        store
            .register_speculative_block(tok1, sd1, blk1.header_hash())
            .unwrap();
        store
            .commit_block(
                FinalizedBlockArchive {
                    ledger_block: &blk1,
                    simplex_digest: sd1,
                    simplex_block: b"p5-1",
                    certificate: b"cert",
                    certified_digest: sd1,
                },
                &delta1,
            )
            .await
            .unwrap();
        parent_digest = sd1;

        // Blocks 2..=6: Write 250 ~1 KB records (~250 KiB raw QVSP state >> 16 KiB cache budget!).
        let mut next_nonce = 4u64;
        for batch_idx in 0..5u64 {
            let mut batch_txs = Vec::with_capacity(50);
            for item_idx in 0..50u64 {
                let rec_no = batch_idx * 50 + item_idx;
                let (slug, inst) = if rec_no % 2 == 0 {
                    ("hot-col", 1u64)
                } else {
                    ("cold-col", 2u64)
                };
                let key_bytes = format!("rec-{rec_no:04}").into_bytes();
                let body_bytes = vec![(rec_no & 0xff) as u8; 900];
                batch_txs.push(sign_passkey_tx_for_chain(
                    &ref_chain.chain_id,
                    owner,
                    "k",
                    next_nonce,
                    SystemPrimitivePayload::Qvsp {
                        request: Box::new(QvspRequest {
                            target: CollectionRef {
                                ns_owner: NamespaceOwner::Account {
                                    owner_account: owner,
                                },
                                collection_slug: slug.into(),
                                expected_instance_id: inst,
                                expected_policy_seq: 1,
                            },
                            action: QvspAction::PutAppRecord {
                                value: RecordInput {
                                    record_key: key_bytes.into(),
                                    expected_seq_no: 0,
                                    schema_id: [7u8; 32].into(),
                                    expires_at_unix_ms: 0,
                                    attrs: vec![ScalarAttr::Uint64 { val: rec_no }],
                                    body: body_bytes.into(),
                                },
                            },
                            projection: Default::default(),
                            read_collections: vec![],
                            max_debit_gas: 50,
                        }),
                    },
                    Some(&owner_sk),
                    None,
                ));
                next_nonce += 1;
            }
            let (hb, prepb) = prep_step(&mut ref_chain, batch_txs);
            let (tokb, commb) = store
                .prepare_speculative_block(parent_digest, hb, prepb.state_delta())
                .await
                .unwrap();
            let (blkb, deltab) = ref_chain
                .finalize_prepared_simplex_block(prepb, Some(commb))
                .unwrap();
            let sdb = [(0x30 + batch_idx as u8); 32];
            store
                .register_speculative_block(tokb, sdb, blkb.header_hash())
                .unwrap();
            store
                .commit_block(
                    FinalizedBlockArchive {
                        ledger_block: &blkb,
                        simplex_digest: sdb,
                        simplex_block: b"p5-b",
                        certificate: b"cert",
                        certified_digest: sdb,
                    },
                    &deltab,
                )
                .await
                .unwrap();
            parent_digest = sdb;
        }
        let qmdb_root_h6: [u8; 32] = store.try_state_root().unwrap().into();
        drop(store);

        // Cold restart #1 into paged mode with a tiny 16 KiB cache budget (< 7% of dataset!):
        // builds `PersistedPagedCoreIndex` while keeping resident unpaged maps at 0 rows.
        const TIGHT_BUDGET: usize = 16 * 1024;
        let mut reopened1 = StorageEngine::open_simulation(context.child("paged_run2"), "val-p5")
            .await
            .unwrap();
        let mut paged_chain1 = make_small_chain(77);
        let (anchor1, fast1) = reopened1
            .restore_chain_paged(&mut paged_chain1, TIGHT_BUDGET, true, true)
            .await
            .unwrap();
        let anchor1 = anchor1.unwrap();
        assert_eq!(*anchor1.state_root, qmdb_root_h6);
        assert!(!fast1, "first paged boot builds PersistedPagedCoreIndex");
        assert_eq!(paged_chain1.resident_unpaged_row_counts(), (0, 0));
        assert!(paged_chain1.paged_cache_used_bytes() <= TIGHT_BUDGET);
        drop(reopened1);

        // Cold restart #2: hits `PersistedPagedCoreIndex` fast path (zero full-DB stream_range!).
        let mut reopened2 = StorageEngine::open_simulation(context.child("paged_run3"), "val-p5")
            .await
            .unwrap();
        let mut paged_chain = make_small_chain(77);
        let (anchor2, fast2) = reopened2
            .restore_chain_paged(&mut paged_chain, TIGHT_BUDGET, true, true)
            .await
            .unwrap();
        let anchor2 = anchor2.unwrap();
        assert!(fast2, "second paged boot must use fast PersistedPagedCoreIndex");
        assert_eq!(paged_chain.resident_unpaged_row_counts(), (0, 0));
        assert_eq!(paged_chain.paged_cache_used_bytes(), 0);
        assert_eq!(*anchor2.state_root, qmdb_root_h6);
        assert_eq!(
            paged_chain.export_global_economics_state(),
            ref_chain.export_global_economics_state()
        );

        // Execute Block 7 touching cold evicted records (rec-0000, rec-0001, rec-0199) + deleting
        // rec-0050 via QMDB batch prefetch, and assert bit-for-bit root parity with full-RAM `ref_chain`!
        let upd0 = sign_passkey_tx_for_chain(
            &ref_chain.chain_id,
            owner,
            "k",
            next_nonce,
            SystemPrimitivePayload::Qvsp {
                request: Box::new(QvspRequest {
                    target: CollectionRef {
                        ns_owner: NamespaceOwner::Account {
                            owner_account: owner,
                        },
                        collection_slug: "hot-col".into(),
                        expected_instance_id: 1,
                        expected_policy_seq: 1,
                    },
                    action: QvspAction::PutAppRecord {
                        value: RecordInput {
                            record_key: b"rec-0000".to_vec().into(),
                            expected_seq_no: 1,
                            schema_id: [7u8; 32].into(),
                            expires_at_unix_ms: 0,
                            attrs: vec![ScalarAttr::Uint64 { val: 999 }],
                            body: vec![0xAB; 920].into(),
                        },
                    },
                    projection: Default::default(),
                    read_collections: vec![],
                    max_debit_gas: 50,
                }),
            },
            Some(&owner_sk),
            None,
        );
        let del50 = sign_passkey_tx_for_chain(
            &ref_chain.chain_id,
            owner,
            "k",
            next_nonce + 1,
            SystemPrimitivePayload::Qvsp {
                request: Box::new(QvspRequest {
                    target: CollectionRef {
                        ns_owner: NamespaceOwner::Account {
                            owner_account: owner,
                        },
                        collection_slug: "hot-col".into(),
                        expected_instance_id: 1,
                        expected_policy_seq: 1,
                    },
                    action: QvspAction::DeleteOrSweepAppRecord {
                        record_key: b"rec-0050".to_vec().into(),
                        expected_seq_no: 1,
                    },
                    projection: Default::default(),
                    read_collections: vec![],
                    max_debit_gas: 0,
                }),
            },
            Some(&owner_sk),
            None,
        );
        let block7_txs = vec![upd0, del50];
        let h7 = paged_chain.height + 1;
        let ts7 = paged_chain.last_block_timestamp_ms + 2_000;

        // Prefetch ONLY the static Round-1 keys from QMDB (`reopened2.get_raw_states_batch`)!
        let r1 = rta_core::chain_kernel::paged_cache::collect_block_prefetch_round1(
            proposer,
            ts7,
            paged_chain.staking_rewards.g0.as_deref(),
            Some(&paged_chain.paged_cache_ref().unwrap().checkpoint_keys),
            None,
            &block7_txs,
            &[],
        );
        let fetch_keys: Vec<[u8; 32]> = r1.app_keys.iter().copied().collect();
        assert!(
            fetch_keys.len() <= 8,
            "must only prefetch touched block keys, got {}",
            fetch_keys.len()
        );
        let raw_fetched = reopened2.get_raw_states_batch(&fetch_keys).await.unwrap();
        let mut prefetched_apps = BTreeMap::new();
        for (k, raw_opt) in raw_fetched {
            let decoded = raw_opt.map(|raw| match decode_state_db_entry(&k, &raw).unwrap() {
                DecodedStateEntry::App(v) => v,
                _ => panic!("expected App entry"),
            });
            prefetched_apps.insert(k, decoded);
        }
        let pf_ctx = rta_core::chain_kernel::paged_cache::BlockPrefetchContext {
            apps: rta_core::mtc_plants::PrefetchedBacking::new(
                prefetched_apps,
                paged_chain.paged_cache_ref().unwrap().total_app_rows,
                true,
                true,
            ),
            stake: rta_core::mtc_plants::PrefetchedBacking::new(BTreeMap::new(), 0, true, true),
            expired_checkpoints: Vec::new(),
        };

        // After a failed prefetch the block must not run on the empty resident tables.
        let unprefetched = paged_chain.prepare_simplex_block_filtered_with_randao(
            proposer,
            h7,
            ts7,
            h7,
            [0x77; 32],
            None,
            vec![],
            vec![],
            vec![],
            block7_txs.clone(),
            false,
        );
        assert_eq!(unprefetched.err().unwrap(), "PAGED_PREFETCH_MISSING");

        // An incomplete prefetch (`strict_audit = true, panic_on_miss = false`) MUST return a
        // clean `PAGED_PREFETCH_KEY_MISS` error instead of silently returning `None` or panicking!
        let incomplete_pf = rta_core::chain_kernel::paged_cache::BlockPrefetchContext {
            apps: rta_core::mtc_plants::PrefetchedBacking::new(BTreeMap::new(), 0, true, false),
            stake: rta_core::mtc_plants::PrefetchedBacking::new(BTreeMap::new(), 0, true, false),
            expired_checkpoints: Vec::new(),
        };
        let miss_err = paged_chain
            .prepare_simplex_block_filtered_with_randao_hints_and_prefetch(
                proposer,
                h7,
                ts7,
                h7,
                [0x77; 32],
                None,
                vec![],
                vec![],
                vec![],
                block7_txs.clone(),
                None,
                Some(&incomplete_pf),
                false,
            )
            .err()
            .expect("incomplete prefetch must error");
        assert!(
            miss_err.starts_with("PAGED_PREFETCH_KEY_MISS"),
            "unexpected miss error: {miss_err}"
        );

        let paged_out = paged_chain
            .prepare_simplex_block_filtered_with_randao_hints_and_prefetch(
                proposer,
                h7,
                ts7,
                h7,
                [0x77; 32],
                None,
                vec![],
                vec![],
                vec![],
                block7_txs.clone(),
                None,
                Some(&pf_ctx),
                false,
            )
            .unwrap();
        assert!(pf_ctx.missed_app_keys().is_empty());
        assert_eq!(paged_out.accepted_txs.len(), 2);

        let ref_out = ref_chain
            .prepare_simplex_block_filtered_with_randao(
                proposer,
                h7,
                ts7,
                h7,
                [0x77; 32],
                None,
                vec![],
                vec![],
                vec![],
                block7_txs,
                false,
            )
            .unwrap();
        assert_eq!(
            paged_out.prepared.state_delta().to_kv_writes().unwrap(),
            ref_out.prepared.state_delta().to_kv_writes().unwrap()
        );

        let (tok7, comm7) = reopened2
            .prepare_speculative_block(parent_digest, h7, paged_out.prepared.state_delta())
            .await
            .unwrap();
        let (blk7, delta7) = paged_out
            .prepared
            .seal_standalone(&paged_chain.chain_id, Some(comm7))
            .unwrap();
        let sd7 = [0x78; 32];
        reopened2
            .register_speculative_block(tok7, sd7, blk7.header_hash())
            .unwrap();
        reopened2
            .commit_block(
                FinalizedBlockArchive {
                    ledger_block: &blk7,
                    simplex_digest: sd7,
                    simplex_block: b"p5-7",
                    certificate: b"cert",
                    certified_digest: sd7,
                },
                &delta7,
            )
            .await
            .unwrap();
        paged_chain
            .commit_finalized_state_delta(&delta7, blk7.header_hash(), blk7.to_summary("h7"))
            .unwrap();
        ref_chain
            .commit_finalized_state_delta(&delta7, blk7.header_hash(), blk7.to_summary("h7"))
            .unwrap();

        assert_eq!(paged_chain.resident_unpaged_row_counts(), (0, 0));
        assert!(paged_chain.paged_cache_used_bytes() <= TIGHT_BUDGET);
        assert_eq!(
            paged_chain.export_global_economics_state(),
            ref_chain.export_global_economics_state()
        );
        assert_eq!(
            <[u8; 32]>::from(reopened2.try_state_root().unwrap()),
            blk7.state_root
        );
        reopened2.flush_head().await.unwrap();
        drop(reopened2);

        // Cold restart #2b into paged mode after incremental `PagedIndexJournalFrame::Delta` (Block 7):
        // proves per-block delta journal replays on top of H=6 snapshot without rewriting the snapshot!
        let mut reopened_delta =
            StorageEngine::open_simulation(context.child("paged_run3_delta"), "val-p5")
                .await
                .unwrap();
        let mut paged_chain_h7 = make_small_chain(77);
        let (anchor_delta, fast_delta) = reopened_delta
            .restore_chain_paged(&mut paged_chain_h7, TIGHT_BUDGET, true, false)
            .await
            .unwrap();
        assert!(
            fast_delta,
            "incremental PagedIndexJournalFrame::Delta must replay on fast boot"
        );
        assert_eq!(*anchor_delta.unwrap().state_root, blk7.state_root);
        assert_eq!(
            paged_chain_h7.export_global_economics_state(),
            ref_chain.export_global_economics_state()
        );
        drop(reopened_delta);

        // Cold restart #3 into full-RAM mode: proves the QMDB state committed by the 16 KiB
        // paged node reconstructs bit-for-bit identical `v8_state_root()` as full-RAM `ref_chain`!
        let reopened3 = StorageEngine::open_simulation(context.child("paged_run4"), "val-p5")
            .await
            .unwrap();
        let mut full_restored = make_small_chain(77);
        let anchor3 = reopened3
            .restore_chain_state(&mut full_restored)
            .await
            .unwrap();
        assert_eq!(*anchor3.unwrap().state_root, blk7.state_root);
        assert_eq!(full_restored.v8_state_root(), ref_chain.v8_state_root());
    });
}

#[test]
fn qvsp_paged_unfinalized_ancestor_write_survives_cache_eviction() {
    use crate::consensus_node::{
        spawn_qmdb_committer, ConsensusState, GenesisTemplate, SimplexAutomaton,
    };
    use crate::mldsa_scheme::{
        default_simplex_namespace, MlDsa65PrivateKey, MlDsa65SimplexScheme,
    };
    use commonware_cryptography::{sha256::Digest as Sha256Digest, Signer as _};
    use commonware_p2p::simulated::{Config as SimNetCfg, Network as SimNet};
    use commonware_runtime::Quota;
    use commonware_utils::{ordered::Set, TryCollect, NZU32};
    use rta_core::qvsp::{
        AppBlueprint, BondAccountingMode, CollectionDraft, CollectionPolicy, CollectionRef,
        MAX_APP_RECORD_WIRE_BYTES, MutationMode, NamespaceOwner, QvspAction, QvspRequest,
        RecordInput, ScalarAttr, VerifyGuard,
    };

    deterministic::Runner::seeded(20261226).start(|context| async move {
        let sk0 = MlDsa65PrivateKey::from_seed_bytes([0x51; 32]);
        let (_, fips_sk0) = ml_dsa_65::KG::keygen_from_seed(&[0x51; 32]);
        let pk0 = sk0.public_key();
        let val_acct = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, pk0.as_array(), 0);
        let participants: Set<_> = vec![pk0.clone()].into_iter().try_collect().unwrap();
        let mut val_map = BTreeMap::new();
        val_map.insert(pk0.clone(), val_acct);

        let mut template =
            GenesisTemplate::deterministic("qtn-paged-anc", 0x77, 1_750_000_000_000, val_map);
        template
            .genesis_snapshot
            .set_target_gas_per_window(100_000)
            .unwrap();
        template.genesis_snapshot.schedule_qvsp(1).unwrap();
        template.genesis_snapshot.schedule_qvsp_q1(1).unwrap();
        let mut gchain = template
            .instantiate_chain(&template.genesis_snapshot)
            .unwrap();
        gchain
            .apply_system_op(SystemOp::RegisterAccount {
                account: val_acct,
                credential: PasskeyCredential {
                    cred_id: "v0".into(),
                    alg: CosePasskeyAlg::MlDsa65PostQuantum,
                    public_key_bytes: pk0.as_array().to_vec().into(),
                    webauthn_rp_id_sha256: None,
                },
                derivation_nonce: 0,
                pq_lock: true,
                add_bond_uqtn: 1_000 * MICRO_QTN,
                add_liquid_uqtn: 1_000_000 * MICRO_QTN,
            })
            .unwrap();
        template.set_genesis_state_from_chain(&mut gchain);
        let gen_digest = template.genesis_digest();
        let gen_bytes = crate::consensus_node::digest_bytes(&gen_digest);

        let mut store = StorageEngine::open_simulation(context.child("anc_store"), "anc")
            .await
            .unwrap();
        store.seed_genesis_if_empty(&gchain, gen_bytes).await.unwrap();
        let mut paged_chain = template
            .instantiate_chain(&template.genesis_snapshot)
            .unwrap();
        // Ultra-tiny 1,536 B cache budget: fits at most ONE ~1 KB record at a time!
        let (anchor0, _) = store
            .restore_chain_paged(&mut paged_chain, 1_536, true, false)
            .await
            .unwrap();
        let anchor0 = anchor0.unwrap();

        let scheme =
            MlDsa65SimplexScheme::signer(default_simplex_namespace(), participants, sk0.clone())
                .unwrap();
        let state = Arc::new(std::sync::Mutex::new(ConsensusState::new(
            template.clone(),
            scheme,
        )));
        state
            .lock()
            .unwrap()
            .restore_checkpoint_chain(Sha256Digest::from(*anchor0.simplex_digest), paged_chain);

        let (archive_tx, archive_rx) = futures::channel::mpsc::unbounded();
        let _committer = spawn_qmdb_committer(
            context.child("anc_committer"),
            store,
            Arc::clone(&state),
            archive_rx,
        );
        let (net, oracle) = SimNet::new(
            context.child("anc_net"),
            SimNetCfg {
                max_size: 4 * 1024 * 1024,
                max_peers_per_set: commonware_utils::NZUsize!(4),
                disconnect_on_block: false,
                tracked_peer_sets: commonware_utils::NZUsize!(4),
            },
        );
        let _net_h = net.start();
        let (bf_tx, _bf_rx) = oracle
            .control(pk0.clone())
            .register(0, Quota::per_second(NZU32!(100)))
            .await
            .unwrap();
        let automaton = SimplexAutomaton::new(Arc::clone(&state), bf_tx, Some(archive_tx));

        let sign_v = |nonce: u64, payload: SystemPrimitivePayload| {
            rta_core::chain_kernel::sign_passkey_tx_for_chain(
                "qtn-paged-anc",
                val_acct,
                "v0",
                nonce,
                payload,
                Some(&fips_sk0),
                None,
            )
        };
        let put_rec = |nonce: u64, key: &[u8], expected_seq: u64, val: u64| {
            sign_v(
                nonce,
                SystemPrimitivePayload::Qvsp {
                    request: Box::new(QvspRequest {
                        target: CollectionRef {
                            ns_owner: NamespaceOwner::Account {
                                owner_account: val_acct,
                            },
                            collection_slug: "hot".into(),
                            expected_instance_id: 1,
                            expected_policy_seq: 1,
                        },
                        action: QvspAction::PutAppRecord {
                            value: RecordInput {
                                record_key: key.to_vec().into(),
                                expected_seq_no: expected_seq,
                                schema_id: [9u8; 32].into(),
                                expires_at_unix_ms: 0,
                                attrs: vec![ScalarAttr::Uint64 { val }],
                                body: vec![val as u8; 900].into(),
                            },
                        },
                        projection: Default::default(),
                        read_collections: vec![],
                        max_debit_gas: 50,
                    }),
                },
            )
        };

        // Block 1 (UNFINALIZED!): Mint Gas, create "hot", write `rec-target` (`seq=1`), AND write
        // 4 more ~900 B records so `rec-target` is EVICTED from the 1.5 KiB `BoundedRowCache` while
        // QMDB `StateDb` is STILL at genesis height 0 (where `rec-target` does NOT exist!).
        let b1_txs = vec![
            sign_v(
                1,
                SystemPrimitivePayload::BurnQtnForGas {
                    recipient: val_acct,
                    gas_amount: 10_000,
                    max_burn_uqtn: 200_000 * MICRO_QTN,
                },
            ),
            sign_v(
                2,
                SystemPrimitivePayload::Qvsp {
                    request: Box::new(QvspRequest {
                        target: CollectionRef {
                            ns_owner: NamespaceOwner::Account {
                                owner_account: val_acct,
                            },
                            collection_slug: "hot".into(),
                            expected_instance_id: 0,
                            expected_policy_seq: 0,
                        },
                        action: QvspAction::ApplyAppBlueprint {
                            blueprint: AppBlueprint {
                                collections: vec![CollectionDraft {
                                    slug: "hot".into(),
                                    mutation_mode: MutationMode::MonotonicSeq,
                                    bond_mode: BondAccountingMode::CollectionVault,
                                    initial_vault_gas: 2_000,
                                    max_record_bytes: MAX_APP_RECORD_WIRE_BYTES as u16,
                                    policy: CollectionPolicy {
                                        write: VerifyGuard::owner(val_acct),
                                        revoke_or_delete: Some(VerifyGuard::owner(val_acct)),
                                        veto: None,
                                        tkd_read_guard: None,
                                    },
                                }],
                                initial_records: vec![],
                            },
                        },
                        projection: Default::default(),
                        read_collections: vec![],
                        max_debit_gas: 2_500,
                    }),
                },
            ),
            put_rec(3, b"rec-target", 0, 11),
            put_rec(4, b"rec-evict-1", 0, 21),
            put_rec(5, b"rec-evict-2", 0, 22),
            put_rec(6, b"rec-evict-3", 0, 23),
            put_rec(7, b"rec-evict-4", 0, 24),
        ];

        // Propose & verify Block 1 directly in PAGED MODE on `state` + `automaton` WITHOUT finalizing!
        use commonware_consensus::{
            simplex::types::Context as SimplexContext,
            types::{Epoch, Round, View},
        };
        {
            let mut st = state.lock().unwrap();
            for tx in &b1_txs {
                st.submit_tx(tx.clone());
            }
        }
        let ts1 = gchain.last_block_timestamp_ms + 2_000;
        let ctx1 = SimplexContext {
            round: Round::new(Epoch::new(0), View::new(1)),
            leader: pk0.clone(),
            parent: (View::new(0), gen_digest),
        };
        let pf1 = automaton
            .build_paged_block_prefetch(gen_digest, val_acct, ts1, &b1_txs, &[])
            .await
            .unwrap();
        let pending1 = state
            .lock()
            .unwrap()
            .prepare_proposal_with_timestamp_and_prefetch(&ctx1, Some(ts1), true, Some(&pf1))
            .unwrap();
        assert_eq!(pending1.accepted_txs.len(), b1_txs.len());
        let (_, comm1) = automaton
            .speculative_prepare_on_store(gen_bytes, 1, pending1.prepared.state_delta().clone())
            .await
            .unwrap()
            .unwrap();
        let (d1, _sblk1, _) = state
            .lock()
            .unwrap()
            .finish_proposal(&ctx1, pending1, Some(comm1))
            .unwrap();

        // Notice: Block 1 (`d1`) is VERIFIED in `verified_blocks`, NOT finalized in QMDB `StateDb`!
        // Now prefetch AND propose Block 2 on top of unfinalized parent `d1`, updating `rec-target` at
        // `expected_seq_no = 1` (which would FAIL if `build_paged_block_prefetch` read `None` from QMDB!).
        let b2_txs = vec![put_rec(8, b"rec-target", 1, 99)];
        {
            let mut st = state.lock().unwrap();
            for tx in &b2_txs {
                st.submit_tx(tx.clone());
            }
        }
        let ts2 = ts1 + 2_000;
        let pf2 = automaton
            .build_paged_block_prefetch(d1, val_acct, ts2, &b2_txs, &[])
            .await
            .unwrap();
        let target_key = rta_core::qvsp::app_record_state_key(
            &NamespaceOwner::Account {
                owner_account: val_acct,
            },
            "hot",
            rta_core::qvsp::FORMAL_SLOT,
            b"rec-target",
        )
        .unwrap();
        let resolved = pf2.apps.get(&target_key).expect("unfinalized rec-target must resolve");
        match resolved {
            rta_core::qvsp::AppValue::Record(r) => {
                assert_eq!(r.record.seq_no, 1);
                assert_eq!(r.record.attrs, vec![ScalarAttr::Uint64 { val: 11 }]);
            }
            other => panic!("expected Record, got {other:?}"),
        }
        let ctx2 = SimplexContext {
            round: Round::new(Epoch::new(0), View::new(2)),
            leader: pk0.clone(),
            parent: (View::new(1), d1),
        };
        let pending2 = state
            .lock()
            .unwrap()
            .prepare_proposal_with_timestamp_and_prefetch(&ctx2, Some(ts2), true, Some(&pf2))
            .unwrap();
        assert_eq!(pending2.accepted_txs.len(), 1);
    });
}
