use super::*;

#[test]
fn global_state_stays_constant_size_and_dual_track_mtc_appends_plus_revocation() {
    let runner = deterministic::Runner::seeded(0x90DB_0003);
    runner.start(|context| async move {
        let mut chain = make_small_chain(77);
        let (alice_pk, _) = ml_dsa_65::KG::keygen_from_seed(&[0xB1; 32]);
        let alice_pk_bytes = alice_pk.into_bytes().to_vec();
        let alice = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, &alice_pk_bytes, 0);
        let proposer = AccountId::GATEWAY_PROPOSER;
        chain
            .apply_system_op(SystemOp::RegisterAccount {
                account: alice,
                add_bond_uqtn: 1_000 * MICRO_QTN,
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

        let genesis_digest = [0x22u8; 32];
        let mut store =
            StorageEngine::open_simulation(context.child("store_ct1"), "val-ct")
                .await
                .unwrap();
        store
            .seed_genesis_if_empty(&chain, genesis_digest)
            .await
            .unwrap();

        // Block 1: Append Track A + Track B MTC entries AND revoke Track A entry in the same block!
        let track_a = MtcCaTrack::TrackAPublicWebPki;
        let track_b = MtcCaTrack::TrackBSovereignAgent;
        let entry_a = MtcLogEntry::new_tbs_cert(
            (TbsCertLogEntryParams {
                issuer_ca_id: track_a.ca_id(QTN_DEFAULT_PEN),
                track: track_a,
                not_before_unix: 1_750_000_000,
                not_after_unix: 1_750_600_000,
                common_name: "same-block.qtn.network".into(),
                dns_sans: vec!["same-block.qtn.network".into()],
                ip_sans: vec![],
                uri_sans: vec![],
                email_sans: vec![],
                spki_alg_tlv: DER_ALG_ID_ML_DSA_65.to_vec(),
                spki_sha256: [0x44; 32],
                subject_key_id: None,
                authority_key_id: None,
                aia_ca_issuers_url: None,
            })
            .encode_entry()
            .unwrap(),
        );
        let entry_b = MtcLogEntry::new_tbs_cert(
            (TbsCertLogEntryParams {
                issuer_ca_id: track_b.ca_id(QTN_DEFAULT_PEN),
                track: track_b,
                not_before_unix: 1_750_000_000,
                not_after_unix: 1_750_600_000,
                common_name: "agent-b.qtn.network".into(),
                dns_sans: vec![],
                ip_sans: vec![],
                uri_sans: vec![format!("rta://{alice}/agent-1")],
                email_sans: vec![],
                spki_alg_tlv: DER_ALG_ID_ML_DSA_65.to_vec(),
                spki_sha256: [0x45; 32],
                subject_key_id: None,
                authority_key_id: None,
                aia_ca_issuers_url: None,
            })
            .encode_entry()
            .unwrap(),
        );
        let serial_a = encode_mtc_serial(1, 0).unwrap().to_be_bytes().to_vec();
        let smt_key = leaf_or_mtc_cert_smt_key(&chain.ica_ski, QTN_DEFAULT_PEN, &serial_a);
        let exp_h = 1 + (1_750_600_000 - 1_750_000_000 + 1) / 2;
        let issued = CtCertRecord {
            serial_bytes: serial_a.clone().into(),
            subject_dn: "CN=same-block.qtn.network".into(),
            spki_sha256: ByteArray::new([0x44; 32]),
            logged_at_height: 1,
            updated_at_height: 1,
            expires_at_height: exp_h,
            status: CertLifecycleStatus::Active,
            expires_at_unix_secs: 0,
        };
        let serial_b =
            encode_mtc_serial(rta_core::mtc_plants::TRACK_B_INITIAL_LOG_NUMBER, 0)
                .unwrap()
                .to_be_bytes()
                .to_vec();
        let issued_b = CtCertRecord {
            serial_bytes: serial_b.clone().into(),
            subject_dn: "CN=agent-b.qtn.network".into(),
            spki_sha256: ByteArray::new([0x45; 32]),
            logged_at_height: 1,
            updated_at_height: 1,
            expires_at_height: exp_h,
            status: CertLifecycleStatus::Active,
            expires_at_unix_secs: 0,
        };
        let smt_key_b = leaf_or_mtc_cert_smt_key(&chain.ica_ski, QTN_DEFAULT_PEN, &serial_b);
        let revoked = CtCertRecord {
            status: CertLifecycleStatus::Revoked { reason_code: 1 },
            ..issued.clone()
        };
        let sys_ops = vec![
            SystemOp::AppendMtcLogEntry {
                track: track_a,
                expected_log_number: 1,
                expected_index: 0,
                entry_tls: ByteBuf::from(entry_a.encode().unwrap()),
                record_key: ByteArray::new(smt_key),
                height: 1,
                record: issued.clone(),
                owner: alice,
            },
            SystemOp::AppendMtcLogEntry {
                track: track_b,
                expected_log_number: rta_core::mtc_plants::TRACK_B_INITIAL_LOG_NUMBER,
                expected_index: 0,
                entry_tls: ByteBuf::from(entry_b.encode().unwrap()),
                record_key: ByteArray::new(smt_key_b),
                height: 1,
                record: issued_b,
                owner: alice,
            },
            SystemOp::RevokeCertRecord {
                record_key: ByteArray::new(smt_key),
                reason_code: 1,
                revocation_utc: "700101000002Z".into(),
                height: 1,
            },
        ];
        // A late rotation would make the delta apply the first leaf to the wrong generation.
        let mut out_of_order = sys_ops.clone();
        out_of_order.push(SystemOp::RotateMtcLog {
            track: track_a,
            expected_new_log_number: 2,
            height: 1,
        });
        let err = chain
            .prepare_simplex_block(proposer, 1, 2_000, 1, [0x99; 32], out_of_order, vec![])
            .err()
            .expect("late rotation must fail during preparation");
        assert_eq!(err, "MTC_ROTATE_MUST_PRECEDE_TRACK_APPENDS");
        assert_eq!(
            chain
                .cert_registry
                .mtc_logs
                .current_log(track_a)
                .tree_size(),
            0
        );
        let prep = chain
            .prepare_simplex_block(proposer, 1, 2_000, 1, [0x99; 32], sys_ops, vec![])
            .unwrap();
        assert_eq!(prep.state_delta().appended_mtc_entries.len(), 2);

        let (tok1, c1) = store
            .prepare_speculative_block(genesis_digest, 1, prep.state_delta())
            .await
            .unwrap();
        let (blk1, delta1) = chain
            .finalize_prepared_simplex_block(prep, Some(c1))
            .unwrap();
        let d1 = [0xC1; 32];
        store
            .register_speculative_block(tok1, d1, blk1.header_hash())
            .unwrap();
        let sum1 = store
            .commit_block(
                FinalizedBlockArchive {
                    ledger_block: &blk1,
                    simplex_digest: d1,
                    simplex_block: b"sb1",
                    certificate: b"cert1",
                    certified_digest: d1,
                },
                &delta1,
            )
            .await
            .unwrap();
        assert_eq!(sum1.ct_mmb_leaves, 2);
        assert_eq!(<[u8; 32]>::from(sum1.ct_mmb_root), chain.cert_registry.root());

        // Both Track A and Track B MTC leaves verify against sum1.ct_mmb_root!
        let pa = store.prove_mtc_inclusion_anchored(track_a, 0).await.unwrap();
        let pb = store.prove_mtc_inclusion_anchored(track_b, 0).await.unwrap();
        assert_eq!(
            pa.verify_against_ct_root(&blk1.ct_mmb_root).unwrap(),
            entry_a
        );
        assert_eq!(
            pb.verify_against_ct_root(&blk1.ct_mmb_root).unwrap(),
            entry_b
        );
        let active_cert = store.get_cert_state(&smt_key).await.unwrap().unwrap();
        assert_eq!(active_cert.record, revoked);

        // GLOBAL state value must stay tiny & constant-size (< 512 B) even after staking rewards accrue.
        let global_raw = store
            .get_raw_state(&global_state_key())
            .await
            .unwrap()
            .unwrap();
        assert!(
            global_raw.len() < 512,
            "GLOBAL value must remain O(1) constant size, got {} bytes",
            global_raw.len()
        );

        // Cold restart must reproduce exact staking rewards + active revoked certificate!
        let pending_before = chain
            .staking_rewards
            .pending
            .get(&alice)
            .cloned()
            .unwrap_or_default();
        assert!(pending_before.total().unwrap() > 0);
        // Simulate a synced but uncommitted dual-track journal suffix.
        store
            .append_mtc_entries_durable(&[
                (track_a, entry_a.clone()),
                (track_b, entry_b.clone()),
            ])
            .await
            .unwrap();
        assert_eq!(store.mtc_journal.as_ref().unwrap().size(), 4);
        drop(store);
        let dir = std::env::temp_dir().join(format!(
            "qtn-ct-replay-{}-{}",
            std::process::id(),
            rta_core::clock::unix_now_ms()
        ));
        let open = |label| {
            StorageEngine::open_with_mtc_dir(
                context.child(label),
                "val-ct",
                Sequential,
                StorageProfile::simulation_default(),
                Some(dir.clone()),
            )
        };
        let first = open("store_ct2").await.unwrap();
        assert_eq!(first.mtc_journal.as_ref().unwrap().size(), 2);
        assert_eq!(
            first.mtc_tiled_store().ct_mmb_root(),
            chain.cert_registry.root()
        );
        drop(first);
        // Opening tiles alone exercises the dual marker without journal repair.
        let tiles = MtcTiledLogStore::open_or_init(&dir, QTN_DEFAULT_PEN).unwrap();
        assert_eq!(tiles.ct_mmb_root(), chain.cert_registry.root());
        drop(tiles);
        let reopened = open("store_ct3").await.unwrap();
        let mut restored = make_small_chain(77);
        reopened.restore_chain_state(&mut restored).await.unwrap();
        assert_eq!(
            restored
                .staking_rewards
                .pending
                .get(&alice)
                .cloned()
                .unwrap_or_default(),
            pending_before
        );
        assert_eq!(restored.v8_state_root(), chain.v8_state_root());
        drop(reopened);
        std::fs::remove_dir_all(dir).unwrap();
    });
}

#[test]
fn mtc_multi_generation_rotation_pruning_checkpoint_persistence_and_s07_ct_root_guard() {
    use fips204::traits::Signer as _;
    use rta_core::mtc_plants::{MtcCosignature, TrustAnchorId};

    let runner = deterministic::Runner::seeded(0x90DB_0005);
    runner.start(|context| async move {
        let mut chain = make_small_chain(99);
        let (alice_pk, _) = ml_dsa_65::KG::keygen_from_seed(&[0xC9; 32]);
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

        let genesis_digest = [0x50u8; 32];
        let mut store =
            StorageEngine::open_simulation(context.child("rot_run1"), "val-rot")
                .await
                .unwrap();
        store
            .seed_genesis_if_empty(&chain, genesis_digest)
            .await
            .unwrap();

        let track_a = MtcCaTrack::TrackAPublicWebPki;
        let entry_g1 = MtcLogEntry::new_tbs_cert(
            (TbsCertLogEntryParams {
                issuer_ca_id: track_a.ca_id(QTN_DEFAULT_PEN),
                track: track_a,
                not_before_unix: 1_750_000_000,
                not_after_unix: 1_750_100_000,
                common_name: "gen1.qtn.network".into(),
                dns_sans: vec!["gen1.qtn.network".into()],
                ip_sans: vec![],
                uri_sans: vec![],
                email_sans: vec![],
                spki_alg_tlv: DER_ALG_ID_ML_DSA_65.to_vec(),
                spki_sha256: [0x61; 32],
                subject_key_id: None,
                authority_key_id: None,
                aia_ca_issuers_url: None,
            })
            .encode_entry()
            .unwrap(),
        );
        let serial_g1 = encode_mtc_serial(1, 0).unwrap().to_be_bytes().to_vec();
        let key_g1 = leaf_or_mtc_cert_smt_key(&chain.ica_ski, QTN_DEFAULT_PEN, &serial_g1);
        let rec_g1 = CtCertRecord {
            serial_bytes: serial_g1.into(),
            subject_dn: "CN=gen1.qtn.network".into(),
            spki_sha256: ByteArray::new([0x61; 32]),
            logged_at_height: 1,
            updated_at_height: 1,
            expires_at_height: 1 + (1_750_100_000 - 1_750_000_000 + 1) / 2,
            status: CertLifecycleStatus::Active,
            expires_at_unix_secs: 0,
        };
        let prep1 = chain
            .prepare_simplex_block(
                proposer,
                1,
                2_000,
                1,
                [0x71; 32],
                vec![SystemOp::AppendMtcLogEntry {
                    track: track_a,
                    expected_log_number: 1,
                    expected_index: 0,
                    entry_tls: ByteBuf::from(entry_g1.encode().unwrap()),
                    record_key: ByteArray::new(key_g1),
                    height: 1,
                    record: rec_g1,
                    owner: alice,
                }],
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

        // `S07`: Tampering `blk.ct_mmb_root` MUST fail closed BEFORE Step 1 without poisoning!
        let mut tampered_blk1 = blk1.clone();
        tampered_blk1.ct_mmb_root = [0xFE; 32];
        let s07_err = store
            .commit_block(
                FinalizedBlockArchive {
                    ledger_block: &tampered_blk1,
                    simplex_digest: [0xEE; 32],
                    simplex_block: b"tampered",
                    certificate: b"cert",
                    certified_digest: [0xEE; 32],
                },
                &delta1,
            )
            .await
            .unwrap_err();
        assert!(s07_err.contains("CT_MMB_ROOT_MISMATCH"), "got: {s07_err}");
        assert!(!store.is_poisoned(), "pre-Step-1 S07 check must not poison store");
        assert_eq!(store.block_mmb_leaves(), 0);

        // Commit legitimate Block #1.
        let d1 = [0xE1; 32];
        store
            .register_speculative_block(tok1, d1, blk1.header_hash())
            .unwrap();
        store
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

        // Mint checkpoint + landmark on gen 1 (`M06` enforces CA + >= 2 mirrors on Track A),
        // rotate 2x (gen 1 -> gen 2 -> gen 3), and prune expired gen 1 & gen 2 (`S05`, `S06`, `M08`)!
        let (_ca_pk, ca_sk) = ml_dsa_65::KG::keygen_from_seed(&[0x71; 32]);
        let (_m1_pk, m1_sk) = ml_dsa_65::KG::keygen_from_seed(&[0x72; 32]);
        let (_m2_pk, m2_sk) = ml_dsa_65::KG::keygen_from_seed(&[0x73; 32]);
        let tai = track_a.ca_id(QTN_DEFAULT_PEN);
        let m1_id = TrustAnchorId::from_arc_list(&[56_558, 1]).unwrap();
        let m2_id = TrustAnchorId::from_arc_list(&[56_559, 1]).unwrap();
        {
            use fips204::traits::SerDes;
            use rta_core::mtc_plants::{
                build_unsigned_mtc_ca_certificate_der, MtcCaCertificateParams,
                MtcCosignerPolicy, MtcCosignerSigAlg, MtcVerifierContext, TrustedCosignerKey,
                MTC_MIN_SERIAL, TRACK_A_MAX_SERIAL,
            };
            let der = build_unsigned_mtc_ca_certificate_der(&MtcCaCertificateParams {
                ca_id: tai.clone(),
                cosigner_alg: MtcCosignerSigAlg::MlDsa65,
                cosigner_public_key: _ca_pk.into_bytes().to_vec(),
                serial_number: 1,
                not_before_unix: 1_750_000_000,
                not_after_unix: 1_900_000_000,
                min_serial: MTC_MIN_SERIAL,
                max_serial: TRACK_A_MAX_SERIAL,
            })
            .unwrap();
            let mirrors = [(&m1_id, _m1_pk, "one"), (&m2_id, _m2_pk, "two")]
                .into_iter()
                .map(|(id, pk, org)| TrustedCosignerKey {
                    cosigner_id: id.clone(),
                    operator_org_id: org.into(),
                    is_ca_cosigner: false,
                    sig_alg: MtcCosignerSigAlg::MlDsa65,
                    public_key_bytes: pk.into_bytes().to_vec(),
                })
                .collect();
            store.pin_mtc_cosigners(
                MtcVerifierContext::from_ca_certificate_der(
                    &der,
                    track_a,
                    MtcCosignerPolicy::track_a_cqrp(),
                    track_a.default_max_lifetime_secs(),
                    mirrors,
                    vec![],
                    vec![],
                )
                .unwrap(),
            );
        }
        store
            .mint_mtc_checkpoint_durable(track_a, 1_750_000_050, |sub| {
                let msg = sub.to_signing_bytes()?;
                let sig = ca_sk.try_sign(&msg, b"").map_err(|e| e.to_string())?;
                Ok(vec![MtcCosignature {
                    cosigner_id: tai.clone(),
                    signature: ByteBuf::from(sig.to_vec()),
                }])
            })
            .await
            .unwrap();
        let saved = store
            .mtc_tiled_store()
            .current_log(track_a)
            .latest_checkpoint
            .clone()
            .unwrap();
        let mut invalid = saved.clone();
        invalid.root_hash = ByteArray::new([0; 32]);
        assert!(store
            .publish_mtc_checkpoint_durable(track_a, invalid)
            .await
            .is_err());
        assert_eq!(
            store
                .mtc_tiled_store()
                .current_log(track_a)
                .latest_checkpoint
                .as_ref(),
            Some(&saved)
        );
        let under_cosigned_err = store
            .allocate_mtc_landmark_durable(
                track_a,
                1_750_000_060,
                track_a.default_max_lifetime_secs(),
            )
            .await
            .unwrap_err();
        assert!(
            under_cosigned_err.contains("LANDMARK_CHECKPOINT_MISSING_REQUIRED_COSIGNER_QUORUM"),
            "got: {under_cosigned_err}"
        );

        store
            .mint_mtc_checkpoint_durable(track_a, 1_750_000_100, |sub| {
                let mut out = Vec::with_capacity(3);
                for (id, sk) in [(&tai, &ca_sk), (&m1_id, &m1_sk), (&m2_id, &m2_sk)] {
                    let mut s = sub.clone();
                    s.cosigner_id = id.clone();
                    let msg = s.to_signing_bytes()?;
                    let sig = sk.try_sign(&msg, b"").map_err(|e| e.to_string())?;
                    out.push(MtcCosignature {
                        cosigner_id: id.clone(),
                        signature: ByteBuf::from(sig.to_vec()),
                    });
                }
                Ok(out)
            })
            .await
            .unwrap();
        let lm = store
            .allocate_mtc_landmark_durable(
                track_a,
                1_750_000_200,
                track_a.default_max_lifetime_secs(),
            )
            .await
            .unwrap();
        assert!(lm.is_some());
        assert_eq!(store.rotate_mtc_log_durable(track_a).await.unwrap(), 2);
        assert_eq!(store.rotate_mtc_log_durable(track_a).await.unwrap(), 3);
        let pruned = store
            .prune_expired_mtc_logs_durable(track_a, 1_750_800_000)
            .await
            .unwrap();
        assert_eq!(pruned, vec![1, 2]);
        let expected_root_after_prune = store.ct_mmb_root().unwrap();
        let expected_retired = store
            .mtc_tiled_store()
            .inner()
            .track_a_retired_ranges
            .clone();
        assert!(!expected_retired.is_empty());

        // Cold restart MUST recover active generation #3, retired serial ranges, and exact `ct_mmb_root` (`S05`)!
        drop(store);
        let reopened =
            StorageEngine::open_simulation(context.child("rot_run2"), "val-rot")
                .await
                .unwrap();
        assert_eq!(reopened.ct_mmb_root().unwrap(), expected_root_after_prune);
        assert_eq!(reopened.mtc_tiled_store().current_log_number(track_a), 3);
        assert_eq!(
            reopened
                .mtc_tiled_store()
                .inner()
                .track_a_retired_ranges,
            expected_retired
        );
    });
}

#[test]
fn stage1_window_a_mtc_crash_preserves_l1_header_tiles_and_guards_landmark_auth() {
    use crate::storage_engine::{FinalizedBlockArchive, MtcValidatorLandmarkPolicy};
    use fips204::ml_dsa_44;
    use fips204::traits::{KeyGen, SerDes, Signer};
    use rta_core::mtc_plants::{
        build_unsigned_mtc_ca_certificate_der, encode_mtc_landmark_alloc_auth_msg,
        MtcCaCertificateParams, MtcCosignerPolicy, MtcCosignerSigAlg, MtcCosignature,
        MtcVerifierContext, TrustAnchorId, TrustedCosignerKey, MTC_MIN_SERIAL, TRACK_A_MAX_SERIAL,
    };

    let tmp_dir = std::env::temp_dir().join(format!(
        "qtn-stage1-r1-s2-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&tmp_dir).unwrap();

    let runner = deterministic::Runner::seeded(0x90DB_5152);
    runner.start(|context| {
        let tile_dir = tmp_dir.clone();
        async move {
            let mut chain = make_small_chain(88);
            let proposer = AccountId::GATEWAY_PROPOSER;
            let genesis_digest = [0x61u8; 32];
            let mut store = StorageEngine::open_with_mtc_dir(
                context.child("run1"),
                "val-r1",
                Sequential,
                StorageProfile::simulation_default(),
                Some(tile_dir.clone()),
            )
            .await
            .unwrap();
            store
                .seed_genesis_if_empty(&chain, genesis_digest)
                .await
                .unwrap();

            // Commit 260 finalized L1 blocks -> seals `tile_dir/l1_headers/tile/0/000` (`8,192 B`)
            // while `PersistedEngineMtcAux` is still `None` (< 256 MTC entries).
            let (alice_pk, _) = ml_dsa_65::KG::keygen_from_seed(&[0xB9; 32]);
            let alice_pk_bytes = alice_pk.into_bytes().to_vec();
            let alice = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, &alice_pk_bytes, 0);
            let track_a = MtcCaTrack::TrackAPublicWebPki;
            let mut parent_dig = genesis_digest;
            for h in 1..=260u64 {
                let sys_ops = if h == 1 {
                    let e1 = MtcLogEntry::new_tbs_cert(
                        (TbsCertLogEntryParams {
                            issuer_ca_id: track_a.ca_id(QTN_DEFAULT_PEN),
                            track: track_a,
                            not_before_unix: 1_750_000_000,
                            not_after_unix: 1_750_600_000,
                            common_name: "committed.qtn.example".into(),
                            dns_sans: vec!["committed.qtn.example".into()],
                            ip_sans: vec![],
                            uri_sans: vec![],
                            email_sans: vec![],
                            spki_alg_tlv: DER_ALG_ID_ML_DSA_65.to_vec(),
                            spki_sha256: [0x11; 32],
                            subject_key_id: None,
                            authority_key_id: None,
                            aia_ca_issuers_url: None,
                        })
                        .encode_entry()
                        .unwrap(),
                    );
                    let serial_a = encode_mtc_serial(1, 0).unwrap().to_be_bytes().to_vec();
                    let smt_key = leaf_or_mtc_cert_smt_key(&chain.ica_ski, QTN_DEFAULT_PEN, &serial_a);
                    let exp_h = 1 + (1_750_600_000 - 1_750_000_000 + 1) / 2;
                    let issued = CtCertRecord {
                        serial_bytes: serial_a.into(),
                        subject_dn: "CN=committed.qtn.example".into(),
                        spki_sha256: ByteArray::new([0x11; 32]),
                        logged_at_height: 1,
                        updated_at_height: 1,
                        expires_at_height: exp_h,
                        status: CertLifecycleStatus::Active,
                        expires_at_unix_secs: 1_750_600_000,
                    };
                    vec![SystemOp::AppendMtcLogEntry {
                        track: track_a,
                        expected_log_number: 1,
                        expected_index: 0,
                        entry_tls: ByteBuf::from(e1.encode().unwrap()),
                        record_key: ByteArray::new(smt_key),
                        height: 1,
                        record: issued,
                        owner: alice,
                    }]
                } else {
                    vec![]
                };
                let prep = chain
                    .prepare_simplex_block(
                        proposer,
                        h,
                        h * 2_000,
                        1,
                        [0x99; 32],
                        sys_ops,
                        vec![],
                    )
                    .unwrap();
                let (tok, comm) = store
                    .prepare_speculative_block(parent_dig, h, prep.state_delta())
                    .await
                    .unwrap();
                let (blk, delta) = chain
                    .finalize_prepared_simplex_block(prep, Some(comm))
                    .unwrap();
                let s_dig = [h as u8; 32];
                store
                    .register_speculative_block(tok, s_dig, blk.header_hash())
                    .unwrap();
                store
                    .commit_block(
                        FinalizedBlockArchive {
                            ledger_block: &blk,
                            simplex_digest: s_dig,
                            simplex_block: &[0xAA],
                            certificate: &[0xBB],
                            certified_digest: s_dig,
                        },
                        &delta,
                    )
                    .await
                    .unwrap();
                parent_dig = s_dig;
            }
            let l1_sealed_tile = tile_dir.join("l1_headers/tile/0/000");
            assert!(
                l1_sealed_tile.exists(),
                "expected sealed L1 header tile at {:?}",
                l1_sealed_tile
            );
            let committed_ct_root = store.ct_mmb_root().unwrap();
            let committed_hdr_root = store.block_mmb_root().unwrap();
            drop(store);

            // Simulate a Window-A torn crash: an extra uncommitted MTC leaf was flushed to
            // `tile_dir/track-a/log-1` on disk ahead of `StateDb` (`disk_entries = 2 > target_ct_leaves = 1`).
            {
                let mut torn_mtc = MtcTiledLogStore::open_or_init(&tile_dir, QTN_DEFAULT_PEN).unwrap();
                let e_torn = MtcLogEntry::new_tbs_cert(
                    (TbsCertLogEntryParams {
                        issuer_ca_id: track_a.ca_id(QTN_DEFAULT_PEN),
                        track: track_a,
                        not_before_unix: 1_750_000_010,
                        not_after_unix: 1_750_600_010,
                        common_name: "uncommitted-torn.qtn.example".into(),
                        dns_sans: vec!["uncommitted-torn.qtn.example".into()],
                        ip_sans: vec![],
                        uri_sans: vec![],
                        email_sans: vec![],
                        spki_alg_tlv: DER_ALG_ID_ML_DSA_65.to_vec(),
                        spki_sha256: [0x22; 32],
                        subject_key_id: None,
                        authority_key_id: None,
                        aia_ca_issuers_url: None,
                    })
                    .encode_entry()
                    .unwrap(),
                );
                torn_mtc
                    .current_log_mut(track_a)
                    .append_entries(&[e_torn.clone(), e_torn])
                    .unwrap();
                assert_eq!(torn_mtc.inner().total_active_entries(), 2);
            }

            // Reopen `StorageEngine`: MUST roll back uncommitted MTC tail to 1 leaf while
            // preserving `tile_dir/l1_headers/tile/0/000` so L1 header proofs keep working (`R1`)!
            let mut reopened = StorageEngine::open_with_mtc_dir(
                context.child("run2"),
                "val-r1",
                Sequential,
                StorageProfile::simulation_default(),
                Some(tile_dir.clone()),
            )
            .await
            .unwrap();
            assert_eq!(reopened.ct_mmb_leaves(), 1);
            assert_eq!(reopened.ct_mmb_root().unwrap(), committed_ct_root);
            assert_eq!(reopened.block_mmb_root().unwrap(), committed_hdr_root);
            assert!(
                l1_sealed_tile.exists(),
                "Window-A MTC reset MUST NOT delete tile_dir/l1_headers (`R1`)"
            );
            let hdr_proof = reopened
                .prove_block_inclusion(0)
                .await
                .expect("historical L1 header inclusion proof in sealed tile 0 must succeed (`R1`)");
            assert!(StorageEngine::<deterministic::Context, Sequential>::verify_mmb_inclusion(
                &hdr_proof,
                0,
                &[1u8; 32],
                &committed_hdr_root,
            ));

            // `S2`: Verify external Landmark promotion authorization, cadence guard, and O(1) idempotent checkpoint replay!
            let (ca_pk, ca_sk) = ml_dsa_44::KG::keygen_from_seed(&[0x71; 32]);
            let (m1_pk, m1_sk) = ml_dsa_44::KG::keygen_from_seed(&[0x72; 32]);
            let (m2_pk, m2_sk) = ml_dsa_44::KG::keygen_from_seed(&[0x73; 32]);
            let ca_pk_bytes = ca_pk.into_bytes();
            let m1_pk_bytes = m1_pk.into_bytes();
            let m2_pk_bytes = m2_pk.into_bytes();
            let tai = track_a.ca_id(QTN_DEFAULT_PEN);
            let m1_id = TrustAnchorId::from_arc_list(&[56_556, 1]).unwrap();
            let m2_id = TrustAnchorId::from_arc_list(&[56_557, 1]).unwrap();
            let ca_der = build_unsigned_mtc_ca_certificate_der(&MtcCaCertificateParams {
                ca_id: tai.clone(),
                cosigner_alg: MtcCosignerSigAlg::MlDsa44,
                cosigner_public_key: ca_pk_bytes.to_vec(),
                serial_number: 1,
                not_before_unix: 1_700_000_000,
                not_after_unix: 1_800_000_000,
                min_serial: MTC_MIN_SERIAL,
                max_serial: TRACK_A_MAX_SERIAL,
            })
            .unwrap();
            let ctx = MtcVerifierContext::from_ca_certificate_der(
                &ca_der,
                track_a,
                MtcCosignerPolicy::track_a_cqrp(),
                track_a.default_max_lifetime_secs(),
                vec![
                    TrustedCosignerKey {
                        cosigner_id: m1_id.clone(),
                        operator_org_id: "mirror-1".into(),
                        is_ca_cosigner: false,
                        sig_alg: MtcCosignerSigAlg::MlDsa44,
                        public_key_bytes: m1_pk_bytes.to_vec(),
                    },
                    TrustedCosignerKey {
                        cosigner_id: m2_id.clone(),
                        operator_org_id: "mirror-2".into(),
                        is_ca_cosigner: false,
                        sig_alg: MtcCosignerSigAlg::MlDsa44,
                        public_key_bytes: m2_pk_bytes.to_vec(),
                    },
                ],
                vec![],
                vec![],
            )
            .unwrap();
            reopened.pin_mtc_cosigners_with_policy(
                ctx,
                MtcValidatorLandmarkPolicy {
                    operator_token: Some("secret-op-tok".into()),
                    min_landmark_interval_secs: 60,
                },
            );

            let mut cp = reopened
                .mint_mtc_checkpoint_durable(track_a, 1_750_000_100, |sub| {
                    let mut out = Vec::with_capacity(3);
                    for (id, sk) in [(&tai, &ca_sk), (&m1_id, &m1_sk), (&m2_id, &m2_sk)] {
                        let mut s = sub.clone();
                        s.cosigner_id = id.clone();
                        let msg = s.to_signing_bytes()?;
                        let sig = sk.try_sign(&msg, b"").map_err(|e| e.to_string())?;
                        out.push(MtcCosignature {
                            cosigner_id: id.clone(),
                            signature: ByteBuf::from(sig.to_vec()),
                        });
                    }
                    Ok(out)
                })
                .await
                .unwrap();
            for (id, pk_b) in [
                (&tai, &ca_pk_bytes),
                (&m1_id, &m1_pk_bytes),
                (&m2_id, &m2_pk_bytes),
            ] {
                cp.record_cosigner_note_meta(
                    id.clone(),
                    MtcCosignerSigAlg::MlDsa44,
                    pk_b,
                    cp.timestamp_unix,
                )
                .unwrap();
            }

            // Unauthenticated `?landmark=1` MUST fail closed!
            assert!(reopened
                .authorize_external_mtc_landmark_alloc(track_a, &cp, 1_750_000_110, None, None)
                .unwrap_err()
                .starts_with("MTC_LANDMARK_AUTH_REQUIRED"));
            assert!(reopened
                .authorize_external_mtc_landmark_alloc(
                    track_a,
                    &cp,
                    1_750_000_110,
                    Some("wrong-tok"),
                    None,
                )
                .unwrap_err()
                .starts_with("MTC_LANDMARK_AUTH_FORBIDDEN"));
            // Valid operator token AND valid CA Cosigner signature MUST both authorize!
            reopened
                .authorize_external_mtc_landmark_alloc(
                    track_a,
                    &cp,
                    1_750_000_110,
                    Some("secret-op-tok"),
                    None,
                )
                .unwrap();
            let auth_msg =
                encode_mtc_landmark_alloc_auth_msg(&tai, cp.log_number, cp.tree_size, cp.timestamp_unix)
                    .unwrap();
            let ca_lm_sig = ca_sk.try_sign(&auth_msg, b"").unwrap();
            reopened
                .authorize_external_mtc_landmark_alloc(
                    track_a,
                    &cp,
                    1_750_000_110,
                    None,
                    Some(&ca_lm_sig),
                )
                .unwrap();

            // First publish updates note_meta; second identical publish MUST execute in 0 fsyncs!
            reopened
                .publish_mtc_checkpoint_durable(track_a, cp.clone())
                .await
                .unwrap();
            let fsyncs_before = reopened
                .mtc_tiled_store()
                .current_log(track_a)
                .fsync_count();
            reopened
                .publish_mtc_checkpoint_durable(track_a, cp.clone())
                .await
                .unwrap();
            assert_eq!(
                reopened
                    .mtc_tiled_store()
                    .current_log(track_a)
                    .fsync_count(),
                fsyncs_before,
                "idempotent MtcCheckpoint replay must perform 0 fsyncs (`S2`)"
            );

            // A checkpoint targeting log 1 still promotes log 1 after log 2 opens.
            assert_eq!(reopened.rotate_mtc_log_durable(track_a).await.unwrap(), 2);
            reopened
                .publish_mtc_checkpoint_durable(track_a, cp.clone())
                .await
                .unwrap();
            let lm = reopened
                .allocate_mtc_landmark_for_log_durable(
                    track_a,
                    cp.log_number,
                    1_750_000_110,
                    track_a.default_max_lifetime_secs(),
                )
                .await
                .unwrap()
                .unwrap();
            assert_eq!(lm.tree_size, cp.tree_size);
            assert_eq!(
                reopened
                    .mtc_tiled_store()
                    .current_log(track_a)
                    .landmarks
                    .latest_tree_size(),
                0
            );

            // Enforce minimum landmark interval once a landmark is promoted:
            reopened.note_external_mtc_landmark_allocated(track_a, 1_750_000_110);
            assert!(reopened
                .authorize_external_mtc_landmark_alloc(
                    track_a,
                    &cp,
                    1_750_000_140,
                    Some("secret-op-tok"),
                    None,
                )
                .unwrap_err()
                .starts_with("MTC_LANDMARK_RATE_LIMITED"));
            reopened
                .authorize_external_mtc_landmark_alloc(
                    track_a,
                    &cp,
                    1_750_000_171,
                    Some("secret-op-tok"),
                    None,
                )
                .unwrap();
        }
    });
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[test]
fn stage2_simplex_rotate_and_prune_ops_and_draining_generation_anchored_proof() {
    let runner = deterministic::Runner::seeded(0x90DB_57A2);
    runner.start(|context| async move {
        let mut chain = make_small_chain(202);
        let (alice_pk, _) = ml_dsa_65::KG::keygen_from_seed(&[0xD2; 32]);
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

        let d0 = [0x60u8; 32];
        let mut store = StorageEngine::open_simulation(context.child("s2_store"), "val-s2")
            .await
            .unwrap();
        store.seed_genesis_if_empty(&chain, d0).await.unwrap();

        let track_a = MtcCaTrack::TrackAPublicWebPki;
        let mk_entry = |host: &str, nb: u64, na: u64, tag: u8| {
            MtcLogEntry::new_tbs_cert(
                (TbsCertLogEntryParams {
                    issuer_ca_id: track_a.ca_id(QTN_DEFAULT_PEN),
                    track: track_a,
                    not_before_unix: nb,
                    not_after_unix: na,
                    common_name: host.into(),
                    dns_sans: vec![host.into()],
                    ip_sans: vec![],
                    uri_sans: vec![],
                    email_sans: vec![],
                    spki_alg_tlv: DER_ALG_ID_ML_DSA_65.to_vec(),
                    spki_sha256: [tag; 32],
                    subject_key_id: None,
                    authority_key_id: None,
                    aia_ca_issuers_url: None,
                })
                .encode_entry()
                .unwrap(),
            )
        };

        // Block 1: append entry (log 1, index 0) expiring at `1_750_100_000`.
        let entry1 = mk_entry("gen1-s2.qtn.network", 1_750_000_000, 1_750_100_000, 0x11);
        let s1 = encode_mtc_serial(1, 0).unwrap().to_be_bytes().to_vec();
        let k1 = leaf_or_mtc_cert_smt_key(&chain.ica_ski, QTN_DEFAULT_PEN, &s1);
        let prep1 = chain
            .prepare_simplex_block(
                proposer,
                1,
                2_000,
                1,
                [0x61; 32],
                vec![SystemOp::AppendMtcLogEntry {
                    track: track_a,
                    expected_log_number: 1,
                    expected_index: 0,
                    entry_tls: ByteBuf::from(entry1.encode().unwrap()),
                    record_key: ByteArray::new(k1),
                    height: 1,
                    record: CtCertRecord {
                        serial_bytes: s1.into(),
                        subject_dn: "CN=gen1-s2.qtn.network".into(),
                        spki_sha256: ByteArray::new([0x11; 32]),
                        logged_at_height: 1,
                        updated_at_height: 1,
                        expires_at_height: 50_001,
                        status: CertLifecycleStatus::Active,
                        expires_at_unix_secs: 1_750_100_000,
                    },
                    owner: alice,
                }],
                vec![],
            )
            .unwrap();
        let (tok1, c1) = store
            .prepare_speculative_block(d0, 1, prep1.state_delta())
            .await
            .unwrap();
        let (blk1, delta1) = chain.finalize_prepared_simplex_block(prep1, Some(c1)).unwrap();
        let d1 = [0x61u8; 32];
        store
            .register_speculative_block(tok1, d1, blk1.header_hash())
            .unwrap();
        store
            .commit_block(
                FinalizedBlockArchive {
                    ledger_block: &blk1,
                    simplex_digest: d1,
                    simplex_block: b"s2-blk-1",
                    certificate: b"s2-cert-1",
                    certified_digest: d1,
                },
                &delta1,
            )
            .await
            .unwrap();

        // Block 2: deterministic `SystemOp::RotateMtcLog` (`1 -> 2`) + append entry in log 2!
        let entry2 = mk_entry("gen2-s2.qtn.network", 1_750_000_000, 1_750_500_000, 0x22);
        let s2 = encode_mtc_serial(2, 0).unwrap().to_be_bytes().to_vec();
        let k2 = leaf_or_mtc_cert_smt_key(&chain.ica_ski, QTN_DEFAULT_PEN, &s2);
        let prep2 = chain
            .prepare_simplex_block(
                proposer,
                2,
                4_000,
                2,
                [0x62; 32],
                vec![
                    SystemOp::RotateMtcLog {
                        track: track_a,
                        expected_new_log_number: 2,
                        height: 2,
                    },
                    SystemOp::AppendMtcLogEntry {
                        track: track_a,
                        expected_log_number: 2,
                        expected_index: 0,
                        entry_tls: ByteBuf::from(entry2.encode().unwrap()),
                        record_key: ByteArray::new(k2),
                        height: 2,
                        record: CtCertRecord {
                            serial_bytes: s2.into(),
                            subject_dn: "CN=gen2-s2.qtn.network".into(),
                            spki_sha256: ByteArray::new([0x22; 32]),
                            logged_at_height: 2,
                            updated_at_height: 2,
                            expires_at_height: 250_002,
                            status: CertLifecycleStatus::Active,
                            expires_at_unix_secs: 1_750_500_000,
                        },
                        owner: alice,
                    },
                ],
                vec![],
            )
            .unwrap();
        let (tok2, c2) = store
            .prepare_speculative_block(d1, 2, prep2.state_delta())
            .await
            .unwrap();
        let (blk2, delta2) = chain.finalize_prepared_simplex_block(prep2, Some(c2)).unwrap();
        let d2 = [0x62u8; 32];
        store
            .register_speculative_block(tok2, d2, blk2.header_hash())
            .unwrap();
        store
            .commit_block(
                FinalizedBlockArchive {
                    ledger_block: &blk2,
                    simplex_digest: d2,
                    simplex_block: b"s2-blk-2",
                    certificate: b"s2-cert-2",
                    certified_digest: d2,
                },
                &delta2,
            )
            .await
            .unwrap();
        assert_eq!(
            store.mtc_tiled_store().current_log_number(track_a),
            2
        );
        assert_eq!(store.mtc_tiled_store().ct_mmb_root(), chain.cert_registry.root());

        // `C3`: Prove anchored inclusion for draining generation `log 1` while `current_log == 2`!
        let draining_proof = store
            .prove_mtc_inclusion_anchored_for_log(track_a, Some(1), 0)
            .await
            .unwrap();
        assert_eq!(draining_proof.log_number, 1);
        assert!(draining_proof.historical_binding.is_some());
        draining_proof
            .verify_against_ct_root(&draining_proof.anchor.ct_mmb_root)
            .unwrap();
        let mut tampered = draining_proof.clone();
        tampered.track_root_hash[0] ^= 0xFF;
        assert!(tampered
            .verify_against_ct_root(&draining_proof.anchor.ct_mmb_root)
            .is_err());

        // Block 3: deterministic `SystemOp::PruneExpiredMtcLogs` retiring log 1 at `cutoff = 1_750_800_000`!
        let parent_aux = read_mtc_aux(store.try_head_meta_ref().unwrap())
            .unwrap()
            .unwrap();
        let prep3 = chain
            .prepare_simplex_block(
                proposer,
                3,
                6_000,
                3,
                [0x63; 32],
                vec![SystemOp::PruneExpiredMtcLogs {
                    track: track_a,
                    cutoff_unix_secs: 1_750_800_000,
                    expected_pruned_logs: vec![1],
                    height: 3,
                }],
                vec![],
            )
            .unwrap();
        let (tok3, c3) = store
            .prepare_speculative_block(d2, 3, prep3.state_delta())
            .await
            .unwrap();
        let (blk3, delta3) = chain.finalize_prepared_simplex_block(prep3, Some(c3)).unwrap();
        let d3 = [0x63u8; 32];
        store
            .register_speculative_block(tok3, d3, blk3.header_hash())
            .unwrap();
        store
            .commit_block(
                FinalizedBlockArchive {
                    ledger_block: &blk3,
                    simplex_digest: d3,
                    simplex_block: b"s2-blk-3",
                    certificate: b"s2-cert-3",
                    certified_digest: d3,
                },
                &delta3,
            )
            .await
            .unwrap();
        assert!(store.mtc_tiled_store().log(track_a, 1).is_none());
        assert_eq!(chain.cert_registry.mtc_logs.track_a_retired_ranges.len(), 1);
        assert_eq!(store.mtc_tiled_store().ct_mmb_root(), chain.cert_registry.root());

        // Simulate a stop after StateDb committed the prune but before the new anchor
        // replaced the parent. This block has no leaf journal frames to replay.
        let meta = store.head_meta.as_mut().unwrap();
        write_mtc_aux(meta, cbor2::to_canonical_vec(&parent_aux).unwrap()).unwrap();
        meta.put(
            meta_pending_mtc_key(),
            cbor2::to_canonical_vec(&(3u64, &delta3.mtc_lifecycle_ops)).unwrap(),
        );
        store.head_dirty = true;
        store.flush_head().await.unwrap();
        drop(store);
        for label in ["s2_repair", "s2_reopen"] {
            let reopened = StorageEngine::open_simulation(context.child(label), "val-s2")
                .await
                .unwrap();
            assert_eq!(
                reopened.mtc_tiled_store().ct_mmb_root(),
                chain.cert_registry.root()
            );
            assert!(reopened.mtc_tiled_store().log(track_a, 1).is_none());
            assert!(reopened
                .try_head_meta_ref()
                .unwrap()
                .get(&meta_pending_mtc_key())
                .is_none());
        }
    });
}

#[test]
fn disk_backed_lifecycle_window_a_unseeded_and_window_b_rotate_recover_cleanly() {
    let executor = deterministic::Runner::default();
    let tile_dir = std::env::temp_dir().join(format!(
        "qtn-disk-lifecycle-rec-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let tile_dir_cleanup = tile_dir.clone();
    executor.start(|context| async move {
        let mut chain = make_small_chain(97);
        let proposer = AccountId::GATEWAY_PROPOSER;
        let track_a = MtcCaTrack::TrackAPublicWebPki;
        let (alice_pk, _) = ml_dsa_65::KG::keygen_from_seed(&[0xC4; 32]);
        let alice_pk_bytes = alice_pk.into_bytes().to_vec();
        let alice = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, &alice_pk_bytes, 0);
        chain
            .apply_system_op(SystemOp::RegisterAccount {
                account: alice,
                add_bond_uqtn: 0,
                add_liquid_uqtn: 100 * MICRO_QTN,
                credential: PasskeyCredential {
                    webauthn_rp_id_sha256: None,
                    cred_id: "alice-disk-lc".into(),
                    alg: CosePasskeyAlg::MlDsa65PostQuantum,
                    public_key_bytes: alice_pk_bytes.into(),
                },
                derivation_nonce: 0,
                pq_lock: true,
            })
            .unwrap();

        // 1. Open disk-backed store WITHOUT `seed_genesis_if_empty` (`wal_meta == None`) and
        //    simulate a height-1 Window-A crash after `persist_mtc_aux_metadata_with_pending`
        //    and `rotate_to_next_log`, with a pre-existing non-empty `log-2.retired` directory!
        let mut store = StorageEngine::open_with_mtc_dir(
            context.child("unseeded_w_a"),
            "val-dlc",
            Sequential,
            StorageProfile::simulation_default(),
            Some(tile_dir.clone()),
        )
        .await
        .unwrap();
        let stale_retired = tile_dir.join("track-a").join("log-2.retired");
        std::fs::create_dir_all(&stale_retired).unwrap();
        std::fs::write(stale_retired.join("leftover.bin"), b"stale").unwrap();

        let fake_ops = vec![rta_core::mtc_plants::tiled_log::MtcLifecycleOp::RotateLog {
            track: track_a,
            new_log_number: 2,
            post_historical_digest: ByteArray::new([0u8; 32]),
        }];
        let pending_b1 = cbor2::to_canonical_vec(&(1u64, &fake_ops)).unwrap();
        store
            .persist_mtc_aux_metadata_with_pending(Some(pending_b1))
            .await
            .unwrap();
        assert_eq!(store.mtc_store.rotate_to_next_log(track_a).unwrap(), 2);
        drop(store);

        let mut store = StorageEngine::open_with_mtc_dir(
            context.child("unseeded_w_a_reopen"),
            "val-dlc",
            Sequential,
            StorageProfile::simulation_default(),
            Some(tile_dir.clone()),
        )
        .await
        .expect("unseeded block-1 Window-A pending_mtc crash must recover cleanly");
        assert_eq!(store.mtc_tiled_store().current_log_number(track_a), 1);
        assert_eq!(store.mtc_tiled_store().ct_mmb_root(), [0u8; 32]);
        assert!(store
            .try_head_meta_ref()
            .unwrap()
            .get(&meta_pending_mtc_key())
            .is_none());

        // 2. Seed genesis, commit Block #1 appending 1 entry to log 1, then commit Block #2
        //    carrying BOTH `RotateMtcLog(1 -> 2)` AND `AppendMtcLogEntry(log 2, index 0)`!
        let d0 = [0x70u8; 32];
        store.seed_genesis_if_empty(&chain, d0).await.unwrap();

        let mk_entry = |host: &str, tag: u8| {
            MtcLogEntry::new_tbs_cert(
                (TbsCertLogEntryParams {
                    issuer_ca_id: track_a.ca_id(QTN_DEFAULT_PEN),
                    track: track_a,
                    not_before_unix: 1_750_000_000,
                    not_after_unix: 1_750_100_000,
                    common_name: host.into(),
                    dns_sans: vec![host.into()],
                    ip_sans: vec![],
                    uri_sans: vec![],
                    email_sans: vec![],
                    spki_alg_tlv: DER_ALG_ID_ML_DSA_65.to_vec(),
                    spki_sha256: [tag; 32],
                    subject_key_id: None,
                    authority_key_id: None,
                    aia_ca_issuers_url: None,
                })
                .encode_entry()
                .unwrap(),
            )
        };

        let e1 = mk_entry("dlc-g1.qtn.network", 0x41);
        let s1 = encode_mtc_serial(1, 0).unwrap().to_be_bytes().to_vec();
        let k1 = leaf_or_mtc_cert_smt_key(&chain.ica_ski, QTN_DEFAULT_PEN, &s1);
        let prep1 = chain
            .prepare_simplex_block(
                proposer,
                1,
                2_000,
                1,
                [0x71; 32],
                vec![SystemOp::AppendMtcLogEntry {
                    track: track_a,
                    expected_log_number: 1,
                    expected_index: 0,
                    entry_tls: ByteBuf::from(e1.encode().unwrap()),
                    record_key: ByteArray::new(k1),
                    height: 1,
                    record: CtCertRecord {
                        serial_bytes: s1.into(),
                        subject_dn: "CN=dlc-g1.qtn.network".into(),
                        spki_sha256: ByteArray::new([0x41; 32]),
                        logged_at_height: 1,
                        updated_at_height: 1,
                        expires_at_height: 50_001,
                        status: CertLifecycleStatus::Active,
                        expires_at_unix_secs: 1_750_100_000,
                    },
                    owner: alice,
                }],
                vec![],
            )
            .unwrap();
        let (tok1, c1) = store
            .prepare_speculative_block(d0, 1, prep1.state_delta())
            .await
            .unwrap();
        let (blk1, delta1) = chain.finalize_prepared_simplex_block(prep1, Some(c1)).unwrap();
        let d1 = [0x71u8; 32];
        store
            .register_speculative_block(tok1, d1, blk1.header_hash())
            .unwrap();
        store
            .commit_block(
                FinalizedBlockArchive {
                    ledger_block: &blk1,
                    simplex_digest: d1,
                    simplex_block: b"dlc-blk-1",
                    certificate: b"dlc-cert-1",
                    certified_digest: d1,
                },
                &delta1,
            )
            .await
            .unwrap();
        store.persist_mtc_aux_metadata().await.unwrap();
        let parent_aux = read_mtc_aux(store.try_head_meta_ref().unwrap())
            .unwrap()
            .unwrap();

        let e2 = mk_entry("dlc-g2.qtn.network", 0x42);
        let s2 = encode_mtc_serial(2, 0).unwrap().to_be_bytes().to_vec();
        let k2 = leaf_or_mtc_cert_smt_key(&chain.ica_ski, QTN_DEFAULT_PEN, &s2);
        let prep2 = chain
            .prepare_simplex_block(
                proposer,
                2,
                4_000,
                2,
                [0x72; 32],
                vec![
                    SystemOp::RotateMtcLog {
                        track: track_a,
                        expected_new_log_number: 2,
                        height: 2,
                    },
                    SystemOp::AppendMtcLogEntry {
                        track: track_a,
                        expected_log_number: 2,
                        expected_index: 0,
                        entry_tls: ByteBuf::from(e2.encode().unwrap()),
                        record_key: ByteArray::new(k2),
                        height: 2,
                        record: CtCertRecord {
                            serial_bytes: s2.into(),
                            subject_dn: "CN=dlc-g2.qtn.network".into(),
                            spki_sha256: ByteArray::new([0x42; 32]),
                            logged_at_height: 2,
                            updated_at_height: 2,
                            expires_at_height: 50_002,
                            status: CertLifecycleStatus::Active,
                            expires_at_unix_secs: 1_750_100_000,
                        },
                        owner: alice,
                    },
                ],
                vec![],
            )
            .unwrap();
        let (tok2, c2) = store
            .prepare_speculative_block(d1, 2, prep2.state_delta())
            .await
            .unwrap();
        let (blk2, delta2) = chain.finalize_prepared_simplex_block(prep2, Some(c2)).unwrap();
        let d2 = [0x72u8; 32];
        store
            .register_speculative_block(tok2, d2, blk2.header_hash())
            .unwrap();
        store
            .commit_block(
                FinalizedBlockArchive {
                    ledger_block: &blk2,
                    simplex_digest: d2,
                    simplex_block: b"dlc-blk-2",
                    certificate: b"dlc-cert-2",
                    certified_digest: d2,
                },
                &delta2,
            )
            .await
            .unwrap();

        // Simulate Window-B crash on disk-backed store (with a pre-existing `log-2.retired` dir on disk):
        std::fs::create_dir_all(&stale_retired).unwrap();
        std::fs::write(stale_retired.join("leftover2.bin"), b"stale2").unwrap();
        {
            let meta = store.head_meta.as_mut().unwrap();
            write_mtc_aux(meta, cbor2::to_canonical_vec(&parent_aux).unwrap()).unwrap();
            meta.put(
                meta_pending_mtc_key(),
                cbor2::to_canonical_vec(&(2u64, &delta2.mtc_lifecycle_ops)).unwrap(),
            );
            store.head_dirty = true;
            store.flush_head().await.unwrap();
        }
        drop(store);

        let mut repaired = StorageEngine::open_with_mtc_dir(
            context.child("dlc_w_b_repair"),
            "val-dlc",
            Sequential,
            StorageProfile::simulation_default(),
            Some(tile_dir.clone()),
        )
        .await
        .unwrap();
        assert_eq!(repaired.mtc_tiled_store().current_log_number(track_a), 2);
        assert_eq!(repaired.mtc_tiled_store().log(track_a, 1).unwrap().tree_size(), 1);
        assert_eq!(repaired.mtc_tiled_store().log(track_a, 2).unwrap().tree_size(), 1);
        assert_eq!(repaired.mtc_tiled_store().ct_mmb_root(), chain.cert_registry.root());
        assert!(repaired
            .try_head_meta_ref()
            .unwrap()
            .get(&meta_pending_mtc_key())
            .is_none());

        // Inject a stale `meta_pending_mtc_key` and verify `persist_mtc_aux_metadata()` clears it defensively:
        repaired.head_meta.as_mut().unwrap().put(
            meta_pending_mtc_key(),
            cbor2::to_canonical_vec(&(1u64, &delta2.mtc_lifecycle_ops)).unwrap(),
        );
        repaired.persist_mtc_aux_metadata().await.unwrap();
        assert!(repaired
            .try_head_meta_ref()
            .unwrap()
            .get(&meta_pending_mtc_key())
            .is_none());
        drop(repaired);

        let reopened = StorageEngine::open_with_mtc_dir(
            context.child("dlc_w_b_reopen"),
            "val-dlc",
            Sequential,
            StorageProfile::simulation_default(),
            Some(tile_dir),
        )
        .await
        .unwrap();
        assert_eq!(reopened.mtc_tiled_store().ct_mmb_root(), chain.cert_registry.root());
    });
    let _ = std::fs::remove_dir_all(&tile_dir_cleanup);
}

#[test]
fn disk_backed_salvages_meta_cbor_landmark_and_checkpoint_across_stale_mtc_aux_replay() {
    use crate::storage_engine::{read_mtc_aux, write_mtc_aux, FinalizedBlockArchive};
    use fips204::traits::{KeyGen, SerDes, Signer};
    use rta_core::mtc_plants::{
        build_unsigned_mtc_ca_certificate_der, DER_ALG_ID_ML_DSA_65, MtcCaCertificateParams,
        MtcCosignerPolicy, MtcCosignerSigAlg, MtcCosignature, MtcLogEntry, MtcVerifierContext,
        TbsCertLogEntryParams, TrustAnchorId, TrustedCosignerKey, MTC_MIN_SERIAL,
        QTN_DEFAULT_PEN, TRACK_A_MAX_SERIAL,
    };
    use rta_core::system_ops::SystemOp;

    let tile_dir = std::env::temp_dir().join(format!(
        "qtn-salvage-mtc-aux-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&tile_dir);
    let tile_dir_cleanup = tile_dir.clone();

    let runner = deterministic::Runner::seeded(0x5A17_A6E1);
    runner.start(|context| async move {
        let mut chain = make_small_chain(93);
        let proposer = AccountId::GATEWAY_PROPOSER;
        let track_a = MtcCaTrack::TrackAPublicWebPki;
        let ca_id = track_a.ca_id(QTN_DEFAULT_PEN);
        let genesis_digest = [0x80u8; 32];

        let user_owner = AccountId::from_bytes([0x55; 16]);
        let ica_ski = chain.ica_ski;
        let make_append_op = |idx: u64, h: u64| -> SystemOp {
            let tbs = (TbsCertLogEntryParams {
                issuer_ca_id: ca_id.clone(),
                track: track_a,
                not_before_unix: 1_750_000_000,
                not_after_unix: 1_750_086_399,
                common_name: format!("salvage-{idx}.example"),
                dns_sans: vec![format!("salvage-{idx}.example")],
                ip_sans: vec![],
                uri_sans: vec![],
                email_sans: vec![],
                spki_alg_tlv: DER_ALG_ID_ML_DSA_65.to_vec(),
                spki_sha256: [idx as u8 + 1; 32],
                subject_key_id: None,
                authority_key_id: None,
                aia_ca_issuers_url: None,
            })
            .encode_entry()
            .unwrap();
            let entry_tls = MtcLogEntry::new_tbs_cert(tbs).encode().unwrap();
            let serial_u64 = rta_core::mtc_plants::encode_mtc_serial(1, idx).unwrap();
            let serial_be = serial_u64.to_be_bytes().to_vec();
            let smt_key =
                rta_core::mtc_plants::leaf_or_mtc_cert_smt_key(&ica_ski, QTN_DEFAULT_PEN, &serial_be);
            SystemOp::AppendMtcLogEntry {
                track: track_a,
                expected_log_number: 1,
                expected_index: idx,
                entry_tls: ByteBuf::from(entry_tls),
                record_key: ByteArray::new(smt_key),
                height: h,
                record: rta_core::mtc_plants::CtCertRecord {
                    serial_bytes: ByteBuf::from(serial_be),
                    subject_dn: format!("CN=salvage-{idx}.example"),
                    spki_sha256: ByteArray::new([idx as u8 + 1; 32]),
                    logged_at_height: h,
                    updated_at_height: h,
                    expires_at_height: h + 43_200,
                    status: rta_core::mtc_plants::CertLifecycleStatus::Active,
                    expires_at_unix_secs: 1_750_086_399,
                },
                owner: user_owner,
            }
        };

        let mut store = StorageEngine::open_with_mtc_dir(
            context.child("salvage_boot"),
            "val-salvage",
            Sequential,
            StorageProfile::simulation_default(),
            Some(tile_dir.clone()),
        )
        .await
        .unwrap();
        store
            .seed_genesis_if_empty(&chain, genesis_digest)
            .await
            .unwrap();

        let (ca_pk, ca_sk) = fips204::ml_dsa_65::KG::keygen_from_seed(&[0x31; 32]);
        let (m1_pk, m1_sk) = fips204::ml_dsa_65::KG::keygen_from_seed(&[0x32; 32]);
        let (m2_pk, m2_sk) = fips204::ml_dsa_65::KG::keygen_from_seed(&[0x33; 32]);
        let m1_id = TrustAnchorId::from_arc_list(&[32_473, 1]).unwrap();
        let m2_id = TrustAnchorId::from_arc_list(&[44_123, 2]).unwrap();
        let ca_der = build_unsigned_mtc_ca_certificate_der(&MtcCaCertificateParams {
            ca_id: ca_id.clone(),
            cosigner_alg: MtcCosignerSigAlg::MlDsa65,
            cosigner_public_key: ca_pk.into_bytes().to_vec(),
            serial_number: 1,
            not_before_unix: 1_700_000_000,
            not_after_unix: 1_800_000_000,
            min_serial: MTC_MIN_SERIAL,
            max_serial: TRACK_A_MAX_SERIAL,
        })
        .unwrap();
        let mirrors: Vec<_> = [(&m1_id, "eu", m1_pk), (&m2_id, "us", m2_pk)]
            .into_iter()
            .map(|(id, org, pk)| TrustedCosignerKey {
                cosigner_id: id.clone(),
                operator_org_id: org.into(),
                is_ca_cosigner: false,
                sig_alg: MtcCosignerSigAlg::MlDsa65,
                public_key_bytes: pk.into_bytes().to_vec(),
            })
            .collect();
        store.pin_mtc_cosigners(
            MtcVerifierContext::from_ca_certificate_der(
                &ca_der,
                track_a,
                MtcCosignerPolicy::track_a_cqrp(),
                track_a.default_max_lifetime_secs(),
                mirrors,
                vec![],
                vec![],
            )
            .unwrap(),
        );

        // Block #1: 1 MTC entry + persisted `PersistedEngineMtcAux` at `tree_size = 1`:
        let prep1 = chain
            .prepare_simplex_block(
                proposer,
                1,
                2_000,
                1,
                [0x81; 32],
                vec![make_append_op(0, 1)],
                vec![],
            )
            .unwrap();
        let (tok1, c1) = store
            .prepare_speculative_block(genesis_digest, 1, prep1.state_delta())
            .await
            .unwrap();
        let (blk1, delta1) = chain.finalize_prepared_simplex_block(prep1, Some(c1)).unwrap();
        let d1 = [0x81u8; 32];
        store
            .register_speculative_block(tok1, d1, blk1.header_hash())
            .unwrap();
        store
            .commit_block(
                FinalizedBlockArchive {
                    ledger_block: &blk1,
                    simplex_digest: d1,
                    simplex_block: b"salvage-blk-1",
                    certificate: b"salvage-cert-1",
                    certified_digest: d1,
                },
                &delta1,
            )
            .await
            .unwrap();
        store.persist_mtc_aux_metadata().await.unwrap();
        let stale_aux = read_mtc_aux(store.try_head_meta_ref().unwrap())
            .unwrap()
            .unwrap();
        assert_eq!(stale_aux.post_ct_mmb_leaves, 1);

        // Block #2: 2 more MTC entries (`tree_size = 3 < 256`), then mint checkpoint + allocate
        // Landmark #1 (`tree_size = 3`), and rewind `HeadMeta`'s `PersistedEngineMtcAux` to
        // `stale_aux` (`tree_size = 1`) to simulate crash after `meta.cbor` fsync before `HeadMeta.sync()`.
        let prep2 = chain
            .prepare_simplex_block(
                proposer,
                2,
                4_000,
                2,
                [0x82; 32],
                vec![make_append_op(1, 2), make_append_op(2, 2)],
                vec![],
            )
            .unwrap();
        let (tok2, c2) = store
            .prepare_speculative_block(d1, 2, prep2.state_delta())
            .await
            .unwrap();
        let (blk2, delta2) = chain.finalize_prepared_simplex_block(prep2, Some(c2)).unwrap();
        let d2 = [0x82u8; 32];
        store
            .register_speculative_block(tok2, d2, blk2.header_hash())
            .unwrap();
        store
            .commit_block(
                FinalizedBlockArchive {
                    ledger_block: &blk2,
                    simplex_digest: d2,
                    simplex_block: b"salvage-blk-2",
                    certificate: b"salvage-cert-2",
                    certified_digest: d2,
                },
                &delta2,
            )
            .await
            .unwrap();

        let expected_cp = store
            .mint_mtc_checkpoint_durable(track_a, 1_750_000_110, |sub| {
                let mut out = Vec::with_capacity(3);
                for (id, sk) in [(&ca_id, &ca_sk), (&m1_id, &m1_sk), (&m2_id, &m2_sk)] {
                    let mut s = sub.clone();
                    s.cosigner_id = id.clone();
                    let msg = s.to_signing_bytes()?;
                    let sig = sk.try_sign(&msg, b"").map_err(|e| e.to_string())?;
                    out.push(MtcCosignature {
                        cosigner_id: id.clone(),
                        signature: ByteBuf::from(sig.to_vec()),
                    });
                }
                Ok(out)
            })
            .await
            .unwrap();
        let expected_lm = store
            .allocate_mtc_landmark_durable(
                track_a,
                1_750_000_120,
                track_a.default_max_lifetime_secs(),
            )
            .await
            .unwrap()
            .expect("landmark #1 at tree_size = 3");
        assert_eq!((expected_lm.landmark_number, expected_lm.tree_size), (1, 3));

        {
            let meta = store.head_meta.as_mut().unwrap();
            write_mtc_aux(meta, cbor2::to_canonical_vec(&stale_aux).unwrap()).unwrap();
            store.head_dirty = true;
            store.flush_head().await.unwrap();
        }
        drop(store);

        let reopened = StorageEngine::open_with_mtc_dir(
            context.child("salvage_reopen"),
            "val-salvage",
            Sequential,
            StorageProfile::simulation_default(),
            Some(tile_dir),
        )
        .await
        .unwrap();
        let log = reopened.mtc_tiled_store().current_log(track_a);
        assert_eq!(log.tree_size(), 3);
        assert_eq!(log.latest_checkpoint.as_ref(), Some(&expected_cp));
        assert_eq!(log.landmarks.records.len(), 2);
        assert_eq!(log.landmarks.records[1], expected_lm);
    });
    let _ = std::fs::remove_dir_all(&tile_dir_cleanup);
}
