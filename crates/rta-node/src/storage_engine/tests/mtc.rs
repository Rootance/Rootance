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
            QtnStorageEngine::open_simulation(context.child("store_ct1"), "val-ct")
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
            QtnStorageEngine::open_with_mtc_dir(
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
            QtnStorageEngine::open_simulation(context.child("rot_run1"), "val-rot")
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
            .prune_expired_mtc_logs_durable(track_a, 1_750_200_000)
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
            QtnStorageEngine::open_simulation(context.child("rot_run2"), "val-rot")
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
