use super::*;

#[test]
fn wave_l1_3_cbor_zero_signature_landmark_beacon_tsa_and_tx_proofs() {
    let sk = MlDsa65PrivateKey::from_seed_bytes([0x66; 32]);
    let pk = sk.public_key();
    let participants: Set<MlDsa65PublicKey> = [pk.clone()].into_iter().try_collect().unwrap();
    let val_acct = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, pk.as_array(), 0);

    let mut template = GenesisTemplate::deterministic(
        "rta-wave-l1-3-rpc",
        0x3133,
        1_750_000_000_000,
        BTreeMap::from([(pk.clone(), val_acct)]),
    );
    let mut genesis_chain = template
        .instantiate_chain(&template.genesis_snapshot)
        .unwrap();
    genesis_chain
        .apply_system_op(SystemOp::RegisterAccount {
            account: val_acct,
            add_bond_urta: 1_000 * MICRO_RTA,
            add_liquid_urta: 500 * MICRO_RTA,
            credential: PasskeyCredential {
                webauthn_rp_id_sha256: None,
                cred_id: "val-0".into(),
                alg: CosePasskeyAlg::MlDsa65PostQuantum,
                public_key_bytes: pk.as_array().to_vec().into(),
            },
            derivation_nonce: 0,
            pq_lock: true,
        })
        .unwrap();
    template.set_genesis_state_from_chain(&mut genesis_chain);

    let scheme =
        MlDsa65SimplexScheme::signer(default_simplex_namespace(), participants, sk.clone())
            .unwrap();
    let state = Arc::new(Mutex::new(ConsensusState::new(
        template.clone(),
        scheme.clone(),
    )));
    state.lock().unwrap().set_finalized_log_cap(2);
    let (archive_tx, archive_rx) = futures::channel::mpsc::unbounded();

    let rpc = spawn_validator_rpc_server(
        "127.0.0.1:0".parse().unwrap(),
        Arc::clone(&state),
        pk.clone(),
        Some(archive_tx.clone()),
    )
    .unwrap();
    let rpc_addr = rpc.local_addr.to_string();

    let gw = spawn_gateway_edge_server(GatewayEdgeConfig {
        bind_addr: "127.0.0.1:0".parse().unwrap(),
        public_base_url: "https://edge.wave3.rta".into(),
        upstream_validators: vec![rpc_addr.clone()],
        acme_upstream: None,
        upstream_timeout: Duration::from_secs(2),
    })
    .unwrap();
    let gw_addr = gw.local_addr.to_string();

    let tmp_dir = std::env::temp_dir().join(format!(
        "rta_wave_l1_3_rpc_test_{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    let rt_cfg = cw_tokio::Config::default().with_storage_directory(tmp_dir.clone());
    let join_res = cw_tokio::Runner::new(rt_cfg).start(|context| async move {
        use commonware_runtime::Clock as _;
        let store =
            StorageEngine::open_simulation(context.child("store"), "wave3-rpc-val")
                .await
                .unwrap();
        spawn_qmdb_committer(
            context.child("committer"),
            store,
            Arc::clone(&state),
            archive_rx,
        );

        let (_, fips_sk) =
            <fips204::ml_dsa_65::KG as fips204::traits::KeyGen>::keygen_from_seed(
                sk.seed_bytes(),
            );
        let tsa_digest = [0xC3; 32];
        let op_digest = [0xC4; 32];
        let burn_tx = rta_core::chain_kernel::sign_passkey_tx_for_chain(
            &template.chain_id,
            val_acct,
            "val-0",
            1,
            rta_core::chain_kernel::SystemPrimitivePayload::BurnRtaForGas {
                recipient: val_acct,
                gas_amount: 8,
                max_burn_urta: 40 * MICRO_RTA,
            },
            Some(&fips_sk),
            None,
        );
        let tsa_tx = rta_core::chain_kernel::sign_passkey_tx_for_chain(
            &template.chain_id,
            val_acct,
            "val-0",
            2,
            rta_core::chain_kernel::SystemPrimitivePayload::AnchorTimestampDigest {
                digest: ByteArray::new(tsa_digest),
            },
            Some(&fips_sk),
            None,
        );

        let mut chain = template
            .instantiate_chain(&template.genesis_snapshot)
            .unwrap();
        let mut parent_digest: [u8; 32] =
            template.genesis_digest().as_ref().try_into().unwrap();
        for h in 1..=32u64 {
            let txs = if h == 11 {
                vec![burn_tx.clone()]
            } else if h == 12 {
                vec![tsa_tx.clone()]
            } else {
                vec![]
            };
            let prepared = chain
                .prepare_simplex_block(
                    val_acct,
                    h,
                    1_750_000_000_000 + h * 2_000,
                    h,
                    [h as u8; 32],
                    if h == 13 {
                        vec![rta_core::system_ops::SystemOp::AnchorTimestampDigest {
                            digest: ByteArray::new(op_digest),
                            height: h,
                            timestamp_unix_ms: 1_750_000_000_000 + h * 2_000,
                            owner: val_acct,
                        }]
                    } else {
                        vec![]
                    },
                    txs.clone(),
                )
                .unwrap();
            let (reply_tx, reply_rx) = commonware_utils::channel::oneshot::channel();
            archive_tx
                .unbounded_send(ArchiveRequest::SpeculativePrepare {
                    parent_digest,
                    height: h,
                    delta: Box::new(prepared.state_delta().clone()),
                    reply: reply_tx,
                })
                .unwrap();
            let (tok, commitments) = reply_rx.await.unwrap().unwrap();
            let (blk, delta) = chain
                .finalize_prepared_simplex_block(prepared, Some(commitments))
                .unwrap();
            let (canonical_sys_ops, canonical_txs, detached_witnesses) =
                blk.split_canonical_body();
            let hdr = rta_core::block::SimplexHeader {
                version: rta_core::block::SIMPLEX_HEADER_VERSION,
                chain_id: chain.chain_id.clone(),
                epoch: 0,
                view: h,
                parent_view: h - 1,
                parent_digest: ByteArray::new(parent_digest),
                proposer_validator_idx: 0,
                proposer_account: val_acct,
                height: h,
                timestamp_unix_ms: blk.timestamp_unix_ms,
                block_state_root: ByteArray::new(blk.block_state_root),
                header_hash: ByteArray::new(blk.header_hash()),
                state_root: ByteArray::new(blk.state_root),
                parent_header_log_root: ByteArray::new(blk.block_mmb_root),
                ct_mmb_root: ByteArray::new(blk.ct_mmb_root),
                tx_subtree_root: ByteArray::new(blk.tx_merkle_root),
                system_ops_subtree_root: ByteArray::new(blk.system_ops_root),
                receipts_subtree_root: ByteArray::new(blk.receipts_root),
                witness_subtree_root: ByteArray::new(detached_witnesses.subtree_root()),
                tx_count: canonical_txs.len() as u32,
                system_op_count: canonical_sys_ops.len() as u32,
                block_entropy: ByteArray::new(blk.block_entropy),
                randao_reveal: blk.pos_seal.randao_reveal,
                next_randao_commit: blk.pos_seal.next_randao_commit,
                latest_strong_beacon: ByteArray::new(chain.latest_strong_beacon),
                latest_strong_beacon_round: chain.latest_strong_beacon_round,
                settled_strong_beacon: None,
            };
            let sblock = SimplexBlock {
                epoch: 0,
                view: h,
                parent_view: h - 1,
                parent_digest: ByteArray::new(parent_digest),
                proposer_pk: ByteArray::new(*pk.as_array()),
                proposer_account: val_acct,
                height: h,
                timestamp_unix_ms: blk.timestamp_unix_ms,
                block_entropy: ByteArray::new(blk.block_entropy),
                system_ops: vec![],
                txs: vec![],
                expected_block_state_root: ByteArray::new(blk.block_state_root),
                expected_header_hash: ByteArray::new(blk.header_hash()),
                randao_reveal: blk.pos_seal.randao_reveal,
                next_randao_commit: blk.pos_seal.next_randao_commit,
                latest_strong_beacon: ByteArray::new(chain.latest_strong_beacon),
                latest_strong_beacon_round: chain.latest_strong_beacon_round,
                settled_strong_beacon: None,
                chain_id: chain.chain_id.clone(),
                header: Some(hdr),
                canonical_sys_ops,
                canonical_txs,
                detached_witnesses: Some(detached_witnesses),
            };
            let sd = sblock.digest();
            let sd_arr: [u8; 32] = sd.as_ref().try_into().unwrap();
            chain.advance_header_log_with_simplex_digest(&sd_arr).unwrap();
            archive_tx
                .unbounded_send(ArchiveRequest::SpeculativeRegister {
                    prep_token: tok,
                    simplex_digest: sd_arr,
                    header_hash: blk.header_hash(),
                    height: h,
                    encoded_block: None,
                })
                .unwrap();
            let cert = sign_single_cert(&scheme, &sblock, sd);
            let entry = FinalizedSimplexEntry {
                epoch: 0,
                view: h,
                height: h,
                digest: sd,
                certified_digest: sd,
                simplex_block: sblock,
                ledger_block: blk,
                encoded_certificate: cert.encode().to_vec(),
                certificate: cert,
            };
            archive_tx
                .unbounded_send(ArchiveRequest::Commit(Box::new(entry), Box::new(delta)))
                .unwrap();
            parent_digest = sd_arr;
        }

        // Wait for height 32 to commit, then prune hot auth up to height 31!
        for _ in 0..100 {
            if state
                .lock()
                .unwrap()
                .status_summary()
                .last_storage_commit
                .is_some_and(|c| c.height == 32)
            {
                break;
            }
            context.sleep(Duration::from_millis(5)).await;
        }
        let (p_tx, p_rx) = commonware_utils::channel::oneshot::channel();
        archive_tx
            .unbounded_send(ArchiveRequest::PruneHotAuthUpTo(32, p_tx))
            .unwrap();
        let cutoff = p_rx.await.unwrap().unwrap().unwrap();
        assert_eq!(cutoff, 31);
        state
            .lock()
            .unwrap()
            .restore_checkpoint_chain(parent_digest.into(), chain);

        let gw_clone = gw_addr.clone();
        let raw_pk = *pk.as_array();
        let expected_tsa_tx_id = tsa_tx.signing_digest();
        let (done_tx, done_rx) = commonware_utils::channel::oneshot::channel();
        let th = std::thread::spawn(move || {
            let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                // 1. Fetch `/chain/validators` and `/chain/tlog/landmarks` in CBOR through `rta-gateway`:
                let (v_code, v_ct, _v_body) =
                    http_get_with_accept(&gw_clone, "/chain/validators", "application/cbor");
                assert_eq!(v_code, 200);
                assert_eq!(v_ct, "application/cbor");

                let (lm_code, lm_ct, lm_body) = http_get_with_accept(
                    &gw_clone,
                    "/chain/tlog/landmarks",
                    "application/cbor",
                );
                assert_eq!(lm_code, 200);
                assert_eq!(lm_ct, "application/cbor");
                let lm_page: rta_core::wire_codec::L1LandmarksPage =
                    cbor2::from_slice(&lm_body).unwrap();
                assert_eq!(lm_page.count, 1);
                let lms = lm_page.landmarks;
                assert_eq!(lms.len(), 1);
                let (page_code, _, page) = http_get_with_accept(
                    &gw_clone,
                    "/chain/tlog/landmarks?after=1",
                    "application/cbor",
                );
                assert_eq!(page_code, 200);
                assert!(
                    cbor2::from_slice::<rta_core::wire_codec::L1LandmarksPage>(&page)
                        .unwrap()
                        .landmarks
                        .is_empty()
                );
                let anchor = rta_core::light_client::verify_l1_landmark_record(
                    &lms[0],
                    Some(std::slice::from_ref(&raw_pk)),
                    None,
                )
                .unwrap();
                let mut trusted_map = BTreeMap::new();
                trusted_map.insert(anchor.landmark_id, anchor);
                let pk_digest =
                    compute_simplex_validator_set_digest(std::slice::from_ref(&raw_pk));
                let trust = rta_core::light_client::SimplexVerifierTrust {
                    pinned_validator_set_digest: Some(&pk_digest),
                    cached_validator_pks: Some(std::slice::from_ref(&raw_pk)),
                    pinned_wots_validator_root: None,
                    trusted_landmarks: Some(&trusted_map),
                    allow_unpinned: false,
                };

                // The same envelope binds account and arbitrary QMDB proofs.
                let key = cert_state_key(&[0xee; 32]);
                for accept in ["application/cbor", "application/json"] {
                    let (code, ct_hdr, bytes) = http_get_with_accept(
                        &gw_clone,
                        &format!(
                            "/chain/state/proof/{}?omit_pks=1&known_landmark=1",
                            hex::encode(key)
                        ),
                        accept,
                    );
                    assert_eq!(code, 200, "{}", String::from_utf8_lossy(&bytes));
                    assert_eq!(ct_hdr, accept);
                    let fmt = rta_core::wire_codec::WireFormat::from_content_type(accept).unwrap();
                    let outer: rta_core::light_client::StateProofEnvelope =
                        fmt.decode(&bytes).unwrap();
                    let rta_core::light_client::StateProofEnvelope::Simplex(env) = outer else {
                        panic!("expected Simplex state proof envelope");
                    };
                    assert!(VerifiableStateProof::verify_portable(&env, &key, &trust)
                        .unwrap()
                        .is_none());
                    assert!(
                        VerifiableStateProof::verify_portable(&env, &[0; 32], &trust)
                            .is_err()
                    );
                }

                // 2. Fetch C2SP partial header tile `/chain/tlog/tile/0/000.p/32` (`32 * 32 = 1,024 B`):
                let (t_code, t_ct, t_body) = http_get_with_accept(
                    &gw_clone,
                    "/chain/tlog/tile/0/000.p/32",
                    "application/octet-stream",
                );
                assert_eq!(t_code, 200);
                assert_eq!(t_ct, "application/octet-stream");
                assert_eq!(t_body.len(), 32 * 32);

                // 3. 0-signature `"simplex-landmark"` CBOR Beacon proof on pruned cold block #12 (`<= 1,024 B`, `< 50 µs` verify!):
                let (b_code, b_ct, b_body) = http_get_with_accept(
                    &gw_clone,
                    "/chain/randomness/12?known_landmark=1",
                    "application/cbor",
                );
                assert_eq!(
                    b_code,
                    200,
                    "beacon 12 body: {}",
                    String::from_utf8_lossy(&b_body)
                );
                assert_eq!(b_ct, "application/cbor");
                eprintln!(
                    "[Wave L1-3] 0-sig Landmark CBOR Beacon proof size = {} B",
                    b_body.len()
                );
                assert!(
                    b_body.len() <= 1_024,
                    "0-sig Landmark CBOR Beacon proof must be <= 1,024 B, got {} B",
                    b_body.len()
                );
                let t0 = std::time::Instant::now();
                let verified_beacon =
                    rta_core::light_client::verify_randomness_beacon_proof_cbor(
                        &b_body,
                        &trust,
                        Some(("lottery-v1", b"round-12")),
                    )
                    .unwrap();
                let elapsed_us = t0.elapsed().as_micros();
                eprintln!(
                    "[Wave L1-3] 0-sig Landmark CBOR Beacon verify = {} µs",
                    elapsed_us
                );
                assert_eq!(verified_beacon.height, 12);
                assert!(verified_beacon.consensus_pk_pinned);

                // 4. 0-signature `"simplex-landmark"` CBOR TSA token on pruned cold block #12 (`<= 1,536 B`!):
                let (tsa_code, tsa_ct, tsa_body) = http_get_with_accept(
                    &gw_clone,
                    &format!(
                        "/pki/tsa/timestamp/{}?known_landmark=1",
                        hex::encode(tsa_digest)
                    ),
                    "application/cbor",
                );
                assert_eq!(tsa_code, 200);
                assert_eq!(tsa_ct, "application/cbor");
                eprintln!(
                    "[Wave L1-3] 0-sig Landmark CBOR TSA token size = {} B",
                    tsa_body.len()
                );
                assert!(
                    tsa_body.len() <= 1_536,
                    "0-sig Landmark CBOR TSA token must be <= 1,536 B, got {} B",
                    tsa_body.len()
                );
                let verified_tsa = rta_core::light_client::verify_timestamp_token_cbor(
                    &tsa_body,
                    Some(&tsa_digest),
                    &trust,
                )
                .unwrap();
                assert_eq!(verified_tsa.anchored_height, 12);
                assert!(verified_tsa.consensus_pk_pinned);

                // 5. 0-signature `"simplex-landmark"` CBOR Tx inclusion proof (`/chain/tx/12/0/proof?known_landmark=1`):
                let (tx_code, tx_ct, tx_body) = http_get_with_accept(
                    &gw_clone,
                    "/chain/tx/12/0/proof?known_landmark=1",
                    "application/cbor",
                );
                assert_eq!(tx_code, 200);
                assert_eq!(tx_ct, "application/cbor");
                let (hdr12, ord12, entry12, proof_h12) =
                    rta_core::light_client::verify_tx_proof_cbor(&tx_body, &trust).unwrap();
                assert_eq!(hdr12.height, 12);
                assert_eq!(ord12, 0);
                assert_eq!(entry12.tx_id(), expected_tsa_tx_id);
                assert_eq!(proof_h12, 30);

                // 6. Cold pruned block #12 WITHOUT `known_landmark` (and `?omit_pks=1`) falls back cleanly to Landmark's QuorumCert:
                let (fb_code, _, fb_body) = http_get_with_accept(
                    &gw_clone,
                    "/chain/randomness/12?omit_pks=1",
                    "application/cbor",
                );
                assert_eq!(fb_code, 200);
                let mut diagnostic = rta_core::light_client::SimplexVerifierTrust {
                    cached_validator_pks: trust.cached_validator_pks,
                    ..Default::default()
                };
                assert_eq!(
                    rta_core::light_client::verify_randomness_beacon_proof_cbor(
                        &fb_body,
                        &diagnostic,
                        None
                    )
                    .unwrap_err(),
                    "SIMPLEX_PROOF_UNPINNED"
                );
                let (_, _, direct_tsa) = http_get_with_accept(
                    &gw_clone,
                    &format!("/pki/tsa/timestamp/{}", hex::encode(tsa_digest)),
                    "application/cbor",
                );
                assert_eq!(
                    rta_core::light_client::verify_timestamp_token_cbor(
                        &direct_tsa,
                        Some(&tsa_digest),
                        &diagnostic
                    )
                    .unwrap_err(),
                    "SIMPLEX_PROOF_UNPINNED"
                );
                diagnostic.allow_unpinned = true;
                assert!(
                    !rta_core::light_client::verify_randomness_beacon_proof_cbor(
                        &fb_body,
                        &diagnostic,
                        None
                    )
                    .unwrap()
                    .consensus_pk_pinned
                );
                assert!(
                    !rta_core::light_client::verify_timestamp_token_cbor(
                        &direct_tsa,
                        Some(&tsa_digest),
                        &diagnostic
                    )
                    .unwrap()
                    .consensus_pk_pinned
                );
                let fb_verified = rta_core::light_client::verify_randomness_beacon_proof_cbor(
                    &fb_body, &trust, None,
                )
                .unwrap();
                assert_eq!(fb_verified.height, 12);
                let (code, _, raw) =
                    http_get_with_accept(&gw_clone, "/chain/randomness/12", "application/json");
                assert_eq!(code, 200);
                let proof: serde_json::Value = serde_json::from_slice(&raw).unwrap();
                assert!(proof.get("simplex_block_cbor_hex").is_none());
                let beacon = rta_core::light_client::verify_randomness_beacon_proof_json(
                    &proof,
                    Some(&pk_digest),
                    None,
                )
                .unwrap();
                assert_eq!(beacon.fast_beacon, verified_beacon.fast_beacon);
                let (code, _, raw) = http_get_with_accept(
                    &gw_clone,
                    &format!("/pki/tsa/timestamp/{}", hex::encode(tsa_digest)),
                    "application/json",
                );
                assert_eq!(code, 200);
                let token: serde_json::Value = serde_json::from_slice(&raw).unwrap();
                let tsa = rta_core::light_client::verify_timestamp_token_json(
                    &token,
                    Some(&tsa_digest),
                    Some(&pk_digest),
                )
                .unwrap();
                assert_eq!(tsa.anchored_height, verified_tsa.anchored_height);
                for accept in ["application/cbor", "application/json"] {
                    let path = format!("/pki/tsa/timestamp/{}", hex::encode(op_digest));
                    let (code, ct, bytes) = http_get_with_accept(&gw_clone, &path, accept);
                    assert_eq!((code, ct.as_str()), (200, accept));
                    assert_eq!(http_get_with_accept(&gw_clone, &path, accept).2, bytes);
                    let token = if accept == "application/cbor" {
                        let outer: rta_core::light_client::TimestampTokenEnvelope =
                            cbor2::from_slice(&bytes).unwrap();
                        let rta_core::light_client::TimestampTokenEnvelope::Simplex(mut env) = outer
                        else {
                            panic!("expected Simplex TSA envelope");
                        };
                        assert!(env.tx_entry.is_none() && env.sysop_entry.is_some());
                        env.tx_ordinal += 1;
                        assert!(rta_core::light_client::verify_timestamp_token_cbor(
                            &cbor2::to_canonical_vec(
                                &rta_core::light_client::TimestampTokenEnvelope::Simplex(env)
                            )
                            .unwrap(),
                            Some(&op_digest),
                            &trust,
                        )
                        .is_err());
                        rta_core::light_client::verify_timestamp_token_cbor(
                            &bytes,
                            Some(&op_digest),
                            &trust,
                        )
                    } else {
                        let mut body: serde_json::Value =
                            serde_json::from_slice(&bytes).unwrap();
                        let ok = rta_core::light_client::verify_timestamp_token_json(
                            &body,
                            Some(&op_digest),
                            Some(&pk_digest),
                        );
                        body["Simplex"]["tx_ordinal"] = json!(99);
                        assert!(rta_core::light_client::verify_timestamp_token_json(
                            &body,
                            Some(&op_digest),
                            Some(&pk_digest)
                        )
                        .is_err());
                        ok
                    }
                    .unwrap();
                    assert_eq!(token.anchored_height, 13);
                    let path = "/chain/randomness/latest";
                    let (code, _, bytes) = http_get_with_accept(&gw_clone, path, accept);
                    assert_eq!(code, 200);
                    assert_eq!(http_get_with_accept(&gw_clone, path, accept).2, bytes);
                    let latest = if accept == "application/cbor" {
                        rta_core::light_client::verify_randomness_beacon_proof_cbor(
                            &bytes, &trust, None,
                        )
                    } else {
                        rta_core::light_client::verify_randomness_beacon_proof_json(
                            &serde_json::from_slice(&bytes).unwrap(),
                            Some(&pk_digest),
                            None,
                        )
                    }
                    .unwrap();
                    assert_eq!(latest.height, 32);
                }
            }));
            let _ = done_tx.send(outcome);
        });
        let outcome = done_rx.await.unwrap();
        let _ = th.join();
        drop(archive_tx);
        gw.shutdown();
        rpc.shutdown();
        outcome
    });

    let _ = std::fs::remove_dir_all(&tmp_dir);
    if let Err(payload) = join_res {
        std::panic::resume_unwind(payload);
    }
}
