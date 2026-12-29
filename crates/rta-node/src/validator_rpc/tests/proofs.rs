use super::*;

#[test]
fn validator_rpc_falls_back_to_verified_stark_across_epochs_without_cut() {
    use crate::consensus_node::FinalizedBlockInfo;
    use commonware_consensus::simplex::types::Context;
    use commonware_utils::channel::fallible::OneshotExt as _;
    use futures::StreamExt;
    use rta_core::block::L1LandmarkAuthProof;
    use rta_core::light_client::{
        test_stark_landmark, SimplexProofAuthCbor, SimplexVerifierTrust,
    };

    let sk = MlDsa65PrivateKey::from_seed_bytes([0x67; 32]);
    let pk = sk.public_key();
    let participants = [pk.clone()].into_iter().try_collect().unwrap();
    let scheme =
        MlDsa65SimplexScheme::signer(default_simplex_namespace(), participants, sk).unwrap();
    let account = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, pk.as_array(), 0);
    let template = GenesisTemplate::deterministic(
        "epoch-rpc",
        0x3134,
        1_750_000_000_000,
        BTreeMap::from([(pk.clone(), account)]),
    );
    let context = Context {
        round: Round::new(Epoch::new(1), View::new(1)),
        parent: (View::new(0), template.genesis_digest()),
        leader: pk,
    };
    let mut st = ConsensusState::new(template, scheme.clone());
    let pending = st
        .prepare_proposal_with_timestamp(&context, Some(1_750_000_002_000), false)
        .unwrap();
    let (digest, block, _) = st.finish_proposal(&context, pending, None).unwrap();
    let cert = sign_single_cert(&scheme, &block, digest);
    let target = block.effective_simplex_header();
    let (stark, pin) = test_stark_landmark(&target);
    let mut old_qc = stark.clone();
    old_qc.auth = L1LandmarkAuthProof::QuorumCert {
        certified_epoch: 1,
        certified_view: 1,
        certified_parent_view: 0,
        certified_digest: target.simplex_digest().into(),
        ancestry_proof: None,
        signatures: crate::consensus_node::extract_cert_signatures(&cert).unwrap(),
    };
    let info = FinalizedBlockInfo {
        digest,
        certified_digest: digest,
        simplex_block: block,
        tx_count: 0,
        certificate_signers: 1,
        encoded_certificate: cert.encode().to_vec(),
    };
    st.set_validator_epoch(2);
    let state = Arc::new(Mutex::new(st));
    let (tx, mut rx) = futures::channel::mpsc::unbounded();
    let committer_state = Arc::clone(&state);
    let worker = std::thread::spawn(move || {
        for lm in [stark.clone(), stark, old_qc] {
            let mut next = || futures::executor::block_on(rx.next()).unwrap();
            let ArchiveRequest::Info(1, reply) = next() else {
                panic!("expected target lookup")
            };
            reply.send_lossy(Some(info.clone()));
            let ArchiveRequest::ResolveLandmarkAuth {
                target_height: 1,
                reply,
                ..
            } = next()
            else {
                panic!("expected landmark lookup")
            };
            reply.send_lossy(Some((lm, vec![], None)));
            let ArchiveRequest::LatestSelfCertifiedCut {
                min_after_height: 1,
                epoch: 2,
                reply,
            } = next()
            else {
                panic!("expected active epoch cut")
            };
            assert!(
                committer_state.try_lock().is_ok(),
                "the committer must be able to publish a commit while RPC waits for a cut"
            );
            reply.send_lossy(None);
        }
    });
    let build = || build_simplex_header_and_auth(&state, Some(&tx), 1, None, false, false);
    let (header, auth) = build().unwrap();
    assert_eq!(header, target);
    assert!(matches!(auth, SimplexProofAuthCbor::Stark { .. }));
    let trust = SimplexVerifierTrust {
        pinned_wots_validator_root: Some(&pin),
        ..Default::default()
    };
    assert_eq!(auth.verify_header(&header, &trust).unwrap(), (1, pin, true));
    let (header, auth) = build().unwrap();
    let stark_env = rta_core::light_client::BeaconProofEnvelope::Simplex(
        rta_core::light_client::SimplexBeaconProofCbor {
            version: 1,
            beacon_kind: "height".into(),
            target_header: header,
            auth,
        },
    );
    for fmt in [
        rta_core::wire_codec::WireFormat::Json,
        rta_core::wire_codec::WireFormat::Cbor,
    ] {
        let raw = fmt.encode(&stark_env).unwrap();
        let verified =
            rta_core::light_client::verify_randomness_beacon_proof_wire(fmt, &raw, &trust, None)
                .unwrap();
        assert_eq!(verified.height, 1);
        assert!(verified.consensus_pk_pinned);
    }
    assert!(
        build().is_none(),
        "old QC must not be paired with the new roster"
    );
    worker.join().unwrap();
}

#[test]
fn validator_rpc_serves_verifiable_state_and_mmb_proofs() {
    let sk = MlDsa65PrivateKey::from_seed_bytes([0x55; 32]);
    let pk = sk.public_key();
    let participants: Set<MlDsa65PublicKey> = [pk.clone()].into_iter().try_collect().unwrap();
    let val_acct = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, pk.as_array(), 0);

    let mut template = GenesisTemplate::deterministic(
        "rta-rpc-proof-test",
        0x9191,
        1_750_000_000_000,
        BTreeMap::from([(pk.clone(), val_acct)]),
    );
    template.genesis_snapshot.schedule_records(1).unwrap();
    template.genesis_snapshot.schedule_records_q1(1).unwrap();
    let mut genesis_chain = template
        .instantiate_chain(&template.genesis_snapshot)
        .unwrap();
    genesis_chain
        .apply_system_op(SystemOp::RegisterAccount {
            account: val_acct,
            add_bond_urta: 1_000 * MICRO_RTA,
            add_liquid_urta: 100 * MICRO_RTA,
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
    genesis_chain
        .apply_system_op(SystemOp::FaucetCredit {
            account: val_acct,
            opening: None,
            add_bond_urta: 0,
            add_liquid_urta: 0,
            add_gas: 5_000,
        })
        .unwrap();
    let mut tkd_rng = <rand_chacha::ChaCha20Rng as rand::SeedableRng>::seed_from_u64(0x61);
    let mut l2_seeds = BTreeMap::new();
    let mut l2_members = BTreeMap::new();
    let mut l2_coms = BTreeMap::new();
    let pairs = [(1u32, 2u32), (1, 3), (1, 4), (2, 3), (2, 4), (3, 4)];
    for nid in [1u32, 2, 3, 4] {
        let seed = [0x90 + nid as u8; 32];
        let l2_sk = MlDsa65PrivateKey::from_seed_bytes(seed);
        let l2_pk = *l2_sk.raw_pk_bytes();
        let acct = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, &l2_pk, 0);
        genesis_chain
            .apply_system_op(SystemOp::RegisterAccount {
                account: acct,
                add_bond_urta: 5_000 * MICRO_RTA,
                add_liquid_urta: 0,
                credential: PasskeyCredential {
                    webauthn_rp_id_sha256: None,
                    cred_id: format!("rpc-l2-{nid}"),
                    alg: CosePasskeyAlg::MlDsa65PostQuantum,
                    public_key_bytes: l2_pk.to_vec().into(),
                },
                derivation_nonce: 0,
                pq_lock: true,
            })
            .unwrap();
        genesis_chain
            .move_genesis_l1_bond_to_l2_signer(acct, 5_000 * MICRO_RTA)
            .unwrap();
        let ek = rta_zk::kem_delivery::ml_kem_768_keygen_from_seed([nid as u8; 32], [nid as u8; 32]).0;
        genesis_chain.l2_signers.insert(
            acct,
            rta_core::committee::L2SignerRegistration {
                account: acct,
                auth_pk: ByteArray::new(l2_pk),
                kem_ek: ByteBuf::from(ek.to_vec()),
                endpoint_hint: format!("127.0.0.1:{}", 39_000 + nid),
                registered_height: 0,
                active: true,
                key_lock_until_height: 0,
            },
        );
        l2_members.insert(nid, acct);
        l2_coms.insert(nid, ByteArray::new([nid as u8; 32]));
        l2_seeds.insert(nid, l2_sk);
    }
    let mpk_cbor = cbor2::to_canonical_vec(&genesis_chain.tkd_mpk).unwrap();
    genesis_chain
        .bootstrap_committee_epoch(rta_core::committee::CommitteeEpochState {
            key_slot: rta_core::committee::ThresholdKeySlot::Tkd,
            epoch: 1,
            threshold: 3,
            public_key_bytes: ByteBuf::from(mpk_cbor),
            members: l2_members,
            share_commitments: l2_coms,
            pending_reshare: None,
            transport_keys: BTreeMap::new(),
            pair_versions: pairs.into_iter().map(|pair| (pair, 1)).collect(),
            pairwise_seed_commitments: pairs
                .into_iter()
                .map(|pair| (pair, ByteArray::new([0x01; 32])))
                .collect(),
            active_signing_disputes: BTreeMap::new(),
        })
        .unwrap();
    genesis_chain.clear_genesis_system_ops();
    // Keep legacy `K_0` `tkd_policy == None` to verify `[P0-2]` Simplex multi-master RPCs!
    genesis_chain.threshold_accounting.tkd_policy = None;
    let legacy_k0_id = *genesis_chain.threshold_accounting.master.master_key_id;
    let books_k1 = rta_core::shamir::setup_pairwise_prf_network(4, &mut tkd_rng);
    let (k1_mpk, k1_shares) = rta_core::pq_tkd::run_pq_tkd_dkg_with_rho(
        1,
        3,
        &[1, 2, 3, 4],
        2,
        &books_k1,
        *genesis_chain.tkd_mpk.rho_a,
        &mut tkd_rng,
    )
    .unwrap();
    let k1_id = k1_mpk.master_key_id().unwrap();
    let k1_purpose = rta_core::pq_tkd::lifecycle::Purpose::UtcLong {
        first_year: 2025,
        span_years: 2,
        tiered: true,
    };
    let k1_rec = rta_core::state_delta::TkdMasterRecord {
        master_key_id: ByteArray::new(k1_id),
        generation: 1,
        purpose: k1_purpose,
        status: rta_core::pq_tkd::lifecycle::MasterLifecycleStatus::Active,
        plan_id: ByteArray::new([0x51; 32]),
        activated_height: 1,
        activated_epoch: 1,
        mpk: k1_mpk,
        anchor_commitments: k1_shares
            .iter()
            .map(|(&id, sh)| {
                (
                    id,
                    ByteArray::new(sh.public_anchor.anchor_commitment(1, id).unwrap()),
                )
            })
            .collect(),
        budget: rta_core::pq_tkd::lifecycle::MasterBudget::prepare(
            ByteArray::new(k1_id),
            k1_purpose,
        )
        .unwrap(),
        epoch_slots_used: BTreeMap::new(),
        epoch_pool_capacity: [(1, 2)].into(),
        pair_commitments: pairs
            .into_iter()
            .map(|(i, j)| {
                let root = rta_core::pq_tkd::protocol::epoch_pair_commitment(
                    &genesis_chain.chain_id,
                    &k1_id,
                    1,
                    (i, j),
                    1,
                    books_k1[&i].peer_seed(j).unwrap(),
                )
                .unwrap();
                ((i, j), ByteArray::new(root))
            })
            .collect(),
        prior_anchor_generations: BTreeMap::new(),
        retired_effective_height: None,
        authority: None,
    };
    let k1_ready_digest =
        rta_core::chain_kernel::Chain::tkd_master_readiness_digest(
            &genesis_chain.chain_id,
            &k1_rec,
        )
        .unwrap();
    let k1_ready_sigs: BTreeMap<u32, ByteBuf> = l2_seeds
        .iter()
        .map(|(&nid, s)| {
            let (_, fips_l2_sk) =
                <fips204::ml_dsa_65::KG as fips204::traits::KeyGen>::keygen_from_seed(
                    s.seed_bytes(),
                );
            (
                nid,
                ByteBuf::from(
                    fips204::traits::Signer::try_sign(
                        &fips_l2_sk,
                        &k1_ready_digest,
                        b"RTA-TKD-MASTER-READY-SIG-V1",
                    )
                    .unwrap()
                    .to_vec(),
                ),
            )
        })
        .collect();
    let reg_k1_op = SystemOp::RegisterTkdMaster {
        master_record: k1_rec,
        readiness_signatures: k1_ready_sigs,
    };
    let chain_id_for_rpc = genesis_chain.chain_id.clone();
    template.set_genesis_state_from_chain(&mut genesis_chain);
    let genesis_digest = template.genesis_digest();
    let ica_ski = genesis_chain.ica_ski;

    let scheme =
        MlDsa65SimplexScheme::signer(default_simplex_namespace(), participants, sk).unwrap();
    let verifier_scheme = scheme.clone();
    let state = Arc::new(Mutex::new(ConsensusState::new(
        template.clone(),
        scheme.clone(),
    )));
    let (archive_tx, archive_rx) = futures::channel::mpsc::unbounded();

    let rpc = spawn_validator_rpc_server(
        "127.0.0.1:0".parse().unwrap(),
        Arc::clone(&state),
        pk.clone(),
        Some(archive_tx.clone()),
    )
    .unwrap();
    let rpc_addr = rpc.local_addr.to_string();

    // Also attach a stateless gateway edge in front of the validator to test proof proxy routes!
    let gw = spawn_gateway_edge_server(GatewayEdgeConfig {
        bind_addr: "127.0.0.1:0".parse().unwrap(),
        public_base_url: "https://edge.rpc-test.rta".into(),
        upstream_validators: vec![rpc_addr.clone()],
        acme_upstream: None,
        upstream_timeout: Duration::from_secs(2),
    })
    .unwrap();
    let gw_addr = gw.local_addr.to_string();

    let tmp_dir = std::env::temp_dir().join(format!(
        "rta_validator_rpc_proof_test_{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    let rt_cfg = cw_tokio::Config::default().with_storage_directory(tmp_dir.clone());
    cw_tokio::Runner::new(rt_cfg).start(|context| async move {
        let store =
            StorageEngine::open_simulation(context.child("store"), "rpc-proof-val")
                .await
                .unwrap();
        let _committer = spawn_qmdb_committer(
            context.child("committer"),
            store,
            Arc::clone(&state),
            archive_rx,
        );

        // Commit Block #1 (with CT cert record) and Block #2 (empty) using real speculative
        // StorageEngine commitments AND real ML-DSA-65 finality certificates!
        let mut chain = template
            .instantiate_chain(&template.genesis_snapshot)
            .unwrap();
        let track_a = MtcCaTrack::TrackAPublicWebPki;
        let mtc_entry = MtcLogEntry::new_tbs_cert(
            (TbsCertLogEntryParams {
                issuer_ca_id: track_a.ca_id(RTA_DEFAULT_PEN),
                track: track_a,
                not_before_unix: 1_750_000_000,
                not_after_unix: 1_750_600_000,
                common_name: "rpc-proof.rta.network".into(),
                dns_sans: vec!["rpc-proof.rta.network".into()],
                ip_sans: vec![],
                uri_sans: vec![],
                email_sans: vec![],
                spki_alg_tlv: DER_ALG_ID_ML_DSA_65.to_vec(),
                spki_sha256: [0x77; 32],
                subject_key_id: None,
                authority_key_id: None,
                aia_ca_issuers_url: None,
            })
            .encode_entry()
            .unwrap(),
        );
        let mtc_entry_bytes = mtc_entry.encode().unwrap();
        let serial = encode_mtc_serial(1, 0).unwrap().to_be_bytes().to_vec();
        let smt_key = rta_core::mtc_plants::leaf_or_mtc_cert_smt_key(
            &ica_ski,
            RTA_DEFAULT_PEN,
            &serial,
        );
        let ct_rec = CtCertRecord {
            serial_bytes: serial.clone().into(),
            subject_dn: "CN=rpc-proof.rta.network".into(),
            spki_sha256: ByteArray::new([0x77; 32]),
            logged_at_height: 1,
            updated_at_height: 1,
            expires_at_height: 1 + (1_750_600_000 - 1_750_000_000 + 1) / 2,
            status: CertLifecycleStatus::Active,
            expires_at_unix_secs: 0,
        };
        let sys_ops = vec![
            SystemOp::AppendMtcLogEntry {
                track: track_a,
                expected_log_number: 1,
                expected_index: 0,
                entry_tls: ByteBuf::from(mtc_entry_bytes.clone()),
                record_key: ByteArray::new(smt_key),
                height: 1,
                record: ct_rec.clone(),
                owner: val_acct,
            },
            reg_k1_op,
        ];
        let prep1 = chain
            .prepare_simplex_block(
                val_acct,
                1,
                1_750_000_002_000,
                1,
                [0x12; 32],
                sys_ops.clone(),
                vec![],
            )
            .unwrap();
        let (tx_p1, rx_p1) = commonware_utils::channel::oneshot::channel();
        archive_tx
            .unbounded_send(ArchiveRequest::SpeculativePrepare {
                parent_digest: genesis_digest.as_ref().try_into().unwrap(),
                height: 1,
                delta: Box::new(prep1.state_delta().clone()),
                reply: tx_p1,
            })
            .unwrap();
        let (tok1, c1) = rx_p1.await.unwrap().unwrap();
        let (blk1, delta1) = chain
            .finalize_prepared_simplex_block(prep1, Some(c1))
            .unwrap();
        let (canonical_sys_ops, canonical_txs, witnesses) = blk1.split_canonical_body();
        let mut header = blk1.to_standalone_simplex_header(
            chain.latest_strong_beacon,
            chain.latest_strong_beacon_round,
            None,
        );
        header.epoch = 0;
        header.parent_digest = ByteArray::new(genesis_digest.as_ref().try_into().unwrap());
        let sblock1 = SimplexBlock {
            epoch: 0,
            view: 1,
            parent_view: 0,
            parent_digest: ByteArray::new(genesis_digest.as_ref().try_into().unwrap()),
            proposer_pk: ByteArray::new(*pk.as_array()),
            proposer_account: val_acct,
            height: 1,
            timestamp_unix_ms: 1_750_000_002_000,
            block_entropy: ByteArray::new(blk1.block_entropy),
            system_ops: vec![],
            txs: vec![],
            expected_block_state_root: ByteArray::new(blk1.block_state_root),
            expected_header_hash: ByteArray::new(blk1.header_hash()),
            randao_reveal: blk1.pos_seal.randao_reveal,
            next_randao_commit: blk1.pos_seal.next_randao_commit,
            latest_strong_beacon: ByteArray::new(chain.latest_strong_beacon),
            latest_strong_beacon_round: chain.latest_strong_beacon_round,
            settled_strong_beacon: None,
            chain_id: chain.chain_id.clone(),
            header: Some(header),
            canonical_sys_ops,
            canonical_txs,
            detached_witnesses: Some(witnesses),
        };
        let sdigest1 = sblock1.digest();
        archive_tx
            .unbounded_send(ArchiveRequest::SpeculativeRegister {
                prep_token: tok1,
                simplex_digest: sdigest1.as_ref().try_into().unwrap(),
                header_hash: blk1.header_hash(),
                height: blk1.height,
                encoded_block: None,
            })
            .unwrap();
        let cert1 = sign_single_cert(&scheme, &sblock1, sdigest1);
        let entry1 = FinalizedSimplexEntry {
            epoch: 0,
            view: 1,
            height: 1,
            digest: sdigest1,
            certified_digest: sdigest1,
            simplex_block: sblock1,
            ledger_block: blk1.clone(),
            encoded_certificate: cert1.encode().to_vec(),
            certificate: cert1,
        };
        archive_tx
            .unbounded_send(ArchiveRequest::Commit(Box::new(entry1), Box::new(delta1)))
            .unwrap();

        // Block #2 commits Block #1's header_hash into Block #2's `block_mmb_root`!
        let app_txs = {
            use fips204::traits::KeyGen;
            use rta_core::records::*;
            let (_, key) = fips204::ml_dsa_65::KG::keygen_from_seed(&[0x55; 32]);
            let sign = |nonce, action| {
                let id = u64::from(nonce != 1);
                let request = RecordRequest {
                    target: CollectionRef {
                        ns_owner: NamespaceOwner::Account { owner_account: val_acct },
                        collection_slug: "rpc".into(),
                        expected_instance_id: id,
                        expected_policy_seq: id,
                    },
                    projection: Default::default(), action,
                    read_collections: vec![], max_debit_gas: 200,
                };
                rta_core::chain_kernel::sign_passkey_tx_for_chain(
                    &chain.chain_id, val_acct, "val-0", nonce,
                    rta_core::chain_kernel::SystemPrimitivePayload::Records { request: Box::new(request) },
                    Some(&key), None,
                )
            };
            vec![
                sign(1, RecordAction::CreateAppCollection {
                    org_template: None,
                    mutation_mode: MutationMode::RevocableClaim,
                    bond_mode: BondAccountingMode::CollectionVault, vault_bond_gas: 100,
                }),
                sign(2, RecordAction::PutAppRecord { value: RecordInput {
                    record_key: vec![42].into(), expected_seq_no: 0, schema_id: [9; 32].into(),
                    expires_at_unix_ms: 0, attrs: vec![], body: vec![7; 200].into(),
                }}),
            ]
        };
        let prep2 = chain
            .prepare_simplex_block(
                val_acct,
                2,
                1_750_000_004_000,
                2,
                [0x34; 32],
                vec![],
                app_txs,
            )
            .unwrap();
        let (tx_p2, rx_p2) = commonware_utils::channel::oneshot::channel();
        archive_tx
            .unbounded_send(ArchiveRequest::SpeculativePrepare {
                parent_digest: sdigest1.as_ref().try_into().unwrap(),
                height: 2,
                delta: Box::new(prep2.state_delta().clone()),
                reply: tx_p2,
            })
            .unwrap();
        let (tok2, c2) = rx_p2.await.unwrap().unwrap();
        let (blk2, delta2) = chain
            .finalize_prepared_simplex_block(prep2, Some(c2))
            .unwrap();
        let (canonical_sys_ops, canonical_txs, witnesses) = blk2.split_canonical_body();
        let mut header = blk2.to_standalone_simplex_header(
            chain.latest_strong_beacon,
            chain.latest_strong_beacon_round,
            None,
        );
        header.epoch = 0;
        header.parent_digest = ByteArray::new(sdigest1.as_ref().try_into().unwrap());
        let sblock2 = SimplexBlock {
            epoch: 0,
            view: 2,
            parent_view: 1,
            parent_digest: ByteArray::new(sdigest1.as_ref().try_into().unwrap()),
            proposer_pk: ByteArray::new(*pk.as_array()),
            proposer_account: val_acct,
            height: 2,
            timestamp_unix_ms: 1_750_000_004_000,
            block_entropy: ByteArray::new(blk2.block_entropy),
            system_ops: vec![],
            txs: vec![],
            expected_block_state_root: ByteArray::new(blk2.block_state_root),
            expected_header_hash: ByteArray::new(blk2.header_hash()),
            randao_reveal: blk2.pos_seal.randao_reveal,
            next_randao_commit: blk2.pos_seal.next_randao_commit,
            latest_strong_beacon: ByteArray::new(chain.latest_strong_beacon),
            latest_strong_beacon_round: chain.latest_strong_beacon_round,
            settled_strong_beacon: None,
            chain_id: chain.chain_id.clone(),
            header: Some(header),
            canonical_sys_ops,
            canonical_txs,
            detached_witnesses: Some(witnesses),
        };
        let sdigest2 = sblock2.digest();
        archive_tx
            .unbounded_send(ArchiveRequest::SpeculativeRegister {
                prep_token: tok2,
                simplex_digest: sdigest2.as_ref().try_into().unwrap(),
                header_hash: blk2.header_hash(),
                height: blk2.height,
                encoded_block: None,
            })
            .unwrap();
        let cert2 = sign_single_cert(&scheme, &sblock2, sdigest2);
        let entry2 = FinalizedSimplexEntry {
            epoch: 0,
            view: 2,
            height: 2,
            digest: sdigest2,
            certified_digest: sdigest2,
            simplex_block: sblock2,
            ledger_block: blk2.clone(),
            encoded_certificate: cert2.encode().to_vec(),
            certificate: cert2,
        };
        archive_tx
            .unbounded_send(ArchiveRequest::Commit(Box::new(entry2), Box::new(delta2)))
            .unwrap();

        // Query RPC proofs from a blocking thread (`query_archive_blocking` requires non-async thread).
        let addr_clone = rpc_addr.clone();
        let gw_clone = gw_addr.clone();
        let sdigest1_bytes: [u8; 32] = sdigest1.as_ref().try_into().unwrap();
        let expected_entry_bytes = mtc_entry_bytes.clone();
        let (_, tx_fips_sk) =
            <fips204::ml_dsa_65::KG as fips204::traits::KeyGen>::keygen_from_seed(&[0x55; 32]);
        let res = std::thread::spawn(move || {
            for _ in 0..80 {
                let (code, _, _, body) = forward_http_once(
                    &addr_clone,
                    "GET",
                    "/rpc/status",
                    "",
                    &[],
                    Duration::from_secs(2),
                )
                .unwrap();
                assert_eq!(code, 200);
                let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
                if v["last_storage_commit"]["height"].as_u64() == Some(2) {
                    break;
                }
                std::thread::sleep(Duration::from_millis(10));
            }

            let pin = rta_core::light_client::compute_simplex_validator_set_digest(&[*pk.as_array()]);
            let trust = rta_core::light_client::SimplexVerifierTrust {
                pinned_validator_set_digest: Some(&pin),
                ..Default::default()
            };

            // Clients sign spending limits from this quote, through the gateway or directly.
            for (host, path) in [(&addr_clone, "/rpc/status"), (&gw_clone, "/chain/status")] {
                for fmt in [WireFormat::Json, WireFormat::Cbor] {
                    let (code, _, body) = http_get_with_accept(host, path, fmt.content_type());
                    assert_eq!(code, 200);
                    let status: rta_core::wire_codec::ValidatorStatusResponse =
                        fmt.decode(&body).unwrap();
                    assert_eq!(status.chain_id, chain_id_for_rpc);
                    let quote = status.gas_quote.unwrap();
                    assert_eq!(
                        quote.next_block_gas_price_urta,
                        rta_core::chain_kernel::INITIAL_GAS_MINT_RATE_URTA
                    );
                    assert_eq!(
                        (quote.threshold_x509(false), quote.threshold_x509(true)),
                        (
                            rta_core::chain_kernel::GAS_COST_THRESHOLD_X509,
                            rta_core::chain_kernel::GAS_COST_THRESHOLD_X509_SHORTLIVED
                        )
                    );
                }
            }

            // Fields the validator cannot know are omitted, never reported as zero.
            let (code, _, _, body) = forward_http_once(
                &addr_clone, "GET", &format!("/rpc/account/{val_acct}"), "", &[], Duration::from_secs(2),
            )
            .unwrap();
            assert_eq!(code, 200);
            let view: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert!(view["liquid_urta"].is_u64());
            for unknown in [
                "delegated_in_as_validator_urta",
                "pending_validator_rewards_urta",
                "pending_signer_rewards_urta",
            ] {
                assert!(view.get(unknown).is_none(), "{view}");
            }

            // 1. Self-verifying Account inclusion proof (both JSON and CBOR):
            for fmt in [WireFormat::Json, WireFormat::Cbor] {
                let (code, _, ct, _, _, body) = crate::gateway_edge::UpstreamKeepAlivePool::new()
                    .forward_http(
                        &addr_clone,
                        "GET",
                        &format!("/rpc/account/{val_acct}/proof"),
                        "",
                        fmt.content_type(),
                        &[],
                        Duration::from_secs(2),
                    )
                    .unwrap();
                assert_eq!(code, 200);
                assert_eq!(ct, fmt.content_type());
                let verified = rta_core::light_client::verify_account_proof_wire(
                    fmt,
                    &body,
                    Some(&val_acct),
                    &trust,
                )
                .unwrap();
                assert_eq!(verified.height, 2);
                assert!(verified.consensus_pk_pinned);
                assert_eq!(verified.account.unwrap().account_id, val_acct);
            }

            {
                use rta_core::records::{AppProof, AppQuery, AppRecordState};
                let query = AppQuery::parse(&format!("record/self:{val_acct}/rpc/2a/proof")).unwrap();
                let mut batch = vec![query.clone()];
                for i in 0u8..16 {
                    batch.push(AppQuery { key: Some(vec![i].into()), ..query.clone() });
                }
                let path = format!("{}?format=cbor", AppQuery::batch_path(&batch).unwrap());
                let (code, _, _, bytes) = forward_http_once(
                    &gw_clone, "GET", &path, "", &[], Duration::from_secs(5),
                ).unwrap();
                assert_eq!(code, 200);
                let bundle: AppProof = cbor2::from_slice(&bytes).unwrap();
                assert_eq!(bundle.paths.len(), 35);
                let mut truncated = bundle.clone();
                truncated.paths.pop();
                assert!(truncated.split_batch(&batch).is_err());
                let pieces = bundle.split_batch(&batch).unwrap();
                for (i, (q, proof)) in batch.iter().zip(pieces).enumerate() {
                    let view = proof.verify(q, &chain_id_for_rpc, &trust).unwrap();
                    assert_eq!(view.height, 2);
                    assert_eq!(view.formal.is_some(), i == 0);
                }
                for (host, suffix) in [(&gw_clone, "?format=cbor"), (&addr_clone, "")] {
                    let path = format!("{}{suffix}", query.path().unwrap());
                    let (code, _, _, bytes) = forward_http_once(
                        host, "GET", &path, "", &[], Duration::from_secs(3),
                    ).unwrap();
                    assert_eq!(code, 200);
                    let mut proof: AppProof = if suffix.is_empty() {
                        AppProof::from_json(&serde_json::from_slice(&bytes).unwrap()).unwrap()
                    } else { cbor2::from_slice(&bytes).unwrap() };
                    let view = proof.verify(&query, &chain_id_for_rpc, &trust).unwrap();
                    assert_eq!(view.state, Some(AppRecordState::Active));
                    assert_eq!(view.height, 2);
                    assert_eq!(view.formal.unwrap().body.len(), 200);
                    proof.paths.swap(1, 2);
                    assert!(proof.verify(&query, &chain_id_for_rpc, &trust).is_err());
                }
            }
            // 2. Certificate active inclusion proof (via stateless gateway!) + never-issued exclusion proof:
            for fmt in [WireFormat::Json, WireFormat::Cbor] {
                let (code, _, ct, _, _, body) = crate::gateway_edge::UpstreamKeepAlivePool::new()
                    .forward_http(
                        &gw_clone,
                        "GET",
                        &format!("/chain/cert/{}/proof", hex::encode(smt_key)),
                        "",
                        fmt.content_type(),
                        &[],
                        Duration::from_secs(2),
                    )
                    .unwrap();
                assert_eq!(code, 200);
                assert_eq!(ct, fmt.content_type());
                let cv: rta_core::light_client::CertProofResponse = fmt.decode(&body).unwrap();
                assert_eq!(cv.status, "active");
                assert_eq!(cv.record.as_ref().unwrap().subject_dn, "CN=rpc-proof.rta.network");
                let verified_cert = cv.proof.verify_entry(Some(&cert_state_key(&smt_key)), &trust).unwrap();
                assert_eq!(verified_cert.height, 2);
                assert!(verified_cert.entry.is_some());
            }

            let absent_key = cert_state_key(&[0xEE; 32]);
            for fmt in [WireFormat::Json, WireFormat::Cbor] {
                let (code, _, ct, _, _, body) = crate::gateway_edge::UpstreamKeepAlivePool::new()
                    .forward_http(
                        &gw_clone,
                        "GET",
                        &format!("/chain/state/proof/{}", hex::encode(absent_key)),
                        "",
                        fmt.content_type(),
                        &[],
                        Duration::from_secs(2),
                    )
                    .unwrap();
                assert_eq!(code, 200);
                assert_eq!(ct, fmt.content_type());
                let ev = rta_core::light_client::verify_state_proof_wire(
                    fmt,
                    &body,
                    Some(&absent_key),
                    &trust,
                )
                .unwrap();
                assert_eq!(ev.height, 2);
                assert!(ev.entry.is_none());
            }

            // 3. BlockMmb proof for historical Block #1 (`leaf_idx = 0`) anchored directly to
            //    certified Block #2's `block_summary.block_mmb_root_hex` (proxied via gateway!):
            for fmt in [WireFormat::Json, WireFormat::Cbor] {
                let (code, _, ct, _, _, body) = crate::gateway_edge::UpstreamKeepAlivePool::new()
                    .forward_http(
                        &gw_clone,
                        "GET",
                        "/chain/mmb/block/0/proof",
                        "",
                        fmt.content_type(),
                        &[],
                        Duration::from_secs(2),
                    )
                    .unwrap();
                assert_eq!(code, 200);
                assert_eq!(ct, fmt.content_type());
                let bv: AnchoredBlockMmbProofResponse = fmt.decode(&body).unwrap();
                assert!(bv.anchored_to_header_root);
                let sb = bv.simplex_block.as_ref().unwrap();
                let cert = MlDsa65Certificate::decode_cfg(
                    bv.certificate.as_ref().unwrap().to_vec(),
                    &1usize,
                )
                .unwrap();
                assert!(verify_finalization(&verifier_scheme, sb, sb.digest(), &cert));
                assert_eq!(
                    hex::encode(*bv.block_mmb_root),
                    bv.block_summary.as_ref().unwrap().block_mmb_root_hex,
                    "historical BlockMmb proof must anchor directly to certified head block header"
                );
                let b_root = Sha256Digest::from(*bv.block_mmb_root);
                let b_proof = crate::storage_engine::L1HeaderInclusionProof {
                    tree_size: bv.tree_size,
                    leaf_idx: 0,
                    proof_bytes: bv.proof,
                };
                assert!(StorageEngine::<cw_tokio::Context>::verify_mmb_inclusion(
                    &b_proof,
                    0,
                    &sdigest1_bytes,
                    &b_root
                ));
            }

            // 4. Dual-Track MtcTiledLogStore RFC 9162 subtree inclusion proof anchored to
            //    certified Block #2 `ct_mmb_root` + C2SP tlog-tiles entry bundle via gateway!
            for fmt in [WireFormat::Json, WireFormat::Cbor] {
                let (code, _, ct, _, _, body) = crate::gateway_edge::UpstreamKeepAlivePool::new()
                    .forward_http(
                        &gw_clone,
                        "GET",
                        "/chain/mmb/ct/0/proof?track=track-a",
                        "",
                        fmt.content_type(),
                        &[],
                        Duration::from_secs(2),
                    )
                    .unwrap();
                assert_eq!(code, 200);
                assert_eq!(ct, fmt.content_type());
                let ctv: AnchoredMtcInclusionProofResponse = fmt.decode(&body).unwrap();
                assert!(ctv.anchored_to_header_root);
                assert_eq!(
                    hex::encode(*ctv.ct_mmb_root),
                    ctv.block_summary.as_ref().unwrap().ct_mmb_root_hex
                );
                let ct_root = *ctv.ct_mmb_root;
                let reconstructed = AnchoredMtcInclusionProof {
                    anchor: CommitAnchor {
                        height: 2,
                        header_hash: ByteArray::new([0u8; 32]),
                        simplex_digest: ByteArray::new([0u8; 32]),
                        state_root: ByteArray::new([0u8; 32]),
                        block_mmb_leaves: 2,
                        block_mmb_root: ByteArray::new([0u8; 32]),
                        ct_mmb_leaves: 1,
                        ct_mmb_root: ByteArray::new(ct_root),
                    },
                    block_record: None,
                    pen: ctv.pen,
                    track: MtcCaTrack::TrackAPublicWebPki,
                    log_number: ctv.log_number,
                    leaf_idx: ctv.leaf_idx,
                    tree_size: ctv.tree_size,
                    track_root_hash: *ctv.track_root_hash,
                    sibling_track_log_number: ctv.sibling_track_log_number,
                    sibling_track_tree_size: ctv.sibling_track_tree_size,
                    sibling_track_root_hash: *ctv.sibling_track_root_hash,
                    historical_generations_digest: *ctv.historical_generations_digest,
                    historical_binding: None,
                    encoded_entry: ctv.encoded_entry.into_vec(),
                    inclusion_proof: ctv.inclusion_proof.into_vec(),
                };
                assert_eq!(reconstructed.encoded_entry, expected_entry_bytes);
                reconstructed.verify_against_ct_root(&ct_root).unwrap();
            }

            // Fetch C2SP tlog-tiles partial entry bundle directly through stateless gateway!
            let (tile_code, _, _, tile_body) = forward_http_once(
                &gw_clone,
                "GET",
                "/mtc/track-a/1/tile/entries/000.p/1",
                "",
                &[],
                Duration::from_secs(2),
            )
            .unwrap();
            assert_eq!(tile_code, 200);
            let mut expected_bundle = Vec::with_capacity(2 + expected_entry_bytes.len());
            expected_bundle.extend_from_slice(&(expected_entry_bytes.len() as u16).to_be_bytes());
            expected_bundle.extend_from_slice(&expected_entry_bytes);
            assert_eq!(tile_body, expected_bundle);

            let (bad_code, _, _, _) = forward_http_once(
                &gw_clone,
                "GET",
                "/chain/mmb/ct/0/proof?inactive_peaks=1",
                "",
                &[],
                Duration::from_secs(2),
            )
            .unwrap();
            assert_eq!(
                bad_code, 400,
                "inactive_peaks > 0 must be rejected with 400 Bad Request until headers commit it"
            );

            // 5. `[P0-2]` Simplex `/pki/tkd/keys*` & `POST /pki/tkd/derive` via stateless gateway!
            let (dir_code, _, _, dir_body) = forward_http_once(
                &gw_clone,
                "GET",
                "/pki/tkd/keys",
                "",
                &[],
                Duration::from_secs(2),
            )
            .unwrap();
            assert_eq!(dir_code, 200);
            let dir_json: serde_json::Value = serde_json::from_slice(&dir_body).unwrap();
            let (dir_h, verified_dir) = rta_core::light_client::verify_tkd_directory_json(
                &dir_json,
                &chain_id_for_rpc,
                2,
                &pin,
            )
            .unwrap();
            assert_eq!(dir_h, 2);
            assert_eq!(verified_dir.entries.len(), 1);
            assert_eq!(verified_dir.entries[0].master_key_id.as_slice(), k1_id);
            let (leg_code, _, _, leg_body) = forward_http_once(
                &gw_clone,
                "GET",
                &format!("/pki/tkd/keys/{}", hex::encode(legacy_k0_id)),
                "",
                &[],
                Duration::from_secs(2),
            )
            .unwrap();
            assert_eq!(leg_code, 200);
            let leg_json: serde_json::Value = serde_json::from_slice(&leg_body).unwrap();
            let (leg_h, verified_leg) = rta_core::light_client::verify_tkd_legacy_key_json(
                &leg_json,
                &chain_id_for_rpc,
                2,
                &pin,
                &legacy_k0_id,
            )
            .unwrap();
            assert_eq!(leg_h, 2);
            assert_eq!(verified_leg.master_key_id(), legacy_k0_id);

            let (k1_code, _, _, k1_body) = forward_http_once(
                &gw_clone,
                "GET",
                &format!("/pki/tkd/keys/{}", hex::encode(k1_id)),
                "",
                &[],
                Duration::from_secs(2),
            )
            .unwrap();
            assert_eq!(k1_code, 200);
            let k1_json: serde_json::Value = serde_json::from_slice(&k1_body).unwrap();
            let (k1_h, verified_rec, verified_mpk) =
                rta_core::light_client::verify_tkd_master_json(
                    &k1_json,
                    &chain_id_for_rpc,
                    2,
                    &pin,
                    &k1_id,
                )
                .unwrap();
            assert_eq!(k1_h, 2);
            assert_eq!(verified_rec.activated_epoch, 1);
            assert_eq!(verified_mpk.master_key_id(), k1_id);
            assert!(k1_json.get("simplex_block_cbor_hex").is_none());
            assert!(k1_json.get("mpkCborHex").is_none());
            assert!(k1_json["budget_proof"]["Simplex"].get("target_header").is_none());
            assert!(k1_json["directory_proof"]["Simplex"].get("target_header").is_none());
            let (k1_cbor_code, _, k1_cbor_ct, _, _, k1_cbor_body) =
                crate::gateway_edge::UpstreamKeepAlivePool::new()
                    .forward_http(
                        &gw_clone,
                        "GET",
                        &format!("/pki/tkd/keys/{}", hex::encode(k1_id)),
                        "",
                        "application/cbor",
                        &[],
                        Duration::from_secs(2),
                    )
                    .unwrap();
            assert_eq!((k1_cbor_code, k1_cbor_ct.as_str()), (200, "application/cbor"));
            let (k1_ch, k1_crec, _) = rta_core::light_client::verify_tkd_master_wire(
                WireFormat::Cbor,
                &k1_cbor_body,
                &chain_id_for_rpc,
                2,
                &trust,
                &k1_id,
            )
            .unwrap();
            assert_eq!(k1_ch, 2);
            assert_eq!(k1_crec.activated_epoch, 1);

            let (nf_code, _, _, _) = forward_http_once(
                &gw_clone,
                "GET",
                &format!("/pki/tkd/keys/{}", hex::encode([0xDD; 32])),
                "",
                &[],
                Duration::from_secs(2),
            )
            .unwrap();
            assert_eq!(nf_code, 404);

            let derive_payload =
                rta_core::chain_kernel::SystemPrimitivePayload::DeriveTkdByKey {
                    app_read_deps: vec![],
                    master_key_id: ByteArray::new(k1_id),
                    scope: rta_core::pq_tkd::TkdIdentityScope::TimeLockUnixSec {
                        unlock_unix_secs: 1_750_000_600,
                    },
                    sub_identity: String::new(),
                    transport: rta_core::pq_tkd::TransportKeyRef::PublicDeterministic,
                };
            let derive_tx = rta_core::chain_kernel::sign_passkey_tx_for_chain(
                &chain_id_for_rpc,
                val_acct,
                "val-0",
                1,
                derive_payload,
                Some(&tx_fips_sk),
                None,
            );
            let derive_cbor = cbor2::to_canonical_vec(&derive_tx).unwrap();
            let (drv_code, _, _, drv_body) = forward_http_once(
                &gw_clone,
                "POST",
                "/pki/tkd/derive",
                "application/cbor",
                &derive_cbor,
                Duration::from_secs(2),
            )
            .unwrap();
            assert_eq!(
                drv_code,
                202,
                "POST /pki/tkd/derive failed: {}",
                String::from_utf8_lossy(&drv_body)
            );

            // `[P2-9]`: Direct `SignedPasskeyTx` JSON is routed properly through stateless gateway,
            // while non-`DeriveTkdByKey` transactions are rejected with 400 on BOTH gateway & validator!
            let derive_json = WireFormat::Json.encode(&derive_tx).unwrap();
            let (drv_json_code, _, drv_json_ct, drv_json_body) = forward_http_once(
                &gw_clone,
                "POST",
                "/pki/tkd/derive",
                "application/json",
                &derive_json,
                Duration::from_secs(2),
            )
            .unwrap();
            assert_eq!(
                drv_json_code,
                202,
                "POST /pki/tkd/derive JSON failed: {}",
                String::from_utf8_lossy(&drv_json_body)
            );
            assert_eq!(drv_json_ct, "application/json");

            let wrong_tx = rta_core::chain_kernel::sign_passkey_tx_for_chain(
                &chain_id_for_rpc,
                val_acct,
                "val-0",
                2,
                rta_core::chain_kernel::SystemPrimitivePayload::TransferGas {
                    to: val_acct,
                    amount: 1,
                },
                Some(&tx_fips_sk),
                None,
            );
            let wrong_cbor = cbor2::to_canonical_vec(&wrong_tx).unwrap();
            for target in [&gw_clone, &addr_clone] {
                let (bad_drv_code, _, _, _) = forward_http_once(
                    target,
                    "POST",
                    "/pki/tkd/derive",
                    "application/cbor",
                    &wrong_cbor,
                    Duration::from_secs(2),
                )
                .unwrap();
                assert_eq!(
                    bad_drv_code, 400,
                    "POST /pki/tkd/derive must reject non-DeriveTkdByKey txs on {target}"
                );
            }
        });
        res.join().unwrap();
    });

    gw.shutdown();
    rpc.shutdown();
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[test]
fn http_bare_lf_smuggling_cbor_batch_precheck_and_rpc_recovery_gate() {
    use std::io::{Read, Write};

    // 1. `check_cbor_array_max_len` rejects a 1,000,000-element CBOR array header (`0x9a 0x000f4240`)
    //    in `O(1)` before any Vec allocation!
    let million_hdr = [0x9au8, 0x00, 0x0f, 0x42, 0x40];
    assert_eq!(
        crate::validator_rpc::check_cbor_array_max_len(&million_hdr, 64),
        Err(Some(1_000_000))
    );
    let ok_hdr = [0x82u8, 0x01, 0x02];
    assert_eq!(
        crate::validator_rpc::check_cbor_array_max_len(&ok_hdr, 64),
        Ok(2)
    );

    // 2. Boot a real `spawn_validator_rpc_server` with `rpc_ready = false`:
    let sk = MlDsa65PrivateKey::from_seed_bytes([0x66; 32]);
    let pk = sk.public_key();
    let participants: Set<MlDsa65PublicKey> = [pk.clone()].into_iter().try_collect().unwrap();
    let val_acct = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, pk.as_array(), 0);
    let template = GenesisTemplate::deterministic(
        "rta-rpc-gate-test",
        0x9292,
        1_750_000_000_000,
        BTreeMap::from([(pk.clone(), val_acct)]),
    );
    let scheme =
        MlDsa65SimplexScheme::signer(b"RTA-SIMPLEX-V1", participants, sk).unwrap();
    let state = Arc::new(Mutex::new(ConsensusState::new(template, scheme)));
    state.lock().unwrap().set_rpc_ready(false);

    let rpc = spawn_validator_rpc_server(
        "127.0.0.1:0".parse().unwrap(),
        Arc::clone(&state),
        pk,
        None,
    )
    .unwrap();
    let addr = rpc.local_addr.to_string();

    // While `rpc_ready == false`, BOTH `/health` and `/rpc/status` return `503 Service Unavailable`!
    let (h_code, _, _, h_body) =
        forward_http_once(&addr, "GET", "/health", "application/json", b"", Duration::from_secs(2))
            .unwrap();
    assert_eq!(h_code, 503, "recovering validator /health must return 503: {}", String::from_utf8_lossy(&h_body));
    let (s_code, _, _, s_body) = forward_http_once(
        &addr,
        "GET",
        "/rpc/status",
        "application/json",
        b"",
        Duration::from_secs(2),
    )
    .unwrap();
    assert_eq!(s_code, 503, "recovering validator /rpc/status must return 503: {}", String::from_utf8_lossy(&s_body));

    // Flip `rpc_ready = true`: `/health` immediately becomes `200 OK`!
    state.lock().unwrap().set_rpc_ready(true);
    let (h_ok, _, _, _) =
        forward_http_once(&addr, "GET", "/health", "application/json", b"", Duration::from_secs(2))
            .unwrap();
    assert_eq!(h_ok, 200);

    // Oversized CBOR array header (`1,000,000` elements in 5 bytes) on `/rpc/tx/batch` returns `413` immediately!
    let (b_code, _, _, b_body) = forward_http_once(
        &addr,
        "POST",
        "/rpc/tx/batch",
        "application/cbor",
        &million_hdr,
        Duration::from_secs(2),
    )
    .unwrap();
    assert_eq!(b_code, 413, "oversized CBOR array header must fail closed with 413: {}", String::from_utf8_lossy(&b_body));

    // Bare `\n` header smuggling attempt (`Accept: application/json\nX-Injected: 1\r\n`) returns `400 Bad Request`!
    let mut raw_conn = TcpStream::connect(rpc.local_addr).unwrap();
    raw_conn
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    raw_conn
        .write_all(
            b"GET /health HTTP/1.1\r\nHost: localhost\r\nAccept: application/json\nX-Smuggled: evil\r\nConnection: close\r\n\r\n",
        )
        .unwrap();
    let mut resp = String::new();
    raw_conn.read_to_string(&mut resp).unwrap();
    assert!(
        resp.starts_with("HTTP/1.1 400 "),
        "bare LF inside HTTP header must be rejected with 400, got: {resp}"
    );

    rpc.shutdown();
}

#[test]
fn validator_rpc_account_lookup_falls_back_to_archive_when_paged_and_evicted() {
    use commonware_utils::channel::fallible::OneshotExt as _;
    use futures::StreamExt;
    use rta_core::chain_kernel::{PasskeyAccountState, PasskeyCredential};

    let sk = MlDsa65PrivateKey::from_seed_bytes([0x69; 32]);
    let pk = sk.public_key();
    let participants = [pk.clone()].into_iter().try_collect().unwrap();
    let val_acct = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, pk.as_array(), 0);
    let template = GenesisTemplate::deterministic(
        "rta-paged-acct-rpc",
        0x9393,
        1_750_000_000_000,
        BTreeMap::from([(pk.clone(), val_acct)]),
    );
    let scheme =
        MlDsa65SimplexScheme::signer(b"RTA-SIMPLEX-V1", participants, sk).unwrap();
    let mut paged_chain = template
        .instantiate_chain(&template.genesis_snapshot)
        .unwrap();
    let now = paged_chain.last_block_timestamp_ms;
    paged_chain.enable_paged_row_cache(1024, true, false);
    let genesis_digest = template.genesis_digest();
    let mut st = ConsensusState::new(template, scheme);
    st.restore_checkpoint_chain(genesis_digest, paged_chain);
    let state = Arc::new(Mutex::new(st));

    let cold_pk = MlDsa65PrivateKey::from_seed_bytes([0x7A; 32]).public_key();
    let cold_acct_id =
        derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, cold_pk.as_array(), 9);
    let cold_state = PasskeyAccountState {
        account_id: cold_acct_id,
        credentials: BTreeMap::from([(
            "cold-k".into(),
            PasskeyCredential {
                webauthn_rp_id_sha256: None,
                cred_id: "cold-k".into(),
                alg: CosePasskeyAlg::MlDsa65PostQuantum,
                public_key_bytes: ByteBuf::from(cold_pk.as_array().to_vec()),
            },
        )]),
        pq_lock: true,
        key_epoch: 1,
        tx_nonce: 7,
        liquid_urta: 100,
        minted_gas: 5,
        received_gas: 2,
        locked_storage_gas: 0,
        locked_governance_gas: 0,
        inline_pq_auth_anchor: None,
        stake: None,
        vesting: Some(Box::new(rta_core::stake::VestingSchedule {
            initial_locked_urta: 80,
            start_unix_ms: now - 1_000,
            cliff_unix_ms: now,
            end_unix_ms: now + 1_000,
        })),
        recovery: None,
        validator_consensus: None,
    };
    let (arch_tx, mut arch_rx) = futures::channel::mpsc::unbounded();
    let worker = std::thread::spawn(move || {
        let req = futures::executor::block_on(arch_rx.next()).unwrap();
        let ArchiveRequest::AuthAccountsAt(height, ids, reply) = req else {
            panic!("expected AuthAccountsAt");
        };
        assert_eq!(height, 0);
        assert_eq!(ids, vec![cold_acct_id]);
        reply.send_lossy(Some(vec![(cold_acct_id, Some(cold_state))]));
    });

    let rpc = spawn_validator_rpc_server(
        "127.0.0.1:0".parse().unwrap(),
        Arc::clone(&state),
        pk,
        Some(arch_tx),
    )
    .unwrap();
    let addr = rpc.local_addr.to_string();
    let path = format!("/rpc/account/{}", cold_acct_id.to_base64url());
    let (code, _, _, body) =
        forward_http_once(&addr, "GET", &path, "application/json", b"", Duration::from_secs(2))
            .unwrap();
    assert_eq!(code, 200, "cold paged account must resolve from archive: {}", String::from_utf8_lossy(&body));
    let view: rta_core::wire_codec::ChainAccountView = serde_json::from_slice(&body).unwrap();
    assert_eq!(view.account_id, cold_acct_id);
    assert_eq!(view.tx_nonce, 7);
    assert_eq!(view.spendable_liquid_urta, Some(60));
    assert_eq!(view.total_gas, 7);

    worker.join().unwrap();
    rpc.shutdown();
}
