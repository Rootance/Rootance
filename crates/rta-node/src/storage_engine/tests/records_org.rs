//! Exercise the actual threshold proof producer, Current verifier and holder policy.
use super::*;
use fips204::traits::Signer;
use rta_core::{records::*, x509::CertProfile};

#[test]
fn records_org_holder_requires_three_current_proofs_and_independent_tbs() {
    deterministic::Runner::seeded(0x90DB_C003).start(|context| async move {
        let mut chain = make_small_chain(49);
        let mut users = Vec::new();
        for seed in 1..=7 {
            let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&[seed; 32]);
            let pk = pk.into_bytes();
            let alg = CosePasskeyAlg::MlDsa65PostQuantum;
            let account = derive_account_id(alg, &pk, 0);
            chain
                .apply_system_op(SystemOp::RegisterAccount {
                    account,
                    add_bond_urta: 100 * MICRO_RTA,
                    add_liquid_urta: 100 * MICRO_RTA,
                    credential: PasskeyCredential {
                        webauthn_rp_id_sha256: None,
                        cred_id: "pq".into(),
                        alg,
                        public_key_bytes: pk.to_vec().into(),
                    },
                    derivation_nonce: 0,
                    pq_lock: true,
                })
                .unwrap();
            chain
                .apply_system_op(SystemOp::FaucetCredit {
                    account,
                    opening: None,
                    add_bond_urta: 0,
                    add_liquid_urta: 0,
                    add_gas: 500,
                })
                .unwrap();
            users.push((account, pk, sk));
        }
        let ra = users[0].0;
        let corp = users[1].0;
        let slot = ThresholdKeySlot::Ica;
        chain.clear_genesis_system_ops();
        let reveal =
            rta_core::chain_kernel::derive_randao_step(&[11; 32], &chain.chain_id, ra, 0).0;
        let commit = rta_core::chain_kernel::compute_randao_commit(&chain.chain_id, ra, 0, &reveal);
        chain
            .accounts
            .get_mut(&ra)
            .unwrap()
            .set_randao_commit(commit);
        chain.committee_epochs.insert(
            slot,
            CommitteeEpochState {
                key_slot: slot,
                epoch: 1,
                threshold: 2,
                public_key_bytes: chain.ica_transcript.pk_bytes.to_vec().into(),
                members: (1..=3).map(|i| (i, users[i as usize + 1].0)).collect(),
                share_commitments: (1..=3).map(|i| (i, [i as u8; 32].into())).collect(),
                transport_keys: Default::default(),
                pending_reshare: None,
                pairwise_seed_commitments: Default::default(),
                pair_versions: Default::default(),
                active_signing_disputes: Default::default(),
            },
        );
        chain.threshold_accounting.signed_genesis = true;
        chain.threshold_accounting.ceremonies.insert(
            slot,
            rta_core::threshold::CeremonyState {
                active_epoch: 1,
                sequence: 1,
                passed_rotation: None,
            },
        );
        // A non-base live quote distinguishes both client defaults from a hardcoded fee.
        chain.gas_rate.window_x509_gas_consumed = 15_000;
        let mut s = chain.export_ledger_snapshot();
        s.schedule_records(1).unwrap();
        s.schedule_records_q1(1).unwrap();
        s.schedule_records_q2(1, false).unwrap();
        s.schedule_records_q3(
            1,
            ra,
            std::array::from_fn(|i| users[2 + i].0),
            &[RaGrant {
                slug: "docs-ra".into(),
                operator: ra,
                tier_mask: TIER_OV_CODE_SIGNING,
                global: true,
                expires_at_unix_ms: 0,
                body: RaAccreditationBody {
                    accredited_countries_iso2: vec![],
                    audit_framework_label: "Test".into(),
                    cps_document_sha256: [1; 32].into(),
                    audit_seal_sha256: [2; 32].into(),
                },
            }],
            &[],
        )
        .unwrap();
        let pins = s.records.unwrap().q3;
        chain.restore_ledger_snapshot(s).unwrap();
        let mut store = StorageEngine::open_simulation(context.child("q3"), "records-org")
            .await
            .unwrap();
        let mut parent = [0x35; 32];
        store.seed_genesis_if_empty(&chain, parent).await.unwrap();
        let template = OrgTemplate::new("docs-ra".into());
        let table = CollectionRef {
            ns_owner: NamespaceOwner::Account { owner_account: ra },
            collection_slug: ORG_CLAIMS.into(),
            expected_instance_id: 3,
            expected_policy_seq: 1,
        };
        let request = |action, create| {
            let mut r = RecordRequest {
                target: table.clone(),
                action,
                projection: Default::default(),
                read_collections: vec![accreditation_ref()],
                max_debit_gas: 200,
            };
            r.projection
                .read_deps
                .push(template.ra_key().unwrap().into());
            if create {
                r.target.expected_instance_id = 0;
                r.target.expected_policy_seq = 0;
            } else {
                r.projection.co_signers.push(AccountCoSignerClaim {
                    account: corp,
                    cred_id: "pq".into(),
                });
            }
            sign_passkey_tx(
                ra,
                "pq",
                if create { 1 } else { 2 },
                SystemPrimitivePayload::Records {
                    request: Box::new(r),
                },
                Some(&users[0].2),
                None,
            )
        };
        let create = request(
            RecordAction::CreateAppCollection {
                mutation_mode: MutationMode::RevocableClaim,
                bond_mode: BondAccountingMode::CollectionVault,
                vault_bond_gas: 40,
                org_template: Some(template.clone()),
            },
            true,
        );
        let dn = VerifiedOrgSubjectDn {
            organization_name: "Software".into(),
            country_iso2: (*b"US").into(),
            state_or_province: None,
            locality_name: Some("Austin".into()),
            registration_number: None,
            business_category: None,
            jurisdiction_country_iso2: None,
            jurisdiction_state_or_province: None,
            jurisdiction_locality_name: None,
            lei: None,
        };
        let key = b"release".to_vec();
        let record_key = table.record_key(FORMAL_SLOT, &key).unwrap();
        let old = store.prove_state_key(&record_key).await.unwrap().1;
        let value = dn
            .claim(
                key.clone().into(),
                0,
                corp,
                TIER_OV_CODE_SIGNING,
                [3; 32],
                50_000_000,
            )
            .unwrap();
        let mut put = request(RecordAction::PutAppRecord { value }, false);
        put.record_witness = Some(RecordAuthWitnessBundle {
            recovery_pops: vec![],
            co_signatures: vec![users[1]
                .2
                .try_sign_with_seed(&[1; 32], &put.signing_digest(), ACCOUNT_SIGNATURE_CONTEXT)
                .unwrap()
                .to_vec()
                .into()],
            raw_witnesses: vec![],
        });
        let mut first_header = None;
        for h in 1..=2 {
            let txs = if h == 1 {
                vec![create.clone(), put.clone()]
            } else {
                let Some(AppValue::Record(v)) = chain.app_row(&record_key) else {
                    panic!()
                };
                let input = OrgClaimInputRef {
                    ra_slug: template.ra_slug.clone(),
                    org_claims: table.clone(),
                    accreditation_ref: accreditation_ref(),
                    claim_key: key.clone().into(),
                    claim_seq_no: 1,
                    tier_code: TIER_OV_CODE_SIGNING,
                    claim_digest: claim_digest(&v.record).unwrap(),
                };
                let mut paths = Vec::new();
                for (table, key) in [
                    (&input.accreditation_ref, input.ra_slug.as_bytes()),
                    (&input.org_claims, input.claim_key.as_slice()),
                ] {
                    for k in [
                        table.key().unwrap(),
                        table.record_key(0, key).unwrap(),
                        table.record_key(1, key).unwrap(),
                    ] {
                        let (_, proof) = store.prove_state_key(&k).await.unwrap();
                        paths.push(AppProofPath::Qmdb(proof.to_qmdb_proof()));
                    }
                }
                let cli_tx =
                    client_order_quotes(&chain, corp, &input, first_header.take().unwrap(), paths);
                vec![cli_tx.unwrap_or_else(|| {
                    sign_passkey_tx(
                        corp,
                        "pq",
                        1,
                        SystemPrimitivePayload::RequestThresholdX509Cert {
                            org_claim_ref: Some(input),
                            validity_days_override: Some(45),
                            profile: CertProfile::EndEntityCodeSigning,
                            dns_sans: vec![],
                            email_sans: vec![],
                            uri_sans: vec![format!("rta://{corp}/release")],
                            common_name: String::new(),
                            subject_pk: users[1].1.into(),
                            dacme_attestations: vec![],
                            shortlived: true,
                            max_gas: 640,
                        },
                        Some(&users[1].2),
                        None,
                    )
                })]
            };
            let prepared = chain
                .prepare_simplex_block_with_randao(
                    ra,
                    h,
                    h * 2000,
                    h,
                    [9; 32],
                    Some(rta_core::chain_kernel::derive_randao_step(
                        &[11; 32],
                        &chain.chain_id,
                        ra,
                        h - 1,
                    )),
                    vec![],
                    txs,
                )
                .unwrap();
            let (token, roots) = store
                .prepare_speculative_block(parent, h, prepared.state_delta())
                .await
                .unwrap();
            let (block, delta) = chain
                .finalize_prepared_simplex_block(prepared, Some(roots))
                .unwrap();
            let mut header = block.to_standalone_simplex_header([0; 32], 0, None);
            header.parent_header_log_root = ByteArray::new(store.header_log().root_hash());
            let digest = header.simplex_digest();
            if h == 1 {
                first_header = Some(header.clone());
            }
            store
                .register_speculative_block(token, digest, block.header_hash())
                .unwrap();
            store
                .commit_block(
                    FinalizedBlockArchive {
                        ledger_block: &block,
                        simplex_digest: digest,
                        simplex_block: b"q3",
                        certificate: b"cert",
                        certified_digest: digest,
                    },
                    &delta,
                )
                .await
                .unwrap();
            parent = digest;
        }
        let call = chain
            .pending_syscalls
            .iter()
            .find(|call| {
                call.execution()
                    .and_then(|e| e.spec.as_ref())
                    .is_some_and(|spec| spec.org_claim_ref.is_some())
            })
            .unwrap();
        let spec = call.execution().unwrap().spec.as_ref().unwrap();
        let global = store.get_global_economics().await.unwrap().unwrap();
        let (height, mut proofs) = store
            .threshold_proofs(slot, call.call_id(), None)
            .await
            .unwrap();
        let head = |schedule| {
            crate::authorization::VerifiedHead::for_app_proof_test(
                chain.export_genesis_static_anchor(),
                schedule,
                height,
                *store.commit_anchor().unwrap().state_root,
            )
        };
        assert!(head(None).check_org_order(call, &global, &proofs).is_err());
        let head = head(pins);
        head.check_bundle(slot, call.call_id(), &proofs).unwrap();
        head.check_org_order(call, &global, &proofs).unwrap();
        for k in spec
            .org_claim_ref
            .as_ref()
            .unwrap()
            .input()
            .state_keys()
            .unwrap()
        {
            let prior = proofs.remove(&k).unwrap();
            assert!(head.check_org_order(call, &global, &proofs).is_err());
            proofs.insert(k, prior);
        }
        proofs.insert(record_key, old);
        assert!(head.check_org_order(call, &global, &proofs).is_err());
        let keys = BTreeMap::from([(1, users[2].1)]);
        let verify = |s: &rta_core::orders::AuthorizedOrderSpec| {
            crate::local_tbs::verify_order_policy(call, s, height, 4, &keys, &[])
        };
        verify(spec).unwrap();
        let mut changed = spec.clone();
        changed.validity_days = if spec.validity_days == 45 { 90 } else { 45 };
        assert!(certificate_gas_in_range(changed.validity_days, call.paid_gas()).unwrap());
        assert!(verify(&changed).unwrap_err().contains("authorized order"));
        let mut changed = spec.clone();
        changed
            .org_claim_ref
            .as_mut()
            .unwrap()
            .verified_dn
            .organization_name = "Injected".into();
        assert!(verify(&changed).is_err());
    })
}

fn client_order_quotes(
    chain: &Chain,
    subscriber: AccountId,
    input: &OrgClaimInputRef,
    header: rta_core::block::SimplexHeader,
    paths: Vec<AppProofPath>,
) -> Option<rta_core::chain_kernel::SignedPasskeyTx> {
    use crate::{
        consensus_node::{ConsensusState, GenesisTemplate},
        gateway_edge::{forward_http_once, spawn_gateway_edge_server, GatewayEdgeConfig},
        mldsa_scheme::{default_simplex_namespace, MlDsa65PrivateKey, MlDsa65SimplexScheme},
        validator_rpc::{spawn_validator_rpc_server, write_http_response},
    };
    use commonware_cryptography::Signer as _;
    use commonware_utils::TryCollect;
    use rta_core::{
        light_client::{SimplexProofAuthCbor, SimplexVerifierTrust, TrustedLandmarkAnchor},
        x509::*,
    };
    use std::{
        io::{BufRead, BufReader},
        net::TcpListener,
        sync::Mutex,
        time::Duration,
    };

    let sk = MlDsa65PrivateKey::from_seed_bytes([11; 32]);
    let pk = sk.public_key();
    let scheme = MlDsa65SimplexScheme::signer(
        default_simplex_namespace(),
        [pk.clone()].into_iter().try_collect().unwrap(),
        sk,
    )
    .unwrap();
    let template = GenesisTemplate {
        chain_id: chain.chain_id.clone(),
        genesis_unix_ms: chain.genesis_unix_ms,
        ica_transcript: Arc::new(chain.ica_transcript.clone()),
        tkd_mpk: Arc::new(chain.tkd_mpk.clone()),
        genesis_snapshot: chain.export_ledger_snapshot(),
        validator_accounts: BTreeMap::new(),
        trust: None,
    };
    let state = Arc::new(Mutex::new(ConsensusState::new(template, scheme)));
    let bind = "127.0.0.1:0".parse().unwrap();
    let rpc = spawn_validator_rpc_server(bind, state.clone(), pk, None).unwrap();
    let gw = spawn_gateway_edge_server(GatewayEdgeConfig {
        bind_addr: bind,
        public_base_url: String::new(),
        upstream_validators: vec![rpc.local_addr.to_string()],
        acme_upstream: None,
        upstream_timeout: Duration::from_secs(10),
    })
    .unwrap();
    let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&[2; 32]);
    let uri = format!("rta://{subscriber}/release");
    let san = der_seq(&[
        der_oid(OID_EXT_SAN),
        der_octet_string(&der_seq(&[der_tlv(0x86, uri.as_bytes())])),
    ]);
    let ext = der_seq(&[
        der_oid(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 9, 14]),
        der_set(&[der_seq(&[san])]),
    ]);
    let dn = DistinguishedName {
        country: "US".into(),
        organization: "CSR".into(),
        common_name: uri,
    };
    let info = der_seq(&[
        der_uint_u64(0),
        dn.to_der(),
        encode_spki_ml_dsa_65(&pk.clone().into_bytes()),
        der_tlv(0xa0, &ext),
    ]);
    let sig = sk.try_sign_with_seed(&[3; 32], &info, b"").unwrap();
    let csr = der_seq(&[info, alg_id_ml_dsa_65(), der_bit_string(&sig, 0)]);

    // Serve the real QMDB batch at the pinned first header and the validator's live status.
    let pins = BTreeMap::from([(
        1,
        TrustedLandmarkAnchor {
            chain_id: chain.chain_id.clone(),
            landmark_id: 1,
            tree_size: 1,
            post_header_log_root: header.header_leaf_hash().into(),
        },
    )]);
    let proof = AppProof {
        paths,
        anchor: AppAnchor::Simplex {
            header: Box::new(header),
            auth: Box::new(SimplexProofAuthCbor::Landmark {
                landmark_id: 1,
                landmark_tree_size: 1,
                inclusion_proof: vec![].into(),
            }),
        },
    };
    let listener = TcpListener::bind(bind).unwrap();
    let client = rta_records::LocalClient {
        addr: listener.local_addr().unwrap(),
        chain_id: &chain.chain_id,
        trust: SimplexVerifierTrust {
            trusted_landmarks: Some(&pins),
            ..Default::default()
        },
    };
    let (code, _, _, status) = forward_http_once(
        &rpc.local_addr.to_string(),
        "GET",
        "/rpc/status?format=cbor",
        "",
        &[],
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(code, 200);
    let server = std::thread::spawn(move || {
        for (prefix, body) in [
            ("GET /chain/app/batch/", proof.response(true).unwrap()),
            ("GET /chain/status", status),
        ] {
            let (mut socket, _) = listener.accept().unwrap();
            let mut lines = BufReader::new(&socket).lines();
            assert!(lines.next().unwrap().unwrap().starts_with(prefix));
            while !lines.next().unwrap().unwrap().is_empty() {}
            write_http_response(&mut socket, 200, "OK", "application/cbor", &body);
        }
    });
    let order = client
        .organization_order(
            subscriber,
            input.clone(),
            1,
            "ov-code-signing",
            &csr,
            vec![],
        )
        .unwrap();
    server.join().unwrap();
    assert!(matches!(
        order,
        SystemPrimitivePayload::RequestThresholdX509Cert { max_gas: 180, .. }
    ));

    // Also exercise the actual CLI binary when the operator E2E suite is selected.
    if let Some(bin) = std::env::var_os("RTA_E2E_BIN_DIR") {
        let cli = std::path::PathBuf::from(bin)
            .join("rta-cli")
            .canonicalize()
            .unwrap();
        let dir = std::env::temp_dir().join(format!("rta-org-cli-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let key = serde_json::json!({"version":5,"cred_id":"pq","alg":"ML-DSA-65","account_id":subscriber.to_string(),
           "derivation_nonce":"0","public_key":hex::encode(pk.into_bytes()),"secret_key":hex::encode(sk.into_bytes()),"jwk":{"kty":"AKP"}});
        std::fs::write(dir.join("key.json"), key.to_string()).unwrap();
        std::fs::write(dir.join("csr.der"), csr).unwrap();
        std::fs::write(
            dir.join("claim.cbor"),
            cbor2::to_canonical_vec(input).unwrap(),
        )
        .unwrap();
        let result = std::process::Command::new(cli)
            .current_dir(&dir)
            .args([
                "ov-ev",
                "request-cert",
                "--chain-id",
                &chain.chain_id,
                "--key",
                "key.json",
                "--claim-ref",
                "claim.cbor",
                "--profile",
                "ov-code-signing",
                "--csr-der",
                "csr.der",
                "--cbor",
                "--url",
                &format!("http://{}", gw.local_addr),
            ])
            .output()
            .unwrap();
        std::fs::remove_dir_all(dir).unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        let tx = state
            .lock()
            .unwrap()
            .drain_micro_batch_outbox(1)
            .pop()
            .unwrap();
        assert_eq!(tx.payload, order);
        return Some(tx);
    }
    None
}
