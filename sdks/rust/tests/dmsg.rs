//! One isolated, signed HTTP flow through the existing gateway and the portable verifier.
use fips204::{
    ml_dsa_65,
    traits::{KeyGen, SerDes, Signer},
};
use rta_core::{
    acme_server::start_cached_test_rta_acme_cluster,
    block::StoredCanonicalBlock,
    chain_kernel::{
        derive_account_id, sign_account_registration_pop, sign_passkey_tx_for_chain, AccountId,
        CosePasskeyAlg, FaucetAccountOpening, PasskeyCredential, Chain,
        SignedPasskeyTx, SystemPrimitivePayload, MICRO_RTA,
    },
    light_client::SimplexVerifierTrust,
    records::*,
    system_ops::SystemOp,
};
use rta_records::{dmsg::*, *};
use std::time::Instant;

struct User(AccountId, ml_dsa_65::PrivateKey);

fn fund(c: &mut Chain, seed: u8) -> User {
    let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&[seed; 32]);
    let pk = pk.into_bytes();
    let alg = CosePasskeyAlg::MlDsa65PostQuantum;
    let account = derive_account_id(alg, &pk, 0);
    let pop = sign_account_registration_pop(&c.chain_id, account, 0, "k", true, Some(&sk), None);
    let opening = FaucetAccountOpening {
        credential: PasskeyCredential {
            webauthn_rp_id_sha256: None,
            cred_id: "k".into(),
            alg,
            public_key_bytes: pk.to_vec().into(),
        },
        derivation_nonce: 0,
        pq_lock: true,
        pop_cose_sign1: pop.into(),
    };
    c.apply_system_op(SystemOp::FaucetCredit {
        account,
        opening: Some(opening),
        add_bond_urta: 20 * MICRO_RTA,
        add_liquid_urta: 100 * MICRO_RTA,
        add_gas: 1000,
    })
    .unwrap();
    User(account, sk)
}

fn sign(
    chain: &str,
    who: &User,
    nonce: u64,
    mut r: RecordRequest,
    co: Option<&User>,
    device: Option<(&Device, &ml_dsa_65::PrivateKey)>,
) -> SignedPasskeyTx {
    if let Some(other) = co {
        r.projection.co_signers.push(AccountCoSignerClaim {
            account: other.0,
            cred_id: "k".into(),
        });
    }
    if let Some((d, _)) = device {
        r.projection.raw_signers.push(d.raw_claim());
    }
    let mut tx = sign_passkey_tx_for_chain(
        chain,
        who.0,
        "k",
        nonce,
        SystemPrimitivePayload::Records {
            request: Box::new(r),
        },
        Some(&who.1),
        None,
    );
    let digest = tx.signing_digest();
    let mut w = RecordAuthWitnessBundle::default();
    if let Some(other) = co {
        w.co_signatures.push(
            other
                .1
                .try_sign_with_seed(&[4; 32], &digest, ACCOUNT_SIGNATURE_CONTEXT)
                .unwrap()
                .to_vec()
                .into(),
        );
    }
    if let Some((d, key)) = device {
        w.raw_witnesses.push(RawKeyWitness {
            public_key: d.pq_signing.clone(),
            signature: key
                .try_sign_with_seed(&[6; 32], &digest, RAW_SIGNATURE_CONTEXT)
                .unwrap()
                .to_vec()
                .into(),
        });
    }
    if co.is_some() || device.is_some() {
        tx.record_witness = Some(w)
    }
    let (entry, w) = tx.split_witness();
    assert_eq!(entry.tx_id(), digest);
    assert_eq!(entry.reattach_witness(&w).unwrap(), tx);
    tx
}

fn proof(client: &LocalClient, query: &AppQuery) -> AppProof {
    let t = Instant::now();
    let bytes = client.proof(query, true).unwrap();
    let p: AppProof = cbor2::from_slice(&bytes).unwrap();
    let json = client.proof(query, false).unwrap();
    let alt = AppProof::from_json(&serde_json::from_slice(&json).unwrap()).unwrap();
    assert_eq!(alt, p);
    let view = p.verify(query, client.chain_id, &client.trust).unwrap();
    eprintln!(
        "view={:?} cbor={} json={} paths={:?} read_both_us={}",
        view.state,
        bytes.len(),
        json.len(),
        p.paths
            .iter()
            .map(|v| cbor2::serialized_size(v).unwrap())
            .collect::<Vec<_>>(),
        t.elapsed().as_micros()
    );
    p
}

#[test]
fn records_dmsg_http_two_tables_replay_and_restart() {
    let (addr, shared) = start_cached_test_rta_acme_cluster("127.0.0.1:0", 19999, 0, false);
    let (app, alice, bob, chain, pin, before) = {
        let mut st = shared.lock().unwrap();
        let c = &mut st.chain;
        let mut snap = c.export_ledger_snapshot();
        let activation = snap.height + 1;
        snap.schedule_records(activation).unwrap();
        snap.schedule_records_q1(activation).unwrap();
        c.restore_ledger_snapshot(snap).unwrap();
        c.clock = rta_core::clock::ChainClock::Manual;
        let (app, a, b) = (fund(c, 31), fund(c, 32), fund(c, 33));
        c.produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![])
            .unwrap();
        (
            app,
            a,
            b,
            c.chain_id.clone(),
            c.fast_consensus.pk.digest(),
            c.export_ledger_snapshot(),
        )
    };
    let client = LocalClient {
        addr,
        chain_id: &chain,
        trust: SimplexVerifierTrust {
            pinned_validator_set_digest: Some(&pin),
            ..Default::default()
        },
    };
    let h = before.height;
    let root = || shared.lock().unwrap().chain.v8_state_root();
    let submit = |tx: &SignedPasskeyTx| {
        let t = Instant::now();
        client.submit(tx).unwrap();
        eprintln!(
            "signed_tx_bytes={} submit_us={}",
            cbor2::to_canonical_vec(tx).unwrap().len(),
            t.elapsed().as_micros()
        );
    };
    let reject = |tx: &SignedPasskeyTx| {
        let prev = root();
        let e = client.submit(tx).unwrap_err();
        assert!(e.starts_with("HTTP 400"), "{e}");
        assert_eq!(root(), prev);
    };
    let handles = reference(app.0, "handles", 1, 1);
    let devices = reference(app.0, "devices", 2, 1);
    let query = |slug: &str, key: Option<&[u8]>| AppQuery {
        owner: handles.ns_owner.clone(),
        slug: slug.into(),
        key: key.map(|k| k.to_vec().into()),
    };
    submit(&sign(
        &chain,
        &app,
        1,
        blueprint(app.0, 100, 200, 400),
        None,
        None,
    ));
    let collection = client
        .read(&query("handles", None), h + 1)
        .unwrap()
        .collection
        .unwrap();
    assert_eq!(collection.instance_id, 1);
    let name = query("handles", Some(b"alice"));
    let absent = proof(&client, &name);
    assert_eq!(
        absent.verify(&name, &chain, &client.trust).unwrap().state,
        Some(AppRecordState::AbsentAtHeight)
    );
    let mut handle = Handle {
        display: "Alice".into(),
        xid: [9; 12].into(),
        owner: alice.0,
    };
    let put = |target: &CollectionRef, value| {
        request(target.clone(), RecordAction::PutAppRecord { value }, 15)
    };
    let register = put(&handles, handle.input(0).unwrap());
    check_for_cosign(&handles, &register).unwrap();
    reject(&sign(&chain, &alice, 1, register.clone(), None, None));
    let signed = sign(&chain, &alice, 1, register, Some(&app), None);
    submit(&signed);
    reject(&signed);
    assert_eq!(
        read(&client, &handles, b"alice", h + 2).unwrap(),
        Entry::Handle(handle.clone())
    );
    handle.display = "ALICE".into();
    reject(&sign(
        &chain,
        &alice,
        2,
        put(&handles, handle.input(0).unwrap()),
        None,
        None,
    ));
    submit(&sign(
        &chain,
        &alice,
        2,
        put(&handles, handle.input(1).unwrap()),
        None,
        None,
    ));
    handle.owner = bob.0;
    let transfer = put(&handles, handle.input(2).unwrap());
    reject(&sign(&chain, &alice, 3, transfer.clone(), None, None));
    reject(&sign(&chain, &bob, 1, transfer.clone(), Some(&app), None));
    submit(&sign(&chain, &alice, 3, transfer, Some(&bob), None));
    assert_eq!(
        read(&client, &handles, b"alice", h + 4).unwrap(),
        Entry::Handle(handle.clone())
    );
    assert!(read(&client, &reference(app.0, "handles", 9, 1), b"alice", h + 4).is_err());
    let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&[42; 32]);
    let device = Device {
        xid: handle.xid,
        device_id: [11; 32].into(),
        owner: bob.0,
        role: 2,
        capabilities: 5,
        pq_signing: pk.into_bytes().to_vec().into(),
        xwing: vec![12; 1216].into(),
        ed25519: [13; 32].into(),
        approval_key: Some([14; 33].into()),
        metadata: vec![0; 150].into(),
    };
    let input = device.input(0).unwrap();
    let key = input.record_key.clone();
    let q = query("devices", Some(&key));
    let enroll = put(&devices, input.clone());
    let mut review = enroll.clone();
    review.projection.raw_signers.push(device.raw_claim());
    check_for_cosign(&devices, &review).unwrap();
    let mut changed = device.clone();
    changed.pq_signing[0] ^= 1;
    let mut mismatch = input.clone();
    mismatch.body = changed.input(0).unwrap().body;
    assert!(validate("devices", &mismatch).is_err());
    if let RecordAction::PutAppRecord { value } = &mut review.action {
        *value = mismatch;
    }
    assert!(check_for_cosign(&devices, &review).is_err());
    reject(&sign(&chain, &bob, 1, enroll.clone(), Some(&app), None));
    submit(&sign(
        &chain,
        &bob,
        1,
        enroll.clone(),
        Some(&app),
        Some((&device, &sk)),
    ));
    let active = proof(&client, &q);
    let device_key = devices.record_key(FORMAL_SLOT, &key).unwrap();
    let device_wire = || {
        let guard = shared.lock().unwrap();
        guard
            .chain
            .app_row(&device_key)
            .unwrap()
            .encode()
            .unwrap()
            .len()
    };
    let live_bytes = device_wire();
    assert!(live_bytes <= MAX_APP_RECORD_WIRE_BYTES);
    eprintln!("device_wire_bytes={live_bytes}");
    assert_eq!(
        read(&client, &devices, &key, h + 5).unwrap(),
        Entry::Device(device.clone())
    );
    let imported = Entry::Device(device.clone());
    assert_eq!(
        compare_with_legacy(&client, &devices, &key, h + 5, |slug, k| {
            assert_eq!(slug, "devices");
            assert_eq!(k, key.as_slice());
            Ok(imported.clone())
        })
        .unwrap(),
        imported
    );
    assert!(compare_with_legacy(&client, &devices, &key, h + 5, |_, _| {
        Ok(Entry::Device(changed.clone()))
    })
    .is_err());
    assert!(active.verify(&q, "other", &client.trust).is_err());
    assert!(active.verify(&q, &chain, &Default::default()).is_err());
    let mut mixed = active.clone();
    mixed.paths[2] = absent.paths[2].clone();
    assert!(mixed.verify(&q, &chain, &client.trust).is_err());
    mixed.paths.pop();
    assert!(mixed.verify(&q, &chain, &client.trust).is_err());
    let prior = client.read(&q, h + 5).unwrap().collection.unwrap();
    let revoke = request(
        devices.clone(),
        RecordAction::RevokeAppRecord {
            record_key: key.clone(),
            expected_seq_no: 1,
            reason_code: 1,
        },
        0,
    );
    reject(&sign(&chain, &app, 2, revoke.clone(), None, None));
    let supply = shared.lock().unwrap().chain.total_gas_supply;
    submit(&sign(&chain, &bob, 2, revoke, None, None));
    assert_eq!(supply, shared.lock().unwrap().chain.total_gas_supply);
    let view = proof(&client, &q)
        .verify(&q, &chain, &client.trust)
        .unwrap();
    assert_eq!(view.state, Some(AppRecordState::Revoked));
    assert!(view.formal.unwrap().body.is_empty());
    let revoked_bytes = device_wire();
    assert!(revoked_bytes < live_bytes);
    eprintln!("tombstone_wire_bytes={revoked_bytes}");
    let after = view.collection.unwrap();
    assert!(after.vault_bond_gas > prior.vault_bond_gas);
    assert_eq!(after.total_bond(), prior.total_bond());
    assert!(read(&client, &devices, &key, h + 6).is_err());
    reject(&sign(
        &chain,
        &bob,
        3,
        enroll,
        Some(&app),
        Some((&device, &sk)),
    ));

    // Generic stage-only, dual-slot and expiry cases on the same live proof routes.
    let delayed = reference(app.0, "delayed", 3, 1);
    let staged_query = query("delayed", Some(b"x"));
    submit(&sign(
        &chain,
        &app,
        2,
        request(
            reference(app.0, "delayed", 0, 0),
            RecordAction::CreateAppCollection {
                org_template: None,
                mutation_mode: MutationMode::TimelockStaged { delay_ms: 1 },
                bond_mode: BondAccountingMode::CollectionVault,
                vault_bond_gas: 90,
            },
            110,
        ),
        None,
        None,
    ));
    let stage = |seq, expiry| {
        request(
            delayed.clone(),
            RecordAction::StageAppRecord {
                value: RecordInput {
                    record_key: b"x".to_vec().into(),
                    expected_seq_no: seq,
                    schema_id: [5; 32].into(),
                    expires_at_unix_ms: expiry,
                    attrs: vec![],
                    body: vec![7; 40].into(),
                },
            },
            10,
        )
    };
    let expires = rta_core::clock::unix_now_ms() + 3000;
    submit(&sign(&chain, &app, 3, stage(0, expires), None, None));
    let first = proof(&client, &staged_query)
        .verify(&staged_query, &chain, &client.trust)
        .unwrap();
    assert_eq!(first.state, Some(AppRecordState::StagedOnly));
    let candidate = first.staged.unwrap();
    let wait_until = |t: u64| {
        std::thread::sleep(std::time::Duration::from_millis(
            t.saturating_sub(rta_core::clock::unix_now_ms()),
        ))
    };
    wait_until(candidate.executable_after_unix_ms);
    submit(&sign(
        &chain,
        &app,
        4,
        request(
            delayed.clone(),
            RecordAction::ActivateStagedAppRecord {
                record_key: b"x".to_vec().into(),
                candidate_id: candidate.candidate_id,
            },
            1,
        ),
        None,
        None,
    ));
    submit(&sign(&chain, &app, 5, stage(1, 0), None, None));
    let both = proof(&client, &staged_query);
    let view = both.verify(&staged_query, &chain, &client.trust).unwrap();
    assert_eq!(view.state, Some(AppRecordState::Active));
    assert!(view.staged.is_some());
    wait_until(expires + 1);
    submit(&sign(
        &chain,
        &alice,
        4,
        put(&handles, handle.input(3).unwrap()),
        Some(&bob),
        None,
    ));
    assert_eq!(
        client.read(&staged_query, h + 11).unwrap().state,
        Some(AppRecordState::Expired)
    );
    // Earlier proofs retain their original BFT timestamp.
    assert_eq!(
        both.verify(&staged_query, &chain, &client.trust)
            .unwrap()
            .state,
        Some(AppRecordState::Active)
    );

    let mut st = shared.lock().unwrap();
    let c = &mut st.chain;
    let expected = c.v8_state_root();
    let app_key = devices.key().unwrap();
    let expected_rows = (
        c.app_row(&app_key).cloned(),
        c.app_row(&device_key).cloned(),
    );
    let blocks = c
        .finalized_chain
        .iter()
        .filter(|b| b.height > before.height)
        .map(|b| {
            let h = b.to_standalone_simplex_header(
                c.latest_strong_beacon,
                c.latest_strong_beacon_round,
                None,
            );
            StoredCanonicalBlock::from_finalized(h, b, "dmsg")
        })
        .collect::<Vec<_>>();
    assert_eq!(blocks.len(), 11);
    eprintln!(
        "sample_blocks={} sample_span_ms={}",
        blocks.len(),
        blocks.last().unwrap().header.timestamp_unix_ms - before.last_block_timestamp_ms
    );
    let (root, kv) = (c.v8_state_root(), c.build_standalone_v8_kv_map().unwrap());
    let head = c.last_block_header_hash;
    let anchor = c.export_genesis_static_anchor();
    c.restore_ledger_snapshot(before).unwrap();
    let start = Instant::now();
    for block in blocks {
        let (replayed, _) = c.replay_canonical_block(&block, None).unwrap();
        assert_eq!(replayed.state_root, *block.header.state_root);
    }
    eprintln!("replay_us={}", start.elapsed().as_micros());
    assert_eq!(expected, c.v8_state_root());
    assert_eq!(c.last_block_header_hash, head);
    let start = Instant::now();
    c.restore_from_state_entries(&anchor, head, kv.into_iter().rev())
        .unwrap();
    eprintln!("restore_us={}", start.elapsed().as_micros());
    assert_eq!(root, c.v8_state_root());
    assert_eq!(
        (
            c.app_row(&app_key).cloned(),
            c.app_row(&device_key).cloned()
        ),
        expected_rows
    );
}

#[test]
fn records_q4_atomic_first_sync_under_continuous_blocks() {
    use rta_core::pq_tkd::ValidatedTkdMpk;
    use rta_records::pq_auth::{Object, Vault, VAULT};
    let (addr, shared) = start_cached_test_rta_acme_cluster("127.0.0.1:0", 19999, 0, false);
    let (app, chain, pin, mpk) = {
        let mut st = shared.lock().unwrap();
        let c = &mut st.chain;
        let mut snap = c.export_ledger_snapshot();
        snap.schedule_records(snap.height + 1).unwrap();
        c.restore_ledger_snapshot(snap).unwrap();
        c.clock = rta_core::clock::ChainClock::Manual;
        let app = fund(c, 44);
        c.apply_system_op(SystemOp::FaucetCredit {
            account: app.0,
            opening: None,
            add_bond_urta: 0,
            add_liquid_urta: 0,
            add_gas: 2000,
        })
        .unwrap();
        c.produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![])
            .unwrap();
        (
            app,
            c.chain_id.clone(),
            c.fast_consensus.pk.digest(),
            ValidatedTkdMpk::try_new(c.tkd_mpk.clone()).unwrap(),
        )
    };
    let client = LocalClient {
        addr,
        chain_id: &chain,
        trust: SimplexVerifierTrust {
            pinned_validator_set_digest: Some(&pin),
            ..Default::default()
        },
    };
    let v = Vault {
        chain: &chain,
        owner: app.0,
        instance: 1,
        generation: 1,
    };
    let cipher = v.seal(Object::Root, &mpk, &[32; 96]).unwrap();
    let publication = v.publish(Object::Root, &cipher, vec![], true, 0).unwrap();
    let mut queries = Vec::new();
    let mut txs = vec![sign(&chain, &app, 1, v.create(100), None, None)];
    for row in publication.chunks.into_iter().chain([publication.anchor]) {
        queries.push(AppQuery {
            owner: NamespaceOwner::Account {
                owner_account: app.0,
            },
            slug: VAULT.into(),
            key: Some(row.record_key.clone()),
        });
        txs.push(sign(
            &chain,
            &app,
            txs.len() as u64 + 1,
            v.put(row, 100),
            None,
            None,
        ));
    }
    let height = shared
        .lock()
        .unwrap()
        .chain
        .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, txs)
        .unwrap()
        .height;
    assert_eq!(queries.len(), 17);
    assert!(AppQuery::batch_path(&[queries[0].clone(), queries[0].clone()]).is_err());
    let mut too_many = queries.clone();
    too_many.push(queries[0].clone());
    assert!(AppQuery::batch_path(&too_many).is_err());

    let writer = shared.clone();
    let (published, next_height) = std::sync::mpsc::channel();
    let (start, ready) = std::sync::mpsc::channel();
    let producer = std::thread::spawn(move || {
        ready.recv().unwrap();
        for _ in 0..24 {
            let height = writer
                .lock()
                .unwrap()
                .chain
                .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![])
                .unwrap()
                .height;
            published.send(height).unwrap();
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    });
    let mut retries = 0;
    let mut heights = std::collections::BTreeSet::new();
    for i in 0..4 {
        if i == 1 {
            start.send(()).unwrap();
            assert!(next_height.recv().unwrap() > height);
        }
        let (rows, attempts) = client.read_many_with_attempts(&queries, height).unwrap();
        retries += attempts - 1;
        let first = &rows[0];
        heights.insert(first.height);
        assert_eq!(rows.len(), 17);
        assert!(rows.iter().all(|v| v.state == Some(AppRecordState::Active)
            && (v.height, v.timestamp_ms, v.state_root)
                == (first.height, first.timestamp_ms, first.state_root)));
    }
    client
        .read_vault(v, Object::Root, height, 1, |_| {
            panic!("unexpected mirror fetch")
        })
        .unwrap();
    producer.join().unwrap();
    assert!(heights.len() > 1);
    eprintln!("Verifiable Records 17-row HTTP batches: completed=4/4 retries={retries} heights={heights:?}");
}

#[test]
fn records_dmsg_device_renewal_and_nonempty_policy_upgrade() {
    let (addr, shared) = start_cached_test_rta_acme_cluster("127.0.0.1:0", 19999, 0, false);
    let (app, bob, chain, pin, h0) = {
        let mut st = shared.lock().unwrap();
        let c = &mut st.chain;
        let mut snap = c.export_ledger_snapshot();
        let activation = snap.height + 1;
        snap.schedule_records(activation).unwrap();
        snap.schedule_records_q1(activation).unwrap();
        c.restore_ledger_snapshot(snap).unwrap();
        c.clock = rta_core::clock::ChainClock::Manual;
        let (app, bob) = (fund(c, 51), fund(c, 52));
        c.produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![])
            .unwrap();
        (
            app,
            bob,
            c.chain_id.clone(),
            c.fast_consensus.pk.digest(),
            c.height,
        )
    };
    let client = LocalClient {
        addr,
        chain_id: &chain,
        trust: SimplexVerifierTrust {
            pinned_validator_set_digest: Some(&pin),
            ..Default::default()
        },
    };
    client
        .submit(&sign(
            &chain,
            &app,
            1,
            blueprint(app.0, 100, 200, 400),
            None,
            None,
        ))
        .unwrap();
    let devices_v1 = reference(app.0, "devices", 2, 1);
    let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&[53; 32]);
    let device = Device {
        xid: [7; 12].into(),
        device_id: [21; 32].into(),
        owner: bob.0,
        role: 1,
        capabilities: 3,
        pq_signing: pk.into_bytes().to_vec().into(),
        xwing: vec![9; 1216].into(),
        ed25519: [8; 32].into(),
        approval_key: None,
        metadata: vec![1; 32].into(),
    };
    let now_ms = rta_core::clock::unix_now_ms();
    let first = device.input(now_ms + 60_000).unwrap();
    let key = first.record_key.clone();
    client
        .submit(&sign(
            &chain,
            &bob,
            1,
            request(devices_v1.clone(), RecordAction::PutAppRecord { value: first }, 20),
            Some(&app),
            Some((&device, &sk)),
        ))
        .unwrap();
    assert_eq!(
        read(&client, &devices_v1, &key, h0 + 2).unwrap(),
        Entry::Device(device.clone())
    );

    // Upgrade non-empty `devices` collection (`policy_seq: 1 -> 2`) to permit owner + device renewal!
    let existing = client
        .read(
            &AppQuery {
                owner: devices_v1.ns_owner.clone(),
                slug: "devices".into(),
                key: None,
            },
            h0 + 2,
        )
        .unwrap()
        .collection
        .unwrap();
    let mut renewable_nodes = existing.write_guard.nodes.clone();
    // Replace node 1 (`Not { child: 0 }`) in the final `AllOf { children: [1, 2, 3, 4, 5] }` with `[2, 3, 4, 5]`.
    if let Some(GuardNode::AllOf { children }) = renewable_nodes.last_mut() {
        children.retain(|&c| c != 1);
    }
    renewable_nodes.remove(1);
    renewable_nodes.remove(0);
    for node in &mut renewable_nodes {
        if let GuardNode::AllOf { children } = node {
            for c in children {
                *c -= 2;
            }
        }
    }
    client
        .submit(&sign(
            &chain,
            &app,
            2,
            request(
                devices_v1,
                RecordAction::UpdateAppPolicy {
                    policy: CollectionPolicy {
                        write: VerifyGuard::new(renewable_nodes),
                        revoke_or_delete: existing.revoke_or_delete_guard,
                        veto: None,
                        tkd_read_guard: None,
                    },
                },
                20,
            ),
            None,
            None,
        ))
        .unwrap();

    // Renew in place (`expected_seq_no = 1` -> `seq_no = 2`) and verify `check_for_cosign` + `read`!
    let devices_v2 = reference(app.0, "devices", 2, 2);
    let renewed = device.input_with_seq(1, now_ms + 120_000).unwrap();
    let renew_req = request(
        devices_v2.clone(),
        RecordAction::PutAppRecord { value: renewed },
        20,
    );
    let mut review = renew_req.clone();
    review.projection.raw_signers.push(device.raw_claim());
    assert_eq!(
        check_for_cosign(&devices_v2, &review).unwrap(),
        Entry::Device(device.clone())
    );
    client
        .submit(&sign(
            &chain,
            &bob,
            2,
            request(
                devices_v2.clone(),
                renew_req.action,
                20,
            ),
            Some(&app),
            Some((&device, &sk)),
        ))
        .unwrap();
    assert_eq!(
        read(&client, &devices_v2, &key, h0 + 4).unwrap(),
        Entry::Device(device)
    );
}
