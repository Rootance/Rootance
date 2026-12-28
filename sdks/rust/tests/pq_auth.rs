use fips204::{
    ml_dsa_65,
    traits::{KeyGen, SerDes},
};
use rta_core::{chain_kernel::AccountId, pq_tkd::*, records::*, ring::os_seeded_rng};
use rta_records::pq_auth::*;
use serde_bytes::ByteBuf;
use std::collections::BTreeMap;

const CHAIN: &str = "rta-test";
const ORIGIN: &str = "https://app.example.test";

fn owner() -> AccountId {
    AccountId::from_bytes(std::array::from_fn(|i| i as u8))
}
fn vault() -> Vault<'static> {
    Vault {
        chain: CHAIN,
        owner: owner(),
        instance: 2,
        generation: 7,
    }
}
fn site() -> SiteContext<'static> {
    SiteContext {
        chain: CHAIN,
        account: owner(),
        generation: 7,
        origin: ORIGIN,
        persona: 0x01020304,
        site_epoch: 0x0102030405060708,
    }
}
fn delegation(keys: &SiteKeys, sub: &str, g: u64, nonce: ByteBuf) -> PqAuthSessionDelegation {
    let (session, _) = ml_dsa_65::KG::keygen_from_seed(&[99; 32]);
    PqAuthSessionDelegation {
        version: 1,
        chain_id: CHAIN.into(),
        rp_origin: ORIGIN.into(),
        rp_public_key: keys.public_key.clone().into_bytes().into(),
        session_alg: -49,
        session_public_key: session.into_bytes().to_vec().into(),
        issued_at_unix_secs: 10,
        expires_at_unix_secs: 10 + MAX_SESSION_SECS,
        nonce,
        sub_rp: sub.into(),
        active_gen: g,
        prev_gen_link_sig: None,
    }
}
#[test]
fn records_q4_vectors_delegation_rotation_and_lost_device_review() {
    let root = std::array::from_fn(|i| i as u8);
    let ctx = site();
    let old = ctx.keys(SiteMaterial::Level1(&root)).unwrap();
    let independent = fresh_site();
    let sub = ctx.subject(&root).unwrap();
    let v = pq_auth_vectors().unwrap();
    assert_eq!(
        v,
        serde_json::from_str::<serde_json::Value>(include_str!("../../pq-auth-vectors.json")).unwrap()
    );
    assert_eq!(v["sub"], sub);
    assert_eq!(v["blind"], hex::encode(ctx.blind_tag(&root).unwrap()));
    let fixed = std::array::from_fn(|i| 96 + i as u8);
    let mut msg = delegation(&old, &sub, 7, (0..32).collect::<Vec<u8>>().into());
    msg.session_public_key = ctx
        .keys(SiteMaterial::Level2(&fixed))
        .unwrap()
        .public_key
        .into_bytes()
        .to_vec()
        .into();
    use sha2::{Digest, Sha256};
    assert_eq!(
        hex::encode(Sha256::digest(cbor2::to_canonical_vec(&msg).unwrap())),
        "77918c59c69f25410c84ab6d24a19720d091f6e353f540f72e5ed35ba73bdf28"
    );
    let rp: [u8; 32] = Sha256::digest(b"id.example.test").into();
    let mut components =
        hex::decode("036b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296").unwrap();
    components.extend(old.public_key.clone().into_bytes());
    components.extend(rp);
    let hybrid = rta_core::chain_kernel::PasskeyCredential {
        cred_id: "k".into(),
        alg: rta_core::chain_kernel::CosePasskeyAlg::HybridBiometricPq,
        public_key_bytes: components.into(),
        webauthn_rp_id_sha256: Some(rp.into()),
    };
    rta_core::chain_kernel::validate_passkey_credential(&hybrid).unwrap();
    assert_eq!(
        hex::encode(hybrid.challenge(PRIMARY_CONTEXT, &[0; 32], 0).unwrap()),
        "48f5e12df0c15535e975fe43648c3470dea6f42bd5521144827d59f18c33130d"
    );
    let next = fresh_root(Some(&root));
    let ctx2 = SiteContext {
        generation: 8,
        ..site()
    };
    assert_eq!(ctx2.subject(&next).unwrap(), sub);
    assert_ne!(ctx2.subject(&fresh_root(None)).unwrap(), sub);
    assert_ne!(
        ctx2.blind_tag(&next).unwrap(),
        ctx.blind_tag(&root).unwrap()
    );
    let new = ctx2.keys(SiteMaterial::Level1(&next)).unwrap();
    let l2 = ctx.keys(SiteMaterial::Level2(&independent)).unwrap();
    assert_ne!(
        l2.public_key.clone().into_bytes(),
        new.public_key.clone().into_bytes()
    );
    for recovery in [
        RecoveryMethod::OldKeyOnly,
        RecoveryMethod::IndependentReview,
    ] {
        let mut rp = RelyingParty::new(CHAIN, ORIGIN).unwrap();
        let challenge = rp.challenge(9).unwrap();
        let d = delegation(&old, &sub, 7, challenge);
        let mut too_long = d.clone();
        too_long.expires_at_unix_secs += 1;
        assert!(rp
            .enroll(&too_long.sign(&old.private_key).unwrap(), 10, recovery)
            .is_err());
        let enrolled = d.sign(&old.private_key).unwrap();
        assert_eq!(
            enrolled,
            SignedDelegation::from_wire(&cbor2::to_canonical_vec(&enrolled).unwrap()).unwrap()
        );
        rp.enroll(&enrolled, 10, recovery).unwrap();
        assert!(rp.login(&enrolled, 10).is_err());
        let mut d = delegation(&new, &sub, 8, rp.challenge(10).unwrap());
        let session = p256::ecdsa::SigningKey::from_slice(&[8; 32]).unwrap();
        d.session_alg = -7;
        d.session_public_key = session
            .verifying_key()
            .to_sec1_point(true)
            .as_bytes()
            .to_vec()
            .into();
        let unsigned_link = d.clone().sign(&new.private_key).unwrap();
        assert!(rp.login(&unsigned_link, 10).is_err());
        if recovery == RecoveryMethod::IndependentReview {
            assert!(rp.reviewed_login(&unsigned_link, 10, |_, _| false).is_err());
            rp.reviewed_login(&unsigned_link, 10, |prior, current| {
                prior.generation == 7 && current == &d
            })
            .unwrap();
        } else {
            assert!(rp.reviewed_login(&unsigned_link, 10, |_, _| true).is_err());
            d.link_from(7, &old.private_key).unwrap();
            let mut changed = d.clone();
            changed.nonce = rp.challenge(10).unwrap();
            assert!(rp
                .login(&changed.sign(&new.private_key).unwrap(), 10)
                .is_err());
            let signed = d.sign(&new.private_key).unwrap();
            rp.login(&signed, 10).unwrap();
            assert!(rp.login(&signed, 10).is_err());
        }
        assert_eq!(rp.binding(&sub).unwrap().generation, 8);
        let stale = delegation(&old, &sub, 7, rp.challenge(10).unwrap())
            .sign(&old.private_key)
            .unwrap();
        assert!(rp.login(&stale, 10).is_err());
        let expired = delegation(&new, &sub, 8, rp.challenge(10).unwrap())
            .sign(&new.private_key)
            .unwrap();
        assert!(rp.login(&expired, 10 + MAX_CHALLENGE_SECS).is_err());
    }
}

// Trust and proof transport are exercised by the signed HTTP suite. Here we
// vary individual fields of the authenticated view to test vault semantics.
fn view(rows: &[RecordInput], k: ByteBuf) -> Result<VerifiedAppView, String> {
    let r = rows
        .iter()
        .find(|v| v.record_key == k)
        .ok_or("missing chunk")?;
    Ok(VerifiedAppView {
        height: 20,
        timestamp_ms: 5000,
        state_root: [1; 32],
        staged: None,
        state: Some(AppRecordState::Active),
        collection: Some(AppCollectionSpec {
            storage_bytes_per_gas: 0,
            version: 1,
            ns_owner: NamespaceOwner::Account {
                owner_account: owner(),
            },
            collection_slug: VAULT.into(),
            mutation_mode: MutationMode::MonotonicSeq,
            bond_mode: BondAccountingMode::RecordCreatorPayer,
            vault_sponsor: owner(),
            vault_bond_gas: 0,
            max_record_bytes: 4096,
            write_guard: VerifyGuard::owner(owner()),
            revoke_or_delete_guard: None,
            veto_guard: None,
            tkd_read_guard: None,
            spec_locked_bond_gas: 8,
            active_record_count: rows.len() as u64,
            instance_id: 2,
            policy_seq: 1,
            allocated_record_bond_gas: 0,
            module: None,
            bound_weight_slot: None,
            total_active_weight: 0,
            fixed_template_id: None,
        }),
        formal: Some(AppStateRecord {
            storage_bytes_per_gas: 0,
            schema_id: r.schema_id,
            seq_no: r.expected_seq_no + 1,
            status: RecordLifecycleStatus::Active,
            updated_at_unix_ms: 5000,
            updated_at_height: 19,
            updated_at_tx_idx: 0,
            expires_at_unix_ms: 0,
            attrs: r.attrs.clone(),
            body: r.body.clone(),
            locked_bond_gas: 1,
            bond_payer: Some(owner()),
            module_role: None,
            revocable: false,
        }),
    })
}

#[test]
fn records_q4_first_sync_real_extraction_mirrors_migration_chunks_and_100_sites() {
    let mut rng = os_seeded_rng();
    let (mpk, reps) =
        run_pq_tkd_dkg_with_rho(1, 2, &[1, 2, 3], 1, &BTreeMap::new(), [81; 32], &mut rng)
            .unwrap();
    let original = ValidatedTkdMpk::try_new(mpk.clone()).unwrap();
    let (next, next_reps) =
        run_pq_tkd_dkg_with_rho(1, 2, &[1, 2, 3], 1, &BTreeMap::new(), [81; 32], &mut rng)
            .unwrap();
    let rotated = ValidatedTkdMpk::try_new(next.clone()).unwrap();
    let v = vault();
    let root = fresh_root(None);
    let wire = v.seal(Object::Root, &original, &root[..]).unwrap();
    let migr = v.seal(Object::Root, &rotated, &root[..]).unwrap();
    let off = v
        .publish(Object::Root, &wire, vec!["a".into(), "b".into()], false, 0)
        .unwrap();
    assert!(v
        .publish(Object::Root, &wire, vec!["é".repeat(65)], false, 0)
        .is_err());
    assert!(v
        .publish(Object::Root, &wire, vec!["x".into(); 3], false, 0)
        .is_err());
    let records = vec![off.anchor];
    let basic = v
        .quote(&records, 20, 1_750_000_000_000, 0, false, 0)
        .unwrap();
    assert_eq!(basic.inserts.execution_gas, 8);
    assert_eq!(basic.shortfall, basic.required);
    assert_eq!(basic.required, 19);
    assert_eq!(
        basic.required,
        8 + basic.inserts.rows.iter().map(|r| r.bond_gas).sum::<u64>()
    );
    // Match the published APPC and manifest APPR fixture regardless of state-key order.
    let mut sizes: Vec<_> = basic
        .inserts
        .rows
        .iter()
        .map(|r| (r.wire_bytes, r.priced_bytes, r.bond_gas))
        .collect();
    sizes.sort_unstable();
    assert_eq!(sizes, [(171, 177, 3), (361, 359, 8)]);
    let read = |k| view(&records, k);
    assert!(v
        .resolve(Object::Root, 1, read, |_| Ok(migr.clone()))
        .is_err());
    assert!(v
        .resolve(Object::Root, 2, read, |_| Ok(wire.clone()))
        .is_err());
    let verified = v
        .resolve(Object::Root, 1, read, |hint| match hint {
            "a" => Err("offline".into()),
            "b" => Ok(migr.clone()),
            _ => Ok(wire.clone()),
        })
        .unwrap();
    let header = verified.header();
    assert_eq!(*header.master_key_id, original.master_key_id());
    let tag = header.scope.canonical_scope_for_chain(CHAIN);
    let (tpk, tsk) = generate_transport_keypair(&mut rng);
    let (shares, _) = derive_quorum_encrypted_tkd_shares(
        &reps,
        &[1, 2],
        1,
        0,
        &tag,
        &header.identity,
        None,
        &tpk,
        &mut rng,
    )
    .unwrap();
    let agg = aggregate_encrypted_tkd_shares(&shares, 2).unwrap();
    let key =
        client_recover_and_verify_identity_key(&mpk, &tsk, &tag, &header.identity, &agg).unwrap();
    let legacy = original
        .encrypt(&tag, &header.identity, &root[..], &mut rng)
        .unwrap();
    let backup = cbor2::to_canonical_vec(&legacy).unwrap();
    use sha3::{Digest as _, Sha3_256};
    let checksum = Sha3_256::digest(&backup).into();
    assert!(v
        .legacy_import(Object::Root, original.master_key_id(), [0; 32], &backup)
        .is_err());
    assert!(v
        .legacy_import(
            Object::Root,
            original.master_key_id(),
            Sha3_256::digest(&wire).into(),
            &wire
        )
        .is_err());
    let imported = v
        .legacy_import(Object::Root, original.master_key_id(), checksum, &backup)
        .unwrap();
    assert_eq!(imported.open(&original, &key).unwrap()[..], root[..]);
    let recovered = verified.open(&original, &key).unwrap();
    assert_eq!(recovered[..], root[..]);
    let synced: [u8; 96] = recovered.as_slice().try_into().unwrap();
    assert_eq!(
        site()
            .keys(SiteMaterial::Level1(&root))
            .unwrap()
            .public_key
            .into_bytes(),
        site()
            .keys(SiteMaterial::Level1(&synced))
            .unwrap()
            .public_key
            .into_bytes()
    );
    // Re-seal under the new directory key without changing the site generation.
    // Confirm the replacement with a fresh transport and independent session.
    let (new_tpk, new_tsk) = generate_transport_keypair(&mut rng);
    let (new_shares, _) = derive_quorum_encrypted_tkd_shares(
        &next_reps,
        &[1, 2],
        2,
        0,
        &tag,
        &header.identity,
        None,
        &new_tpk,
        &mut rng,
    )
    .unwrap();
    let new_agg = aggregate_encrypted_tkd_shares(&new_shares, 2).unwrap();
    let new_key =
        client_recover_and_verify_identity_key(&next, &new_tsk, &tag, &header.identity, &new_agg)
            .unwrap();
    let next_records = [v
        .publish(Object::Root, &migr, vec![], false, 1)
        .unwrap()
        .anchor];
    let next_copy = v
        .resolve(
            Object::Root,
            2,
            |k| view(&next_records, k),
            |_| Ok(migr.clone()),
        )
        .unwrap();
    assert_eq!(*next_copy.header().master_key_id, rotated.master_key_id());
    assert_eq!(next_copy.open(&rotated, &new_key).unwrap()[..], root[..]);
    let on = v
        .publish(Object::Root, &wire, vec!["é".repeat(64); 2], true, 0)
        .unwrap();
    assert_eq!(on.chunks.len(), 16);
    let mut rows = on.chunks;
    rows.push(on.anchor);
    assert!(v
        .resolve(Object::Root, 1, |k| view(&rows[1..], k), |_| unreachable!())
        .is_err());
    let resolved =
        |rows: &[RecordInput]| v.resolve(Object::Root, 1, |k| view(rows, k), |_| unreachable!());
    assert!(resolved(&rows).unwrap().open(&rotated, &key).is_err());
    assert_eq!(
        resolved(&rows).unwrap().open(&original, &key).unwrap()[..],
        root[..]
    );
    rows[0].expected_seq_no = 1;
    assert!(resolved(&rows).is_err());
    rows[0].expected_seq_no = 0;
    rows[0].body[0] ^= 1;
    assert!(resolved(&rows).is_err());
    rows[0].body[0] ^= 1;
    let split = v.quote(&rows, 20, 1_750_000_000_000, 20, true, 1).unwrap();
    eprintln!(
        "PQAUTH_SPLIT={} locked={} execution={}",
        split.required, split.inserts.locked_gas, split.inserts.execution_gas
    );
    assert_eq!(split.shortfall, split.required - 20);
    assert_eq!(split.required, 826);
    assert_eq!((split.registration_gas, split.extraction_gas), (1, 50));
    for i in 0..100 {
        let ctx = SiteContext {
            persona: i,
            ..site()
        };
        let object = Object::Site(ctx.blind_tag(&root).unwrap());
        let private = fresh_site();
        let blob = v.seal(object, &original, &private[..]).unwrap();
        assert!(v.publish(object, &blob, vec![], true, 0).is_err());
        let record = v
            .publish(object, &blob, vec!["a".repeat(128); 2], false, 0)
            .unwrap();
        rows.push(record.anchor);
        v.resolve(object, 1, |k| view(&rows, k), |_| Ok(blob.clone()))
            .unwrap();
    }
    let all = v
        .quote(&rows, 20, 1_750_000_000_000, 0, false, 101)
        .unwrap();
    assert_eq!(all.inserts.rows.len(), 118);
    assert_eq!(all.required, 7525);
    assert!(all.inserts.rows.iter().all(|r| r.wire_bytes <= 4096));
    assert_eq!(
        all.inserts.rows.iter().map(|r| r.wire_bytes).max(),
        Some(2_532)
    );
}

#[test]
fn rfc005_wave_s1_vault_inline_anchor_and_public_net_mode1_guard() {
    let mut rng = os_seeded_rng();
    let (mpk, reps) =
        run_pq_tkd_dkg_with_rho(1, 2, &[1, 2, 3], 1, &BTreeMap::new(), [82; 32], &mut rng)
            .unwrap();
    let active = ValidatedTkdMpk::try_new(mpk.clone()).unwrap();
    // Zero-table user (`instance == 0`: never created `NS_APP_COLLECTION`!).
    let v = Vault {
        chain: "rootance-mainnet-1",
        owner: owner(),
        instance: 0,
        generation: 1,
    };
    let root = fresh_root(None);
    let wire = v.seal(Object::Root, &active, &root[..]).unwrap();

    // Public-net Mode-1 16-chunk storage MUST be rejected!
    let err = v
        .publish(Object::Root, &wire, vec![], true, 0)
        .err()
        .expect("Mode 1 must be disabled on public chains");
    assert!(
        err.contains("PQ_AUTH_MODE1_DISABLED_ON_PUBLIC_NET"),
        "unexpected error: {err}"
    );
    let public_testnet = Vault {
        chain: "rootance-public-testnet",
        instance: 1,
        ..v
    };
    let testnet_wire = public_testnet
        .seal(Object::Root, &active, &root[..])
        .unwrap();
    assert!(public_testnet
        .publish(Object::Root, &testnet_wire, vec![], true, 0)
        .is_err());

    // Zero-table inline anchor builds, validates, resolves with mirror failover, and decrypts:
    let anchor = v
        .inline_anchor(
            &wire,
            vec!["https://mirror-a.example/ct".into(), "ipfs://cid".into()],
        )
        .unwrap();
    let payload = v
        .set_inline_payload(&wire, anchor.mirror_hints.clone())
        .unwrap();
    assert_eq!(
        payload,
        rta_core::chain_kernel::SystemPrimitivePayload::SetInlinePqAuthAnchor {
            inline_anchor: anchor.clone(),
        }
    );

    let mut bad_wire = wire.clone();
    bad_wire[10] ^= 0xFF;
    let verified = v
        .resolve_root_prefer_inline(
            Some(&anchor),
            42,
            1,
            |_| panic!("must not query legacy APPC/APPR when inline_anchor is present"),
            |hint| match hint {
                "https://mirror-a.example/ct" => Ok(bad_wire.clone()),
                "ipfs://cid" => Ok(wire.clone()),
                _ => Err("unavailable".into()),
            },
        )
        .unwrap();
    assert_eq!(verified.height(), 42);
    let header = verified.header();
    let tag = header.scope.canonical_scope_for_chain("rootance-mainnet-1");
    let (tpk, tsk) = generate_transport_keypair(&mut rng);
    let (shares, _) = derive_quorum_encrypted_tkd_shares(
        &reps,
        &[1, 2],
        1,
        0,
        &tag,
        &header.identity,
        None,
        &tpk,
        &mut rng,
    )
    .unwrap();
    let agg = aggregate_encrypted_tkd_shares(&shares, 2).unwrap();
    let key =
        client_recover_and_verify_identity_key(&mpk, &tsk, &tag, &header.identity, &agg).unwrap();
    assert_eq!(verified.open(&active, &key).unwrap()[..], root[..]);
}

#[test]
fn rfc005_wave_s2_pq_ctap_sync_and_256_shard_onboarding_pool() {
    use rta_core::chain_kernel::{
        derive_account_id, sign_account_registration_item_pop, AccountRegistrationItem,
        CosePasskeyAlg, PasskeyCredential, SystemPrimitivePayload, MAX_BATCH_REGISTER_ACCOUNTS,
    };
    use zeroize::Zeroizing;

    // 1. Cross-language deterministic vector parity (Rust == TypeScript == Swift CryptoKit!):
    let vec_json = pq_ctap_sync_vectors().unwrap();
    assert_eq!(
        vec_json["qr_uri"],
        "rta-pqsync://v1/ARAREhMUFRYXGBkaGxwdHh8wMTIzNDU2Nzg5Ojs8PT4_QEFCQ0RFRkdISUpLTE1OT1BRUlNUVVZXWFlaW1xdXl9gYWJjZGVmZ2hpamtsbW5v"
    );
    assert_eq!(
        vec_json["k_sync"],
        "e8be37c2b70ddf9af3f7088b66c5d275121c6b741cce5f910fbb9730e93a7c5f"
    );
    assert_eq!(vec_json["nonce"], "c3c30da3c23f48f923adc1e0");
    assert_eq!(
        vec_json["aead"],
        "31c52bc02493d2c43acc793b97766237e6cf00eb216bb4785e9a9ed554e92a2a9833cd4ae9a3ce18462889ad4ee1994d0a9e816b2337e50fa0b570fd31afcb6e5096ac5f60be8afc5edc5ef66648e273854d3aab10b185aa998721b4f1c743a6854711f8cdb6839ea624fdccc4d98f4321ebfbf6016abb45a49e9e8ffeccfb0f79d4fa9e85d3e45bbbc838e4111f975f2a7b56d9b7080bdde650d7ad018c0437cc7eb8ed990d61a9a65fa5e8e720f46aef11b1c128d3e7ae7f74ffaf732ddc769ce8825145efa1c4a9ed5c06006e6b9a2c7020b8"
    );

    // 2. End-to-end `PQ-CTAP-Sync` `ML-KEM-768` + `256-bit` QR secret near-field transfer:
    let initiator = PqCtapSyncInitiatorSession::generate();
    let scanned_qr = PqCtapSyncQrPayload::from_uri(&initiator.qr_uri()).unwrap();
    let mitm_session = PqCtapSyncInitiatorSession::generate();
    let root = fresh_root(None);
    let l2_seed = fresh_site();
    let bundle = PqCtapSyncBundle {
        chain_id: CHAIN.into(),
        account_id: owner(),
        active_gen: 7,
        root_secret: root.clone(),
        level2_sites: vec![PqCtapSyncLevel2Entry {
            blind_tag: site().blind_tag(&root).unwrap(),
            site_seed: l2_seed.clone(),
        }],
    };
    // Relay MITM key substitution MUST fail constant-time `SHA-256(ek)` verification!
    assert!(encapsulate_pq_ctap_sync_response(
        &scanned_qr,
        mitm_session.encapsulation_key(),
        &bundle
    )
    .unwrap_err()
    .contains("PQ_CTAP_SYNC_EK_HASH_MISMATCH"));

    let wire_resp =
        encapsulate_pq_ctap_sync_response(&scanned_qr, initiator.encapsulation_key(), &bundle)
            .unwrap();
    assert!(wire_resp.len() < 4096);
    // Remote eavesdropper without the physical screen QR secret (`s_qr`) cannot open even with `dk`:
    let mut wrong_qr = scanned_qr.clone();
    wrong_qr.qr_secret = Zeroizing::new([0xEE; 32]);
    let wrong_wire =
        encapsulate_pq_ctap_sync_response(&wrong_qr, initiator.encapsulation_key(), &bundle)
            .unwrap();
    assert!(initiator.decapsulate_response(&wrong_wire).is_err());

    let recovered = initiator.decapsulate_response(&wire_resp).unwrap();
    assert_eq!(recovered.account_id, owner());
    assert_eq!(recovered.active_gen, 7);
    assert_eq!(*recovered.root_secret, *root);
    assert_eq!(*recovered.level2_sites[0].site_seed, *l2_seed);

    // 3. `K = 256` `ShardedOnboardingPool` (`524,288` concurrent in-flight capacity!):
    let (base_pk, base_sk) = ml_dsa_65::KG::keygen_from_seed(&[0x44; 32]);
    let base_pk_b = base_pk.into_bytes();
    let shards: Vec<_> = (0..DEFAULT_ONBOARDING_POOL_SHARDS)
        .map(|i| {
            let aid = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, &base_pk_b, i as u128);
            OnboardingSubAccount::new(aid, "faucet", base_sk.clone(), 0, 5_000, 0)
        })
        .collect();
    // Confirm senders match rta-node's `primary_backup_validators_for_sender` (`u64::from_le_bytes(id[0..8]) % n`)
    // and spread across all 64 L1 validators' MicroBatch pipelines:
    for s in &shards {
        let expected =
            (u64::from_le_bytes(s.account_id.as_bytes()[0..8].try_into().unwrap()) % 64) as usize;
        assert_eq!(micro_batch_primary_validator(&s.account_id, 64), expected);
    }
    let covered_validators: std::collections::BTreeSet<usize> = shards
        .iter()
        .map(|s| micro_batch_primary_validator(&s.account_id, 64))
        .collect();
    assert!(
        covered_validators.len() >= 56,
        "256 sub-accounts must spread across >=56/64 validators, got {}",
        covered_validators.len()
    );

    let mut pool = ShardedOnboardingPool::new(CHAIN, shards).unwrap();
    assert_eq!(pool.max_concurrent_inflight_registrations(), 524_288);
    // The first two batches cost 129 and 33. Reserve both until each nonce finalizes.
    pool.acknowledge_finalized(3, 0, 162, 0).unwrap();

    // Enqueue 40 registrations landing on the SAME shard (forcing a 32-item batch + an 8-item batch!):
    let (u_pk, u_sk) = ml_dsa_65::KG::keygen_from_seed(&[0x77; 32]);
    let u_pk_b = u_pk.into_bytes();
    let mut target_shard_count = 0usize;
    let mut nonce_cursor = 0u128;
    while target_shard_count < 41 {
        let aid = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, &u_pk_b, nonce_cursor);
        nonce_cursor += 1;
        if onboarding_shard_for_account(&aid, DEFAULT_ONBOARDING_POOL_SHARDS) != 3 {
            continue;
        }
        let item = AccountRegistrationItem {
            new_account_id: aid,
            initial_cred: PasskeyCredential {
                webauthn_rp_id_sha256: None,
                cred_id: "d0".into(),
                alg: CosePasskeyAlg::MlDsa65PostQuantum,
                public_key_bytes: u_pk_b.to_vec().into(),
            },
            derivation_nonce: nonce_cursor - 1,
            pq_lock: true,
            initial_bond_urta: 0,
            initial_liquid_urta: 0,
            initial_received_gas: 2,
            inline_pq_auth_anchor: Some(
                InlinePqAuthAnchor::new(
                    1,
                    [0x11; 32],
                    [0x22; 32],
                    ENVELOPE_FORMAT,
                    EXACT_SUITE,
                    vec![],
                )
                .unwrap(),
            ),
        };
        let pop = sign_account_registration_item_pop(CHAIN, &item, Some(&u_sk), None);
        assert_eq!(pool.enqueue(item, pop).unwrap(), 3);
        target_shard_count += 1;
    }
    let batches = pool.flush_ready_batches().unwrap();
    assert_eq!(batches.len(), 2);
    assert_eq!(batches[0].0, 3);
    assert_eq!(batches[0].1.nonce, 1);
    assert_eq!(batches[1].1.nonce, 2);
    match &batches[0].1.payload {
        SystemPrimitivePayload::BatchRegisterAccounts { reg_items, .. } => {
            assert_eq!(reg_items.len(), MAX_BATCH_REGISTER_ACCOUNTS);
        }
        other => panic!("unexpected payload: {other:?}"),
    }
    match &batches[1].1.payload {
        SystemPrimitivePayload::BatchRegisterAccounts { reg_items, .. } => {
            assert_eq!(reg_items.len(), 8);
        }
        other => panic!("unexpected payload: {other:?}"),
    }
    pool.acknowledge_finalized(3, 1, 33, 0).unwrap();
    assert!(pool.flush_ready_batches().unwrap().is_empty());
    pool.acknowledge_finalized(3, 0, 162, 0).unwrap();
    assert!(pool.flush_ready_batches().unwrap().is_empty());
    pool.acknowledge_finalized(3, 2, 5, 0).unwrap();
    let last = pool.flush_ready_batches().unwrap();
    assert_eq!(last.len(), 1);
    assert_eq!(last[0].1.nonce, 3);
}

#[test]
fn rfc005_wave_s3_sharded_tkd_directory_routing_and_silent_extract_only_reseal() {
    use rta_core::{
        account_id::AccountId,
        chain_kernel::SystemPrimitivePayload,
        pq_tkd::{
            aggregate_encrypted_tkd_shares, client_recover_and_verify_identity_key,
            derive_quorum_encrypted_tkd_shares, generate_transport_keypair,
            lifecycle::{
                tkd_shard_for_account, MasterBudget, MasterLifecycleStatus, Purpose, IDENTITY_CAP,
            },
            run_pq_tkd_dkg, run_pq_tkd_dkg_with_rho, PinnedDirectory, TkdIdentityScope,
            ValidatedTkdMpk,
        },
        state_delta::{TkdDirectoryEntry, TkdDirectorySummary},
    };
    use serde_bytes::ByteArray;

    let mut rng = os_seeded_rng();
    let (k0_raw, _) = run_pq_tkd_dkg(2, 3, &Default::default(), &mut rng);
    let rho = *k0_raw.rho_a;
    let k0 = ValidatedTkdMpk::try_new(k0_raw).unwrap();
    let mut pinned = PinnedDirectory::new(CHAIN, &k0).unwrap();

    // Publish 4 horizontal `IdentitySharded` masters (`shard_prefix_bits = 2`, `shard_id = 0..4`):
    let mut shard_mpks = Vec::new();
    let mut shard_reps = Vec::new();
    let mut dir_entries = Vec::new();
    let mut active_map = std::collections::BTreeMap::new();
    for sid in 0..4u16 {
        let purpose = Purpose::IdentitySharded {
            shard_prefix_bits: 2,
            shard_id: sid,
        };
        let (raw, reps) =
            run_pq_tkd_dkg_with_rho(1, 2, &[1, 2, 3], 4, &Default::default(), rho, &mut rng)
                .unwrap();
        let validated = ValidatedTkdMpk::try_new(raw.clone()).unwrap();
        let kid = validated.master_key_id();
        pinned
            .publish(1 + sid as u64, 1, purpose, kid, validated.clone())
            .unwrap();
        active_map.insert((2u8, sid), ByteArray::new(kid));
        dir_entries.push(TkdDirectoryEntry {
            master_key_id: ByteArray::new(kid),
            generation: 1,
            purpose,
            status: MasterLifecycleStatus::Active,
            mpk_digest: raw.mpk_digest,
            activated_epoch: 1,
        });
        shard_mpks.push(validated);
        shard_reps.push(reps);
    }

    // Create 4 user accounts whose top-2 prefix bits land on shards 0, 1, 2, 3 respectively:
    let acct_for_shard = |sid: u16| -> AccountId {
        let mut raw = [0x22u8; 16];
        raw[0] = ((sid as u8) << 6) | 0x15;
        let a = AccountId::from_bytes(raw);
        assert!(!a.is_system_reserved());
        assert_eq!(tkd_shard_for_account(&a, 2).unwrap(), sid);
        a
    };
    let accts: [AccountId; 4] = core::array::from_fn(|i| acct_for_shard(i as u16));

    // Verify deterministic shard selection and cross-shard rejection (`TKD_SHARD_ROUTE_MISMATCH`):
    for sid in 0..4usize {
        let selected = pinned.select_for_account(accts[sid]).unwrap();
        assert_eq!(selected.master_key_id(), shard_mpks[sid].master_key_id());
        let wrong_sid = (sid + 1) % 4;
        let err = pinned
            .for_extraction(
                shard_mpks[wrong_sid].master_key_id(),
                &TkdIdentityScope::AccountPrivate { owner: accts[sid] },
            )
            .unwrap_err();
        assert_eq!(err, "TKD_SHARD_ROUTE_MISMATCH");
    }

    // Seal each user's Mode-0 inline anchor under their shard's gen-1 MPK:
    let root = fresh_root(None);
    let mut anchors = Vec::new();
    for sid in 0..4usize {
        let v = Vault {
            chain: CHAIN,
            owner: accts[sid],
            instance: 1,
            generation: 1,
        };
        let wire = v.seal(Object::Root, &shard_mpks[sid], &root[..]).unwrap();
        anchors.push(v.inline_anchor(&wire, vec!["m0".into()]).unwrap());
    }

    let mut summary = TkdDirectorySummary {
        version: 4,
        rho_a: ByteArray::new(rho),
        active_identity_key: None,
        entries: dir_entries,
        planned_identity_generation: None,
        active_sharded_identity_keys: active_map,
    };

    // Before rotation, `reseal_if_extract_only` returns `Ok(None)` for all 4 shards!
    for sid in 0..4usize {
        let v = Vault {
            chain: CHAIN,
            owner: accts[sid],
            instance: 1,
            generation: 1,
        };
        assert!(v
            .reseal_if_extract_only(&anchors[sid], &summary, &shard_mpks[sid], &root)
            .unwrap()
            .is_none());
    }

    // Now rotate ONLY shard 1 (`K_{1,gen1} -> ExtractOnly`, `K_{1,gen2} -> Active`):
    let (s1_gen2_raw, s1_gen2_reps) =
        run_pq_tkd_dkg_with_rho(1, 2, &[1, 2, 3], 4, &Default::default(), rho, &mut rng).unwrap();
    let s1_gen2_mpk = ValidatedTkdMpk::try_new(s1_gen2_raw.clone()).unwrap();
    let s1_gen2_kid = s1_gen2_mpk.master_key_id();
    let mut drained_s1 = MasterBudget::prepare(
        shard_mpks[1].master_key_id().into(),
        Purpose::IdentitySharded {
            shard_prefix_bits: 2,
            shard_id: 1,
        },
    )
    .unwrap();
    drained_s1.used_new = IDENTITY_CAP;
    drained_s1.used = IDENTITY_CAP;
    pinned
        .switch_sharded_identity(5, 2, &drained_s1, 2, 1, s1_gen2_kid, s1_gen2_mpk.clone())
        .unwrap();

    summary.version = 5;
    summary.entries[1].status = MasterLifecycleStatus::ExtractOnly {
        sunset_height: 1_000_000,
    };
    summary.entries.push(TkdDirectoryEntry {
        master_key_id: ByteArray::new(s1_gen2_kid),
        generation: 2,
        purpose: Purpose::IdentitySharded {
            shard_prefix_bits: 2,
            shard_id: 1,
        },
        status: MasterLifecycleStatus::Active,
        mpk_digest: s1_gen2_raw.mpk_digest,
        activated_epoch: 1,
    });
    summary
        .active_sharded_identity_keys
        .insert((2, 1), ByteArray::new(s1_gen2_kid));

    // Shards 0, 2, 3 STILL return `Ok(None)` (unaffected by shard 1's independent rotation!):
    for sid in [0usize, 2, 3] {
        let v = Vault {
            chain: CHAIN,
            owner: accts[sid],
            instance: 1,
            generation: 1,
        };
        assert!(v
            .reseal_if_extract_only(&anchors[sid], &summary, &shard_mpks[sid], &root)
            .unwrap()
            .is_none());
    }

    // Shard 1 client silently re-seals offline (0 L2 extraction!) and produces a 1-Gas `SetInlinePqAuthAnchor`:
    let v1 = Vault {
        chain: CHAIN,
        owner: accts[1],
        instance: 1,
        generation: 1,
    };
    let (new_wire, payload) = v1
        .reseal_if_extract_only(&anchors[1], &summary, &s1_gen2_mpk, &root)
        .unwrap()
        .expect("shard 1 must silently re-seal when K_{1,gen1} enters ExtractOnly");
    let new_anchor = match payload {
        SystemPrimitivePayload::SetInlinePqAuthAnchor { inline_anchor } => inline_anchor,
        other => panic!("expected SetInlinePqAuthAnchor, got {other:?}"),
    };
    assert_eq!(*new_anchor.master_key_id, s1_gen2_kid);
    assert!(v1
        .reseal_if_extract_only(&new_anchor, &summary, &s1_gen2_mpk, &root)
        .unwrap()
        .is_none());

    // Confirm a new device recovering from `new_anchor` opens `root` cleanly under `s1_gen2_mpk`:
    let verified_env = v1
        .resolve_inline(&new_anchor, 50, |_| Ok(new_wire.clone()))
        .unwrap();
    let hdr = verified_env.header();
    let scope_tag = hdr.scope.canonical_scope_for_chain(CHAIN);
    let (tpk, tsk) = generate_transport_keypair(&mut rng);
    let (shares, _) = derive_quorum_encrypted_tkd_shares(
        &s1_gen2_reps,
        &[1, 2],
        10,
        0,
        &scope_tag,
        &hdr.identity,
        None,
        &tpk,
        &mut rng,
    )
    .unwrap();
    let agg = aggregate_encrypted_tkd_shares(&shares, 2).unwrap();
    let sk_id = client_recover_and_verify_identity_key(
        &s1_gen2_raw,
        &tsk,
        &scope_tag,
        &hdr.identity,
        &agg,
    )
    .unwrap();
    assert_eq!(verified_env.open(&s1_gen2_mpk, &sk_id).unwrap()[..], root[..]);

    // Verify `PinnedDirectory::switch_sharded_identity` can split an exhausted global
    // `Purpose::Identity` into all 4 `Purpose::IdentitySharded` sub-shards sequentially:
    let mut split_dir = PinnedDirectory::new(CHAIN, &k0).unwrap();
    let (global_raw, _) =
        run_pq_tkd_dkg_with_rho(1, 2, &[1, 2, 3], 4, &Default::default(), rho, &mut rng).unwrap();
    let global_mpk = ValidatedTkdMpk::try_new(global_raw).unwrap();
    let global_kid = global_mpk.master_key_id();
    split_dir
        .publish(1, 1, Purpose::Identity, global_kid, global_mpk)
        .unwrap();
    let mut drained_global = MasterBudget::prepare(global_kid.into(), Purpose::Identity).unwrap();
    drained_global.used_new = IDENTITY_CAP;
    drained_global.used = IDENTITY_CAP;
    for sid in 0..4u16 {
        let (sub_raw, _) =
            run_pq_tkd_dkg_with_rho(1, 2, &[1, 2, 3], 4, &Default::default(), rho, &mut rng)
                .unwrap();
        let sub_mpk = ValidatedTkdMpk::try_new(sub_raw).unwrap();
        let sub_kid = sub_mpk.master_key_id();
        split_dir
            .switch_sharded_identity(2 + sid as u64, 2, &drained_global, 2, sid, sub_kid, sub_mpk)
            .unwrap();
        assert_eq!(
            split_dir.select_for_account(accts[sid as usize]).unwrap().master_key_id(),
            sub_kid
        );
        if sid < 3 {
            assert_eq!(split_dir.select_for_account(accts[3]).unwrap().master_key_id(), global_kid);
        }
    }
    for sid in 0..4usize {
        assert!(split_dir.select_for_account(accts[sid]).is_ok());
    }
    let _ = shard_reps;
}
