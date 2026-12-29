use super::*;

#[test]
fn test_crls_refresh_before_next_update_with_monotonic_numbers() {
    let (_addr, shared) = start_cached_test_rta_acme_cluster("127.0.0.1:0", 19998, 1, true);
    let mut st = shared.lock().unwrap();
    let (crl0, root0, n0) = (st.latest_crl_der.clone(), st.latest_root_crl_der.clone(), st.last_crl_number);
    assert!(!crl0.is_empty() && !root0.is_empty() && n0 > 1_700_000_000);
    // Fresh CRLs are not re-signed ...
    let t_fresh = st.crl_this_update_unix.min(st.root_crl_this_update_unix);
    st.refresh_crls_if_stale_at(t_fresh + 60);
    assert_eq!((st.latest_crl_der.clone(), st.last_crl_number), (crl0.clone(), n0));
    // ... but half-way to nextUpdate both are re-signed with higher CRL numbers.
    let t_stale = st.crl_this_update_unix.max(st.root_crl_this_update_unix);
    st.refresh_crls_if_stale_at(t_stale + crate::acme_server::CRL_REFRESH_SECS + 1);
    assert_ne!(st.latest_crl_der, crl0);
    assert_ne!(st.latest_root_crl_der, root0);
    assert!(st.last_crl_number >= n0 + 2);
}

#[test]
fn test_audit_fixes_fastplane_mask_did_web_dns_caa_and_smt_monotonicity() {
    use crate::fast_plane::{ConsensusPurpose, ConsensusSession, FastConsensusPlane};
    use crate::identity::classify_identity_uri;
    use crate::p2p_node::{
        check_caa_issuance, dns_query, evaluate_caa_rrset, CaaProperty, CAA_ISSUER_DOMAIN,
        DNS_TYPE_CAA, DNS_TYPE_CNAME,
    };
    use crate::mtc_plants::{
        cert_smt_key, CertLifecycleStatus, CertRegistryLedger, CtCertRecord,
    };
    use serde_bytes::{ByteArray, ByteBuf};
    use std::io::{Read, Write};
    use std::net::{TcpListener, UdpSocket};
    use std::time::Duration;

    // 1. Fast plane binds pairwise PRF masks to `(state_root, round1_commit_digest)` as well
    //    as `(purpose, signer_set, height, view_round)` — distinct roots at the same height
    //    certify cleanly and fail wrong-purpose verification.
    let mut rng = ChaCha20Rng::seed_from_u64(0xA0D1_7001);
    let plane = FastConsensusPlane::bootstrap(43, 64, &mut rng);
    let q: Vec<u32> = (1..=43).collect();
    let r1_a = plane.preprocess_round1(
        &q,
        ConsensusSession {
            purpose: ConsensusPurpose::SmtRootCertification,
            height: 77,
            view_round: 0,
            state_root: [0x11; 32],
        },
        &mut rng,
    );
    let r1_b = plane.preprocess_round1(
        &q,
        ConsensusSession {
            purpose: ConsensusPurpose::SmtRootCertification,
            height: 77,
            view_round: 0,
            state_root: [0x22; 32],
        },
        &mut rng,
    );
    let sig_a = plane.certify(r1_a);
    let sig_b = plane.certify(r1_b);
    assert!(sig_a.verify_for(&plane.pk, ConsensusPurpose::SmtRootCertification));
    assert!(sig_b.verify_for(&plane.pk, ConsensusPurpose::SmtRootCertification));
    assert!(!sig_a.verify_for(&plane.pk, ConsensusPurpose::BlockFinality));
    assert_ne!(sig_a.c_tilde, sig_b.c_tilde);

    // 2. Identity URI classifier blocks `did:WEB:` uppercase bypass and uppercase URN NIDs.
    for bad in [
        "did:WEB:bank.example",
        "did:Web:bank.example:users:alice",
        "did:KEY:z6Mkh",
        "did:my_method:abc",
        "urn:DMSG:alice:v1",
        "urn:-bad:x",
        "urn:bad-:x",
    ] {
        assert!(
            classify_identity_uri(bad).is_err(),
            "{bad} must be rejected by classify_identity_uri"
        );
    }

    // 3. TCP DNS response with TC=1 MUST fail closed (never return empty answers for CAA).
    let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = udp.local_addr().unwrap();
    let tcp = TcpListener::bind(addr).unwrap();
    udp.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let srv = std::thread::spawn(move || {
        let mut qbuf = [0u8; 512];
        let (qn, peer) = udp.recv_from(&mut qbuf).unwrap();
        let mut tc_resp = qbuf[..qn].to_vec();
        tc_resp[2] = 0x83; // QR=1, AA=0, TC=1, RD=1
        tc_resp[3] = 0x80; // RA=1, RCODE=0
        udp.send_to(&tc_resp, peer).unwrap();
        if let Ok((mut s, _)) = tcp.accept() {
            let mut lbuf = [0u8; 2];
            if s.read_exact(&mut lbuf).is_ok() {
                let mut tq = vec![0u8; u16::from_be_bytes(lbuf) as usize];
                let _ = s.read_exact(&mut tq);
                let mut tr = tq;
                tr[2] = 0x83; // STILL TC=1 over TCP!
                tr[3] = 0x80;
                let _ = s.write_all(&(tr.len() as u16).to_be_bytes());
                let _ = s.write_all(&tr);
            }
        }
    });
    let raddr = addr.to_string();
    assert!(dns_query(&raddr, "trunc-tcp.test", DNS_TYPE_CAA)
        .unwrap_err()
        .contains("TC=1"));
    srv.join().unwrap();

    // 4. CAA CNAME loop and >8-hop chain fail closed (CAA_LOOKUP_FAILED, never fail-open).
    let encode_name = |name: &str| -> Vec<u8> {
        let mut out = Vec::new();
        for lbl in name.split('.') {
            out.push(lbl.len() as u8);
            out.extend_from_slice(lbl.as_bytes());
        }
        out.push(0);
        out
    };
    let mut zone: std::collections::BTreeMap<(String, u16), Vec<(String, u16, Vec<u8>)>> =
        std::collections::BTreeMap::new();
    zone.insert(
        ("loop.test".into(), DNS_TYPE_CAA),
        vec![
            ("loop.test".into(), DNS_TYPE_CNAME, encode_name("b.loop.test")),
            ("b.loop.test".into(), DNS_TYPE_CNAME, encode_name("loop.test")),
        ],
    );
    let mut deep = Vec::new();
    for i in 0..10 {
        let from = if i == 0 {
            "deep.test".to_string()
        } else {
            format!("h{i}.deep.test")
        };
        deep.push((from, DNS_TYPE_CNAME, encode_name(&format!("h{}.deep.test", i + 1))));
    }
    zone.insert(("deep.test".into(), DNS_TYPE_CAA), deep);
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let mock_r = spawn_mock_dns(zone, stop.clone()).to_string();
    assert!(check_caa_issuance(&mock_r, "loop.test", CAA_ISSUER_DOMAIN)
        .unwrap_err()
        .contains("CAA_LOOKUP_FAILED"));
    assert!(check_caa_issuance(&mock_r, "deep.test", CAA_ISSUER_DOMAIN)
        .unwrap_err()
        .contains("CAA_LOOKUP_FAILED"));
    stop.store(true, std::sync::atomic::Ordering::SeqCst);

    // RFC 8657 CAA parameters rejected fail-closed.
    let p = |v: &str| CaaProperty {
        critical: false,
        tag: "issue".into(),
        value: v.into(),
    };
    assert!(evaluate_caa_rrset(&[p("rootance.org; accounturi=https://x/1")], false, CAA_ISSUER_DOMAIN).is_err());
    assert!(evaluate_caa_rrset(&[p("rootance.org; validationmethods=http-01")], false, CAA_ISSUER_DOMAIN).is_err());

    // 5. CertRegistryLedger monotonicity: cannot overwrite Revoked -> Active; CA revocation allows reason 2.
    let mut smt = CertRegistryLedger::new();
    let ski = [0xAA; 20];
    let k = cert_smt_key(&ski, &[1, 2, 3]);
    let rec = CtCertRecord {
        serial_bytes: ByteBuf::from(vec![1, 2, 3]),
        subject_dn: "CN=ica.test".into(),
        spki_sha256: ByteArray::new([0x33; 32]),
        logged_at_height: 1,
        updated_at_height: 1,
        expires_at_height: 100,
        status: CertLifecycleStatus::Active,
        expires_at_unix_secs: 0,
    };
    smt.try_upsert_record(k, rec.clone(), 1).unwrap();
    assert!(smt.revoke_certificate_at(&k, 2, "270101000000Z", 2).is_err());
    smt.revoke_ca_certificate_at(&k, 2, "270101000000Z", 2).unwrap();
    assert!(smt.try_upsert_record(k, rec, 3).is_err());
}

#[test]
fn test_audit_fixes_snapshot_pools_rewards_slash_replay_and_syscall_cleanup() {
    use crate::chain_kernel::{
        GatewayOperation, PasskeyCredential, SystemPrimitivePayload,
        ACCOUNT_STAKE_BOND_URTA, GAS_COST_THRESHOLD_X509, MAX_PASSKEY_CREDENTIALS,
    };
    use crate::light_client::verify_account_proof_json;
    use crate::system_ops::{SystemOp, MAX_PENDING_SYSTEM_OPS};
    use crate::x509::encode_spki_ml_dsa_65;
    use serde_bytes::ByteBuf;

    let mut rng = ChaCha20Rng::seed_from_u64(0xA0D1_7002);
    let (mut chain, attestor_sks) = boot_test_sovereign_chain();
    let proposer = AccountId::GATEWAY_PROPOSER;

    // 1. Pre-block reward weighting + bounded carry drip on empty-pool start.
    //    Produce 5 blocks with NO stakers so carry accumulates in VALIDATOR_POOL.
    for _ in 0..5 {
        chain.produce_and_finalize_block(proposer, vec![]).unwrap();
    }
    let carry_after_empty = chain.staking_rewards.validator_carry_urta;
    assert!(carry_after_empty > 0);
    assert_reward_pools_solvent(&chain);

    let (alice, alice_sk) = open_test_staker(&mut chain, &mut rng, "a1", 0);
    chain
        .faucet_credit_devnet(alice, None, 0, 500 * MICRO_RTA, 2_000)
        .unwrap();
    // Same-block BondStake MUST NOT earn rewards from the block in which it bonds.
    let bond_tx = sign_passkey_tx(
        alice,
        "a1",
        1,
        SystemPrimitivePayload::BondStake { amount_urta: 1 },
        Some(&alice_sk),
        None,
    );
    let b_bond = chain.produce_and_finalize_block(proposer, vec![bond_tx]).unwrap();
    assert_eq!(
        chain.staking_reward_balance(&alice).unwrap().validator_urta,
        0,
        "same-block BondStake must not capture rewards from that block"
    );
    assert_reward_pools_solvent(&chain);
    // Next block: 1 uRTA staker cannot sweep all 6 blocks of historical carry at once!
    let b_next = chain.produce_and_finalize_block(proposer, vec![]).unwrap();
    let earned = chain.staking_reward_balance(&alice).unwrap().validator_urta;
    assert!(earned > 0 && earned <= b_next.validator_pool_urta * 2);
    assert!(
        chain.staking_rewards.validator_carry_urta > 0,
        "historical empty-pool carry must drip gradually rather than swept in 1 block"
    );
    assert_reward_pools_solvent(&chain);

    // 2. ClaimStakingRewards & DelegateStake have distinct signing_digest discriminants.
    let d_claim = sign_passkey_tx(alice, "a1", 99, SystemPrimitivePayload::ClaimStakingRewards, Some(&alice_sk), None).signing_digest();
    let d_del = sign_passkey_tx(
        alice,
        "a1",
        99,
        SystemPrimitivePayload::DelegateStake {
            validator_account: alice,
            amount_urta: 0,
            max_commission_bps: 0,
        },
        Some(&alice_sk),
        None,
    ).signing_digest();
    assert_ne!(d_claim, d_del);

    // 3. System pool accounts cannot be burned from, sponsored from, rotated, or set as identity owner.
    assert!(chain
        .mint_gas_by_burning_rta(AccountId::VALIDATOR_POOL, alice, 1, u64::MAX)
        .unwrap_err()
        .contains("SYSTEM_RESERVED"));
    assert!(chain
        .rotate_credential_from_gateway(
            AccountId::VALIDATOR_POOL,
            CosePasskeyAlg::MlDsa65PostQuantum,
            vec![0u8; 1952],
            false,
            None
        )
        .unwrap_err()
        .contains("SYSTEM_RESERVED"));
    assert!(chain
        .settle_gateway_operation(
            proposer,
            GatewayOperation {
                payer_account: alice,
                sponsor: Some((AccountId::VALIDATOR_POOL, "bad".into())),
                gas_cost: 1,
                note: "bad-sponsor".into(),
                ..Default::default()
            }
        )
        .unwrap_err()
        .contains("SYSTEM_RESERVED"));
    assert!(chain
        .apply_system_op(SystemOp::BindIdentity {
            record_key: serde_bytes::ByteArray::new([0u8; 32]),
            height: chain.height + 1,
            owner: AccountId::VALIDATOR_POOL,
            identity_uri: "urn:test:bad".into(),
        })
        .unwrap_err()
        .contains("user account"));

    // 4. 1-for-1 rotate_credential_from_gateway succeeds even at MAX_PASSKEY_CREDENTIALS (16).
    let (bob, _bob_sk) = open_test_staker(&mut chain, &mut rng, "b0", 10 * ACCOUNT_STAKE_BOND_URTA);
    let mut b1_sk = None;
    for i in 1..MAX_PASSKEY_CREDENTIALS {
        let (pk, sk) = keygen_ml_dsa_65(&mut rng);
        if i == 1 {
            b1_sk = Some(sk);
        }
        let cid = format!("b{i}");
        chain.accounts.get_mut(&bob).unwrap().credentials.insert(
            cid.clone(),
            PasskeyCredential {
                webauthn_rp_id_sha256: None,
                cred_id: cid,
                alg: CosePasskeyAlg::MlDsa65PostQuantum,
                public_key_bytes: ByteBuf::from(pk.into_bytes().to_vec()),
            },
        );
    }
    assert_eq!(chain.accounts[&bob].credentials.len(), MAX_PASSKEY_CREDENTIALS);
    let (new_bob_pk, _) = keygen_ml_dsa_65(&mut rng);
    let rot_cid = chain
        .rotate_credential_from_gateway(
            bob,
            CosePasskeyAlg::MlDsa65PostQuantum,
            new_bob_pk.into_bytes().to_vec(),
            false,
            Some("b0"),
        )
        .unwrap();
    assert_eq!(chain.accounts[&bob].credentials.len(), MAX_PASSKEY_CREDENTIALS);
    assert!(chain.accounts[&bob].credentials.contains_key(&rot_cid));
    assert!(!chain.accounts[&bob].credentials.contains_key("b0"));

    // 5. restore_ledger_snapshot clears stale finalized_chain & rejects duplicates / missing pools / overflow.
    let snap_ok = chain.export_ledger_snapshot();
    let mut dup_snap = snap_ok.clone();
    let mut fake_pool = dup_snap
        .accounts
        .iter()
        .find(|a| a.account_id == AccountId::VALIDATOR_POOL)
        .unwrap()
        .clone();
    fake_pool.liquid_urta = 0;
    dup_snap.accounts.push(fake_pool);
    assert!(chain
        .restore_ledger_snapshot(dup_snap)
        .unwrap_err()
        .contains("duplicate AccountId"));

    let mut missing_pool = snap_ok.clone();
    missing_pool.accounts.retain(|a| a.account_id != AccountId::ARCHIVE_POOL);
    assert!(chain
        .restore_ledger_snapshot(missing_pool)
        .unwrap_err()
        .contains("missing required system pool"));

    let mut ovf_snap = snap_ok.clone();
    assert!(ovf_snap.staking_rewards.header.validator.outstanding_urta > 0);
    ovf_snap.staking_rewards.validator_carry_urta = u64::MAX;
    assert!(chain
        .restore_ledger_snapshot(ovf_snap)
        .unwrap_err()
        .contains("overflow"));

    // Advance `chain` by 2 more blocks, then restore `snap_ok` onto the SAME non-empty instance:
    // finalized_chain MUST be cleared so the next block links to `snap_ok.last_block_header_hash`.
    let _ = chain.produce_and_finalize_block(proposer, vec![]).unwrap();
    let _ = chain.produce_and_finalize_block(proposer, vec![]).unwrap();
    chain.restore_ledger_snapshot(snap_ok.clone()).unwrap();
    assert!(chain.finalized_chain.is_empty());
    let after_restore = chain.produce_and_finalize_block(proposer, vec![]).unwrap();
    assert_eq!(
        after_restore.prev_block_hash,
        *snap_ok.last_block_header_hash
    );
    let mut replayer = boot_headless_replica_from(&chain);
    replayer.restore_ledger_snapshot(snap_ok).unwrap();
    replayer
        .replay_block(&after_restore, &chain.fast_consensus.pk)
        .unwrap();

    // 6. slash_validator spills into unbonding_urta AND journals SystemOp::SlashValidator for replay.
    let unbond_bob = sign_passkey_tx(
        bob,
        "b1",
        1,
        SystemPrimitivePayload::InitiateUnbond {
            amount_urta: 8 * ACCOUNT_STAKE_BOND_URTA,
        },
        b1_sk.as_ref(),
        None,
    );
    let _ = chain
        .produce_and_finalize_block(proposer, vec![unbond_bob])
        .unwrap();
    assert_eq!(
        chain.accounts[&bob].validator_bond(),
        2 * ACCOUNT_STAKE_BOND_URTA
    );
    assert_eq!(
        chain.accounts[&bob].unbonding_total(),
        8 * ACCOUNT_STAKE_BOND_URTA
    );
    let slash_snap = chain.export_ledger_snapshot();
    chain
        .slash_validator(bob, 5 * ACCOUNT_STAKE_BOND_URTA)
        .unwrap();
    assert_eq!(chain.accounts[&bob].validator_bond(), 0);
    assert_eq!(
        chain.accounts[&bob].unbonding_total(),
        5 * ACCOUNT_STAKE_BOND_URTA
    );
    let b_slash = chain.produce_and_finalize_block(proposer, vec![]).unwrap();
    assert!(b_slash
        .system_ops
        .iter()
        .any(|op| op.kind() == "SlashValidator"));
    let mut r_slash = boot_headless_replica_from(&chain);
    r_slash.restore_ledger_snapshot(slash_snap).unwrap();
    r_slash
        .replay_block(&b_slash, &chain.fast_consensus.pk)
        .unwrap();

    // 7. Tampered pos_seal / per-block gas_consumed rejected by verify_finalized_block (accounting_root).
    let mut bad_hdr = b_bond.clone();
    bad_hdr.gas_consumed = bad_hdr.gas_consumed.wrapping_add(1);
    assert!(verify_finalized_block(&bad_hdr, None, &chain.fast_consensus.pk).is_err());

    // 8. AccountState::canonical_hash commits cred.cred_id & light_client rejects mismatch.
    let mut proof_resp = crate::acme_server::account_proof_response(&chain, &alice).unwrap();
    let proof_json = crate::wire_codec::to_json_value(&proof_resp).unwrap();
    verify_account_proof_json(
        &proof_json,
        Some(&alice),
        Some(&chain.fast_consensus.pk.digest()),
    )
    .unwrap();
    let mut spoofed_acct = chain.accounts[&alice].clone();
    spoofed_acct.credentials.get_mut("a1").unwrap().cred_id = "spoofed".into();
    assert_ne!(
        spoofed_acct.canonical_hash(),
        chain.accounts[&alice].canonical_hash()
    );
    proof_resp.account = Some(spoofed_acct);
    let tampered_json = crate::wire_codec::to_json_value(&proof_resp).unwrap();
    assert!(verify_account_proof_json(&tampered_json, Some(&alice), None).is_err());

    // 9. Stage-2 ThresholdX509Sign failure revokes ghost Active SMT record & refunds same-window gas_consumed.
    let (sub_pk, _) = keygen_ml_dsa_65(&mut rng);
    let sub_pk_b = sub_pk.into_bytes();
    let spki_h: [u8; 32] = Sha256::digest(encode_spki_ml_dsa_65(&sub_pk_b)).into();
    let atts: Vec<_> = (1..=9u32)
        .map(|id| {
            DAcmeReplicaAttestation::sign_bound(
                id,
                "ghost.dmsg.net".into(),
                true,
                true,
                spki_h,
                alice,
                chain.height,
                chain.height + 50,
                77,
                &attestor_sks[&id],
            )
        })
        .collect();
    let win_before = chain.gas_rate.window_x509_gas_consumed;
    let req_tx = sign_passkey_tx(
        alice,
        "a1",
        2,
        SystemPrimitivePayload::RequestThresholdX509Cert {
            org_claim_ref: None,
            validity_days_override: None,
            profile: crate::x509::CertProfile::EndEntityTlsServer,
            uri_sans: vec![],
            email_sans: vec![],
            common_name: "ghost.dmsg.net".into(),
            dns_sans: vec!["ghost.dmsg.net".into()],
            subject_pk: sub_pk_b.into(),
            dacme_attestations: atts,
            shortlived: false,
            max_gas: 960,
        },
        Some(&alice_sk),
        None,
    );
    let _ = chain.produce_and_finalize_block(proposer, vec![req_tx]).unwrap();
    assert_eq!(chain.gas_rate.window_x509_gas_consumed, win_before + GAS_COST_THRESHOLD_X509);
    let serial_be = match &chain.pending_syscalls[0] {
        crate::chain_kernel::QueuedThresholdSyscall::ThresholdX509Sign {
            serial_be, ..
        } => serial_be.to_vec(),
        _ => panic!("expected ThresholdX509Sign"),
    };
    let ghost_key = crate::mtc_plants::cert_smt_key(&chain.ica_ski, &serial_be);
    assert_eq!(
        chain.cert_registry.records[&ghost_key].status,
        crate::mtc_plants::CertLifecycleStatus::PendingIssuance {
            call_id: chain.pending_syscalls[0].call_id()
        }
    );
    let failed_call_id = chain.pending_syscalls[0].call_id();
    // Drain pre-sig pool and poison quorum with invalid node id so Stage 2 fails deterministically.
    if let crate::chain_kernel::QueuedThresholdSyscall::ThresholdX509Sign {
        signer_quorum,
        ..
    } = &mut chain.pending_syscalls[0]
    {
        signer_quorum[0] = 999;
    }
    let b_fail = chain.produce_and_finalize_block(proposer, vec![]).unwrap();
    assert_eq!(b_fail.gas_refunded, GAS_COST_THRESHOLD_X509);
    assert_eq!(
        chain.cert_registry.records[&ghost_key].status,
        crate::mtc_plants::CertLifecycleStatus::CanceledIssuance {
            call_id: failed_call_id,
            reason_code: 5
        },
        "failed ThresholdX509Sign must not leave a ghost Active record"
    );
    assert_eq!(
        chain.gas_rate.window_x509_gas_consumed, win_before,
        "same-window SyscallFailed refund must revert window_x509_gas_consumed"
    );

    // 10. RevokeCertRecord is exempt from MAX_PENDING_SYSTEM_OPS backlog cap.
    let active_key = crate::mtc_plants::cert_smt_key(&chain.ica_ski, &[9, 9, 9]);
    chain.cert_registry.upsert_record(
        active_key,
        crate::mtc_plants::CtCertRecord {
            serial_bytes: ByteBuf::from(vec![9, 9, 9]),
            subject_dn: "CN=unblock.test".into(),
            spki_sha256: serde_bytes::ByteArray::new([0x44; 32]),
            logged_at_height: 1,
            updated_at_height: 1,
            expires_at_height: 99_999,
            status: crate::mtc_plants::CertLifecycleStatus::Active,
            expires_at_unix_secs: 0,
        },
        1,
    );
    while chain.pending_system_ops.len() < MAX_PENDING_SYSTEM_OPS {
        chain.pending_system_ops.push(SystemOp::SetCertOwner {
            serial_be: ByteBuf::from(vec![1]),
            owner: alice,
        });
    }
    assert!(chain
        .apply_system_op(SystemOp::SetCertOwner {
            serial_be: ByteBuf::from(vec![2]),
            owner: alice,
        })
        .unwrap_err()
        .contains("SYSTEM_OP_BACKLOG"));
    chain
        .apply_system_op(SystemOp::RevokeCertRecord {
            record_key: serde_bytes::ByteArray::new(active_key),
            height: chain.height + 1,
            reason_code: 1,
            revocation_utc: "270101000000Z".into(),
        })
        .unwrap();
}

#[test]
fn test_audit_fixes_gateway_genesis_tamper_and_crl_persistence() {
    use crate::acme_server::{
        start_gateway_with_config, GatewayConfig, GatewayPersistentSnapshot,
    };
    use crate::storage::{
        load_compact_cbor_if_exists, save_compact_cbor_atomic, state_snapshot_path,
    };

    let dir = std::env::temp_dir().join(format!(
        "rta-audit-gw-{}-{}",
        std::process::id(),
        crate::clock::unix_now_ms()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let make_cfg = |initial_presig_bundles: usize| GatewayConfig {
        bind_addr: "127.0.0.1:0".into(),
        default_http01_port: 19997,
        data_dir: Some(dir.clone()),
        initial_presig_bundles,
        tkd_pool_slots: 4,
        ..GatewayConfig::devnet_local()
    };

    // 1. Simulate a clock rollback. Check each refresh against the prior
    // persisted counter, independent of elapsed time during signing.
    let bumped_crl_num = {
        let (_addr, shared, handle) = start_gateway_with_config(make_cfg(2)).unwrap();
        let n = {
            let mut st = shared.lock().unwrap();
            st.last_crl_number = crate::time_util::unix_now_secs() + 3_600;
            for _ in 0..5 {
                let previous = st.last_crl_number;
                let due = st.crl_this_update_unix.max(st.root_crl_this_update_unix)
                    + crate::acme_server::CRL_REFRESH_SECS;
                st.refresh_crls_if_stale_at(due);
                assert!(st.last_crl_number >= previous + 2, "both issuers must advance");
            }
            st.last_crl_number
        };
        handle.stop();
        n
    };

    // 2. Restart must preserve monotonicity (`last_crl_number > bumped_crl_num`).
    {
        let (_addr, shared, handle) = start_gateway_with_config(make_cfg(0)).unwrap();
        let after_restart = shared.lock().unwrap().last_crl_number;
        assert!(
            after_restart > bumped_crl_num,
            "expected strict CRL number monotonicity across restart: {after_restart} <= {bumped_crl_num}"
        );
        handle.stop();
    }

    // 3. Tampering with `root_cert_der` inside `state.cbor` MUST be rejected on restart
    //    rather than silently overwriting the verified `devnet_keys.cbor` certificate.
    let sp = state_snapshot_path(&dir);
    let mut snap: GatewayPersistentSnapshot =
        load_compact_cbor_if_exists(&sp).unwrap().unwrap();
    let mut bad_root = snap.root_cert_der.to_vec();
    bad_root[0] ^= 0xFF;
    snap.root_cert_der = serde_bytes::ByteBuf::from(bad_root);
    save_compact_cbor_atomic(&sp, &snap, false).unwrap();

    let err = match start_gateway_with_config(make_cfg(0)) {
        Ok((_a, _s, h)) => {
            h.stop();
            panic!("expected tampered state.cbor root_cert_der to be rejected");
        }
        Err(e) => e,
    };
    assert!(err.contains("do not match verified devnet_keys.cbor"), "{err}");
    let _ = std::fs::remove_dir_all(&dir);
}
