use super::*;

#[test]
fn test_wall_clock_slots_staking_rewards_claims_and_merkle_account_proofs() {
    use crate::chain_kernel::{acct_state_key, verify_standalone_v8_state_proof, ChainLedgerSnapshot};
    use crate::clock::{unix_now_ms, ChainClock, MAX_RUN_AHEAD_SLOTS, SLOT_MS};
    use crate::light_client::verify_account_proof_json;
    use crate::stable_codec::{from_compact_slice, to_canonical_compact_vec};
    let mut rng = ChaCha20Rng::seed_from_u64(20_261_208);
    let (mut chain, _) = boot_headless_test_chain();
    let val_acct = AccountId::GATEWAY_PROPOSER;
    assert_eq!(chain.clock, ChainClock::Manual);

    // 1. Stakers earn pro rata: validator pool by bond (+ delegated), signer pool strictly by
    //    active committee L2 signers (non-committee L2 registrants earn 0 SIGNER_POOL).
    let (val, val_sk) = open_test_staker(&mut chain, &mut rng, "val", 300 * MICRO_RTA);
    let (sig, sig_sk) = open_test_staker(&mut chain, &mut rng, "sig", 100 * MICRO_RTA);
    chain.seed_genesis_l2_signer_bond(sig, 100 * MICRO_RTA).unwrap();
    let (sig2, _sig2_sk) = open_test_l2_staker(&mut chain, &mut rng, "sig2", 100 * MICRO_RTA);
    let (standby, _standby_sk) =
        open_test_l2_staker(&mut chain, &mut rng, "standby", 100 * MICRO_RTA);
    let (idle, idle_sk) = open_test_staker(&mut chain, &mut rng, "idle", 0);
    for (idx, acct) in [sig, sig2, standby].into_iter().enumerate() {
        let (ek, _) = rta_zk::ml_kem_768_keygen_from_seed([idx as u8 + 1; 32], [idx as u8 + 9; 32]);
        let (apk, _) = keygen_ml_dsa_65(&mut rng);
        chain.l2_signers.insert(
            acct,
            crate::committee::L2SignerRegistration {
                account: acct,
                auth_pk: serde_bytes::ByteArray::new(apk.into_bytes()),
                kem_ek: serde_bytes::ByteBuf::from(ek.to_vec()),
                endpoint_hint: "127.0.0.1:9100".into(),
                registered_height: 0,
                active: true,
                key_lock_until_height: 0,
            },
        );
    }
    chain
        .bootstrap_committee_epoch(crate::committee::CommitteeEpochState {
            key_slot: crate::committee::ThresholdKeySlot::Ica,
            epoch: 1,
            threshold: 2,
            public_key_bytes: serde_bytes::ByteBuf::from(chain.ica_transcript.pk_bytes.to_vec()),
            members: [(1, sig), (2, sig2)].into(),
            share_commitments: [
                (1, serde_bytes::ByteArray::new([1; 32])),
                (2, serde_bytes::ByteArray::new([2; 32])),
            ]
            .into(),
            transport_keys: Default::default(),
            pending_reshare: None,
            pairwise_seed_commitments: Default::default(),
            pair_versions: Default::default(),
            active_signing_disputes: Default::default(),
        })
        .unwrap();
    chain.clear_genesis_system_ops();
    assert!(chain.accounts[&sig].l2_reward_active());
    assert!(chain.accounts[&sig2].l2_reward_active());
    assert!(!chain.accounts[&standby].l2_reward_active());

    let b1 = chain.produce_and_finalize_block(val_acct, vec![]).unwrap();
    assert!(b1.validator_pool_urta > 0 && b1.signer_pool_urta > 0);
    assert_reward_pools_solvent(&chain);
    let pv = chain.staking_reward_balance(&val).unwrap();
    let ps = chain.staking_reward_balance(&sig).unwrap();
    let ps2 = chain.staking_reward_balance(&sig2).unwrap();
    assert!(pv.validator_urta > 0 && pv.signer_urta == 0);
    assert!(ps.signer_urta > 0, "active committee L2 signer earns from the 40% signer pool");
    assert_eq!((ps2.validator_urta, ps2.signer_urta), (0, ps.signer_urta));
    assert!(pv.validator_urta.abs_diff(3 * ps.validator_urta) <= 3, "300:100 bond ratio");
    assert_eq!(
        chain.staking_reward_balance(&standby).unwrap(),
        Default::default()
    );
    assert_eq!(
        chain.staking_reward_balance(&idle).unwrap(),
        Default::default()
    );
    assert_eq!(
        chain
            .staking_reward_balance(&AccountId::VALIDATOR_POOL)
            .unwrap(),
        Default::default()
    );

    // 2. ClaimStakingRewards pays exactly the pending balance (rewards of the claim block are
    //    distributed after the transactions) and keeps both pools solvent.
    let liquid_before = chain.accounts[&val].liquid_urta;
    let claimable = pv.total().unwrap();
    let carry_before = chain.staking_rewards.validator_carry_urta;
    let claim = sign_passkey_tx(val, "val", 1, SystemPrimitivePayload::ClaimStakingRewards, Some(&val_sk), None);
    let b2 = chain.produce_and_finalize_block(val_acct, vec![claim]).unwrap();
    assert_eq!(chain.accounts[&val].liquid_urta, liquid_before + claimable);
    assert_reward_pools_solvent(&chain);
    let after = chain.staking_reward_balance(&val).unwrap();
    assert!(after.validator_urta > 0 && after.validator_urta <= b2.validator_pool_urta + carry_before);
    // Nothing to claim -> rejected (and nothing is charged).
    let empty = sign_passkey_tx(idle, "idle", 1, SystemPrimitivePayload::ClaimStakingRewards, Some(&idle_sk), None);
    assert!(chain
        .produce_and_finalize_block(val_acct, vec![empty])
        .unwrap_err()
        .contains("NO_STAKING_REWARDS"));
    let sig_claim = sign_passkey_tx(sig, "sig", 1, SystemPrimitivePayload::ClaimStakingRewards, Some(&sig_sk), None);
    let b3 = chain.produce_and_finalize_block(val_acct, vec![sig_claim]).unwrap();
    assert_reward_pools_solvent(&chain);
    verify_finalized_block(&b2, Some(&b1), &chain.fast_consensus.pk).unwrap();
    verify_finalized_block(&b3, Some(&b2), &chain.fast_consensus.pk).unwrap();

    // 3. Wall-clock slot heights: an idle period skips heights and pays emission per slot.
    let idle_slots = 1_000;
    chain.clock = ChainClock::WallClock {
        genesis_unix_ms: unix_now_ms() - (b3.height + idle_slots) * SLOT_MS,
    };
    let b4 = chain.produce_and_finalize_block(val_acct, vec![]).unwrap();
    assert!(b4.height >= b3.height + idle_slots);
    assert_eq!(b4.emission_slots, b4.height - b3.height);
    assert!(b4.timestamp_unix_ms >= b3.timestamp_unix_ms);
    assert!(b4.validator_pool_urta > 500 * b3.validator_pool_urta, "emission is paid per elapsed slot");
    verify_finalized_block(&b4, Some(&b3), &chain.fast_consensus.pk).unwrap();
    // A burst within the same slot advances one height per block (one slot of emission).
    let b5 = chain.produce_and_finalize_block(val_acct, vec![]).unwrap();
    assert_eq!(b5.emission_slots, b5.height - b4.height);
    verify_finalized_block(&b5, Some(&b4), &chain.fast_consensus.pk).unwrap();
    // Tampered slot accounting is rejected by light clients.
    let mut forged = b5.clone();
    forged.emission_slots += 1;
    assert!(verify_finalized_block(&forged, Some(&b4), &chain.fast_consensus.pk).is_err());
    let mut backwards = b5.clone();
    backwards.timestamp_unix_ms = b4.timestamp_unix_ms - 1;
    assert!(verify_finalized_block(&backwards, Some(&b4), &chain.fast_consensus.pk).is_err());
    // Running more than MAX_RUN_AHEAD_SLOTS ahead of the wall clock is refused.
    let saved_clock = chain.clock;
    chain.clock = ChainClock::WallClock {
        genesis_unix_ms: unix_now_ms() - (chain.height - MAX_RUN_AHEAD_SLOTS - 5) * SLOT_MS,
    };
    let height_before = chain.height;
    assert!(chain
        .produce_and_finalize_block(val_acct, vec![])
        .unwrap_err()
        .contains("BLOCK_RATE_LIMITED"));
    assert_eq!(chain.height, height_before);
    chain.clock = saved_clock;

    // 4. Clean-Slate V8 unified state proofs (inclusion & adjacent-key exclusion) verify
    //    against the finalized state_root / block_state_root.
    let last = chain.finalized_chain.last().unwrap().clone();
    assert_eq!(last.block_state_root, last.recompute_state_root());
    assert_eq!(last.state_root, chain.v8_state_root());
    for id in [val, sig, idle, AccountId::VALIDATOR_POOL, AccountId::SIGNER_POOL] {
        let (state_hash, proof) = chain.account_proof(&id).unwrap();
        assert_eq!(state_hash, chain.accounts[&id].canonical_hash());
        let key = acct_state_key(&id);
        let proven = verify_standalone_v8_state_proof(&proof, &key, &last.state_root)
            .unwrap()
            .expect("inclusion proof for active account");
        assert_eq!(proven, crate::state_delta::encode_acct_value(&chain.accounts[&id]).unwrap());
        let stranger = AccountId::from_bytes([0x5A; 16]);
        assert!(verify_standalone_v8_state_proof(&proof, &acct_state_key(&stranger), &last.state_root).is_err());
    }
    let stranger = AccountId::from_bytes([0x5A; 16]);
    assert!(chain.account_proof(&stranger).is_none());
    let excl_proof = chain.v8_state_proof(&acct_state_key(&stranger)).unwrap();
    assert!(verify_standalone_v8_state_proof(&excl_proof, &acct_state_key(&stranger), &last.state_root).unwrap().is_none());
    // The gateway's proof bundle verifies end to end (V8 state key -> Merkle path -> V8 state_root ->
    // BlockFinality signature), with and without a pinned consensus key.
    let pk_digest = chain.fast_consensus.pk.digest();
    let bundle = crate::acme_server::account_proof_json(&chain, &val).unwrap();
    let ok = verify_account_proof_json(&bundle, Some(&val), Some(&pk_digest)).unwrap();
    assert_eq!((ok.height, ok.account, ok.consensus_pk_pinned), (last.height, chain.accounts[&val].clone(), true));
    assert!(!verify_account_proof_json(&bundle, None, None).unwrap().consensus_pk_pinned);
    assert!(verify_account_proof_json(&bundle, Some(&sig), None).unwrap_err().contains("expected"));
    assert!(verify_account_proof_json(&bundle, None, Some(&[0u8; 32])).unwrap_err().contains("UNTRUSTED_KEY"));
    let mut inflated = chain.accounts[&val].clone();
    inflated.liquid_urta += 1_000 * MICRO_RTA;
    for (path, value) in [
        ("/account", crate::wire_codec::to_json_value(&inflated).unwrap()),
        ("/account_state_hash", serde_json::json!(hex::encode(inflated.canonical_hash()))),
        ("/proof/Standalone/finality/header/total_supply_urta", serde_json::json!(last.total_supply_urta + 1)),
        ("/proof/Standalone/finality/header/height", serde_json::json!(last.height + 1)),
    ] {
        let mut forged = bundle.clone();
        *forged.pointer_mut(path).unwrap() = value;
        assert!(verify_account_proof_json(&forged, None, None).is_err(), "{path} forgery accepted");
    }

    // 5. Clock, last timestamp and the reward ledger survive a snapshot round trip; a snapshot
    //    whose pools disagree with the ledger is rejected without touching the chain.
    let snap = chain.export_ledger_snapshot();
    let bytes = to_canonical_compact_vec(&snap).unwrap();
    let back: ChainLedgerSnapshot = from_compact_slice(&bytes).unwrap();
    let mut corrupt: ChainLedgerSnapshot = from_compact_slice(&bytes).unwrap();
    corrupt.staking_rewards.validator_carry_urta += 1;
    let (mut chain2, _) = boot_headless_test_chain();
    chain2.tkd_mpk = chain.tkd_mpk.clone();
    let h2 = chain2.height;
    assert!(chain2
        .restore_ledger_snapshot(corrupt)
        .unwrap_err()
        .contains("reward pools"));
    assert_eq!(chain2.height, h2);
    chain2.restore_ledger_snapshot(back).unwrap();
    assert_eq!(chain2.clock, chain.clock);
    assert_eq!(chain2.last_block_timestamp_ms, chain.last_block_timestamp_ms);
    assert_eq!(chain2.staking_rewards, chain.staking_rewards);
    assert_eq!(chain2.v8_state_root(), chain.v8_state_root());
    assert_eq!(chain2.v8_state_root(), last.state_root);
}

#[test]
fn test_block_replay_reproduces_every_state_root_and_rejects_tampering() {
    use crate::chain_kernel::{ChainLedgerSnapshot, GatewayOperation};
    use crate::stable_codec::{from_compact_slice, to_canonical_compact_vec};
    use crate::system_ops::SystemOp;
    use crate::x509::generate_random_serial_16;
    use serde_bytes::{ByteArray, ByteBuf};
    let mut rng = ChaCha20Rng::seed_from_u64(20_261_209);
    let (mut chain, attestor_sks) = boot_test_sovereign_chain();
    let proposer = AccountId::GATEWAY_PROPOSER;
    let pk = chain.fast_consensus.pk.clone();
    let mldsa_cred = |cid: &str, pk: &[u8]| PasskeyCredential {
        webauthn_rp_id_sha256: None,
        cred_id: cid.into(),
        alg: CosePasskeyAlg::MlDsa65PostQuantum,
        public_key_bytes: pk.to_vec().into(),
    };

    // 0. A journaled faucet operation is already pending when the replayer's genesis
    //    snapshot is taken (it survives the compact-CBOR round trip, snapshot key 27).
    let (a_pk, a_sk) = keygen_ml_dsa_65(&mut rng);
    let a_pk_b = a_pk.into_bytes();
    let alice = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, &a_pk_b, 0);
    let a_open = test_faucet_opening(&chain.chain_id, alice, "a-pq", &a_pk_b, &a_sk, true);
    chain
        .apply_system_op(SystemOp::FaucetCredit {
            account: alice,
            opening: Some(a_open),
            add_bond_urta: 50 * MICRO_RTA,
            add_liquid_urta: 20 * MICRO_RTA,
            add_gas: 0,
        })
        .unwrap();
    let genesis_bytes = to_canonical_compact_vec(&chain.export_ledger_snapshot()).unwrap();
    let mut blocks = Vec::new();

    // 1. Gateway-operation block: ACME-style account opening + welcome burn, atomically with
    //    the pending journal. A failing operation rolls everything back.
    let (b_pk, b_sk) = keygen_ml_dsa_65(&mut rng);
    let b_pk_b = b_pk.into_bytes();
    let bob = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, &b_pk_b, 0);
    let quote = chain.gas_rate.quote_burn_urta(100).unwrap();
    let open_bob = SystemOp::RegisterAccount {
        account: bob,
        add_bond_urta: 0,
        add_liquid_urta: 5 * MICRO_RTA + quote,
        credential: mldsa_cred("b-pq", &b_pk_b),
        derivation_nonce: 0,
        pq_lock: true,
    };
    let state_before = chain.v8_state_root();
    let err = chain
        .settle_gateway_operation(
            proposer,
            GatewayOperation {
                payer_account: bob,
                note: "acme-new-account".into(),
                ops: vec![
                    open_bob.clone(),
                    SystemOp::MintGasByBurn { payer: bob, recipient: bob, gas_amount: 100, max_burn_urta: quote - 1 },
                ],
                ..Default::default()
            },
        )
        .unwrap_err();
    assert!(!err.is_empty());
    assert_eq!(chain.v8_state_root(), state_before, "rolled back");
    assert_eq!(chain.pending_system_ops.len(), 1, "only the earlier faucet op is pending");
    let (b1, _) = chain
        .settle_gateway_operation(
            proposer,
            GatewayOperation {
                payer_account: bob,
                note: "acme-new-account".into(),
                ops: vec![
                    open_bob,
                    SystemOp::MintGasByBurn { payer: bob, recipient: bob, gas_amount: 100, max_burn_urta: quote },
                ],
                ..Default::default()
            },
        )
        .unwrap();
    let kinds: Vec<&str> = b1.system_ops.iter().map(SystemOp::kind).collect();
    assert_eq!(kinds, ["FaucetCredit", "RegisterAccount", "MintGasByBurn"]);
    assert!(chain.pending_system_ops.is_empty() && chain.accounts[&bob].minted_gas == 100);
    blocks.push(b1);

    // 2. Transaction block: Gas burn, an identity record (serial derived from the block
    //    entropy), a threshold X.509 syscall and a transfer.
    let rate = chain.gas_rate.gas_price_urta;
    let dom = "replay.dmsg.net".to_string();
    let (c_pk, _) = keygen_ml_dsa_65(&mut rng);
    let c_pk_b = c_pk.into_bytes();
    let spki_hash: [u8; 32] = Sha256::digest(encode_spki_ml_dsa_65(&c_pk_b)).into();
    let atts: Vec<_> = (1..=9u32)
        .map(|id| {
            DAcmeReplicaAttestation::sign_bound(
                id,
                dom.clone(),
                true,
                true,
                spki_hash,
                alice,
                chain.height,
                chain.height + 100,
                1,
                &attestor_sks[&id],
            )
        })
        .collect();
    let tx = |nonce: u64, payload| sign_passkey_tx(alice, "a-pq", nonce, payload, Some(&a_sk), None);
    let b2 = chain
        .produce_and_finalize_block(
            proposer,
            vec![
                tx(
                    1,
                    SystemPrimitivePayload::BurnRtaForGas {
                        recipient: alice,
                        gas_amount: 600,
                        max_burn_urta: 601 * rate,
                    },
                ),
                tx(
                    2,
                    SystemPrimitivePayload::RegisterMtcCert {
                        root_track: crate::pki_chain::RootTrack::SovereignNative,
                        identity_uri: "urn:dmsg:alice:v1".into(),
                        spki_sha256: [0x55; 32].into(),
                        dacme_attestations: vec![],
                        shortlived: false,
                        spki_der: None,
                    },
                ),
                tx(
                    3,
                    SystemPrimitivePayload::RequestThresholdX509Cert {
                        org_claim_ref: None,
                        validity_days_override: None,
                        profile: crate::x509::CertProfile::EndEntityTlsServer,
                        uri_sans: vec![],
                        email_sans: vec![],
                        common_name: dom.clone(),
                        dns_sans: vec![dom.clone()],
                        subject_pk: c_pk_b.into(),
                        dacme_attestations: atts,
                        shortlived: false,
                        max_gas: 960,
                    },
                ),
                tx(
                    4,
                    SystemPrimitivePayload::TransferRta {
                        to: bob,
                        amount_urta: MICRO_RTA,
                    },
                ),
            ],
        )
        .unwrap();
    assert_eq!(b2.txs.len(), 4);
    assert!(chain
        .cert_owners
        .contains_key(&crate::mtc_plants::encode_mtc_serial(
            crate::mtc_plants::TRACK_B_INITIAL_LOG_NUMBER,
            0
        ).unwrap().to_be_bytes()[..]));
    assert_eq!(chain.pending_syscalls.len(), 1);
    blocks.push(b2);
    // 3. Empty block delivering the threshold X.509 receipt (recorded for replay).
    let b3 = chain.produce_and_finalize_block(proposer, vec![]).unwrap();
    assert_eq!(b3.delivered_receipts.len(), 1);
    blocks.push(b3);

    // 4. ICCSA-style re-binding with fee: supersede + new record + binding + owner.
    let h4 = chain.next_block_height().unwrap();
    let serial4 = generate_random_serial_16(&mut rng);
    let key4 = cert_smt_key(&chain.ica_ski, &serial4);
    let uri = "urn:dmsg:alice:v1".to_string();
    let rev_utc = crate::time_util::format_x509_time_from_unix(1_800_000_000);
    let (b4, _) = chain
        .settle_gateway_operation(
            proposer,
            GatewayOperation {
                payer_account: alice,
                gas_cost: GAS_COST_MTC_ENTRY,
                note: format!("iccsa-rotate:{}", uri),
                ops: vec![
                    SystemOp::SupersedeIdentity { height: h4, revocation_utc: rev_utc.clone(), identity_uri: uri.clone() },
                    SystemOp::UpsertCertRecord {
                        record_key: ByteArray::new(key4),
                        height: h4,
                        record: CtCertRecord {
                            serial_bytes: ByteBuf::from(serial4.clone()),
                            subject_dn: uri.clone(),
                            spki_sha256: ByteArray::new([0x77; 32]),
                            logged_at_height: h4,
                            updated_at_height: h4,
                            expires_at_height: h4 + DEFAULT_LEAF_VALIDITY_BLOCKS,
                            status: CertLifecycleStatus::Active,
                            expires_at_unix_secs: 0,
                        },
                    },
                    SystemOp::BindIdentity { record_key: ByteArray::new(key4), height: h4, owner: alice, identity_uri: uri.clone() },
                    SystemOp::SetCertOwner { serial_be: ByteBuf::from(serial4), owner: alice },
                ],
                at_height: Some(h4),
                sponsor: None,
            },
        )
        .unwrap();
    assert_eq!(b4.height, h4);
    blocks.push(b4);

    // 5. A revocation is applied and journaled first, then sealed by the next block.
    let h5 = chain.next_block_height().unwrap();
    chain
        .apply_system_op(SystemOp::RevokeCertRecord {
            record_key: ByteArray::new(key4),
            height: h5,
            reason_code: 1,
            revocation_utc: rev_utc.clone(),
        })
        .unwrap();
    let b5 = chain.produce_and_finalize_block(proposer, vec![]).unwrap();
    assert_eq!(b5.system_ops.len(), 1);
    blocks.push(b5);

    // 6. ACME keyChange-style credential rotation (0-Gas gateway block).
    let (n_pk, _) = keygen_ml_dsa_65(&mut rng);
    let (b6, _) = chain
        .settle_gateway_operation(
            proposer,
            GatewayOperation {
                payer_account: bob,
                note: "acme-key-change".into(),
                ops: vec![SystemOp::RotateCredential {
                    account: bob,
                    alg: CosePasskeyAlg::MlDsa65PostQuantum,
                    public_key_bytes: n_pk.into_bytes().to_vec().into(),
                    enable_pq_lock: true,
                    revoke_cred_id: None,
                }],
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(chain.accounts[&bob].credentials.len(), 2);
    blocks.push(b6);
    for pair in blocks.windows(2) {
        verify_finalized_block(&pair[1], Some(&pair[0]), &pk).unwrap();
    }
    let _ = b_sk;

    // 7. A replayer that starts from the genesis snapshot (same genesis configuration)
    //    reproduces every block and ends in the identical state.
    let genesis = || -> ChainLedgerSnapshot { from_compact_slice(&genesis_bytes).unwrap() };
    // The ledger snapshot carries ledger state only; a replayer boots from the SAME genesis
    // configuration (chain id, ICA identity, dACME attestor keys, consensus key).
    let fresh_replica = |snap: ChainLedgerSnapshot| {
        let mut r = boot_headless_replica_from(&chain);
        r.restore_ledger_snapshot(snap).unwrap();
        r
    };
    let mut replica = fresh_replica(genesis());
    assert_eq!(replica.pending_system_ops.len(), 1);
    for blk in &blocks {
        replica.replay_block(blk, &pk).unwrap();
    }
    assert_eq!(replica.height, chain.height);
    assert_eq!(replica.last_block_header_hash, chain.last_block_header_hash);
    assert_eq!(replica.cert_registry.root(), chain.cert_registry.root());
    assert_eq!(replica.v8_state_root(), chain.v8_state_root());
    assert_eq!(replica.total_liquid_and_locked_supply_urta, chain.total_liquid_and_locked_supply_urta);
    assert!(replica.pending_system_ops.is_empty() && replica.pending_syscalls.is_empty());

    // 8. Tampering is rejected: body commitments, divergent starting state, wrong order.
    let mut forged = blocks[1].clone();
    forged.txs.pop();
    assert!(verify_finalized_block(&forged, None, &pk).unwrap_err().contains("tx_merkle_root"));
    let mut forged = blocks[0].clone();
    if let SystemOp::FaucetCredit { add_liquid_urta, .. } = &mut forged.system_ops[0] {
        *add_liquid_urta += 1;
    }
    assert!(verify_finalized_block(&forged, None, &pk).unwrap_err().contains("system_ops_root"));
    let mut skewed = genesis();
    skewed.cumulative_burned_urta += 1;
    let err = fresh_replica(skewed).replay_block(&blocks[0], &pk).unwrap_err();
    assert!(err.contains("REPLAY_DIVERGED"), "{err}");
    let err = fresh_replica(genesis()).replay_block(&blocks[1], &pk).unwrap_err();
    assert!(err.contains("REPLAY_LINKAGE"), "{err}");
    let mut no_journal = genesis();
    no_journal.pending_system_ops.clear();
    assert!(boot_headless_replica_from(&chain)
        .restore_ledger_snapshot(no_journal.clone())
        .is_err());
    for acct in &mut no_journal.accounts {
        if let Some(s) = acct.stake.as_mut() {
            s.pending_system = None;
        }
    }
    let err = fresh_replica(no_journal).replay_block(&blocks[0], &pk).unwrap_err();
    assert!(!err.is_empty());
}

#[test]
fn gateway_block_charges_every_payer_and_replays() {
    use crate::stable_codec::{from_compact_slice, to_canonical_compact_vec};
    use crate::system_ops::{GatewayFeeRecord, SystemOp};
    let mut rng = ChaCha20Rng::seed_from_u64(0xfee5);
    let (mut chain, _) = boot_test_sovereign_chain();
    let proposer = AccountId::GATEWAY_PROPOSER;
    let mut open = |gas: u64, liquid: u64| {
        let (pk, sk) = keygen_ml_dsa_65(&mut rng);
        let pk = pk.into_bytes();
        let id = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, &pk, 0);
        let opening = test_faucet_opening(&chain.chain_id, id, "pq", &pk, &sk, true);
        chain
            .apply_system_op(SystemOp::FaucetCredit {
                account: id,
                opening: Some(opening),
                add_bond_urta: 0,
                add_liquid_urta: liquid,
                add_gas: gas,
            })
            .unwrap();
        id
    };
    let prepaid = open(10, 0);
    let customer = open(0, 0);
    let sponsor = open(1, 50 * MICRO_RTA);
    chain.produce_and_finalize_block(proposer, vec![]).unwrap();
    let genesis = to_canonical_compact_vec(&chain.export_ledger_snapshot()).unwrap();

    let fee = |payer, sponsor: Option<AccountId>, gas| GatewayFeeRecord {
        payer_account: payer,
        sponsor_account: sponsor,
        sponsor_id: sponsor.map(|_| "sponsor".into()),
        gas_cost: gas,
        note: "order".into(),
    };
    let before = chain.v8_state_root();
    // An incomplete sponsor pair must not silently bill the customer.
    for missing_id in [true, false] {
        let mut partial = fee(prepaid, Some(sponsor), 1);
        if missing_id {
            partial.sponsor_id = None;
        } else {
            partial.sponsor_account = None;
        }
        let err = chain
            .settle_gateway_fees(proposer, vec![partial], vec![], None)
            .unwrap_err();
        assert_eq!(err, "GATEWAY_FEE_INCOMPLETE_SPONSOR");
        assert_eq!(chain.v8_state_root(), before);
    }
    // One payer that cannot pay leaves nobody charged.
    let unfunded = vec![fee(prepaid, None, 2), fee(customer, None, 1)];
    let err = chain
        .settle_gateway_fees(proposer, unfunded, vec![], None)
        .unwrap_err();
    assert!(err.contains("INSUFFICIENT_GAS"), "{err}");
    assert_eq!(chain.v8_state_root(), before);

    let fees = vec![
        fee(prepaid, None, 2),
        fee(customer, Some(sponsor), 3),
        fee(prepaid, None, 1),
    ];
    let (blk, receipts) = chain
        .settle_gateway_fees(proposer, fees, vec![], None)
        .unwrap();
    let rate = blk.gas_price_urta;
    assert_eq!((blk.gas_consumed, blk.gas_minted, blk.tx_count), (6, 2, 3));
    assert_eq!(blk.gas_mint_burned_urta, 2 * rate);
    let summary: Vec<_> = receipts
        .iter()
        .map(|r| (r.payer_account, r.gas_consumed, r.gas_minted, r.total_burned_urta))
        .collect();
    assert_eq!(
        summary,
        [(prepaid, 2, 0, 0), (sponsor, 3, 2, 2 * rate), (prepaid, 1, 0, 0)]
    );
    assert_eq!(chain.accounts[&prepaid].total_gas(), 7);
    assert_eq!(chain.accounts[&sponsor].total_gas(), 0);

    let restore = |chain: &mut crate::chain_kernel::Chain| {
        chain
            .restore_ledger_snapshot(from_compact_slice(&genesis).unwrap())
            .unwrap();
    };
    restore(&mut chain);
    let pk = chain.fast_consensus.pk.clone();
    chain.replay_block(&blk, &pk).unwrap();
    assert_eq!(chain.v8_state_root(), blk.state_root);
    let header = blk.to_standalone_simplex_header(
        chain.latest_strong_beacon,
        chain.latest_strong_beacon_round,
        None,
    );
    let canonical = crate::block::StoredCanonicalBlock::from_finalized(header, &blk, "fee");
    let mut wrong_beacon = canonical.clone();
    wrong_beacon.header.latest_strong_beacon_round += 1;
    restore(&mut chain);
    assert!(chain.replay_canonical_block(&wrong_beacon, None).is_err());
    assert_eq!(chain.v8_state_root(), before);
    chain.replay_canonical_block(&canonical, None).unwrap();
    assert_eq!(chain.v8_state_root(), blk.state_root);
    restore(&mut chain);
    let mut moved = blk.clone();
    moved.gateway_fees[1].gas_cost = 2;
    moved.gateway_fees[2].gas_cost = 2;
    assert!(chain.replay_block(&moved, &pk).is_err());

    // Structural block body verification must reject tampered `gateway_fees` gas sum or oversized
    // `gateway_fees` vectors BEFORE running 43-of-64 finality signature verification.
    let mut wrong_sum = blk.clone();
    wrong_sum.gateway_fees[0].gas_cost += 1;
    let sum_err = crate::block::verify_block_body_and_invariants_with_clock(&wrong_sum, None, 0)
        .unwrap_err();
    assert!(sum_err.contains("gas_cost sum"), "{sum_err}");

    let mut partial = blk.clone();
    partial.gateway_fees[1].sponsor_id = None;
    let err = crate::block::verify_block_body_and_invariants_with_clock(&partial, None, 0)
        .unwrap_err();
    assert_eq!(err, "GATEWAY_FEE_INCOMPLETE_SPONSOR");
    let header = blk.to_standalone_simplex_header([0; 32], 0, None);
    let canonical = crate::block::StoredCanonicalBlock::from_finalized(header, &partial, "");
    assert_eq!(
        canonical.to_witness_free_ledger_block().unwrap_err(),
        "GATEWAY_FEE_INCOMPLETE_SPONSOR"
    );

    let mut too_many = blk.clone();
    too_many.gateway_fees =
        vec![fee(prepaid, None, 0); crate::chain_kernel::MAX_GATEWAY_FEES_PER_BLOCK + 1];
    too_many.tx_count = too_many.gateway_fees.len();
    let cap_err = crate::block::verify_block_body_and_invariants_with_clock(&too_many, None, 0)
        .unwrap_err();
    assert!(cap_err.contains("exceeds cap"), "{cap_err}");
}
