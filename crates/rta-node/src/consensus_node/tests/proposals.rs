use super::*;

#[test]
fn micro_batch_admission_keeps_batches_with_finalized_duplicates() {
    let val_pk = MlDsa65PrivateKey::from_seed_bytes([0x41; 32]).public_key();
    let val_accts = BTreeMap::from([(
        val_pk.clone(),
        derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, val_pk.as_array(), 0),
    )]);
    let template = GenesisTemplate::deterministic(
        rta_core::chain_kernel::DEFAULT_CHAIN_ID,
        0x4242,
        1_750_000_000_000,
        val_accts,
    );
    let mut chain = template
        .instantiate_chain(&template.genesis_snapshot)
        .unwrap();
    let user_sk = MlDsa65PrivateKey::from_seed_bytes([0xA7; 32]);
    let user_pk = user_sk.public_key();
    let user = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, user_pk.as_array(), 0);
    chain
        .apply_system_op(SystemOp::RegisterAccount {
            account: user,
            add_bond_urta: MICRO_RTA,
            add_liquid_urta: 10 * MICRO_RTA,
            credential: PasskeyCredential {
                webauthn_rp_id_sha256: None,
                cred_id: "user-0".into(),
                alg: CosePasskeyAlg::MlDsa65PostQuantum,
                public_key_bytes: user_pk.as_array().to_vec().into(),
            },
            derivation_nonce: 0,
            pq_lock: true,
        })
        .unwrap();
    let fips =
        fips204::ml_dsa_65::PrivateKey::try_from_bytes(*user_sk.raw_sk_bytes()).unwrap();
    let tx = sign_passkey_tx(
        user,
        "user-0",
        1,
        SystemPrimitivePayload::BurnRtaForGas {
            recipient: user,
            gas_amount: 1,
            max_burn_urta: MICRO_RTA,
        },
        Some(&fips),
        None,
    );
    let mut forged = tx.clone();
    forged.nonce = 2;
    let auth = ChainAuthSnapshot::from_chain(&chain);
    assert!(micro_batch_tx_admissible(&auth, &tx));
    assert!(!micro_batch_tx_admissible(&auth, &forged));
    // Once the other copy of `tx` finalizes, this duplicate must not sink its batch.
    chain.accounts.get_mut(&user).unwrap().tx_nonce = 1;
    let auth = ChainAuthSnapshot::from_chain(&chain);
    assert!(micro_batch_tx_admissible(&auth, &tx));
    assert!(!micro_batch_tx_admissible(&auth, &forged));

    chain.accounts.get_mut(&user).unwrap().stake = None;
    let cold = chain.accounts[&user].clone();
    chain.enable_paged_row_cache(0, true, false);
    let auth = ChainAuthSnapshot::from_chain(&chain);
    assert_eq!(
        auth.missing_cold_accounts_for_txs(std::slice::from_ref(&tx)),
        vec![user]
    );
    auth.seed_cold_accounts(&[(user, Some(cold))]);
    assert!(micro_batch_tx_admissible(&auth, &tx));
    assert!(!micro_batch_tx_admissible(&auth, &forged));
}

#[test]
fn active_simplex_epoch_follows_finalization_after_startup() {
    let (template, schemes) = four_validator_setup(0x65);
    let mut st = ConsensusState::new(template, schemes[0].clone());
    st.set_validator_epoch(0);
    assert_eq!(st.active_simplex_epoch(), 0);
    let ctx = SimplexContext {
        round: Round::new(Epoch::new(1), View::new(1)),
        leader: schemes[0].signing_key().unwrap().public_key(),
        parent: (View::new(0), st.genesis_digest),
    };
    let (digest, block) = st.build_proposal(&ctx).unwrap();
    let cert = finalization_certificate(&schemes, &block, digest);
    st.try_commit_finalization(1, 1, digest, cert).unwrap();
    assert_eq!(st.active_simplex_epoch(), 1);
    st.set_validator_epoch(2);
    assert_eq!(st.active_simplex_epoch(), 2);
}

#[test]
fn landmark_boundaries_follow_elapsed_slots_including_bursts_and_gaps() {
    let genesis = 1_750_000_000_000;
    assert!(!is_l1_landmark_boundary(genesis, 30, genesis + 7_500, 0));
    assert!(is_l1_landmark_boundary(genesis, 113, genesis + 60_000, 1));
    assert!(!is_l1_landmark_boundary(genesis, 114, genesis + 60_250, 0));
    assert!(is_l1_landmark_boundary(genesis, 115, genesis + 124_000, 32));
    assert!(is_l1_landmark_boundary(0, 30, 0, 1));
}

#[test]
fn simplex_4_validators_finalize_blocks_with_mldsa65_certs_and_qmdb_mmr() {
    let runner = deterministic::Runner::seeded(0x51AB_0004);
    runner.start(|context| async move {
        let n = 4usize;
        let sks: Vec<MlDsa65PrivateKey> = (0..n)
            .map(|i| MlDsa65PrivateKey::from_seed_bytes([0x40 + i as u8; 32]))
            .collect();
        let pks: Vec<MlDsa65PublicKey> = sks.iter().map(|s| s.public_key()).collect();
        let participants: Set<MlDsa65PublicKey> =
            pks.iter().cloned().try_collect().expect("unique PKs");

        // Build shared genesis with 4 bonded validators + 1 funded user Alice.
        let mut val_accts = BTreeMap::new();
        for pk in &pks {
            let acct =
                derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, pk.as_array(), 0);
            val_accts.insert(pk.clone(), acct);
        }
        let mut template = GenesisTemplate::deterministic(
            rta_core::chain_kernel::DEFAULT_CHAIN_ID,
            0xABCD,
            1_750_000_000_000,
            val_accts.clone(),
        );
        let mut genesis_chain = template
            .instantiate_chain(&template.genesis_snapshot)
            .unwrap();
        for (i, pk) in pks.iter().enumerate() {
            genesis_chain
                .apply_system_op(SystemOp::RegisterAccount {
                    account: val_accts[pk],
                    add_bond_urta: 1_000 * MICRO_RTA,
                    add_liquid_urta: 50 * MICRO_RTA,
                    credential: PasskeyCredential {
                        webauthn_rp_id_sha256: None,
                        cred_id: format!("val-{i}"),
                        alg: CosePasskeyAlg::MlDsa65PostQuantum,
                        public_key_bytes: pk.as_array().to_vec().into(),
                    },
                    derivation_nonce: 0,
                    pq_lock: true,
                })
                .unwrap();
        }
        let alice_sk = MlDsa65PrivateKey::from_seed_bytes([0x99; 32]);
        let alice_pk = alice_sk.public_key();
        let alice_acct =
            derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, alice_pk.as_array(), 0);
        genesis_chain
            .apply_system_op(SystemOp::RegisterAccount {
                account: alice_acct,
                add_bond_urta: 100 * MICRO_RTA,
                add_liquid_urta: 50 * MICRO_RTA,
                credential: PasskeyCredential {
                    webauthn_rp_id_sha256: None,
                    cred_id: "alice-pq".into(),
                    alg: CosePasskeyAlg::MlDsa65PostQuantum,
                    public_key_bytes: alice_pk.as_array().to_vec().into(),
                },
                derivation_nonce: 0,
                pq_lock: true,
            })
            .unwrap();
        template.set_genesis_state_from_chain(&mut genesis_chain);
        let mint_rate = genesis_chain.next_block_gas_mint_rate_urta();

        // Boot simulated authenticated P2P network across all 4 validators.
        let (sim_net, oracle) = SimNetwork::new_with_peers(
            context.child("sim_net"),
            SimConfig {
                max_size: 4 * 1024 * 1024,
                max_peers_per_set: NZUsize!(8),
                disconnect_on_block: true,
                tracked_peer_sets: NZUsize!(2),
            },
            pks.clone(),
        )
        .await;
        sim_net.start();

        let link = Link {
            latency: Duration::from_millis(15),
            jitter: Duration::from_millis(5),
            success_rate: probability!(1.0),
        };
        for i in 0..n {
            for j in 0..n {
                if i != j {
                    oracle
                        .add_link(pks[i].clone(), pks[j].clone(), link.clone())
                        .await
                        .unwrap();
                }
            }
        }

        let mut states = Vec::new();
        let mut waiters = Vec::new();

        // Prepare a real ML-DSA-65 Passkey tx for Alice (BurnRtaForGas).
        let alice_fips_sk =
            fips204::ml_dsa_65::PrivateKey::try_from_bytes(*alice_sk.raw_sk_bytes()).unwrap();
        let alice_tx = sign_passkey_tx(
            alice_acct,
            "alice-pq",
            1,
            SystemPrimitivePayload::BurnRtaForGas {
                recipient: alice_acct,
                gas_amount: 25,
                max_burn_urta: 30 * mint_rate,
            },
            Some(&alice_fips_sk),
            None,
        );

        for i in 0..n {
            let scheme = MlDsa65SimplexScheme::signer(
                default_simplex_namespace(),
                participants.clone(),
                sks[i].clone(),
            )
            .unwrap();
            let (state, _archive) =
                spawn_sim_validator(&context, &oracle, i, scheme, &template).await;
            state.lock().unwrap().submit_tx(alice_tx.clone());
            waiters.push(state.lock().unwrap().wait_for_finalized_count(3));
            states.push(state);
        }

        // Wait until ALL 4 validators finalize >= 3 real blocks.
        for w in waiters {
            let _ = w.await.expect("finalization waiter");
        }
        // Give the async QMDB/MMR committer a tick to flush the 3rd block.
        context.sleep(Duration::from_millis(50)).await;

        let verifier =
            MlDsa65SimplexScheme::verifier(default_simplex_namespace(), participants);
        let ref_entries = states[0].lock().unwrap().finalized_entries();
        assert!(ref_entries.len() >= 3);
        for e in &ref_entries[..3] {
            assert!(
                verify_finalized_simplex_entry(&verifier, e),
                "finalized block #{} must carry a valid FIPS 204 ML-DSA-65 quorum certificate",
                e.height
            );
        }

        // Zero forks: every validator agrees byte-for-byte on heights 1..=3 & V7 state roots!
        for i in 1..n {
            let entries = states[i].lock().unwrap().finalized_entries();
            assert!(entries.len() >= 3);
            for k in 0..3 {
                assert_eq!(entries[k].height, ref_entries[k].height);
                assert_eq!(entries[k].digest, ref_entries[k].digest);
                assert_eq!(
                    entries[k].ledger_block.block_state_root,
                    ref_entries[k].ledger_block.block_state_root
                );
            }
        }

        // Alice's BurnRtaForGas tx landed and every validator's QMDB/MMR committed!
        for i in 0..n {
            let st = states[i].lock().unwrap();
            let snap = st.canonical_snapshot();
            let alice_state = snap
                .accounts
                .iter()
                .find(|a| a.account_id == alice_acct)
                .expect("alice account present");
            assert_eq!(alice_state.total_gas(), 25);
            let commit = st.last_storage_commit().expect("StorageEngine commit present");
            assert!(commit.block_mmb_leaves >= 3);
        }
    });
}

#[test]
fn proposals_evict_failing_txs_and_verifiers_pin_block_time() {
    use commonware_consensus::types::Round;

    let sk = MlDsa65PrivateKey::from_seed_bytes([0x31; 32]);
    let pk = sk.public_key();
    let participants: Set<MlDsa65PublicKey> =
        [pk.clone()].into_iter().try_collect().expect("unique PKs");
    let val_acct = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, pk.as_array(), 0);
    let mut template = GenesisTemplate::deterministic(
        rta_core::chain_kernel::DEFAULT_CHAIN_ID,
        0x3E3E,
        1_750_000_000_000,
        [(pk.clone(), val_acct)].into(),
    );
    let alice_sk = MlDsa65PrivateKey::from_seed_bytes([0x98; 32]);
    let alice_pk = alice_sk.public_key();
    let alice = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, alice_pk.as_array(), 0);
    let mut genesis_chain = template.instantiate_chain(&template.genesis_snapshot).unwrap();
    genesis_chain
        .apply_system_op(SystemOp::RegisterAccount {
            account: alice,
            add_bond_urta: 100 * MICRO_RTA,
            add_liquid_urta: 50 * MICRO_RTA,
            credential: PasskeyCredential {
                webauthn_rp_id_sha256: None,
                cred_id: "alice-pq".into(),
                alg: CosePasskeyAlg::MlDsa65PostQuantum,
                public_key_bytes: alice_pk.as_array().to_vec().into(),
            },
            derivation_nonce: 0,
            pq_lock: true,
        })
        .unwrap();
    template.set_genesis_state_from_chain(&mut genesis_chain);
    let mint_rate = genesis_chain.next_block_gas_mint_rate_urta();
    let genesis_digest = template.genesis_digest();

    // Two txs sharing nonce 1: only one can ever land, the other must leave the mempool.
    let alice_fips_sk =
        fips204::ml_dsa_65::PrivateKey::try_from_bytes(*alice_sk.raw_sk_bytes()).unwrap();
    let burn = |gas_amount: u64| {
        sign_passkey_tx(
            alice,
            "alice-pq",
            1,
            SystemPrimitivePayload::BurnRtaForGas {
                recipient: alice,
                gas_amount,
                max_burn_urta: 30 * mint_rate,
            },
            Some(&alice_fips_sk),
            None,
        )
    };
    let scheme =
        MlDsa65SimplexScheme::signer(default_simplex_namespace(), participants.clone(), sk)
            .unwrap();
    let mut proposer = ConsensusState::new(template.clone(), scheme.clone());
    assert!(proposer.submit_tx(burn(25)));
    assert!(proposer.submit_tx(burn(26)));

    let ctx = SimplexContext {
        round: Round::new(Epoch::new(0), View::new(1)),
        leader: pk.clone(),
        parent: (View::new(0), genesis_digest),
    };
    let (_, block) = proposer.build_proposal(&ctx).expect("proposal");
    assert_eq!(block.canonical_txs.len(), 1);
    assert_eq!(block.reconstruct_txs().unwrap().len(), 1);
    assert_eq!(proposer.mempool.len(), 1, "the conflicting tx must be evicted");

    // An independent verifier accepts the honest block, rejects outer/header envelope skew,
    // rejects non-monotonic timestamps, and rejects tampered timestamps.
    let mut verifier = ConsensusState::new(template, scheme);
    let mut desynced = block.clone();
    desynced.timestamp_unix_ms = 1_750_000_000_000;
    assert!(verifier.verify_standalone_block(&desynced).is_err());

    let mut non_monotonic = block.clone();
    non_monotonic.timestamp_unix_ms = 1_750_000_000_000;
    if let Some(ref mut h) = non_monotonic.header {
        h.timestamp_unix_ms = 1_750_000_000_000;
    }
    let err = verifier.verify_standalone_block(&non_monotonic).unwrap_err();
    assert!(err.contains("timestamp"), "{err}");

    let mut skewed = block.clone();
    skewed.timestamp_unix_ms += 3_600_000;
    if let Some(ref mut h) = skewed.header {
        h.timestamp_unix_ms += 3_600_000;
    }
    assert!(verifier.verify_standalone_block(&skewed).is_err());
    verifier.verify_standalone_block(&block).unwrap();
    // A digest hit cannot make a different envelope valid.
    assert!(verifier.verify_standalone_block(&desynced).is_err());
    let mut missing = block.clone();
    missing.detached_witnesses = None;
    assert!(verifier.verify_standalone_block(&missing).is_err());
    // No header root covers the stateless witness, so a relay could put anything there.
    let mut padded = block.clone();
    let witnesses = padded.detached_witnesses.as_mut().unwrap();
    witnesses.stateless_state_witness = Some(vec![0xEE; 64].into());
    assert_eq!(padded.digest(), block.digest());
    let err = verifier.verify_standalone_block(&padded).unwrap_err();
    assert!(err.contains("stateless_state_witness"), "{err}");
}

#[test]
fn idle_leader_wakes_and_rejects_stale_empty_prebuild() {
    deterministic::Runner::seeded(0xB017).start(|context| async move {
        let (mut template, schemes) = four_validator_setup(0x51);
        let mut chain = template
            .instantiate_chain(&template.genesis_snapshot)
            .unwrap();
        let key = MlDsa65PrivateKey::from_seed_bytes([0x79; 32]);
        let alg = CosePasskeyAlg::MlDsa65PostQuantum;
        let sender = derive_account_id(alg, key.public_key().as_array(), 0);
        chain
            .apply_system_op(SystemOp::RegisterAccount {
                account: sender,
                add_bond_urta: 10 * MICRO_RTA,
                add_liquid_urta: MICRO_RTA,
                credential: PasskeyCredential {
                    webauthn_rp_id_sha256: None,
                    cred_id: "idle".into(),
                    alg,
                    public_key_bytes: key.public_key().as_array().to_vec().into(),
                },
                derivation_nonce: 0,
                pq_lock: true,
            })
            .unwrap();
        template.set_genesis_state_from_chain(&mut chain);
        let mut st = ConsensusState::new(template, schemes[0].clone());
        let view = (1..=4)
            .find(|v| st.is_local_round_robin_leader(0, *v).is_some())
            .unwrap();
        let leader = st.is_local_round_robin_leader(0, view).unwrap();
        let genesis = st.genesis_digest;
        let now = chain.last_block_timestamp_ms + 1;
        st.set_wall_clock(move || now);
        let participants = st.scheme.participants().iter().cloned().collect::<Vec<_>>();
        let (net, oracle) = SimNetwork::new_with_peers(
            context.child("idle"),
            SimConfig {
                max_size: MAX_BACKFILL_MSG_BYTES as u32,
                max_peers_per_set: NZUsize!(8),
                disconnect_on_block: true,
                tracked_peer_sets: NZUsize!(2),
            },
            participants,
        )
        .await;
        net.start();
        let (sender_bf, _rx) = oracle
            .control(leader.clone())
            .register(CH_BACKFILL, Quota::per_second(NZU32!(10)))
            .await
            .unwrap();
        let state = Arc::new(Mutex::new(st));
        let mut auto = SimplexAutomaton::new(state.clone(), sender_bf, None);
        auto.pace_proposals = true;
        auto.slot_timer = Some(Arc::new(move |until| {
            Box::pin(async move {
                if until > now + MIN_BURST_PACE_MS {
                    futures::future::pending::<()>().await;
                }
            })
        }));
        let (refresh, mut requested) = futures::channel::mpsc::channel(1);
        auto.prebuild_tx = Some(Arc::new(Mutex::new(refresh)));
        assert!(
            auto.prebuild_next_leader_proposal(0, view - 1, genesis)
                .await
        );
        assert_eq!(
            auto.prebuilt_next
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .block
                .tx_count(),
            0
        );
        let ctx = SimplexContext {
            round: Round::new(Epoch::new(0), View::new(view)),
            leader,
            parent: (View::new(view - 1), genesis),
        };
        let mut propose = Box::pin(auto.propose(ctx));
        assert!(futures::poll!(propose.as_mut()).is_pending());
        let sk = ml_dsa_65::PrivateKey::try_from_bytes(*key.raw_sk_bytes()).unwrap();
        let tx = sign_passkey_tx(
            sender,
            "idle",
            1,
            SystemPrimitivePayload::BurnRtaForGas {
                recipient: sender,
                gas_amount: 5,
                max_burn_urta: MICRO_RTA,
            },
            Some(&sk),
            None,
        );
        assert!(state.lock().unwrap().submit_tx(tx));
        let digest = propose.await.await.unwrap();
        assert_eq!(requested.next().await, Some((0, view - 1, genesis)));
        assert_eq!(auto.prebuilt_proposal_hits(), 0);
        assert_eq!(
            state
                .lock()
                .unwrap()
                .block_by_digest(&digest)
                .unwrap()
                .tx_count(),
            1
        );
    });
}

#[test]
fn micro_batch_rejects_unbound_or_malformed_seed_announcements() {
    let (template, schemes) = four_validator_setup(0x2D);
    let parts = schemes[0].participants();
    let origin = parts.get(0).unwrap();
    let other = parts.get(1).unwrap();
    let account = template.validator_accounts[origin];
    let scope = rta_core::pq_tkd::TkdIdentityScope::BeaconRound { round: 7 }
        .canonical_scope_for_chain(&template.chain_id);
    let ciphertext = rta_core::pq_tkd::pq_tkd_encrypt(
        &template.tkd_mpk,
        &scope,
        "seed",
        &[1; 32],
        &mut ChaCha20Rng::seed_from_u64(19),
    );
    let seed = |account, round, ciphertext| SystemOp::SubmitBeaconSeed {
        account,
        round,
        ciphertext,
    };
    let batch = |ops: &[SystemOp]| MicroBatch::from_txs_and_sysops(0, 0, 1, ops, &[]).unwrap();
    let valid = seed(account, 7, ciphertext.clone());
    let mut good = batch(std::slice::from_ref(&valid));
    let accepts = |b: &MicroBatch| b.admissible_origin(origin, origin, &template, false);
    assert!(accepts(&good));
    assert!(!good.admissible_origin(other, origin, &template, true));
    let signer = ml_dsa_65::PrivateKey::try_from_bytes(
        *schemes[0].signing_key().unwrap().raw_sk_bytes(),
    )
    .unwrap();
    let tx = sign_passkey_tx(
        account,
        "origin",
        1,
        SystemPrimitivePayload::ClaimStakingRewards,
        Some(&signer),
        None,
    );
    let mixed =
        MicroBatch::from_txs_and_sysops(0, 0, 1, std::slice::from_ref(&valid), &[tx]).unwrap();
    assert!(!accepts(&mixed));
    assert_eq!(mixed.seed_round(), None);
    assert!(!accepts(&batch(&[valid.clone(), valid])));
    assert!(!accepts(&batch(&[SystemOp::SlashValidator {
        account,
        slash_urta: 1
    }])));
    assert!(!accepts(&batch(&[seed(
        template.validator_accounts[other],
        7,
        ciphertext.clone()
    )])));
    assert!(!accepts(&batch(&[seed(account, 8, ciphertext.clone())])));
    let mut short = ciphertext.clone();
    short.encrypted_payload.pop();
    assert!(!accepts(&batch(&[seed(account, 7, short)])));
    let mut bad_kem = ciphertext;
    bad_kem.kem_packed.pop();
    assert!(!accepts(&batch(&[seed(account, 7, bad_kem)])));
    let CanonicalSysOpEntry::SubmitBeaconSeed {
        ciphertext_digest, ..
    } = &mut good.sys_ops[0]
    else {
        unreachable!()
    };
    ciphertext_digest[0] ^= 1;
    assert!(!accepts(&good));
    good.sys_ops.clear();
    assert!(!accepts(&good));
}

#[test]
fn compact_beacon_seed_batch_is_small_and_reconstructs_exact_witness() {
    deterministic::Runner::seeded(0x4B01).start(|context| async move {
        let (mut template, schemes) = four_validator_setup(0x4B);
        let pk = schemes[0].signing_key().unwrap().public_key();
        let account = template.validator_accounts[&pk];
        let mut genesis = template
            .instantiate_chain(&template.genesis_snapshot)
            .unwrap();
        genesis
            .apply_system_op(SystemOp::RegisterAccount {
                account,
                add_bond_urta: 100 * MICRO_RTA,
                add_liquid_urta: MICRO_RTA,
                credential: PasskeyCredential {
                    webauthn_rp_id_sha256: None,
                    cred_id: "proposer".into(),
                    alg: CosePasskeyAlg::MlDsa65PostQuantum,
                    public_key_bytes: pk.as_array().to_vec().into(),
                },
                derivation_nonce: 0,
                pq_lock: true,
            })
            .unwrap();
        template.set_genesis_state_from_chain(&mut genesis);
        let ctx = SimplexContext {
            round: Round::new(Epoch::new(0), View::new(1)),
            leader: pk.clone(),
            parent: (View::new(0), template.genesis_digest()),
        };
        let mut st = ConsensusState::new(template, schemes[0].clone());
        let scope = rta_core::pq_tkd::TkdIdentityScope::BeaconRound { round: 1 }
            .canonical_scope_for_chain(&st.template.chain_id);
        let op = SystemOp::SubmitBeaconSeed {
            round: 1,
            account,
            ciphertext: st
                .beacon_mpk
                .as_ref()
                .unwrap()
                .encrypt(
                    &scope,
                    rta_core::pq_tkd::DEFAULT_STRONG_BEACON_IDENTITY,
                    &[7; 32],
                    &mut ChaCha20Rng::seed_from_u64(9),
                )
                .unwrap(),
        };
        assert!(cbor2::serialized_size(&op).unwrap() <= BEACON_SEED_WIRE_RESERVE_BYTES as u64);
        let mut db = StorageEngine::open_simulation(context.child("seed"), "seed")
            .await
            .unwrap();
        let parent = digest_bytes(&ctx.parent.1);
        db.seed_genesis_if_empty(&st.canonical_chain, parent)
            .await
            .unwrap();
        let prepared = st
            .canonical_chain
            .prepare_simplex_block_speculative(
                account,
                1,
                st.template.genesis_unix_ms + 2_000,
                1,
                [0; 32],
                vec![op.clone()],
                vec![],
                false,
            )
            .unwrap();
        let (token, commitments) = db
            .prepare_speculative_block(parent, 1, prepared.state_delta())
            .await
            .unwrap();
        let pending = PendingProposal {
            parent_digest: ctx.parent.1,
            proposer_account: account,
            accepted_txs: vec![],
            prepared,
            cleanup: Default::default(),
        };
        let (digest, block, hash) = st
            .finish_proposal(&ctx, pending, Some(commitments))
            .unwrap();
        let hdr = block.header.as_ref().unwrap();
        let batch = MicroBatch::from_txs_and_sysops(
            hdr.proposer_validator_idx,
            hdr.epoch,
            1,
            &[op],
            &[],
        )
        .unwrap();
        let participants = st.scheme.participants().iter().cloned().collect::<Vec<_>>();
        let mut store = VerifiedBatchStore::new();
        store.micro_batch_enabled = true;
        // The leader can propose before the first dissemination tick. No
        // synthetic digest or missing-batch request is needed in this case.
        let inline = CompactProposal::for_announcement(&block, &store).unwrap();
        assert_eq!(store.batch_count(), 0);
        assert!(inline.batch_slices.is_empty());
        assert_eq!(inline.inline_sys_ops, block.canonical_sys_ops);
        assert!(
            cbor2::serialized_size(&inline).unwrap() < MAX_COMPACT_PROPOSAL_INLINE_BYTES as u64
        );
        assert_eq!(
            inline
                .try_assemble_block(&store, &participants)
                .unwrap()
                .unwrap(),
            block
        );

        let origin = hdr.proposer_validator_idx;
        let seed_digest = store.insert_verified_batch(batch);
        let signer = ml_dsa_65::PrivateKey::try_from_bytes(
            *schemes[0].signing_key().unwrap().raw_sk_bytes(),
        )
        .unwrap();
        let tx = sign_passkey_tx(
            account,
            "proposer",
            1,
            SystemPrimitivePayload::ClaimStakingRewards,
            Some(&signer),
            None,
        );
        let ordinary = |seq| {
            MicroBatch::from_txs_and_sysops(
                origin,
                hdr.epoch,
                seq,
                &[],
                std::slice::from_ref(&tx),
            )
            .unwrap()
        };
        store.validator_count = 64;
        let limit = store.max_bytes_per_validator();
        assert_eq!(limit, MIN_BATCH_STORE_BYTES_PER_VALIDATOR);
        let size = cbor2::serialized_size(&ordinary(2)).unwrap() as usize;
        for seq in 2..=(limit / size) as u64 + 20 {
            store.insert_verified_batch(ordinary(seq));
        }
        assert!(store.total_bytes() <= limit && store.total_bytes() + 2 * size > limit);
        assert!(store.contains_batch(&seed_digest));
        let cp = CompactProposal::for_announcement(&block, &store).unwrap();
        assert_eq!(*cp.batch_slices[0].batch_digest, seed_digest);
        let bytes = cbor2::to_canonical_vec(&cp).unwrap();
        eprintln!(
            "seed block {} B, compact proposal {} B",
            cbor2::serialized_size(&block).unwrap(),
            bytes.len()
        );
        assert!(bytes.len() <= 2048);
        assert_eq!(cp.batch_slices[0].sysop_accept_mask, 1);
        assert!(cp.inline_sys_ops.is_empty());
        assert!(cp
            .try_assemble_block(&VerifiedBatchStore::new(), &participants)
            .unwrap()
            .is_err());
        let reconstructed = cp
            .try_assemble_block(&store, &participants)
            .unwrap()
            .unwrap();
        store.settled_beacon_round = 1;
        store.insert_verified_batch(ordinary(u64::MAX));
        assert!(!store.contains_batch(&seed_digest));
        assert_eq!(
            CompactProposal::for_announcement(&block, &store).unwrap(),
            inline
        );
        assert_eq!(
            cbor2::to_canonical_vec(&block).unwrap(),
            cbor2::to_canonical_vec(&reconstructed).unwrap()
        );
        let id = digest_bytes(&digest);
        db.register_speculative_block(token, id, hash).unwrap();
        let cached = &st.verified_blocks[&digest];
        db.commit_block(
            crate::storage_engine::FinalizedBlockArchive {
                ledger_block: &cached.ledger_block,
                simplex_digest: id,
                simplex_block: &cbor2::to_canonical_vec(&reconstructed).unwrap(),
                certificate: b"test-cert",
                certified_digest: id,
            },
            &cached.state_delta,
        )
        .await
        .unwrap();
        let cold = db.get_cold_block_record(1).await.unwrap().unwrap();
        assert!(cold.simplex_block.len() < 4096);
        let k = rta_core::state_delta::beacon_buf_state_key(1, &account);
        assert!(db.get_raw_state(&k).await.unwrap().unwrap().len() < 128);
        drop(db);
        let reopened = StorageEngine::open_simulation(context.child("reopen"), "seed")
            .await
            .unwrap();
        reopened.restore_chain_state(&mut genesis).await.unwrap();
        let restored = &genesis.beacon_buffer[&(1, account)];
        assert!(restored.ciphertext.is_some());
        assert_eq!(
            Some(restored),
            cached.state_delta.beacon_buffer[&(1, account)].as_ref()
        );
    });
}

#[test]
fn malicious_future_timestamp_rejected_by_voters_while_lagging_catchup_succeeds() {
    use commonware_consensus::types::Round;

    let (template, schemes) = four_validator_setup(0x71);
    let base_ms = 1_750_000_000_000u64;
    let leader_pk = schemes[0].signing_key().unwrap().public_key();
    let ctx = SimplexContext {
        round: Round::new(Epoch::new(0), View::new(1)),
        leader: leader_pk.clone(),
        parent: (View::new(0), template.genesis_digest()),
    };

    // Case 1: Malicious leader sets its wall clock +60s into the future and builds a
    // state-root-consistent proposal. Honest voters at `base_ms + 2_000` MUST refuse to vote.
    let mut malicious_leader = ConsensusState::new(template.clone(), schemes[0].clone());
    malicious_leader.set_wall_clock(move || base_ms + 60_000);
    let (bad_digest, bad_block) = malicious_leader.build_proposal(&ctx).expect("bad proposal");
    assert_eq!(bad_block.timestamp_unix_ms, base_ms + 60_000);

    for scheme in &schemes[1..] {
        let mut honest_voter = ConsensusState::new(template.clone(), scheme.clone());
        honest_voter.set_wall_clock(move || base_ms + 2_000);
        let err = honest_voter
            .verify_block_against_context(&ctx, bad_digest, &bad_block)
            .unwrap_err();
        assert!(
            err.contains("MAX_FUTURE_CLOCK_SKEW_MS"),
            "unexpected vote error: {err}"
        );
    }

    // Case 2: Honest quorum finalizes a block at `base_ms + 2_000`. A lagging validator whose
    // local wall clock is 30 seconds behind (`base_ms - 28_000`) MUST still accept the
    // 3-of-4 certified FinalizedBatch during catch-up!
    let mut honest_leader = ConsensusState::new(template.clone(), schemes[0].clone());
    honest_leader.set_wall_clock(move || base_ms + 2_000);
    let (good_digest, good_block) = honest_leader.build_proposal(&ctx).expect("good proposal");
    let cert = finalization_certificate(&schemes, &good_block, good_digest);

    let mut ahead = ConsensusState::new(template.clone(), schemes[2].clone());
    ahead.set_wall_clock(move || base_ms + 70_000);
    for _ in 0..2 {
        ahead
            .verify_block_against_context(&ctx, good_digest, &good_block)
            .unwrap();
    }
    assert_eq!(ahead.status_summary().proposal_lag_warnings_total, 2);
    let mut lagging_validator = ConsensusState::new(template, schemes[3].clone());
    lagging_validator.set_wall_clock(move || base_ms - 28_000);
    let actions = lagging_validator
        .apply_finalized_batch(vec![good_block], cert.encode().as_ref())
        .expect("lagging validator catch-up must never consult local wall clock");
    assert_eq!(actions.committed.len(), 1);
    assert_eq!(lagging_validator.canonical_chain.height, 1);
}

#[test]
fn forged_stale_nonce_rejected_and_primary_sticky_tx_to_batch_resists_withholding() {
    let (template, schemes) = four_validator_setup(0x88);
    let mut chain = template
        .instantiate_chain(&template.genesis_snapshot)
        .unwrap();
    let user_sk = MlDsa65PrivateKey::from_seed_bytes([0x42; 32]);
    let user_pk = user_sk.public_key();
    let user = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, user_pk.as_array(), 0);
    chain
        .apply_system_op(SystemOp::RegisterAccount {
            account: user,
            add_bond_urta: 0,
            add_liquid_urta: 10 * MICRO_RTA,
            credential: PasskeyCredential {
                webauthn_rp_id_sha256: None,
                cred_id: "u-0".into(),
                alg: CosePasskeyAlg::MlDsa65PostQuantum,
                public_key_bytes: ByteBuf::from(user_pk.as_array().to_vec()),
            },
            derivation_nonce: 0,
            pq_lock: true,
        })
        .unwrap();
    let fips =
        fips204::ml_dsa_65::PrivateKey::try_from_bytes(*user_sk.raw_sk_bytes()).unwrap();
    let valid_tx = rta_core::chain_kernel::sign_passkey_tx_for_chain(
        &template.chain_id,
        user,
        "u-0",
        1,
        SystemPrimitivePayload::BurnRtaForGas {
            recipient: user,
            gas_amount: 1,
            max_burn_urta: MICRO_RTA,
        },
        Some(&fips),
        None,
    );
    // Advance finalized `tx_nonce` to 1: a genuinely signed duplicate `nonce == 1` must remain
    // admissible, whereas forged unsigned/tampered `nonce == 0` or `nonce == 1` MUST be rejected!
    chain.accounts.get_mut(&user).unwrap().tx_nonce = 1;
    let auth = ChainAuthSnapshot::from_chain(&chain);
    assert!(micro_batch_tx_admissible(&auth, &valid_tx));

    let mut forged_same_nonce = valid_tx.clone();
    forged_same_nonce.signature[16] ^= 0xFF;
    assert!(
        !micro_batch_tx_admissible(&auth, &forged_same_nonce),
        "tampered stale-nonce tx must never bypass cryptographic verification"
    );
    let mut forged_zero_nonce = valid_tx.clone();
    forged_zero_nonce.nonce = 0;
    assert!(
        !micro_batch_tx_admissible(&auth, &forged_zero_nonce),
        "nonce = 0 forged tx must be rejected"
    );

    // Verify `VerifiedBatchStore` primary-sticky mapping & redundant-repackage rejection:
    let (primary, _) = primary_backup_validators_for_sender(&user, schemes.len());
    let rogue = ((primary + 2) % schemes.len()) as u16;
    let primary_u16 = primary as u16;
    let honest_batch =
        MicroBatch::from_txs_and_sysops(primary_u16, 0, 1, &[], std::slice::from_ref(&valid_tx))
            .unwrap();
    let withheld_batch =
        MicroBatch::from_txs_and_sysops(rogue, 0, 99, &[], std::slice::from_ref(&valid_tx))
            .unwrap();
    let tx_id = valid_tx.signing_digest();

    let mut store = VerifiedBatchStore::new();
    store.validator_count = schemes.len();
    let honest_digest = store.insert_verified_batch(honest_batch.clone());
    assert!(
        store.is_redundant_repackaged_tx_batch(&withheld_batch, &[tx_id]),
        "rogue repackaged batch of already-mapped primary tx must be flagged redundant"
    );
    let _ = store.insert_verified_batch(withheld_batch.clone());
    // Even if force-inserted, `tx_to_batch` must remain pinned to `honest_digest`!
    let mut st = ConsensusState::new(template.clone(), schemes[0].clone());
    st.canonical_chain = chain;
    // Reset nonce to 0 so `valid_tx` (`nonce = 1`) executes into a proposal block:
    st.canonical_chain.accounts.get_mut(&user).unwrap().tx_nonce = 0;
    *st.auth_snapshot.write().unwrap() = Arc::new(ChainAuthSnapshot::from_chain(&st.canonical_chain));
    st.submit_tx(valid_tx.clone());
    let ctx = SimplexContext {
        round: Round::new(Epoch::new(0), View::new(1)),
        leader: schemes[0].signing_key().unwrap().public_key(),
        parent: (View::new(0), st.genesis_digest),
    };
    let (_, block) = st.build_proposal(&ctx).unwrap();
    let cp = CompactProposal::from_block_and_store(&block, &store).unwrap();
    assert_eq!(cp.batch_slices.len(), 1);
    assert_eq!(*cp.batch_slices[0].batch_digest, honest_digest);

    // Conversely, if `rogue` arrived first, `primary` arriving later MUST upgrade `tx_to_batch`!
    let mut store2 = VerifiedBatchStore::new();
    store2.validator_count = schemes.len();
    let _ = store2.insert_verified_batch(withheld_batch);
    assert!(
        !store2.is_redundant_repackaged_tx_batch(&honest_batch, &[tx_id]),
        "primary batch arriving after non-primary failover must be accepted to upgrade mapping"
    );
    let hd2 = store2.insert_verified_batch(honest_batch);
    let cp2 = CompactProposal::from_block_and_store(&block, &store2).unwrap();
    assert_eq!(*cp2.batch_slices[0].batch_digest, hd2);
}

/// A block of `txs` by validator 0 whose roots match its transactions. The rest is filler.
pub(super) fn synthetic_block(
    template: &GenesisTemplate,
    proposer: &MlDsa65PublicKey,
    txs: &[SignedPasskeyTx],
) -> SimplexBlock {
    let mut canonical_txs = Vec::with_capacity(txs.len());
    let mut tx_witnesses = Vec::with_capacity(txs.len());
    for tx in txs {
        let (c, w) = tx.split_witness();
        canonical_txs.push(c);
        tx_witnesses.push(w);
    }
    let witnesses = rta_core::block::DetachedWitnessBundle {
        sysop_witnesses: Vec::new(),
        tx_witnesses,
        stateless_state_witness: None,
    };
    let tx_ids: Vec<[u8; 32]> = canonical_txs.iter().map(|c| c.tx_id()).collect();
    let header = SimplexHeader {
        version: SIMPLEX_HEADER_VERSION,
        chain_id: template.chain_id.clone(),
        epoch: 0,
        view: 1,
        parent_view: 0,
        parent_digest: ByteArray::new([0x11; 32]),
        proposer_validator_idx: 0,
        proposer_account: *template.validator_accounts.values().next().unwrap(),
        height: 1,
        timestamp_unix_ms: 1_750_000_002_000,
        block_state_root: ByteArray::new([0x22; 32]),
        header_hash: ByteArray::new([0x33; 32]),
        state_root: ByteArray::new([0x44; 32]),
        parent_header_log_root: ByteArray::new([0x55; 32]),
        ct_mmb_root: ByteArray::new([0x66; 32]),
        tx_subtree_root: ByteArray::new(compute_tx_subtree_root(&tx_ids)),
        system_ops_subtree_root: ByteArray::new(rta_core::mtc_plants::EMPTY_TREE_SHA256),
        receipts_subtree_root: ByteArray::new(rta_core::mtc_plants::EMPTY_TREE_SHA256),
        witness_subtree_root: ByteArray::new(witnesses.subtree_root()),
        tx_count: canonical_txs.len() as u32,
        system_op_count: 0,
        block_entropy: ByteArray::new([0x77; 32]),
        randao_reveal: ByteArray::new([0x88; 32]),
        next_randao_commit: ByteArray::new([0x99; 32]),
        latest_strong_beacon: ByteArray::new([0xAA; 32]),
        latest_strong_beacon_round: 0,
        settled_strong_beacon: None,
    };
    SimplexBlock {
        epoch: 0,
        view: 1,
        parent_view: 0,
        parent_digest: header.parent_digest,
        proposer_pk: ByteArray::new(*proposer.as_array()),
        proposer_account: header.proposer_account,
        height: 1,
        timestamp_unix_ms: header.timestamp_unix_ms,
        block_entropy: header.block_entropy,
        system_ops: Vec::new(),
        txs: Vec::new(),
        expected_block_state_root: header.block_state_root,
        expected_header_hash: header.header_hash,
        randao_reveal: header.randao_reveal,
        next_randao_commit: header.next_randao_commit,
        latest_strong_beacon: header.latest_strong_beacon,
        latest_strong_beacon_round: 0,
        settled_strong_beacon: None,
        chain_id: template.chain_id.clone(),
        header: Some(header),
        canonical_sys_ops: Vec::new(),
        canonical_txs,
        detached_witnesses: Some(witnesses),
    }
}

#[test]
fn wave_locality_64_batches_and_hoisted_inline_emergency_produce_compact_proposal() {
    let (template, _schemes) = four_validator_setup(0x89);
    let pks: Vec<MlDsa65PublicKey> = (0..64u8)
        .map(|i| MlDsa65PrivateKey::from_seed_bytes([i.wrapping_add(1); 32]).public_key())
        .collect();
    let mut store = VerifiedBatchStore::new();
    store.validator_count = pks.len();
    store.micro_batch_enabled = true;

    // 1. Create 20 senders each pipelining 2 txs across Wave 1 (validator 0) and Wave 2 (validator 1),
    //    plus 62 extra single-tx batches from validators 2..64 (`64` distinct MicroBatches across 64
    //    validators > old 32-slice limit!) and 1 unbatched emergency hoisted to index 0!
    let mk_dummy_tx = |id: u128, nonce: u64, emergency: bool| -> SignedPasskeyTx {
        let sender = AccountId::from_u128((1u128 << 64) + id);
        SignedPasskeyTx {
            chain_id: template.chain_id.clone(),
            sender,
            cred_id: "k".into(),
            nonce,
            payload: if emergency {
                SystemPrimitivePayload::RevokeCert {
                    serial_be: ByteBuf::from(vec![7; 16]),
                    reason_code: 0,
                    revocation_utc: String::new(),
                }
            } else {
                SystemPrimitivePayload::TransferGas {
                    to: sender,
                    amount: 1,
                }
            },
            signature: ByteBuf::from(vec![0x5A; 64]),
            record_witness: None,
        }
    };

    let wave1: Vec<SignedPasskeyTx> = (1..=20).map(|i| mk_dummy_tx(i, 1, false)).collect();
    let wave2: Vec<SignedPasskeyTx> = (1..=20).map(|i| mk_dummy_tx(i, 2, false)).collect();
    let b_wave1 = MicroBatch::from_txs_and_sysops(0, 0, 1, &[], &wave1).unwrap();
    let b_wave2 = MicroBatch::from_txs_and_sysops(1, 0, 1, &[], &wave2).unwrap();
    store.insert_verified_batch(b_wave1);
    store.insert_verified_batch(b_wave2);

    let mut extra_txs = Vec::new();
    for k in 0..62u64 {
        let t = mk_dummy_tx(100 + u128::from(k), 1, false);
        let b = MicroBatch::from_txs_and_sysops((2 + k) as u16, 0, 1, &[], std::slice::from_ref(&t)).unwrap();
        store.insert_verified_batch(b);
        extra_txs.push(t);
    }
    let unbatched_emergency = mk_dummy_tx(9999, 1, true);

    let mut mempool: VecDeque<crate::consensus_node::MempoolTxEntry> = VecDeque::new();
    for tx in wave1.iter().chain(wave2.iter()).chain(extra_txs.iter()).chain(std::iter::once(&unbatched_emergency)) {
        mempool.push_back(crate::consensus_node::MempoolTxEntry::new(
            tx.clone(),
            tx.signing_digest(),
            None,
        ));
    }
    let next_nonces = BTreeMap::from([(unbatched_emergency.sender, 1u64)]);
    let mut budget = usize::MAX;
    let selected: Vec<SignedPasskeyTx> =
        super::super::scheduling::select_entries(&mempool, &mut budget, next_nonces, true, |_| None, |id| {
            store.batch_of(id)
        })
            .into_iter()
            .map(|(t, _)| t)
            .collect();
    assert_eq!(selected.len(), 1 + 20 + 20 + 62);
    // Unbatched emergency is hoisted to index 0!
    assert_eq!(selected[0], unbatched_emergency);
    // Wave 1 (`nonce = 1` across 20 senders) must remain contiguous before Wave 2 (`nonce = 2`)!
    assert!(selected[1..21].iter().all(|t| t.nonce == 1));
    assert!(selected[21..41].iter().all(|t| t.nonce == 2));

    // Seal a synthetic SimplexBlock with these 103 canonical txs (`64` batch slices + `1` inline at pos 0):
    let block = synthetic_block(&template, &pks[0], &selected);

    let cp = CompactProposal::from_block_and_store(&block, &store)
        .expect("64-batch wave-scheduled block with hoisted index-0 inline emergency must build CompactProposal");
    assert_eq!(cp.batch_slices.len(), 64, "20x2 pipelined waves compress to 2 slices + 62 singletons = 64 slices");
    assert_eq!(cp.inline_txs.len(), 1);
    assert_eq!(cp.inline_tx_positions, vec![0]);

    let rebuilt = cp
        .try_assemble_block(&store, &pks)
        .unwrap()
        .expect("all 64 referenced batches present");
    assert_eq!(
        cbor2::to_canonical_vec(&rebuilt).unwrap(),
        cbor2::to_canonical_vec(&block).unwrap(),
        "CompactProposal with non-tail inline_tx_positions and 64 slices must roundtrip byte-for-byte"
    );
}

#[test]
fn reconcile_unpersisted_landmarks_on_open_recovers_post_commit_crash_boundary() {
    let runner = deterministic::Runner::seeded(0x51AB_9901);
    runner.start(|context| async move {
        let (template, schemes) = four_validator_setup(0x90);
        let pks: Vec<MlDsa65PublicKey> = schemes
            .iter()
            .map(|s| s.signing_key().unwrap().public_key())
            .collect();
        let state = Arc::new(Mutex::new(ConsensusState::new(
            template.clone(),
            schemes[0].clone(),
        )));
        let mut store = StorageEngine::open_simulation(context.child("crash_lm_run1"), "val-lm-rec")
            .await
            .unwrap();
        let genesis_chain = template
            .instantiate_chain(&template.genesis_snapshot)
            .unwrap();
        store
            .seed_genesis_if_empty(&genesis_chain, digest_bytes(&template.genesis_digest()))
            .await
            .unwrap();

        // Commit 30 blocks (`height = 30` crosses the first 30-slot L1 landmark boundary!) directly
        // into `StorageEngine` WITHOUT persisting `L1LandmarkRecord` (simulating a crash right after
        // `StateDb::commit(#30)` before `persist_certified_landmark` ran!).
        let mut parent = (View::new(0), template.genesis_digest());
        for h in 1..=30u64 {
            let ctx = SimplexContext {
                round: Round::new(Epoch::new(0), View::new(h)),
                leader: pks[0].clone(),
                parent,
            };
            let pending = state.lock().unwrap().prepare_proposal(&ctx).unwrap();
            let (tok, comm) = store
                .prepare_speculative_block(
                    digest_bytes(&parent.1),
                    h,
                    pending.prepared.state_delta(),
                )
                .await
                .unwrap();
            let (d, blk, hdr) = state
                .lock()
                .unwrap()
                .finish_proposal(&ctx, pending, Some(comm))
                .unwrap();
            store
                .register_speculative_block(tok, digest_bytes(&d), hdr)
                .unwrap();
            let cert = finalization_certificate(&schemes, &blk, d);
            let mut committed = state
                .lock()
                .unwrap()
                .try_commit_finalization(0, h, d, cert)
                .unwrap();
            let (mut entry, delta) = committed.pop().unwrap();
            store.commit_entry(&mut entry, &delta).await.unwrap();
            parent = (View::new(h), d);
        }
        assert_eq!(store.committed_height(), 30);
        assert_eq!(store.landmarks_list().await.len(), 0, "simulated crash left 0 landmarks on disk");
        drop(store);

        // Reopen `StorageEngine` and spawn `spawn_qmdb_committer` — startup reconciliation MUST
        // deterministically reconstruct and persist Landmark #1 (`tree_size = 30`, `landmark_id = 1`)!
        let reopened = StorageEngine::open_simulation(context.child("crash_lm_run2"), "val-lm-rec")
            .await
            .unwrap();
        let (bf_tx, _bf_rx) = futures::channel::mpsc::unbounded::<u8>();
        let _ = bf_tx;
        let (arch_tx, arch_rx) = futures::channel::mpsc::unbounded();
        spawn_qmdb_committer(
            context.child("committer_rec"),
            reopened,
            Arc::clone(&state),
            arch_rx,
        );
        let recovered_lms = query_archive(Some(&arch_tx), ArchiveRequest::GetLandmarks)
            .await
            .unwrap();
        assert_eq!(recovered_lms.len(), 1, "startup reconciliation must recover missed Landmark #1");
        assert_eq!(recovered_lms[0].landmark_id, 1);
        assert_eq!(recovered_lms[0].epoch_landmark_idx, 0);
        assert_eq!(recovered_lms[0].tree_size, 30);
        let roster = state.lock().unwrap().validator_pks_sorted();
        rta_core::light_client::verify_l1_landmark_record(&recovered_lms[0], Some(&roster), None)
            .expect("reconciled Landmark #1 must pass full ML-DSA-65 quorum verification");
    });
}

/// The outer signature is not part of `tx_id`, so a leader can pair a transaction its followers
/// already authenticated with a different witness. A cached token must not vouch for that witness.
#[test]
fn cached_tx_auth_rejects_a_replaced_witness_signature() {
    let (mut template, schemes) = four_validator_setup(0x8C);
    let user_sk = MlDsa65PrivateKey::from_seed_bytes([0x43; 32]);
    let user_pk = user_sk.public_key();
    let user = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, user_pk.as_array(), 0);
    let mut chain = template
        .instantiate_chain(&template.genesis_snapshot)
        .unwrap();
    chain
        .apply_system_op(SystemOp::RegisterAccount {
            account: user,
            add_bond_urta: 0,
            add_liquid_urta: 10 * MICRO_RTA,
            credential: PasskeyCredential {
                webauthn_rp_id_sha256: None,
                cred_id: "u-0".into(),
                alg: CosePasskeyAlg::MlDsa65PostQuantum,
                public_key_bytes: ByteBuf::from(user_pk.as_array().to_vec()),
            },
            derivation_nonce: 0,
            pq_lock: true,
        })
        .unwrap();
    template.set_genesis_state_from_chain(&mut chain);
    let fips = fips204::ml_dsa_65::PrivateKey::try_from_bytes(*user_sk.raw_sk_bytes()).unwrap();
    let tx = rta_core::chain_kernel::sign_passkey_tx_for_chain(
        &template.chain_id,
        user,
        "u-0",
        1,
        SystemPrimitivePayload::BurnRtaForGas {
            recipient: user,
            gas_amount: 1,
            max_burn_urta: MICRO_RTA,
        },
        Some(&fips),
        None,
    );

    let mut leader = ConsensusState::new(template.clone(), schemes[0].clone());
    assert!(leader.submit_tx(tx.clone()));
    let ctx = SimplexContext {
        round: Round::new(Epoch::new(0), View::new(1)),
        leader: schemes[0].signing_key().unwrap().public_key(),
        parent: (View::new(0), template.genesis_digest()),
    };
    let (_, block) = leader.build_proposal(&ctx).unwrap();
    assert_eq!(block.canonical_txs.len(), 1);

    // The public filtered execution API accepts hints by position. Reordering or editing
    // candidates must have the same outcome as running it without any hints.
    let token = leader
        .current_auth_snapshot()
        .verify_mempool_tx_admission_with_token(&tx)
        .unwrap();
    let filtered = |state: &mut ConsensusState, candidate| {
        state
            .canonical_chain
            .prepare_simplex_block_filtered_with_randao_and_hints(
                block.proposer_account,
                block.height,
                block.timestamp_unix_ms,
                block.view,
                *block.block_entropy,
                None,
                vec![],
                vec![],
                vec![],
                vec![candidate],
                Some(&[Some(token.clone())]),
                true,
            )
            .unwrap()
            .accepted_txs
            .len()
    };
    let mut other = ConsensusState::new(template.clone(), schemes[1].clone());
    assert_eq!(filtered(&mut other, tx.clone()), 1);
    let mut edited = tx.clone();
    if let SystemPrimitivePayload::BurnRtaForGas { gas_amount, .. } = &mut edited.payload {
        *gas_amount += 1;
    }
    assert_eq!(filtered(&mut other, edited), 0);
    // A different snapshot can have the same key epoch but a different credential.
    {
        let account = other.canonical_chain.accounts.get_mut(&user).unwrap();
        account.credentials.get_mut("u-0").unwrap().public_key_bytes =
            ctx.leader.as_array().to_vec().into();
    }
    assert_eq!(filtered(&mut other, tx.clone()), 0);

    let mut tampered = block.clone();
    let witnesses = tampered.detached_witnesses.as_mut().unwrap();
    witnesses.tx_witnesses[0].signature[16] ^= 0xFF;
    let root = witnesses.subtree_root();
    tampered.header.as_mut().unwrap().witness_subtree_root = ByteArray::new(root);

    let follower = |cached: bool| {
        let st = ConsensusState::new(template.clone(), schemes[1].clone());
        if cached {
            let token = st
                .current_auth_snapshot()
                .verify_mempool_tx_admission_with_token(&tx)
                .unwrap();
            st.batch_store
                .lock()
                .unwrap()
                .record_preverified_auth(token);
        }
        st
    };
    assert!(follower(false).verify_standalone_block(&tampered).is_err());
    assert!(
        follower(true).verify_standalone_block(&tampered).is_err(),
        "a follower holding the token must reject the same block as one without it"
    );
    follower(true).verify_standalone_block(&block).unwrap();
}

/// A quorum certificate authenticates the landmark's header, not `landmark_id` or
/// `epoch_landmark_idx`. The latter selects a one-time WOTS slot, so a peer must not choose it.
#[test]
fn synced_quorum_landmark_is_numbered_from_local_boundaries() {
    let runner = deterministic::Runner::seeded(0x51AB_9902);
    runner.start(|context| async move {
        let (template, schemes) = four_validator_setup(0x94);
        let leader = schemes[0].signing_key().unwrap().public_key();
        let state = Arc::new(Mutex::new(ConsensusState::new(
            template.clone(),
            schemes[0].clone(),
        )));
        let mut store = StorageEngine::open_simulation(context.child("lm_sync"), "val-lm-sync")
            .await
            .unwrap();
        let genesis_chain = template
            .instantiate_chain(&template.genesis_snapshot)
            .unwrap();
        store
            .seed_genesis_if_empty(&genesis_chain, digest_bytes(&template.genesis_digest()))
            .await
            .unwrap();

        // Cold catch-up commits blocks without certificates, so the boundaries at 30 and 60 get
        // no local landmark.
        let mut parent = (View::new(0), template.genesis_digest());
        let mut certified = BTreeMap::new();
        for h in 1..=60u64 {
            let ctx = SimplexContext {
                round: Round::new(Epoch::new(0), View::new(h)),
                leader: leader.clone(),
                parent,
            };
            let pending = state.lock().unwrap().prepare_proposal(&ctx).unwrap();
            let (tok, comm) = store
                .prepare_speculative_block(
                    digest_bytes(&parent.1),
                    h,
                    pending.prepared.state_delta(),
                )
                .await
                .unwrap();
            let (d, blk, hdr) = state
                .lock()
                .unwrap()
                .finish_proposal(&ctx, pending, Some(comm))
                .unwrap();
            store
                .register_speculative_block(tok, digest_bytes(&d), hdr)
                .unwrap();
            let cert = finalization_certificate(&schemes, &blk, d);
            certified.insert(h, (blk, d, cert.clone()));
            let mut committed = state
                .lock()
                .unwrap()
                .try_commit_finalization(0, h, d, cert)
                .unwrap();
            let (mut entry, delta) = committed.pop().unwrap();
            entry.encoded_certificate.clear();
            store.commit_entry(&mut entry, &delta).await.unwrap();
            parent = (View::new(h), d);
        }
        // Both records claim the already used number `(1, 0)`.
        let forged: Vec<L1LandmarkRecord> = [59u64, 60]
            .into_iter()
            .map(|h| {
                let (blk, d, cert) = &certified[&h];
                L1LandmarkRecord {
                    landmark_id: 1,
                    epoch: 0,
                    epoch_landmark_idx: 0,
                    tree_size: h,
                    post_header_log_root: store.header_log().historical_root(h).unwrap().into(),
                    prev_frontier_peaks: store.header_log().active_peaks_at_size(h - 1).unwrap(),
                    header: blk.effective_simplex_header(),
                    auth: L1LandmarkAuthProof::QuorumCert {
                        certified_epoch: 0,
                        certified_view: blk.view,
                        certified_parent_view: blk.parent_view,
                        certified_digest: digest_bytes(d).into(),
                        ancestry_proof: None,
                        signatures: extract_cert_signatures(cert).unwrap(),
                    },
                }
            })
            .collect();

        let mut notified = state.lock().unwrap().subscribe_landmarks();
        let (arch_tx, arch_rx) = futures::channel::mpsc::unbounded();
        spawn_qmdb_committer(
            context.child("committer_sync"),
            store,
            Arc::clone(&state),
            arch_rx,
        );
        let mut forged = forged.into_iter();
        arch_tx
            .unbounded_send(ArchiveRequest::PersistLandmark(Box::new(
                forged.next().unwrap(),
            )))
            .unwrap();
        let lms = query_archive(Some(&arch_tx), ArchiveRequest::GetLandmarks)
            .await
            .unwrap();
        assert!(lms.is_empty(), "height 59 is not a landmark boundary");

        arch_tx
            .unbounded_send(ArchiveRequest::PersistLandmark(Box::new(
                forged.next().unwrap(),
            )))
            .unwrap();
        let lms = query_archive(Some(&arch_tx), ArchiveRequest::GetLandmarks)
            .await
            .unwrap();
        assert_eq!(lms.len(), 1);
        assert_eq!(
            (
                lms[0].tree_size,
                lms[0].landmark_id,
                lms[0].epoch_landmark_idx
            ),
            (60, 2, 1),
            "the boundary at 30 must be counted even though its landmark is missing"
        );
        let seen = notified.try_recv().unwrap();
        assert_eq!((seen.landmark_id, seen.epoch_landmark_idx), (2, 1));
        assert!(notified.try_recv().is_err());
    });
}
