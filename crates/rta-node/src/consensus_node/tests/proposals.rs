use super::*;

#[test]
fn micro_batch_admission_keeps_batches_with_finalized_duplicates() {
    let val_pk = MlDsa65PrivateKey::from_seed_bytes([0x41; 32]).public_key();
    let val_accts = BTreeMap::from([(
        val_pk.clone(),
        derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, val_pk.as_array(), 0),
    )]);
    let template = QtnGenesisTemplate::deterministic(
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
            add_bond_uqtn: MICRO_QTN,
            add_liquid_uqtn: 10 * MICRO_QTN,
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
        SystemPrimitivePayload::BurnQtnForGas {
            recipient: user,
            gas_amount: 1,
            max_burn_uqtn: MICRO_QTN,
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
}

#[test]
fn active_simplex_epoch_follows_finalization_after_startup() {
    let (template, schemes) = four_validator_setup(0x65);
    let mut st = QtnConsensusState::new(template, schemes[0].clone());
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
        let mut template = QtnGenesisTemplate::deterministic(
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
                    add_bond_uqtn: 1_000 * MICRO_QTN,
                    add_liquid_uqtn: 50 * MICRO_QTN,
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
                add_bond_uqtn: 100 * MICRO_QTN,
                add_liquid_uqtn: 50 * MICRO_QTN,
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
        let mint_rate = genesis_chain.next_block_gas_mint_rate_uqtn();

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

        // Prepare a real ML-DSA-65 Passkey tx for Alice (BurnQtnForGas).
        let alice_fips_sk =
            fips204::ml_dsa_65::PrivateKey::try_from_bytes(*alice_sk.raw_sk_bytes()).unwrap();
        let alice_tx = sign_passkey_tx(
            alice_acct,
            "alice-pq",
            1,
            SystemPrimitivePayload::BurnQtnForGas {
                recipient: alice_acct,
                gas_amount: 25,
                max_burn_uqtn: 30 * mint_rate,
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

        // Alice's BurnQtnForGas tx landed and every validator's QMDB/MMR committed!
        for i in 0..n {
            let st = states[i].lock().unwrap();
            let snap = st.canonical_snapshot();
            let alice_state = snap
                .accounts
                .iter()
                .find(|a| a.account_id == alice_acct)
                .expect("alice account present");
            assert_eq!(alice_state.total_gas(), 25);
            let commit = st.last_storage_commit().expect("QtnStorageEngine commit present");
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
    let mut template = QtnGenesisTemplate::deterministic(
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
            add_bond_uqtn: 100 * MICRO_QTN,
            add_liquid_uqtn: 50 * MICRO_QTN,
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
    let mint_rate = genesis_chain.next_block_gas_mint_rate_uqtn();
    let genesis_digest = template.genesis_digest();

    // Two txs sharing nonce 1: only one can ever land, the other must leave the mempool.
    let alice_fips_sk =
        fips204::ml_dsa_65::PrivateKey::try_from_bytes(*alice_sk.raw_sk_bytes()).unwrap();
    let burn = |gas_amount: u64| {
        sign_passkey_tx(
            alice,
            "alice-pq",
            1,
            SystemPrimitivePayload::BurnQtnForGas {
                recipient: alice,
                gas_amount,
                max_burn_uqtn: 30 * mint_rate,
            },
            Some(&alice_fips_sk),
            None,
        )
    };
    let scheme =
        MlDsa65SimplexScheme::signer(default_simplex_namespace(), participants.clone(), sk)
            .unwrap();
    let mut proposer = QtnConsensusState::new(template.clone(), scheme.clone());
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
    let mut verifier = QtnConsensusState::new(template, scheme);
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
                add_bond_uqtn: 10 * MICRO_QTN,
                add_liquid_uqtn: MICRO_QTN,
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
        let mut st = QtnConsensusState::new(template, schemes[0].clone());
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
        let mut auto = QtnSimplexAutomaton::new(state.clone(), sender_bf, None);
        auto.pace_proposals = true;
        auto.slot_timer = Some(Arc::new(move |until| {
            Box::pin(async move {
                if until > now + MIN_BURST_PACE_MS {
                    futures::future::pending::<()>().await;
                }
            })
        }));
        let (refresh, mut requested) = futures::channel::mpsc::channel(1);
        auto.prebuild_tx = Some(refresh);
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
            SystemPrimitivePayload::BurnQtnForGas {
                recipient: sender,
                gas_amount: 5,
                max_burn_uqtn: MICRO_QTN,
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
    let scope = rta_core::pq_vetkd::VetKdIdentityScope::BeaconRound { round: 7 }
        .canonical_scope_for_chain(&template.chain_id);
    let ciphertext = rta_core::pq_vetkd::pq_vetkd_encrypt(
        &template.vetkd_mpk,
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
        slash_uqtn: 1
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
                add_bond_uqtn: 100 * MICRO_QTN,
                add_liquid_uqtn: MICRO_QTN,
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
        let mut st = QtnConsensusState::new(template, schemes[0].clone());
        let scope = rta_core::pq_vetkd::VetKdIdentityScope::BeaconRound { round: 1 }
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
                    rta_core::pq_vetkd::DEFAULT_STRONG_BEACON_IDENTITY,
                    &[7; 32],
                    &mut ChaCha20Rng::seed_from_u64(9),
                )
                .unwrap(),
        };
        assert!(cbor2::serialized_size(&op).unwrap() <= BEACON_SEED_WIRE_RESERVE_BYTES as u64);
        let mut db = QtnStorageEngine::open_simulation(context.child("seed"), "seed")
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
        for seq in 2..=2 * MAX_BATCHES_PER_VALIDATOR as u64 {
            store.insert_verified_batch(ordinary(seq));
        }
        assert_eq!(
            store.validator_batch_count(origin),
            MAX_BATCHES_PER_VALIDATOR
        );
        assert!(store.contains_batch(&seed_digest));
        assert!(store.total_bytes() <= MAX_VERIFIED_BATCH_STORE_BYTES);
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
        store.insert_verified_batch(ordinary(100));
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
        let reopened = QtnStorageEngine::open_simulation(context.child("reopen"), "seed")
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
    let mut malicious_leader = QtnConsensusState::new(template.clone(), schemes[0].clone());
    malicious_leader.set_wall_clock(move || base_ms + 60_000);
    let (bad_digest, bad_block) = malicious_leader.build_proposal(&ctx).expect("bad proposal");
    assert_eq!(bad_block.timestamp_unix_ms, base_ms + 60_000);

    for scheme in &schemes[1..] {
        let mut honest_voter = QtnConsensusState::new(template.clone(), scheme.clone());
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
    let mut honest_leader = QtnConsensusState::new(template.clone(), schemes[0].clone());
    honest_leader.set_wall_clock(move || base_ms + 2_000);
    let (good_digest, good_block) = honest_leader.build_proposal(&ctx).expect("good proposal");
    let cert = finalization_certificate(&schemes, &good_block, good_digest);

    let mut ahead = QtnConsensusState::new(template.clone(), schemes[2].clone());
    ahead.set_wall_clock(move || base_ms + 70_000);
    for _ in 0..2 {
        ahead
            .verify_block_against_context(&ctx, good_digest, &good_block)
            .unwrap();
    }
    assert_eq!(ahead.status_summary().proposal_lag_warnings_total, 2);
    let mut lagging_validator = QtnConsensusState::new(template, schemes[3].clone());
    lagging_validator.set_wall_clock(move || base_ms - 28_000);
    let actions = lagging_validator
        .apply_finalized_batch(vec![good_block], cert.encode().as_ref())
        .expect("lagging validator catch-up must never consult local wall clock");
    assert_eq!(actions.committed.len(), 1);
    assert_eq!(lagging_validator.canonical_chain.height, 1);
}
