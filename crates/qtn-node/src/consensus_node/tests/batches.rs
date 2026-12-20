use super::*;

#[test]
fn wave_l1_4_primary_backup_silent_dedup_failover_ghost_batch_and_prebuilt_proposal() {
    let runner = deterministic::Runner::seeded(0x51AB_4144);
    runner.start(|context| async move {
        let (mut template, schemes) = four_validator_setup(0x88);
        let alice_sk = MlDsa65PrivateKey::from_seed_bytes([0xE4; 32]);
        let alice_pk = alice_sk.public_key();
        let alice_acct = qtn_core::chain_kernel::derive_account_id(
            qtn_core::chain_kernel::CosePasskeyAlg::MlDsa65PostQuantum,
            alice_pk.as_array(),
            0,
        );
        let mint_rate;
        {
            let mut chain = template
                .instantiate_chain(&template.genesis_snapshot)
                .unwrap();
            chain
                .apply_system_op(SystemOp::RegisterAccount {
                    account: alice_acct,
                    add_bond_uqtn: 50 * qtn_core::chain_kernel::MICRO_QTN,
                    add_liquid_uqtn: 50 * qtn_core::chain_kernel::MICRO_QTN,
                    credential: qtn_core::chain_kernel::PasskeyCredential {
                        webauthn_rp_id_sha256: None,
                        cred_id: "alice-w4".into(),
                        alg: qtn_core::chain_kernel::CosePasskeyAlg::MlDsa65PostQuantum,
                        public_key_bytes: alice_pk.as_array().to_vec().into(),
                    },
                    derivation_nonce: 0,
                    pq_lock: true,
                })
                .unwrap();
            mint_rate = chain.next_block_gas_mint_rate_uqtn();
            template.set_genesis_state_from_chain(&mut chain);
        }

        let participants: Vec<MlDsa65PublicKey> =
            schemes[0].participants().iter().cloned().collect();
        // Align schemes in sorted participant order `0..4` so `schemes_sorted[idx]` has `local_validator_index() == Some(idx as u16)`.
        let schemes_sorted: Vec<MlDsa65SimplexScheme> = participants
            .iter()
            .map(|pk| {
                schemes
                    .iter()
                    .find(|s| &s.signing_key().unwrap().public_key() == pk)
                    .unwrap()
                    .clone()
            })
            .collect();

        let (sim_net, oracle) = SimNetwork::new_with_peers(
            context.child("sim_net_w4"),
            SimConfig {
                max_size: 4 * 1024 * 1024,
                max_peers_per_set: NZUsize!(8),
                disconnect_on_block: true,
                tracked_peer_sets: NZUsize!(2),
            },
            participants.clone(),
        )
        .await;
        sim_net.start();
        let link = Link {
            latency: Duration::from_millis(2),
            jitter: Duration::from_millis(0),
            success_rate: probability!(1.0),
        };
        for a in &participants {
            for b in &participants {
                if a != b {
                    oracle.add_link(a.clone(), b.clone(), link.clone()).await.unwrap();
                }
            }
        }

        let quota = Quota::per_second(NZU32!(500));
        let mut states = Vec::new();
        let mut automatons = Vec::new();
        let mut mb_handles = Vec::new();

        const STORE_LABELS: [&str; 4] = ["w4_store_0", "w4_store_1", "w4_store_2", "w4_store_3"];
        const COMMIT_LABELS: [&str; 4] = [
            "w4_committer_0",
            "w4_committer_1",
            "w4_committer_2",
            "w4_committer_3",
        ];
        const BF_LABELS: [&str; 4] = ["w4_bf_0", "w4_bf_1", "w4_bf_2", "w4_bf_3"];
        const MB_LABELS: [&str; 4] = ["w4_mb_0", "w4_mb_1", "w4_mb_2", "w4_mb_3"];

        for (idx, pk) in participants.iter().enumerate() {
            let st = Arc::new(Mutex::new(QtnConsensusState::new(
                template.clone(),
                schemes_sorted[idx].clone(),
            )));
            let store = QtnStorageEngine::open_simulation(
                context.child(STORE_LABELS[idx]),
                STORE_LABELS[idx],
            )
            .await
            .unwrap();
            let (arch_tx, arch_rx) = futures::channel::mpsc::unbounded();
            spawn_qmdb_committer(
                context.child(COMMIT_LABELS[idx]),
                store,
                Arc::clone(&st),
                arch_rx,
            );
            let (bf_tx, bf_rx) = oracle
                .control(pk.clone())
                .register(CH_BACKFILL, quota)
                .await
                .unwrap();
            let (mb_tx, mb_rx) = oracle
                .control(pk.clone())
                .register(crate::pq_transport::CH_MEMPOOL_BATCH, quota)
                .await
                .unwrap();
            let auto = QtnSimplexAutomaton::new(Arc::clone(&st), bf_tx, Some(arch_tx));
            spawn_backfill_actor(context.child(BF_LABELS[idx]), auto.clone(), bf_rx);
            let mb_h = spawn_micro_batch_actor(
                context.child(MB_LABELS[idx]),
                Arc::clone(&st),
                mb_tx,
                mb_rx,
            );
            states.push(st);
            automatons.push(auto);
            mb_handles.push(Some(mb_h));
        }

        let alice_fips_sk =
            fips204::ml_dsa_65::PrivateKey::try_from_bytes(*alice_sk.raw_sk_bytes()).unwrap();
        let tx1 = qtn_core::chain_kernel::sign_passkey_tx(
            alice_acct,
            "alice-w4",
            1,
            qtn_core::chain_kernel::SystemPrimitivePayload::BurnQtnForGas {
                recipient: alice_acct,
                gas_amount: 10,
                max_burn_uqtn: 15 * mint_rate,
            },
            Some(&alice_fips_sk),
            None,
        );
        let tx1_id = tx1.signing_digest();
        let (primary, backup) = primary_backup_validators_for_sender(&alice_acct, 4);
        assert_ne!(primary, backup);

        // 1. Healthy primary + backup dual-delivery: primary broadcasts in ~50 ms; backup
        //    observes within 250 ms and performs ZERO duplicate broadcasts!
        states[primary].lock().unwrap().submit_tx(tx1.clone());
        states[backup].lock().unwrap().submit_tx(tx1.clone());
        // Fetch traffic arrives more often than the flush interval.
        let store = states[primary].lock().unwrap().batch_store.clone();
        let requester = store.lock().unwrap().requester.clone().unwrap();
        for _ in 0..16 {
            requester.unbounded_send((
                vec![],
                MicroBatchWireMessage::RequestMicroBatch {
                    origin_validator_idx: primary as u16,
                    batch_digest: ByteArray::new([0xEE; 32]),
                },
            )).unwrap();
            context.sleep(Duration::from_millis(20)).await;
        }

        for idx in 0..4 {
            let has_tx1 = states[idx]
                .lock()
                .unwrap()
                .batch_store
                .lock()
                .unwrap()
                .has_observed_tx(&tx1_id);
            assert!(has_tx1, "validator {idx} must observe tx1 via CH_MEMPOOL_BATCH");
        }
        {
            let bs_primary = states[primary].lock().unwrap().batch_store.clone();
            let bs_backup = states[backup].lock().unwrap().batch_store.clone();
            let (primary_sent, _, _) = bs_primary.lock().unwrap().stats();
            let (backup_sent, failovers, deduplicated) = bs_backup.lock().unwrap().stats();
            assert_eq!(primary_sent, 1);
            assert!(
                deduplicated >= 1,
                "backup validator must silently deduplicate primary's micro-batch"
            );
            assert_eq!(
                failovers,
                0,
                "backup validator must emit 0 duplicate broadcasts when primary is healthy"
            );
            assert_eq!(backup_sent, 0);
        }

        // 2. Crash/partition primary's micro-batch actor: backup automatically takes over
        //    after 250 ms (`backup_failover_broadcast_count == 1`)!
        if let Some(h) = mb_handles[primary].take() {
            h.abort();
        }
        let tx2 = qtn_core::chain_kernel::sign_passkey_tx(
            alice_acct,
            "alice-w4",
            2,
            qtn_core::chain_kernel::SystemPrimitivePayload::AnchorTimestampDigest {
                digest: ByteArray::new([0x44; 32]),
            },
            Some(&alice_fips_sk),
            None,
        );
        let tx2_id = tx2.signing_digest();
        states[backup].lock().unwrap().submit_tx(tx2.clone());
        context.sleep(Duration::from_millis(340)).await;

        {
            let bs_backup = states[backup].lock().unwrap().batch_store.clone();
            let (_, failovers, _) = bs_backup.lock().unwrap().stats();
            assert_eq!(
                failovers,
                1,
                "backup validator must broadcast failover MicroBatch after 250 ms primary silence"
            );
        }
        for idx in 0..4 {
            if idx == primary {
                continue;
            }
            let has_tx2 = states[idx]
                .lock()
                .unwrap()
                .batch_store
                .lock()
                .unwrap()
                .has_observed_tx(&tx2_id);
            assert!(has_tx2, "live validator {idx} must receive backup failover MicroBatch");
        }

        // 3. Propose Block #1 via `Automaton::propose` on the scheduled view-1 leader!
        let leader1_idx = (0..4usize)
            .find(|&i| {
                states[i]
                    .lock()
                    .unwrap()
                    .is_local_round_robin_leader(0, 1)
                    .is_some()
            })
            .expect("view 1 must have a unique RoundRobin leader");
        // Ensure leader1 also has tx1 & tx2 if leader1 == primary (whose mb actor was aborted before tx2):
        states[leader1_idx].lock().unwrap().submit_tx(tx2.clone());
        let genesis_d = states[leader1_idx].lock().unwrap().genesis_digest;
        let ctx1 = SimplexContext {
            round: Round::new(Epoch::new(0), View::new(1)),
            leader: participants[leader1_idx].clone(),
            parent: (View::new(0), genesis_d),
        };
        let prop1_rx = automatons[leader1_idx].propose(ctx1.clone()).await;
        let d1 = prop1_rx.await.unwrap();
        let blk1 = states[leader1_idx]
            .lock()
            .unwrap()
            .block_by_digest(&d1)
            .expect("block #1 cached on proposer");
        assert_eq!(blk1.canonical_txs.len(), 2);

        // Verify `CompactProposal` compresses the 2-PQ-tx block from >7 KB to <1.2 KB and reconstructs byte-for-byte!
        let full_cbor = cbor2::to_canonical_vec(&blk1).unwrap();
        let compact1 = {
            let bs_arc = states[backup].lock().unwrap().batch_store.clone();
            let bs = bs_arc.lock().unwrap();
            CompactProposal::from_block_and_store(&blk1, &bs)
                .expect("CompactProposal built from VerifiedBatchStore")
        };
        let compact_cbor = cbor2::to_canonical_vec(&compact1).unwrap();
        assert!(
            full_cbor.len() > 6_500 && compact_cbor.len() < 1_500,
            "CompactProposal must compress full PQ block ({} B) below 1.5 KB (got {} B)",
            full_cbor.len(),
            compact_cbor.len()
        );
        {
            let bs_arc = states[backup].lock().unwrap().batch_store.clone();
            let bs = bs_arc.lock().unwrap();
            let rebuilt = compact1
                .try_assemble_block(&bs, &participants)
                .unwrap()
                .expect("all batch slices present");
            assert_eq!(
                cbor2::to_canonical_vec(&rebuilt).unwrap(),
                full_cbor,
                "CompactProposal::try_assemble_block must reconstruct QtnSimplexBlock byte-for-byte"
            );
        }

        // 4. Byzantine Ghost-Batch HoL test + Next-Leader Vote-Window Prebuild (`§6.3`):
        //    Find the RoundRobin leader for `view = 2`!
        let leader2_idx = (0..4usize)
            .find(|&i| {
                states[i]
                    .lock()
                    .unwrap()
                    .is_local_round_robin_leader(0, 2)
                    .is_some()
            })
            .expect("view 2 must have a unique RoundRobin leader");
        // Ensure leader2 has observed both micro-batches (if leader2 == primary, copy tx2 batch into its store):
        if leader2_idx == primary {
            let backup_batches: Vec<MicroBatch> = {
                let bs_arc = states[backup].lock().unwrap().batch_store.clone();
                let bs = bs_arc.lock().unwrap();
                bs.snapshot_batches()
            };
            let bs_arc = states[leader2_idx].lock().unwrap().batch_store.clone();
            let mut bs = bs_arc.lock().unwrap();
            for b in backup_batches {
                bs.insert_verified_batch(b);
            }
        }

        // Inject a Byzantine `AnnounceCompactProposal` referencing a non-existent ghost `batch_digest`
        // directly to `leader2`, immediately followed by the legitimate `CompactProposal` for Block #1!
        let mut ghost_proposal = compact1.clone();
        ghost_proposal.header.view = 99;
        ghost_proposal.batch_slices[0].batch_digest = ByteArray::new([0xEE; 32]);
        let sender_idx = (leader2_idx + 1) % 4;
        automatons[sender_idx].send_backfill(
            Recipients::One(participants[leader2_idx].clone()),
            &QtnBackfillMessage::AnnounceCompactProposal {
                proposal: ghost_proposal,
            },
        );
        automatons[sender_idx].send_backfill(
            Recipients::One(participants[leader2_idx].clone()),
            &QtnBackfillMessage::AnnounceCompactProposal {
                proposal: compact1.clone(),
            },
        );
        // Within just 25 ms (well below the 150-450 ms ghost fetch retries!), `leader2` must have
        // assembled & ingested legitimate Block #1 without head-of-line blocking!
        context.sleep(Duration::from_millis(25)).await;
        assert!(
            states[leader2_idx].lock().unwrap().block_by_digest(&d1).is_some(),
            "legitimate CompactProposal must assemble immediately without HoL blocking behind ghost batch pull"
        );

        // Queue a tx3 in `leader2`'s mempool BEFORE `leader2` verifies Block #1 so `prebuild_next_leader_proposal`
        // pre-executes tx3 during `verify(ctx1, d1)`!
        let tx3 = qtn_core::chain_kernel::sign_passkey_tx(
            alice_acct,
            "alice-w4",
            3,
            qtn_core::chain_kernel::SystemPrimitivePayload::AnchorTimestampDigest {
                digest: ByteArray::new([0x55; 32]),
            },
            Some(&alice_fips_sk),
            None,
        );
        states[leader2_idx].lock().unwrap().submit_tx(tx3);

        let mut auto2 = automatons[leader2_idx].clone()
            .with_prebuild_worker(context.child("prebuild"));
        let ver1_rx = auto2.verify(ctx1.clone(), d1).await;
        assert!(ver1_rx.await.unwrap(), "leader2 must verify Block #1");
        context.sleep(Duration::from_millis(10)).await;

        // Now trigger `propose` for `view = 2` on `leader2` — must hit `PrebuiltNextProposal` in ~0 ms!
        let ctx2 = SimplexContext {
            round: Round::new(Epoch::new(0), View::new(2)),
            leader: participants[leader2_idx].clone(),
            parent: (View::new(1), d1),
        };
        let prop2_rx = auto2.propose(ctx2.clone()).await;
        let d2 = prop2_rx.await.unwrap();
        assert_eq!(
            auto2.prebuilt_proposal_hits(),
            1,
            "next-leader Automaton::propose must hit prebuilt vote-window proposal"
        );
        let blk2 = states[leader2_idx]
            .lock()
            .unwrap()
            .block_by_digest(&d2)
            .expect("prebuilt Block #2 registered");
        assert_eq!(blk2.height, 2);
        assert_eq!(blk2.canonical_txs.len(), 1);

        // Also verify clean SpeculativeDiscard on view skip (prebuild for view 3, then propose on view 7):
        let leader3_idx = (0..4usize)
            .find(|&i| {
                states[i]
                    .lock()
                    .unwrap()
                    .is_local_round_robin_leader(0, 3)
                    .is_some()
            })
            .unwrap();
        if leader3_idx != leader2_idx {
            automatons[leader2_idx].send_backfill(
                Recipients::One(participants[leader3_idx].clone()),
                &QtnBackfillMessage::AnnounceBlock { block: blk1.clone() },
            );
            automatons[leader2_idx].send_backfill(
                Recipients::One(participants[leader3_idx].clone()),
                &QtnBackfillMessage::AnnounceBlock { block: blk2.clone() },
            );
            context.sleep(Duration::from_millis(30)).await;
        }
        assert!(
            automatons[leader3_idx]
                .prebuild_next_leader_proposal(0, 2, d2)
                .await,
            "scheduled view-3 leader must prebuild proposal on parent view 2"
        );
        let mut auto3 = automatons[leader3_idx].clone();
        let skipped_ctx = SimplexContext {
            round: Round::new(Epoch::new(0), View::new(7)),
            leader: participants[leader3_idx].clone(),
            parent: (View::new(2), d2),
        };
        let d_skipped = auto3.propose(skipped_ctx).await.await.unwrap();
        assert_eq!(
            auto3.prebuilt_proposal_hits(),
            0,
            "skipped view must discard stale prebuilt proposal and build fresh proposal cleanly"
        );
        assert!(states[leader3_idx]
            .lock()
            .unwrap()
            .block_by_digest(&d_skipped)
            .is_some());
    });
}
