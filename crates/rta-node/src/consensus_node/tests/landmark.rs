use super::*;

#[test]
fn wave_l1_3_hot_auth_pruning_landmark_wots_stark_and_cold_catchup_from_genesis() {
    use crate::pq_transport::CH_LANDMARK_WOTS;
    let runner = deterministic::Runner::seeded(0x51AB_3133);
    runner.start(|context| async move {
        let (template, schemes) = four_validator_setup(0x77);
        let pks: Vec<MlDsa65PublicKey> = schemes
            .iter()
            .map(|s| s.signing_key().unwrap().public_key())
            .collect();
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
            latency: Duration::from_millis(2),
            jitter: Duration::from_millis(0),
            success_rate: probability!(1.0),
        };
        for a in &pks {
            for b in &pks {
                if a != b {
                    oracle.add_link(a.clone(), b.clone(), link.clone()).await.unwrap();
                }
            }
        }

        let quota = Quota::per_second(NZU32!(500));
        let (val0_bf_tx, val0_bf_rx) = oracle
            .control(pks[0].clone())
            .register(CH_BACKFILL, quota)
            .await
            .unwrap();
        let (val3_bf_tx, val3_bf_rx) = oracle
            .control(pks[3].clone())
            .register(CH_BACKFILL, quota)
            .await
            .unwrap();

        // Build 4-validator 2,048-slot WOTS epoch trees and spawn `CH_LANDMARK_WOTS` actors on validators 0..3!
        let mut wots_seeds = Vec::new();
        let mut wots_roots = Vec::new();
        for vid in 0..4u32 {
            let mut seed = [0u8; 32];
            seed[0..4].copy_from_slice(&vid.to_le_bytes());
            seed[31] = 0xC3;
            let tree = rta_zk::ValidatorWotsEpochTree::build_from_seed(
                &seed,
                vid,
                0,
                rta_zk::WOTS_SLOT_TREE_DEPTH,
            )
            .unwrap();
            wots_roots.push(tree.wots_epoch_root);
            wots_seeds.push(seed);
        }
        let wots_cfgs: Vec<LandmarkWotsNodeConfig> = (0..4u32)
            .map(|vid| {
                LandmarkWotsNodeConfig::build_for_epoch(
                    vid,
                    0,
                    wots_seeds[vid as usize],
                    wots_roots.clone(),
                    3,
                )
                .unwrap()
            })
            .collect();
        let pinned_wots_root = wots_cfgs[0].wots_validator_set_root;

        // Boot Validator 0 with real `StorageEngine` + `spawn_qmdb_committer` + `spawn_backfill_actor` + `spawn_landmark_wots_actor`.
        let val0_state = Arc::new(Mutex::new(ConsensusState::new(
            template.clone(),
            schemes[0].clone(),
        )));
        val0_state.lock().unwrap().set_finalized_log_cap(2);
        let val0_store =
            StorageEngine::open_simulation(context.child("val0_store"), "val0")
                .await
                .unwrap();
        let (val0_arch_tx, val0_arch_rx) = futures::channel::mpsc::unbounded();
        spawn_qmdb_committer(
            context.child("val0_committer"),
            val0_store,
            Arc::clone(&val0_state),
            val0_arch_rx,
        );
        let val0_auto = SimplexAutomaton::new(
            Arc::clone(&val0_state),
            val0_bf_tx,
            Some(val0_arch_tx.clone()),
        );
        spawn_backfill_actor(context.child("val0_bf"), val0_auto.clone(), val0_bf_rx);

        let sorted_pks: Vec<MlDsa65PublicKey> =
            schemes[0].participants().iter().cloned().collect();
        let remote_vids: Vec<usize> = (0..4usize)
            .filter(|&vid| vid != 2 && sorted_pks[vid] != pks[0])
            .take(2)
            .collect();
        assert_eq!(remote_vids.len(), 2);
        let (w0_tx, w0_rx) = oracle
            .control(pks[0].clone())
            .register(CH_LANDMARK_WOTS, quota)
            .await
            .unwrap();
        let (mut w_remote0_tx, _w_remote0_rx) = oracle
            .control(sorted_pks[remote_vids[0]].clone())
            .register(CH_LANDMARK_WOTS, quota)
            .await
            .unwrap();
        let (mut w_remote1_tx, _w_remote1_rx) = oracle
            .control(sorted_pks[remote_vids[1]].clone())
            .register(CH_LANDMARK_WOTS, quota)
            .await
            .unwrap();
        // Run the backup prover (WOTS index 2 for landmark 1) on the source (`pks[0]`).
        spawn_landmark_wots_actor(
            context.child("val0_wots"),
            wots_cfgs[2].clone(),
            Arc::clone(&val0_state),
            val0_arch_tx.clone(),
            w0_tx,
            w0_rx,
        );

        // Prepare a funded user Passkey transaction (`BurnRtaForGas` + `AnchorTimestampDigest`) so cold blocks carry real 3.3 KB PQ witnesses!
        let sender_sk = schemes[0].signing_key().unwrap().clone();
        let (_, fips_sk) = <fips204::ml_dsa_65::KG as fips204::traits::KeyGen>::keygen_from_seed(
            sender_sk.seed_bytes(),
        );
        let sender_acct = *template.validator_accounts.get(&pks[0]).unwrap();
        let tsa_digest_5 = [0x55; 32];
        let burn_tx = rta_core::chain_kernel::sign_passkey_tx_for_chain(
            &template.chain_id,
            sender_acct,
            "val-0",
            1,
            rta_core::chain_kernel::SystemPrimitivePayload::BurnRtaForGas {
                recipient: sender_acct,
                gas_amount: 10,
                max_burn_urta: 50 * rta_core::chain_kernel::MICRO_RTA,
            },
            Some(&fips_sk),
            None,
        );
        let tsa_tx = rta_core::chain_kernel::sign_passkey_tx_for_chain(
            &template.chain_id,
            sender_acct,
            "val-0",
            2,
            rta_core::chain_kernel::SystemPrimitivePayload::AnchorTimestampDigest {
                digest: ByteArray::new(tsa_digest_5),
            },
            Some(&fips_sk),
            None,
        );

        // Finalize 35 blocks on Validator 0 (crossing Landmark #1 at height 30!).
        let mut parent = (View::new(0), template.genesis_digest());
        let mut blk35 = None;
        for h in 1..=35u64 {
            if h == 4 {
                val0_state.lock().unwrap().submit_tx(burn_tx.clone());
            } else if h == 5 {
                val0_state.lock().unwrap().submit_tx(tsa_tx.clone());
            }
            let ctx = SimplexContext {
                round: Round::new(Epoch::new(0), View::new(h)),
                leader: pks[0].clone(),
                parent,
            };
            let pending = val0_state.lock().unwrap().prepare_proposal(&ctx).unwrap();
            let (tok, commitments) = val0_auto
                .speculative_prepare_on_store(
                    digest_bytes(&parent.1),
                    h,
                    pending.prepared.state_delta().clone(),
                )
                .await
                .unwrap()
                .unwrap();
            let (d, blk, hdr) = val0_state
                .lock()
                .unwrap()
                .finish_proposal(&ctx, pending, Some(commitments))
                .unwrap();
            val0_auto.speculative_register_on_store(tok, digest_bytes(&d), hdr, h, None);
            let cert = finalization_certificate(&schemes, &blk, d);
            let committed = val0_state
                .lock()
                .unwrap()
                .try_commit_finalization(0, h, d, cert)
                .unwrap();
            val0_auto.push_commits(committed);
            // Wait for committer to commit height `h` so next block's speculative prepare sees committed parent.
            loop {
                if val0_state
                    .lock()
                    .unwrap()
                    .last_storage_commit
                    .as_ref()
                    .is_some_and(|s| s.height >= h)
                {
                    break;
                }
                context.sleep(Duration::from_millis(2)).await;
            }
            if h == 35 {
                blk35 = Some(blk);
            }
            parent = (View::new(h), d);
        }

        // Verify Landmark #1 (`tree_size = 30`) was automatically created and persisted!
        let landmarks = query_archive(Some(&val0_arch_tx), ArchiveRequest::GetLandmarks)
            .await
            .unwrap();
        assert_eq!(landmarks.len(), 1);
        assert_eq!(landmarks[0].landmark_id, 1);
        assert_eq!(landmarks[0].tree_size, 30);

        // Physically prune per-block `MlDsa65Certificate`s and `DetachedWitnessBundle`s below height 31!
        let pruned_cutoff = query_archive(Some(&val0_arch_tx), |tx| {
            ArchiveRequest::PruneHotAuthUpTo(35, tx)
        })
        .await
        .unwrap()
        .unwrap();
        assert_eq!(
            pruned_cutoff, 31,
            "PruneHotAuthUpTo(35) must clamp safely to max_landmark_covered_height + 1 (31)"
        );
        let info5 = query_archive(Some(&val0_arch_tx), |tx| ArchiveRequest::Info(5, tx))
            .await
            .unwrap();
        assert!(
            info5.encoded_certificate.is_empty(),
            "pruned block #5 must have 0-byte certificate"
        );
        assert!(
            info5.simplex_block.detached_witnesses.is_none(),
            "pruned block #5 must be witness-free"
        );

        // Also test upgrading Landmark #1 to a 58-query Proven Johnson-Bound `FinalityAggregateAir` STARK over `CH_LANDMARK_WOTS`!
        let pinned_wots_merkle_root = wots_cfgs[0].wots_validator_merkle_root;
        let lm1 = &landmarks[0];
        let ckpt_digest = rta_zk::compute_landmark_checkpoint_digest(
            &lm1.header.chain_id,
            lm1.epoch,
            lm1.landmark_id,
            lm1.epoch_landmark_idx,
            lm1.tree_size,
            &lm1.header.simplex_digest(),
            &lm1.post_header_log_root,
            &lm1.header.state_root,
            &lm1.header.ct_mmb_root,
            &lm1.header.latest_strong_beacon,
            &pinned_wots_merkle_root,
        );
        let (salt, _) = rta_zk::find_target_sum_salt(&ckpt_digest, &pinned_wots_merkle_root);
        let shares: Vec<rta_zk::LandmarkWotsShare> = remote_vids
            .iter()
            .copied()
            .map(|vid| {
                wots_cfgs[vid]
                    .local_tree
                    .sign_landmark_share(
                        &wots_seeds[vid],
                        1,
                        lm1.epoch_landmark_idx,
                        lm1.tree_size,
                        &ckpt_digest,
                        &pinned_wots_merkle_root,
                        salt,
                    )
                    .unwrap()
            })
            .collect();
        let stmt = rta_zk::FinalityCheckpointStatement {
            checkpoint_slot: rta_zk::landmark_checkpoint_slot(0, 0),
            quorum_threshold: 3,
            tree_depth: 2,
            checkpoint_digest: ByteArray::new(ckpt_digest),
            validator_set_root: ByteArray::new(pinned_wots_merkle_root),
            slot_tree_depth: rta_zk::WOTS_SLOT_TREE_DEPTH,
            epoch_landmark_idx: 0,
            validator_count: 4,
        };
        // An unsuccessful upgrade must leave the fallback timer active.
        let early = cbor2::to_canonical_vec(&LandmarkWotsWireMessage::StarkReady {
            landmark_id: 1,
            statement: stmt,
            stark_proof: ByteBuf::new(),
        }).unwrap();
        let _ = w_remote0_tx.send(Recipients::One(pks[0].clone()), IoBuf::from(early), true);
        // Spoofed share from `remote_vids[0]` claiming `validator_id = remote_vids[1]` must be rejected!
        let mut spoofed_share = shares[1].clone();
        spoofed_share.chain_elements[0] = ByteArray::new([0xFF; 32]);
        let spoofed_wire =
            cbor2::to_canonical_vec(&LandmarkWotsWireMessage::Share { share: spoofed_share })
                .unwrap();
        let _ = w_remote0_tx.send(
            Recipients::One(pks[0].clone()),
            IoBuf::from(spoofed_wire),
            true,
        );
        for (share, tx) in shares
            .into_iter()
            .zip([&mut w_remote0_tx, &mut w_remote1_tx])
        {
            let wire = cbor2::to_canonical_vec(&LandmarkWotsWireMessage::Share { share }).unwrap();
            let _ = tx.send(Recipients::One(pks[0].clone()), IoBuf::from(wire), true);
        }
        context.sleep(Duration::from_secs(5)).await;
        for _ in 0..50 {
            let lms = query_archive(Some(&val0_arch_tx), ArchiveRequest::GetLandmarks)
                .await
                .unwrap();
            if matches!(lms[0].auth, L1LandmarkAuthProof::Stark { .. }) {
                break;
            }
            context.sleep(Duration::from_millis(5)).await;
        }
        let upgraded_lms = query_archive(Some(&val0_arch_tx), ArchiveRequest::GetLandmarks)
            .await
            .unwrap();
        assert!(
            matches!(upgraded_lms[0].auth, L1LandmarkAuthProof::Stark { .. }),
            "Landmark #1 must upgrade cleanly to 58-query FinalityAggregateAir STARK"
        );
        let lm = &upgraded_lms[0];
        let roster = val0_state.lock().unwrap().validator_pks_sorted();
        assert!(rta_core::light_client::verify_l1_landmark_record(
            lm, Some(&roster), None,
        ).is_err());
        // Light client with ONLY the 32-byte `pinned_wots_root` (`validator_pks == None`) verifies!
        rta_core::light_client::verify_l1_landmark_record(lm, None, Some(&pinned_wots_root))
            .unwrap();
        // Duplicate `UpgradeLandmarkStark` is write-once (`Ok(false)`) and must not re-append.
        if let L1LandmarkAuthProof::Stark {
            ref statement,
            ref stark_proof,
        } = lm.auth
        {
            let dup = query_archive(Some(&val0_arch_tx), |reply| {
                ArchiveRequest::UpgradeLandmarkStark {
                    landmark_id: 1,
                    statement: statement.clone(),
                    stark_proof: stark_proof.clone().into_vec(),
                    reply,
                }
            })
            .await
            .unwrap();
            assert_eq!(
                dup,
                Ok(false),
                "duplicate STARK upgrade must short-circuit without re-appending to landmark_journal"
            );
        }
        // Lying about `validator_count` (`3` instead of `4`) to downgrade quorum fails the 32B anchor pin!
        let mut downgraded_count = lm.clone();
        if let L1LandmarkAuthProof::Stark { statement, .. } = &mut downgraded_count.auth {
            statement.validator_count = 3;
        }
        assert_eq!(
            rta_core::light_client::verify_l1_landmark_record(
                &downgraded_count,
                None,
                Some(&pinned_wots_root),
            )
            .unwrap_err(),
            "L1_LANDMARK_UNTRUSTED_WOTS_VALIDATOR_SET_ROOT"
        );
        let mut wrong_quorum = lm.clone();
        if let L1LandmarkAuthProof::Stark { statement, .. } = &mut wrong_quorum.auth {
            statement.quorum_threshold = 1;
        }
        assert_eq!(
            rta_core::light_client::verify_l1_landmark_record(
                &wrong_quorum, Some(&roster), Some(&pinned_wots_root),
            ).unwrap_err(),
            "L1_LANDMARK_INVALID_QUORUM"
        );

        // Non-power-of-two validator set (`n = 5`, `quorum = 4`, `tree_depth = 3`, `capacity = 8`)
        // MUST verify cleanly when a light client pins ONLY the 32-byte `wots_validator_set_root` (`validator_pks = None`)!
        {
            let mut roots5 = Vec::with_capacity(5);
            let mut seeds5 = Vec::with_capacity(5);
            let mut trees5 = Vec::with_capacity(5);
            for vid in 0..5u32 {
                let seed = [0x90 + vid as u8; 32];
                let tree = rta_zk::ValidatorWotsEpochTree::build_from_seed(
                    &seed,
                    vid,
                    0,
                    rta_zk::WOTS_SLOT_TREE_DEPTH,
                )
                .unwrap();
                roots5.push(tree.wots_epoch_root);
                seeds5.push(seed);
                trees5.push(tree);
            }
            let cfg5 =
                LandmarkWotsNodeConfig::build_for_epoch(0, 0, seeds5[0], roots5.clone(), 4)
                    .unwrap();
            assert_eq!(cfg5.val_tree_depth, 3);
            let ckpt5 = rta_zk::compute_landmark_checkpoint_digest(
                &lm.header.chain_id,
                lm.epoch,
                lm.landmark_id,
                lm.epoch_landmark_idx,
                lm.tree_size,
                &lm.header.simplex_digest(),
                &lm.post_header_log_root,
                &lm.header.state_root,
                &lm.header.ct_mmb_root,
                &lm.header.latest_strong_beacon,
                &cfg5.wots_validator_merkle_root,
            );
            let (salt5, _) =
                rta_zk::find_target_sum_salt(&ckpt5, &cfg5.wots_validator_merkle_root);
            let shares5: Vec<_> = [0usize, 1, 3, 4]
                .into_iter()
                .map(|vid| {
                    trees5[vid]
                        .sign_landmark_share(
                            &seeds5[vid],
                            lm.landmark_id,
                            lm.epoch_landmark_idx,
                            lm.tree_size,
                            &ckpt5,
                            &cfg5.wots_validator_merkle_root,
                            salt5,
                        )
                        .unwrap()
                })
                .collect();
            let stmt5 = rta_zk::FinalityCheckpointStatement {
                checkpoint_slot: rta_zk::landmark_checkpoint_slot(0, 0),
                quorum_threshold: 4,
                tree_depth: 3,
                checkpoint_digest: ByteArray::new(ckpt5),
                validator_set_root: ByteArray::new(cfg5.wots_validator_merkle_root),
                slot_tree_depth: rta_zk::WOTS_SLOT_TREE_DEPTH,
                epoch_landmark_idx: 0,
                validator_count: 5,
            };
            let proof5 =
                rta_zk::prove_landmark_finality_aggregate(&stmt5, &roots5, &shares5, salt5)
                    .unwrap();
            let mut lm5 = lm.clone();
            lm5.auth = L1LandmarkAuthProof::Stark {
                statement: stmt5,
                stark_proof: ByteBuf::from(proof5),
            };
            let anchor5 = rta_core::light_client::verify_l1_landmark_record(
                &lm5,
                None,
                Some(&cfg5.wots_validator_set_root),
            )
            .expect("5-validator STARK landmark must verify with only 32B pinned WOTS anchor");
            assert_eq!(anchor5.tree_size, lm.tree_size);
        }
        let (_, path, _) = query_archive(Some(&val0_arch_tx), |reply| {
            ArchiveRequest::ResolveLandmarkAuth {
                target_height: lm.tree_size, known_landmark_id: None, reply,
            }
        }).await.unwrap();
        lm.verify_header_inclusion(&lm.header, &path).unwrap();

        // Now boot a fresh Validator 3 at height 0 (with `pinned_wots_root`) and trigger catch-up from Validator 0!
        let val3_state = Arc::new(Mutex::new(ConsensusState::new(
            template.clone(),
            schemes[3].clone(),
        )));
        val3_state
            .lock()
            .unwrap()
            .set_wots_validator_set_root(pinned_wots_root);
        let val3_store =
            StorageEngine::open_simulation(context.child("val3_store"), "val3")
                .await
                .unwrap();
        let (val3_arch_tx, val3_arch_rx) = futures::channel::mpsc::unbounded();
        spawn_qmdb_committer(
            context.child("val3_committer"),
            val3_store,
            Arc::clone(&val3_state),
            val3_arch_rx,
        );
        let val3_auto = SimplexAutomaton::new(
            Arc::clone(&val3_state),
            val3_bf_tx,
            Some(val3_arch_tx.clone()),
        );
        spawn_backfill_actor(context.child("val3_bf"), val3_auto.clone(), val3_bf_rx);

        // Announce block #35 (> MAX_BACKWARD_WALK_BLOCKS = 32 ahead of 0) so Validator 3 triggers `RequestFinalized`!
        val0_auto.send_backfill(
            Recipients::One(pks[3].clone()),
            &BackfillMessage::AnnounceBlock {
                block: blk35.unwrap(),
            },
        );

        for _ in 0..120 {
            if val3_state.lock().unwrap().canonical_snapshot().height == 35 {
                break;
            }
            context.sleep(Duration::from_millis(10)).await;
        }
        let snap0 = val0_state.lock().unwrap().canonical_snapshot();
        let snap3 = val3_state.lock().unwrap().canonical_snapshot();
        assert_eq!(snap3.height, 35, "Validator 3 must catch up across pruned cold blocks 1..=30 and hot blocks 31..=35 without deadlock");
        assert_eq!(
            snap3.last_block_header_hash, snap0.last_block_header_hash,
            "witness-free LandmarkAnchored catch-up must reproduce identical state & header hashes"
        );
        for _ in 0..40 {
            if val3_state
                .lock()
                .unwrap()
                .last_storage_commit
                .as_ref()
                .is_some_and(|s| s.height == 35)
            {
                break;
            }
            context.sleep(Duration::from_millis(5)).await;
        }
        let val3_lms = query_archive(Some(&val3_arch_tx), ArchiveRequest::GetLandmarks)
            .await
            .unwrap();
        assert_eq!(
            val3_lms.len(),
            1,
            "catching-up Validator 3 must also persist verified L1LandmarkRecord #1"
        );
        // A node that caught up from cold history must be able to bootstrap the next node.
        assert!(val3_state.lock().unwrap().finalized_range(1).is_none());
        let relayed = query_archive(Some(&val3_arch_tx), |tx| ArchiveRequest::Range(1, tx))
            .await
            .unwrap();
        assert!(matches!(relayed.auth, Some(BatchFinalityAuth::LandmarkAnchored { .. })));
        assert_eq!(relayed.blocks.last().unwrap().height, 30);
        assert!(!val3_state.lock().unwrap().finalized_range(31).unwrap().certificate.is_empty());
    });
}
