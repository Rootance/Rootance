//! Restarting validators from nothing but their disks.

use super::*;

#[test]
fn hot_backfill_waits_for_storage_before_approving_a_pending_vote() {
    let (template, schemes) = four_validator_setup(0xB9);
    for durable in [false, true] {
        let mut state = ConsensusState::new(template.clone(), schemes[0].clone());
        let ctx = SimplexContext {
            round: Round::new(Epoch::new(0), View::new(1)),
            leader: schemes[0].signing_key().unwrap().public_key(),
            parent: (View::new(0), state.genesis_digest),
        };
        let (digest, block) = state.build_proposal(&ctx).unwrap();
        let cert = finalization_certificate(&schemes, &block, digest);
        state.set_require_external_commitments(durable);
        let (tx, rx) = oneshot::channel();
        state.pending_verifies.insert(digest, vec![(ctx, tx)]);
        let actions = state
            .apply_finalized_batch(vec![block], &cert.encode())
            .unwrap();
        assert_eq!(actions.committed.len(), 1);
        assert_eq!(state.unsynced_approvals.len(), usize::from(durable));
        if !durable {
            assert!(futures::executor::block_on(rx).unwrap());
        }
    }
}

/// Every validator crashes at the same moment, again and again, so no peer still holds the voted
/// blocks in memory. Consensus continues from its last certified block, whether or not that block
/// was finalized, so each validator must find it on its own disk.
#[test]
fn network_resumes_after_every_validator_crashed() {
    let mut runner = deterministic::Runner::seeded(0x51AB_9905);
    let mut height = 0;
    for crash in 0..8u64 {
        let target = height + 3;
        let (reached, checkpoint) = runner.start_and_recover(|context| async move {
            let (template, schemes) = four_validator_setup(0xB0);
            let oracle = sim_network(&context, &schemes).await;
            let mut nodes = Vec::new();
            for (i, scheme) in schemes.iter().enumerate() {
                nodes.push(
                    spawn_sim_validator(&context, &oracle, i, scheme.clone(), &template).await,
                );
            }
            let heights = || -> Vec<usize> {
                let count = |(state, _): &(Arc<Mutex<ConsensusState>>, _)| {
                    state.lock().unwrap().finalized_count()
                };
                nodes.iter().map(count).collect()
            };
            for _ in 0..600 {
                if heights().iter().all(|h| *h >= target) {
                    break;
                }
                context.sleep(Duration::from_millis(100)).await;
            }
            // Crash at a different point of the voting round each time.
            context.sleep(Duration::from_millis(crash * 10)).await;
            heights()
        });
        assert!(
            reached.iter().all(|h| *h >= target),
            "stopped before block {target} after {crash} restarts: {reached:?}"
        );
        height = reached.into_iter().max().unwrap();
        runner = checkpoint.into();
    }
}

#[test]
fn verified_blocks_stay_on_disk_until_their_height_is_final() {
    let runner = deterministic::Runner::seeded(0x51AB_9906);
    runner.start(|context| async move {
        let (template, schemes) = four_validator_setup(0xB8);
        let open = |run: &'static str| {
            let scheme = schemes[0].clone();
            open_node(context.child(run), "val-pending", &template, scheme)
        };
        let (mut state, mut store) = open("run1").await;
        assert!(store.take_pending_blocks().is_empty());

        // Two proposals for block 1, and a child of the first one.
        let genesis = (View::new(0), state.tip_digest);
        let mut digests = Vec::new();
        for (view, extends_first) in [(1, false), (2, false), (3, true)] {
            let parent = if extends_first {
                (View::new(1), digests[0])
            } else {
                genesis
            };
            let ctx = SimplexContext {
                round: Round::new(Epoch::new(0), View::new(view)),
                leader: schemes[0].signing_key().unwrap().public_key(),
                parent,
            };
            let (digest, block) = state.build_proposal(&ctx).unwrap();
            let encoded = cbor2::to_canonical_vec(&block).unwrap();
            for _ in 0..2 {
                store
                    .append_pending_block(block.height, digest_bytes(&digest), encoded.clone())
                    .await
                    .unwrap();
            }
            digests.push(digest);
        }
        store.sync_pending_blocks().await.unwrap();
        drop((state, store));

        let (mut state, mut store) = open("run2").await;
        let blocks = store.take_pending_blocks();
        assert_eq!(
            blocks.iter().map(SimplexBlock::digest).collect::<Vec<_>>(),
            digests
        );
        extend(&mut state, &mut store, &schemes, 0, 1).await;
        drop((state, store));

        // Block 1 is final now, so only the proposal for block 2 is left.
        let (mut state, mut store) = open("run3").await;
        let blocks = store.take_pending_blocks();
        assert_eq!(blocks.len(), 1);
        assert_eq!(blocks[0].digest(), digests[2]);
        let files = || context.scan("val-pending-pending-blocks");
        assert_eq!(files().await.unwrap().len(), 1);
        extend(&mut state, &mut store, &schemes, 0, 15).await;
        assert!(files().await.unwrap().is_empty());
    });
}

#[test]
fn certify_waits_for_authentic_block_chain_and_durable_storage_before_finalize_vote() {
    let runner = deterministic::Runner::seeded(0x51AB_9912);
    runner.start(|context| async move {
        let (template, schemes) = four_validator_setup(0xBC);
        let pks: Vec<MlDsa65PublicKey> = schemes
            .iter()
            .map(|s| s.signing_key().unwrap().public_key())
            .collect();
        let oracle = sim_network(&context, &schemes).await;
        let quota = Quota::per_second(NZU32!(500));
        let peer0_ctrl = oracle.control(pks[0].clone());
        let (mut peer0_tx, _peer0_rx) = peer0_ctrl.register(CH_BACKFILL, quota).await.unwrap();
        let val1_ctrl = oracle.control(pks[1].clone());
        let (val1_tx, val1_rx) = val1_ctrl.register(CH_BACKFILL, quota).await.unwrap();

        // Build a 3-block chain B1 -> B2 -> B3 on producer node 0.
        let (mut prod_state, mut prod_store) =
            open_node(context.child("prod"), "certify-prod", &template, schemes[0].clone()).await;
        let mut parent = (View::new(0), prod_state.tip_digest);
        let mut blocks = Vec::new();
        let mut digests = Vec::new();
        for view in 1..=3u64 {
            let ctx = SimplexContext {
                round: Round::new(Epoch::new(0), View::new(view)),
                leader: pks[0].clone(),
                parent,
            };
            let pending = prod_state.prepare_proposal(&ctx).unwrap();
            let (tok, comm) = prod_store
                .prepare_speculative_block(
                    digest_bytes(&parent.1),
                    pending.prepared.height(),
                    pending.prepared.state_delta(),
                )
                .await
                .unwrap();
            let (d, blk, hdr) = prod_state.finish_proposal(&ctx, pending, Some(comm)).unwrap();
            prod_store
                .register_speculative_block(tok, digest_bytes(&d), hdr)
                .unwrap();
            blocks.push(blk);
            digests.push(d);
            parent = (View::new(view), d);
        }

        // Start validator 1's storage committer and backfill actor (without Simplex engine) to
        // exercise `CertifiableAutomaton::certify` directly against out-of-order and malformed blocks.
        let (val1_st, val1_store) =
            open_node(context.child("v1_run1"), "certify-val1", &template, schemes[1].clone())
                .await;
        let val1_state = Arc::new(Mutex::new(val1_st));
        let (arch_tx, arch_rx) = futures::channel::mpsc::unbounded();
        let committer_handle = spawn_qmdb_committer(
            context.child("v1_committer"),
            val1_store,
            Arc::clone(&val1_state),
            arch_rx,
        );
        let mut val1_auto =
            SimplexAutomaton::new(Arc::clone(&val1_state), val1_tx, Some(arch_tx));
        let bf_handle =
            spawn_backfill_actor(context.child("v1_backfill"), val1_auto.clone(), val1_rx);

        // Request certification for View 3 (`digests[2]`) BEFORE any block body has arrived!
        let mut cert_rx = val1_auto
            .certify(Round::new(Epoch::new(0), View::new(3)), digests[2])
            .await;
        context.sleep(Duration::from_millis(25)).await;
        assert!(
            cert_rx.try_recv().is_err(),
            "certify must stay pending until the block and its ancestors are verified and synced"
        );

        // Inject a malformed peer `AnnounceBlock` sharing B3's `SimplexHeader` digest (`digests[2]`)
        // but missing `detached_witnesses`: `certify` MUST evict it and stay pending (never `false`).
        let mut corrupted_b3 = blocks[2].clone();
        corrupted_b3.detached_witnesses = None;
        assert_eq!(corrupted_b3.digest(), digests[2]);
        let bad_msg = cbor2::to_canonical_vec(&BackfillMessage::AnnounceBlock {
            block: corrupted_b3,
        })
        .unwrap();
        let _ = peer0_tx.send(Recipients::One(pks[1].clone()), IoBuf::from(bad_msg), true);
        context.sleep(Duration::from_millis(30)).await;
        assert!(
            cert_rx.try_recv().is_err(),
            "malformed peer body for a notarized digest must not poison certify into false"
        );

        // Deliver authentic B3 and intermediate B2 (B2 has no waiter of its own) while B1 is still missing.
        for idx in [2usize, 1usize] {
            let msg = cbor2::to_canonical_vec(&BackfillMessage::AnnounceBlock {
                block: blocks[idx].clone(),
            })
            .unwrap();
            let _ = peer0_tx.send(Recipients::One(pks[1].clone()), IoBuf::from(msg), true);
            context.sleep(Duration::from_millis(25)).await;
        }
        context.sleep(Duration::from_millis(30)).await;
        assert!(
            cert_rx.try_recv().is_err(),
            "certify on B3 must wait until missing grandparent B1 arrives"
        );

        // Deliver B1: B1 -> B2 -> B3 must cascade, persist all three in `PendingBlocks`, and approve `cert_rx`!
        let msg1 = cbor2::to_canonical_vec(&BackfillMessage::AnnounceBlock {
            block: blocks[0].clone(),
        })
        .unwrap();
        let _ = peer0_tx.send(Recipients::One(pks[1].clone()), IoBuf::from(msg1), true);
        assert!(
            cert_rx.await.expect("cert_rx must resolve"),
            "certify must approve once B1..=B3 are verified and synced"
        );

        bf_handle.abort();
        let _ = bf_handle.await;
        drop(val1_auto);
        let _ = committer_handle.await;

        // Reopen validator 1's disk: all 3 uncommitted blocks must be recoverable from `PendingBlocks`!
        let (_, mut reopened_store) =
            open_node(context.child("v1_run2"), "certify-val1", &template, schemes[1].clone())
                .await;
        let recovered = reopened_store.take_pending_blocks();
        assert_eq!(
            recovered.iter().map(SimplexBlock::digest).collect::<Vec<_>>(),
            digests,
            "every certified ancestor chain must survive a restart in PendingBlocks"
        );
    });
}
