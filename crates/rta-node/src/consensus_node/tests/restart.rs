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
