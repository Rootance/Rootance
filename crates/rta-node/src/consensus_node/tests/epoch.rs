//! Continuing the chain in a later Simplex epoch from the start block signed in genesis.

use super::*;
use crate::genesis::EpochStart;

fn start(epoch: u64, height: u64, digest: [u8; 32]) -> EpochStart {
    EpochStart {
        epoch,
        height,
        digest: ByteArray::new(digest),
    }
}

#[test]
fn signed_epoch_start_must_fit_the_committed_blocks() {
    let runner = deterministic::Runner::seeded(0x51AB_9903);
    runner.start(|context| async move {
        let (template, schemes) = four_validator_setup(0xA0);
        let genesis = template.epoch_start(0).unwrap();
        let (mut state, mut store) =
            open_node(context.child("run1"), "val-epoch", &template, schemes[0].clone()).await;
        // An empty directory can join any epoch.
        store.check_epoch_start(&genesis).await.unwrap();
        store.check_epoch_start(&start(1, 3, [9; 32])).await.unwrap();

        let old = extend(&mut state, &mut store, &schemes, 0, 3).await;
        store.check_epoch_start(&genesis).await.unwrap();
        store.check_epoch_start(&start(1, 3, old[2])).await.unwrap();
        // Not there yet: the missing blocks come from peers.
        store.check_epoch_start(&start(1, 5, [9; 32])).await.unwrap();
        // Another block at the start height.
        assert!(store.check_epoch_start(&start(1, 3, [9; 32])).await.is_err());
        // Block 3 was finalized in epoch 0, after the signed start.
        assert!(store.check_epoch_start(&start(1, 2, old[1])).await.is_err());

        let new = extend(&mut state, &mut store, &schemes, 1, 2).await;
        drop((state, store));
        let (_, store) =
            open_node(context.child("run2"), "val-epoch", &template, schemes[0].clone()).await;
        assert_eq!(store.committed_height(), 5);
        store.check_epoch_start(&start(1, 3, old[2])).await.unwrap();
        store.check_epoch_start(&start(2, 5, new[1])).await.unwrap();
        assert!(store.check_epoch_start(&start(1, 3, old[1])).await.is_err());
        // The directory already left epoch 0, and epoch 1 did not end at block 3.
        assert!(store.check_epoch_start(&genesis).await.is_err());
        assert!(store.check_epoch_start(&start(2, 3, old[2])).await.is_err());
        // Block 5 belongs to epoch 1, so that epoch cannot start there or later.
        assert!(store.check_epoch_start(&start(1, 5, new[1])).await.is_err());
        assert!(store.check_epoch_start(&start(1, 6, [9; 32])).await.is_err());
    });
}

/// Epoch 0 stopped with block 3 committed on two validators only. No single group is a quorum, so
/// epoch 1 makes progress only if the other two accept the signed start and fetch block 3.
#[test]
fn validators_behind_the_signed_start_join_the_next_epoch() {
    let runner = deterministic::Runner::seeded(0x51AB_9904);
    runner.start(|context| async move {
        let (template, schemes) = four_validator_setup(0xA8);
        let mut epoch_start = None;
        for (i, height) in [3u64, 3, 2, 2].into_iter().enumerate() {
            let (mut state, mut store) = open_node(
                context.child("epoch0").with_attribute("index", i),
                &format!("val-{i}"),
                &template,
                schemes[0].clone(),
            )
            .await;
            let digests = extend(&mut state, &mut store, &schemes, 0, height).await;
            if height == 3 {
                let expected = *epoch_start.get_or_insert(start(1, 3, digests[2]));
                assert_eq!(*expected.digest, digests[2]);
            }
        }
        let epoch_start = epoch_start.unwrap();

        let oracle = sim_network(&context, &schemes).await;

        let mut nodes = Vec::new();
        for (i, scheme) in schemes.iter().enumerate() {
            let scheme = scheme.clone();
            nodes.push(
                spawn_sim_validator_at(&context, &oracle, i, scheme, &template, &epoch_start).await,
            );
        }
        let mut done = false;
        for _ in 0..600 {
            done = nodes
                .iter()
                .all(|(state, _)| state.lock().unwrap().finalized_count() >= 6);
            if done {
                break;
            }
            context.sleep(Duration::from_millis(100)).await;
        }
        assert!(done, "epoch 1 did not finalize on every validator");
        context.sleep(Duration::from_millis(50)).await;

        let mut first_blocks = BTreeSet::new();
        for (_, archive) in &nodes {
            let info = |h| query_archive(Some(archive), move |tx| ArchiveRequest::Info(h, tx));
            let boundary = info(3).await.expect("start block");
            assert_eq!(digest_bytes(&boundary.digest), *epoch_start.digest);
            let first = info(4).await.expect("first block of epoch 1");
            assert_eq!(first.simplex_block.epoch, 1);
            assert_eq!(first.simplex_block.parent_digest, epoch_start.digest);
            first_blocks.insert(digest_bytes(&first.digest));
        }
        assert_eq!(first_blocks.len(), 1);
    });
}
