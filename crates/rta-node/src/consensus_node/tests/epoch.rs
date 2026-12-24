//! Continuing the chain in a later Simplex epoch from the start block signed in genesis.

use super::*;
use crate::genesis::EpochStart;

type SimStore = StorageEngine<deterministic::Context>;

/// Opens the store `name` and restores its committed blocks.
async fn open_node(
    context: deterministic::Context,
    name: &str,
    template: &GenesisTemplate,
    scheme: MlDsa65SimplexScheme,
) -> (ConsensusState, SimStore) {
    let mut store = StorageEngine::open_simulation(context, name).await.unwrap();
    let mut state = ConsensusState::new(template.clone(), scheme);
    restore_sim_node(&mut state, &mut store, template).await;
    (state, store)
}

/// Finalizes and commits `count` blocks of `epoch` on top of the tip. The same calls produce the
/// same blocks on every node. Returns the digest of each block.
async fn extend(
    state: &mut ConsensusState,
    store: &mut SimStore,
    schemes: &[MlDsa65SimplexScheme],
    epoch: u64,
    count: u64,
) -> Vec<[u8; 32]> {
    let mut digests = Vec::new();
    let mut parent = (View::new(0), state.tip_digest);
    for view in 1..=count {
        let ctx = SimplexContext {
            round: Round::new(Epoch::new(epoch), View::new(view)),
            leader: schemes[0].signing_key().unwrap().public_key(),
            parent,
        };
        let pending = state.prepare_proposal(&ctx).unwrap();
        let (token, commitments) = store
            .prepare_speculative_block(
                digest_bytes(&parent.1),
                pending.prepared.height(),
                pending.prepared.state_delta(),
            )
            .await
            .unwrap();
        let (digest, block, header) = state
            .finish_proposal(&ctx, pending, Some(commitments))
            .unwrap();
        store
            .register_speculative_block(token, digest_bytes(&digest), header)
            .unwrap();
        let cert = finalization_certificate(schemes, &block, digest);
        let mut committed = state
            .try_commit_finalization(epoch, view, digest, cert)
            .unwrap();
        let (mut entry, delta) = committed.pop().unwrap();
        store.commit_entry(&mut entry, &delta).await.unwrap();
        digests.push(digest_bytes(&digest));
        parent = (View::new(view), digest);
    }
    digests
}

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
            latency: Duration::from_millis(15),
            jitter: Duration::from_millis(5),
            success_rate: probability!(1.0),
        };
        for a in &pks {
            for b in &pks {
                if a != b {
                    oracle.add_link(a.clone(), b.clone(), link.clone()).await.unwrap();
                }
            }
        }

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
