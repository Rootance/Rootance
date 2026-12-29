//! Continuing the chain in a later Simplex epoch from the start block signed in genesis.

use super::*;
use crate::genesis::{CheckEpochStart as _, EpochStart};

fn start(epoch: u64, height: u64, digest: [u8; 32]) -> EpochStart {
    EpochStart {
        epoch,
        height,
        digest: ByteArray::new(digest),
    }
}

#[test]
fn cross_epoch_landmark_uses_the_certifying_roster() {
    let (template, schemes) = four_validator_setup(0xA9);
    let mut state = ConsensusState::new(template, schemes[0].clone());
    let propose = |state: &mut ConsensusState, epoch, parent| {
        let ctx = SimplexContext {
            round: Round::new(Epoch::new(epoch), View::new(1)),
            leader: schemes[0].signing_key().unwrap().public_key(),
            parent: (View::new(0), parent),
        };
        state.build_proposal(&ctx).unwrap()
    };
    let genesis = state.genesis_digest;
    let (digest, boundary) = propose(&mut state, 0, genesis);
    let (cut, descendant) = propose(&mut state, 1, digest);
    let signed = start(1, 1, digest_bytes(&digest));
    signed.check_block(&boundary).unwrap();
    signed.check_block(&descendant).unwrap();
    let different = start(1, 1, [7; 32]);
    assert!(different.check_block(&boundary).is_err());
    assert!(different.check_block(&descendant).is_err());
    let cert = finalization_certificate(&schemes, &descendant, cut);
    let lm = L1LandmarkRecord {
        landmark_id: 1,
        epoch: 0,
        epoch_landmark_idx: 0,
        tree_size: 1,
        post_header_log_root: descendant.effective_simplex_header().parent_header_log_root,
        prev_frontier_peaks: vec![],
        header: boundary.effective_simplex_header(),
        auth: L1LandmarkAuthProof::QuorumCert {
            certified_epoch: 1,
            certified_view: descendant.view,
            certified_parent_view: descendant.parent_view,
            certified_digest: digest_bytes(&cut).into(),
            ancestry_proof: Some(SimplexAncestryProof {
                certified_header: descendant.effective_simplex_header(),
                inclusion_proof: ByteBuf::new(),
            }),
            signatures: extract_cert_signatures(&cert).unwrap(),
        },
    };
    let current = state.validator_pks_sorted();
    let old = vec![*MlDsa65PrivateKey::from_seed_bytes([0xAB; 32])
        .public_key()
        .as_array()];
    state.register_historical_epoch_verifiers(0, old.clone(), None);
    state.register_historical_epoch_verifiers(1, current.clone(), None);
    state
        .verify_landmark_batch_auth(&lm, &boundary, &[])
        .unwrap();
    state.register_historical_epoch_verifiers(0, current, None);
    state.register_historical_epoch_verifiers(1, old, None);
    assert!(state
        .verify_landmark_batch_auth(&lm, &boundary, &[])
        .is_err());
}

#[test]
fn historical_beacon_uses_the_new_epoch_certificate_and_its_ancestry() {
    use rta_core::light_client::{
        compute_simplex_validator_set_digest, verify_randomness_beacon_proof_json_pinned,
    };

    let (template, schemes) = four_validator_setup(0xAA);
    let mut state = ConsensusState::new(template, schemes[0].clone());
    let leader = schemes[0].signing_key().unwrap().public_key();
    for epoch in [0, 1] {
        let ctx = SimplexContext {
            round: Round::new(Epoch::new(epoch), View::new(1)),
            leader: leader.clone(),
            parent: (View::new(0), state.tip_digest),
        };
        let (digest, block) = state.build_proposal(&ctx).unwrap();
        let cert = finalization_certificate(&schemes, &block, digest);
        state
            .try_commit_finalization(epoch, 1, digest, cert)
            .unwrap();
    }
    let pin = compute_simplex_validator_set_digest(&state.validator_pks_sorted());
    let rpc = crate::validator_rpc::spawn_validator_rpc_server(
        "127.0.0.1:0".parse().unwrap(),
        Arc::new(Mutex::new(state)),
        leader,
        None,
    )
    .unwrap();
    let (status, _, _, body) = crate::gateway_edge::forward_http_once(
        &rpc.local_addr.to_string(),
        "GET",
        "/rpc/randomness/1",
        "application/json",
        &[],
        Duration::from_secs(3),
    )
    .unwrap();
    assert_eq!(status, 200);
    let json = serde_json::from_slice(&body).unwrap();
    let proof = verify_randomness_beacon_proof_json_pinned(&json, &pin, None).unwrap();
    assert_eq!((proof.height, proof.proof_height), (1, 2));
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
        // All of these digests and the head epoch match. Only the transition height differs.
        assert!(store.check_epoch_start(&start(1, 2, old[1])).await.is_err());
        assert!(store.check_epoch_start(&start(1, 4, new[0])).await.is_err());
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

#[test]
fn later_epoch_startup_keeps_genesis_wots_root_scoped_to_its_signed_epoch() {
    let runner = deterministic::Runner::seeded(0x51AB_9913);
    runner.start(|context| async move {
        let (template, schemes) = four_validator_setup(0xAD);
        let participants: Vec<MlDsa65PublicKey> =
            schemes[0].participants().iter().cloned().collect();
        let seeds: Vec<[u8; 32]> = (0..4u8).map(|i| [0x50 + i; 32]).collect();

        let build_cfgs = |epoch: u64| -> Vec<LandmarkWotsNodeConfig> {
            let roots: Vec<[u8; 32]> = (0..4u32)
                .map(|vid| {
                    rta_zk::ValidatorWotsEpochTree::build_from_seed(
                        &seeds[vid as usize],
                        vid,
                        epoch,
                        rta_zk::WOTS_SLOT_TREE_DEPTH,
                    )
                    .unwrap()
                    .wots_epoch_root
                })
                .collect();
            (0..4u32)
                .map(|vid| {
                    LandmarkWotsNodeConfig::build_for_epoch(
                        vid,
                        epoch,
                        seeds[vid as usize],
                        roots.clone(),
                        3,
                    )
                    .unwrap()
                })
                .collect()
        };
        let cfgs_ep0 = build_cfgs(0);
        let cfgs_ep2 = build_cfgs(2);

        let oracle = sim_network(&context, &schemes).await;
        let quota = Quota::per_second(NZU32!(500));
        let ctrl = oracle.control(participants[0].clone());
        let (wots_tx, wots_rx) = ctrl
            .register(crate::pq_transport::CH_LANDMARK_WOTS, quota)
            .await
            .unwrap();

        // Validator boots in `--epoch 1` while `PublicGenesis` key 10 still carries epoch 0's WOTS roster.
        let mut st = ConsensusState::new(template, schemes[0].clone());
        st.set_validator_epoch(1);
        let state = Arc::new(Mutex::new(st));
        let (arch_tx, _arch_rx) = futures::channel::mpsc::unbounded();
        let _actor = spawn_landmark_wots_actor(
            context.child("wots_ep1_boot"),
            cfgs_ep0[0].clone(),
            Arc::clone(&state),
            arch_tx,
            wots_tx,
            wots_rx,
        );

        {
            let guard = state.lock().unwrap();
            assert_eq!(
                guard.wots_validator_set_root(),
                None,
                "active epoch 1 has no WOTS roster of its own and must retain None"
            );
            assert_eq!(
                guard.landmark_verifiers_for_epoch(0).1,
                Some(cfgs_ep0[0].wots_validator_set_root),
                "historical epoch 0 STARK landmarks must stay pinned to epoch 0's WOTS root"
            );
            assert_eq!(
                guard.landmark_verifiers_for_epoch(1).1,
                None,
                "epoch 1 must not inherit epoch 0's WOTS root"
            );
        }

        // Rotating in an epoch 2 WOTS config must preserve epoch 0's historical WOTS anchor!
        state
            .lock()
            .unwrap()
            .rotate_landmark_wots_config(cfgs_ep2[0].clone(), participants);
        {
            let guard = state.lock().unwrap();
            assert_eq!(
                guard.landmark_verifiers_for_epoch(0).1,
                Some(cfgs_ep0[0].wots_validator_set_root),
                "epoch 0 WOTS anchor must remain intact after later rotation"
            );
            assert_eq!(guard.landmark_verifiers_for_epoch(1).1, None);
            assert_eq!(
                guard.landmark_verifiers_for_epoch(2).1,
                Some(cfgs_ep2[0].wots_validator_set_root),
            );
        }
    });
}
