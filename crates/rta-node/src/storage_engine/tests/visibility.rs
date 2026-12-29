use super::*;

#[test]
fn window_a_visibility_wall_and_mismatch_rejection_plus_stored_record_v2_codec() {
    let runner = deterministic::Runner::seeded(0x90DB_0004);
    runner.start(|context| async move {
        let mut chain = make_small_chain(88);
        let proposer = AccountId::GATEWAY_PROPOSER;
        let genesis_digest = [0x30u8; 32];
        let mut store =
            StorageEngine::open_simulation(context.child("wa_run1"), "val-wa")
                .await
                .unwrap();
        store
            .seed_genesis_if_empty(&chain, genesis_digest)
            .await
            .unwrap();

        // Commit Block #1 normally.
        let prep1 = chain
            .prepare_simplex_block(proposer, 1, 2_000, 1, [0x01; 32], vec![], vec![])
            .unwrap();
        let (tok1, c1) = store
            .prepare_speculative_block(genesis_digest, 1, prep1.state_delta())
            .await
            .unwrap();
        let (blk1, delta1) = chain
            .finalize_prepared_simplex_block(prep1, Some(c1))
            .unwrap();
        let d1 = [0xD1; 32];
        store
            .register_speculative_block(tok1, d1, blk1.header_hash())
            .unwrap();
        store
            .commit_block(
                FinalizedBlockArchive {
                    ledger_block: &blk1,
                    simplex_digest: d1,
                    simplex_block: b"block-1",
                    certificate: b"cert-1",
                    certified_digest: d1,
                },
                &delta1,
            )
            .await
            .unwrap();

        // Test discard_prepared_batch on an abandoned speculative batch.
        let (drop_tok, _) = store
            .prepare_speculative_block(d1, 2, &delta1)
            .await
            .unwrap();
        assert!(store.discard_prepared_batch(drop_tok));
        assert!(!store.discard_prepared_batch(drop_tok));

        // Simulate Window-A partial commit for Block #2 (synced to archive, NOT committed in StateDb).
        let prep2 = chain
            .prepare_simplex_block(proposer, 2, 4_000, 2, [0x02; 32], vec![], vec![])
            .unwrap();
        let (blk2, delta2) = chain.finalize_prepared_simplex_block(prep2, None).unwrap();
        let d2 = [0xD2; 32];
        store
            .simulate_window_a_partial_commit(
                FinalizedBlockArchive {
                    ledger_block: &blk2,
                    simplex_digest: d2,
                    simplex_block: b"block-2",
                    certificate: b"cert-2",
                    certified_digest: d2,
                },
                &delta2,
            )
            .await
            .unwrap();

        // A power loss can leave both archives ahead of QMDB.
        let auth = store.take_auth_archive().unwrap();
        store.auth_archive = Some(
            auth.put(
                2,
                FixedBytes::new(d2),
                &StoredHotAuthRecord {
                    simplex_finality_cert: b"cert-2".to_vec().into(),
                    detached_witnesses: None,
                    certified_digest: Some(ByteArray::new(d2)),
                },
            )
            .await
            .unwrap()
            .sync()
            .await
            .unwrap(),
        );

        // Visibility wall MUST hide uncommitted height #2!
        assert_eq!(store.committed_height(), 1);
        assert!(store.get_block_record(2).await.unwrap().is_none());
        assert!(store
            .get_block_record_by_simplex_digest(&d2)
            .await
            .unwrap()
            .is_none());
        assert_eq!(store.next_archive_gap(1), (Some(1), None));

        // Reopen after crash: BlockMmb rolls back to 1, archive still holds uncommitted #2.
        drop(store);
        let mut reopened =
            StorageEngine::open_simulation(context.child("wa_run2"), "val-wa")
                .await
                .unwrap();
        assert_eq!(reopened.committed_height(), 1);
        assert!(reopened.get_block_record(2).await.unwrap().is_none());

        // Attempting to commit a DIFFERENT block at height #2 must fail loudly WITHOUT poisoning!
        let err = reopened
            .commit_block(
                FinalizedBlockArchive {
                    ledger_block: &blk2,
                    simplex_digest: [0xEE; 32],
                    simplex_block: b"conflicting-block-2",
                    certificate: b"cert-conflict",
                    certified_digest: [0xEE; 32],
                },
                &delta2,
            )
            .await
            .unwrap_err();
        assert!(
            err.contains("WINDOW_A_ARCHIVE_MISMATCH"),
            "expected WINDOW_A_ARCHIVE_MISMATCH, got: {err}"
        );
        assert!(
            !reopened.is_poisoned(),
            "pre-check mismatch must not poison the storage engine"
        );

        let different_witnesses = StoredHotAuthRecord {
            simplex_finality_cert: b"cert-2".to_vec().into(),
            detached_witnesses: Some(DetachedWitnessBundle {
                sysop_witnesses: vec![],
                tx_witnesses: vec![],
                stateless_state_witness: None,
            }),
            certified_digest: Some(ByteArray::new(d2)),
        };
        let err = reopened
            .commit_pre_split(
                &blk2,
                d2,
                d2,
                &delta2,
                b"block-2".to_vec(),
                different_witnesses,
            )
            .await
            .unwrap_err();
        assert!(err.contains("WINDOW_A_HOT_AUTH_MISMATCH"), "{err}");
        assert!(!reopened.is_poisoned());
        assert_eq!(reopened.header_log.tree_size(), 1);

        // Committing the IDENTICAL block #2 via a post-crash backfill batch carrying a DIFFERENT
        // descendant certificate (`certified_digest = [0xD5; 32]`, `certificate = b"cert-descendant-5"`)
        // MUST succeed cleanly without `WINDOW_A_ARCHIVE_MISMATCH` or `WINDOW_A_HOT_AUTH_MISMATCH`!
        reopened
            .commit_block(
                FinalizedBlockArchive {
                    ledger_block: &blk2,
                    simplex_digest: d2,
                    simplex_block: b"block-2",
                    certificate: b"cert-descendant-5",
                    certified_digest: [0xD5; 32],
                },
                &delta2,
            )
            .await
            .unwrap();
        assert_eq!(reopened.committed_height(), 2);
        let got2 = reopened.get_block_record(2).await.unwrap().unwrap();
        assert_eq!(*got2.simplex_digest, d2);
        assert_eq!(got2.simplex_block.as_slice(), b"block-2");
        assert_eq!(*got2.certified_digest, d2);
        assert_eq!(got2.simplex_finality_cert.as_slice(), b"cert-2");

        // StoredBlockRecord v2 codec roundtrip & oversize rejection.
        let encoded = got2.encode();
        let decoded = StoredBlockRecord::decode_cfg(encoded, &()).unwrap();
        assert_eq!(decoded, got2);

        let mut huge = got2.clone();
        huge.simplex_block = ByteBuf::from(vec![0u8; MAX_STORED_BLOCK_RECORD_BYTES + 1]);
        assert!(huge.validate_encoded_size().is_err());
        drop(huge);

        // Window B may now span multiple ordinary commits. No explicit
        // sync between the last durable QMDB update and dropping the store.
        let expected_root = reopened.block_mmb_root().unwrap();
        assert!(reopened.head_dirty);
        drop(reopened);
        let recovered = StorageEngine::open_simulation(context.child("wb_run"), "val-wa")
            .await
            .unwrap();
        assert_eq!(recovered.committed_height(), 2);
        assert_eq!(recovered.block_mmb_root().unwrap(), expected_root);
        assert_eq!(*recovered.commit_anchor().unwrap().simplex_digest, d2);
    });
}

/// The cold and hot archives sync concurrently, so a crash can keep only the hot record. The
/// certificate read back afterwards must still belong to the digest reported next to it.
#[test]
fn window_a_hot_only_crash_keeps_certificate_and_digest_paired() {
    let runner = deterministic::Runner::seeded(0x90DB_0014);
    runner.start(|context| async move {
        let mut chain = make_small_chain(89);
        let genesis_digest = [0x31u8; 32];
        let mut store = StorageEngine::open_simulation(context.child("wh_run1"), "val-wh")
            .await
            .unwrap();
        store
            .seed_genesis_if_empty(&chain, genesis_digest)
            .await
            .unwrap();
        let prep = chain
            .prepare_simplex_block(
                AccountId::GATEWAY_PROPOSER,
                1,
                2_000,
                1,
                [0x01; 32],
                vec![],
                vec![],
            )
            .unwrap();
        let (_, commitments) = store
            .prepare_speculative_block(genesis_digest, 1, prep.state_delta())
            .await
            .unwrap();
        let (blk, delta) = chain
            .finalize_prepared_simplex_block(prep, Some(commitments))
            .unwrap();
        let own = [0xD1; 32];
        let auth = store.take_auth_archive().unwrap();
        store.auth_archive = Some(
            auth.put(
                1,
                FixedBytes::new(own),
                &StoredHotAuthRecord {
                    simplex_finality_cert: b"cert-own".to_vec().into(),
                    detached_witnesses: None,
                    certified_digest: Some(ByteArray::new(own)),
                },
            )
            .await
            .unwrap()
            .sync()
            .await
            .unwrap(),
        );
        drop(store);

        let mut reopened = StorageEngine::open_simulation(context.child("wh_run2"), "val-wh")
            .await
            .unwrap();
        assert_eq!(reopened.committed_height(), 0);
        // Catch-up after the restart finalizes the same block through a descendant.
        let descendant = [0xD5; 32];
        reopened
            .commit_block(
                FinalizedBlockArchive {
                    ledger_block: &blk,
                    simplex_digest: own,
                    simplex_block: b"block-1",
                    certificate: b"cert-descendant",
                    certified_digest: descendant,
                },
                &delta,
            )
            .await
            .unwrap();
        let got = reopened.get_block_record(1).await.unwrap().unwrap();
        let expected: &[u8] = if *got.certified_digest == own {
            b"cert-own"
        } else {
            b"cert-descendant"
        };
        assert_eq!(got.simplex_finality_cert.as_slice(), expected);
    });
}

#[test]
fn validator_archive_keeps_the_same_prune_boundary_after_restart() {
    deterministic::Runner::seeded(0x90DB_0005).start(|context| async move {
        let profile = StorageProfile::Simulation {
            archive_mode: ArchiveMode::ValidatorPrunable {
                retention_blocks: 2,
            },
            prune_interval_blocks: 2,
        };
        let mut chain = make_small_chain(88);
        let mut store = StorageEngine::open(context.child("live"), "window", Sequential, profile)
            .await
            .unwrap();
        store.seed_genesis_if_empty(&chain, [0; 32]).await.unwrap();
        let proposer = AccountId::GATEWAY_PROPOSER;
        for h in 1..=5 {
            let digest = [h as u8; 32];
            let prep = chain
                .prepare_simplex_block(proposer, h, h * 2_000, h, digest, vec![], vec![])
                .unwrap();
            let (block, delta) = chain.finalize_prepared_simplex_block(prep, None).unwrap();
            store
                .commit_block(
                    FinalizedBlockArchive {
                        ledger_block: &block,
                        simplex_digest: digest,
                        simplex_block: b"block",
                        certificate: b"cert",
                        certified_digest: digest,
                    },
                    &delta,
                )
                .await
                .unwrap();
        }

        // Maintenance at height 4 hides block 1 but keeps block 2 in the same section.
        // Restart at height 5 must neither resurrect block 1 nor prune block 2 early.
        assert!(store.get_block_record(1).await.unwrap().is_none());
        assert!(store.get_block_record(2).await.unwrap().is_some());
        drop(store);
        let reopened = StorageEngine::open(context.child("reopen"), "window", Sequential, profile)
            .await
            .unwrap();
        assert!(reopened.get_block_record(1).await.unwrap().is_none());
        assert!(reopened.get_block_record(2).await.unwrap().is_some());
        assert!(reopened
            .get_block_record_by_simplex_digest(&[1; 32])
            .await
            .unwrap()
            .is_none());
        assert_eq!(reopened.next_archive_gap(1), (None, Some(2)));
    });
}
