use super::*;

#[test]
fn lagging_validator_catches_up_from_archived_finalized_batches() {
    let runner = deterministic::Runner::seeded(0x51AB_0005);
    runner.start(|context| async move {
        let (template, schemes) = four_validator_setup(0x60);
        let leader = schemes[0].signing_key().unwrap().public_key();

        // Validator 0 builds and finalizes 70 blocks, keeping only 8 in memory. Every 5th
        // block has no certificate of its own: the next block's finalization commits it.
        let source = Arc::new(Mutex::new(ConsensusState::new(
            template.clone(),
            schemes[0].clone(),
        )));
        let mut committed = Vec::new();
        {
            let mut src = source.lock().unwrap();
            src.set_finalized_log_cap(8);
            let mut parent = (View::new(0), src.genesis_digest);
            for h in 1..=70u64 {
                let ctx = SimplexContext {
                    round: Round::new(Epoch::new(0), View::new(h)),
                    leader: leader.clone(),
                    parent,
                };
                let (digest, block) = src.build_proposal(&ctx).expect("proposal");
                assert_eq!(block.height, h);
                if h % 5 != 0 || h == 70 {
                    let cert = finalization_certificate(&schemes, &block, digest);
                    committed.extend(src.try_commit_finalization(0, h, digest, cert).unwrap());
                }
                parent = (View::new(h), digest);
            }
            assert_eq!(src.finalized_count(), 70);
            assert!(src.finalized_info_at(1).is_none(), "block #1 left the memory window");
        }
        assert_eq!(committed.len(), 70);
        let entry = |h: usize| committed[h - 1].0.clone();
        assert!(verify_finalized_simplex_entry(&schemes[1], &entry(6)));
        let mut inconsistent = entry(6);
        inconsistent.simplex_block.latest_strong_beacon_round += 1;
        assert!(!verify_finalized_simplex_entry(&schemes[1], &inconsistent));
        assert!(!verify_finalized_header_ancestry(
            &schemes[1],
            &inconsistent,
            None
        ));
        assert_eq!(entry(5).certified_digest, entry(6).digest);
        assert!(!verify_finalized_simplex_entry(&schemes[1], &entry(5)));
        assert!(verify_finalized_ancestry(
            &schemes[1],
            &entry(5),
            &[entry(6).simplex_block]
        ));
        assert!(!verify_finalized_ancestry(
            &schemes[1],
            &entry(5),
            &[entry(7).simplex_block]
        ));
        let mut forged = entry(6).simplex_block;
        forged.parent_digest[0] ^= 1;
        assert!(!verify_finalized_ancestry(
            &schemes[1],
            &entry(5),
            &[forged]
        ));

        // A cold batch stops at 30 before reaching its peer's landmark. A different peer
        // serves a direct hot certificate at 31. We must retain the earlier boundary.
        let cold = StorageEngine::open_simulation(context.child("mixed"), "sync-mixed")
            .await
            .unwrap();
        let receiver = Arc::new(Mutex::new(ConsensusState::new(
            template.clone(),
            schemes[2].clone(),
        )));
        let (mixed, rx) = futures::channel::mpsc::unbounded();
        spawn_qmdb_committer(context.child("mixed_archive"), cold, receiver, rx);
        for (mut e, delta) in committed.iter().take(31).cloned() {
            if e.height <= 30 {
                e.encoded_certificate.clear();
                e.simplex_block.detached_witnesses = None;
            }
            mixed
                .unbounded_send(ArchiveRequest::Commit(Box::new(e), Box::new(delta)))
                .unwrap();
        }
        let records = query_archive(Some(&mixed), ArchiveRequest::GetLandmarks)
            .await
            .unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!((records[0].landmark_id, records[0].tree_size), (1, 30));
        let roster = source.lock().unwrap().validator_pks_sorted();
        rta_core::light_client::verify_l1_landmark_record(&records[0], Some(&roster), None)
            .unwrap();

        // Persist everything through the four-pillar StorageEngine archive task.
        let store = StorageEngine::open_simulation(context.child("store"), "sync-source")
            .await
            .unwrap();
        let (archive, archive_rx) = futures::channel::mpsc::unbounded();
        spawn_qmdb_committer(context.child("archive"), store, Arc::clone(&source), archive_rx);
        for (e, delta) in committed.iter().cloned() {
            archive
                .unbounded_send(ArchiveRequest::Commit(Box::new(e), Box::new(delta)))
                .unwrap();
        }
        let archive = Some(&archive);

        // RPC and backfill lookups reach blocks that left the memory window.
        let info = query_archive(archive, |tx| ArchiveRequest::Info(1, tx))
            .await
            .expect("archived block #1");
        assert_eq!(info.digest, entry(1).digest);
        assert_eq!(info.certified_digest, entry(1).digest);
        assert_eq!(info.certificate_signers, 3);
        assert_eq!(info.encoded_certificate, entry(1).encoded_certificate);
        let info5 = query_archive(archive, |tx| ArchiveRequest::Info(5, tx))
            .await
            .unwrap();
        assert_eq!(info5.certified_digest, entry(6).digest);
        let by_digest =
            query_archive(archive, |tx| ArchiveRequest::Block(entry(1).digest, tx)).await;
        assert_eq!(by_digest, Some(entry(1).simplex_block));
        assert!(query_archive(archive, |tx| ArchiveRequest::Info(71, tx))
            .await
            .is_none());

        // A validator 70 blocks behind asks for finalized batches instead of walking 70
        // parents back, with one outstanding request at a time; a block within the walk
        // range is buffered, and its parent requested once consensus needs the block.
        let mut lagging = ConsensusState::new(template.clone(), schemes[3].clone());
        let (certify, mut certified) = oneshot::channel();
        let (verify, mut verified) = oneshot::channel();
        let round = Round::new(Epoch::new(0), View::new(entry(3).view));
        let ctx = SimplexContext {
            round,
            leader: leader.clone(),
            parent: (View::new(entry(2).view), entry(2).digest),
        };
        lagging.pending_verifies.insert(entry(3).digest, vec![(ctx, verify)]);
        lagging
            .pending_certifies
            .insert(entry(3).digest, vec![(round, certify)]);
        let near = lagging.ingest_received_block(entry(3).simplex_block);
        assert_eq!(near.request_blocks, vec![entry(2).digest]);
        assert_eq!(near.request_finalized_from, None);
        let far = lagging.ingest_received_block(entry(70).simplex_block);
        assert_eq!(far.request_finalized_from, Some(1));
        let again = lagging.ingest_received_block(entry(69).simplex_block);
        assert_eq!(again.request_finalized_from, None);

        // The archive serves the first batch: cut at the first self-certified block at or
        // beyond 64 blocks.
        let first = query_archive(archive, |tx| ArchiveRequest::Range(1, tx))
            .await
            .expect("archived batch");
        assert_eq!(first.blocks.len(), 64);
        assert_eq!(first.blocks.last().unwrap().height, 64);

        // Forged or mismatched batches are rejected without touching state.
        let mut bad_cert = first.certificate.clone();
        *bad_cert.last_mut().unwrap() ^= 0x01;
        assert!(lagging.apply_finalized_batch(first.blocks.clone(), &bad_cert).is_err());
        assert!(lagging
            .apply_finalized_batch(first.blocks.clone(), &entry(63).encoded_certificate)
            .is_err());
        assert!(lagging
            .apply_finalized_batch(first.blocks[1..].to_vec(), &first.certificate)
            .is_err());
        let mut forged = first.blocks.clone();
        forged[63].timestamp_unix_ms += SLOT_MS;
        assert!(lagging.apply_finalized_batch(forged, &first.certificate).is_err());
        assert_eq!(lagging.canonical_snapshot().height, 0);

        // The archived batch, then the in-memory remainder, bring it to the source's tip.
        let applied = lagging
            .apply_finalized_batch(first.blocks, &first.certificate)
            .unwrap();
        assert_eq!(applied.committed.len(), 64);
        assert_eq!(applied.request_finalized_from, Some(65));
        // The batch contained both the missing parent and its waiting child. Neither
        // should remain a fetch target after the parent snapshot has been pruned.
        assert_eq!(verified.try_recv(), Ok(true));
        assert_eq!(certified.try_recv(), Ok(true));
        assert_eq!(lagging.awaited_missing(entry(2).digest), None);
        let rest = source
            .lock()
            .unwrap()
            .finalized_range(65)
            .expect("in-memory batch");
        assert_eq!(rest.blocks.len(), 6);
        let applied = lagging
            .apply_finalized_batch(rest.blocks, &rest.certificate)
            .unwrap();
        assert_eq!(applied.committed.len(), 6);
        let src_snap = source.lock().unwrap().canonical_snapshot();
        let lag_snap = lagging.canonical_snapshot();
        assert_eq!(lag_snap.height, 70);
        assert_eq!(lag_snap.last_block_header_hash, src_snap.last_block_header_hash);
        assert_eq!(lagging.finalized_count(), 70);
        assert_eq!(
            lagging.finalized_entry_at(70).unwrap().digest,
            entry(70).digest
        );
    });
}

#[test]
fn late_validator_catches_up_through_finalized_batches() {
    let runner = deterministic::Runner::seeded(0x51AB_0006);
    runner.start(|context| async move {
        let (template, schemes) = four_validator_setup(0x70);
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

        // Validators 0..3 (a 3-of-4 quorum) run alone, keeping only 8 blocks in memory.
        let mut nodes = Vec::new();
        for (i, scheme) in schemes.iter().take(3).enumerate() {
            let node = spawn_sim_validator(&context, &oracle, i, scheme.clone(), &template).await;
            node.0.lock().unwrap().set_finalized_log_cap(8);
            nodes.push(node);
        }
        let head_start = nodes[0].0.lock().unwrap().wait_for_finalized_count(40);
        head_start.await.expect("head start");
        let behind = nodes[0].0.lock().unwrap().canonical_snapshot().height;
        assert!(behind > MAX_BACKWARD_WALK_BLOCKS);

        // Validator 3 starts from genesis, too far behind to walk parents back.
        let (late, late_archive) =
            spawn_sim_validator(&context, &oracle, 3, schemes[3].clone(), &template).await;
        let target = behind as usize + 3;
        let mut caught_up = false;
        for _ in 0..600 {
            if late.lock().unwrap().finalized_count() >= target {
                caught_up = true;
                break;
            }
            context.sleep(Duration::from_millis(100)).await;
        }
        assert!(
            caught_up,
            "late validator finalized {} of {target} blocks",
            late.lock().unwrap().finalized_count()
        );
        assert!(
            late.lock().unwrap().sync_requested.is_some(),
            "the gap was closed with RequestFinalized batches"
        );

        // It rebuilt the same chain and archived it too.
        for h in [1, behind] {
            let src = query_archive(Some(&nodes[0].1), |tx| ArchiveRequest::Info(h, tx))
                .await
                .expect("source archive");
            let mine = query_archive(Some(&late_archive), |tx| ArchiveRequest::Info(h, tx))
                .await
                .expect("late validator archive");
            assert_eq!(mine.digest, src.digest, "block #{h}");
        }
    });
}

#[test]
fn cold_restart_bounds_mempool_and_resilient_sync_guards() {
    let (mut template, schemes) = four_validator_setup(0x88);
    let leader = schemes[0].signing_key().unwrap().public_key();
    let alice_sk = MlDsa65PrivateKey::from_seed_bytes([0xA7; 32]);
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
    let alice_fips_sk =
        fips204::ml_dsa_65::PrivateKey::try_from_bytes(*alice_sk.raw_sk_bytes()).unwrap();
    let burn = |nonce: u64, gas_amount: u64| {
        sign_passkey_tx(
            alice,
            "alice-pq",
            nonce,
            SystemPrimitivePayload::BurnRtaForGas {
                recipient: alice,
                gas_amount,
                max_burn_urta: 30 * mint_rate,
            },
            Some(&alice_fips_sk),
            None,
        )
    };

    // Pipelined requests can arrive before their nonce prefix. Even at the sender
    // byte limit the missing next transaction must be able to unblock this queue.
    for via_batch in [false, true] {
        let mut st = ConsensusState::new(template.clone(), schemes[0].clone());
        let mut future = burn(3, 10);
        future.signature = vec![0; MAX_MEMPOOL_BYTES_PER_SENDER - 5_000].into();
        let future_id = future.signing_digest();
        assert!(st.submit_tx(future.clone()));
        assert!(st.submit_tx(burn(2, 10)));
        let first = burn(1, 10);
        if via_batch {
            let entry = MempoolTxEntry::new(first.clone(), first.signing_digest(), None);
            assert_eq!(st.ingest_verified_micro_batch_entries(vec![entry]), 1);
        } else {
            assert_eq!(st.try_submit_tx(first.clone()), Ok(true));
        }
        assert!(!st.mempool_seen.contains(&future_id));
        assert!(st.mempool_seen.contains(&first.signing_digest()));
        assert!(st.mempool_seen.contains(&burn(2, 10).signing_digest()));
        assert!(st.micro_batch_outbox.iter().all(|tx| tx.nonce != 3));
        assert_eq!(st.try_submit_tx(future), Err("MEMPOOL_SENDER_FULL"));
    }

    // 1. Out-of-order gap future nonce (3 before 1 & 2) must be rotated/preserved rather than
    //    evicted, and once nonce 2 arrives out-of-order (after 3), per-sender nonce sorting
    //    executes 2 & 3 together in block 2 while `mempool_seen` drains cleanly.
    let mut st = ConsensusState::new(template.clone(), schemes[0].clone());
    st.set_finalized_log_cap(4);
    assert!(st.submit_tx(burn(3, 10)));
    assert!(st.submit_tx(burn(1, 10)));

    let ctx1 = SimplexContext {
        round: Round::new(Epoch::new(0), View::new(1)),
        leader: leader.clone(),
        parent: (View::new(0), st.genesis_digest),
    };
    let (d1, b1) = st.build_proposal(&ctx1).expect("block 1");
    assert_eq!(b1.canonical_txs.len(), 1);
    assert_eq!(b1.canonical_txs[0].nonce, 1);
    assert_eq!(st.mempool.len(), 2, "future nonce 3 must NOT be evicted");
    // A different proposer already consumed the request or payer nonce.
    // No local proposal retry is needed to free either queue position.
    let order = |request, fee| rta_core::threshold::GatewayOrder { request, fee };
    st.order_pool.insert([1; 32], order(burn(1, 9), None));
    assert!(st.check_order_capacity(&order(burn(1, 8), None)).is_err());
    assert!(st
        .check_order_capacity(&order(burn(3, 8), Some(burn(1, 4))))
        .is_err());
    st.order_pool
        .insert([2; 32], order(burn(3, 8), Some(burn(1, 4))));
    assert!(transient_proposal_error("BLOCK_GAS_LIMIT_EXCEEDED"));
    assert!(!transient_proposal_error("invalid signature"));
    let c1 = finalization_certificate(&schemes, &b1, d1);
    st.try_commit_finalization(0, 1, d1, c1).unwrap();
    assert!(st.order_pool.is_empty());
    assert_eq!(st.mempool.len(), 1);
    assert_eq!(
        st.mempool_seen.len(),
        1,
        "finalized tx 1 must leave mempool_seen"
    );

    assert!(st.submit_tx(burn(2, 10)));
    let ctx2 = SimplexContext {
        round: Round::new(Epoch::new(0), View::new(2)),
        leader: leader.clone(),
        parent: (View::new(1), d1),
    };
    let (d2, b2) = st.build_proposal(&ctx2).expect("block 2");
    assert_eq!(b2.canonical_txs.len(), 2);
    assert_eq!(b2.canonical_txs[0].nonce, 2);
    assert_eq!(
        b2.canonical_txs[1].nonce, 3,
        "preserved future nonce 3 now executes cleanly behind pipelined nonce 2"
    );
    let c2 = finalization_certificate(&schemes, &b2, d2);
    st.try_commit_finalization(0, 2, d2, c2).unwrap();
    assert!(st.mempool.is_empty() && st.mempool_seen.is_empty());

    // 2. Finalize 10 more blocks with cap=4 and assert `finalized_digests` stays bounded.
    let mut parent = (View::new(2), d2);
    let mut last_d = d2;
    for h in 3..=12u64 {
        let ctx = SimplexContext {
            round: Round::new(Epoch::new(0), View::new(h)),
            leader: leader.clone(),
            parent,
        };
        let (d, b) = st.build_proposal(&ctx).unwrap();
        let c = finalization_certificate(&schemes, &b, d);
        st.try_commit_finalization(0, h, d, c).unwrap();
        parent = (View::new(h), d);
        last_d = d;
    }
    assert_eq!(st.finalized_count(), 12);
    assert!(
        st.finalized_digests.len() <= 5,
        "finalized_digests must stay bounded by finalized_log_cap + 1, got {}",
        st.finalized_digests.len()
    );

    // 3. Cold restart restores `finalized_total` to `snap.height` and drops genesis snapshot.
    let snap12 = st.canonical_snapshot();
    let mut restarted = ConsensusState::new(template.clone(), schemes[3].clone());
    restarted.restore_checkpoint(last_d, snap12);
    assert_eq!(restarted.finalized_count(), 12);
    assert_eq!(restarted.canonical_snapshot().height, 12);
    assert!(!restarted.snapshots.contains_key(&restarted.genesis_digest));
    assert!(restarted.snapshots.contains_key(&last_d));

    // 4. `pick_sync_peers` chooses multiple distinct peers (never self) and rotates;
    //    `retry_sync_after_bad_batch` clears suppression immediately after a forged batch.
    let peers_a = restarted.pick_sync_peers(Some(&leader));
    assert_eq!(peers_a.len(), 3);
    let self_pk = schemes[3].signing_key().unwrap().public_key();
    assert!(!peers_a.contains(&self_pk));
    restarted.highest_announced_height = 80;
    assert_eq!(restarted.next_sync_request(), Some(13));
    assert_eq!(restarted.next_sync_request(), None, "suppressed while in flight");
    assert_eq!(
        restarted.retry_sync_after_bad_batch(),
        Some(13),
        "bad batch immediately clears suppression for retry against rotated peers"
    );

    // 5. `BatchBuilder` allows a >3 MiB first self-certified block (up to 4 MiB - 256 KiB)
    //    instead of stalling with `None`, while `apply_finalized_batch` rejects oversized counts.
    let mut bb = BatchBuilder::default();
    assert!(!bb.push(b1.clone(), MAX_SYNC_BATCH_HARD_BYTES + 128 * 1024, Some(&[0xAA; 1024])));
    let single = bb.finish().expect("first large self-certified block must not stall");
    assert_eq!(single.blocks.len(), 1);
    let too_many = vec![b1; MAX_SYNC_BATCH_ACCEPT_BLOCKS + 1];
    let err = restarted
        .apply_finalized_batch(too_many, &[])
        .err()
        .expect("oversized batch must be rejected");
    assert!(err.contains("maximum accepted block count"), "{err}");
}

#[test]
fn finalized_batch_preverifies_buffered_children_with_storage_commitments() {
    let runner = deterministic::Runner::seeded(0x51AB_0099);
    runner.start(|context| async move {
        let (template, schemes) = four_validator_setup(0x99);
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
            latency: Duration::from_millis(5),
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
        let (mut peer0_tx, _peer0_rx) = oracle
            .control(pks[0].clone())
            .register(CH_BACKFILL, quota)
            .await
            .unwrap();
        let (val3_tx, val3_rx) = oracle
            .control(pks[3].clone())
            .register(CH_BACKFILL, quota)
            .await
            .unwrap();

        // Producer (validator 0) builds blocks 1..=4 with REAL StorageEngine commitments.
        let mut prod_store =
            StorageEngine::open_simulation(context.child("prod_store"), "prod")
                .await
                .unwrap();
        let genesis_chain = template
            .instantiate_chain(&template.genesis_snapshot)
            .unwrap();
        prod_store
            .seed_genesis_if_empty(&genesis_chain, digest_bytes(&template.genesis_digest()))
            .await
            .unwrap();
        let mut prod_state = ConsensusState::new(template.clone(), schemes[0].clone());
        let mut parent = (View::new(0), template.genesis_digest());
        let mut blocks = Vec::new();
        let mut digests = Vec::new();
        let mut certs = Vec::new();
        for h in 1..=4u64 {
            let ctx = SimplexContext {
                round: Round::new(Epoch::new(0), View::new(h)),
                leader: pks[0].clone(),
                parent,
            };
            let pending = prod_state.prepare_proposal(&ctx).unwrap();
            let (tok, commitments) = prod_store
                .prepare_speculative_block(
                    digest_bytes(&parent.1),
                    h,
                    pending.prepared.state_delta(),
                )
                .await
                .unwrap();
            let (d, blk, hdr) = prod_state
                .finish_proposal(&ctx, pending, Some(commitments))
                .unwrap();
            prod_store
                .register_speculative_block(tok, digest_bytes(&d), hdr)
                .unwrap();
            let cert = finalization_certificate(&schemes, &blk, d);
            let committed = prod_state
                .try_commit_finalization(0, h, d, cert.clone())
                .unwrap();
            let (entry, delta) = committed.into_iter().next().unwrap();
            let sb = cbor2::to_canonical_vec(&entry.simplex_block).unwrap();
            prod_store
                .commit_block(
                    crate::storage_engine::FinalizedBlockArchive {
                        ledger_block: &entry.ledger_block,
                        simplex_digest: digest_bytes(&entry.digest),
                        simplex_block: &sb,
                        certificate: &entry.encoded_certificate,
                        certified_digest: digest_bytes(&entry.certified_digest),
                    },
                    &delta,
                )
                .await
                .unwrap();
            parent = (View::new(h), d);
            blocks.push(blk);
            digests.push(d);
            certs.push(cert);
        }

        // Catching-up validator 3 runs with REAL storage commitments (`use_storage_commitments == true`).
        let val3_state = Arc::new(Mutex::new(ConsensusState::new(
            template.clone(),
            schemes[3].clone(),
        )));
        let val3_store =
            StorageEngine::open_simulation(context.child("val3_store"), "val3")
                .await
                .unwrap();
        let (archive_tx, archive_rx) = futures::channel::mpsc::unbounded();
        spawn_qmdb_committer(
            context.child("val3_committer"),
            val3_store,
            Arc::clone(&val3_state),
            archive_rx,
        );
        let mut val3_auto =
            SimplexAutomaton::new(Arc::clone(&val3_state), val3_tx, Some(archive_tx));
        spawn_backfill_actor(context.child("val3_backfill"), val3_auto.clone(), val3_rx);

        // Buffer Block #4 + a pending verify(ctx4, d4) BEFORE blocks 1..=3 arrive!
        let ctx4 = SimplexContext {
            round: Round::new(Epoch::new(0), View::new(4)),
            leader: pks[0].clone(),
            parent: (View::new(3), digests[2]),
        };
        let verify_rx = val3_auto.verify(ctx4, digests[3]).await;
        let announce4 = cbor2::to_canonical_vec(&BackfillMessage::AnnounceBlock {
            block: blocks[3].clone(),
        })
        .unwrap();
        let _ = peer0_tx.send(Recipients::One(pks[3].clone()), IoBuf::from(announce4), true);
        context.sleep(Duration::from_millis(30)).await;

        // Now deliver FinalizedBatch([1, 2, 3])! Block #4 MUST be preverified with real
        // StorageEngine commitments before cascade answers `verify_rx`.
        let batch123 = cbor2::to_canonical_vec(&BackfillMessage::FinalizedBatch {
            blocks: blocks[0..3].to_vec(),
            certificate: ByteBuf::from(certs[2].encode().to_vec()),
            auth: None,
        })
        .unwrap();
        let _ = peer0_tx.send(Recipients::One(pks[3].clone()), IoBuf::from(batch123), true);

        let verified = verify_rx.await.expect("verify_rx must be answered");
        assert!(
            verified,
            "buffered child block #4 must verify cleanly with StorageEngine commitments after FinalizedBatch([1..=3])"
        );
        assert_eq!(val3_state.lock().unwrap().canonical_snapshot().height, 3);
        assert!(val3_state
            .lock()
            .unwrap()
            .verified_blocks
            .contains_key(&digests[3]));
    });
}

#[test]
fn landmark_anchored_rejects_non_boundary_quorum_certs_and_unsettled_stripped_beacon_seeds() {
    let runner = deterministic::Runner::seeded(0x51AB_9911);
    runner.start(|context| async move {
        let (mut template, schemes) = four_validator_setup(0x6C);
        template.genesis_unix_ms = 1_750_000_000_000;
        let mut g_chain = template
            .instantiate_chain(&template.genesis_snapshot)
            .unwrap();
        g_chain.genesis_unix_ms = template.genesis_unix_ms;
        g_chain.last_block_timestamp_ms = template.genesis_unix_ms;
        template.set_genesis_state_from_chain(&mut g_chain);

        let leader = schemes[0].signing_key().unwrap().public_key();
        let mut source = ConsensusState::new(template.clone(), schemes[0].clone());
        let mut store =
            StorageEngine::open_simulation(context.child("lm_guard_src"), "lm-guard-src")
                .await
                .unwrap();
        let init_chain = template
            .instantiate_chain(&template.genesis_snapshot)
            .unwrap();
        store
            .seed_genesis_if_empty(&init_chain, digest_bytes(&template.genesis_digest()))
            .await
            .unwrap();

        let mut parent = (View::new(0), source.genesis_digest);
        let mut cold_blocks = Vec::new();
        let mut certs = Vec::new();
        let mut digests = Vec::new();
        for h in 1..=30u64 {
            let ctx = SimplexContext {
                round: Round::new(Epoch::new(0), View::new(h)),
                leader: leader.clone(),
                parent,
            };
            let (d, blk) = source.build_proposal(&ctx).unwrap();
            let cert = finalization_certificate(&schemes, &blk, d);
            let mut committed = source.try_commit_finalization(0, h, d, cert.clone()).unwrap();
            let (mut entry, delta) = committed.pop().unwrap();
            store.commit_entry(&mut entry, &delta).await.unwrap();
            let mut stripped = blk.clone();
            stripped.detached_witnesses = None;
            cold_blocks.push(stripped);
            certs.push(cert);
            digests.push(d);
            parent = (View::new(h), d);
        }

        let make_qc_landmark = |store: &SimStore, h: u64| L1LandmarkRecord {
            landmark_id: 1,
            epoch: 0,
            epoch_landmark_idx: 0,
            tree_size: h,
            post_header_log_root: store.header_log().historical_root(h).unwrap().into(),
            prev_frontier_peaks: store.header_log().active_peaks_at_size(h - 1).unwrap(),
            header: cold_blocks[(h - 1) as usize].effective_simplex_header(),
            auth: L1LandmarkAuthProof::QuorumCert {
                certified_epoch: 0,
                certified_view: h,
                certified_parent_view: h - 1,
                certified_digest: digest_bytes(&digests[(h - 1) as usize]).into(),
                ancestry_proof: None,
                signatures: extract_cert_signatures(&certs[(h - 1) as usize]).unwrap(),
            },
        };

        // 1. A Byzantine peer wraps block #15's valid `MlDsa65Certificate` into a `QuorumCert`
        //    landmark (`15` is not a 30-slot boundary) and strips witnesses from blocks 1..=15
        //    (or truncates to 1..=14 with a valid inclusion proof into #15). Both MUST fail
        //    before mutating `canonical_chain`.
        let fake_lm15 = make_qc_landmark(&store, 15);
        let proof_15_in_15 = store.prove_header_inclusion_at_size(15, 14).unwrap();
        let mut victim = ConsensusState::new(template.clone(), schemes[1].clone());
        let err_exact = victim
            .apply_finalized_batch_with_auth(
                cold_blocks[..15].to_vec(),
                &[],
                Some(&BatchFinalityAuth::LandmarkAnchored {
                    landmark: Box::new(fake_lm15.clone()),
                    end_header_inclusion_proof: ByteBuf::from(proof_15_in_15),
                }),
            )
            .unwrap_err();
        assert!(
            err_exact.contains("30-slot boundary"),
            "unexpected error: {err_exact}"
        );
        assert_eq!(victim.canonical_chain.height, 0);

        let proof_14_in_15 = store.prove_header_inclusion_at_size(15, 13).unwrap();
        let err_partial = victim
            .apply_finalized_batch_with_auth(
                cold_blocks[..14].to_vec(),
                &[],
                Some(&BatchFinalityAuth::LandmarkAnchored {
                    landmark: Box::new(fake_lm15),
                    end_header_inclusion_proof: ByteBuf::from(proof_14_in_15),
                }),
            )
            .unwrap_err();
        assert!(
            err_partial.contains("30-slot boundary"),
            "unexpected error: {err_partial}"
        );
        assert_eq!(victim.canonical_chain.height, 0);

        // 2. Even at real boundary #30 (`latest_strong_beacon_round == 0`), a witness-stripped
        //    batch carrying an unsettled MP12 `SubmitBeaconSeed { round: 1 }` MUST be rejected
        //    so `beacon_buffer` is never poisoned with `ciphertext: None`.
        let real_lm30 = make_qc_landmark(&store, 30);
        let proof_30_in_30 = store.prove_header_inclusion_at_size(30, 29).unwrap();
        let mut forged_unsettled_seed = cold_blocks.clone();
        forged_unsettled_seed[9].canonical_sys_ops.push(
            rta_core::block::CanonicalSysOpEntry::SubmitBeaconSeed {
                round: 1,
                account: AccountId::GATEWAY_PROPOSER,
                ciphertext_digest: ByteArray::new([0xAA; 32]),
            },
        );
        let err_seed = victim
            .apply_finalized_batch_with_auth(
                forged_unsettled_seed,
                &[],
                Some(&BatchFinalityAuth::LandmarkAnchored {
                    landmark: Box::new(real_lm30.clone()),
                    end_header_inclusion_proof: ByteBuf::from(proof_30_in_30.clone()),
                }),
            )
            .unwrap_err();
        assert!(
            err_seed.contains("unsettled StrongBeacon round 1"),
            "unexpected error: {err_seed}"
        );
        assert_eq!(victim.canonical_chain.height, 0);

        // 3. The authentic boundary #30 cold batch with no unsettled stripped seeds applies cleanly.
        let ok_actions = victim
            .apply_finalized_batch_with_auth(
                cold_blocks,
                &[],
                Some(&BatchFinalityAuth::LandmarkAnchored {
                    landmark: Box::new(real_lm30),
                    end_header_inclusion_proof: ByteBuf::from(proof_30_in_30),
                }),
            )
            .unwrap();
        assert_eq!(ok_actions.committed.len(), 30);
        assert_eq!(ok_actions.landmarks_to_persist.len(), 1);
        assert_eq!(victim.canonical_chain.height, 30);
    });
}

#[test]
fn committer_auth_accounts_at_serves_read_queue_and_preempting_commits() {
    let runner = deterministic::Runner::seeded(0x51AB_0099);
    runner.start(|context| async move {
        let (mut template, schemes) = four_validator_setup(0x74);
        let cold_sk = MlDsa65PrivateKey::from_seed_bytes([0xE7; 32]);
        let cold_pk = *cold_sk.raw_pk_bytes();
        let cold_kp =
            fips204::ml_dsa_65::PrivateKey::try_from_bytes(*cold_sk.raw_sk_bytes()).unwrap();
        let cold_acct = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, &cold_pk, 0);
        let cold_cred = PasskeyCredential {
            webauthn_rp_id_sha256: None,
            cred_id: "cold-1".into(),
            alg: CosePasskeyAlg::MlDsa65PostQuantum,
            public_key_bytes: ByteBuf::from(cold_pk.to_vec()),
        };

        // Seed `cold_acct` at genesis (`tx_nonce == 0`, `10` Gas, `0` bond -> non-resident paged account).
        let mut gen_chain = template
            .instantiate_chain(&template.genesis_snapshot)
            .unwrap();
        gen_chain
            .apply_system_op(SystemOp::RegisterAccount {
                account: cold_acct,
                add_bond_urta: 0,
                add_liquid_urta: 0,
                credential: cold_cred,
                derivation_nonce: 0,
                pq_lock: true,
            })
            .unwrap();
        gen_chain
            .apply_system_op(SystemOp::FaucetCredit {
                account: cold_acct,
                opening: None,
                add_bond_urta: 0,
                add_liquid_urta: 0,
                add_gas: 10,
            })
            .unwrap();
        template.set_genesis_state_from_chain(&mut gen_chain);

        let (mut src_state, mut src_store) =
            open_node(context.child("src"), "auth-at-src", &template, schemes[0].clone()).await;

        // Block 1: `cold_acct` spends 1 Gas (`tx_nonce: 0 -> 1`).
        let spend_tx1 = sign_passkey_tx(
            cold_acct,
            "cold-1",
            1,
            SystemPrimitivePayload::AnchorTimestampDigest {
                digest: ByteArray::new([0xA1; 32]),
            },
            Some(&cold_kp),
            None,
        );
        assert!(src_state.submit_tx(spend_tx1));
        let (mut entry1, delta1) =
            finalize_next(&mut src_state, &mut src_store, &schemes, 0, 1).await;
        assert_eq!(entry1.ledger_block.txs.len(), 1);
        src_store.commit_entry(&mut entry1, &delta1).await.unwrap();

        // Block 2: `cold_acct` spends 1 Gas (`tx_nonce: 1 -> 2`).
        let spend_tx2 = sign_passkey_tx(
            cold_acct,
            "cold-1",
            2,
            SystemPrimitivePayload::AnchorTimestampDigest {
                digest: ByteArray::new([0xA2; 32]),
            },
            Some(&cold_kp),
            None,
        );
        assert!(src_state.submit_tx(spend_tx2));
        let (entry2, delta2) =
            finalize_next(&mut src_state, &mut src_store, &schemes, 0, 2).await;
        assert_eq!(entry2.ledger_block.txs.len(), 1);

        // Spawn a real `spawn_qmdb_committer` on a separate store and exercise `AuthAccountsAt`
        // both at exact tip height and when preempted in `priority_queue` by `Commit(#2)`!
        let (rx_state, rx_store) =
            open_node(context.child("rx"), "auth-at-rx", &template, schemes[1].clone()).await;
        let rx_state = Arc::new(Mutex::new(rx_state));
        let (arch_tx, arch_rx) = futures::channel::mpsc::unbounded();
        spawn_qmdb_committer(context.child("rx_committer"), rx_store, rx_state, arch_rx);

        arch_tx
            .unbounded_send(ArchiveRequest::Commit(
                Box::new(entry1.clone()),
                Box::new(delta1.clone()),
            ))
            .unwrap();
        let missing_acct = AccountId::from_u128(1u128 << 109);
        let rows_h1 = query_archive(Some(&arch_tx), |reply| {
            ArchiveRequest::AuthAccountsAt(1, vec![cold_acct, missing_acct], reply)
        })
        .await
        .expect("AuthAccountsAt at exact height 1 must succeed in read_queue");
        assert_eq!(rows_h1[0].0, cold_acct);
        assert_eq!(rows_h1[0].1.as_ref().unwrap().tx_nonce, 1);
        assert_eq!(rows_h1[1], (missing_acct, None));

        // Enqueue `AuthAccountsAt(1)` and `Commit(#2)` back-to-back in one synchronous burst:
        // `committer` drains both via `try_recv()`, runs `Commit(#2)` in `priority_queue` first,
        // and MUST still answer `AuthAccountsAt(1)` with `cold_acct`'s exact pre-commit height-1
        // state (`tx_nonce == 1`) instead of `None`!
        let (preempt_tx, preempt_rx) = oneshot::channel();
        arch_tx
            .unbounded_send(ArchiveRequest::AuthAccountsAt(
                1,
                vec![cold_acct],
                preempt_tx,
            ))
            .unwrap();
        arch_tx
            .unbounded_send(ArchiveRequest::Commit(Box::new(entry2), Box::new(delta2)))
            .unwrap();
        let preempted_rows = preempt_rx
            .await
            .unwrap()
            .expect("preempted AuthAccountsAt(1) must resolve from pre-commit undo window");
        assert_eq!(preempted_rows[0].1.as_ref().unwrap().tx_nonce, 1);

        let rows_h2 = query_archive(Some(&arch_tx), |reply| {
            ArchiveRequest::AuthAccountsAt(2, vec![cold_acct], reply)
        })
        .await
        .expect("AuthAccountsAt at height 2 must return updated account");
        assert_eq!(rows_h2[0].1.as_ref().unwrap().tx_nonce, 2);
    });
}
