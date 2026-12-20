use super::*;

#[test]
fn transport_only_handover_allows_catchup_without_active_masters() {
    use fips203::traits::KeyGen as _;
    let data = SignerVaultData::generate_fresh(1, ThresholdKeySlot::VetKd, 1, vec![], vec![], BTreeMap::new());
    deterministic::Runner::seeded(117).start(|ctx| async move {
        let mut v = IsolatedSignerVault::create_with_rounds(ctx.child("writer"),
            "transport-only", data, b"pass", 50).await.unwrap();
        let (ek, dk) = ml_kem_768::KG::try_keygen().unwrap();
        let ek = ek.into_bytes();
        let dk = Zeroizing::new(dk.into_bytes());
        assert!(v.installed_master_ids().unwrap().is_empty());
        assert!(v.rotate_finalized_scoped_batch(3, [7;32], BTreeMap::new(),
            ek, dk.clone(), &[0;32], &[], b"pass", &BTreeSet::from([[9;32]]), &BTreeMap::new()).await.is_err());
        assert_eq!(v.data.epoch, 1);
        v.rotate_finalized_scoped_batch(3, [7;32], BTreeMap::new(),
            ek, dk, &[0;32], &[], b"pass", &BTreeSet::new(), &BTreeMap::new()).await.unwrap().finish().unwrap();
        assert_eq!(v.data.epoch, 3);
        drop(v);
        let reopened = IsolatedSignerVault::open_with_rounds(ctx.child("reader"),
            "transport-only", b"pass", 50).await.unwrap();
        assert_eq!(reopened.data.epoch, 3);
        assert_eq!(reopened.data.kem_ek.as_slice(), ek);
    });
}

#[test]
fn multi_master_cross_epoch_batch_handover_preserves_dispute_retention() {
    run_batch_handover(HandoverCase::Normal);
}

#[test]
fn multi_master_cross_epoch_batch_handover_reports_post_commit_sync_failure() {
    run_batch_handover(HandoverCase::SyncFailure);
}

#[test]
fn worker_rotation_and_pool_replenish_with_persistent_orphan() {
    run_batch_handover(HandoverCase::WorkerOrphan);
}

#[test]
fn worker_rotation_preserves_dispute_proof_and_reports_pending_input_after_commit() {
    run_batch_handover(HandoverCase::WorkerDispute);
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum HandoverCase {
    Normal,
    SyncFailure,
    WorkerOrphan,
    WorkerDispute,
}

fn run_batch_handover(case: HandoverCase) {
    use fips203::traits::KeyGen as _;
    use qtn_core::pq_vetkd::reshare_pq_vetkd_committee_with_ids;
    use crate::worker_rpc::maintenance_tests;

    let mut rng = rand_chacha::ChaCha20Rng::seed_from_u64(505);
    let books_e1 = setup_pairwise_prf_network(5, &mut rng);
    let books_e2 = setup_pairwise_prf_network(5, &mut rng);
    let data = SignerVaultData::generate_fresh_vetkd(
        1,
        1,
        Zeroizing::new(vec![]),
        books_e1[&1].peer_seeds.clone(),
    );
    let worker_genesis = matches!(case, HandoverCase::WorkerOrphan | HandoverCase::WorkerDispute)
        .then(maintenance_tests::template);
    let rho = worker_genesis.as_ref().map_or([88; 32], |g| *g.vetkd_mpk.rho_a);
    let mut records = Vec::new();
    let mut e1_reps = Vec::new();
    let mut e2_reps = Vec::new();
    let mut e2_k1_all = None;
    let mut original = None;
    for i in 0..3 {
        let (mpk, shares_e1) = run_pq_vetkd_dkg_with_rho(
            1,
            3,
            &[1, 2, 3, 4, 5],
            4,
            &books_e1,
            rho,
            &mut rng,
        )
        .unwrap();
        let (mpk2, mut shares_e2) = reshare_pq_vetkd_committee_with_ids(
            &shares_e1,
            2,
            3,
            &[1, 2, 3, 4, 5],
            4,
            &books_e2,
            &mut rng,
        )
        .unwrap();
        assert_eq!(mpk.master_key_id().unwrap(), mpk2.master_key_id().unwrap());
        if worker_genesis.is_some() {
            records.push(maintenance_tests::record(&shares_e2, i + 1));
        }
        if i == 1 {
            e2_k1_all = Some(shares_e2.clone());
        }
        e1_reps.push((mpk.master_key_id().unwrap(), shares_e1[&1].clone()));
        e2_reps.push((mpk2.master_key_id().unwrap(), shares_e2.remove(&1).unwrap()));
        if i == 0 {
            original = Some(shares_e1);
        }
    }
    let (ek2, dk2) = ml_kem_768::KG::try_keygen().unwrap();
    let new_kem_ek = ek2.into_bytes();
    let new_kem_dk = Zeroizing::new(dk2.into_bytes());
    let new_seeds = books_e2[&1].peer_seeds.clone();

    deterministic::Runner::seeded(509).start(|ctx| async move {
        let mut v = IsolatedSignerVault::create_with_rounds(
            ctx.child("writer"),
            "handover",
            data,
            b"pass",
            50,
        )
        .await
        .unwrap();
        for (kid, rep) in &e1_reps {
            let anchor = rep.public_anchor.anchor_commitment(1, 1).unwrap();
            v.import_vetkd_master(kid, &rho, &anchor, rep)
                .await
                .unwrap();
        }

        assert!(v.verified_checkpoint().unwrap().is_none());
        assert_eq!(v.installed_master_ids().unwrap(), e1_reps.iter().map(|(id,_)| *id).collect());
        // Record an epoch-1 derivation & dispute retention binding on master 0 (`retain_through = 150`).
        let k0 = e1_reps[0].0;
        use qtn_core::{
            pq_vetkd::{
                compute_vetkd_delta_z_digest, generate_transport_keypair, protocol::Session,
                run_quorum_distributed_sample_g,
            },
            threshold::{AttemptContext, OrderContext, VetKdDecision},
        };
        let d = VetKdDecision {
            attempt: AttemptContext {
                order: OrderContext {
                    version: 21,
                    chain_id: "handover".into(),
                    key_slot: ThresholdKeySlot::VetKd,
                    key_id: k0.into(),
                    call_id: 1,
                    enqueued_height: 1,
                    expires_at_height: 151,
                    request_digest: [17; 32].into(),
                },
                exec_epoch: 1,
                roster_root: [10; 32].into(),
                attempt: 0,
                authorization_id: [21; 32].into(),
                policy_version: 21,
            },
            signers: vec![1, 2, 3],
            pair_version_root: [31; 32].into(),
            session_id: 1,
            slot_id: 0,
            use_index: 1,
        };
        let e1_frame = crate::signer_worker::derivation_frame(&d).unwrap();
        let original = original.unwrap();
        let scope = "chain:handover|test";
        let (tpk, _) = generate_transport_keypair(&mut rng);
        let versions = BTreeMap::from([((1, 2), 1), ((1, 3), 1), ((2, 3), 1)]);
        let session = Session {
            chain: "handover",
            epoch: 1,
            sid: 1,
            use_index: 1,
            slot_id: 0,
            decision: e1_frame.binding_digest,
            request: e1_frame.request_digest,
            signers: &d.signers,
            master: &original[&1].mpk,
            scope,
            identity: "x",
            ct: None,
            tpk: &tpk,
            versions: &versions,
        };
        let (delta, _) =
            run_quorum_distributed_sample_g(&original, &d.signers, 1, 0, scope, "x", &mut rng)
                .unwrap();
        let input = session.share_input().unwrap();
        let loaded_e1 = v.load_cached_vetkd_share(1, &original[&1].mpk).unwrap();
        v.record_authorized(e1_frame).await.unwrap();
        v.open_reserved_slot(&loaded_e1, &e1_frame).await.unwrap();
        let mut contributions = vec![];
        let mut keys = BTreeMap::new();
        let mut anchors = BTreeMap::new();
        for &id in &d.signers {
            let key = crate::mldsa_scheme::MlDsa65PrivateKey::from_seed_bytes(if id == 1 {
                *v.data.auth_sk_seed
            } else {
                [id as u8; 32]
            });
            keys.insert(id, *key.raw_pk_bytes());
            let share = if id == 1 { &loaded_e1 } else { &original[&id] };
            anchors.insert(
                id,
                ByteArray::new(share.public_anchor.anchor_commitment(1, id).unwrap()),
            );
            contributions.push(
                session
                    .contribute(share, &delta, key.raw_sk_bytes())
                    .unwrap(),
            );
        }
        let aggregate = session.aggregate(&contributions, &keys, &anchors).unwrap();
        let e1_binding = VetKdDerivedBinding {
            decision: e1_frame.binding_digest.into(),
            epoch: 1,
            session_id: 1,
            slot_id: 0,
            delta_z_digest: compute_vetkd_delta_z_digest(&delta).into(),
            transcript_digest: [68; 32].into(),
            output_digest: contributions[0].claim().unwrap().output_digest,
            retain_through: 150,
            path: Some(contributions[0].delivery_path().unwrap()),
            public_tpk_verified: false,
        };
        v.save_dispute_input(
            &e1_frame,
            &DisputeInput {
                decision: d.clone(),
                input: input.clone(),
                mpk_digest: session.master.mpk_digest,
                versions: versions.clone(),
                delta: ByteBuf::from(delta.to_vec()),
                ciphertext: None,
            },
        )
        .await
        .unwrap();
        v.record_frame_binding(&e1_frame, &e1_binding)
            .await
            .unwrap();

        // `Opt-1`: Public deterministic `tpk` delivery (`public_tpk_verified: true`) writes
        // ZERO `DisputeInput` blob and must pass `rotate_scoped_masters_batch` with zero archival!
        let k1 = e1_reps[1].0;
        let pub_frame = ConsumedNonceFrame {
            kind: NonceTombstoneKind::VetKdSession,
            key_slot: ThresholdKeySlot::VetKd,
            epoch: 1,
            primary_id: 2,
            sub_slot: 1,
            bitmap: 0,
            key_id: k1,
            request_digest: [0x33; 32],
            binding_digest: [0x44; 32],
        };
        let loaded_k1_e1 = v.load_cached_vetkd_share(1, &e1_reps[1].1.mpk).unwrap();
        v.record_authorized(pub_frame).await.unwrap();
        v.open_reserved_slot(&loaded_k1_e1, &pub_frame).await.unwrap();
        v.record_frame_binding(
            &pub_frame,
            &VetKdDerivedBinding {
                decision: pub_frame.binding_digest.into(),
                epoch: 1,
                session_id: 2,
                slot_id: 0,
                delta_z_digest: [0x45; 32].into(),
                transcript_digest: [0x46; 32].into(),
                output_digest: [0x47; 32].into(),
                retain_through: 105,
                path: None,
                public_tpk_verified: true,
            },
        )
        .await
        .unwrap();
        assert!(v.read_dispute_blob(DISPUTE_INPUT, &pub_frame).await.is_err());

        // Incomplete handover (only 2 of 3 live masters) MUST fail atomically without mutating epoch!
        let partial: Vec<([u8; 32], [u8; 32], &ReplicaVetKdShare)> = e2_reps[..2]
            .iter()
            .map(|(kid, rep)| (*kid, rep.public_anchor.anchor_commitment(2, 1).unwrap(), rep))
            .collect();
        assert!(v
            .rotate_scoped_masters_batch(
                2,
                [0x77; 32],
                new_seeds.clone(),
                new_kem_ek,
                new_kem_dk.clone(),
                &rho,
                &partial,
                b"pass",
            )
            .await
            .unwrap_err()
            .contains("INCOMPLETE_SCOPED_BATCH_HANDOVER"));
        assert_eq!(v.data.epoch, 1);

        // Complete batch handover across ALL 3 live masters atomically!
        let full: Vec<([u8; 32], [u8; 32], &ReplicaVetKdShare)> = e2_reps
            .iter()
            .map(|(kid, rep)| (*kid, rep.public_anchor.anchor_commitment(2, 1).unwrap(), rep))
            .collect();
        if let Some(genesis) = worker_genesis {
            use crate::worker_rpc::{read_frame, write_frame, Job, Reply};
            let dir = std::env::temp_dir().join(format!(
                "qtn-worker-maintenance-{}-{}",
                std::process::id(),
                case as u8
            ));
            let masters = dir.join("masters");
            std::fs::create_dir_all(&masters).unwrap();
            let mut next = v.data.clone();
            next.epoch = 2;
            next.share_salt = [0x77; 32].into();
            next.kem_ek = new_kem_ek.to_vec().into();
            next.kem_dk = new_kem_dk.to_vec().into();
            next.pairwise_seeds = new_seeds
                .iter()
                .map(|(&id, seed)| (id, (*seed).into()))
                .collect();
            for (id, share) in &e2_reps {
                let mut candidate = next.clone();
                candidate.vetkd_mp12_payload = Some(
                    try_replica_vetkd_share_to_vault_bytes(share)
                        .unwrap()
                        .to_vec()
                        .into(),
                );
                let path = masters.join(format!("epoch-2-{}.vault", hex::encode(id)));
                std::fs::write(path, encrypt_vault_bytes(&candidate, b"pass", 50).unwrap()).unwrap();
            }
            let network = maintenance_tests::certified_worker(
                ctx.child("validator"),
                genesis,
                &next,
                records,
                &dir,
            )
            .await;
            let orphan = (1, [0xAA; 32], 31);
            if case == HandoverCase::WorkerOrphan {
                v.write_slot_chunk_blob(orphan.0, orphan.2, &orphan.1, vec![1])
                    .await
                    .unwrap();
                FAIL_CHUNK_REMOVAL.with(|flag| flag.set(true));
                v.unlink_slot_chunks(vec![orphan]).await;
                assert!(v.has_pending_slot_chunk_cleanup());
            } else {
                FAIL_DISPUTE_INPUT_REMOVAL.with(|flag| flag.set(true));
            }
            let mut request = Vec::new();
            write_frame(&mut request, &Job::ReconcileRotation).unwrap();
            let mut output = Vec::new();
            network
                .worker
                .serve(&mut v, b"pass", request.as_slice(), &mut output)
                .await
                .unwrap();
            let reply: Reply =
                cbor2::from_slice(&read_frame(&mut output.as_slice()).unwrap().unwrap()).unwrap();
            assert_eq!(
                v.data.epoch,
                2,
                "worker refusal: {:?}",
                match &reply {
                    Reply::Refused { reason } => Some(reason),
                    _ => None,
                }
            );
            assert_eq!(v.installed_master_ids().unwrap().len(), 3);
            assert!(masters.read_dir().unwrap().next().is_none());
            assert!(v.read_dispute_blob(DISPUTE_PROOF, &e1_frame).await.is_ok());
            if case == HandoverCase::WorkerDispute {
                assert!(
                    matches!(reply, Reply::Refused { reason } if reason.contains("dispute cleanup"))
                );
                assert!(v.has_pending_dispute_unlinks());
                assert!(!v.has_pending_slot_chunk_cleanup());
                assert!(v.read_dispute_blob(DISPUTE_INPUT, &e1_frame).await.is_ok());
                FAIL_DISPUTE_INPUT_REMOVAL.with(|flag| flag.set(false));
            } else {
                assert!(matches!(reply, Reply::Status { node: 1, .. }));
                assert!(v.has_pending_slot_chunk_cleanup());
                // A second holder state has staged the extension 3 -> 4 that L1 already finalized.
                let mut pool = IsolatedSignerVault::create_with_rounds(
                    ctx.child("pool"),
                    "refill-worker",
                    next,
                    b"pass",
                    50,
                )
                .await
                .unwrap();
                let (id, full) = &e2_reps[0];
                let mut initial = full.clone();
                initial.perturbation_pool.remove(&3);
                initial.public_anchor.perturb_commitments.remove(&3);
                initial.public_anchor.pool_v_off_packed.remove(&3);
                let base = initial.public_anchor.anchor_commitment(2, 1).unwrap();
                let target = full.public_anchor.anchor_commitment(2, 1).unwrap();
                pool.import_vetkd_master(id, &rho, &base, &initial)
                    .await
                    .unwrap();
                pool.stage_imported_master_slots(
                    id,
                    &rho,
                    3,
                    4,
                    &target,
                    network.pool_outputs[id],
                    full,
                )
                .await
                .unwrap();
                pool.write_slot_chunk_blob(orphan.0, orphan.2, &orphan.1, vec![2])
                    .await
                    .unwrap();
                pool.unlink_slot_chunks(vec![orphan]).await;
                network
                    .worker
                    .reconcile_pool(&mut pool, b"pass")
                    .await
                    .unwrap();
                assert_eq!(pool.imported_commitment(id).unwrap(), target);
                assert!(pool.has_scoped_slot(2, 3, id) && pool.staged_master_ids().unwrap().is_empty());
                assert!(pool.has_pending_slot_chunk_cleanup());
                // An unreadable staged index prevents proving that a blob is orphaned.
                let damaged = address(STAGED_MASTER_INDEX, 2, 0, id);
                pool.vetkd_slots.as_mut().unwrap().put(damaged.clone(), vec![0]);
                pool.sync_scoped().await.unwrap();
                let error = network.worker.reconcile_pool(&mut pool, b"pass").await.unwrap_err();
                assert!(error.contains("invalid vetKD slot index header"), "{error}");
                assert!(pool.has_pending_slot_chunk_cleanup());
                pool.vetkd_slots.as_mut().unwrap().remove(&damaged);
                pool.sync_scoped().await.unwrap();
                FAIL_CHUNK_REMOVAL.with(|flag| flag.set(false));
                network
                    .worker
                    .reconcile_pool(&mut pool, b"pass")
                    .await
                    .unwrap();
                assert!(!pool.has_pending_slot_chunk_cleanup());
                assert!(pool.has_scoped_slot(2, 3, id));
            }
            output.clear();
            network
                .worker
                .serve(&mut v, b"pass", request.as_slice(), &mut output)
                .await
                .unwrap();
            let retry: Reply =
                cbor2::from_slice(&read_frame(&mut output.as_slice()).unwrap().unwrap()).unwrap();
            assert!(matches!(retry, Reply::Status { node: 1, .. }));
            assert!(!v.has_pending_slot_chunk_cleanup() && !v.has_pending_dispute_unlinks());
            assert!(v.read_dispute_blob(DISPUTE_INPUT, &e1_frame).await.is_err());
            assert!(v.read_dispute_blob(DISPUTE_PROOF, &e1_frame).await.is_ok());
            std::fs::remove_dir_all(dir).unwrap();
            return;
        }
        if case == HandoverCase::SyncFailure {
            let faults = ctx.storage_fault_config();
            BEFORE_UNLINK_MARKER_SYNC.with(|hook| {
                hook.replace(Some(Box::new(move || {
                    *faults.write() = commonware_runtime::deterministic::FaultConfig::default()
                        .sync(commonware_utils::probability!(1.0));
                })));
            });
        }
        let handover_started = std::time::Instant::now();
        let result = v
            .rotate_scoped_masters_batch(
                2, [0x77; 32], new_seeds, new_kem_ek, new_kem_dk, &rho, &full, b"pass",
            )
            .await;
        if case == HandoverCase::SyncFailure {
            assert!(result
                .unwrap_err()
                .contains("ROTATION_COMMITTED_VAULT_REOPEN_REQUIRED"));
            assert_eq!(v.data.epoch, 2);
            assert!(v.is_poisoned());
            *ctx.storage_fault_config().write() = deterministic::FaultConfig::default();
            drop(v);
            let reopened = IsolatedSignerVault::open_with_rounds(
                ctx.child("reopen_after_sync"),
                "handover",
                b"pass",
                50,
            )
            .await
            .unwrap();
            assert_eq!(reopened.data.epoch, 2);
            assert!(!reopened.is_poisoned() && !reopened.has_pending_dispute_unlinks());
            assert!(reopened
                .read_dispute_blob(DISPUTE_PROOF, &e1_frame)
                .await
                .is_ok());
            return;
        }
        result.unwrap();
        let handover_ns = handover_started.elapsed().as_nanos();
        assert_eq!(v.data.epoch, 2);

        // Prior-epoch chunk blobs & headers are erased; only the 3 epoch-2 chunk blobs remain!
        let blobs = v.storage_ctx.scan(&v.slot_blob_partition).await.unwrap();
        assert_eq!(
            blobs
                .iter()
                .filter(|b| parse_slot_chunk_blob_name(b).is_some())
                .count(),
            3,
            "epoch-1 chunks must be unlinked"
        );
        assert!(!v.has_scoped_slot(1, 0, &k0));
        assert!(v.has_scoped_slot(2, 0, &k0));

        // Strict cross-epoch forward secrecy: only the public `DISPUTE_PROOF` survives
        // `kem_dk` rotation (`DISPUTE_INPUT` unlinked post-commit, public-tpk skipped)!
        assert!(v.read_dispute_blob(DISPUTE_PROOF, &e1_frame).await.is_ok());
        assert!(v.read_dispute_blob(DISPUTE_INPUT, &e1_frame).await.is_err());
        assert!(v.read_dispute_blob(DISPUTE_PROOF, &pub_frame).await.is_err());
        assert!(v.read_dispute_blob(DISPUTE_INPUT, &pub_frame).await.is_err());
        assert_eq!(
            v.load_retained_dispute_request(&d).await.unwrap(),
            (input.clone(), ByteBuf::from(delta.to_vec()))
        );

        // `[P2-1]` verification: `checkpoint_accounting` with unimported legacy `K_0` (`used > 0`)
        // must NOT pollute `U64(0, 2)` watermark on an `imported_mode` vault!
        let mut foreign_k0_acc = qtn_core::threshold::Accounting::genesis([0xFE; 32]);
        foreign_k0_acc.master.used = 987;
        v.checkpoint_accounting(100, [100; 32], &foreign_k0_acc, [99; 32])
            .await
            .unwrap();
        assert_eq!(v.verified_checkpoint().unwrap().unwrap().2, 0);

        // Epoch-1 dispute retention BINDING MUST survive kem_dk rotation & block premature retirement!
        assert_eq!(v.frame_binding(&e1_frame).unwrap(), Some(e1_binding.clone()));
        assert_eq!(
            v.retire_imported_vetkd_master(&k0, 150).await.unwrap_err(),
            "VETKD_DISPUTE_RETENTION"
        );

        // Cold restart verifies epoch-2 persistence, all 3 masters usable, and epoch-1 binding readable!
        drop(v);
        let mut v = IsolatedSignerVault::open_with_rounds(
            ctx.child("reader"),
            "handover",
            b"pass",
            50,
        )
        .await
        .unwrap();
        assert_eq!(v.data.epoch, 2);
        assert_eq!(v.frame_binding(&e1_frame).unwrap(), Some(e1_binding));
        assert!(
            v.read_dispute_blob(DISPUTE_PROOF, &e1_frame).await.is_ok(),
            "public DISPUTE_PROOF must be archived during handover before old secrets are erased"
        );
        assert!(
            v.read_dispute_blob(DISPUTE_INPUT, &e1_frame).await.is_err(),
            "DISPUTE_INPUT must be unlinked after epoch cutover commits"
        );
        contributions[0] = v
            .prove_disputed_derivation_post_delivery(
                &d,
                &input,
                session.master,
                &versions,
                &delta,
            )
            .await
            .unwrap();
        assert!(!contributions[0].proof.is_empty());

        // `[P1-5]` & `[P1-6]` verification: online intra-epoch slot replenishment (`4 -> 8` slots)
        // on the SAME `k1` trapdoor, rejecting incomplete slot deltas, preserving `PRIOR_HEADER`
        // for pre-replenishment in-flight sessions, and extracting cleanly on newly appended slot 7!
        let old_k1_anchor = e2_reps[1]
            .1
            .public_anchor
            .anchor_commitment(2, 1)
            .unwrap();
        let mut e2_k1_committee = e2_k1_all.take().unwrap();
        qtn_core::pq_vetkd::replenish_vetkd_perturbation_pool_dev(
            &mut e2_k1_committee,
            4,
            &mut rng,
        )
        .unwrap();
        let mut replenished_k1 = (*v.load_cached_vetkd_share(2, &e2_reps[1].1.mpk).unwrap()).clone();
        v.restore_imported_public_slots(2, &k1, &mut replenished_k1)
            .await
            .unwrap();
        for sid in 4..8u64 {
            let sl = e2_k1_committee[&1].perturbation_pool[&sid].clone();
            replenished_k1
                .public_anchor
                .perturb_commitments
                .insert(sid, e2_k1_committee[&1].public_anchor.perturb_commitments[&sid]);
            replenished_k1
                .public_anchor
                .pool_v_off_packed
                .insert(sid, e2_k1_committee[&1].public_anchor.pool_v_off_packed[&sid].clone());
            replenished_k1.perturbation_pool.insert(sid, sl);
        }
        let new_k1_anchor = replenished_k1
            .public_anchor
            .anchor_commitment(2, 1)
            .unwrap();
        // `[P1-6]` negative test: omitting a private slot opening for an anchored new slot MUST fail!
        let mut missing_slot_k1 = replenished_k1.clone();
        missing_slot_k1.perturbation_pool.remove(&5);
        assert_eq!(
            v.append_imported_master_slots(&k1, &rho, &new_k1_anchor, &missing_slot_k1)
                .await
                .unwrap_err(),
            "INCOMPLETE_VETKD_SLOT_REPLENISHMENT_DELTA"
        );

        v.append_imported_master_slots(&k1, &rho, &new_k1_anchor, &replenished_k1)
            .await
            .unwrap();
        assert!(v.has_scoped_slot(2, 7, &k1));

        // `[P1-5]`: Pre-replenishment in-flight order bound to `old_k1_anchor` at `slot_id = 1`
        // still loads `PRIOR_HEADER` and opens its 4-slot Merkle anchor cleanly!
        let prior_k1 = v
            .load_cached_vetkd_share_for_anchor(2, &e2_reps[1].1.mpk, Some(&old_k1_anchor))
            .unwrap();
        let f_inflight = ConsumedNonceFrame {
            kind: NonceTombstoneKind::VetKdSession,
            key_slot: ThresholdKeySlot::VetKd,
            epoch: 2,
            primary_id: 76,
            sub_slot: 2,
            bitmap: 1,
            key_id: k1,
            request_digest: [0x86; 32],
            binding_digest: [0x87; 32],
        };
        v.record_authorized(f_inflight).await.unwrap();
        v.open_reserved_slot(&prior_k1, &f_inflight).await.unwrap();
        prior_k1
            .open_anchor_slot(1)
            .unwrap()
            .verify_against_commitment(2, 1, &old_k1_anchor, 1)
            .unwrap();

        // `[P1-6]`: Real threshold derivation & client decryption on replenished `slot_id = 7` of `k1`!
        let loaded_repl_k1 = v.load_cached_vetkd_share(2, &e2_reps[1].1.mpk).unwrap();
        let f_repl = ConsumedNonceFrame {
            kind: NonceTombstoneKind::VetKdSession,
            key_slot: ThresholdKeySlot::VetKd,
            epoch: 2,
            primary_id: 77,
            sub_slot: 3,
            bitmap: 7,
            key_id: k1,
            request_digest: [0x88; 32],
            binding_digest: [0x89; 32],
        };
        v.record_authorized(f_repl).await.unwrap();
        v.open_reserved_slot(&loaded_repl_k1, &f_repl).await.unwrap();
        let (tpk_repl, tsk_repl) = generate_transport_keypair(&mut rng);
        let ct_repl = qtn_core::pq_vetkd::vetkd_ibe_encrypt(
            &e2_reps[1].1.mpk,
            "chain:handover|repl",
            "slot7",
            b"replenished-k1-slot7-secret",
            &mut rng,
        );
        let repl_signers = [1u32, 2, 3];
        let (delta_repl, _) = run_quorum_distributed_sample_g(
            &e2_k1_committee,
            &repl_signers,
            77,
            7,
            "chain:handover|repl",
            "slot7",
            &mut rng,
        )
        .unwrap();
        let repl_versions: BTreeMap<(u32, u32), u64> = [(1, 2), (1, 3), (2, 3)]
            .into_iter()
            .map(|p| (p, 1u64))
            .collect();
        let repl_session = Session {
            chain: "handover",
            epoch: 2,
            sid: 77,
            use_index: 1,
            slot_id: 7,
            decision: [0x89; 32],
            request: [0x88; 32],
            signers: &repl_signers,
            master: &e2_reps[1].1.mpk,
            scope: "chain:handover|repl",
            identity: "slot7",
            ct: Some(&ct_repl),
            tpk: &tpk_repl,
            versions: &repl_versions,
        };
        let mut repl_keys = BTreeMap::new();
        let mut repl_anchors = BTreeMap::new();
        let mut repl_contribs = Vec::new();
        for &nid in &repl_signers {
            let sk_n = if nid == 1 {
                crate::mldsa_scheme::MlDsa65PrivateKey::from_seed_bytes(*v.data.auth_sk_seed)
            } else {
                crate::mldsa_scheme::MlDsa65PrivateKey::from_seed_bytes([nid as u8; 32])
            };
            repl_keys.insert(nid, *sk_n.raw_pk_bytes());
            let rep_ref: &ReplicaVetKdShare = if nid == 1 {
                &loaded_repl_k1
            } else {
                &e2_k1_committee[&nid]
            };
            repl_anchors.insert(
                nid,
                ByteArray::new(
                    e2_k1_committee[&nid]
                        .public_anchor
                        .anchor_commitment(2, nid)
                        .unwrap(),
                ),
            );
            repl_contribs.push(
                repl_session
                    .contribute(rep_ref, &delta_repl, sk_n.raw_sk_bytes())
                    .unwrap(),
            );
        }
        let repl_agg = repl_session
            .aggregate(&repl_contribs, &repl_keys, &repl_anchors)
            .unwrap();
        assert_eq!(
            qtn_core::pq_vetkd::client_decrypt_with_vetkd_share(
                &e2_reps[1].1.mpk,
                &tsk_repl,
                &ct_repl,
                &repl_agg,
            )
            .unwrap(),
            b"replenished-k1-slot7-secret"
        );
        eprintln!("vault_handover,3,4,1,{handover_ns},{}", contributions[0].proof.len());
        assert_eq!(
            session.aggregate(&contributions, &keys, &anchors).unwrap(),
            aggregate
        );
        let mut wrong_input = input.clone();
        wrong_input.identity.push('!');
        assert!(v
            .prove_disputed_derivation_post_delivery(
                &d,
                &wrong_input,
                session.master,
                &versions,
                &delta
            )
            .await
            .is_err());
        for (i, (kid, rep2)) in e2_reps.iter().enumerate() {
            let loaded = v.load_cached_vetkd_share(2, &rep2.mpk).unwrap();
            // Per-master lifetime use index (`sub_slot`) never resets across epochs,
            // while epoch-local `bitmap` (slot_id) resets cleanly to 0 in epoch 2.
            if i == 0 {
                let reused_use = ConsumedNonceFrame {
                    kind: NonceTombstoneKind::VetKdSession,
                    key_slot: ThresholdKeySlot::VetKd,
                    epoch: 2,
                    primary_id: 99,
                    sub_slot: 1,
                    bitmap: 0,
                    key_id: *kid,
                    request_digest: [0xEE; 32],
                    binding_digest: [0xEF; 32],
                };
                assert!(v.record_authorized(reused_use).await.is_err());
            }
            let f2 = ConsumedNonceFrame {
                kind: NonceTombstoneKind::VetKdSession,
                key_slot: ThresholdKeySlot::VetKd,
                epoch: 2,
                primary_id: 10 + i as u64,
                sub_slot: if i == 1 { 4 } else { 2 },
                bitmap: 0,
                key_id: *kid,
                request_digest: [0x60 + i as u8; 32],
                binding_digest: [0x70 + i as u8; 32],
            };
            v.record_authorized(f2).await.unwrap();
            v.open_reserved_slot(&loaded, &f2).await.unwrap();
        }

        // Once height > 150, `expire_imported_slots` reclaims the epoch-1 dispute binding!
        v.checkpoint(151, [151; 32], 0, [99; 32]).await.unwrap();
        assert_eq!(v.frame_binding(&e1_frame).unwrap(), None);
        v.retire_imported_vetkd_master(&k0, 151).await.unwrap();

        // Simulate an orphaned VSK1 chunk blob (e.g. from a mid-import or mid-rotation crash)
        // plus a stale prior-epoch HEADER; cold reopen MUST self-heal both automatically!
        v.write_slot_chunk_blob(1, 7, &[0xAB; 32], vec![0xDE, 0xAD, 0xBE, 0xEF])
            .await
            .unwrap();
        v.vetkd_slots
            .as_mut()
            .unwrap()
            .put(address(HEADER, 1, 0, &[0xAB; 32]), vec![0u8; 40]);
        v.sync_scoped().await.unwrap();
        drop(v);
        let mut v = IsolatedSignerVault::open_with_rounds(
            ctx.child("self_heal"),
            "handover",
            b"pass",
            50,
        )
        .await
        .unwrap();
        let healed_blobs = v
            .storage_ctx
            .scan(&v.slot_blob_partition)
            .await
            .unwrap();
        assert_eq!(
            healed_blobs.len(),
            3,
            "open must self-heal orphaned chunk blobs (only k1 chunk 0+1 & k2 chunk 0 remain)"
        );
        assert!(v
            .scoped_store()
            .unwrap()
            .get(&address(HEADER, 1, 0, &[0xAB; 32]))
            .is_none());

        // `erase_superseded` must also erase scoped headers & chunk blobs for the current epoch.
        v.erase_superseded(b"pass").await.unwrap();
        assert_eq!(
            v.storage_ctx
                .scan(&v.slot_blob_partition)
                .await
                .unwrap()
                .len(),
            0,
            "erase_superseded must unlink all scoped chunk blobs for the erased epoch"
        );
    });
}
