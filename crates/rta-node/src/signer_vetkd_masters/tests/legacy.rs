use super::*;

#[test]
fn legacy_k0_rotated_epoch_persists_and_reconciles_dispute_unlinks_on_cold_restart() {
    run_legacy_k0_recovery(false);
}

#[test]
fn legacy_k0_cold_restart_preserves_evidence_on_binding_error() {
    run_legacy_k0_recovery(true);
}

fn run_legacy_k0_recovery(incomplete_binding: bool) {
    use fips203::traits::KeyGen as _;
    use rta_core::pq_vetkd::{
        run_pq_vetkd_dkg_with_rho, try_replica_vetkd_share_to_vault_bytes,
    };

    let mut rng = rand_chacha::ChaCha20Rng::seed_from_u64(621);
    let books = setup_pairwise_prf_network(3, &mut rng);
    let (mpk, shares_e1) =
        run_pq_vetkd_dkg_with_rho(1, 2, &[1, 2, 3], 2, &books, [0x61; 32], &mut rng).unwrap();
    let (_, shares_e2) =
        run_pq_vetkd_dkg_with_rho(2, 2, &[1, 2, 3], 2, &books, [0x62; 32], &mut rng).unwrap();
    let k0 = mpk.master_key_id().unwrap();
    let payload_e1 = try_replica_vetkd_share_to_vault_bytes(&shares_e1[&1]).unwrap();
    let payload_e2 = try_replica_vetkd_share_to_vault_bytes(&shares_e2[&1]).unwrap();
    let data = SignerVaultData::generate_fresh_vetkd(
        1,
        1,
        payload_e1,
        books[&1].peer_seeds.clone(),
    );
    let (ek2, dk2) = fips203::ml_kem_768::KG::keygen_from_seed([0x71; 32], [0x72; 32]);
    let ek2_bytes = ek2.into_bytes();
    let dk2_bytes = zeroize::Zeroizing::new(dk2.into_bytes());

    deterministic::Runner::seeded(622).start(|ctx| async move {
        let mut v = IsolatedSignerVault::create_with_rounds(
            ctx.child("k0_rot_writer"),
            "rotated_k0_dispute_cleanup",
            data,
            b"pass",
            50,
        )
        .await
        .unwrap();
        assert!(!v.imported_mode());

        let mk_frame = |sid: u64, use_index: u32, slot_id: u32, tag: u8| ConsumedNonceFrame {
            kind: NonceTombstoneKind::VetKdSession,
            key_slot: ThresholdKeySlot::VetKd,
            epoch: 1,
            primary_id: sid,
            sub_slot: use_index,
            bitmap: slot_id,
            key_id: k0,
            request_digest: [tag; 32],
            binding_digest: [tag.wrapping_add(1); 32],
        };
        let f_durable = mk_frame(11, 1, 0, 0x10);
        let f_scan = mk_frame(12, 2, 1, 0x20);
        for f in [f_durable, f_scan] {
            v.record_authorized(f).await.unwrap();
            let binding = VetKdDerivedBinding {
                decision: f.binding_digest.into(),
                epoch: 1,
                session_id: f.primary_id,
                slot_id: u64::from(f.bitmap),
                delta_z_digest: [0x33; 32].into(),
                transcript_digest: [0x44; 32].into(),
                output_digest: [0x55; 32].into(),
                retain_through: 500,
                path: None,
                public_tpk_verified: false,
            };
            v.record_frame_binding(&f, &binding).await.unwrap();
            v.write_dispute_blob(DISPUTE_INPUT, &f, b"archived-dispute-input")
                .await
                .unwrap();
            v.write_dispute_blob(DISPUTE_PROOF, &f, b"archived-dispute-proof")
                .await
                .unwrap();
        }

        if incomplete_binding {
            let mut meta = v.take_vault_meta().unwrap();
            let key = IsolatedSignerVault::<deterministic::Context>::vetkd_binding_meta_key(
                f_durable.primary_id,
            );
            let mut bytes = meta.get(&key).unwrap().clone();
            bytes.truncate(1);
            meta.put(key, bytes);
            v.vault_meta = Some(meta.sync().await.unwrap());
            let partition = v.slot_blob_partition.clone();
            let before: BTreeSet<_> = ctx.scan(&partition).await.unwrap().into_iter().collect();
            assert_eq!(before.len(), 4);
            drop(v);
            let error = IsolatedSignerVault::open_with_rounds(
                ctx.child("damaged_binding"),
                "rotated_k0_dispute_cleanup",
                b"pass",
                50,
            )
            .await
            .err()
            .expect("unreadable live binding must stop recovery");
            assert!(error.contains("decode VetKdDerivedBinding"), "{error}");
            let after: BTreeSet<_> = ctx.scan(&partition).await.unwrap().into_iter().collect();
            assert_eq!(after, before);
            return;
        }

        // Rotate legacy `K_0` vault `epoch 1 -> 2` while retaining a new-epoch `K_0` payload
        // (`imported_mode()` remains `false`!). Stage ONLY `f_durable` in `PENDING_DISPUTE_UNLINKS_KEY`
        // and deliberately skip calling `flush_pending_dispute_unlinks` before cold restart to
        // simulate a crash / `Job::Discard` right after epoch cutover; leave `f_scan` unstaged
        // to also verify legacy `K_0` cold-start blob reconciliation!
        v.install_rotation_with_dispute_unlinks(
            2,
            Vec::new(),
            Vec::new(),
            Some(ByteBuf::from(payload_e2.to_vec())),
            [0x88; 32],
            books[&1].peer_seeds.clone(),
            ek2_bytes,
            dk2_bytes,
            None,
            b"pass",
            &[f_durable],
        )
        .await
        .unwrap();
        assert_eq!(v.data.epoch, 2);
        assert!(!v.imported_mode());
        assert!(
            v.has_pending_dispute_unlinks(),
            "P2-6: pending dispute unlink marker must be persisted atomically with epoch rotation"
        );
        assert!(v.read_dispute_blob(DISPUTE_INPUT, &f_durable).await.is_ok());
        assert!(v.read_dispute_blob(DISPUTE_INPUT, &f_scan).await.is_ok());
        drop(v);

        // Cold restart of the legacy `K_0` epoch-2 vault MUST drain `PENDING_DISPUTE_UNLINKS_KEY`,
        // unlink BOTH prior-epoch `DISPUTE_INPUT` blobs, clear the metadata marker, and strictly
        // preserve both archived `DISPUTE_PROOF` blobs!
        let v2 = IsolatedSignerVault::open_with_rounds(
            ctx.child("k0_rot_reopen"),
            "rotated_k0_dispute_cleanup",
            b"pass",
            50,
        )
        .await
        .unwrap();
        assert_eq!(v2.data.epoch, 2);
        assert!(!v2.imported_mode());
        assert!(
            !v2.has_pending_dispute_unlinks(),
            "P2-6: cold restart must flush and clear persisted pending dispute unlinks"
        );
        assert!(
            v2.read_dispute_blob(DISPUTE_INPUT, &f_durable).await.is_err(),
            "P2-6: durable pending dispute input must be unlinked on cold restart"
        );
        assert!(
            v2.read_dispute_blob(DISPUTE_INPUT, &f_scan).await.is_err(),
            "P2-6: legacy K_0 rotated vault cold restart must reconcile prior-epoch DISPUTE_INPUT"
        );
        assert!(
            v2.read_dispute_blob(DISPUTE_PROOF, &f_durable).await.is_ok(),
            "P2-6: archived DISPUTE_PROOF must be preserved on cold restart"
        );
        assert!(
            v2.read_dispute_blob(DISPUTE_PROOF, &f_scan).await.is_ok(),
            "P2-6: archived DISPUTE_PROOF must be preserved on cold restart"
        );
    });
}

#[test]
fn multi_master_cold_restart_tolerates_shared_sid_between_legacy_k0_and_orphan_scoped_blob() {
    check_legacy_shared_sid_recovery(false);
}

#[test]
fn legacy_k0_cross_linked_decision_preserves_archived_evidence() {
    check_legacy_shared_sid_recovery(true);
}

#[test]
fn shared_sid_first_load_of_imported_master_after_legacy_rotation() {
    check_old_vault_upgrade(true, false);
}

#[test]
fn standalone_legacy_binding_without_owner_survives_scoped_sid_reuse() {
    check_old_vault_upgrade(false, false);
}

#[test]
fn standalone_legacy_binding_with_owner_survives_scoped_sid_reuse() {
    check_old_vault_upgrade(false, true);
}

fn check_old_vault_upgrade(reserved: bool, header_has_owner: bool) {
    let (mut data, rho, mut fixtures) = fixture(1);
    let (old, k0, b0) = fixtures.pop().unwrap();
    let mut payload = try_replica_vetkd_share_to_vault_bytes(&old).unwrap();
    if !header_has_owner {
        let mut header: cbor2::Value = cbor2::from_slice(&payload).unwrap();
        let cbor2::Value::Map(fields) = &mut header else {
            panic!("expected a vault map")
        };
        fields.retain(|(key, _)| key != &cbor2::Value::from(10u8));
        payload = Zeroizing::new(cbor2::to_canonical_vec(&header).unwrap());
    }
    data.vetkd_mp12_payload = Some(ByteBuf::from(std::mem::take(&mut *payload)));
    let mut rng = rand_chacha::ChaCha20Rng::seed_from_u64(633);
    let books = setup_pairwise_prf_network(3, &mut rng);
    let (mpk, shares) =
        run_pq_vetkd_dkg_with_rho(2, 2, &[1, 2, 3], 2, &books, rho, &mut rng).unwrap();
    let k1 = ConsumedNonceFrame {
        key_id: mpk.master_key_id().unwrap(),
        epoch: 2,
        binding_digest: [0x72; 32],
        ..k0
    };
    assert_ne!(k0.key_id, k1.key_id);
    let (ek, dk) = ml_kem_768::KG::keygen_from_seed([0x71; 32], [0x72; 32]);
    deterministic::Runner::seeded(634).start(|ctx| async move {
        let mut v = IsolatedSignerVault::create_with_rounds(
            ctx.child("legacy"),
            "load_shared_sid",
            data,
            b"pass",
            50,
        )
        .await
        .unwrap();
        if reserved {
            v.record_authorized(k0).await.unwrap();
        } else {
            // Metadata alone has no authority to retire the physical slot.
            let expired = VetKdDerivedBinding {
                session_id: 99,
                retain_through: 1,
                ..b0.clone()
            };
            v.record_vetkd_derived_binding(&expired).await.unwrap();
            v.checkpoint(2, [0x50; 32], 0, [0x44; 32]).await.unwrap();
            assert!(v.read_legacy_binding(99).unwrap().is_none());
            assert!(v.has_slot_record(&old, b0.slot_id));
        }
        v.record_vetkd_derived_binding(&b0).await.unwrap();
        assert_eq!(
            v.stored_legacy_owner(b0.session_id).unwrap(),
            (reserved || header_has_owner).then_some(k0.key_id)
        );
        // The old public writer and the immediately following first load must agree.
        let share = v.load_cached_vetkd_share(1, &old.mpk).unwrap();
        assert_eq!(
            share
                .runtime_slots
                .lock()
                .unwrap()
                .consumed_slots
                .contains_key(&b0.slot_id),
            reserved
        );
        if reserved {
            v.write_dispute_blob(DISPUTE_PROOF, &k0, b"retained K0 proof")
                .await
                .unwrap();
        } else {
            assert!(v
                .preserve_dispute_proofs(&BTreeMap::new())
                .await
                .unwrap()
                .is_empty());
        }
        v.rotate_epoch(
            2,
            vec![],
            vec![],
            [0x66; 32],
            books[&1].peer_seeds.clone(),
            ek.into_bytes(),
            Zeroizing::new(dk.into_bytes()),
            b"pass",
        )
        .await
        .unwrap();
        let anchor = shares[&1].public_anchor.anchor_commitment(2, 1).unwrap();
        v.import_vetkd_master(&k1.key_id, &rho, &anchor, &shares[&1])
            .await
            .unwrap();
        v.record_authorized(k1).await.unwrap();
        v.write_dispute_blob(DISPUTE_INPUT, &k1, b"unfinished K1 input")
            .await
            .unwrap();
        if !header_has_owner {
            // Pre-owner versions persisted no sidecar. The old header is gone at cutover.
            let mut meta = v.take_vault_meta().unwrap();
            meta.remove(&U64::new(VETKD_BINDING_OWNER_PREFIX, b0.session_id));
            v.vault_meta = Some(meta.sync().await.unwrap());
        }
        drop(v);

        let mut v = IsolatedSignerVault::open_with_rounds(
            ctx.child("restart"),
            "load_shared_sid",
            b"pass",
            50,
        )
        .await
        .unwrap();
        let loaded = v
            .load_cached_vetkd_share_for_anchor(2, &mpk, Some(&anchor))
            .unwrap();
        assert!(!loaded.has_available_slot(0));
        assert!(v.frame_binding(&k1).unwrap().is_none());
        assert_eq!(
            v.load_vetkd_derived_binding(b0.session_id, &b0.decision)
                .unwrap()
                .as_ref(),
            Some(&b0)
        );
        if reserved {
            assert_eq!(v.frame_binding(&k0).unwrap().as_ref(), Some(&b0));
        }
        assert!(v.read_dispute_blob(DISPUTE_INPUT, &k1).await.is_err());
        if reserved {
            assert_eq!(
                &*v.read_dispute_blob(DISPUTE_PROOF, &k0).await.unwrap(),
                b"retained K0 proof"
            );
        }
        let b1 = VetKdDerivedBinding {
            decision: k1.binding_digest.into(),
            epoch: 2,
            retain_through: 200,
            ..b0.clone()
        };
        v.record_frame_binding(&k1, &b1).await.unwrap();
        v.write_dispute_blob(DISPUTE_PROOF, &k1, b"retained K1 proof")
            .await
            .unwrap();
        v.checkpoint(102, [0x55; 32], 0, [0x44; 32]).await.unwrap();
        assert!(v.read_legacy_binding(b0.session_id).unwrap().is_none());
        assert_eq!(v.frame_binding(&k1).unwrap().as_ref(), Some(&b1));
        assert_eq!(
            &*v.read_dispute_blob(DISPUTE_PROOF, &k1).await.unwrap(),
            b"retained K1 proof"
        );
    });
}

#[test]
fn legacy_header_owner_tracks_a_replaced_generation() {
    let (mut data, rho, mut fixtures) = fixture(1);
    let (old, f0, b0) = fixtures.pop().unwrap();
    let mut raw = try_replica_vetkd_share_to_vault_bytes(&old).unwrap();
    data.vetkd_mp12_payload = Some(ByteBuf::from(std::mem::take(&mut *raw)));
    let mut rng = rand_chacha::ChaCha20Rng::seed_from_u64(639);
    let books = setup_pairwise_prf_network(3, &mut rng);
    let (mpk, replicas) =
        run_pq_vetkd_dkg_with_rho(2, 2, &[1, 2, 3], 1, &books, rho, &mut rng).unwrap();
    let id = mpk.master_key_id().unwrap();
    assert_ne!(f0.key_id, id);
    let mut next = try_replica_vetkd_share_to_vault_bytes(&replicas[&1]).unwrap();
    let (ek, dk) = ml_kem_768::KG::keygen_from_seed([0x75; 32], [0x76; 32]);
    deterministic::Runner::seeded(639).start(|ctx| async move {
        let mut v = IsolatedSignerVault::create_with_rounds(
            ctx.child("first"),
            "new-owner",
            data,
            b"pass",
            50,
        )
        .await
        .unwrap();
        v.record_vetkd_derived_binding(&b0).await.unwrap();
        let reads = LEGACY_HEADER_READS.get();
        v.install_rotation(
            2,
            vec![],
            vec![],
            Some(ByteBuf::from(std::mem::take(&mut *next))),
            [0x66; 32],
            books[&1].peer_seeds.clone(),
            ek.into_bytes(),
            Zeroizing::new(dk.into_bytes()),
            None,
            b"pass",
        )
        .await
        .unwrap();
        let b1 = VetKdDerivedBinding {
            epoch: 2,
            session_id: 2,
            ..b0.clone()
        };
        v.record_vetkd_derived_binding(&b1).await.unwrap();
        assert_eq!(LEGACY_HEADER_READS.get(), reads + 1);
        assert_eq!(
            v.stored_legacy_owner(b0.session_id).unwrap(),
            Some(f0.key_id)
        );
        assert_eq!(v.stored_legacy_owner(b1.session_id).unwrap(), Some(id));
        drop(v);
        let v = IsolatedSignerVault::open_with_rounds(
            ctx.child("reopened"),
            "new-owner",
            b"pass",
            50,
        )
        .await
        .unwrap();
        assert_eq!(v.epoch_legacy_owner(2), Some(id));
        assert_eq!(
            v.stored_legacy_owner(b0.session_id).unwrap(),
            Some(f0.key_id)
        );
    });
}

#[test]
fn mixed_legacy_and_scoped_expiry_finishes_before_checkpoint_despite_failed_unlink() {
    let (data, rho, keys) = fixture(2);
    deterministic::Runner::seeded(656).start(|ctx| async move {
        let mut v = IsolatedSignerVault::create_with_rounds(
            ctx.child("writer"),
            "mixed-expiry",
            data,
            b"pass",
            50,
        )
        .await
        .unwrap();
        let (_, first, binding) = &keys[0];
        let legacy = ConsumedNonceFrame {
            primary_id: 7,
            ..*first
        };
        let old_binding = VetKdDerivedBinding {
            session_id: 7,
            ..binding.clone()
        };
        // Persist the layout written by a legacy holder before it switched to scoped custody.
        v.append_and_sync_frame(legacy).await.unwrap();
        v.write_legacy_binding(&old_binding, Some(legacy.key_id))
            .await
            .unwrap();
        v.write_dispute_blob(DISPUTE_PROOF, &legacy, b"retained evidence")
            .await
            .unwrap();
        drop(v);
        let mut v = IsolatedSignerVault::open_with_rounds(
            ctx.child("migrated"), "mixed-expiry", b"pass", 50,
        ).await.unwrap();
        assert_eq!(v.find_legacy_reservation(&old_binding).unwrap(), Some(legacy));
        let (rep, scoped, binding) = &keys[1];
        let anchor = rep.public_anchor.anchor_commitment(1, 1).unwrap();
        v.import_vetkd_master(&scoped.key_id, &rho, &anchor, rep)
            .await
            .unwrap();
        v.record_authorized(*scoped).await.unwrap();
        v.record_frame_binding(scoped, binding).await.unwrap();

        v.checkpoint(101, [1; 32], 0, [7; 32]).await.unwrap();
        assert!(v.read_legacy_binding(7).unwrap().is_some());
        FAIL_CHUNK_REMOVAL.with(|flag| flag.set(true));
        v.checkpoint(102, [2; 32], 0, [7; 32]).await.unwrap();
        assert_eq!(v.verified_checkpoint().unwrap().unwrap().0, 102);
        assert!(v.has_pending_slot_chunk_cleanup());
        assert!(v.read_legacy_binding(7).unwrap().is_none());
        assert!(v.stored_legacy_owner(7).unwrap().is_none());
        assert!(v.read_dispute_blob(DISPUTE_PROOF, &legacy).await.is_err());
        assert!(v.frame_binding(scoped).unwrap().is_none());
        drop(v);
        let mut v =
            IsolatedSignerVault::open_with_rounds(ctx.child("reader"), "mixed-expiry", b"pass", 50)
                .await
                .unwrap();
        assert!(v.read_legacy_binding(7).unwrap().is_none());
        FAIL_CHUNK_REMOVAL.with(|flag| flag.set(false));
        v.checkpoint(102, [2; 32], 0, [7; 32]).await.unwrap();
        assert!(v.slot_blob_names().await.unwrap().is_empty());
    });
}

#[test]
fn standalone_legacy_binding_expires_independently_of_scoped_evidence_in_same_epoch() {
    let (data, rho, fixtures) = fixture(2);
    deterministic::Runner::seeded(636).start(|ctx| async move {
        let mut v = IsolatedSignerVault::create_with_rounds(
            ctx.child("writer"),
            "standalone-scope",
            data,
            b"pass",
            50,
        )
        .await
        .unwrap();
        let (_, legacy, b0) = &fixtures[0];
        let (rep, scoped, template) = &fixtures[1];
        let b1 = VetKdDerivedBinding {
            retain_through: 200,
            ..template.clone()
        };
        v.write_legacy_binding(b0, Some(legacy.key_id))
            .await
            .unwrap();
        let anchor = rep.public_anchor.anchor_commitment(1, 1).unwrap();
        v.import_vetkd_master(&scoped.key_id, &rho, &anchor, rep)
            .await
            .unwrap();
        v.record_authorized(*scoped).await.unwrap();
        v.record_frame_binding(scoped, &b1).await.unwrap();
        v.write_dispute_blob(DISPUTE_PROOF, scoped, b"scoped evidence")
            .await
            .unwrap();
        drop(v);
        let mut v = IsolatedSignerVault::open_with_rounds(
            ctx.child("reader"),
            "standalone-scope",
            b"pass",
            50,
        )
        .await
        .unwrap();
        v.checkpoint(102, [0x55; 32], 0, [0x44; 32]).await.unwrap();
        assert!(v.read_legacy_binding(b0.session_id).unwrap().is_none());
        assert_eq!(v.frame_binding(scoped).unwrap().as_ref(), Some(&b1));
        assert_eq!(
            &*v.read_dispute_blob(DISPUTE_PROOF, scoped).await.unwrap(),
            b"scoped evidence"
        );

        // A legacy file in the standalone record's own namespace still needs attribution.
        v.write_legacy_binding(b0, Some(legacy.key_id))
            .await
            .unwrap();
        v.write_dispute_blob(DISPUTE_PROOF, legacy, b"unattributed evidence")
            .await
            .unwrap();
        assert!(v
            .checkpoint(103, [0x56; 32], 0, [0x44; 32])
            .await
            .unwrap_err()
            .contains("OWNER_AMBIGUOUS"));
        assert!(v.read_legacy_binding(b0.session_id).unwrap().is_some());
        assert_eq!(
            &*v.read_dispute_blob(DISPUTE_PROOF, legacy).await.unwrap(),
            b"unattributed evidence"
        );
    });
}

#[test]
fn headerless_binding_migration_indexes_only_requested_sessions_in_one_wal_pass() {
    let frame = ConsumedNonceFrame {
        kind: NonceTombstoneKind::VetKdSession,
        key_slot: ThresholdKeySlot::VetKd,
        epoch: 1,
        primary_id: 1,
        sub_slot: 1,
        bitmap: 0,
        key_id: [1; 32],
        request_digest: [2; 32],
        binding_digest: [3; 32],
    };
    let frames: Vec<_> = (1u32..=4096)
        .map(|id| ConsumedNonceFrame {
            primary_id: u64::from(id),
            sub_slot: id,
            bitmap: id - 1,
            ..frame
        })
        .collect();
    let wanted: BTreeMap<_, _> = (1..=4096)
        .step_by(4)
        .map(|sid| (sid, (1, sid - 1)))
        .collect();
    let mut visits = 0;
    let unkeyed = BTreeMap::new();
    let owners =
        unique_wal_owners(&wanted, &unkeyed, frames.iter().inspect(|_| visits += 1)).unwrap();
    assert_eq!(visits, frames.len());
    assert_eq!(owners.len(), wanted.len());
    assert!(wanted.keys().all(|sid| owners[sid] == frame.key_id));
    let different_epoch = ConsumedNonceFrame {
        epoch: 2,
        key_id: [8; 32],
        ..frame
    };
    let different_slot = ConsumedNonceFrame {
        bitmap: 2,
        key_id: [9; 32],
        ..frame
    };
    assert_eq!(
        unique_wal_owners(
            &wanted,
            &BTreeMap::from([(frame.primary_id, 3)]),
            frames.iter().chain([&different_epoch, &different_slot])
        )
        .unwrap(),
        owners
    );
    let second = ConsumedNonceFrame {
        key_id: [9; 32],
        ..frame
    };
    let error =
        unique_wal_owners(&wanted, &unkeyed, frames.iter().chain([&second])).unwrap_err();
    assert!(error.contains("OWNER_AMBIGUOUS"), "{error}");
    let error = unique_wal_owners(
        &wanted,
        &BTreeMap::from([(frame.primary_id, frame.epoch)]),
        frames.iter(),
    )
    .unwrap_err();
    assert!(error.contains("OWNER_AMBIGUOUS"), "{error}");
}

#[test]
fn headerless_binding_migration_commits_only_unambiguous_owners_before_cleanup() {
    for shared in [false, true] {
        deterministic::Runner::seeded(635).start(|ctx| async move {
            let (mut data, _, mut fixtures) = fixture_with_slots(1, 16);
            let (replica, base, binding_template) = fixtures.pop().unwrap();
            let mut payload = try_replica_vetkd_share_to_vault_bytes(&replica).unwrap();
            data.vetkd_mp12_payload = Some(ByteBuf::from(std::mem::take(&mut *payload)));
            let mut v = IsolatedSignerVault::create_with_rounds(
                ctx.child("writer"),
                "archived_owners",
                data,
                b"pass",
                50,
            )
            .await
            .unwrap();
            let reads = LEGACY_HEADER_READS.get();
            let mut frames = Vec::new();
            for id in 1u32..=16 {
                let frame = ConsumedNonceFrame {
                    primary_id: u64::from(id),
                    sub_slot: id,
                    bitmap: id - 1,
                    binding_digest: [id as u8; 32],
                    ..base
                };
                let binding = VetKdDerivedBinding {
                    session_id: frame.primary_id,
                    slot_id: u64::from(frame.bitmap),
                    decision: frame.binding_digest.into(),
                    retain_through: 150,
                    ..binding_template.clone()
                };
                v.record_authorized(frame).await.unwrap();
                if id % 2 == 0 {
                    v.record_vetkd_derived_binding(&binding).await.unwrap();
                } else {
                    v.record_frame_binding(&frame, &binding).await.unwrap();
                }
                v.write_dispute_blob(DISPUTE_PROOF, &frame, b"evidence")
                    .await
                    .unwrap();
                frames.push(frame);
            }
            assert_eq!(
                LEGACY_HEADER_READS.get(),
                reads,
                "binding writes traversed the epoch header again"
            );
            if shared {
                let other = ConsumedNonceFrame {
                    key_id: [9; 32],
                    binding_digest: [0x99; 32],
                    ..frames[0]
                };
                v.record_authorized(other).await.unwrap();
                v.write_dispute_blob(DISPUTE_PROOF, &other, b"evidence")
                    .await
                    .unwrap();
            }

            // Simulate upgrade from a writer that stored only the legacy bindings,
            // after normal retirement has erased the authenticated epoch header.
            v.erase_superseded(b"pass").await.unwrap();
            assert!(v.data.vetkd_mp12_payload.is_none());
            let mut meta = v.take_vault_meta().unwrap();
            for frame in &frames {
                meta.remove(&U64::new(VETKD_BINDING_OWNER_PREFIX, frame.primary_id));
            }
            v.vault_meta = Some(meta.sync().await.unwrap());
            let partition = v.slot_blob_partition.clone();
            let before = ctx
                .scan(&partition)
                .await
                .unwrap()
                .into_iter()
                .collect::<BTreeSet<_>>();
            drop(v);
            let result = IsolatedSignerVault::open_with_rounds(
                ctx.child("reader"),
                "archived_owners",
                b"pass",
                50,
            )
            .await;
            if shared {
                assert!(result
                    .err()
                    .unwrap()
                    .contains("VETKD_LEGACY_BINDING_OWNER_AMBIGUOUS"));
                let after = ctx
                    .scan(&partition)
                    .await
                    .unwrap()
                    .into_iter()
                    .collect::<BTreeSet<_>>();
                assert_eq!(after, before);
            } else {
                let mut v = result.unwrap();
                for frame in &frames {
                    assert!(v.frame_binding(frame).unwrap().is_some());
                    assert_eq!(
                        &*v.read_dispute_blob(DISPUTE_PROOF, frame).await.unwrap(),
                        b"evidence"
                    );
                }
                // The original public metadata API also allowed standalone records without
                // a keyed WAL reservation. They can expire once there is no dispute file.
                let mut standalone = v.frame_binding(&frames[0]).unwrap().unwrap();
                standalone.session_id = 99;
                v.record_vetkd_derived_binding(&standalone).await.unwrap();
                v.checkpoint(151, [0x55; 32], 0, [0x44; 32]).await.unwrap();
                assert!(v.read_legacy_binding(99).unwrap().is_none());
            }
        });
    }
}

fn check_legacy_shared_sid_recovery(cross_link: bool) {
    use rta_core::pq_vetkd::{
        run_pq_vetkd_dkg_with_rho, try_replica_vetkd_share_to_vault_bytes,
    };

    let mut rng = rand_chacha::ChaCha20Rng::seed_from_u64(631);
    let books = setup_pairwise_prf_network(3, &mut rng);
    let (mpk, shares) =
        run_pq_vetkd_dkg_with_rho(1, 2, &[1, 2, 3], 2, &books, [0x71; 32], &mut rng).unwrap();
    let k0 = mpk.master_key_id().unwrap();
    let k1 = [0x99u8; 32];
    assert_ne!(k0, k1);
    let payload = try_replica_vetkd_share_to_vault_bytes(&shares[&1]).unwrap();
    let data =
        SignerVaultData::generate_fresh_vetkd(1, 1, payload, books[&1].peer_seeds.clone());

    deterministic::Runner::seeded(632).start(|ctx| async move {
        let mut v = IsolatedSignerVault::create_with_rounds(
            ctx.child("shared_sid_writer"),
            "shared_sid_open",
            data,
            b"pass",
            50,
        )
        .await
        .unwrap();

        // 1. Legacy `K_0` derives `sid = 1` with decision `D_0`, persisting its legacy
        //    `vault_meta[sid = 1]` binding and archived `DISPUTE_PROOF(1, 1, K_0)`.
        let f_k0 = ConsumedNonceFrame {
            kind: NonceTombstoneKind::VetKdSession,
            key_slot: ThresholdKeySlot::VetKd,
            epoch: 1,
            primary_id: 1,
            sub_slot: 1,
            bitmap: 0,
            key_id: k0,
            request_digest: [0x11; 32],
            binding_digest: [0x22; 32],
        };
        v.record_authorized(f_k0).await.unwrap();
        let b_k0 = VetKdDerivedBinding {
            decision: f_k0.binding_digest.into(),
            epoch: 1,
            session_id: 1,
            slot_id: 0,
            delta_z_digest: [0x33; 32].into(),
            transcript_digest: [0x44; 32].into(),
            output_digest: [0x55; 32].into(),
            retain_through: 500,
            path: None,
            public_tpk_verified: false,
        };
        v.record_frame_binding(&f_k0, &b_k0).await.unwrap();
        v.write_dispute_blob(DISPUTE_PROOF, &f_k0, b"k0-retained-proof")
            .await
            .unwrap();

        // 2. Scoped master `K_1` reuses `sid = 1` with decision `D_1 != D_0`, recording its
        //    WAL entry and `DISPUTE_INPUT(1, 1, K_1)`, while its scoped `BINDING` is absent
        //    (e.g. expired or crashed before binding write).
        let f_k1 = ConsumedNonceFrame {
            kind: NonceTombstoneKind::VetKdSession,
            key_slot: ThresholdKeySlot::VetKd,
            epoch: 1,
            primary_id: 1,
            sub_slot: 1,
            bitmap: 0,
            key_id: k1,
            request_digest: [0x61; 32],
            binding_digest: [0x72; 32],
        };
        v.record_authorized(f_k1).await.unwrap();
        v.write_dispute_blob(DISPUTE_INPUT, &f_k1, b"k1-orphan-input")
            .await
            .unwrap();
        // An older vault has only the session-keyed record. Its authenticated K0
        // header independently identifies the owner even though both WAL slots match.
        let owner_key = U64::new(VETKD_BINDING_OWNER_PREFIX, f_k0.primary_id);
        let mut meta = v.take_vault_meta().unwrap();
        assert_eq!(meta.get(&owner_key).unwrap().as_slice(), k0);
        meta.remove(&owner_key);
        v.vault_meta = Some(meta.sync().await.unwrap());
        drop(v);

        // Cold restart MUST succeed (never brick on `VETKD_DERIVED_BINDING_CONFLICT`),
        // cleanly remove orphan `K_1` blob, and preserve `K_0`'s retained proof!
        let mut v2 = IsolatedSignerVault::open_with_rounds(
            ctx.child("shared_sid_reopen"),
            "shared_sid_open",
            b"pass",
            50,
        )
        .await
        .unwrap();
        assert!(
            v2.read_dispute_blob(DISPUTE_INPUT, &f_k1).await.is_err(),
            "orphan scoped K_1 dispute blob must be removed on open"
        );
        assert!(
            v2.read_dispute_blob(DISPUTE_PROOF, &f_k0).await.is_ok(),
            "retained legacy K_0 dispute proof must remain intact"
        );
        assert_eq!(
            v2.vault_meta
                .as_ref()
                .unwrap()
                .get(&owner_key)
                .unwrap()
                .as_slice(),
            k0
        );

        // Both an unknown decision and the other master's real decision conflict with K0.
        let mut tampered = b_k0;
        tampered.decision = if cross_link {
            f_k1.binding_digest
        } else {
            [0xFF; 32]
        }
        .into();
        v2.write_dispute_blob(DISPUTE_INPUT, &f_k0, b"retained K0 input")
            .await
            .unwrap();
        let mut meta = v2.take_vault_meta().unwrap();
        meta.put(
            IsolatedSignerVault::<deterministic::Context>::vetkd_binding_meta_key(1),
            cbor2::to_canonical_vec(&tampered).unwrap(),
        );
        v2.vault_meta = Some(meta.sync().await.unwrap());
        let partition = v2.slot_blob_partition.clone();
        let before: BTreeSet<_> = ctx.scan(&partition).await.unwrap().into_iter().collect();
        drop(v2);

        let err = IsolatedSignerVault::open_with_rounds(
            ctx.child("tampered_decision_reopen"),
            "shared_sid_open",
            b"pass",
            50,
        )
        .await
        .err()
        .expect("a decision inconsistent with the independent K0 reservation must fail closed");
        assert!(err.contains("VETKD_DERIVED_BINDING_CONFLICT"), "{err}");
        let after: BTreeSet<_> = ctx.scan(&partition).await.unwrap().into_iter().collect();
        assert_eq!(after, before);
    });
}
