use super::*;

#[test]
fn multi_master_page_migration_expiry_and_retry() {
    let (data, rho, fixtures) = fixture_with_slots(1, 66);
    deterministic::Runner::seeded(602).start(|ctx| async move {
        let mut v = IsolatedSignerVault::create_with_rounds(
            ctx.child("create"),
            "pages",
            data,
            b"pass",
            50,
        )
        .await
        .unwrap();
        let (rep, f, b) = &fixtures[0];
        let k = f.key_id;
        let mut initial = rep.clone();
        initial.public_anchor.perturb_commitments.remove(&65);
        initial.public_anchor.pool_v_off_packed.remove(&65);
        initial.perturbation_pool.remove(&65);
        let root = initial.public_anchor.anchor_commitment(1, 1).unwrap();
        v.import_tkd_master(&k, &rho, &root, &initial)
            .await
            .unwrap();
        drop(initial);
        v.record_authorized(*f).await.unwrap();
        v.record_frame_binding(f, b).await.unwrap();
        // Restore the old single-index layout, then migrate through public reopen.
        let flat = encode_slot_index(&v.scoped_cache.slot_index[&(1, k)]).unwrap();
        let store = v.tkd_slots.as_mut().unwrap();
        for i in 0..2 {
            store.remove(&page_key(1, &k, i));
        }
        store.put(address(SLOT_INDEX, 1, 0, &k), flat);
        v.sync_scoped().await.unwrap();
        drop(v);
        let mut v =
            IsolatedSignerVault::open_with_rounds(ctx.child("upgrade"), "pages", b"pass", 50)
                .await
                .unwrap();
        let store = v.scoped_store().unwrap();
        assert!(store.get(&address(SLOT_INDEX, 1, 0, &k)).is_none());
        let tail = store.get(&page_key(1, &k, 1)).unwrap().clone();
        let start = std::time::Instant::now();
        v.expire_imported_slots(102, None).await.unwrap();
        let single_ns = start.elapsed().as_nanos();
        let store = v.scoped_store().unwrap();
        let changed = store.get(&page_key(1, &k, 0)).unwrap();
        assert_eq!(changed.len(), 8 + 63 * 20);
        assert_eq!(store.get(&page_key(1, &k, 1)), Some(&tail));
        assert!(v.latest_tkd_session(f).is_none());
        assert!(v.frame_binding(f).unwrap().is_none());
        assert!(v.record_frame_binding(f, b).await.is_err());
        assert!(v.is_tkd_session_consumed_for(&k, 1));
        assert!(v
            .record_authorized(ConsumedNonceFrame {
                bitmap: 1,
                sub_slot: 2,
                ..*f
            })
            .await
            .is_err());
        let mut candidate = rep.clone();
        candidate.public_anchor.perturb_commitments.remove(&0);
        candidate.public_anchor.pool_v_off_packed.remove(&0);
        candidate.perturbation_pool.remove(&0);
        let next_anchor = candidate.public_anchor.anchor_commitment(1, 1).unwrap();
        v.stage_imported_master_slots(&k, &rho, 65, 66, &next_anchor, [91; 32], &candidate)
            .await
            .unwrap();
        // One holder has a staged refill throughout these independently synced expiries.
        for slot in 1..=47u32 {
            let sid = u64::from(slot) + 1;
            let h = 103 + sid;
            let frame = ConsumedNonceFrame {
                primary_id: sid,
                sub_slot: slot + 1,
                bitmap: slot,
                ..*f
            };
            let binding = TkdDerivedBinding {
                slot_id: slot.into(),
                session_id: sid,
                retain_through: h - 1,
                ..b.clone()
            };
            v.record_authorized(frame).await.unwrap();
            v.record_frame_binding(&frame, &binding).await.unwrap();
            let start = std::time::Instant::now();
            v.expire_imported_slots(h, None).await.unwrap();
            let elapsed = start.elapsed().as_nanos();
            let written = v
                .scoped_store()
                .unwrap()
                .get(&page_key(1, &k, 0))
                .unwrap()
                .len();
            assert_eq!(written, 8 + (63 - slot as usize) * 20);
            eprintln!("staged_expiry,{slot},{elapsed},{written}");
        }
        v.expire_imported_slots(160, Some((k, 64))).await.unwrap();
        FAIL_CHUNK_REMOVAL.with(|flag| flag.set(true));
        v.expire_imported_slots(161 + rta_core::threshold::ATTEMPT_TTL, None)
            .await.unwrap();
        v.retry_slot_chunk_cleanup().await.unwrap();
        assert!(v.has_pending_slot_chunk_cleanup());
        FAIL_CHUNK_REMOVAL.with(|flag| flag.set(false));
        assert_eq!(v.slot_blob_names().await.unwrap().len(), 3);
        drop(v);
        let mut v =
            IsolatedSignerVault::open_with_rounds(ctx.child("retry"), "pages", b"pass", 50)
                .await
                .unwrap();
        assert_eq!(v.slot_blob_names().await.unwrap().len(), 2);
        assert!(v
            .accept_staged_master_pool(1, &k, &next_anchor)
            .await
            .unwrap());
        assert!(v.has_scoped_slot(1, 65, &k));
        assert!(v.is_tkd_session_consumed_for(&k, 1));
        assert!(!v.has_scoped_slot(1, 63, &k) && v.has_scoped_slot(1, 64, &k));
        assert!(v
            .record_authorized(ConsumedNonceFrame {
                bitmap: 64,
                sub_slot: 2,
                ..*f
            })
            .await
            .is_err());
        assert!(v
            .record_authorized(ConsumedNonceFrame {
                bitmap: 64,
                primary_id: 2,
                ..*f
            })
            .await
            .is_err());
        eprintln!("page_expiry,65,1,{single_ns},{}", 8 + 63 * 20);
    });
}

#[test]
fn chunk_cleanup_failure_never_stalls_checkpoint_or_reopen_and_rejects_tampered_expired_frame() {
    let (data, rho, fixtures) = fixture_with_slots(1, 2);
    deterministic::Runner::seeded(604).start(|ctx| async move {
        let mut v = IsolatedSignerVault::create_with_rounds(
            ctx.child("create"),
            "cleanup_resilience",
            data,
            b"pass",
            50,
        )
        .await
        .unwrap();
        let (rep, f, b) = &fixtures[0];
        let k = f.key_id;
        let root = rep.public_anchor.anchor_commitment(1, 1).unwrap();
        v.import_tkd_master(&k, &rho, &root, rep).await.unwrap();
        v.record_authorized(*f).await.unwrap();
        v.record_frame_binding(f, b).await.unwrap();
        let f2 = ConsumedNonceFrame {
            primary_id: 2,
            sub_slot: 2,
            bitmap: 1,
            ..*f
        };
        let b2 = TkdDerivedBinding {
            slot_id: 1,
            session_id: 2,
            retain_through: 101,
            ..b.clone()
        };
        v.record_authorized(f2).await.unwrap();
        v.record_frame_binding(&f2, &b2).await.unwrap();

        // Inject persistent unlink failure while checkpointing past expiry (empties chunk 0).
        // The checkpoint and watermark must still persist, and cold reopen must succeed.
        FAIL_CHUNK_REMOVAL.with(|flag| flag.set(true));
        v.checkpoint_master(102, [0xA5; 32], 2, 2, [0x33; 32], k.into())
            .await
            .unwrap();
        assert_eq!(
            v.verified_checkpoint().unwrap(),
            Some((102, [0xA5; 32], 0, [0x33; 32]))
        );
        assert!(v.has_pending_slot_chunk_cleanup());
        assert_eq!(v.slot_blob_names().await.unwrap().len(), 1);

        // Authentic expired frame reports Ok(None); tampered/non-canonical frames fail closed.
        assert!(v.frame_binding(f).unwrap().is_none());
        assert!(v
            .frame_binding(&ConsumedNonceFrame { bitmap: 99, ..*f })
            .is_err());
        assert!(v
            .frame_binding(&ConsumedNonceFrame { sub_slot: 99, ..*f })
            .is_err());
        assert!(v
            .frame_binding(&ConsumedNonceFrame { epoch: 9, ..*f })
            .is_err());
        assert!(v
            .frame_binding(&ConsumedNonceFrame {
                request_digest: [0; 32].into(),
                ..*f
            })
            .is_err());
        assert!(v
            .frame_binding(&ConsumedNonceFrame {
                binding_digest: [0; 32].into(),
                ..*f
            })
            .is_err());

        // Cold reopen with unlink still failing must succeed (never crash-loop dispute defense).
        drop(v);
        let mut v = IsolatedSignerVault::open_with_rounds(
            ctx.child("reopen_blocked"),
            "cleanup_resilience",
            b"pass",
            50,
        )
        .await
        .unwrap();
        assert!(v.has_pending_slot_chunk_cleanup());
        assert_eq!(v.slot_blob_names().await.unwrap().len(), 1);
        v.retry_slot_chunk_cleanup().await.unwrap();
        assert!(v.has_pending_slot_chunk_cleanup());

        // Once the filesystem glitch clears, maintenance retry removes the orphan chunk.
        FAIL_CHUNK_REMOVAL.with(|flag| flag.set(false));
        v.retry_slot_chunk_cleanup().await.unwrap();
        assert!(!v.has_pending_slot_chunk_cleanup());
        assert!(v.slot_blob_names().await.unwrap().is_empty());

        // Re-import into epoch 1 on a fresh vault and verify departed-signer erase prunes
        // closed deliveries even when chunk unlink fails, then retry_slot_chunk_cleanup clears disk.
        let (data2, rho2, fixtures2) = fixture_with_slots(1, 1);
        let mut v2 = IsolatedSignerVault::create_with_rounds(
            ctx.child("depart"),
            "cleanup_depart",
            data2,
            b"pass",
            50,
        )
        .await
        .unwrap();
        let (rep2, frame2, _) = &fixtures2[0];
        let k2 = frame2.key_id;
        let root2 = rep2.public_anchor.anchor_commitment(1, 1).unwrap();
        v2.import_tkd_master(&k2, &rho2, &root2, rep2)
            .await
            .unwrap();
        v2.record_authorized(*frame2).await.unwrap();
        assert!(!v2.journal_index.derived.is_empty());
        FAIL_CHUNK_REMOVAL.with(|flag| flag.set(true));
        v2.erase_superseded_with_dispute_unlinks(b"pass", &[])
            .await.unwrap();
        assert!(v2.journal_index.derived.is_empty());
        assert!(v2.has_pending_slot_chunk_cleanup());
        assert_eq!(v2.slot_blob_names().await.unwrap().len(), 1);
        FAIL_CHUNK_REMOVAL.with(|flag| flag.set(false));
        v2.retry_slot_chunk_cleanup().await.unwrap();
        assert!(!v2.has_pending_slot_chunk_cleanup());
        assert!(v2.slot_blob_names().await.unwrap().is_empty());
    });
}

#[test]
fn multi_master_streaming_replay_keeps_all_three_tombstones() {
    let (data, _, fixtures) = fixture(1);
    deterministic::Runner::seeded(603).start(|ctx| async move {
        let mut v = IsolatedSignerVault::create_with_rounds(
            ctx.child("history"),
            "stream",
            data,
            b"pass",
            50,
        )
        .await
        .unwrap();
        let f = fixtures[0].1;
        let mac_key = v.wal_frame_mac_key();
        let mut wal = v.take_wal().unwrap();
        // Synthetic expired history, without generating thousands of real slots.
        for i in 0..4096u32 {
            let row = ConsumedNonceFrame {
                primary_id: u64::from(i) + 1,
                sub_slot: i + 1,
                bitmap: i,
                ..f
            };
            let wire = WireNonceFrame::authenticated(row, &mac_key, wal.size());
            wal = wal.append(&wire).await.unwrap().0;
        }
        v.wal = Some(wal.sync().await.unwrap());
        drop(v);
        let start = std::time::Instant::now();
        let mut v =
            IsolatedSignerVault::open_with_rounds(ctx.child("replay"), "stream", b"pass", 50)
                .await
                .unwrap();
        let elapsed = start.elapsed().as_nanos();
        let i = &mut v.journal_index;
        assert_eq!(i.session_count, 4096);
        assert!(i.derived.is_empty() && i.epoch_slots.is_empty());
        assert_eq!(
            (i.sessions.len(), i.uses.len(), i.slots.len()),
            (65, 65, 64)
        );
        let fresh = ConsumedNonceFrame {
            primary_id: 5001,
            sub_slot: 5001,
            bitmap: 5000,
            ..f
        };
        for conflict in [
            ConsumedNonceFrame {
                primary_id: 1,
                ..fresh
            },
            ConsumedNonceFrame {
                sub_slot: 64,
                ..fresh
            },
            ConsumedNonceFrame {
                bitmap: 4095,
                ..fresh
            },
        ] {
            assert!(i.accept(conflict).is_err());
        }
        i.accept(fresh).unwrap();
        eprintln!("wal_replay,4096,{elapsed},194");
    });
}

#[test]
#[ignore = "machine-dependent sweep timings for the paper"]
fn scoped_retention_sweep_timings() {
    let (data, rho, fixtures) = fixture(1);
    deterministic::Runner::seeded(171).start(|ctx| async move {
        let mut vault = IsolatedSignerVault::create_with_rounds(
            ctx.child("sweep"),
            "retention",
            data,
            b"fixture",
            50,
        )
        .await
        .unwrap();
        let (rep, frame, binding) = &fixtures[0];
        let anchor = rep.public_anchor.anchor_commitment(1, 1).unwrap();
        vault
            .import_tkd_master(&frame.key_id, &rho, &anchor, rep)
            .await
            .unwrap();
        vault.record_authorized(*frame).await.unwrap();
        vault.record_frame_binding(frame, binding).await.unwrap();
        // A real observed prefix is already bound. Populate unrelated live in-memory
        // obligations outside the timer to isolate lookup cost from encryption and I/O.
        let unrelated = [0xA9; 32];
        let mut prior = 0;
        for count in [0u64, 1_000, 20_000] {
            for slot_id in prior..count {
                vault.scoped_cache.insert_binding(
                    address(BINDING, 1, slot_id, &unrelated),
                    BindingMeta {
                        epoch: 1,
                        master: unrelated,
                        slot_id,
                        retain_through: 101,
                        public_tpk_verified: false,
                    },
                );
            }
            prior = count;
            for batch in 0..=15 {
                let start = std::time::Instant::now();
                for _ in 0..32 {
                    vault
                        .expire_imported_slots(10, Some((frame.key_id, 1)))
                        .await
                        .unwrap();
                }
                let ns = start.elapsed().as_nanos();
                if batch != 0 {
                    eprintln!("sweep,{batch},{count},32,{ns}");
                }
            }
            assert_eq!(vault.scoped_cache.bindings.len(), count as usize + 1);
            assert!(vault.scoped_cache.observations.is_empty());
        }
    });
}

#[test]
fn multi_master_unsynced_tail_cannot_release_a_slot_or_erase_another_binding() {
    use commonware_runtime::deterministic::{FaultConfig, PartialWriteMode, WriteConfig};
    use commonware_utils::probability;
    let cfg = deterministic::Config::default()
        .with_seed(205)
        .with_storage_fault_config(FaultConfig::default().write(WriteConfig {
            failure_rate: probability!(0.0),
            retention_rate: probability!(0.45),
            mode: PartialWriteMode::Subset,
        }));
    let (data, rho, fixtures) = fixture(2);
    let ((first, binding, second), snapshot) = deterministic::Runner::new(cfg)
        .start_and_recover(|ctx| async move {
            let mut v = IsolatedSignerVault::create_with_rounds(
                ctx.child("writer"),
                "torn",
                data,
                b"pass",
                50,
            )
            .await
            .unwrap();
            for (rep, f, _) in &fixtures {
                let root = rep.public_anchor.anchor_commitment(1, 1).unwrap();
                v.import_tkd_master(&f.key_id, &rho, &root, rep)
                    .await
                    .unwrap();
            }
            let (_, f, b) = &fixtures[0];
            v.record_authorized(*f).await.unwrap();
            v.record_frame_binding(f, b).await.unwrap();
            let (other, tail, b2) = &fixtures[1];
            let loaded = v.load_cached_tkd_share(1, &other.mpk).unwrap();
            v.append_unsynced_frame_for_fault_test(*tail).await.unwrap();
            assert!(v.open_reserved_slot(&loaded, tail).await.is_err());
            assert!(v.record_frame_binding(tail, b2).await.is_err());
            (*f, b.clone(), *tail)
        });
    deterministic::Runner::from(snapshot).start(|ctx| async move {
        ctx.storage().set_config(FaultConfig::default());
        let mut v =
            IsolatedSignerVault::open_with_rounds(ctx.child("reader"), "torn", b"pass", 50)
                .await
                .unwrap();
        assert_eq!(v.frame_binding(&first).unwrap(), Some(binding));
        assert!(v.record_authorized(first).await.is_err());
        // A fully written unsynced frame might survive. In that case
        // burn it. An absent tail did not release anything before crash.
        if v.latest_tkd_session(&second).is_some() {
            assert!(v.record_authorized(second).await.is_err());
        } else {
            v.record_authorized(second).await.unwrap();
        }
        assert_eq!(v.frame_binding(&second).unwrap(), None);
    });
}

#[test]
fn multi_master_retention_is_inclusive_and_isolated_across_restart_and_epochs() {
    assert!(check_value_size(MAX_ENCRYPTED_VAULT_BYTES).is_ok());
    assert!(check_value_size(MAX_ENCRYPTED_VAULT_BYTES + 1).is_err());
    let (data, rho, mut fixtures) = fixture(3);
    fixtures[1].2.retain_through = 150;
    deterministic::Runner::seeded(148).start(|ctx| async move {
        let mut v = IsolatedSignerVault::create_with_rounds(
            ctx.child("writer"),
            "prune",
            data,
            b"pass",
            50,
        )
        .await
        .unwrap();
        for (i, (rep, f, b)) in fixtures.iter().enumerate() {
            let anchor = rep.public_anchor.anchor_commitment(1, 1).unwrap();
            v.import_tkd_master(&f.key_id, &rho, &anchor, rep)
                .await
                .unwrap();
            if i < 2 {
                v.record_authorized(*f).await.unwrap();
                v.record_frame_binding(f, b).await.unwrap();
            }
        }
        let (_, first, b) = &fixtures[0];
        let (_, other, longer) = &fixtures[1];
        let (_, skipped, _) = &fixtures[2];
        let scope = [52; 32];
        // Lifetime use is independent of the physical cursor. The third
        // key has no allocation in this epoch until the following block.
        for (f, used) in [(first, 1), (skipped, 0)] {
            v.checkpoint_master(40, [40; 32], 100, used, scope, ByteArray::new(f.key_id))
                .await
                .unwrap();
        }
        v.checkpoint_master(41, [41; 32], 101, 1, scope, ByteArray::new(skipped.key_id))
            .await
            .unwrap();
        drop(v);
        let mut v =
            IsolatedSignerVault::open_with_rounds(ctx.child("reader"), "prune", b"pass", 50)
                .await
                .unwrap();
        let ttl = rta_core::threshold::ATTEMPT_TTL;
        v.checkpoint(41 + ttl, [71; 32], 0, scope).await.unwrap();
        assert!(v.has_scoped_slot(1, 0, &skipped.key_id));
        v.checkpoint(42 + ttl, [72; 32], 0, scope).await.unwrap();
        assert!(!v.has_scoped_slot(1, 0, &skipped.key_id));
        v.checkpoint(101, [101; 32], 0, scope).await.unwrap();
        assert_eq!(v.frame_binding(first).unwrap().as_ref(), Some(b));
        assert!(v.has_scoped_slot(1, 0, &first.key_id));
        v.checkpoint(102, [102; 32], 0, scope).await.unwrap();
        drop(v);
        let mut v =
            IsolatedSignerVault::open_with_rounds(ctx.child("after"), "prune", b"pass", 50)
                .await
                .unwrap();
        assert!(!v.has_scoped_slot(1, 0, &first.key_id));
        assert!(v.frame_binding(first).unwrap().is_none());
        assert!(v.record_frame_binding(first, b).await.is_err());
        assert!(v.record_authorized(*first).await.is_err());
        assert_eq!(v.consumed_tkd_count(), 2);
        assert_eq!(v.frame_binding(other).unwrap().as_ref(), Some(longer));
        assert!(v.has_scoped_slot(1, 0, &other.key_id));

        // Simulate an old, unreshared header with its transport key gone.
        // The public rotation path still requires explicit reprovisioning.
        v.data.epoch = 2;
        v.data.kem_dk[0] ^= 1;
        assert_eq!(
            v.retire_imported_tkd_master(&other.key_id, 150)
                .await
                .unwrap_err(),
            "TKD_DISPUTE_RETENTION",
        );
        v.retire_imported_tkd_master(&other.key_id, 151)
            .await
            .unwrap();
        assert_eq!(
            v.check_master_live(&other.key_id).unwrap_err(),
            "MASTER_RETIRED"
        );
        assert!(!v.has_scoped_slot(1, 0, &other.key_id));
        let store = v.scoped_store().unwrap();
        assert!(store.get(&address(HEADER, 1, 0, &other.key_id)).is_none());
        assert!(store.get(&address(BINDING, 1, 1, &other.key_id)).is_none());
        assert!(store.get(&address(HEADER, 1, 0, &first.key_id)).is_some());
    });
}

#[test]
fn erased_epoch_recovery_drops_scoped_and_legacy_slots() {
    let (data, rho, fixtures) = fixture(1);
    deterministic::Runner::seeded(332).start(|ctx| async move {
        let mut v = IsolatedSignerVault::create_with_rounds(ctx, "erased", data, b"pass", 50)
            .await
            .unwrap();
        let (rep, frame, _) = &fixtures[0];
        let anchor = rep.public_anchor.anchor_commitment(1, 1).unwrap();
        v.import_tkd_master(&frame.key_id, &rho, &anchor, rep)
            .await
            .unwrap();
        let legacy = address(42, 1, 0, &[1; 32]);
        v.tkd_slots.as_mut().unwrap().put(legacy.clone(), vec![1]);
        v.sync_scoped().await.unwrap();
        assert!(v.has_scoped_masters().unwrap());
        v.data.kem_dk = ByteBuf::new();
        v.reconcile_scoped_storage_on_open().await.unwrap();
        assert!(!v.has_scoped_masters().unwrap());
        assert!(v.scoped_store().unwrap().get(&legacy).is_none());
        assert!(v.scoped_cache.slot_index.is_empty());
        assert!(v.slot_blob_names().await.unwrap().is_empty());
    });
}

#[test]
fn multi_master_one_vault_shared_wal_and_retirement() {
    let (data, rho, fixtures) = fixture(5);
    deterministic::Runner::seeded(147).start(|ctx| async move {
        let mut v = IsolatedSignerVault::create_with_rounds(
            ctx.child("writer"),
            "multi",
            data,
            b"pass",
            50,
        )
        .await
        .unwrap();
        for (i, (rep, f, b)) in fixtures.iter().enumerate() {
            let anchor = rep.public_anchor.anchor_commitment(1, 1).unwrap();
            assert!(v
                .import_tkd_master(&f.key_id, &rho, &[0; 32], rep)
                .await
                .is_err());
            v.import_tkd_master(&f.key_id, &rho, &anchor, rep)
                .await
                .unwrap();
            assert_eq!(v.imported_commitment(&f.key_id).unwrap(), anchor);
            v.checkpoint_master(
                42,
                [51; 32],
                (5 - i) as u64,
                1,
                [52; 32],
                ByteArray::new(f.key_id),
            )
            .await
            .unwrap();
            let loaded = v.load_cached_tkd_share(1, &rep.mpk).unwrap();
            let loaded_again = v.load_cached_tkd_share(1, &rep.mpk).unwrap();
            assert!(Arc::ptr_eq(&loaded, &loaded_again));
            assert!(v.open_reserved_slot(&loaded, f).await.is_err());
            assert!(v.record_frame_binding(f, b).await.is_err());
            v.record_authorized(*f).await.unwrap();
            v.open_reserved_slot(&loaded, f).await.unwrap();
            v.record_frame_binding(f, b).await.unwrap();
            assert!(v.is_tkd_session_consumed_for(&f.key_id, f.primary_id));
            assert_eq!(v.consumed_tkd_count(), i + 1);
        }
        assert!(!v.is_tkd_session_consumed(1));
        assert!(!v.is_tkd_session_consumed_for(&[99; 32], 1));
        drop(v);
        let mut v =
            IsolatedSignerVault::open_with_rounds(ctx.child("reader"), "multi", b"pass", 50)
                .await
                .unwrap();
        assert_eq!(v.wal_frame_count(), 5);
        assert_eq!(v.consumed_tkd_count(), 5);
        for (rep, f, b) in &fixtures {
            assert!(v.is_tkd_session_consumed_for(&f.key_id, f.primary_id));
            assert_eq!(v.frame_binding(f).unwrap().as_ref(), Some(b));
            let loaded = v.load_cached_tkd_share(1, &rep.mpk).unwrap();
            assert!(!loaded.has_available_slot(0));
            assert!(v.record_authorized(*f).await.is_err());
            let mut reuse = *f;
            reuse.primary_id = 2;
            assert!(v.record_authorized(reuse).await.is_err());
            reuse.sub_slot = 2;
            assert!(v.record_authorized(reuse).await.is_err());
            assert!(v
                .checkpoint_master(43, [53; 32], 0, 0, [52; 32], ByteArray::new(f.key_id))
                .await
                .is_err());
            assert!(v
                .retire_imported_tkd_master(&f.key_id, 101)
                .await
                .is_err());
        }
        let (first, f, _) = &fixtures[0];
        let binding_key = address(BINDING, f.epoch, f.primary_id, &f.key_id);
        let residual = v
            .scoped_runtime_store()
            .unwrap()
            .get(&binding_key)
            .unwrap()
            .clone();
        v.retire_imported_tkd_master(&f.key_id, 102)
            .await
            .unwrap();
        assert!(v.latest_tkd_session(f).is_none());
        assert!(v.is_tkd_session_consumed_for(&f.key_id, f.primary_id));
        drop(v);
        let mut v =
            IsolatedSignerVault::open_with_rounds(ctx.child("retired"), "multi", b"pass", 50)
                .await
                .unwrap();
        // Durable state between the static tombstone sync and the runtime deletion sync.
        v.scoped_runtime_meta
            .as_mut()
            .unwrap()
            .put(binding_key.clone(), residual);
        v.sync_scoped_runtime().await.unwrap();
        drop(v);
        let mut v = IsolatedSignerVault::open_with_rounds(
            ctx.child("after_tombstone"),
            "multi",
            b"pass",
            50,
        )
        .await
        .unwrap();
        assert!(v
            .scoped_runtime_store()
            .unwrap()
            .get(&binding_key)
            .is_none());
        assert!(v.load_cached_tkd_share(1, &first.mpk).is_err());
        assert_eq!(v.consumed_tkd_count(), 5);
        assert!(v.is_tkd_session_consumed_for(&f.key_id, f.primary_id));
        assert!(v
            .import_tkd_master(
                &f.key_id,
                &rho,
                &first.public_anchor.anchor_commitment(1, 1).unwrap(),
                first
            )
            .await
            .is_err());
        let (other, next, b) = &fixtures[1];
        assert!(v.load_cached_tkd_share(1, &other.mpk).is_ok());
        assert_eq!(v.frame_binding(next).unwrap().as_ref(), Some(b));
    });
}

#[test]
fn multi_master_chunked_blob_storage_65_slots_x_5_masters_and_cache() {
    // 5 masters × 65 slots = 325 encrypted slots (~26 MiB) stored strictly in on-disk
    // chunked blobs, never inside Metadata RAM!
    let (data, rho, fixtures) = fixture_with_slots(5, 65);
    deterministic::Runner::seeded(151).start(|ctx| async move {
        let mut v = IsolatedSignerVault::create_with_rounds(
            ctx.child("writer"),
            "chunked64",
            data,
            b"pass",
            50,
        )
        .await
        .unwrap();
        let started = std::time::Instant::now();
        for (rep, f, _) in &fixtures {
            let anchor = rep.public_anchor.anchor_commitment(1, 1).unwrap();
            v.import_tkd_master(&f.key_id, &rho, &anchor, rep)
                .await
                .unwrap();
        }
        let import_elapsed = started.elapsed();
        // Verify ZERO raw SLOT (tag=43) / BINDING / OBSERVED records live in `tkd_slots`
        // (hot-path BINDING & OBSERVED live strictly in the tiny `scoped_runtime_meta` partition!).
        let raw_slot_keys = v
            .scoped_store()
            .unwrap()
            .keys()
            .filter(|k| matches!(k.as_ref()[0], SLOT | BINDING | OBSERVED))
            .count();
        assert_eq!(raw_slot_keys, 0, "static slots & runtime metadata must stay separated");
        // Every master has a full chunk plus a separately addressable final slot.
        let blobs = v
            .storage_ctx
            .scan(&v.slot_blob_partition)
            .await
            .unwrap();
        assert_eq!(blobs.len(), 10);
        let mut sizes = [Vec::new(), Vec::new()];
        for name in blobs {
            let (_, chunk, _) = parse_slot_chunk_blob_name(&name).unwrap();
            let (_, size) = v
                .storage_ctx
                .open(&v.slot_blob_partition, &name)
                .await
                .unwrap();
            sizes[chunk as usize].push(size);
        }
        let max = *sizes[0].iter().max().unwrap();
        assert!(sizes[1].iter().all(|&size| size < max / 2));
        eprintln!(
            "vault_import,5,65,{},{},{}",
            import_elapsed.as_nanos(),
            max,
            sizes.iter().flatten().sum::<u64>()
        );

        // Exercise O(1) cache hits + random slot reads (0, 31, 63) across all 5 masters.
        for (i, (rep, f, _)) in fixtures.iter().enumerate() {
            let loaded1 = v.load_cached_tkd_share(1, &rep.mpk).unwrap();
            let loaded2 = v.load_cached_tkd_share(1, &rep.mpk).unwrap();
            assert!(Arc::ptr_eq(&loaded1, &loaded2));
            assert!(loaded1.has_available_slot(0));
            assert!(loaded1.has_available_slot(63));
            let slot_id = match i % 3 {
                0 => 0u32,
                1 => 31u32,
                _ => 64u32,
            };
            let frame = ConsumedNonceFrame {
                bitmap: slot_id,
                ..*f
            };
            v.record_authorized(frame).await.unwrap();
            assert!(!loaded1.has_available_slot(u64::from(slot_id)));
            v.open_reserved_slot(&loaded1, &frame).await.unwrap();
        }

        // Expire all 64 slots of master 0 via prefix observation + ATTEMPT_TTL and verify
        // its chunk blob is physically unlinked from storage!
        let k0 = fixtures[0].1.key_id;
        let scope = [77; 32];
        v.checkpoint_master(10, [10; 32], 64, 64, scope, ByteArray::new(k0))
            .await
            .unwrap();
        v.checkpoint(
            10 + rta_core::threshold::ATTEMPT_TTL + 1,
            [11; 32],
            0,
            scope,
        )
        .await
        .unwrap();
        assert!(!v.has_scoped_slot(1, 0, &k0));
        assert!(!v.has_scoped_slot(1, 63, &k0));
        let blobs_after = v
            .storage_ctx
            .scan(&v.slot_blob_partition)
            .await
            .unwrap();
        assert_eq!(blobs_after.len(), 9, "drained chunk blob must be unlinked");

        assert!(v.has_scoped_slot(1, 64, &k0));
        // Cold reopen preserves the unconsumed tail chunk and the four other masters.
        drop(v);
        let mut v = IsolatedSignerVault::open_with_rounds(
            ctx.child("reader"),
            "chunked64",
            b"pass",
            50,
        )
        .await
        .unwrap();
        assert!(!v.has_scoped_slot(1, 0, &k0));
        let (rep1, f1, _) = &fixtures[1];
        let loaded = v.load_cached_tkd_share(1, &rep1.mpk).unwrap();
        assert!(loaded.has_available_slot(62));
        let f_next = ConsumedNonceFrame {
            primary_id: 2,
            sub_slot: 2,
            bitmap: 62,
            ..*f1
        };
        v.record_authorized(f_next).await.unwrap();
        v.open_reserved_slot(&loaded, &f_next).await.unwrap();
    });
}

#[test]
fn scoped_vault_blocks_legacy_dkg_pool_and_unbacked_sessions() {
    let (data, rho, fixtures) = fixture(1);
    deterministic::Runner::seeded(149).start(|ctx| async move {
        let mut v = IsolatedSignerVault::create_with_rounds(
            ctx.child("writer"),
            "iso",
            data.clone(),
            b"pass",
            50,
        )
        .await
        .unwrap();
        let (rep, frame, _) = &fixtures[0];
        // Even an empty imported-mode vault must refuse unbacked TkdSession WAL writes.
        assert_eq!(
            v.record_authorized(*frame).await.unwrap_err(),
            "UNKNOWN_MASTER_OR_SLOT"
        );
        let anchor = rep.public_anchor.anchor_commitment(1, 1).unwrap();
        v.import_tkd_master(&frame.key_id, &rho, &anchor, rep)
            .await
            .unwrap();
        assert!(v.has_scoped_masters().unwrap());
        assert!(v.stage_pool(&data, b"pass", 1, 2, &[0; 32]).await.is_err());
        let mut legacy = data.clone();
        legacy.tkd_mp12_payload = Some(ByteBuf::from(
            try_replica_tkd_share_to_vault_bytes(rep)
                .unwrap()
                .to_vec(),
        ));
        assert!(v.install_dkg(legacy.clone(), b"pass").await.is_err());
        v.retire_imported_tkd_master(&frame.key_id, 200)
            .await
            .unwrap();
        // Even after all masters retire, RETIRED tombstones preserve scoped-vault isolation.
        assert!(v.has_scoped_masters().unwrap());
        assert!(v.stage_pool(&data, b"pass", 1, 2, &[0; 32]).await.is_err());
        assert!(v.install_dkg(legacy, b"pass").await.is_err());
        let mut other_master = *frame;
        other_master.key_id = [99; 32];
        assert_eq!(
            v.record_authorized(other_master).await.unwrap_err(),
            "UNKNOWN_MASTER_OR_SLOT"
        );
    });
}
