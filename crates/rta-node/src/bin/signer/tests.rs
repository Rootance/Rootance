use super::*;
use std::os::unix::fs::PermissionsExt;

#[test]
fn vault_lock_is_exclusive_and_released_on_close() {
    let dir = std::env::temp_dir().join(format!("rta-vault-lock-{}", std::process::id()));
    ensure_secure_vault_dir(&dir, true).unwrap();
    let holder = lock_vault(&dir, true).unwrap();
    assert!(lock_vault(&dir, false)
        .unwrap_err()
        .contains("SIGNER_VAULT_BUSY"));
    drop(holder);
    drop(lock_vault(&dir, true).unwrap());
    std::fs::write(dir.join("existing"), b"keep").unwrap();
    assert!(ensure_secure_vault_dir(&dir, true).is_err());
    drop(lock_vault(&dir, false).unwrap());
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn mesh_timeouts_rotate_only_the_missing_holder() {
    let mut health = TkdHealth::default();
    let ids: Vec<_> = (1..=9).collect();
    let errors = ids
        .iter()
        .filter(|&&id| id != 5)
        .map(|&id| {
            (
                id,
                Reply::Refused {
                    reason: if id < 5 {
                        "mpc peer [5]: inbound connection timeout"
                    } else {
                        "mpc peer 5: connection timeout"
                    }
                    .into(),
                },
            )
        })
        .collect::<Vec<_>>();
    health.observe(&ids, &errors);
    assert_eq!(health.excluded.keys().copied().collect::<Vec<_>>(), vec![5]);
    assert!(!health.candidates(1..=13, 9, 1)[..9].contains(&5));
}

#[test]
fn rotation_defers_assigned_workers_and_isolates_missing_master() {
    let mut rotation = RotationTracker {
        epoch: Some(3),
        ..Default::default()
    };
    let key = Id::new([7; 32]);
    let mut workers = Workers::new();
    let (send, recv) = mpsc::channel();
    workers.insert(
        1,
        DriverWorker::mock(move |_| {
            recv.recv_timeout(Duration::from_secs(3)).unwrap();
            Ok(Reply::ScopedMaintenance {
                node: 1,
                epoch: 3,
                missing_masters: [key].into(),
            })
        }),
    );
    rotation.poll(&mut workers, true).unwrap();
    let roster = BTreeSet::from([1u32]);
    let mut order = serde_json::json!({"active_signers": [1], "key_id": hex::encode([8; 32])});
    assert!(rotation.order_waits(&order, 1, Some(&roster)));
    let path = std::env::temp_dir().join(format!("rta-wait-{}.cbor", std::process::id()));
    let mut health = TkdHealth::default();
    assert!(pending_command(
        &mut workers,
        &mut health,
        &path,
        10,
        1,
        0,
        Some(Id::new([1; 32])),
        &order,
        &rotation,
        None,
    )
    .unwrap_err()
    .contains("reconciling"));
    assert!(!path.exists() && health.excluded.is_empty());
    rotation.pending.get_mut(&1).unwrap().warn_after = Instant::now();
    rotation.poll(&mut workers, false).unwrap();
    assert!(rotation.pending.contains_key(&1));
    send.send(()).unwrap();
    let deadline = Instant::now() + Duration::from_secs(3);
    while !rotation.pending.is_empty() {
        rotation.poll(&mut workers, false).unwrap();
        assert!(Instant::now() < deadline);
        std::thread::yield_now();
    }
    assert!(rotation.confirmed.contains_key(&1));
    assert!(!rotation.order_waits(&order, 1, Some(&roster)));
    // Erased ex-roster workers in `confirmed` must not count toward `threshold`.
    rotation.confirmed.insert(99, 999);
    let unassigned = serde_json::json!({"key_id": hex::encode([8; 32])});
    assert!(rotation.order_waits(&unassigned, 2, Some(&roster)));
    rotation.confirmed.remove(&99);
    order["key_id"] = hex::encode(*key).into();
    assert!(rotation.order_waits(&order, 1, Some(&roster)));
    rotation.maintenance.get_mut(&1).unwrap().0 = Instant::now();
    rotation.schedule_maintenance();
    assert!(!rotation.confirmed.contains_key(&1));
    // After a maintenance worker completes, `next_maintenance` enforces a cluster cooldown
    // so `all_reconciled` is guaranteed at least one scheduling window before the next pass.
    rotation.confirmed.insert(2, 2);
    rotation.maintenance.insert(2, (Instant::now(), BTreeSet::new()));
    rotation.next_maintenance = Some(Instant::now() + Duration::from_secs(2));
    rotation.schedule_maintenance();
    assert!(rotation.confirmed.contains_key(&2));
}

#[test]
fn rotation_tracks_late_members_and_retries_only_refusals() {
    let mut rotation = RotationTracker::default();
    let mut workers = Workers::new();
    for node in 1..=4 {
        let mut calls = 0;
        workers.insert(
            node,
            DriverWorker::mock(move |job| {
                assert!(matches!(job, Job::ReconcileRotation));
                calls += 1;
                if node == 4 && calls == 1 {
                    return Ok(Reply::Refused {
                        reason: "busy".into(),
                    });
                }
                if node == 3 {
                    std::thread::sleep(Duration::from_millis(20));
                }
                assert!(calls <= if node == 4 { 2 } else { 1 });
                Ok(Reply::Status {
                    node,
                    height: 1,
                    consumed: 0,
                })
            }),
        );
    }
    let deadline = Instant::now() + Duration::from_secs(2);
    for expected in [3, 4] {
        loop {
            rotation.poll(&mut workers, true).unwrap();
            if rotation.pending.is_empty() && rotation.confirmed.len() == expected {
                break;
            }
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(workers.len(), 4);
        rotation.backoff.clear();
    }
}

#[test]
fn multi_peer_reports_count_each_selected_reporter_once() {
    let ids: Vec<_> = (1..=9).collect();
    let refused = |node, reason: &str| {
        (
            node,
            Reply::Refused {
                reason: reason.into(),
            },
        )
    };
    let mut health = TkdHealth::default();
    let mut replies: Vec<_> = (1..=4)
        .map(|id| refused(id, "mpc peer [5, 8, 8, 42]: inbound connection timeout"))
        .collect();
    replies.extend([6, 7, 9].map(|id| refused(id, "mpc peer 5: connection timeout")));
    // A peer error from 5 or 8 does not by itself identify the failed node.
    replies.push(refused(5, "mpc peer 5: connection timeout"));
    replies.push(refused(8, "mpc peer 8: connection timeout"));
    health.observe(&ids, &replies);
    assert_eq!(health.excluded.keys().copied().collect::<Vec<_>>(), vec![5]);
    let next = [1, 2, 3, 4, 6, 7, 8, 9, 10];
    let replies = next.map(|id| refused(id, "mpc peer [8]: inbound connection timeout"));
    health.observe(&next, &replies);
    assert_eq!(
        health.excluded.keys().copied().collect::<Vec<_>>(),
        vec![5, 8]
    );

    let mut health = TkdHealth::default();
    let replies: Vec<_> = (1..=7)
        .map(|id| refused(id, "mpc peer [8, 9]: inbound connection timeout"))
        // Neither target has a local failure. Only the independent lists
        // above can cause both cooldowns in this round.
        .chain([8, 9].map(|id| refused(id, "mpc peer []: connection timeout")))
        .collect();
    health.observe(&ids, &replies);
    assert_eq!(
        health.excluded.keys().copied().collect::<Vec<_>>(),
        vec![8, 9]
    );
    let retry = health.candidates(1..=13, 9, 1);
    assert!(retry[..9].iter().all(|id| !matches!(id, 8 | 9)));
    assert!(retry[..9].iter().filter(|&&id| id >= 10).count() >= 2);

    // Missing replies and local failures are actionable even when many
    // peers were affected, without cooling down the reporting holders.
    let mut health = TkdHealth::default();
    let replies: Vec<_> = (1..=4)
        .map(|id| refused(id, "mpc peer [5, 8]: inbound connection timeout"))
        .chain([6, 7, 9].map(|id| refused(id, "mpc peer 5: connection timeout")))
        .chain([refused(8, "no available slot")])
        .collect();
    health.observe(&ids, &replies);
    assert_eq!(
        health.excluded.keys().copied().collect::<Vec<_>>(),
        vec![5, 8]
    );
}

#[test]
fn orders_harvest_preparation_once_and_cancel_unfinished_or_changed_groups() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let calls = Arc::new(AtomicUsize::new(0));
    let cancelled = Arc::new(AtomicUsize::new(0));
    let mode = Arc::new(AtomicUsize::new(0));
    let mut workers = Workers::new();
    let digest = Id::new([42; 32]);
    for node in 1..=4 {
        let child = Command::new(std::env::current_exe().unwrap())
            .arg("--list")
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        let (requests, rx) = mpsc::sync_channel::<Arc<Vec<u8>>>(1);
        let (tx, replies) = mpsc::sync_channel(1);
        let (calls, cancelled, mode) = (calls.clone(), cancelled.clone(), mode.clone());
        std::thread::spawn(move || {
            while let Ok(frame) = rx.recv() {
                let raw = worker_rpc::read_frame(&mut frame.as_slice())
                    .unwrap()
                    .unwrap();
                let job = rta_zk::threshold::decode(&raw, worker_rpc::MAX_JOB).unwrap();
                let reply = match job {
                    Job::PrepareSampleG { signers, .. } if signers.is_empty() => {
                        cancelled.fetch_add(1, Ordering::SeqCst);
                        Reply::Discarded
                    }
                    Job::PrepareSampleG { signers, .. } => {
                        assert!(signers.contains(&node));
                        calls.fetch_add(1, Ordering::SeqCst);
                        match mode.load(Ordering::SeqCst) {
                            0 => Reply::SampleGPreparation { prepared: None },
                            2 if node == 2 => Reply::Refused {
                                reason: "unavailable".into(),
                            },
                            _ => Reply::SampleGPreparation {
                                prepared: Some(digest),
                            },
                        }
                    }
                    Job::Refill { capacity: 0, .. } => Reply::Discarded,
                    Job::Refill { finish: false, .. } => Reply::Refilling { pool_ready: false },
                    _ => panic!("unexpected job during preparation"),
                };
                if tx.send(Ok(reply)).is_err() {
                    break;
                }
            }
        });
        workers.insert(
            node,
            DriverWorker {
                child,
                auth: None,
                requests,
                replies,
                discard_next_reply: false,
            },
        );
    }
    let mut health = TkdHealth::default();
    health.precompute(&mut workers, 3, None);
    assert!(health.latest_prepared().is_none());
    mode.store(1, Ordering::SeqCst);
    assert_eq!(
        health.take_preparation(&mut workers, &[1, 2, 3]),
        Some(digest)
    );
    assert_eq!(health.take_preparation(&mut workers, &[1, 2, 3]), None);
    assert_eq!(calls.load(Ordering::SeqCst), 6);
    assert_eq!(cancelled.load(Ordering::SeqCst), 0);

    health.next_prepare = None;
    health.precompute(&mut workers, 4, None);
    assert_eq!(
        health.take_preparation(&mut workers, &[1, 2, 3, 4]),
        Some(digest)
    );
    assert_eq!(calls.load(Ordering::SeqCst), 10);
    mode.store(0, Ordering::SeqCst);
    for ids in [[1, 2, 3], [1, 2, 4]] {
        health.next_prepare = None;
        health.subset_cursor = 0;
        health.precompute(&mut workers, 3, None);
        assert_eq!(health.take_preparation(&mut workers, &ids), None);
        assert!(!health.has_inflight_preparation());
    }
    // The two consumed sequences are also cancelled before another preparation starts.
    assert_eq!(cancelled.load(Ordering::SeqCst), 13);
    assert_eq!(calls.load(Ordering::SeqCst), 19);

    // A failed preflight rotates to a healthy spare after a short delay.
    mode.store(2, Ordering::SeqCst);
    health.next_prepare = None;
    health.subset_cursor = 0;
    health.precompute(&mut workers, 3, None);
    assert_eq!(health.excluded.keys().copied().collect::<Vec<_>>(), vec![2]);
    assert!(health.next_prepare.unwrap() <= Instant::now() + Duration::from_secs(2));
    health.next_prepare = None;
    health.precompute(&mut workers, 3, None);
    assert_eq!(health.latest_prepared(), Some(digest));

    let mut pool = PoolScheduler::default();
    let dir = std::env::temp_dir().join(format!("rta-refill-test-{}", std::process::id()));
    // Fewer than `threshold` live holders (`4 < 5`) cannot start a refill and preserve warm slots.
    pool.poll(
        &mut workers,
        &mut health,
        &(1..=5).collect(),
        5,
        &dir,
        1,
        64,
        32,
        None,
        "127.0.0.1:9",
        "/rpc/beacon/op",
    );
    assert!(!pool.is_in_flight() && health.latest_prepared() == Some(digest));
    // `m-of-n` (`4-of-5` with node 5 offline and `threshold = 4`) starts concurrently while
    // preserving the ready warm `SampleG` slot on the session-multiplexed mesh.
    pool.backoff.clear();
    pool.poll(
        &mut workers,
        &mut health,
        &(1..=5).collect(),
        4,
        &dir,
        1,
        64,
        32,
        None,
        "127.0.0.1:9",
        "/rpc/beacon/op",
    );
    assert!(pool.is_in_flight() && health.latest_prepared() == Some(digest));
    assert_eq!(pool.active_participants(), Some(&[1, 2, 3, 4][..]));
    pool.poll(
        &mut workers,
        &mut health,
        &(1..=5).collect(),
        4,
        &dir,
        1,
        64,
        32,
        None,
        "127.0.0.1:9",
        "/rpc/beacon/op",
    );
    assert!(pool.is_in_flight());
    pool.cancel(&mut workers);
    assert!(!pool.is_in_flight());
}

#[test]
fn tkd_cooldown_avoids_failed_middle_holder() {
    let mut h = TkdHealth::default();
    assert_eq!(
        &h.candidates(1..=13, 9, 1)[..9],
        &[5, 6, 7, 8, 9, 10, 11, 12, 13]
    );
    h.exclude(5);
    for attempt in 1..5 {
        assert!(!h.candidates(1..=13, 9, attempt)[..9].contains(&5));
    }
    assert!(h.candidates(1..=9, 9, 1)[..9].contains(&5));
}

#[test]
fn driver_reselects_before_authorization_on_exit_and_empty_inventory() {
    // Exercise the same framed job queue as a real worker. One channel
    // closes, one holder refuses, and the others approve the final set.
    let mut workers = Workers::new();
    for node in 1..=5 {
        let child = Command::new(std::env::current_exe().unwrap())
            .arg("--list")
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        let (requests, rx) = mpsc::sync_channel::<Arc<Vec<u8>>>(1);
        let (tx, replies) = mpsc::sync_channel(1);
        if node == 1 {
            drop(rx);
        } else {
            std::thread::spawn(move || {
                while let Ok(bytes) = rx.recv() {
                    let raw = worker_rpc::read_frame(&mut bytes.as_slice())
                        .unwrap()
                        .unwrap();
                    let Job::ApproveDerivation { call_id, signers } =
                        rta_zk::threshold::decode(&raw, worker_rpc::MAX_JOB).unwrap()
                    else {
                        panic!("cannot consume a session during selection")
                    };
                    assert_eq!(call_id, 8);
                    let reply = if node == 2 {
                        Reply::Refused {
                            reason: "no available slot".into(),
                        }
                    } else {
                        Reply::Vote {
                            node,
                            digest: Id::new([signers[0] as u8; 32]),
                            signature: vec![signers[0] as u8].into(),
                        }
                    };
                    if tx.send(Ok(reply)).is_err() {
                        break;
                    }
                }
            });
        }
        workers.insert(
            node,
            DriverWorker {
                auth: None,
                child,
                requests,
                replies,
                discard_next_reply: false,
            },
        );
    }
    let Action::AuthorizeTkdAttempt { signers, votes } =
        approve_derivation(&mut workers, &mut TkdHealth::default(), 8, 3, 0, None, |_| true)
            .unwrap()
    else {
        panic!("missing proposal")
    };
    assert_eq!(signers, [3, 4, 5]);
    assert!(votes.values().all(|v| v.as_slice() == [3]));
}

#[test]
fn missing_pool_slot_isolates_master_without_global_health_exclusion() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let k1 = Id::new([0x11; 32]);
    let k2 = Id::new([0x22; 32]);
    let node2_k1_probes = Arc::new(AtomicUsize::new(0));
    let mut workers = Workers::new();
    for node in 1..=4 {
        let probes = node2_k1_probes.clone();
        workers.insert(
            node,
            DriverWorker::mock(move |job| {
                let Job::ApproveDerivation { call_id, signers } = job else {
                    panic!("unexpected job");
                };
                // Node 2 missed slot 64 on K_1 and holds subsequent slots and K_2.
                if node == 2 && call_id < 12 {
                    probes.fetch_add(1, Ordering::SeqCst);
                    return Ok(Reply::Refused {
                        reason: "TKD_PERTURBATION_POOL_EXHAUSTED: local vault missing slot_id=64"
                            .into(),
                    });
                }
                Ok(Reply::Vote {
                    node,
                    digest: Id::new([signers[0] as u8; 32]),
                    signature: vec![signers[0] as u8].into(),
                })
            }),
        );
    }

    let mut health = TkdHealth::default();
    // 1. Node 2 reports missing slot 64 on K_1. The driver selects [1, 3, 4]
    //    and records just that slot without globally cooling down node 2.
    let Action::AuthorizeTkdAttempt { signers, .. } =
        approve_derivation(&mut workers, &mut health, 10, 3, 0, Some((Some(k1), 64)), |_| true)
            .unwrap()
    else {
        panic!("expected K_1 approval");
    };
    assert_eq!(signers, [1, 3, 4]);
    assert!(health.excluded.is_empty(), "lagging m-of-n holder must not enter global cooldown");
    assert!(health.is_missing_pool_slot(Some(k1), 2, 64));
    assert_eq!(node2_k1_probes.load(Ordering::SeqCst), 1);

    // 2. Another authorization for the same slot skips node 2 on the first probe.
    let Action::AuthorizeTkdAttempt { signers: signers2, .. } =
        approve_derivation(&mut workers, &mut health, 11, 3, 0, Some((Some(k1), 64)), |_| true)
            .unwrap()
    else {
        panic!("expected cached K_1 approval");
    };
    assert_eq!(signers2, [1, 3, 4]);
    assert_eq!(node2_k1_probes.load(Ordering::SeqCst), 1);

    // 3. An order on K_2 can still use node 2 even at the same slot ID.
    let Action::AuthorizeTkdAttempt { signers: signers_k2, .. } =
        approve_derivation(&mut workers, &mut health, 20, 3, 1, Some((Some(k2), 64)), |_| true)
            .unwrap()
    else {
        panic!("expected K_2 approval");
    };
    assert!(signers_k2.contains(&2), "healthy holder must still serve K_2: {signers_k2:?}");

    // 4. Once the cursor advances, node 2 may serve the already-refilled slot 65.
    //    Capacity need not change between these orders.
    let Action::AuthorizeTkdAttempt { signers: next_signers, .. } =
        approve_derivation(&mut workers, &mut health, 12, 3, 0, Some((Some(k1), 65)), |_| true)
            .unwrap()
    else {
        panic!("expected next K_1 approval");
    };
    assert_eq!(next_signers, [1, 2, 3]);
    assert!(!health.is_missing_pool_slot(Some(k1), 2, 65));
}

#[test]
fn outbox_replays_exact_bytes_without_new_worker_calls() {
    let dir = std::env::temp_dir().join(format!(
        "rta-driver-{}-{}",
        std::process::id(),
        rta_core::clock::unix_now_ms()
    ));
    std::fs::create_dir(&dir).unwrap();
    let path = dir.join("call-42-a1.cbor");
    let cmd = ThresholdCommand {
        call_id: 42,
        action: Action::AuthorizeTkdAttempt {
            signers: vec![1, 2, 3],
            votes: BTreeMap::new(),
        },
    };
    let bytes = cbor2::to_canonical_vec(&cmd).unwrap();
    save_driver_command(&path, &bytes).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    let mut workers = Workers::new();
    for _ in 0..2 {
        assert_eq!(
            pending_command(
                &mut workers,
                &mut TkdHealth::default(),
                &path,
                42,
                3,
                1,
                None,
                &json!({}),
                &RotationTracker::default(),
                None,
            )
            .unwrap(),
            bytes
        );
    }
    save_driver_command(&path, &[]).unwrap();
    assert!(pending_command(
        &mut workers,
        &mut TkdHealth::default(),
        &path,
        42,
        3,
        1,
        Some(Id::new([5; 32])),
        &json!({}),
        &RotationTracker::default(),
        None,
    )
    .unwrap_err()
    .contains("close quorum"));
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn passphrase_file_enforces_0600_and_trims_trailing_newline() {
    let path = std::env::temp_dir().join(format!(
        "rta-signer-pwd-test-{}-{}",
        std::process::id(),
        rta_core::clock::unix_now_ms()
    ));
    std::fs::write(&path, b"battery-staple-secret\r\n").unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    let err = read_passphrase_from_file(&path).unwrap_err();
    assert!(
        err.contains("SECURITY_BOUNDARY"),
        "world-readable passphrase file must be rejected: {err}"
    );

    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let ok = read_passphrase_from_file(&path).unwrap();
    assert_eq!(ok.as_slice(), b"battery-staple-secret");
    let _ = std::fs::remove_file(&path);
}

#[test]
fn disconnected_worker_preserves_staged_dispute_and_per_master_proposal_tags() {
    let dir = std::env::temp_dir().join(format!(
        "rta-signer-dispute-gc-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    // `[P2-6]`: Even if worker 2 is temporarily disconnected (`workers` empty), an already-staged
    // `dispute-<anchor>-2.cbor` for an open challenge MUST stay in `active` (not GC'd), whereas
    // already-proven worker 1's file is NOT in `active` and gets cleaned up!
    let anchor_hex = hex::encode([0xAB; 32]);
    let staged_n1 = dir.join(format!("dispute-{anchor_hex}-1.cbor"));
    let staged_n2 = dir.join(format!("dispute-{anchor_hex}-2.cbor"));
    save_driver_command(&staged_n1, b"proven-node-1").unwrap();
    save_driver_command(&staged_n2, b"pending-operator-submit-node-2").unwrap();

    let configured: std::collections::BTreeSet<u32> = [1, 2, 3].into_iter().collect();
    let challenges = vec![json!({
        "delivery_anchor_hex": anchor_hex,
        "response_deadline_height": 500,
        "signers": [1, 2],
        "proven_signers": [1],
    })];
    let mut active = std::collections::BTreeSet::new();
    let work = collect_active_challenge_disputes(&dir, 200, &challenges, &configured, &mut active);
    assert_eq!(work.len(), 1);
    assert_eq!(work[0].2, 2);
    assert!(
        active.contains(&staged_n2),
        "staged dispute file for temporarily disconnected worker 2 must remain protected from GC"
    );
    assert!(
        !active.contains(&staged_n1),
        "already-proven worker 1 dispute file should be eligible for GC"
    );

    // `[P1-5]`: Per-master `pool_capacity` invalidates stale proposals for replenished `K_1`
    // without invalidating `K_2` or legacy `K_0`.
    let k1_hex = hex::encode([0x11; 32]);
    let k2_hex = hex::encode([0x22; 32]);
    let ord_k1_pre = json!({ "key_id": k1_hex, "pool_capacity": 64 });
    let ord_k1_post = json!({ "key_id": k1_hex, "pool_capacity": 96 });
    let ord_k2 = json!({ "key_id": k2_hex, "pool_capacity": 64 });
    let tag_k1_pre = order_proposal_cache_tag(&ord_k1_pre, 0, 2, 64, None);
    let tag_k1_post = order_proposal_cache_tag(&ord_k1_post, 0, 2, 64, None);
    let tag_k2 = order_proposal_cache_tag(&ord_k2, 0, 2, 64, None);
    assert_ne!(tag_k1_pre, tag_k1_post);
    assert_ne!(tag_k1_pre, tag_k2);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn take_preparation_skips_non_matching_front_slot_and_queues_orphan_cleanup() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let batch_digest = Id::new([0x7A; 32]);
    let old_digest = Id::new([0x33; 32]);
    let cancels = Arc::new(AtomicUsize::new(0));
    let mut workers = Workers::new();
    for node in 1..=4 {
        let cancels_ref = cancels.clone();
        workers.insert(
            node,
            DriverWorker::mock(move |job| match job {
                Job::PrepareSampleG { signers, seq, .. } if signers.is_empty() => {
                    assert_eq!(seq, 2);
                    cancels_ref.fetch_add(1, Ordering::SeqCst);
                    Ok(Reply::SampleGPreparation { prepared: None })
                }
                Job::PrepareSampleG { signers, seq, batch } => {
                    assert_eq!((signers.as_slice(), seq, batch), (&[1, 2, 3, 4][..], 2, 2));
                    Ok(Reply::SampleGPreparation {
                        prepared: Some(batch_digest),
                    })
                }
                _ => panic!("unexpected worker job"),
            }),
        );
    }

    let grp_123: Vec<_> = [1u32, 2, 3]
        .into_iter()
        .map(|id| (id, workers[&id].child.id()))
        .collect();
    let grp_all: Vec<_> = [1u32, 2, 3, 4]
        .into_iter()
        .map(|id| (id, workers[&id].child.id()))
        .collect();

    let mut health = TkdHealth::default();
    // Front ready slot covers `[1, 2, 3]` only; trailing in-flight batch (`seq = 2, batch = 2`) covers `[1, 2, 3, 4]`.
    health.warm.push_back(WarmSampleGSlot {
        group: grp_123,
        seq: 1,
        batch: 1,
        digest: Some(old_digest),
    });
    health.warm.push_back(WarmSampleGSlot {
        group: grp_all,
        seq: 2,
        batch: 2,
        digest: None,
    });

    // Requesting `[1, 2, 4]` MUST return slot 0 of `seq = 2` (NOT `old_digest` at the front of `warm`!).
    let expected_s0 = Id::new(rta_core::mp12_mpc::sample_g_batch_slot_digest(*batch_digest, 0));
    let expected_s1 = Id::new(rta_core::mp12_mpc::sample_g_batch_slot_digest(*batch_digest, 1));
    assert_eq!(
        health.take_preparation(&mut workers, &[1, 2, 4]),
        Some(expected_s0)
    );
    assert!(
        health.orphaned.is_empty(),
        "seq = 2 still has slot 1 remaining in warm"
    );

    // Consuming the final slot of `seq = 2` on a 3-of-4 subset queues 1 deduplicated orphan cancel
    // for `seq = 2` so non-participating workers drop their leftover slots on the next `precompute`,
    // while `old_digest` (`seq = 1`, `[1, 2, 3]`) remains intact at the front!
    assert_eq!(
        health.take_preparation(&mut workers, &[2, 3, 4]),
        Some(expected_s1)
    );
    assert_eq!(health.orphaned.len(), 1);
    assert_eq!(health.orphaned[0].seq, 2);
    assert_eq!(
        health.take_preparation(&mut workers, &[1, 2, 3]),
        Some(old_digest)
    );
    assert_eq!(
        health.orphaned.iter().map(|s| s.seq).collect::<Vec<_>>(),
        [2, 1]
    );
}

#[test]
fn warm_sample_g_enforces_roster_threshold_pruning_and_per_worker_cap() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let launched = Arc::new(AtomicUsize::new(0));
    let mut workers = Workers::new();
    for node in 1..=5 {
        let launched_ref = launched.clone();
        workers.insert(
            node,
            DriverWorker::mock(move |job| match job {
                Job::PrepareSampleG { signers, batch, .. } if !signers.is_empty() => {
                    assert_eq!(signers, vec![1, 2, 3, 4], "non-roster worker 5 must be excluded");
                    assert_eq!(
                        batch,
                        rta_core::mp12_mpc::DEFAULT_SAMPLE_G_BATCH_SIZE as u32
                    );
                    launched_ref.fetch_add(1, Ordering::SeqCst);
                    Ok(Reply::SampleGPreparation { prepared: None })
                }
                Job::PrepareSampleG { signers, .. } if signers.is_empty() => {
                    Ok(Reply::SampleGPreparation { prepared: None })
                }
                _ => panic!("unexpected worker job"),
            }),
        );
    }

    // 1. `prune_stale_workers` must use `threshold` (4), NOT hardcoded `3`:
    //    when 2 of 5 members restart (`alive = 3 < 4`), the slot must be pruned and orphaned.
    let mut health = TkdHealth::default();
    let grp_stale: Vec<_> = (1..=5u32)
        .map(|id| {
            let pid = if id <= 3 { workers[&id].child.id() } else { 0 };
            (id, pid)
        })
        .collect();
    health.warm.push_back(WarmSampleGSlot {
        group: grp_stale,
        seq: 1,
        batch: 8,
        digest: Some(Id::new([0x11; 32])),
    });
    health.prune_stale_workers(&workers, 4);
    assert!(health.warm.is_empty(), "slot with 3 < 4 alive members must be pruned");
    assert_eq!(health.orphaned.len(), 1);
    health.orphaned.clear();

    // 2. Per-worker cap: `warm.len() == 24` (`24 + 8 <= 32`) MUST NOT start a new `batch = 8`
    //    committee-wide batch when worker 3 may still hold four full batches.
    //    Even an exact-threshold group can leave slots after a refused order.
    let grp_123: Vec<_> = [1u32, 2, 3]
        .into_iter()
        .map(|id| (id, workers[&id].child.id()))
        .collect();
    let grp_1234: Vec<_> = [1u32, 2, 3, 4]
        .into_iter()
        .map(|id| (id, workers[&id].child.id()))
        .collect();
    let roster: BTreeSet<u32> = [1, 2, 3, 4].into_iter().collect();
    health.upstream = Some("127.0.0.1:9".into());
    for i in 0..4u8 {
        health.warm.push_back(WarmSampleGSlot {
            group: grp_123.clone(),
            seq: 10,
            batch: 8,
            digest: Some(Id::new([0x20 + i; 32])),
        });
    }
    for (seq, rem) in [(11u64, 4u8), (12, 8), (13, 8)] {
        for i in 0..rem {
            health.warm.push_back(WarmSampleGSlot {
                group: grp_1234.clone(),
                seq,
                batch: 8,
                digest: Some(Id::new([0x40 + i; 32])),
            });
        }
    }
    assert_eq!(health.warm.len(), 24);
    assert_eq!(health.worker_held_warm_slots(3), 32);
    health.precompute(&mut workers, 3, Some(&roster));
    assert_eq!(
        launched.load(Ordering::SeqCst),
        0,
        "must not start a new batch that would evict worker 3's warm queue"
    );

    // 3. Once `seq = 10` is cleared (`worker_held = 24`, `24 + 8 <= 32`), committee-wide
    //    `precompute` launches strictly on `confirmed_roster = {1, 2, 3, 4}` (excluding worker 5).
    health.warm.retain(|s| s.seq != 10);
    health.precompute(&mut workers, 3, Some(&roster));
    assert_eq!(launched.load(Ordering::SeqCst), 4);
    assert!(health.has_inflight_preparation());
}

#[test]
fn checked_out_rotation_worker_preserves_inflight_and_delivers_deferred_orphan_cancel() {
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Mutex,
    };
    let cancels: Arc<Mutex<BTreeMap<u32, Vec<u64>>>> = Arc::new(Mutex::new(BTreeMap::new()));
    let polls = Arc::new(AtomicUsize::new(0));
    let (gate_tx, gate_rx) = mpsc::sync_channel::<()>(1);
    let gate_rx = Arc::new(Mutex::new(gate_rx));
    let mut workers = Workers::new();
    for node in 1..=4u32 {
        let cancels_ref = cancels.clone();
        let polls_ref = polls.clone();
        let gate_ref = gate_rx.clone();
        workers.insert(
            node,
            DriverWorker::mock(move |job| match job {
                Job::ReconcileRotation => {
                    if node == 4 {
                        let _ = gate_ref.lock().unwrap().recv();
                    }
                    Ok(Reply::Status {
                        node,
                        height: 1,
                        consumed: 0,
                    })
                }
                Job::PrepareSampleG { signers, seq, .. } if signers.is_empty() => {
                    cancels_ref
                        .lock()
                        .unwrap()
                        .entry(node)
                        .or_default()
                        .push(seq);
                    Ok(Reply::Discarded)
                }
                Job::PrepareSampleG { seq, batch, .. } => {
                    assert_eq!((seq, batch), (4, 8));
                    polls_ref.fetch_add(1, Ordering::SeqCst);
                    Ok(Reply::SampleGPreparation {
                        prepared: Some(Id::new([0x99; 32])),
                    })
                }
                _ => panic!("unexpected worker job"),
            }),
        );
    }

    let grp_all: Vec<_> = (1..=4u32)
        .map(|id| (id, workers[&id].child.id()))
        .collect();
    let mut rotation = RotationTracker {
        epoch: Some(1),
        ..Default::default()
    };
    for &(id, pid) in &grp_all {
        rotation.confirmed.insert(id, pid);
    }
    // Schedule periodic scoped maintenance on worker 4 and block its reply until gated.
    rotation
        .maintenance
        .insert(4, (Instant::now(), BTreeSet::from([Id::new([0xAA; 32])])));
    rotation.schedule_maintenance();
    rotation.poll(&mut workers, true).unwrap();
    assert!(!workers.contains_key(&4));
    assert!(rotation.pending.contains_key(&4));

    let mut health = TkdHealth {
        upstream: Some("127.0.0.1:9".into()),
        ..Default::default()
    };
    health.set_checked_out_pids(rotation.pending_pids());

    // `seq = 1` has 1 remaining ready slot; `seq = 2, 3` have 8 ready slots each; `seq = 4` is in-flight (`batch = 8`).
    health.warm.push_back(WarmSampleGSlot {
        group: grp_all.clone(),
        seq: 1,
        batch: 8,
        digest: Some(Id::new([0x11; 32])),
    });
    for seq in [2u64, 3] {
        for k in 0..8u8 {
            health.warm.push_back(WarmSampleGSlot {
                group: grp_all.clone(),
                seq,
                batch: 8,
                digest: Some(Id::new([seq as u8 * 16 + k; 32])),
            });
        }
    }
    health.warm.push_back(WarmSampleGSlot {
        group: grp_all,
        seq: 4,
        batch: 8,
        digest: None,
    });

    // 1. Consuming `seq = 1`'s final slot on `[1, 2, 3]` while worker 4 is checked out MUST
    //    keep in-flight `seq = 4` alive (not falsely pruned or error-polled) and retain worker 4's
    //    deferred orphan cancel for `seq = 1`!
    assert_eq!(
        health.take_preparation(&mut workers, &[1, 2, 3]),
        Some(Id::new([0x11; 32]))
    );
    let confirmed_now: BTreeSet<u32> = rotation.confirmed.keys().copied().collect();
    health.precompute(&mut workers, 3, Some(&confirmed_now));
    assert!(
        health.has_inflight_preparation(),
        "in-flight batch must not be killed while worker 4 is checked out in RotationTracker"
    );
    assert_eq!(
        polls.load(Ordering::SeqCst),
        0,
        "must not poll 4-party in-flight batch while worker 4's pipe is checked out"
    );
    {
        let map = cancels.lock().unwrap();
        for id in [1u32, 2, 3] {
            assert_eq!(map.get(&id), Some(&vec![1]));
        }
        assert!(!map.contains_key(&4));
    }
    assert_eq!(health.orphaned.len(), 1);
    assert_eq!(health.orphaned[0].seq, 1);
    assert_eq!(health.orphaned[0].group.len(), 1);
    assert_eq!(health.orphaned[0].group[0].0, 4);
    // Worker 4 still holds all 4 batches (`seq = 1` orphaned + `seq = 2, 3, 4` in warm = 32 slots),
    // whereas workers 1..=3 already dropped `seq = 1` (`24` slots).
    assert_eq!(health.worker_held_warm_slots(4), 32);
    assert_eq!(health.worker_held_warm_slots(1), 24);

    // 2. Release worker 4's `ReconcileRotation`: as soon as `rotation.poll` returns worker 4 to
    //    `workers`, `flush_orphaned` delivers the deferred `seq = 1` cancel to worker 4 and the
    //    next `precompute` harvests all 8 slots of in-flight `seq = 4`!
    gate_tx.send(()).unwrap();
    let deadline = Instant::now() + Duration::from_secs(2);
    while rotation.pending.contains_key(&4) {
        assert!(Instant::now() < deadline, "ReconcileRotation timed out");
        rotation.poll(&mut workers, false).unwrap();
        std::thread::sleep(Duration::from_millis(1));
    }
    health.set_checked_out_pids(rotation.pending_pids());
    health.flush_orphaned(&mut workers);
    assert!(health.orphaned.is_empty());
    assert_eq!(cancels.lock().unwrap().get(&4), Some(&vec![1]));
    assert_eq!(health.worker_held_warm_slots(4), 24);

    health.next_prepare = None;
    let full_confirmed: BTreeSet<u32> = rotation.confirmed.keys().copied().collect();
    assert_eq!(full_confirmed, BTreeSet::from([1, 2, 3, 4]));
    health.precompute(&mut workers, 3, Some(&full_confirmed));
    assert_eq!(polls.load(Ordering::SeqCst), 4);
    assert!(!health.has_inflight_preparation());
    assert_eq!(health.warm.len(), 24);
}

#[cfg(feature = "simulation")]
#[test]
fn mpc_self_test_profile_p2_3_of_5_passes() {
    let report = run_mpc_self_test().expect("Profile P2 3-of-5 self-test must pass");
    assert_eq!(report["status"], "ok");
    assert_eq!(report["protocol_version"], 21);
    assert_eq!(report["committee"], "3-of-5");
    assert_eq!(report["opened_z_slots"], 1);
    assert_eq!(report["fips204_release_gate_verified"], true);
}
