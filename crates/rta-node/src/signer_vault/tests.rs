use super::*;
use commonware_codec::{DecodeExt, Encode};
use commonware_runtime::{
    deterministic::{self, FaultConfig, PartialWriteMode, WriteConfig},
    Runner as _, Supervisor as _,
};
use commonware_utils::probability;

#[test]
fn consumed_nonce_frame_is_exact_128_bytes_and_roundtrips() {
    assert_eq!(ConsumedNonceFrame::SIZE, 128);
    let f = ConsumedNonceFrame::mldsa_bundle_slot(
        ThresholdKeySlot::Ica,
        7,
        42_001,
        3,
        *b"RTA-TBS",
    );
    let bytes = f.encode();
    assert_eq!(bytes.len(), 128);
    let decoded = ConsumedNonceFrame::decode(bytes).unwrap();
    assert_eq!(decoded, f);
}

#[test]
fn scoped_wal_requires_monotone_batches_and_burns_in_flight_on_recovery() {
    use NonceTombstoneKind::*;
    let mut index = JournalIndex::default();
    let reserve = ConsumedNonceFrame {
        kind: Reserve,
        key_slot: ThresholdKeySlot::Ica,
        epoch: 7,
        primary_id: 20,
        sub_slot: 0,
        bitmap: 0,
        key_id: [1; 32],
        request_digest: [2; 32],
        binding_digest: [3; 32],
    };
    let sent = ConsumedNonceFrame {
        kind: ConsumeSlots,
        bitmap: 3,
        ..reserve
    };
    let lock = ConsumedNonceFrame {
        kind: Decision,
        ..sent
    };
    assert!(index.accept(sent).is_err());
    index.accept(reserve).unwrap();
    assert!(index.accept(reserve).is_err());
    index.accept(sent).unwrap();
    assert!(index.accept(sent).is_err());
    assert!(index
        .accept(ConsumedNonceFrame {
            request_digest: [9; 32],
            ..lock
        })
        .is_err());
    let ready = ConsumedNonceFrame {
        kind: Ready,
        bitmap: 1,
        ..reserve
    };
    index.accept(ready).unwrap();
    assert!(index
        .accept(ConsumedNonceFrame {
            binding_digest: [9; 32],
            ..ready
        })
        .is_err());
    index.accept(lock).unwrap();
    assert!(index
        .accept(ConsumedNonceFrame {
            sub_slot: 1,
            bitmap: 12,
            ..sent
        })
        .is_err());
    index
        .accept(ConsumedNonceFrame {
            sub_slot: 1,
            bitmap: 15,
            ..sent
        })
        .unwrap();
    index.retire();
    assert!(index
        .accept(ConsumedNonceFrame {
            sub_slot: 1,
            bitmap: 15,
            ..lock
        })
        .is_err());
    let sid = ConsumedNonceFrame {
        kind: TkdSession,
        key_slot: ThresholdKeySlot::Tkd,
        sub_slot: 1,
        ..reserve
    };
    index.accept(sid).unwrap();
    let rotated = ConsumedNonceFrame {
        epoch: 8,
        sub_slot: 20,
        primary_id: 71,
        bitmap: 0,
        ..sid
    };
    index.accept(rotated).unwrap();
    assert!(index
        .accept(ConsumedNonceFrame {
            primary_id: 72,
            sub_slot: 21,
            ..rotated
        })
        .is_err());
    assert!(index
        .accept(ConsumedNonceFrame {
            primary_id: 72,
            bitmap: 1,
            ..rotated
        })
        .is_err());
    index
        .accept(ConsumedNonceFrame {
            primary_id: 72,
            sub_slot: 21,
            bitmap: 1,
            ..rotated
        })
        .unwrap();
    assert!(index
        .accept(ConsumedNonceFrame {
            epoch: 8,
            sub_slot: 2,
            ..sid
        })
        .is_err());
    assert!(index
        .accept(ConsumedNonceFrame {
            primary_id: 31,
            ..sid
        })
        .is_err());
    for kind in [
        GenesisApproval,
        Prepare,
        OfflineStart,
        OfflineFreeze,
    ] {
        let op = ConsumedNonceFrame {
            kind,
            epoch: 1,
            primary_id: 1,
            ..reserve
        };
        assert_eq!(ConsumedNonceFrame::decode(op.encode()).unwrap(), op);
        index.accept(op).unwrap();
        assert!(index
            .accept(ConsumedNonceFrame {
                binding_digest: [99; 32],
                ..op
            })
            .is_err());
    }
    let reserve = ConsumedNonceFrame {
        primary_id: 100,
        ..reserve
    };
    let sent = ConsumedNonceFrame {
        kind: ConsumeSlots,
        bitmap: 1,
        ..reserve
    };
    index.accept(reserve).unwrap();
    index.accept(sent).unwrap();
    index
        .accept(ConsumedNonceFrame {
            kind: SenderAdvance,
            ..sent
        })
        .unwrap();
    assert!(index
        .accept(ConsumedNonceFrame {
            kind: OpenWinner,
            ..sent
        })
        .is_err());
    index
        .accept(ConsumedNonceFrame {
            bitmap: 3,
            sub_slot: 1,
            ..sent
        })
        .unwrap();
    for offset in [0, 1, 2, 3, 24, 28, 31] {
        let mut bad = reserve.encode().to_vec();
        bad[offset] = 0xff;
        assert!(ConsumedNonceFrame::decode(bytes::Bytes::from(bad)).is_err());
    }
}

#[test]
fn derived_bindings_use_full_session_and_decision_across_restart() {
    use commonware_runtime::{deterministic, Runner as _, Supervisor as _};
    deterministic::Runner::seeded(193).start(|ctx| async move {
        let data = SignerVaultData::generate_fresh(
            1,
            ThresholdKeySlot::Ica,
            1,
            vec![1; 1280],
            vec![],
            BTreeMap::new(),
        );
        let mut vault = IsolatedSignerVault::create_with_rounds(
            ctx.child("writer"),
            "binding",
            data,
            b"pass",
            50,
        )
        .await
        .unwrap();
        let mut binding = TkdDerivedBinding {
            retain_through: u64::MAX,
            path: None,
            public_tpk_verified: false,
            decision: ByteArray::new([1; 32]),
            epoch: 1,
            session_id: 9,
            slot_id: 1,
            delta_z_digest: ByteArray::new([2; 32]),
            transcript_digest: ByteArray::new([3; 32]),
            output_digest: ByteArray::new([4; 32]),
        };
        vault.record_tkd_derived_binding(&binding).await.unwrap();
        let old = binding.clone();
        binding.decision[31] ^= 1;
        assert!(vault.record_tkd_derived_binding(&binding).await.is_err());
        binding.session_id |= 1 << 56;
        vault.record_tkd_derived_binding(&binding).await.unwrap();
        drop(vault);
        let vault =
            IsolatedSignerVault::open_with_rounds(ctx.child("reader"), "binding", b"pass", 50)
                .await
                .unwrap();
        assert!(vault
            .load_tkd_derived_binding(old.session_id, &binding.decision)
            .is_err());
        for b in [old, binding] {
            assert_eq!(
                vault
                    .load_tkd_derived_binding(b.session_id, &b.decision)
                    .unwrap(),
                Some(b)
            );
        }
    });
}

#[test]
fn durable_reservation_cannot_resume_after_open() {
    deterministic::Runner::seeded(231).start(|ctx| async move {
        let data = SignerVaultData::generate_fresh(
            2,
            ThresholdKeySlot::Ica,
            1,
            vec![1; 1280],
            vec![],
            BTreeMap::new(),
        );
        let mut vault = IsolatedSignerVault::create_with_rounds(
            ctx.child("a"),
            "scoped",
            data,
            b"pass",
            50,
        )
        .await
        .unwrap();
        let reserve = ConsumedNonceFrame {
            kind: NonceTombstoneKind::Reserve,
            key_slot: ThresholdKeySlot::Ica,
            epoch: 1,
            primary_id: 7,
            sub_slot: 0,
            bitmap: 0,
            key_id: [1; 32],
            request_digest: [2; 32],
            binding_digest: [3; 32],
        };
        vault.record_authorized(reserve).await.unwrap();
        drop(vault);
        let mut vault =
            IsolatedSignerVault::open_with_rounds(ctx.child("b"), "scoped", b"pass", 50)
                .await
                .unwrap();
        assert!(vault.is_bundle_consumed(7));
        assert!(vault.record_authorized(reserve).await.is_err());
        assert!(vault
            .record_authorized(ConsumedNonceFrame {
                kind: NonceTombstoneKind::ConsumeSlots,
                bitmap: 3,
                ..reserve
            })
            .await
            .is_err());
    });
}

#[test]
fn encrypted_signer_vault_persists_enforces_fixed_journal_wal_and_rotates_epoch() {
    let runner = deterministic::Runner::seeded(0x5174_6E01);
    runner.start(|context| async move {
        let share = vec![42u64; 1280];
        let blind = vec![7u64; 1536];
        let pairs: BTreeMap<NodeId, [u8; 32]> = [(2, [0x22; 32]), (3, [0x33; 32])].into();
        let data = SignerVaultData::generate_fresh(
            1,
            ThresholdKeySlot::Ica,
            1,
            share.clone(),
            blind,
            pairs,
        );
        let expected_ek = data.kem_ek.clone();

        let mut vault = IsolatedSignerVault::create_with_rounds(
            context.child("create"),
            "signer-1",
            data,
            b"correct-horse-battery",
            100,
        )
        .await
        .unwrap();
        vault.consume_bundle(10).await.unwrap();
        vault.consume_tkd_session(99).await.unwrap();
        assert!(vault.consume_bundle(10).await.is_err());
        assert!(vault.consume_tkd_session(99).await.is_err());

        // Drop open exclusive handles before reopening the same Commonware Metadata partition.
        drop(vault);

        // Wrong passphrase must fail AEAD authentication.
        let bad_err = IsolatedSignerVault::open_with_rounds(
            context.child("bad_open"),
            "signer-1",
            b"wrong-passphrase",
            100,
        )
        .await
        .err()
        .expect("wrong passphrase must fail");
        assert!(
            bad_err.contains("VAULT_AUTH_FAILED"),
            "unexpected bad passphrase error: {bad_err}"
        );

        // Cold restart reloads exact share & 128-byte fixed::Journal WAL tombstones.
        let mut reopened = IsolatedSignerVault::open_with_rounds(
            context.child("reopen"),
            "signer-1",
            b"correct-horse-battery",
            100,
        )
        .await
        .unwrap();
        assert_eq!(reopened.data.epoch, 1);
        assert_eq!(reopened.data.kem_ek, expected_ek);
        assert_eq!(reopened.data.share_coeffs, share);
        assert!(reopened.is_bundle_consumed(10));
        assert!(reopened.is_tkd_session_consumed(99));
        assert!(reopened.consume_bundle(10).await.is_err());

        // Rotate epoch 1 -> 2 atomically in Metadata and verify after cold restart.
        let (ek, dk) = rta_zk::ml_kem_768_keygen().unwrap();
        let dk = Zeroizing::new(dk);
        let wrong = Zeroizing::new(rta_zk::ml_kem_768_keygen().unwrap().1);
        assert!(reopened
            .rotate_epoch(
                2,
                vec![],
                vec![],
                [0; 32],
                BTreeMap::new(),
                ek,
                wrong,
                b"correct-horse-battery"
            )
            .await
            .is_err());
        assert_eq!(reopened.data.epoch, 1);
        assert_eq!(reopened.data.kem_ek, expected_ek);
        reopened
            .rotate_epoch(
                2,
                vec![99u64; 1280],
                vec![11u64; 1536],
                [0xEF; 32],
                [(2, [0x44; 32])].into(),
                ek,
                dk.clone(),
                b"correct-horse-battery",
            )
            .await
            .unwrap();
        drop(reopened);

        let after_rot = IsolatedSignerVault::open_with_rounds(
            context.child("after_rot"),
            "signer-1",
            b"correct-horse-battery",
            100,
        )
        .await
        .unwrap();
        assert_eq!(after_rot.data.epoch, 2);
        assert_eq!(after_rot.data.kem_ek.as_slice(), ek);
        assert!(after_rot.data.kem_dk.as_slice() == *dk);
        assert_eq!(after_rot.data.share_coeffs[0], 99);
        assert_eq!(*after_rot.data.share_salt, [0xEF; 32]);
        assert!(after_rot.is_bundle_consumed(10));
        assert!(after_rot.is_tkd_session_consumed(99));
    });
}

#[test]
fn signer_vault_survives_faulty_torn_writes_and_crash_recovery_with_zero_nonce_reuse() {
    let faults = FaultConfig::default().write(WriteConfig {
        failure_rate: probability!(0.0),
        retention_rate: probability!(0.45),
        mode: PartialWriteMode::Subset,
    });
    let cfg = deterministic::Config::default()
        .with_seed(0x5174_6E99)
        .with_storage_fault_config(faults);

    // Run 1: create vault, durably tombstone bundles 1..=8 & TKD sessions 101..=104, rotate
    // epoch to 2, then append an unsynced tail frame right as power is cut (`start_and_recover`).
    let (_, ckpt1) = deterministic::Runner::new(cfg).start_and_recover(|context| async move {
        let data = SignerVaultData::generate_fresh(
            7,
            ThresholdKeySlot::Ica,
            1,
            vec![17u64; 1280],
            vec![5u64; 1536],
            [(1, [0x11; 32])].into(),
        );
        let mut vault = IsolatedSignerVault::create_with_rounds(
            context.child("v1"),
            "faulty-signer-7",
            data,
            b"pq-threshold-pass",
            50,
        )
        .await
        .unwrap();
        for b in 1..=8 {
            vault.consume_bundle(b).await.unwrap();
        }
        for s in 101..=104 {
            vault.consume_tkd_session(s).await.unwrap();
        }
        let (ek, dk) = rta_zk::ml_kem_768_keygen().unwrap();
        vault
            .rotate_epoch(
                2,
                vec![88u64; 1280],
                vec![9u64; 1536],
                [0xAB; 32],
                [(1, [0x77; 32])].into(),
                ek,
                Zeroizing::new(dk),
                b"pq-threshold-pass",
            )
            .await
            .unwrap();
        // The reserve must survive loss of the subsequent protocol 21
        // bitmap. Neither a missing nor a torn tail may reopen this bundle.
        let reserve = ConsumedNonceFrame {
            kind: NonceTombstoneKind::Reserve,
            key_slot: ThresholdKeySlot::Ica,
            epoch: 2,
            primary_id: 999,
            sub_slot: 0,
            bitmap: 0,
            key_id: [1; 32],
            request_digest: [2; 32],
            binding_digest: [3; 32],
        };
        vault.record_authorized(reserve).await.unwrap();
        let _ = vault
            .append_unsynced_frame_for_fault_test(ConsumedNonceFrame {
                kind: NonceTombstoneKind::ConsumeSlots,
                bitmap: 3,
                ..reserve
            })
            .await;
    });

    // Run 2: recover after torn-write crash, assert EVERY synced nonce tombstone & rotated epoch
    // share survived intact with zero nonce reuse, and continue appending new frames cleanly!
    deterministic::Runner::from(ckpt1).start(|context| async move {
        context.storage().set_config(FaultConfig::default());
        let mut vault = IsolatedSignerVault::open_with_rounds(
            context.child("v2"),
            "faulty-signer-7",
            b"pq-threshold-pass",
            50,
        )
        .await
        .unwrap();
        assert_eq!(vault.data.epoch, 2);
        assert_eq!(vault.data.share_coeffs[0], 88);
        for b in 1..=8 {
            assert!(
                vault.is_bundle_consumed(b),
                "durable bundle {b} must remain tombstoned after torn-write crash"
            );
            assert!(vault.consume_bundle(b).await.is_err());
        }
        for s in 101..=104 {
            assert!(vault.is_tkd_session_consumed(s));
            assert!(vault.consume_tkd_session(s).await.is_err());
        }
        assert!(vault.is_bundle_consumed(999));
        assert!(vault.is_bundle_slot_consumed(999, 17));
        assert!(vault.consume_bundle(999).await.is_err());
        // Fresh bundle after recovery succeeds cleanly.
        vault.consume_bundle(1_000).await.unwrap();
        assert!(vault.is_bundle_consumed(1_000));
    });
}

#[test]
fn signer_vault_refuses_overwrite_supports_independent_sub_slots_and_handles_write_faults_without_panic() {
    // 1. Overwrite guard & independent sub_slot consumption across restart.
    let runner = deterministic::Runner::seeded(0x5174_6E55);
    runner.start(|context| async move {
        let data = SignerVaultData::generate_fresh(
            3,
            ThresholdKeySlot::Ica,
            1,
            vec![7u64; 1280],
            vec![3u64; 1536],
            BTreeMap::new(),
        );
        let mut vault = IsolatedSignerVault::create_with_rounds(
            context.child("v_create"),
            "signer-slots",
            data.clone(),
            b"vault-pass",
            50,
        )
        .await
        .unwrap();

        // Distinct sub-slots of bundle 42 must succeed independently!
        vault.consume_bundle_slot(42, 0, *b"SLOT000").await.unwrap();
        vault.consume_bundle_slot(42, 1, *b"SLOT001").await.unwrap();
        assert!(vault.consume_bundle_slot(42, 0, *b"SLOT000").await.is_err());
        assert!(vault.consume_bundle(42).await.is_err());
        assert!(vault.is_bundle_slot_consumed(42, 0));
        assert!(vault.is_bundle_slot_consumed(42, 1));
        assert!(!vault.is_bundle_slot_consumed(42, 2));

        // Whole-bundle consumption blocks EVERY slot of bundle 50.
        vault.consume_bundle(50).await.unwrap();
        assert!(vault.is_bundle_slot_consumed(50, 0));
        assert!(vault.is_bundle_slot_consumed(50, 7));
        assert!(vault.consume_bundle_slot(50, 7, [0u8; 7]).await.is_err());
        drop(vault);

        // Second `create_with_rounds` on the same partition must refuse overwrite!
        let dup_err = IsolatedSignerVault::create_with_rounds(
            context.child("v_overwrite"),
            "signer-slots",
            data,
            b"other-pass",
            50,
        )
        .await
        .err()
        .expect("second create must refuse overwrite");
        assert!(
            dup_err.contains("VAULT_ALREADY_EXISTS"),
            "unexpected overwrite error: {dup_err}"
        );

        // Reopen preserves slot-level granularity!
        let mut reopened = IsolatedSignerVault::open_with_rounds(
            context.child("v_reopen"),
            "signer-slots",
            b"vault-pass",
            50,
        )
        .await
        .unwrap();
        assert!(reopened.is_bundle_slot_consumed(42, 0));
        assert!(reopened.is_bundle_slot_consumed(42, 1));
        assert!(!reopened.is_bundle_slot_consumed(42, 2));
        reopened
            .consume_bundle_slot(42, 2, *b"SLOT002")
            .await
            .unwrap();
        assert!(reopened.consume_bundle_slot(50, 3, [0u8; 7]).await.is_err());
    });

    // 2. Non-zero write failure_rate must poison cleanly (return Err) instead of panicking!
    let cfg = deterministic::Config::default()
        .with_seed(0x5174_6E77)
        .with_storage_fault_config(FaultConfig::default());
    let (_, ckpt) = deterministic::Runner::new(cfg).start_and_recover(|context| async move {
        let data = SignerVaultData::generate_fresh(
            4,
            ThresholdKeySlot::Ica,
            1,
            vec![13u64; 1280],
            vec![5u64; 1536],
            BTreeMap::new(),
        );
        let mut vault = IsolatedSignerVault::create_with_rounds(
            context.child("vf_init"),
            "signer-io-err",
            data,
            b"pass",
            50,
        )
        .await
        .unwrap();
        vault.consume_bundle(1).await.unwrap();

        // Inject 100% write failures so the next WAL sync MUST fail cleanly without panicking.
        context
            .storage()
            .set_config(FaultConfig::default().write(WriteConfig {
                failure_rate: probability!(1.0),
                retention_rate: probability!(0.0),
                mode: PartialWriteMode::Subset,
            }));
        let mut hit_err = false;
        for b in 2..=10u64 {
            if let Err(e) = vault.consume_bundle(b).await {
                hit_err = true;
                assert!(
                    vault.is_poisoned(),
                    "failed ownership-consuming WAL sync must mark vault poisoned (err={e})"
                );
                break;
            }
        }
        assert!(hit_err, "100% write fault must surface Err from consume_bundle");
        // Subsequent call on poisoned handle MUST return Err (zero `.expect()` panic!).
        let follow_err = vault.consume_bundle(99).await.unwrap_err();
        assert!(
            follow_err.contains("SIGNER_VAULT_POISONED"),
            "expected SIGNER_VAULT_POISONED, got: {follow_err}"
        );
    });

    // Clear faults and reopen cleanly: durable bundle 1 survived!
    deterministic::Runner::from(ckpt).start(|context| async move {
        context.storage().set_config(FaultConfig::default());
        let mut recovered = IsolatedSignerVault::open_with_rounds(
            context.child("vf_recover"),
            "signer-io-err",
            b"pass",
            50,
        )
        .await
        .unwrap();
        assert!(!recovered.is_poisoned());
        assert!(recovered.is_bundle_consumed(1));
        recovered.consume_bundle(200).await.unwrap();
        assert!(recovered.is_bundle_consumed(200));
    });
}

#[test]
fn vault_rejects_old_headers_and_mismatched_tkd_openings() {
    use rta_core::committee::tkd_share_to_vault_bytes;
    use rta_core::pq_tkd::run_pq_tkd_dkg_with_ids;
    use rta_core::shamir::setup_pairwise_prf_network;
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    let mut rng = ChaCha20Rng::seed_from_u64(0x5632_3301);
    let prf = setup_pairwise_prf_network(5, &mut rng);
    let (_mpk, reps) =
        run_pq_tkd_dkg_with_ids(1, 3, &[1, 2, 3, 4, 5], 2, &prf, &mut rng).unwrap();
    let good_tkd = SignerVaultData::generate_fresh_tkd(
        1,
        1,
        tkd_share_to_vault_bytes(&reps[&1]),
        prf[&1].peer_seeds.clone(),
    );
    let mut raw_enc = encrypt_vault_bytes(&good_tkd, b"v23-pass", 50).unwrap();
    let reopened = decrypt_vault_bytes(&raw_enc, b"v23-pass", 50).unwrap();
    assert!(reopened.has_active_share());
    assert_eq!(
        reopened.active_share_commitment().unwrap(),
        reps[&1].public_anchor.anchor_commitment(1, 1).unwrap()
    );

    // Downgrading the vault header to an older format MUST be rejected immediately at open (`Z07`, `X-03`),
    // and `kdf_rounds == 0` must fail closed:
    assert!(encrypt_vault_bytes(&good_tkd, b"v24-pass", 0).is_err());
    for version in [22u16, 23, 27] {
        raw_enc[8..10].copy_from_slice(&version.to_be_bytes());
        let err = decrypt_vault_bytes(&raw_enc, b"v23-pass", 50).unwrap_err();
        assert_eq!(err, format!("VAULT_UNSUPPORTED_VERSION: {version}"));
    }

    // Tkd vault carrying legacy u64 `share_coeffs` MUST be rejected (`Z07`):
    let legacy_stuffed = SignerVaultData::generate_fresh(
        1,
        ThresholdKeySlot::Tkd,
        1,
        vec![1, 2, 3],
        vec![],
        BTreeMap::new(),
    );
    assert!(encrypt_vault_bytes(&legacy_stuffed, b"v23-pass", 50).is_err());

    // Tampered Tkd private trapdoor opening inside vault MUST be rejected (`V14`):
    let mut bad_rep = reps[&1].clone();
    bad_rep.s_pad[0][0][0] = if bad_rep.s_pad[0][0][0] == 1 { -1 } else { 1 };
    let bad_tkd = SignerVaultData::generate_fresh_tkd(
        1,
        1,
        tkd_share_to_vault_bytes(&bad_rep),
        prf[&1].peer_seeds.clone(),
    );
    assert!(encrypt_vault_bytes(&bad_tkd, b"v23-pass", 50).is_err());
}

#[test]
fn detached_tkd_slots_survive_restart_and_expire_only_after_disputes() {
    use rta_core::pq_tkd::{
        replica_tkd_share_to_vault_bytes, run_pq_tkd_dkg_with_ids, tkd_epoch_header,
    };
    use rand::SeedableRng;
    let mut rng = rand_chacha::ChaCha20Rng::seed_from_u64(351);
    let books = rta_core::shamir::setup_pairwise_prf_network(4, &mut rng);
    let (master, mut reps) =
        run_pq_tkd_dkg_with_ids(2, 3, &[1, 2, 3, 4], 1, &books, &mut rng).unwrap();
    let mut rep = reps.remove(&1).unwrap();
    let data = SignerVaultData::generate_fresh_tkd(
        1,
        2,
        replica_tkd_share_to_vault_bytes(&rep),
        books[&1].peer_seeds.clone(),
    );
    // Exercise real-sized independent envelopes without a distributed
    // ceremony. These duplicate polynomials are only a storage fixture.
    let template = rep.perturbation_pool[&0].clone();
    let flat = Zeroizing::new(
        template
            .perturb_polys
            .iter()
            .flatten()
            .copied()
            .collect::<Vec<_>>(),
    );
    for id in 1..=440 {
        let mut slot = template.clone();
        slot.slot_id = id;
        rng.fill(&mut slot.salt_perturb);
        slot.perturbation_commitment =
            rta_zk::compute_mp12_perturbation_commitment(2, id, 1, &flat, &slot.salt_perturb)
                .unwrap();
        rep.public_anchor
            .perturb_commitments
            .insert(id, ByteArray::new(slot.perturbation_commitment));
        rep.public_anchor
            .pool_v_off_packed
            .insert(id, ByteBuf::from(slot.v_off_packed.clone()));
        rep.perturbation_pool.insert(id, slot);
    }
    let frame = ConsumedNonceFrame {
        kind: NonceTombstoneKind::TkdSession,
        key_slot: ThresholdKeySlot::Tkd,
        epoch: 2,
        primary_id: 42,
        sub_slot: 810,
        bitmap: 440,
        key_id: master.master_key_id().unwrap(),
        request_digest: [1; 32],
        binding_digest: [2; 32],
    };
    assert_eq!(
        ConsumedNonceFrame::decode(
            ConsumedNonceFrame {
                bitmap: 1_000_000,
                ..frame
            }
            .encode()
        )
        .unwrap()
        .bitmap,
        1_000_000
    );
    let binding = TkdDerivedBinding {
        decision: ByteArray::new(frame.binding_digest),
        epoch: 2,
        session_id: 42,
        slot_id: 440,
        delta_z_digest: ByteArray::new([3; 32]),
        transcript_digest: ByteArray::new([4; 32]),
        output_digest: ByteArray::new([5; 32]),
        retain_through: 101,
        path: None,
        public_tpk_verified: false,
    };
    deterministic::Runner::seeded(351).start(|ctx| async move {
        let mut v = IsolatedSignerVault::create_with_rounds(
            ctx.child("first"),
            "stock",
            data,
            b"pass",
            50,
        )
        .await
        .unwrap();
        v.save_pool_slots(&rep, 1, 441).await.unwrap();
        let mut next = v.data.clone();
        let mut header = tkd_epoch_header(&rep).unwrap();
        assert!(header.len() < MAX_ENCRYPTED_VAULT_BYTES / 8);
        next.tkd_mp12_payload = Some(ByteBuf::from(std::mem::take(&mut *header)));
        let root = next.active_share_commitment().unwrap();
        v.stage_pool(&next, b"pass", 1, 441, &[7; 32])
            .await
            .unwrap();
        v.accept_pool(next, root).await.unwrap();
        drop(rep);
        let loaded = v.load_cached_tkd_share(2, &master).unwrap();
        assert!(loaded.has_available_slot(440));
        assert!(loaded.perturbation_pool.is_empty());
        assert!(v.open_reserved_slot(&loaded, &frame).await.is_err());
        v.record_authorized(frame).await.unwrap();
        assert!(!loaded.has_available_slot(440));
        v.open_reserved_slot(&loaded, &frame).await.unwrap();
        v.record_tkd_derived_binding(&binding).await.unwrap();
        drop(loaded);
        drop(v);
        let mut v =
            IsolatedSignerVault::open_with_rounds(ctx.child("recovered"), "stock", b"pass", 50)
                .await
                .unwrap();
        let loaded = v.load_cached_tkd_share(2, &master).unwrap();
        assert!(!loaded.has_available_slot(440));
        assert_eq!(
            loaded.runtime_slots.lock().unwrap().consumed_slots[&440],
            (42, [3; 32])
        );
        assert!(v
            .record_authorized(ConsumedNonceFrame {
                primary_id: 43,
                sub_slot: 811,
                ..frame
            })
            .await
            .is_err());
        v.observe_legacy_slot_usage(2, 60, 439).unwrap();
        v.checkpoint(101, [1; 32], 810, [11; 32]).await.unwrap();
        v.open_reserved_slot(&loaded, &frame).await.unwrap();
        v.checkpoint(102, [2; 32], 810, [11; 32]).await.unwrap();
        assert!(v.open_reserved_slot(&loaded, &frame).await.is_err());
        assert!(v.has_slot_record(&loaded, 439));
        assert!(!v.has_slot_record(&loaded, 438));
        assert!(v
            .load_tkd_derived_binding(42, &frame.binding_digest)
            .unwrap()
            .is_none());
        assert!(v.record_authorized(frame).await.is_err());
    });
}

#[test]
fn staged_pool_survives_restart_and_needs_finalized_commitment() {
    use rta_core::pq_tkd::{
        replenish_tkd_perturbation_pool_dev, run_pq_tkd_dkg,
        try_replica_tkd_share_to_vault_bytes,
    };
    use rand::SeedableRng;
    let mut rng = rand_chacha::ChaCha20Rng::seed_from_u64(3921);
    let books = rta_core::shamir::setup_pairwise_prf_network(4, &mut rng);
    let (master, mut replicas) = run_pq_tkd_dkg(3, 4, &books, &mut rng);
    let old = SignerVaultData::generate_fresh_tkd(
        1,
        1,
        try_replica_tkd_share_to_vault_bytes(&replicas[&1]).unwrap(),
        books[&1].peer_seeds.clone(),
    );
    let first = replenish_tkd_perturbation_pool_dev(&mut replicas, 1, &mut rng).unwrap()[0];
    let dir = std::env::temp_dir().join(format!(
        "rta-stage-test-{}-{}",
        std::process::id(),
        rta_core::clock::unix_now_ms()
    ));
    assert!(
        replicas
            .get_mut(&1)
            .unwrap()
            .attach_perturbation_spill_dir(&dir)
            .unwrap()
            > 0
    );
    let mut next = old.clone();
    let mut bytes = try_replica_tkd_share_to_vault_bytes(&replicas[&1]).unwrap();
    next.tkd_mp12_payload.as_mut().unwrap().as_mut().zeroize();
    next.tkd_mp12_payload = Some(ByteBuf::from(std::mem::take(&mut *bytes)));
    let expected = next.active_share_commitment().unwrap();
    drop(replicas);
    std::fs::remove_dir_all(dir).unwrap();
    commonware_runtime::deterministic::Runner::seeded(123).start(|context| async move {
        let mut vault = IsolatedSignerVault::create_with_rounds(
            context.child("initial"),
            "pool",
            old,
            b"pass",
            50,
        )
        .await
        .unwrap();
        slots::provision(&mut vault.tkd_slots, &mut next, Some(&mut vault.poisoned))
            .await
            .unwrap();
        vault
            .stage_pool(&next, b"pass", 64, 96, &[3; 32])
            .await
            .unwrap();
        assert!(vault.pending_pool_matches(64, 96, &[3; 32]).unwrap());
        assert!(!vault.pending_pool_matches(64, 128, &[3; 32]).unwrap());
        assert!(!vault.pending_pool_matches(64, 96, &[4; 32]).unwrap());
        drop(vault);
        let mut vault = IsolatedSignerVault::open_with_rounds(
            context.child("recovery"),
            "pool",
            b"pass",
            50,
        )
        .await
        .unwrap();
        assert!(!vault
            .load_cached_tkd_share(1, &master)
            .unwrap()
            .has_available_slot(first));
        let staged = vault.pending_pool(b"pass").unwrap().unwrap();
        assert!(vault.accept_pool(staged, [0; 32]).await.is_err());
        let staged = vault.pending_pool(b"pass").unwrap().unwrap();
        vault.accept_pool(staged, expected).await.unwrap();
        assert!(vault
            .load_cached_tkd_share(1, &master)
            .unwrap()
            .has_available_slot(first));
        drop(vault);
        let mut vault = IsolatedSignerVault::open_with_rounds(
            context.child("activated"),
            "pool",
            b"pass",
            50,
        )
        .await
        .unwrap();
        assert!(vault.pending_pool(b"pass").unwrap().is_none());
        assert!(vault
            .load_cached_tkd_share(1, &master)
            .unwrap()
            .has_available_slot(first));
    });
}

#[test]
fn test_s03_s06_large_node_id_and_batched_confirm_headers() {
    use commonware_runtime::deterministic;
    use rta_core::threshold::{Headers, Id};

    let key_id = [0x77u8; 32];
    let req_digest = [0x88u8; 32];
    let sparse_ids: Vec<u32> = vec![101, 205, 512, 1024, 4096, 16384, 32768, 60000, 65535];
    let mut headers: Headers = BTreeMap::new();
    for &id in &sparse_ids {
        headers.insert(id, Id::new([(id & 0xFF) as u8 ^ 0xA5; 32]));
    }

    let headers_first = headers.clone();
    let (_, ckpt) = deterministic::Runner::default().start_and_recover(|context| async move {
        let mut vault = IsolatedSignerVault::create_with_rounds(
            context.child("s03_s06"),
            "signer-s03-s06",
            SignerVaultData::generate_fresh(
                101,
                ThresholdKeySlot::Ica,
                1,
                vec![],
                vec![],
                BTreeMap::new(),
            ),
            b"pass",
            50,
        )
        .await
        .unwrap();

        let base_frame = ConsumedNonceFrame {
            kind: NonceTombstoneKind::Ready,
            key_slot: ThresholdKeySlot::Ica,
            epoch: 1,
            primary_id: 7,
            sub_slot: 0,
            bitmap: 0,
            key_id,
            request_digest: req_digest,
            binding_digest: [0u8; 32],
        };

        // `S03` + `S06`: Confirming 9 sparse large NodeIds (`101..=65535`) succeeds in ONE batched sync!
        vault.confirm_headers(base_frame, &headers_first).await.unwrap();
        // Idempotent re-confirmation of same headers succeeds with 0 new writes:
        vault.confirm_headers(base_frame, &headers_first).await.unwrap();

        // Conflicting digest for any large NodeId MUST be rejected:
        let mut conflicting = headers_first.clone();
        conflicting.insert(65535, Id::new([0xFF; 32]));
        assert!(vault.confirm_headers(base_frame, &conflicting).await.is_err());

        // Shrinking coverage MUST be rejected:
        let mut shrunk = headers_first.clone();
        shrunk.remove(&101);
        assert!(vault.confirm_headers(base_frame, &shrunk).await.is_err());
    });

    // Cold restart recovery MUST preserve all 9 exact sparse large NodeIds (`101..=65535`)!
    deterministic::Runner::from(ckpt).start(|context| async move {
        let mut recovered = IsolatedSignerVault::open_with_rounds(
            context.child("s03_s06_reopen"),
            "signer-s03-s06",
            b"pass",
            50,
        )
        .await
        .unwrap();
        let base_frame = ConsumedNonceFrame {
            kind: NonceTombstoneKind::Ready,
            key_slot: ThresholdKeySlot::Ica,
            epoch: 1,
            primary_id: 7,
            sub_slot: 0,
            bitmap: 0,
            key_id,
            request_digest: req_digest,
            binding_digest: [0u8; 32],
        };
        // Re-confirming original headers after restart passes, while adding a 10th sparse NodeId works:
        let mut extended = headers.clone();
        extended.insert(65000, Id::new([0x33; 32]));
        recovered
            .confirm_headers(base_frame, &extended)
            .await
            .unwrap();
        // Rejecting conflict on a recovered large NodeId proves exact NodeId persisted across WAL reload:
        let mut conflict = extended.clone();
        conflict.insert(60000, Id::new([0x01; 32]));
        assert!(recovered.confirm_headers(base_frame, &conflict).await.is_err());
    });
}

#[test]
fn unbound_spare_checkpoint_promotes_once_and_blocks_rollback() {
    let cfg = deterministic::Config::default().with_seed(0x5A0E_u64);
    let executor = deterministic::Runner::new(cfg);
    executor.start(|context| async move {
        let data = SignerVaultData::generate_fresh(
            1,
            ThresholdKeySlot::Ica,
            1,
            vec![],
            vec![],
            BTreeMap::new(),
        );
        let mut vault = IsolatedSignerVault::create_with_rounds(
            context.child("unbound_scope"),
            "signer-unbound",
            data,
            b"pass",
            50,
        )
        .await
        .unwrap();
        let unbound = IsolatedSignerVault::<deterministic::Context>::UNBOUND_VAULT_SCOPE;
        vault.checkpoint(10, [1u8; 32], 0, unbound).await.unwrap();
        // Repeated sweep advances floor while remaining unbound:
        vault.checkpoint(12, [2u8; 32], 0, unbound).await.unwrap();
        // Height rollback is still blocked even while unbound:
        assert!(vault.checkpoint(11, [3u8; 32], 0, unbound).await.is_err());
        // Rejoining promotes one-way to a canonical 6-tuple scope:
        let bound_a = [0xAA; 32];
        vault.checkpoint(15, [4u8; 32], 0, bound_a).await.unwrap();
        // Once bound, reverting to unbound or switching to a foreign scope MUST fail:
        assert!(vault.checkpoint(16, [5u8; 32], 0, unbound).await.is_err());
        assert!(vault.checkpoint(16, [5u8; 32], 0, [0xBB; 32]).await.is_err());
        // Same canonical scope continues advancing cleanly:
        vault.checkpoint(16, [5u8; 32], 0, bound_a).await.unwrap();
    });
}

#[test]
fn l2_registration_heartbeat_verifies_only_for_its_account_and_round() {
    use rta_core::committee::verify_l2_liveness_signature;
    let data = SignerVaultData::generate_fresh(
        1,
        ThresholdKeySlot::Ica,
        1,
        Vec::new(),
        Vec::new(),
        BTreeMap::new(),
    );
    let (account, output) = (AccountId::from_u128(1 << 70), [7u8; 32]);
    let payload = data
        .l2_registration("rta-test", account, (9, &output), "signer.example:27656")
        .unwrap();
    let raw = cbor2::to_canonical_vec(&payload).unwrap();
    assert_eq!(
        rta_core::wire_codec::from_canonical_cbor_slice::<SystemPrimitivePayload>(&raw).unwrap(),
        payload
    );
    let SystemPrimitivePayload::RegisterL2Signer {
        auth_pk,
        kem_ek,
        liveness_sig: Some(sig),
        ..
    } = payload
    else {
        panic!("expected a registration with a heartbeat")
    };
    assert_eq!(kem_ek.as_slice(), &data.kem_ek[..]);
    let verify = |chain: &str, id, round| {
        verify_l2_liveness_signature(chain, id, round, &output, &auth_pk, &sig)
    };
    verify("rta-test", account, 9).unwrap();
    assert!(verify("rta-test", account, 10).is_err());
    assert!(verify("rta-other", account, 9).is_err());
    assert!(verify("rta-test", AccountId::from_u128(2 << 70), 9).is_err());
    assert!(data
        .l2_registration("rta-test", AccountId::GATEWAY_PROPOSER, (9, &output), "a:1")
        .is_err());
    assert!(data
        .l2_registration("rta-test", account, (9, &output), "")
        .is_err());
}

#[test]
fn vault_checks_wal_layout_before_journal_recovery() {
    deterministic::Runner::default().start(|context| async move {
        let data = SignerVaultData::generate_fresh(
            1,
            ThresholdKeySlot::Ica,
            1,
            vec![],
            vec![],
            BTreeMap::new(),
        );
        let mut vault = IsolatedSignerVault::create_with_rounds(
            context.child("create"),
            "wal-layout",
            data,
            b"pass",
            50,
        )
        .await
        .unwrap();
        vault.consume_bundle(4).await.unwrap();
        let mut meta = vault.take_vault_meta().unwrap();
        meta.remove(&WAL_MAC_ENFORCED_META_KEY);
        drop(meta.sync().await.unwrap());
        drop(vault);
        let err =
            IsolatedSignerVault::open_with_rounds(context.child("open"), "wal-layout", b"pass", 50)
                .await
                .err()
                .expect("refuse unknown WAL page layout");
        assert!(err.contains("VAULT_UNSUPPORTED_WAL_LAYOUT"), "{err}");
    });
}

#[test]
fn wal_frame_mac_rejects_forgery_or_downgrade_and_high_water_fences_snapshot_rollback() {
    let cfg = deterministic::Config::default().with_seed(0xF07A_u64);
    let executor = deterministic::Runner::new(cfg);
    executor.start(|context| async move {
        let data = SignerVaultData::generate_fresh(
            1,
            ThresholdKeySlot::Ica,
            1,
            vec![],
            vec![],
            BTreeMap::new(),
        );
        let mut vault = IsolatedSignerVault::create_with_rounds(
            context.child("mac_create"),
            "signer-mac",
            data,
            b"pass",
            50,
        )
        .await
        .unwrap();
        vault.consume_bundle_slot(3, 1, *b"RTA-MAC").await.unwrap();
        assert!(vault.is_bundle_slot_consumed(3, 1));
        assert!(!vault.is_bundle_consumed(10));

        // Simulate VM snapshot rollback recovery: peers attest bundle high-water = 25, TKD = 12.
        let (bf, tf) = vault.fence_attested_high_water(25, 12).await.unwrap();
        assert_eq!((bf, tf), (25, 12));
        for b in 1..=25 {
            assert!(vault.is_bundle_consumed(b));
            assert!(vault.is_bundle_slot_consumed(b, 0));
            assert!(vault.consume_bundle_slot(b, 0, *b"ROLLBCK").await.is_err());
        }
        assert!(!vault.is_bundle_consumed(26));
        vault.consume_bundle_slot(26, 0, *b"FRESH26").await.unwrap();
        drop(vault);

        // Cold reopen preserves both MAC-authenticated WAL frames and high-water rollback fences:
        let mut reopened = IsolatedSignerVault::open_with_rounds(
            context.child("mac_reopen"),
            "signer-mac",
            b"pass",
            50,
        )
        .await
        .unwrap();
        assert_eq!(reopened.fenced_high_water_floors(), (25, 12));
        assert!(reopened.is_bundle_consumed(20));
        assert!(reopened.is_bundle_slot_consumed(26, 0));
        assert!(!reopened.is_bundle_consumed(27));

        // Injecting an unauthenticated (flags=0 downgrade) or wrong-MAC frame directly into WAL
        // (even with a valid page CRC32!) MUST fail closed on next open (`F-07`)!
        let bad_frame = ConsumedNonceFrame::mldsa_bundle_slot(
            ThresholdKeySlot::Ica,
            1,
            27,
            0,
            *b"DOWNGRD",
        );
        let mut wal = reopened.take_wal().unwrap();
        wal = wal
            .append(&WireNonceFrame {
                frame: bad_frame,
                flags: 0,
                mac_tag: 0,
            })
            .await
            .unwrap()
            .0;
        reopened.wal = Some(wal.sync().await.unwrap());
        drop(reopened);

        let downgrade_err = match IsolatedSignerVault::open_with_rounds(
            context.child("mac_downgraded"),
            "signer-mac",
            b"pass",
            50,
        )
        .await
        {
            Ok(_) => panic!("expected downgrade rejection"),
            Err(e) => e,
        };
        assert!(
            downgrade_err.contains("WAL_FRAME_DOWNGRADE_REJECTED"),
            "unexpected error: {downgrade_err}"
        );
    });
}

#[test]
fn scoped_runtime_wal_supersedes_legacy_metadata_and_zero_floor_allows_id_zero() {
    let cfg = deterministic::Config::default().with_seed(0xF07B_u64);
    let executor = deterministic::Runner::new(cfg);
    executor.start(|context| async move {
        let data = SignerVaultData::generate_fresh(
            1,
            ThresholdKeySlot::Tkd,
            1,
            vec![],
            vec![],
            BTreeMap::new(),
        );
        let mut vault = IsolatedSignerVault::create_with_rounds(
            context.child("rt_create"),
            "signer-rt-wal",
            data,
            b"pass",
            50,
        )
        .await
        .unwrap();

        // Regression 1a: fresh ICA vault (`fenced_bundle_floor == 0`) must NOT reject `Reserve`
        // with `primary_id == 0`, while `fenced_bundle_floor > 0` fences `<= floor`.
        let ica_data = SignerVaultData::generate_fresh(
            1,
            ThresholdKeySlot::Ica,
            1,
            vec![],
            vec![],
            BTreeMap::new(),
        );
        let mut ica_vault = IsolatedSignerVault::create_with_rounds(
            context.child("ica_zero"),
            "signer-ica-zero",
            ica_data,
            b"pass",
            50,
        )
        .await
        .unwrap();
        let zero_reserve = ConsumedNonceFrame {
            kind: NonceTombstoneKind::Reserve,
            key_slot: ThresholdKeySlot::Ica,
            epoch: 1,
            primary_id: 0,
            sub_slot: 0,
            bitmap: 0,
            key_id: [0x10; 32],
            request_digest: [0x20; 32],
            binding_digest: [0x30; 32],
        };
        ica_vault.record_authorized(zero_reserve).await.unwrap();
        ica_vault.fence_attested_high_water(10, 0).await.unwrap();
        let fenced_reserve = ConsumedNonceFrame {
            primary_id: 9,
            ..zero_reserve
        };
        let ica_err = ica_vault.record_authorized(fenced_reserve).await.unwrap_err();
        assert!(
            ica_err.contains("NONCE_ROLLBACK_FENCED"),
            "expected bundle fence error, got: {ica_err}"
        );

        // Regression 1b: fresh TKD vault (`fenced_tkd_floor == 0`) must NOT reject `primary_id == 0`
        // with `TKD_ROLLBACK_FENCED`, while `fenced_tkd_floor > 0` fences `<= floor`.
        let legacy_zero =
            ConsumedNonceFrame::tkd_session(ThresholdKeySlot::Tkd, 1, 0, *b"RTA-TKD");
        let legacy_err = vault.record_authorized(legacy_zero).await.unwrap_err();
        assert!(
            !legacy_err.contains("TKD_ROLLBACK_FENCED"),
            "fresh vault must not fence session_id == 0: {legacy_err}"
        );
        vault.fence_attested_high_water(0, 10).await.unwrap();
        let fenced_tkd =
            ConsumedNonceFrame::tkd_session(ThresholdKeySlot::Tkd, 1, 9, *b"RTA-TKD");
        let err = vault.record_authorized(fenced_tkd).await.unwrap_err();
        assert!(
            err.contains("TKD_ROLLBACK_FENCED"),
            "expected TKD session fence error, got: {err}"
        );
        // Once fenced (including explicit `Some(0)` fence!), `id == 0` MUST be treated as fenced
        // across ALL query & consume methods (`is_bundle_consumed`, `is_bundle_slot_consumed`,
        // `consume_bundle_slot`, `consume_tkd_session`, `is_tkd_session_consumed_for`):
        assert!(vault.is_tkd_session_consumed(0));
        assert!(vault.is_tkd_session_consumed_for(&[0x44; 32], 0));
        assert!(vault.consume_tkd_session(0).await.is_err());

        let zero_fence_data = SignerVaultData::generate_fresh(
            1,
            ThresholdKeySlot::Root,
            1,
            vec![],
            vec![],
            BTreeMap::new(),
        );
        let mut root_vault = IsolatedSignerVault::create_with_rounds(
            context.child("root_zero_fence"),
            "signer-root-zero-fence",
            zero_fence_data,
            b"pass",
            50,
        )
        .await
        .unwrap();
        assert_eq!(root_vault.fenced_high_water_bounds(), (None, None));
        assert!(!root_vault.is_bundle_consumed(0));
        assert!(!root_vault.is_bundle_slot_consumed(0, 0));
        root_vault
            .fence_attested_high_water_exact(Some(0), Some(0))
            .await
            .unwrap();
        assert_eq!(root_vault.fenced_high_water_bounds(), (Some(0), Some(0)));
        assert!(root_vault.is_bundle_consumed(0));
        assert!(root_vault.is_bundle_slot_consumed(0, 0));
        assert!(!root_vault.is_bundle_consumed(1));
        assert!(root_vault.consume_bundle_slot(0, 0, *b"FENCED0").await.is_err());
        root_vault.consume_bundle_slot(1, 0, *b"ALLOW01").await.unwrap();

        // A retry keeps the base session id and counts in the bits above it. The fence must cover
        // it, and a floor copied from a retried id must not fence the sessions that follow.
        let retry = |base: u64| (1 << rta_core::p2p_node::TKD_RETRY_SHIFT) | base;
        root_vault
            .fence_attested_high_water_exact(None, Some(retry(500)))
            .await
            .unwrap();
        assert_eq!(root_vault.fenced_high_water_bounds(), (Some(0), Some(500)));
        for (session, fenced) in [(300, true), (500, true), (501, false)] {
            assert_eq!(root_vault.is_tkd_session_consumed(session), fenced);
            assert_eq!(root_vault.is_tkd_session_consumed(retry(session)), fenced);
        }

        // Regression 2: WAL updates and deletes MUST supersede legacy `scoped_runtime_meta`
        // even if a crash left stale entries in `scoped_runtime_meta`!
        let k_upd = crate::signer_vault::slots::SlotKey::new([0xA1; 49]);
        let k_del = crate::signer_vault::slots::SlotKey::new([0xB2; 49]);
        vault
            .scoped_runtime_meta
            .as_mut()
            .unwrap()
            .put(k_upd.clone(), b"legacy-old".to_vec());
        vault
            .scoped_runtime_meta
            .as_mut()
            .unwrap()
            .put(k_del.clone(), b"legacy-zombie".to_vec());
        crate::signer_vault::slots::sync(&mut vault.scoped_runtime_meta)
            .await
            .unwrap();
        // Append WAL PUT for k_upd and DEL for k_del, then simulate crash leaving stale legacy meta:
        vault
            .apply_scoped_runtime_mutations(
                &[(k_upd.clone(), b"wal-new".to_vec())],
                std::slice::from_ref(&k_del),
                false,
            )
            .await
            .unwrap();
        // Re-inject stale legacy copies directly into `scoped_runtime_meta` to simulate crash
        // between `scoped_runtime_wal.sync()` and legacy `scoped_runtime_meta.sync()`.
        vault
            .scoped_runtime_meta
            .as_mut()
            .unwrap()
            .put(k_upd.clone(), b"legacy-old".to_vec());
        vault
            .scoped_runtime_meta
            .as_mut()
            .unwrap()
            .put(k_del.clone(), b"legacy-zombie".to_vec());
        crate::signer_vault::slots::sync(&mut vault.scoped_runtime_meta)
            .await
            .unwrap();
        drop(vault);

        let mut reopened = IsolatedSignerVault::open_with_rounds(
            context.child("rt_reopen"),
            "signer-rt-wal",
            b"pass",
            50,
        )
        .await
        .unwrap();
        assert_eq!(
            reopened.scoped_runtime_records.get(&k_upd).map(Vec::as_slice),
            Some(&b"wal-new"[..]),
            "WAL PUT must not be overwritten by stale legacy scoped_runtime_meta on reopen"
        );
        assert!(
            !reopened.scoped_runtime_records.contains_key(&k_del),
            "WAL DEL must not be resurrected by stale legacy scoped_runtime_meta on reopen"
        );
        // A later compaction prunes the original delete. The stale legacy copy must
        // not reappear on the first restart that replays only the compacted WAL.
        let updates = vec![(k_upd.clone(), b"newer".to_vec()); 4096];
        reopened
            .apply_scoped_runtime_mutations(&updates, &[], false)
            .await
            .unwrap();
        drop(reopened);
        let compacted = IsolatedSignerVault::open_with_rounds(
            context.child("rt_compacted"),
            "signer-rt-wal",
            b"pass",
            50,
        )
        .await
        .unwrap();
        assert!(!compacted.scoped_runtime_records.contains_key(&k_del));
        assert_eq!(compacted.scoped_runtime_records[&k_upd], b"newer");
    });
}
