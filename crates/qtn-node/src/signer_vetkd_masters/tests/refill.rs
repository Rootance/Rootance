use super::*;

#[test]
fn staged_master_replenishment_compacts_expired_slots_and_preserves_inflight_identity() {
    use qtn_core::account_id::AccountId;
    use qtn_core::committee::{CommitteeEpochState, L2SignerRegistration};
    use qtn_core::threshold::Id;

    let mut rng = rand_chacha::ChaCha20Rng::seed_from_u64(611);
    let books = setup_pairwise_prf_network(3, &mut rng);
    let data = SignerVaultData::generate_fresh_vetkd(
        1,
        1,
        Zeroizing::new(vec![]),
        books[&1].peer_seeds.clone(),
    );
    let rho = [0x61; 32];
    let (mpk, mut committee) =
        run_pq_vetkd_dkg_with_rho(1, 2, &[1, 2, 3], 4, &books, rho, &mut rng).unwrap();
    let k1 = mpk.master_key_id().unwrap();
    let rep1 = committee[&1].clone();
    let old_anchor = rep1.public_anchor.anchor_commitment(1, 1).unwrap();

    deterministic::Runner::seeded(612).start(|ctx| async move {
        let mut v = IsolatedSignerVault::create_with_rounds(
            ctx.child("writer"),
            "staged_repl",
            data,
            b"pass",
            50,
        )
        .await
        .unwrap();
        v.import_vetkd_master(&k1, &rho, &old_anchor, &rep1)
            .await
            .unwrap();

        let auth_pk =
            *crate::mldsa_scheme::MlDsa65PrivateKey::from_seed_bytes(*v.data.auth_sk_seed)
                .raw_pk_bytes();
        let acct = AccountId::from_u128(1 << 80);
        let member = L2SignerRegistration {
            account: acct,
            auth_pk: ByteArray::new(auth_pk),
            kem_ek: v.data.kem_ek.clone(),
            endpoint_hint: "127.0.0.1:0".into(),
            registered_height: 1,
            active: true,
            key_lock_until_height: 0,
        };
        let make_state = |anchor: [u8; 32]| CommitteeEpochState {
            transport_keys: BTreeMap::new(),
            key_slot: ThresholdKeySlot::VetKd,
            epoch: 1,
            threshold: 2,
            public_key_bytes: ByteBuf::from(cbor2::to_canonical_vec(&mpk).unwrap()),
            members: BTreeMap::from([(1, acct)]),
            share_commitments: BTreeMap::from([(1, ByteArray::new(anchor))]),
            pending_reshare: None,
            pairwise_seed_commitments: BTreeMap::new(),
            pair_versions: BTreeMap::new(),
            active_signing_disputes: BTreeMap::new(),
        };

        // 1. Consume and expire `slot 0` (`retain_through = 10`, `checkpoint` at height 11),
        //    leaving `slots 1..4` live while `slot 0` is pruned from `SLOT_INDEX` (`P1-4`).
        let f0 = ConsumedNonceFrame {
            kind: NonceTombstoneKind::VetKdSession,
            key_slot: ThresholdKeySlot::VetKd,
            epoch: 1,
            primary_id: 1,
            sub_slot: 1,
            bitmap: 0,
            key_id: k1,
            request_digest: [0x11; 32],
            binding_digest: [0x12; 32],
        };
        let loaded0 = v.load_cached_vetkd_share(1, &mpk).unwrap();
        v.record_authorized(f0).await.unwrap();
        v.open_reserved_slot(&loaded0, &f0).await.unwrap();
        v.record_frame_binding(
            &f0,
            &VetKdDerivedBinding {
                decision: f0.binding_digest.into(),
                epoch: 1,
                session_id: 1,
                slot_id: 0,
                delta_z_digest: [0x13; 32].into(),
                transcript_digest: [0x14; 32].into(),
                output_digest: [0x15; 32].into(),
                retain_through: 10,
                path: None,
                public_tpk_verified: true,
            },
        )
        .await
        .unwrap();
        let (scope_old, _) = v
            .local_identity("staged-chain", Id::new(k1), &make_state(old_anchor), &member)
            .unwrap();
        v.checkpoint_master(11, [11; 32], 1, 1, scope_old, k1.into())
            .await
            .unwrap();
        assert!(!v.has_scoped_slot(1, 0, &k1), "expired slot 0 must be reclaimed");
        assert!(v.has_scoped_slot(1, 1, &k1));

        // 2. Compact expired `slot 0` out of the anchor window before replenishing slots `4, 5`
        //    (`P1-4`: avoids `UNRESTORED_VETKD_SLOT_PUBLIC_VOFF` while preserving live slots `1..4`).
        for share in committee.values_mut() {
            share.public_anchor.perturb_commitments.remove(&0);
            share.public_anchor.pool_v_off_packed.remove(&0);
            share.perturbation_pool.remove(&0);
        }
        let added =
            qtn_core::pq_vetkd::replenish_vetkd_perturbation_pool_dev(&mut committee, 2, &mut rng)
                .unwrap();
        assert_eq!(added, vec![4, 5]);

        let mut candidate = (*v.load_cached_vetkd_share(1, &mpk).unwrap()).clone();
        v.restore_imported_public_slots(1, &k1, &mut candidate)
            .await
            .unwrap();
        candidate
            .public_anchor
            .perturb_commitments
            .retain(|&id, _| v.has_scoped_slot(1, id, &k1));
        candidate
            .public_anchor
            .pool_v_off_packed
            .retain(|&id, _| v.has_scoped_slot(1, id, &k1));
        candidate
            .perturbation_pool
            .retain(|&id, _| v.has_scoped_slot(1, id, &k1));
        for sid in [4u64, 5] {
            candidate
                .public_anchor
                .perturb_commitments
                .insert(sid, committee[&1].public_anchor.perturb_commitments[&sid]);
            candidate
                .public_anchor
                .pool_v_off_packed
                .insert(sid, committee[&1].public_anchor.pool_v_off_packed[&sid].clone());
            candidate
                .perturbation_pool
                .insert(sid, committee[&1].perturbation_pool[&sid].clone());
        }
        let new_anchor = candidate.public_anchor.anchor_commitment(1, 1).unwrap();

        // 3. Stage replenishment (`P1-3`): live `HEADER` MUST remain `old_anchor` across a cold
        //    restart before L1 finalizes `ReplenishVetKdMasterPool`!
        v.stage_imported_master_slots(&k1, &rho, 4, 6, &new_anchor, [0x99; 32], &candidate)
            .await
            .unwrap();
        assert_eq!(v.imported_commitment(&k1).unwrap(), old_anchor);
        assert_eq!(
            v.staged_master_pool_info(1, &k1).unwrap().unwrap().new_anchor,
            new_anchor
        );
        drop(v);
        let mut v = IsolatedSignerVault::open_with_rounds(
            ctx.child("reopen_staged"),
            "staged_repl",
            b"pass",
            50,
        )
        .await
        .unwrap();
        assert_eq!(v.imported_commitment(&k1).unwrap(), old_anchor);
        assert_eq!(
            v.staged_master_pool_info(1, &k1).unwrap().unwrap().new_anchor,
            new_anchor
        );
        // Both `old_anchor` (live HEADER) and `new_anchor` (staged candidate) pass identity checks.
        v.local_identity("staged-chain", Id::new(k1), &make_state(old_anchor), &member)
            .unwrap();
        v.local_identity("staged-chain", Id::new(k1), &make_state(new_anchor), &member)
            .unwrap();

        // `P1-1`: Observing `old_anchor` still on L1 after restart MUST NOT delete the pending
        // staged candidate (retrying replenishment or serving orders before finality calls this).
        assert!(!v
            .accept_staged_master_pool(1, &k1, &old_anchor)
            .await
            .unwrap());
        assert_eq!(
            v.staged_master_pool_info(1, &k1).unwrap().unwrap().new_anchor,
            new_anchor
        );
        assert_eq!(v.imported_commitment(&k1).unwrap(), old_anchor);

        // `P2-4`: Verify `accept_staged_master_pool(1, &k1, &old_anchor)` takes the zero-decrypt
        // 32-byte prefix fast path without opening the staged ciphertext body: corrupt the
        // ciphertext byte after the 112-byte metadata header in memory and confirm calling with
        // `old_anchor` still returns `Ok(false)` (leaving the staged entry untouched), whereas
        // calling with `new_anchor` actually decrypts and rejects the corrupted ciphertext!
        {
            let sk = address(STAGED_MASTER_HEADER, 1, 0, &k1);
            let orig = v.scoped_store().unwrap().get(&sk).unwrap().clone();
            let mut mutated = orig.clone();
            mutated[120] ^= 0xFF;
            v.vetkd_slots.as_mut().unwrap().put(sk.clone(), mutated);
            assert!(!v
                .accept_staged_master_pool(1, &k1, &old_anchor)
                .await
                .unwrap());
            assert!(v.scoped_store().unwrap().get(&sk).is_some());
            assert!(v
                .accept_staged_master_pool(1, &k1, &new_anchor)
                .await
                .is_err());
            for offset in [32, 64, 103, 111] {
                let mut changed = orig.clone();
                changed[offset] ^= 1;
                v.vetkd_slots.as_mut().unwrap().put(sk.clone(), changed);
                assert!(v.staged_master_pool_info(1, &k1).is_err());
                assert_eq!(v.imported_commitment(&k1).unwrap(), old_anchor);
            }
            v.vetkd_slots.as_mut().unwrap().put(sk, orig);
        }

        // 4. Promote staged pool after L1 finalization (`P1-3`), then verify that a
        //    pre-replenishment order on `slot 1` that has NOT yet started `SampleG` (`P1-2`)
        //    STILL passes `local_identity` under `old_anchor` AND opens its `PRIOR_HEADER` slot!
        assert!(v.accept_staged_master_pool(1, &k1, &new_anchor).await.unwrap());
        assert!(v.staged_master_pool_info(1, &k1).unwrap().is_none());
        assert_eq!(v.imported_commitment(&k1).unwrap(), new_anchor);

        v.local_identity("staged-chain", Id::new(k1), &make_state(old_anchor), &member)
            .unwrap();
        let prior_rep = v
            .load_cached_vetkd_share_for_anchor(1, &mpk, Some(&old_anchor))
            .unwrap();
        let f_pre = ConsumedNonceFrame {
            kind: NonceTombstoneKind::VetKdSession,
            key_slot: ThresholdKeySlot::VetKd,
            epoch: 1,
            primary_id: 2,
            sub_slot: 2,
            bitmap: 1,
            key_id: k1,
            request_digest: [0x21; 32],
            binding_digest: [0x22; 32],
        };
        v.record_authorized(f_pre).await.unwrap();
        v.open_reserved_slot(&prior_rep, &f_pre).await.unwrap();
        prior_rep
            .open_anchor_slot(1)
            .unwrap()
            .verify_against_commitment(1, 1, &old_anchor, 1)
            .unwrap();

        // Post-replenishment order on `slot 5` passes `local_identity` under `new_anchor` and opens!
        v.local_identity("staged-chain", Id::new(k1), &make_state(new_anchor), &member)
            .unwrap();
        let new_rep = v
            .load_cached_vetkd_share_for_anchor(1, &mpk, Some(&new_anchor))
            .unwrap();
        let f_post = ConsumedNonceFrame {
            kind: NonceTombstoneKind::VetKdSession,
            key_slot: ThresholdKeySlot::VetKd,
            epoch: 1,
            primary_id: 3,
            sub_slot: 3,
            bitmap: 5,
            key_id: k1,
            request_digest: [0x31; 32],
            binding_digest: [0x32; 32],
        };
        v.record_authorized(f_post).await.unwrap();
        v.open_reserved_slot(&new_rep, &f_post).await.unwrap();
        new_rep
            .open_anchor_slot(5)
            .unwrap()
            .verify_against_commitment(1, 1, &new_anchor, 5)
            .unwrap();
    });
}

#[test]
fn staged_master_index_does_not_pin_expired_historical_chunks() {
    let mut rng = rand_chacha::ChaCha20Rng::seed_from_u64(617);
    let books = setup_pairwise_prf_network(3, &mut rng);
    let data = SignerVaultData::generate_fresh_vetkd(
        1,
        1,
        Zeroizing::new(vec![]),
        books[&1].peer_seeds.clone(),
    );
    let rho = [0x67; 32];
    let (mpk, mut committee) =
        run_pq_vetkd_dkg_with_rho(1, 2, &[1, 2, 3], 2, &books, rho, &mut rng).unwrap();
    let k1 = mpk.master_key_id().unwrap();
    let rep1 = committee[&1].clone();
    let old_anchor = rep1.public_anchor.anchor_commitment(1, 1).unwrap();

    deterministic::Runner::seeded(618).start(|ctx| async move {
        let mut v = IsolatedSignerVault::create_with_rounds(
            ctx.child("p2_5_writer"),
            "staged_no_pin",
            data,
            b"pass",
            50,
        )
        .await
        .unwrap();
        v.import_vetkd_master(&k1, &rho, &old_anchor, &rep1)
            .await
            .unwrap();
        assert_eq!(
            v.storage_ctx.scan(&v.slot_blob_partition).await.unwrap().len(),
            1,
            "initial 2 slots live in chunk 0"
        );

        // Stage slots `2, 3` in chunk 1 while slots `0, 1` remain live in chunk 0.
        let added = qtn_core::pq_vetkd::replenish_vetkd_perturbation_pool_dev(
            &mut committee,
            2,
            &mut rng,
        )
        .unwrap();
        assert_eq!(added, vec![2, 3]);
        let mut candidate = (*v.load_cached_vetkd_share(1, &mpk).unwrap()).clone();
        v.restore_imported_public_slots(1, &k1, &mut candidate)
            .await
            .unwrap();
        for sid in [2u64, 3] {
            candidate
                .public_anchor
                .perturb_commitments
                .insert(sid, committee[&1].public_anchor.perturb_commitments[&sid]);
            candidate
                .public_anchor
                .pool_v_off_packed
                .insert(sid, committee[&1].public_anchor.pool_v_off_packed[&sid].clone());
            candidate
                .perturbation_pool
                .insert(sid, committee[&1].perturbation_pool[&sid].clone());
        }
        let new_anchor = candidate.public_anchor.anchor_commitment(1, 1).unwrap();
        v.stage_imported_master_slots(&k1, &rho, 2, 4, &new_anchor, [0x71; 32], &candidate)
            .await
            .unwrap();
        assert_eq!(
            v.storage_ctx.scan(&v.slot_blob_partition).await.unwrap().len(),
            2,
            "live chunk 0 + staged chunk 1"
        );

        // Consume and expire ALL historical slots (`0, 1`) in chunk 0 while the staged
        // candidate is still pending (`P2-5`): chunk 0 MUST be reclaimed immediately!
        let loaded = v.load_cached_vetkd_share(1, &mpk).unwrap();
        for sid in [0u64, 1] {
            let f = ConsumedNonceFrame {
                kind: NonceTombstoneKind::VetKdSession,
                key_slot: ThresholdKeySlot::VetKd,
                epoch: 1,
                primary_id: sid + 1,
                sub_slot: (sid + 1) as u32,
                bitmap: sid as u32,
                key_id: k1,
                request_digest: [0x80 + sid as u8; 32],
                binding_digest: [0x90 + sid as u8; 32],
            };
            v.record_authorized(f).await.unwrap();
            v.open_reserved_slot(&loaded, &f).await.unwrap();
            v.record_frame_binding(
                &f,
                &VetKdDerivedBinding {
                    decision: f.binding_digest.into(),
                    epoch: 1,
                    session_id: sid + 1,
                    slot_id: sid,
                    delta_z_digest: [0xA0; 32].into(),
                    transcript_digest: [0xA1; 32].into(),
                    output_digest: [0xA2; 32].into(),
                    retain_through: 20,
                    path: None,
                    public_tpk_verified: true,
                },
            )
            .await
            .unwrap();
        }
        v.checkpoint_master(21, [21; 32], 2, 2, [0x55; 32], k1.into())
            .await
            .unwrap();
        assert!(!v.has_scoped_slot(1, 0, &k1));
        assert!(!v.has_scoped_slot(1, 1, &k1));
        assert_eq!(
            v.storage_ctx.scan(&v.slot_blob_partition).await.unwrap().len(),
            1,
            "P2-5: pending STAGED_MASTER_INDEX must NOT pin expired historical chunk 0"
        );

        // Reopen from disk while still pending, then promote `new_anchor`: only staged chunk 1
        // survives and slots `2, 3` open cleanly.
        drop(v);
        let mut v = IsolatedSignerVault::open_with_rounds(
            ctx.child("p2_5_reopen"),
            "staged_no_pin",
            b"pass",
            50,
        )
        .await
        .unwrap();
        assert_eq!(
            v.storage_ctx.scan(&v.slot_blob_partition).await.unwrap().len(),
            1
        );
        assert!(v.accept_staged_master_pool(1, &k1, &new_anchor).await.unwrap());
        assert!(!v.has_scoped_slot(1, 0, &k1));
        assert!(!v.has_scoped_slot(1, 1, &k1));
        assert!(v.has_scoped_slot(1, 2, &k1));
        assert!(v.has_scoped_slot(1, 3, &k1));
        let promoted = v
            .load_cached_vetkd_share_for_anchor(1, &mpk, Some(&new_anchor))
            .unwrap();
        let f2 = ConsumedNonceFrame {
            kind: NonceTombstoneKind::VetKdSession,
            key_slot: ThresholdKeySlot::VetKd,
            epoch: 1,
            primary_id: 3,
            sub_slot: 3,
            bitmap: 2,
            key_id: k1,
            request_digest: [0xB1; 32],
            binding_digest: [0xB2; 32],
        };
        v.record_authorized(f2).await.unwrap();
        v.open_reserved_slot(&promoted, &f2).await.unwrap();
        promoted
            .open_anchor_slot(2)
            .unwrap()
            .verify_against_commitment(1, 1, &new_anchor, 2)
            .unwrap();
    });
}
