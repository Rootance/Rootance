use super::*;

#[test]
fn retired_legacy_k0_signer_serves_archived_dispute_proof_after_cold_restart() {
    exercise_retained_k0(false);
}

#[test]
fn qvsp_app_witness_requires_reloaded_binding_and_preserves_response_window() {
    exercise_retained_k0(true);
}

fn exercise_retained_k0(app: bool) {
    use rta_core::{
        pq_vetkd::{
            compute_vetkd_delta_z_digest, generate_transport_keypair, protocol::Session,
            run_pq_vetkd_dkg_with_rho, run_quorum_distributed_sample_g,
        },
        threshold::{AttemptContext, OrderContext, VetKdDecision},
    };

    let mut rng = rand_chacha::ChaCha20Rng::seed_from_u64(615);
    let books = setup_pairwise_prf_network(3, &mut rng);
    let rho = [0x65; 32];
    let (mpk, shares) =
        run_pq_vetkd_dkg_with_rho(1, 2, &[1, 2, 3], 2, &books, rho, &mut rng).unwrap();
    let k0 = mpk.master_key_id().unwrap();
    let payload = try_replica_vetkd_share_to_vault_bytes(&shares[&1]).unwrap();
    let data = SignerVaultData::generate_fresh_vetkd(
        1,
        1,
        payload,
        books[&1].peer_seeds.clone(),
    );

    deterministic::Runner::seeded(616).start(|ctx| async move {
        let mut v = IsolatedSignerVault::create_with_rounds(
            ctx.child("k0_writer"),
            "retired_k0",
            data,
            b"pass",
            50,
        )
        .await
        .unwrap();
        assert!(!v.imported_mode());

        let d = VetKdDecision {
            attempt: AttemptContext {
                order: OrderContext {
                    version: 21,
                    chain_id: "k0-chain".into(),
                    key_slot: ThresholdKeySlot::VetKd,
                    key_id: k0.into(),
                    call_id: 9,
                    enqueued_height: 5,
                    expires_at_height: 120,
                    request_digest: [0x41; 32].into(),
                },
                exec_epoch: 1,
                roster_root: [0x42; 32].into(),
                attempt: 0,
                authorization_id: [0x43; 32].into(),
                policy_version: 21,
            },
            signers: vec![1, 2],
            pair_version_root: [0x44; 32].into(),
            session_id: 9,
            slot_id: 0,
            use_index: 1,
        };
        let frame = crate::signer_worker::derivation_frame(&d).unwrap();
        let app_scope = rta_core::pq_vetkd::VetKdIdentityScope::AppStateGuarded {
            ns_owner: rta_core::qvsp::NamespaceOwner::Account {
                owner_account: rta_core::account_id::AccountId::from_u128(1 << 64),
            },
            collection_slug: "docs".into(),
            expected_instance_id: 1,
            expected_policy_seq: 1,
        }
        .canonical_scope_for_chain("k0-chain");
        let scope = if app {
            app_scope.as_str()
        } else {
            "chain:k0-chain|acct"
        };
        let (tpk, _) = generate_transport_keypair(&mut rng);
        let versions = BTreeMap::from([((1, 2), 1), ((1, 3), 1), ((2, 3), 1)]);
        let session = Session {
            chain: "k0-chain",
            epoch: 1,
            sid: 9,
            use_index: 1,
            slot_id: 0,
            decision: frame.binding_digest,
            request: frame.request_digest,
            signers: &d.signers,
            master: &mpk,
            scope,
            identity: "bob",
            ct: None,
            tpk: &tpk,
            versions: &versions,
        };
        let (delta, _) =
            run_quorum_distributed_sample_g(&shares, &d.signers, 9, 0, scope, "bob", &mut rng)
                .unwrap();
        let input = session.share_input().unwrap();
        let loaded = v.load_cached_vetkd_share(1, &mpk).unwrap();
        v.record_authorized(frame).await.unwrap();
        v.open_reserved_slot(&loaded, &frame).await.unwrap();

        let mut contributions = Vec::new();
        let mut keys = BTreeMap::new();
        let mut anchors = BTreeMap::new();
        for &id in &d.signers {
            let key = crate::mldsa_scheme::MlDsa65PrivateKey::from_seed_bytes(if id == 1 {
                *v.data.auth_sk_seed
            } else {
                [id as u8; 32]
            });
            keys.insert(id, *key.raw_pk_bytes());
            let share = if id == 1 { &loaded } else { &shares[&id] };
            anchors.insert(
                id,
                ByteArray::new(share.public_anchor.anchor_commitment(1, id).unwrap()),
            );
            contributions.push(session.contribute(share, &delta, key.raw_sk_bytes()).unwrap());
        }
        let expected_agg = session.aggregate(&contributions, &keys, &anchors).unwrap();
        let binding = VetKdDerivedBinding {
            decision: frame.binding_digest.into(),
            epoch: 1,
            session_id: 9,
            slot_id: 0,
            delta_z_digest: compute_vetkd_delta_z_digest(&delta).into(),
            transcript_digest: [0x45; 32].into(),
            output_digest: contributions[0].claim().unwrap().output_digest,
            retain_through: if app {
                120 + rta_core::threshold_history::VETKD_DISPUTE_CHALLENGE_WINDOW_BLOCKS
                    + rta_core::threshold_history::VETKD_DISPUTE_RESPONSE_WINDOW_BLOCKS
            } else {
                120
            },
            path: Some(contributions[0].delivery_path().unwrap()),
            public_tpk_verified: false,
        };
        v.save_dispute_input(
            &frame,
            &DisputeInput {
                decision: d.clone(),
                input: input.clone(),
                mpk_digest: mpk.mpk_digest,
                versions: versions.clone(),
                delta: ByteBuf::from(delta.to_vec()),
                ciphertext: None,
            },
        )
        .await
        .unwrap();
        if app {
            assert!(v.frame_binding(&frame).unwrap().is_none());
        }
        v.record_frame_binding(&frame, &binding).await.unwrap();
        if app {
            use crate::signer_worker::check_app_witness;
            drop(v);
            let mut reopened = IsolatedSignerVault::open_with_rounds(
                ctx.child("app_witness"),
                "retired_k0",
                b"pass",
                50,
            )
            .await
            .unwrap();
            let saved = reopened.frame_binding(&frame).unwrap().unwrap();
            check_app_witness(&d, 1, &saved, &contributions[0]).unwrap();
            assert!(check_app_witness(&d, 1, &saved, &contributions[1]).is_err());
            let mut wrong = saved.clone();
            wrong.output_digest = [0; 32].into();
            assert!(check_app_witness(&d, 1, &wrong, &contributions[0]).is_err());
            let mut another = d.clone();
            another.session_id += 1;
            assert!(check_app_witness(&another, 1, &saved, &contributions[0]).is_err());
            let limit = binding.retain_through;
            reopened
                .checkpoint(limit, [12; 32], 1, [0x77; 32])
                .await
                .unwrap();
            assert!(reopened
                .read_dispute_blob(DISPUTE_INPUT, &frame)
                .await
                .is_ok());
            assert_eq!(reopened.frame_binding(&frame).unwrap(), Some(binding));
            reopened
                .checkpoint(limit + 1, [13; 32], 1, [0x77; 32])
                .await
                .unwrap();
            assert!(reopened.frame_binding(&frame).unwrap().is_none());
            assert!(reopened
                .read_dispute_blob(DISPUTE_INPUT, &frame)
                .await
                .is_err());
            assert!(reopened.record_authorized(frame).await.is_err());
            return;
        }
        // Record pre-exit `K_0` accounting watermark (`used = 1`) so post-exit advancement to
        // height `121` exercises the `P2-1` retired-`K_0` monotonic counter & cleanup path.
        v.checkpoint(10, [10; 32], 1, [0x77; 32]).await.unwrap();

        // Exact `K_0` committee-exit sequence (`worker_rpc.rs:1512`, `P1-5`):
        // archive STARK proof -> `erase_superseded` (keeping `epoch = 1`, clearing payload) -> unlink input.
        let preserved = v
            .preserve_dispute_proofs(&BTreeMap::from([(k0, &mpk)]))
            .await
            .unwrap();
        assert_eq!(preserved, vec![frame]);
        v.erase_superseded(b"pass").await.unwrap();
        v.unlink_dispute_inputs(&preserved).await.unwrap();
        assert_eq!(v.data.epoch, 1);
        assert!(v.data.vetkd_mp12_payload.is_none());

        // Must serve archived dispute proof BEFORE restart even though `frame.epoch == v.data.epoch`!
        let proof_live = v
            .prove_disputed_derivation_post_delivery(&d, &input, &mpk, &versions, &delta)
            .await
            .unwrap();
        assert!(!proof_live.proof.is_empty());

        // Cold restart MUST NOT delete `DISPUTE_PROOF` as an orphan (`reconcile_scoped_storage_on_open`)!
        drop(v);
        let mut v = IsolatedSignerVault::open_with_rounds(
            ctx.child("k0_reopen"),
            "retired_k0",
            b"pass",
            50,
        )
        .await
        .unwrap();
        assert_eq!(v.frame_binding(&frame).unwrap(), Some(binding));
        assert!(v.read_dispute_blob(DISPUTE_PROOF, &frame).await.is_ok());
        assert!(v.read_dispute_blob(DISPUTE_INPUT, &frame).await.is_err());

        contributions[0] = v
            .prove_disputed_derivation_post_delivery(&d, &input, &mpk, &versions, &delta)
            .await
            .unwrap();
        assert!(!contributions[0].proof.is_empty());
        assert_eq!(
            session.aggregate(&contributions, &keys, &anchors).unwrap(),
            expected_agg
        );

        // `P2-1`: Once finalized height passes `retain_through` (`120 -> 121`), advancing via
        // `checkpoint_accounting` MUST NOT fail with `"rollback or foreign vault"` and MUST
        // reclaim the expired legacy `K_0` binding and archived `DISPUTE_PROOF` blob!
        let acc = rta_core::threshold::Accounting {
            master: rta_core::threshold::MasterUsage {
                master_key_id: k0.into(),
                used: 1,
                limit: rta_core::threshold::MASTER_LIMIT,
                retired: true,
            },
            spent_bundles: BTreeMap::new(),
            retired_masters: BTreeMap::new(),
            rotation_seq: BTreeMap::new(),
            signed_genesis: true,
            crls: BTreeMap::new(),
            ceremonies: BTreeMap::new(),
            vetkd_epoch_used: BTreeMap::from([(1, 1)]),
            vetkd_epoch_capacity: BTreeMap::new(),
            vetkd_policy: None,
            rootance_issuer_urls: true,
        };
        v.checkpoint_accounting(121, [121; 32], &acc, [0x77; 32])
            .await
            .unwrap();
        assert_eq!(v.frame_binding(&frame).unwrap(), None);
        assert!(v.read_dispute_blob(DISPUTE_PROOF, &frame).await.is_err());
        assert!(!v.has_legacy_vetkd_bindings());
        // Subsequent height advancement after all legacy bindings are gone stays monotonic.
        v.checkpoint_accounting(122, [122; 32], &acc, [0x77; 32])
            .await
            .unwrap();
    });
}
