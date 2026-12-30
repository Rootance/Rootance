use super::*;
use commonware_runtime::{Blob as _, Storage as _};
use rta_core::{
    chain_kernel::{sign_passkey_tx_for_chain, ChainAuthSnapshot},
    state_delta::{
        acct_state_key, tsa_digest_state_key, BeaconNamespaceEntry, StateDelta,
        TimestampAnchorRecord, RTA_STATE_MAX_VALUE_BYTES,
    },
};

#[test]
fn fixed_state_open_preserves_legacy_variable_journal() {
    deterministic::Runner::default().start(|context| async move {
        let (blob, _) = context.open("old-state-log_data", &[0; 8]).await.unwrap();
        blob.write_at(
            0,
            vec![1, 2, 3],
            commonware_runtime::WriteOptions::default(),
        )
        .await
        .unwrap();
        blob.sync().await.unwrap();
        drop(blob);
        let err = StorageEngine::open_simulation(context.child("old"), "old")
            .await
            .err()
            .expect("variable journal cannot be opened as fixed");
        assert!(err.contains("UNSUPPORTED_STATE_LAYOUT"), "{err}");
        assert_eq!(
            context.open("old-state-log_data", &[0; 8]).await.unwrap().1,
            3
        );
    });
}

#[test]
fn phase1_f02_f03_size_guards_and_cold_auth_cache_cross_block_retention() {
    let executor = deterministic::Runner::default();
    executor.start(|context| async move {
        let mut chain = make_small_chain(901);
        let proposer = AccountId::GATEWAY_PROPOSER;
        let (pk_a, sk_a) = ml_dsa_65::KG::keygen_from_seed(&[0x41; 32]);
        let (pk_b, _sk_b) = ml_dsa_65::KG::keygen_from_seed(&[0x42; 32]);
        let pk_a_bytes = pk_a.into_bytes().to_vec();
        let pk_b_bytes = pk_b.into_bytes().to_vec();
        let cred_a = PasskeyCredential {
            cred_id: "cold-a".into(),
            alg: CosePasskeyAlg::MlDsa65PostQuantum,
            public_key_bytes: pk_a_bytes.clone().into(),
            webauthn_rp_id_sha256: None,
        };
        let cred_b = PasskeyCredential {
            cred_id: "cold-b".into(),
            alg: CosePasskeyAlg::MlDsa65PostQuantum,
            public_key_bytes: pk_b_bytes.into(),
            webauthn_rp_id_sha256: None,
        };
        let acct_a = derive_account_id(
            CosePasskeyAlg::MlDsa65PostQuantum,
            &cred_a.public_key_bytes,
            0,
        );
        let acct_b = derive_account_id(
            CosePasskeyAlg::MlDsa65PostQuantum,
            &cred_b.public_key_bytes,
            0,
        );
        chain.genesis_unix_ms = 1_750_000_000_000;
        chain.last_block_timestamp_ms = chain.genesis_unix_ms;
        chain
            .apply_system_op(SystemOp::RegisterAccount {
                account: acct_a,
                credential: cred_a,
                derivation_nonce: 0,
                pq_lock: true,
                add_bond_urta: 0,
                add_liquid_urta: 500_000 * MICRO_RTA,
            })
            .unwrap();
        chain
            .apply_system_op(SystemOp::RegisterAccount {
                account: acct_b,
                credential: cred_b,
                derivation_nonce: 0,
                pq_lock: true,
                add_bond_urta: 0,
                add_liquid_urta: 500_000 * MICRO_RTA,
            })
            .unwrap();
        chain.clear_genesis_system_ops();

        let mut store = StorageEngine::open_simulation(context.child("f02_store"), "val-f02")
            .await
            .unwrap();
        store
            .seed_genesis_if_empty(&chain, [0x12; 32])
            .await
            .unwrap();

        // F-02 write guard #1: pending_blocks must reject > MAX_STORED_BLOCK_RECORD_BYTES before appending!
        let oversized_block = vec![0xABu8; MAX_STORED_BLOCK_RECORD_BYTES + 1];
        let pend_err = store
            .append_pending_block(1, [0x33; 32], oversized_block)
            .await
            .unwrap_err();
        assert!(
            pend_err.contains("MAX_STORED_BLOCK_RECORD_BYTES"),
            "unexpected pending block error: {pend_err}"
        );
        assert!(
            !store.is_poisoned(),
            "rejected oversized write must not poison StorageEngine"
        );

        // F-02 write guard #2: StateDelta::to_kv_writes() must reject > RTA_STATE_MAX_VALUE_BYTES!
        let mut bad_acct = chain.accounts[&acct_a].clone();
        let huge_id = String::from_utf8(vec![b'x'; RTA_STATE_MAX_VALUE_BYTES + 64]).unwrap();
        bad_acct.credentials.insert(
            huge_id.clone(),
            PasskeyCredential {
                cred_id: huge_id,
                alg: CosePasskeyAlg::MlDsa65PostQuantum,
                public_key_bytes: pk_a_bytes.into(),
                webauthn_rp_id_sha256: None,
            },
        );
        let mut bad_delta = StateDelta {
            stake_rows: BTreeMap::new(),
            app_rows: BTreeMap::new(),
            governed_dacme: None,
            global_economics: chain.export_global_economics_state(),
            accounts: BTreeMap::new(),
            newly_created_accounts: BTreeSet::new(),
            reserve_rate_votes: BTreeMap::new(),
            cert_states: BTreeMap::new(),
            identities: BTreeMap::new(),
            dacme_attestations: BTreeMap::new(),
            l2_signers: BTreeMap::new(),
            committee_epochs: BTreeMap::new(),
            threshold_history: BTreeMap::new(),
            new_fraud_slashes: BTreeSet::new(),
            pending_syscalls: BTreeMap::new(),
            completed_receipts: BTreeMap::new(),
            pending_system_ops: BTreeMap::new(),
            beacon_buffer: BTreeMap::new(),
            beacon_entries: BTreeMap::new(),
            tkd_masters: BTreeMap::new(),
            tkd_directory: None,
            appended_ct_records: Vec::new(),
            appended_mtc_entries: Vec::new(),
            mtc_lifecycle_ops: Vec::new(),
            pre_commit_hints: None,
        };
        bad_delta.accounts.insert(acct_a, Some(bad_acct));
        let kv_err = bad_delta.to_kv_writes().unwrap_err();
        assert!(
            kv_err.contains("RTA_STATE_MAX_VALUE_BYTES"),
            "unexpected kv size error: {kv_err}"
        );

        // F-03: Enable paged mode so non-staker accounts acct_a & acct_b are paged out of RAM,
        // seed acct_b into ChainAuthSnapshot's ColdAuthCache, advance a block that mutates ONLY
        // acct_a, and verify acct_b stays warm in ColdAuthCache across `updated_with_delta`!
        let saved_b = chain.accounts[&acct_b].clone();
        chain.enable_paged_row_cache(64 * 1024, true, true);
        chain.paged_cache_mut().unwrap().clear_hot_rows();
        assert_eq!(chain.resident_non_staker_account_count(), 0);
        let snap0 = ChainAuthSnapshot::from_chain(&chain);
        assert!(snap0.get_account_arc(&acct_b).is_none());
        snap0.seed_cold_accounts(&[(acct_b, Some(saved_b.clone()))]);
        assert_eq!(
            snap0.get_account_arc(&acct_b).as_deref(),
            Some(&saved_b),
            "seeded cold account must resolve in O(1)"
        );

        let ts1 = chain.last_block_timestamp_ms + 2_000;
        let tx1 = sign_passkey_tx_for_chain(
            &chain.chain_id,
            acct_a,
            "cold-a",
            1,
            SystemPrimitivePayload::BurnRtaForGas {
                recipient: acct_a,
                gas_amount: 20,
                max_burn_urta: 50_000 * MICRO_RTA,
            },
            Some(&sk_a),
            None,
        );
        let mut unpaged_ref = make_small_chain(901);
        let _ = store.restore_chain_state(&mut unpaged_ref).await.unwrap();
        let pf = unpaged_ref.build_in_memory_strict_prefetch_view(
            proposer,
            ts1,
            std::slice::from_ref(&tx1),
            &[],
            true,
        );
        let out = chain
            .prepare_simplex_block_filtered_with_randao_hints_and_prefetch(
                proposer,
                1,
                ts1,
                1,
                [0x11; 32],
                None,
                vec![],
                vec![],
                vec![],
                vec![tx1],
                None,
                Some(&pf),
                false,
            )
            .unwrap();
        assert!(
            out.prepared.state_delta().pre_commit_hints.is_some(),
            "F-09 pre_commit_hints must be populated on prefetched execution"
        );
        let (_, comm1) = store
            .prepare_speculative_block([0x12; 32], 1, out.prepared.state_delta())
            .await
            .unwrap();
        let (blk1, delta1) = chain
            .finalize_prepared_simplex_block(out.prepared, Some(comm1))
            .unwrap();
        chain
            .commit_finalized_state_delta(&delta1, blk1.header_hash(), blk1.to_summary("b1"))
            .unwrap();
        // The direct commit API must also reject oversize input before mutating journals.
        let commit = |block| FinalizedBlockArchive {
            ledger_block: block, simplex_digest: [0x55; 32], simplex_block: b"test",
            certificate: b"qc", certified_digest: [0x55; 32],
        };
        let err = store.commit_block(commit(&blk1), &bad_delta).await.unwrap_err();
        assert!(err.contains("RTA_STATE_VALUE_TOO_LARGE"), "{err}");
        let hot = StoredHotAuthRecord {
            simplex_finality_cert: vec![0; MAX_STORED_BLOCK_RECORD_BYTES].into(),
            detached_witnesses: None,
            certified_digest: None,
        };
        assert!(hot.validate_encoded_size().is_err());
        assert!(!store.is_poisoned());
        assert_eq!(store.header_tiled_log().tree_size(), 0);
        store.commit_block(commit(&blk1), &delta1).await.unwrap();
        let snap1 = snap0.updated_with_delta(&delta1);
        assert_eq!(
            snap1.get_account_arc(&acct_b).as_deref(),
            Some(&saved_b),
            "F-03: untouched cold account acct_b MUST remain cached across updated_with_delta!"
        );
        assert_eq!(
            snap1.get_account_arc(&acct_a).unwrap().tx_nonce,
            1,
            "mutated cold account acct_a must reflect updated nonce in ColdAuthCache"
        );

        // Regression: once `acct_a` is promoted to hot (leaving a `HotFence` in `ColdAuthCache`)
        // and later evicted past `MAX_HOT_AUTH_PAGED_ACCOUNTS = 16,384`, it MUST remain visible
        // via `get_account_arc` (demoted into `ColdAuthCache`) and NEVER vanish as a cached `None`.
        let mut evict_delta = delta1.clone();
        evict_delta.accounts.clear();
        evict_delta.global_economics.height = 2;
        for i in 0u128..16_384 {
            let filler_id = AccountId::from_u128((1u128 << 80) + i + 1);
            if filler_id == acct_a || filler_id == acct_b {
                continue;
            }
            let mut filler = saved_b.clone();
            filler.account_id = filler_id;
            evict_delta.accounts.insert(filler_id, Some(filler));
        }
        let snap2 = snap1.updated_with_delta(&evict_delta);
        assert!(
            snap2.get_account(&acct_a).is_none(),
            "acct_a should have been evicted from hot map after 16,384 newer accounts"
        );
        assert_eq!(
            snap2.get_account_arc(&acct_a).map(|a| a.tx_nonce),
            Some(1),
            "evicted hot account acct_a must remain readable via ColdAuthCache (not masked by HotFence)"
        );
    });
}

#[test]
fn phase1_f01_f05_f06_cold_beacon_paging_chunked_index_and_tile_tamper_detection() {
    let executor = deterministic::Runner::default();
    executor.start(|context| async move {
        let tmp_dir = std::env::temp_dir().join(format!(
            "rta_phase1_tile_audit_{}_{}",
            std::process::id(),
            0xF056u32
        ));
        let _ = std::fs::remove_dir_all(&tmp_dir);
        let mut ref_chain = make_small_chain(902);
        let proposer = AccountId::GATEWAY_PROPOSER;
        let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&[0x51; 32]);
        let cred = PasskeyCredential {
            cred_id: "tsa-u".into(),
            alg: CosePasskeyAlg::MlDsa65PostQuantum,
            public_key_bytes: pk.into_bytes().to_vec().into(),
            webauthn_rp_id_sha256: None,
        };
        let user = derive_account_id(
            CosePasskeyAlg::MlDsa65PostQuantum,
            &cred.public_key_bytes,
            0,
        );
        ref_chain.genesis_unix_ms = 1_750_000_000_000;
        ref_chain.last_block_timestamp_ms = ref_chain.genesis_unix_ms;
        ref_chain
            .apply_system_op(SystemOp::RegisterAccount {
                account: user,
                credential: cred,
                derivation_nonce: 0,
                pq_lock: true,
                add_bond_urta: 0,
                add_liquid_urta: 500_000 * MICRO_RTA,
            })
            .unwrap();
        ref_chain.clear_genesis_system_ops();

        let mut store = StorageEngine::open_with_mtc_dir(
            context.child("run1"),
            "val-f0156",
            Sequential,
            StorageProfile::simulation_default(),
            Some(tmp_dir.clone()),
        )
        .await
        .unwrap();
        let gen_digest = [0x77; 32];
        store
            .seed_genesis_if_empty(&ref_chain, gen_digest)
            .await
            .unwrap();

        // Block 1: Mint Gas + anchor 3 TSA digests (`NS_BEACON` `TSA|` entries, `F-01`), then
        // advance to height 256 so L1HeaderTiledLog seals a full 256-leaf (8,192 B) `.tile`
        // AND mirrors it into Commonware Storage blobs!
        let mut parent_digest = gen_digest;
        let mut tsa_digests = Vec::new();
        for i in 0..3u8 {
            tsa_digests.push([0xA0 + i; 32]);
        }
        let mut b1_txs = vec![sign_passkey_tx_for_chain(
            &ref_chain.chain_id,
            user,
            "tsa-u",
            1,
            SystemPrimitivePayload::BurnRtaForGas {
                recipient: user,
                gas_amount: 100,
                max_burn_urta: 200_000 * MICRO_RTA,
            },
            Some(&sk),
            None,
        )];
        for (idx, d) in tsa_digests.iter().enumerate() {
            b1_txs.push(sign_passkey_tx_for_chain(
                &ref_chain.chain_id,
                user,
                "tsa-u",
                2 + idx as u64,
                SystemPrimitivePayload::AnchorTimestampDigest {
                    digest: ByteArray::new(*d),
                },
                Some(&sk),
                None,
            ));
        }

        for h in 1..=256u64 {
            let txs = if h == 1 {
                std::mem::take(&mut b1_txs)
            } else {
                Vec::new()
            };
            let ts = ref_chain.last_block_timestamp_ms + 2_000;
            let prep = ref_chain
                .prepare_simplex_block_speculative(proposer, h, ts, h, [h as u8; 32], vec![], txs, false)
                .unwrap();
            let (tok, comm) = store
                .prepare_speculative_block(parent_digest, h, prep.state_delta())
                .await
                .unwrap();
            let (blk, delta) = ref_chain
                .finalize_prepared_simplex_block(prep, Some(comm))
                .unwrap();
            ref_chain
                .commit_finalized_state_delta(
                    &delta,
                    blk.header_hash(),
                    blk.to_summary(format!("h{h}")),
                )
                .unwrap();
            let mut sd = [0u8; 32];
            sd[..8].copy_from_slice(&h.to_be_bytes());
            store
                .register_speculative_block(tok, sd, blk.header_hash())
                .unwrap();
            store
                .commit_block(
                    FinalizedBlockArchive {
                        ledger_block: &blk,
                        simplex_digest: sd,
                        simplex_block: b"blk",
                        certificate: b"qc",
                        certified_digest: sd,
                    },
                    &delta,
                )
                .await
                .unwrap();
            parent_digest = sd;
        }

        // F-06: Authenticated cold read batch + full 4-pillar integrity scrub must pass!
        let auth_keys = vec![
            acct_state_key(&user),
            tsa_digest_state_key(&tsa_digests[0]),
            [0xFE; 32],
        ];
        let auth_batch = store.get_authenticated_states_batch(&auth_keys).await.unwrap();
        assert!(auth_batch[0].1.is_some());
        assert!(auth_batch[1].1.is_some());
        assert!(auth_batch[2].1.is_none());
        let saved = store.commit_anchor.clone();
        store.commit_anchor.as_mut().unwrap().state_root = ByteArray::new([0xFF; 32]);
        assert!(store
            .get_authenticated_states_batch(&auth_keys)
            .await
            .is_err());
        store.commit_anchor = saved;

        // This tile fixture uses b"blk" as an opaque body. Only the explicit
        // simulation mode may skip an undecodable cold block.
        let err = store.scrub_storage_integrity(8).await.unwrap_err();
        assert!(
            err.contains("ARCHIVE_POR_INVALID_COLD_SIMPLEX_BLOCK"),
            "{err}"
        );
        let scrub = store
            .scrub_storage_integrity_with_options(8, false)
            .await
            .unwrap();
        assert_eq!(scrub.verified_archive_blocks, 0);
        assert_eq!(scrub.verified_header_tiles, 1);
        assert_eq!(scrub.verified_blob_tiles, 1);
        assert!(scrub.verified_state_proofs >= 1);

        // F-05 test #1: Flip 1 bit in the mirrored Commonware Storage `Blob` for L1 header tile 0/0 -> MUST fail!
        {
            let part = "val-f0156-l1-header-tiles";
            let mut name = vec![0u8];
            name.extend_from_slice(&0u64.to_be_bytes());
            let (blob, len) = context
                .child("run1")
                .child("engine_ext")
                .open(part, &name)
                .await
                .unwrap();
            assert_eq!(len, 8192);
            let orig = blob
                .read_at(0, 8192, ReadOptions::default())
                .await
                .unwrap()
                .coalesce();
            let mut corrupted = orig.as_ref().to_vec();
            corrupted[137] ^= 0x01;
            blob.write_at(
                0,
                corrupted,
                commonware_runtime::WriteOptions::default(),
            )
            .await
            .unwrap();
            blob.sync().await.unwrap();
            drop(blob);
            let blob_err = store
                .read_verified_header_tile_blob(0, 0)
                .await
                .unwrap_err();
            assert!(
                blob_err.contains("CORRUPT_HEADER_TILE_BLOB_PARENT_HASH_MISMATCH"),
                "unexpected blob tamper error: {blob_err}"
            );
            // Regression: truncating a mirrored tile blob to 0 bytes must fail scrub (not be skipped).
            let (blob, _) = context
                .child("run1")
                .child("engine_ext")
                .open(part, &name)
                .await
                .unwrap();
            blob.resize(0).await.unwrap();
            blob.sync().await.unwrap();
            drop(blob);
            let zero_err = store.verify_mirrored_header_tile_blobs().await.unwrap_err();
            assert!(
                zero_err.contains("CORRUPT_HEADER_TILE_BLOB_LENGTH"),
                "0-byte truncated blob must fail verification: {zero_err}"
            );
            context.remove(part, Some(&name)).await.unwrap();
            let missing = store.verify_mirrored_header_tile_blobs().await.unwrap_err();
            assert!(missing.contains("MISSING_HEADER_TILE_BLOBS"), "{missing}");
            // Restore clean bytes so subsequent reopen succeeds:
            let (blob, _) = context
                .child("run1")
                .child("engine_ext")
                .open(part, &name)
                .await
                .unwrap();
            blob.write_at(
                0,
                orig.as_ref().to_vec(),
                commonware_runtime::WriteOptions::default(),
            )
            .await
            .unwrap();
            blob.sync().await.unwrap();
        }

        // F-05 test #2: Flip 1 bit in on-disk `l1_headers/tile/0/000` -> cold read MUST reject!
        let tile_path = tmp_dir.join("l1_headers/tile/0/000");
        let orig_tile = std::fs::read(&tile_path).unwrap();
        assert_eq!(orig_tile.len(), 8192);
        {
            let mut bad_tile = orig_tile.clone();
            bad_tile[4096] ^= 0x80;
            std::fs::write(&tile_path, &bad_tile).unwrap();
            let scrub_err = store
                .scrub_storage_integrity_with_options(2, false)
                .await
                .unwrap_err();
            assert!(
                scrub_err.contains("CORRUPT_L1_HDR_SEALED_TILE_HASH_MISMATCH"),
                "unexpected disk tile tamper error: {scrub_err}"
            );
            std::fs::write(&tile_path, &orig_tile).unwrap();
        }

        // F-05 test #3: Flip 1 bit in `l1_headers/frontier.cbor` -> `RTCM` SHA-256 checksum rejects!
        let frontier_path = tmp_dir.join("l1_headers/frontier.cbor");
        let orig_frontier = std::fs::read(&frontier_path).unwrap();
        assert!(orig_frontier.starts_with(b"RTCM"));
        {
            let mut bad_frontier = orig_frontier.clone();
            let last = bad_frontier.len() - 1;
            bad_frontier[last] ^= 0x01;
            std::fs::write(&frontier_path, &bad_frontier).unwrap();
            let mut probe_log =
                L1HeaderTiledLog::with_tile_dir(Some(tmp_dir.join("l1_headers"))).unwrap();
            assert_eq!(
                probe_log.load_sealed_frontier(256),
                None,
                "tampered RTCM frontier.cbor must be rejected"
            );
            std::fs::write(&frontier_path, &orig_frontier).unwrap();
        }

        drop(store);

        // A crash can leave the last mirrored tile at full length but with wrong bytes.
        {
            let mut tile0 = vec![0u8];
            tile0.extend_from_slice(&0u64.to_be_bytes());
            let (blob, len) = context
                .child("torn_tile")
                .open("val-f0156-l1-header-tiles", &tile0)
                .await
                .unwrap();
            assert_eq!(len, 8192);
            blob.write_at(
                4096,
                vec![0u8; 4096],
                commonware_runtime::WriteOptions::default(),
            )
            .await
            .unwrap();
            blob.sync().await.unwrap();
        }

        // F-01: Cold restart #1 into paged mode builds `PersistedPagedCoreIndex` excluding all 3 `TSA|`
        // entries from `paged_chain.beacon_entries`, and Cold restart #2 hits fast index path!
        let mut s2 = StorageEngine::open_with_mtc_dir(
            context.child("run2"),
            "val-f0156",
            Sequential,
            StorageProfile::simulation_default(),
            Some(tmp_dir.clone()),
        )
        .await
        .unwrap();
        // The first mirror pass after a restart rewrites that tile, and only that one.
        assert!(s2.verify_mirrored_header_tile_blobs().await.is_err());
        assert_eq!(s2.mirror_sealed_header_tiles_to_blobs().await.unwrap(), 1);
        assert_eq!(s2.verify_mirrored_header_tile_blobs().await.unwrap(), 1);
        let mut paged1 = make_small_chain(902);
        let (_, fast1) = s2
            .restore_chain_paged(&mut paged1, 32 * 1024, true, true)
            .await
            .unwrap();
        assert!(!fast1);
        for d in &tsa_digests {
            assert!(
                !paged1.beacon_entries.contains_key(&tsa_digest_state_key(d)),
                "TSA| entries must be paged out of resident Chain.beacon_entries"
            );
        }
        assert_eq!(
            paged1.paged_cache_ref().unwrap().total_paged_beacon_entries,
            3
        );
        drop(s2);

        let mut s3 = StorageEngine::open_with_mtc_dir(
            context.child("run3"),
            "val-f0156",
            Sequential,
            StorageProfile::simulation_default(),
            Some(tmp_dir.clone()),
        )
        .await
        .unwrap();
        let mut paged2 = make_small_chain(902);
        let (_, fast2) = s3
            .restore_chain_paged(&mut paged2, 32 * 1024, true, true)
            .await
            .unwrap();
        assert!(fast2, "second paged restart must use fast PersistedPagedCoreIndex");
        assert_eq!(
            paged2.paged_cache_ref().unwrap().total_paged_beacon_entries,
            3
        );

        // Execute Block 257 in paged mode attempting a duplicate TSA digest (must reject via
        // `contains_audited_paged_key`!) and a fresh TSA digest #4 (must succeed and increment
        // `total_paged_beacon_entries` 3 -> 4!).
        let dup_tsa_tx = sign_passkey_tx_for_chain(
            &paged2.chain_id,
            user,
            "tsa-u",
            5,
            SystemPrimitivePayload::AnchorTimestampDigest {
                digest: ByteArray::new(tsa_digests[0]),
            },
            Some(&sk),
            None,
        );
        let fresh_tsa_tx = sign_passkey_tx_for_chain(
            &paged2.chain_id,
            user,
            "tsa-u",
            5,
            SystemPrimitivePayload::AnchorTimestampDigest {
                digest: ByteArray::new([0xD4; 32]),
            },
            Some(&sk),
            None,
        );
        let cand = vec![dup_tsa_tx, fresh_tsa_tx];
        let ts257 = ref_chain.last_block_timestamp_ms + 2_000;
        let pf257 =
            ref_chain.build_in_memory_strict_prefetch_view(proposer, ts257, &cand, &[], true);
        let out257 = paged2
            .prepare_simplex_block_filtered_with_randao_hints_and_prefetch(
                proposer,
                257,
                ts257,
                257,
                [0x57; 32],
                None,
                vec![],
                vec![],
                vec![],
                cand,
                None,
                Some(&pf257),
                false,
            )
            .unwrap();
        assert_eq!(
            out257.accepted_txs.len(),
            1,
            "duplicate paged TSA digest must be rejected"
        );
        assert_eq!(out257.rejected_txs.len(), 1);
        assert_eq!(pf257.total_miss_count(), 0);
        let (_, comm257) = s3
            .prepare_speculative_block(parent_digest, 257, out257.prepared.state_delta())
            .await
            .unwrap();
        let (blk257, delta257) = paged2
            .finalize_prepared_simplex_block(out257.prepared, Some(comm257))
            .unwrap();
        paged2
            .commit_finalized_state_delta(
                &delta257,
                blk257.header_hash(),
                blk257.to_summary("h257"),
            )
            .unwrap();
        assert_eq!(
            paged2.paged_cache_ref().unwrap().total_paged_beacon_entries,
            4
        );
        assert!(!paged2
            .beacon_entries
            .contains_key(&tsa_digest_state_key(&[0xD4; 32])));
        let _ = BeaconNamespaceEntry::TimestampAnchor {
            timestamp_anchor: TimestampAnchorRecord {
                digest: ByteArray::new([0; 32]),
                anchored_height: 1,
                timestamp_unix_ms: 1,
                submitter: user,
                fast_beacon: ByteArray::new([0; 32]),
                latest_strong_beacon: ByteArray::new([0; 32]),
                source: None,
            },
        };
        let _ = std::fs::remove_dir_all(&tmp_dir);
    });
}

#[test]
fn phase1_f01_chunked_paged_index_snapshot_roundtrips_over_20k_core_keys() {
    let executor = deterministic::Runner::default();
    executor.start(|context| async move {
        let chain = make_small_chain(903);
        let mut store = StorageEngine::open_simulation(context.child("chunk_w"), "val-chunk")
            .await
            .unwrap();
        store
            .seed_genesis_if_empty(&chain, [0x99; 32])
            .await
            .unwrap();
        let mut restored = make_small_chain(903);
        let _ = store
            .restore_chain_paged(&mut restored, 32 * 1024, true, true)
            .await
            .unwrap();
        // Force a 20,000-key PersistedPagedCoreIndex (> PAGED_INDEX_SNAPSHOT_CHUNK_KEYS = 16,384)
        // through `append_and_compact_paged_index_snapshot`, then verify `SnapshotBegin` + 2x
        // `SnapshotCoreChunk` + `SnapshotCommit` replay bit-for-bit!
        let mut big_idx = store.paged_core_index.clone().unwrap();
        let real_core_keys = big_idx.core_keys.clone();
        while big_idx.core_keys.len() < PAGED_INDEX_SNAPSHOT_CHUNK_KEYS + 4_000 {
            let n = big_idx.core_keys.len() as u64;
            let mut synth = [0xEEu8; 32];
            synth[..8].copy_from_slice(&n.to_be_bytes());
            big_idx.core_keys.insert(ByteArray::new(synth));
        }
        let snap_pos = store
            .append_and_compact_paged_index_snapshot(&big_idx, true)
            .await
            .unwrap();
        let bounds = store.paged_index_journal.as_ref().unwrap().bounds();
        assert_eq!(bounds.start, snap_pos);
        assert_eq!(
            bounds.end - bounds.start,
            4,
            "expected SnapshotBegin + 2x SnapshotCoreChunk + SnapshotCommit = 4 frames"
        );
        // Restore real core keys snapshot at tail so reopen also verifies DB key loads:
        big_idx.core_keys = real_core_keys;
        let final_pos = store
            .append_and_compact_paged_index_snapshot(&big_idx, true)
            .await
            .unwrap();
        store
            .head_meta
            .as_mut()
            .unwrap()
            .put(meta_paged_index_key(), final_pos.to_be_bytes().to_vec());
        store.head_dirty = true;
        store.flush_head().await.unwrap();
        drop(store);

        let mut reopened = StorageEngine::open_simulation(context.child("chunk_r"), "val-chunk")
            .await
            .unwrap();
        let mut restored2 = make_small_chain(903);
        let (_, used_fast) = reopened
            .restore_chain_paged(&mut restored2, 32 * 1024, true, true)
            .await
            .unwrap();
        assert!(used_fast);
    });
}

#[test]
fn phase2_fixed_leaf_qmdb_external_freezer_exclusion_compactness_and_tamper_detection() {
    use rta_core::light_client::{
        decode_fixed_state_leaf_v1, encode_fixed_state_leaf_v1,
        verify_qmdb_verifiable_state_proof_cbor, DecodedFixedStateLeaf,
        FIXED_STATE_INLINE_MAX_BYTES,
    };
    use rta_core::records::{
        app_record_state_key, AppBlueprint, BondAccountingMode, CollectionDraft, CollectionPolicy,
        CollectionRef, MutationMode, NamespaceOwner, RecordAction, RecordInput, RecordRequest,
        ScalarAttr, VerifyGuard, FORMAL_SLOT, MAX_APP_RECORD_WIRE_BYTES,
    };

    let executor = deterministic::Runner::default();
    executor.start(|context| async move {
        let mut chain = make_small_chain(904);
        let proposer = AccountId::GATEWAY_PROPOSER;
        let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&[0x62; 32]);
        let cred = PasskeyCredential {
            cred_id: "p2-rec".into(),
            alg: CosePasskeyAlg::MlDsa65PostQuantum,
            public_key_bytes: pk.into_bytes().to_vec().into(),
            webauthn_rp_id_sha256: None,
        };
        let user = derive_account_id(
            CosePasskeyAlg::MlDsa65PostQuantum,
            &cred.public_key_bytes,
            0,
        );
        chain.genesis_unix_ms = 1_750_000_000_000;
        chain.last_block_timestamp_ms = chain.genesis_unix_ms;
        chain
            .apply_system_op(SystemOp::RegisterAccount {
                account: user,
                credential: cred,
                derivation_nonce: 0,
                pq_lock: true,
                add_bond_urta: 0,
                add_liquid_urta: 1_000_000 * MICRO_RTA,
            })
            .unwrap();
        chain.clear_genesis_system_ops();
        let mut snap = chain.export_ledger_snapshot();
        snap.set_target_gas_per_window(100_000).unwrap();
        snap.schedule_records(1).unwrap();
        snap.schedule_records_q1(1).unwrap();
        chain.restore_ledger_snapshot(snap).unwrap();

        let mut store = StorageEngine::open_simulation(context.child("p2_run1"), "val-p2")
            .await
            .unwrap();
        let gen_digest = [0x22; 32];
        store
            .seed_genesis_if_empty(&chain, gen_digest)
            .await
            .unwrap();

        let ns_owner = NamespaceOwner::Account {
            owner_account: user,
        };
        let slug = "medical-vault";
        let rec_key_bytes = b"patient/record-0001".to_vec();
        let rec_state_key =
            app_record_state_key(&ns_owner, slug, FORMAL_SLOT, &rec_key_bytes).unwrap();

        // 1. Speculative fork that is NEVER committed must write 0 bytes to `ExternalValueStore`!
        let mut ghost_chain = make_small_chain(904);
        ghost_chain
            .restore_ledger_snapshot(chain.export_ledger_snapshot())
            .unwrap();
        let ghost_txs = vec![
            sign_passkey_tx_for_chain(
                &ghost_chain.chain_id,
                user,
                "p2-rec",
                1,
                SystemPrimitivePayload::BurnRtaForGas {
                    recipient: user,
                    gas_amount: 5_000,
                    max_burn_urta: 200_000 * MICRO_RTA,
                },
                Some(&sk),
                None,
            ),
            sign_passkey_tx_for_chain(
                &ghost_chain.chain_id,
                user,
                "p2-rec",
                2,
                SystemPrimitivePayload::Records {
                    request: Box::new(RecordRequest {
                        target: CollectionRef {
                            ns_owner: ns_owner.clone(),
                            collection_slug: "ghost-col".into(),
                            expected_instance_id: 0,
                            expected_policy_seq: 0,
                        },
                        action: RecordAction::ApplyAppBlueprint {
                            blueprint: AppBlueprint {
                                collections: vec![CollectionDraft {
                                    slug: "ghost-col".into(),
                                    mutation_mode: MutationMode::MonotonicSeq,
                                    bond_mode: BondAccountingMode::CollectionVault,
                                    initial_vault_gas: 2_000,
                                    max_record_bytes: MAX_APP_RECORD_WIRE_BYTES as u16,
                                    policy: CollectionPolicy {
                                        write: VerifyGuard::owner(user),
                                        revoke_or_delete: Some(VerifyGuard::owner(user)),
                                        veto: None,
                                        tkd_read_guard: None,
                                    },
                                }],
                                initial_records: vec![],
                            },
                        },
                        projection: Default::default(),
                        read_collections: vec![],
                        max_debit_gas: 2_500,
                    }),
                },
                Some(&sk),
                None,
            ),
            sign_passkey_tx_for_chain(
                &ghost_chain.chain_id,
                user,
                "p2-rec",
                3,
                SystemPrimitivePayload::Records {
                    request: Box::new(RecordRequest {
                        target: CollectionRef {
                            ns_owner: ns_owner.clone(),
                            collection_slug: "ghost-col".into(),
                            expected_instance_id: 1,
                            expected_policy_seq: 1,
                        },
                        action: RecordAction::PutAppRecord {
                            value: RecordInput {
                                record_key: b"ghost-unfinalized".to_vec().into(),
                                expected_seq_no: 0,
                                schema_id: [0xEE; 32].into(),
                                expires_at_unix_ms: 0,
                                attrs: vec![],
                                body: vec![0xEEu8; 3_000].into(),
                            },
                        },
                        projection: Default::default(),
                        read_collections: vec![],
                        max_debit_gas: 200,
                    }),
                },
                Some(&sk),
                None,
            ),
        ];
        let ghost_prep = ghost_chain
            .prepare_simplex_block_speculative(
                proposer,
                1,
                chain.last_block_timestamp_ms + 2_000,
                1,
                [0xEE; 32],
                vec![],
                ghost_txs,
                false,
            )
            .unwrap();
        let ghost_key =
            app_record_state_key(&ns_owner, "ghost-col", FORMAL_SLOT, b"ghost-unfinalized")
                .unwrap();
        let ghost_kv = ghost_prep
            .state_delta()
            .to_kv_writes()
            .unwrap()
            .into_iter()
            .find(|(k, _)| *k == ghost_key)
            .unwrap()
            .1
            .unwrap();
        let ghost_leaf = encode_fixed_state_leaf_v1(&ghost_kv);
        let (ghost_tok, _) = store
            .prepare_speculative_block(gen_digest, 1, ghost_prep.state_delta())
            .await
            .unwrap();
        assert!(store.discard_prepared_batch(ghost_tok));
        assert!(
            store
                .try_value_store_ref()
                .unwrap()
                .resolve_leaf(&FixedBytes::new(ghost_leaf))
                .await
                .is_err(),
            "discarded speculative fork MUST NOT persist external blobs into Freezer!"
        );

        // 2. Now commit a real block with BOTH an inline entry (`<= 63 B`, ReserveGasRateVote = 25 B)
        //    AND a ~3.6 KiB `APPR` Verifiable Record!
        let ts1 = chain.last_block_timestamp_ms + 2_000;
        let txs1 = vec![
            sign_passkey_tx_for_chain(
                &chain.chain_id,
                user,
                "p2-rec",
                1,
                SystemPrimitivePayload::BurnRtaForGas {
                    recipient: user,
                    gas_amount: 5_000,
                    max_burn_urta: 200_000 * MICRO_RTA,
                },
                Some(&sk),
                None,
            ),
            sign_passkey_tx_for_chain(
                &chain.chain_id,
                user,
                "p2-rec",
                2,
                SystemPrimitivePayload::Records {
                    request: Box::new(RecordRequest {
                        target: CollectionRef {
                            ns_owner: ns_owner.clone(),
                            collection_slug: slug.into(),
                            expected_instance_id: 0,
                            expected_policy_seq: 0,
                        },
                        action: RecordAction::ApplyAppBlueprint {
                            blueprint: AppBlueprint {
                                collections: vec![CollectionDraft {
                                    slug: slug.into(),
                                    mutation_mode: MutationMode::MonotonicSeq,
                                    bond_mode: BondAccountingMode::CollectionVault,
                                    initial_vault_gas: 3_000,
                                    max_record_bytes: MAX_APP_RECORD_WIRE_BYTES as u16,
                                    policy: CollectionPolicy {
                                        write: VerifyGuard::owner(user),
                                        revoke_or_delete: Some(VerifyGuard::owner(user)),
                                        veto: None,
                                        tkd_read_guard: None,
                                    },
                                }],
                                initial_records: vec![],
                            },
                        },
                        projection: Default::default(),
                        read_collections: vec![],
                        max_debit_gas: 3_500,
                    }),
                },
                Some(&sk),
                None,
            ),
            sign_passkey_tx_for_chain(
                &chain.chain_id,
                user,
                "p2-rec",
                3,
                SystemPrimitivePayload::Records {
                    request: Box::new(RecordRequest {
                        target: CollectionRef {
                            ns_owner: ns_owner.clone(),
                            collection_slug: slug.into(),
                            expected_instance_id: 1,
                            expected_policy_seq: 1,
                        },
                        action: RecordAction::PutAppRecord {
                            value: RecordInput {
                                record_key: rec_key_bytes.into(),
                                expected_seq_no: 0,
                                schema_id: [0x5A; 32].into(),
                                expires_at_unix_ms: 0,
                                attrs: vec![ScalarAttr::Uint64 { val: 42 }],
                                body: vec![0x5Au8; 3_400].into(),
                            },
                        },
                        projection: Default::default(),
                        read_collections: vec![],
                        max_debit_gas: 200,
                    }),
                },
                Some(&sk),
                None,
            ),
        ];
        let prep1 = chain
            .prepare_simplex_block_speculative(proposer, 1, ts1, 1, [0x31; 32], vec![], txs1, false)
            .unwrap();
        let mut real_delta = prep1.state_delta().clone();
        real_delta.reserve_rate_votes.insert(user, Some(1_500));
        let expected_big_raw = real_delta
            .to_kv_writes()
            .unwrap()
            .into_iter()
            .find(|(k, _)| *k == rec_state_key)
            .unwrap()
            .1
            .unwrap();
        assert!(expected_big_raw.len() > 3_400);

        let vote_key = rta_core::state_delta::rvote_state_key(&user);
        let (_, comm1) = store
            .prepare_speculative_block(gen_digest, 1, &real_delta)
            .await
            .unwrap();
        let (mut blk1, _) = chain
            .finalize_prepared_simplex_block(prep1, Some(comm1))
            .unwrap();
        blk1.state_root = comm1.state_root;
        let d1 = [0x91; 32];
        store
            .commit_block(
                FinalizedBlockArchive {
                    ledger_block: &blk1,
                    simplex_digest: d1,
                    simplex_block: b"p2-b1",
                    certificate: b"p2-qc1",
                    certified_digest: d1,
                },
                &real_delta,
            )
            .await
            .unwrap();

        // Verify inline (`<= 63 B`) leaf stays inline in StateDb while external (`> 3.4 KiB`) leaf
        // uses a compact 64 B external descriptor in StateDb:
        let raw_vote_leaf = store
            .try_db_ref()
            .unwrap()
            .get(&FixedBytes::new(vote_key))
            .await
            .unwrap()
            .unwrap();
        let vote_leaf_arr: &[u8; 64] = raw_vote_leaf.as_ref().try_into().unwrap();
        match decode_fixed_state_leaf_v1(vote_leaf_arr).unwrap() {
            DecodedFixedStateLeaf::Inline(s) => {
                assert!(s.len() <= FIXED_STATE_INLINE_MAX_BYTES);
            }
            other => panic!("expected Inline leaf for RVOTE, got {other:?}"),
        }

        let raw_big_leaf = store
            .try_db_ref()
            .unwrap()
            .get(&FixedBytes::new(rec_state_key))
            .await
            .unwrap()
            .unwrap();
        let big_leaf_arr: &[u8; 64] = raw_big_leaf.as_ref().try_into().unwrap();
        let big_sha = match decode_fixed_state_leaf_v1(big_leaf_arr).unwrap() {
            DecodedFixedStateLeaf::External {
                value_len,
                value_sha256,
                ..
            } => {
                assert_eq!(value_len as usize, expected_big_raw.len());
                value_sha256
            }
            other => panic!("expected External leaf for 3.5 KiB APPR, got {other:?}"),
        };

        // Differential proof check (`VerifiableStateProof` == `QmdbStateProof`) for both Inclusion
        // of the 3.5 KiB record AND Exclusion of an adjacent key (`rec_state_key + 1`)!
        let (root_digest, incl_proof) = store.prove_state_key(&rec_state_key).await.unwrap();
        let root_arr: [u8; 32] = root_digest.into();
        assert_eq!(
            incl_proof.verify(&rec_state_key, &root_digest).unwrap(),
            Some(expected_big_raw.as_slice())
        );
        let incl_cbor = cbor2::to_canonical_vec(&incl_proof).unwrap();
        assert_eq!(
            verify_qmdb_verifiable_state_proof_cbor(&rec_state_key, &root_arr, &incl_cbor)
                .unwrap()
                .as_deref(),
            Some(expected_big_raw.as_slice())
        );

        let mut adjacent_missing = rec_state_key;
        adjacent_missing[31] = adjacent_missing[31].wrapping_add(1);
        let (_, excl_proof) = store.prove_state_key(&adjacent_missing).await.unwrap();
        match &excl_proof {
            VerifiableStateProof::Exclusion { proof_bytes } => {
                assert!(
                    proof_bytes.len() < 1200,
                    "Phase 2 ExclusionProof adjacent to a large record MUST be < 1.2 KiB, got {} B!",
                    proof_bytes.len()
                );
            }
            _ => panic!("expected ExclusionProof"),
        }
        assert_eq!(
            excl_proof.verify(&adjacent_missing, &root_digest).unwrap(),
            None
        );
        let excl_cbor = cbor2::to_canonical_vec(&excl_proof).unwrap();
        assert_eq!(
            verify_qmdb_verifiable_state_proof_cbor(&adjacent_missing, &root_arr, &excl_cbor)
                .unwrap(),
            None
        );

        // Cold restart check: reopen `StorageEngine` and confirm `FreezerCheckpoint` recovers the
        // external `APPR` value cleanly!
        drop(store);
        let mut reopened = StorageEngine::open_simulation(context.child("p2_run2"), "val-p2")
            .await
            .unwrap();
        assert_eq!(
            reopened
                .get_raw_state(&rec_state_key)
                .await
                .unwrap()
                .as_deref(),
            Some(expected_big_raw.as_slice())
        );
        reopened.scrub_storage_integrity_with_options(8, false).await.unwrap();

        // Anti-tampering check: inject a forged valid blob under `big_sha` in `Freezer`, flush hot
        // cache, and verify BOTH `get_raw_state` AND `scrub_storage_integrity` reject with
        // `CORRUPT_EXTERNAL_STATE_VALUE_LEAF_MISMATCH`!
        let mut forged = expected_big_raw.clone();
        forged[512] ^= 0xFF;
        reopened
            .try_value_store_mut()
            .unwrap()
            .inject_unverified_blob_for_test(big_sha, forged)
            .await
            .unwrap();
        let tamper_err = reopened.get_raw_state(&rec_state_key).await.unwrap_err();
        assert!(
            tamper_err.contains("CORRUPT_EXTERNAL_STATE_VALUE_LEAF_MISMATCH"),
            "unexpected Freezer tamper error: {tamper_err}"
        );
        let scrub_tamper_err = reopened.scrub_storage_integrity_with_options(4, false).await.unwrap_err();
        assert!(
            scrub_tamper_err.contains("CORRUPT_EXTERNAL_STATE_VALUE_LEAF_MISMATCH"),
            "unexpected scrub tamper error: {scrub_tamper_err}"
        );
    });
}

#[test]
fn phase3a_secondary_collection_prefix_index_pagination_deletes_and_cold_restart() {
    use rta_core::records::{
        AppBlueprint, BondAccountingMode, CollectionDraft, CollectionPolicy, CollectionRef,
        MutationMode, NamespaceOwner, RecordAction, RecordInput, RecordRequest, ScalarAttr,
        VerifyGuard, FORMAL_SLOT, MAX_APP_RECORD_WIRE_BYTES,
    };

    let executor = deterministic::Runner::default();
    executor.start(|context| async move {
        let mut chain = make_small_chain(905);
        let proposer = AccountId::GATEWAY_PROPOSER;
        let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&[0x73; 32]);
        let cred = PasskeyCredential {
            cred_id: "p3a-rec".into(),
            alg: CosePasskeyAlg::MlDsa65PostQuantum,
            public_key_bytes: pk.into_bytes().to_vec().into(),
            webauthn_rp_id_sha256: None,
        };
        let user = derive_account_id(
            CosePasskeyAlg::MlDsa65PostQuantum,
            &cred.public_key_bytes,
            0,
        );
        chain.genesis_unix_ms = 1_750_000_000_000;
        chain.last_block_timestamp_ms = chain.genesis_unix_ms;
        chain
            .apply_system_op(SystemOp::RegisterAccount {
                account: user,
                credential: cred,
                derivation_nonce: 0,
                pq_lock: true,
                add_bond_urta: 0,
                add_liquid_urta: 1_000_000 * MICRO_RTA,
            })
            .unwrap();
        chain.clear_genesis_system_ops();
        let mut snap = chain.export_ledger_snapshot();
        snap.set_target_gas_per_window(100_000).unwrap();
        snap.schedule_records(1).unwrap();
        snap.schedule_records_q1(1).unwrap();
        chain.restore_ledger_snapshot(snap).unwrap();

        let mut store = StorageEngine::open_simulation(context.child("p3a_run1"), "val-p3a")
            .await
            .unwrap();
        let gen_digest = [0x33; 32];
        store
            .seed_genesis_if_empty(&chain, gen_digest)
            .await
            .unwrap();

        let ns_owner = NamespaceOwner::Account {
            owner_account: user,
        };

        // Block 1: Mint Gas, create two collections ("alpha" & "beta"), and insert 4 unsorted
        // records into "alpha" + 1 record into "beta":
        let mut txs1 = vec![
            sign_passkey_tx_for_chain(
                &chain.chain_id,
                user,
                "p3a-rec",
                1,
                SystemPrimitivePayload::BurnRtaForGas {
                    recipient: user,
                    gas_amount: 10_000,
                    max_burn_urta: 300_000 * MICRO_RTA,
                },
                Some(&sk),
                None,
            ),
            sign_passkey_tx_for_chain(
                &chain.chain_id,
                user,
                "p3a-rec",
                2,
                SystemPrimitivePayload::Records {
                    request: Box::new(RecordRequest {
                        target: CollectionRef {
                            ns_owner: ns_owner.clone(),
                            collection_slug: "alpha".into(),
                            expected_instance_id: 0,
                            expected_policy_seq: 0,
                        },
                        action: RecordAction::ApplyAppBlueprint {
                            blueprint: AppBlueprint {
                                collections: vec![
                                    CollectionDraft {
                                        slug: "alpha".into(),
                                        mutation_mode: MutationMode::MonotonicSeq,
                                        bond_mode: BondAccountingMode::CollectionVault,
                                        initial_vault_gas: 2_000,
                                        max_record_bytes: MAX_APP_RECORD_WIRE_BYTES as u16,
                                        policy: CollectionPolicy {
                                            write: VerifyGuard::owner(user),
                                            revoke_or_delete: Some(VerifyGuard::owner(user)),
                                            veto: None,
                                            tkd_read_guard: None,
                                        },
                                    },
                                    CollectionDraft {
                                        slug: "beta".into(),
                                        mutation_mode: MutationMode::MonotonicSeq,
                                        bond_mode: BondAccountingMode::CollectionVault,
                                        initial_vault_gas: 2_000,
                                        max_record_bytes: MAX_APP_RECORD_WIRE_BYTES as u16,
                                        policy: CollectionPolicy {
                                            write: VerifyGuard::owner(user),
                                            revoke_or_delete: Some(VerifyGuard::owner(user)),
                                            veto: None,
                                            tkd_read_guard: None,
                                        },
                                    },
                                ],
                                initial_records: vec![],
                            },
                        },
                        projection: Default::default(),
                        read_collections: vec![],
                        max_debit_gas: 5_000,
                    }),
                },
                Some(&sk),
                None,
            ),
        ];
        let mut nonce = 3u64;
        for (slug, inst, rkey) in [
            ("alpha", 1u64, &b"z-99"[..]),
            ("alpha", 1u64, &b"a-01"[..]),
            ("beta", 2u64, &b"beta-only"[..]),
            ("alpha", 1u64, &b"m-50"[..]),
            ("alpha", 1u64, &b"b-02"[..]),
        ] {
            txs1.push(sign_passkey_tx_for_chain(
                &chain.chain_id,
                user,
                "p3a-rec",
                nonce,
                SystemPrimitivePayload::Records {
                    request: Box::new(RecordRequest {
                        target: CollectionRef {
                            ns_owner: ns_owner.clone(),
                            collection_slug: slug.into(),
                            expected_instance_id: inst,
                            expected_policy_seq: 1,
                        },
                        action: RecordAction::PutAppRecord {
                            value: RecordInput {
                                record_key: rkey.to_vec().into(),
                                expected_seq_no: 0,
                                schema_id: [0x3A; 32].into(),
                                expires_at_unix_ms: 0,
                                attrs: vec![ScalarAttr::Uint64 { val: nonce }],
                                body: vec![0x3Au8; 256].into(),
                            },
                        },
                        projection: Default::default(),
                        read_collections: vec![],
                        max_debit_gas: 100,
                    }),
                },
                Some(&sk),
                None,
            ));
            nonce += 1;
        }
        let prep1 = chain
            .prepare_simplex_block_speculative(
                proposer,
                1,
                chain.last_block_timestamp_ms + 2_000,
                1,
                [0x41; 32],
                vec![],
                txs1,
                false,
            )
            .unwrap();
        let (tok1, comm1) = store
            .prepare_speculative_block(gen_digest, 1, prep1.state_delta())
            .await
            .unwrap();
        let (blk1, delta1) = chain
            .finalize_prepared_simplex_block(prep1, Some(comm1))
            .unwrap();
        chain
            .commit_finalized_state_delta(&delta1, blk1.header_hash(), blk1.to_summary("b1"))
            .unwrap();
        let sd1 = [0xA1; 32];
        store
            .register_speculative_block(tok1, sd1, blk1.header_hash())
            .unwrap();
        store
            .commit_block(
                FinalizedBlockArchive {
                    ledger_block: &blk1,
                    simplex_digest: sd1,
                    simplex_block: b"p3a-b1",
                    certificate: b"qc",
                    certified_digest: sd1,
                },
                &delta1,
            )
            .await
            .unwrap();

        // Block 2: Delete "b-02" from "alpha" so active sorted keys in "alpha" become
        // `["a-01", "m-50", "z-99"]` while "beta" retains `["beta-only"]`!
        let del_tx = sign_passkey_tx_for_chain(
            &chain.chain_id,
            user,
            "p3a-rec",
            nonce,
            SystemPrimitivePayload::Records {
                request: Box::new(RecordRequest {
                    target: CollectionRef {
                        ns_owner: ns_owner.clone(),
                        collection_slug: "alpha".into(),
                        expected_instance_id: 1,
                        expected_policy_seq: 1,
                    },
                    action: RecordAction::DeleteOrSweepAppRecord {
                        record_key: b"b-02".to_vec().into(),
                        expected_seq_no: 1,
                    },
                    projection: Default::default(),
                    read_collections: vec![],
                    max_debit_gas: 50,
                }),
            },
            Some(&sk),
            None,
        );
        let prep2 = chain
            .prepare_simplex_block_speculative(
                proposer,
                2,
                chain.last_block_timestamp_ms + 2_000,
                2,
                [0x42; 32],
                vec![],
                vec![del_tx],
                false,
            )
            .unwrap();
        let (tok2, comm2) = store
            .prepare_speculative_block(sd1, 2, prep2.state_delta())
            .await
            .unwrap();
        let (blk2, delta2) = chain
            .finalize_prepared_simplex_block(prep2, Some(comm2))
            .unwrap();
        chain
            .commit_finalized_state_delta(&delta2, blk2.header_hash(), blk2.to_summary("b2"))
            .unwrap();
        let sd2 = [0xA2; 32];
        store
            .register_speculative_block(tok2, sd2, blk2.header_hash())
            .unwrap();
        store
            .commit_block(
                FinalizedBlockArchive {
                    ledger_block: &blk2,
                    simplex_digest: sd2,
                    simplex_block: b"p3a-b2",
                    certificate: b"qc",
                    certified_digest: sd2,
                },
                &delta2,
            )
            .await
            .unwrap();
        store.flush_head().await.unwrap();

        // Block 3: Non-record block (0 APPR mutations) — verify SecondaryCollectionIndex journal
        // still advances contiguously across non-record blocks so cold restart replays cleanly
        // without triggering a fallback full-StateDb rebuild!
        let ts3 = chain.last_block_timestamp_ms + 2_000;
        let prep3 = chain
            .prepare_simplex_block_speculative(proposer, 3, ts3, 3, [0x33; 32], vec![], vec![], false)
            .unwrap();
        let (tok3, comm3) = store
            .prepare_speculative_block(sd2, 3, prep3.state_delta())
            .await
            .unwrap();
        let (blk3, delta3) = chain
            .finalize_prepared_simplex_block(prep3, Some(comm3))
            .unwrap();
        chain
            .commit_finalized_state_delta(&delta3, blk3.header_hash(), blk3.to_summary("b3"))
            .unwrap();
        let sd3 = [0xD3; 32];
        store
            .register_speculative_block(tok3, sd3, blk3.header_hash())
            .unwrap();
        store
            .commit_block(
                FinalizedBlockArchive {
                    ledger_block: &blk3,
                    simplex_digest: sd3,
                    simplex_block: b"p3a-b3",
                    certificate: b"qc",
                    certified_digest: sd3,
                },
                &delta3,
            )
            .await
            .unwrap();
        store.flush_head().await.unwrap();

        // Paginate `alpha` with `limit = 2`, then cold-restart and verify journal replay!
        for pass in 0..2 {
            let target_store = if pass == 0 {
                &store
            } else {
                // Handled after reopen below
                break;
            };
            let page1 = target_store
                .list_collection_records_verified(&ns_owner, "alpha", FORMAL_SLOT, None, 2)
                .await
                .unwrap();
            let keys1: Vec<&[u8]> = page1
                .items
                .iter()
                .map(|it| it.record_key.as_slice())
                .collect();
            assert_eq!(keys1, vec![&b"a-01"[..], &b"m-50"[..]]);
            assert_eq!(
                page1.next_cursor.as_ref().map(|b| b.as_slice()),
                Some(&b"m-50"[..])
            );
            let root_digest = Sha256Digest::from(*page1.anchor.state_root);
            for it in &page1.items {
                assert!(it.proof.verify(&it.state_key, &root_digest).unwrap().is_some());
            }

            let page2 = target_store
                .list_collection_records_verified(
                    &ns_owner,
                    "alpha",
                    FORMAL_SLOT,
                    page1.next_cursor.as_ref().map(|b| b.as_slice()),
                    2,
                )
                .await
                .unwrap();
            let keys2: Vec<&[u8]> = page2
                .items
                .iter()
                .map(|it| it.record_key.as_slice())
                .collect();
            assert_eq!(keys2, vec![&b"z-99"[..]]);
            assert!(page2.next_cursor.is_none());
        }

        drop(store);
        let reopened = StorageEngine::open_simulation(context.child("p3a_run2"), "val-p3a")
            .await
            .unwrap();
        let all_alpha = reopened
            .list_collection_records_verified(&ns_owner, "alpha", FORMAL_SLOT, None, 10)
            .await
            .unwrap();
        let alpha_keys: Vec<&[u8]> = all_alpha
            .items
            .iter()
            .map(|it| it.record_key.as_slice())
            .collect();
        assert_eq!(alpha_keys, vec![&b"a-01"[..], &b"m-50"[..], &b"z-99"[..]]);
        let all_beta = reopened
            .list_collection_records_verified(&ns_owner, "beta", FORMAL_SLOT, None, 10)
            .await
            .unwrap();
        assert_eq!(all_beta.items.len(), 1);
        assert_eq!(all_beta.items[0].record_key.as_slice(), b"beta-only");
        assert_eq!(reopened.committed_height(), 3);
    });
}

#[test]
fn phase3b_landmark_anchored_qmdb_state_sync_and_tampered_value_or_ops_root_rejection() {
    use crate::storage_engine::state_sync::{SharedEngineQmdbSource, StateSyncPeer};
    use rta_core::{
        block::{L1LandmarkAuthProof, L1LandmarkRecord, SimplexHeader, SIMPLEX_HEADER_VERSION},
        committee::{
            derive_simplex_namespace, rta_simplex_vote_payload, RTA_COMMONWARE_MLDSA65_CTX,
        },
        records::{
            AppBlueprint, BondAccountingMode, CollectionDraft, CollectionPolicy, CollectionRef,
            MutationMode, NamespaceOwner, RecordAction, RecordInput, RecordRequest, ScalarAttr,
            VerifyGuard, FORMAL_SLOT, MAX_APP_RECORD_WIRE_BYTES,
        },
        ring::PK_BYTES,
    };
    use fips204::traits::Signer as _;

    struct CorruptingValuePeer<P>(P);
    impl<P: StateSyncPeer> StateSyncPeer for CorruptingValuePeer<P> {
        type QmdbSource = P::QmdbSource;
        fn qmdb_source(&self) -> Self::QmdbSource {
            self.0.qmdb_source()
        }
        async fn fetch_external_value(
            &self,
            value_sha256: &[u8; 32],
        ) -> Result<Option<Vec<u8>>, String> {
            let mut opt = self.0.fetch_external_value(value_sha256).await?;
            if let Some(ref mut v) = opt {
                let last = v.len() - 1;
                v[last] ^= 0x55;
            }
            Ok(opt)
        }
        async fn fetch_header_digests(
            &self,
            range: std::ops::Range<u64>,
        ) -> Result<Vec<[u8; 32]>, String> {
            self.0.fetch_header_digests(range).await
        }
        async fn fetch_mtc_journal_frames(
            &self,
            range: std::ops::Range<u64>,
        ) -> Result<Vec<Vec<u8>>, String> {
            self.0.fetch_mtc_journal_frames(range).await
        }
        async fn fetch_mtc_aux_bytes(&self) -> Result<Option<Vec<u8>>, String> {
            self.0.fetch_mtc_aux_bytes().await
        }
    }

    struct ForgedMtcAuxPeer<P> {
        inner: P,
        forged_aux: Vec<u8>,
    }
    impl<P: StateSyncPeer> StateSyncPeer for ForgedMtcAuxPeer<P> {
        type QmdbSource = P::QmdbSource;
        fn qmdb_source(&self) -> Self::QmdbSource {
            self.inner.qmdb_source()
        }
        async fn fetch_external_value(
            &self,
            value_sha256: &[u8; 32],
        ) -> Result<Option<Vec<u8>>, String> {
            self.inner.fetch_external_value(value_sha256).await
        }
        async fn fetch_header_digests(
            &self,
            range: std::ops::Range<u64>,
        ) -> Result<Vec<[u8; 32]>, String> {
            self.inner.fetch_header_digests(range).await
        }
        async fn fetch_mtc_journal_frames(
            &self,
            range: std::ops::Range<u64>,
        ) -> Result<Vec<Vec<u8>>, String> {
            self.inner.fetch_mtc_journal_frames(range).await
        }
        async fn fetch_cold_block(&self, height: u64) -> Result<StoredBlockRecord, String> {
            self.inner.fetch_cold_block(height).await
        }
        async fn fetch_mtc_aux_bytes(&self) -> Result<Option<Vec<u8>>, String> {
            Ok(Some(self.forged_aux.clone()))
        }
    }

    fn encode_varint(mut val: u64, out: &mut Vec<u8>) {
        while val >= 0x80 {
            out.push(((val as u8) & 0x7F) | 0x80);
            val >>= 7;
        }
        out.push(val as u8);
    }

    let executor = deterministic::Runner::default();
    executor.start(|context| async move {
        let (val_pk, val_sk) = ml_dsa_65::KG::keygen_from_seed(&[0x81; 32]);
        let val_pk_arr: [u8; PK_BYTES] = val_pk.into_bytes();
        let validator_pks = vec![val_pk_arr];

        let mut src_chain = make_small_chain(906);
        let proposer = AccountId::GATEWAY_PROPOSER;
        let (upk, usk) = ml_dsa_65::KG::keygen_from_seed(&[0x82; 32]);
        let cred = PasskeyCredential {
            cred_id: "p3b-u".into(),
            alg: CosePasskeyAlg::MlDsa65PostQuantum,
            public_key_bytes: upk.into_bytes().to_vec().into(),
            webauthn_rp_id_sha256: None,
        };
        let user = derive_account_id(
            CosePasskeyAlg::MlDsa65PostQuantum,
            &cred.public_key_bytes,
            0,
        );
        src_chain.genesis_unix_ms = 1_750_000_000_000;
        src_chain.last_block_timestamp_ms = src_chain.genesis_unix_ms;
        src_chain
            .apply_system_op(SystemOp::RegisterAccount {
                account: user,
                credential: cred,
                derivation_nonce: 0,
                pq_lock: true,
                add_bond_urta: 100 * MICRO_RTA,
                add_liquid_urta: 1_000_000 * MICRO_RTA,
            })
            .unwrap();
        src_chain.set_beacon_l1_validators([user]);
        src_chain.beacon_window_blocks = 30;
        src_chain.beacon_window_slots = 30;
        src_chain.clear_genesis_system_ops();
        let mut snap = src_chain.export_ledger_snapshot();
        snap.set_target_gas_per_window(100_000).unwrap();
        snap.schedule_records(1).unwrap();
        snap.schedule_records_q1(1).unwrap();
        src_chain.restore_ledger_snapshot(snap).unwrap();

        let mut src_store = StorageEngine::open_simulation(context.child("src_node"), "src-p3b")
            .await
            .unwrap();
        let gen_digest = [0x44; 32];
        let genesis_anchor = src_chain.export_genesis_static_anchor();
        src_store
            .seed_genesis_if_empty(&src_chain, gen_digest)
            .await
            .unwrap();

        let ns_owner = NamespaceOwner::Account {
            owner_account: user,
        };
        let scope = rta_core::pq_tkd::TkdIdentityScope::BeaconRound { round: 1 }
            .canonical_scope_for_chain(&src_chain.chain_id);
        let ciphertext = rta_core::pq_tkd::pq_tkd_encrypt(
            &src_chain.tkd_mpk,
            &scope,
            "seed",
            &[7; 32],
            &mut ChaCha20Rng::seed_from_u64(19),
        );
        let txs1 = vec![
            sign_passkey_tx_for_chain(
                &src_chain.chain_id,
                user,
                "p3b-u",
                1,
                SystemPrimitivePayload::BurnRtaForGas {
                    recipient: user,
                    gas_amount: 8_000,
                    max_burn_urta: 300_000 * MICRO_RTA,
                },
                Some(&usk),
                None,
            ),
            sign_passkey_tx_for_chain(
                &src_chain.chain_id,
                user,
                "p3b-u",
                2,
                SystemPrimitivePayload::Records {
                    request: Box::new(RecordRequest {
                        target: CollectionRef {
                            ns_owner: ns_owner.clone(),
                            collection_slug: "synced-docs".into(),
                            expected_instance_id: 0,
                            expected_policy_seq: 0,
                        },
                        action: RecordAction::ApplyAppBlueprint {
                            blueprint: AppBlueprint {
                                collections: vec![CollectionDraft {
                                    slug: "synced-docs".into(),
                                    mutation_mode: MutationMode::MonotonicSeq,
                                    bond_mode: BondAccountingMode::CollectionVault,
                                    initial_vault_gas: 2_500,
                                    max_record_bytes: MAX_APP_RECORD_WIRE_BYTES as u16,
                                    policy: CollectionPolicy {
                                        write: VerifyGuard::owner(user),
                                        revoke_or_delete: Some(VerifyGuard::owner(user)),
                                        veto: None,
                                        tkd_read_guard: None,
                                    },
                                }],
                                initial_records: vec![],
                            },
                        },
                        projection: Default::default(),
                        read_collections: vec![],
                        max_debit_gas: 3_000,
                    }),
                },
                Some(&usk),
                None,
            ),
            sign_passkey_tx_for_chain(
                &src_chain.chain_id,
                user,
                "p3b-u",
                3,
                SystemPrimitivePayload::Records {
                    request: Box::new(RecordRequest {
                        target: CollectionRef {
                            ns_owner: ns_owner.clone(),
                            collection_slug: "synced-docs".into(),
                            expected_instance_id: 1,
                            expected_policy_seq: 1,
                        },
                        action: RecordAction::PutAppRecord {
                            value: RecordInput {
                                record_key: b"doc-001".to_vec().into(),
                                expected_seq_no: 0,
                                schema_id: [0x3B; 32].into(),
                                expires_at_unix_ms: 0,
                                attrs: vec![ScalarAttr::Uint64 { val: 777 }],
                                body: vec![0x7Bu8; 2_800].into(),
                            },
                        },
                        projection: Default::default(),
                        read_collections: vec![],
                        max_debit_gas: 150,
                    }),
                },
                Some(&usk),
                None,
            ),
            sign_passkey_tx_for_chain(
                &src_chain.chain_id,
                user,
                "p3b-u",
                4,
                SystemPrimitivePayload::SubmitBeaconSeed {
                    beacon_round: 1,
                    ciphertext,
                },
                Some(&usk),
                None,
            ),
        ];

        let mut parent_digest = gen_digest;
        let mut tip_header: Option<SimplexHeader> = None;
        let mut prev_peaks: Vec<ByteArray<32>> = Vec::new();
        for h in 1..=3u64 {
            let cur_txs = if h == 1 { txs1.clone() } else { Vec::new() };
            let ts = src_chain.last_block_timestamp_ms + 2_000;
            let parent_hdr_frontier = src_store.header_tiled_log().frontier();
            if h == 3 {
                prev_peaks = parent_hdr_frontier.active_peaks();
            }
            // No MTC entries are appended in the new generation. Its existence
            // can only be recovered from the layout, not from entry frames.
            let ops = if h == 2 {
                vec![SystemOp::RotateMtcLog {
                    track: MtcCaTrack::TrackAPublicWebPki,
                    expected_new_log_number: 2,
                    height: h,
                }]
            } else {
                Vec::new()
            };
            let prep = src_chain
                .prepare_simplex_block_speculative(
                    proposer,
                    h,
                    ts,
                    h,
                    [h as u8; 32],
                    ops,
                    cur_txs,
                    false,
                )
                .unwrap();
            let (tok, comm) = src_store
                .prepare_speculative_block(parent_digest, h, prep.state_delta())
                .await
                .unwrap();
            let (blk, delta) = src_chain
                .finalize_prepared_simplex_block(prep, Some(comm))
                .unwrap();
            src_chain
                .commit_finalized_state_delta(&delta, blk.header_hash(), blk.to_summary("sync"))
                .unwrap();
            let (_, _, witnesses) = blk.split_canonical_body();
            let hdr = SimplexHeader {
                version: SIMPLEX_HEADER_VERSION,
                chain_id: src_chain.chain_id.clone(),
                epoch: 1,
                view: h,
                parent_view: h - 1,
                parent_digest: ByteArray::new(parent_digest),
                proposer_validator_idx: 0,
                proposer_account: proposer,
                height: h,
                timestamp_unix_ms: blk.timestamp_unix_ms,
                block_state_root: ByteArray::new(blk.block_state_root),
                header_hash: ByteArray::new(blk.header_hash()),
                state_root: ByteArray::new(blk.state_root),
                parent_header_log_root: ByteArray::new(parent_hdr_frontier.root_hash()),
                ct_mmb_root: ByteArray::new(blk.ct_mmb_root),
                tx_subtree_root: ByteArray::new(blk.tx_merkle_root),
                system_ops_subtree_root: ByteArray::new(blk.system_ops_root),
                receipts_subtree_root: ByteArray::new(blk.receipts_root),
                witness_subtree_root: ByteArray::new(witnesses.subtree_root()),
                tx_count: blk.tx_count as u32,
                system_op_count: blk.system_ops.len() as u32,
                block_entropy: ByteArray::new([h as u8; 32]),
                randao_reveal: blk.pos_seal.randao_reveal,
                next_randao_commit: blk.pos_seal.next_randao_commit,
                latest_strong_beacon: ByteArray::new(src_chain.latest_strong_beacon),
                latest_strong_beacon_round: src_chain.latest_strong_beacon_round,
                settled_strong_beacon: None,
            };
            let sd = hdr.simplex_digest();
            let canonical =
                rta_core::block::StoredCanonicalBlock::from_finalized(hdr.clone(), &blk, "sync");
            let cold_simplex = crate::consensus_node::SimplexBlock {
                epoch: hdr.epoch,
                view: hdr.view,
                parent_view: hdr.parent_view,
                parent_digest: hdr.parent_digest,
                proposer_pk: ByteArray::new([0u8; rta_core::ring::PK_BYTES]),
                proposer_account: hdr.proposer_account,
                height: hdr.height,
                timestamp_unix_ms: hdr.timestamp_unix_ms,
                block_entropy: hdr.block_entropy,
                system_ops: Vec::new(),
                txs: Vec::new(),
                expected_block_state_root: hdr.block_state_root,
                expected_header_hash: hdr.header_hash,
                randao_reveal: hdr.randao_reveal,
                next_randao_commit: hdr.next_randao_commit,
                latest_strong_beacon: hdr.latest_strong_beacon,
                latest_strong_beacon_round: hdr.latest_strong_beacon_round,
                settled_strong_beacon: hdr.settled_strong_beacon.clone(),
                chain_id: hdr.chain_id.clone(),
                header: Some(hdr.clone()),
                canonical_sys_ops: canonical.canonical_sys_ops,
                canonical_txs: canonical.canonical_txs,
                detached_witnesses: Some(witnesses),
            };
            let encoded_cold = cbor2::to_canonical_vec(&cold_simplex).unwrap();
            src_store
                .register_speculative_block(tok, sd, blk.header_hash())
                .unwrap();
            src_store
                .commit_block(
                    FinalizedBlockArchive {
                        ledger_block: &blk,
                        simplex_digest: sd,
                        simplex_block: &encoded_cold,
                        certificate: b"p3b-qc",
                        certified_digest: sd,
                    },
                    &delta,
                )
                .await
                .unwrap();
            parent_digest = sd;
            tip_header = Some(hdr);
        }
        src_store.sync().await.unwrap();

        let tip_hdr = tip_header.unwrap();
        let tip_sd = tip_hdr.simplex_digest();
        let val_set_digest =
            rta_core::light_client::compute_simplex_validator_set_digest(&validator_pks);
        let mut finalize_ns = derive_simplex_namespace(&tip_hdr.chain_id, &val_set_digest, None);
        finalize_ns.extend_from_slice(b"_FINALIZE");
        let mut msg = Vec::new();
        encode_varint(1, &mut msg);
        encode_varint(3, &mut msg);
        encode_varint(2, &mut msg);
        msg.extend_from_slice(&tip_sd);
        let payload = rta_simplex_vote_payload(&finalize_ns, 0, &msg);
        let sig = val_sk
            .try_sign(&payload, RTA_COMMONWARE_MLDSA65_CTX)
            .unwrap();

        let landmark = L1LandmarkRecord {
            landmark_id: 1,
            epoch: 1,
            epoch_landmark_idx: 0,
            tree_size: 3,
            post_header_log_root: ByteArray::new(src_store.header_tiled_log().root_hash()),
            header: tip_hdr.clone(),
            prev_frontier_peaks: prev_peaks,
            auth: L1LandmarkAuthProof::QuorumCert {
                certified_epoch: 1,
                certified_view: 3,
                certified_parent_view: 2,
                certified_digest: ByteArray::new(tip_sd),
                ancestry_proof: None,
                signatures: vec![(0u16, ByteBuf::from(sig.to_vec()))],
            },
        };

        let manifest = src_store
            .export_landmark_state_sync_manifest(&landmark, tip_hdr.clone())
            .await
            .unwrap();
        let peer = std::sync::Arc::new(src_store);
        let _: SharedEngineQmdbSource<_, _> = peer.qmdb_source();

        for (i, expected) in [
            "STATE_SYNC_GENESIS_MISMATCH",
            "STATE_SYNC_GENESIS_MISMATCH",
            "STATE_SYNC_TIP_BLOCK_RECORD_HEADER_MISMATCH",
            "STATE_SYNC_TIP_BLOCK_RECORD_HEADER_MISMATCH",
        ]
        .into_iter()
        .enumerate()
        {
            let mut bad = manifest.clone();
            match i {
                0 => bad.genesis_static_anchor.ica_common_name.push('x'),
                1 => bad.genesis_simplex_digest[0] ^= 1,
                2 => bad.tip_cold_block_record.summary.block_mmb_root_hex.clear(),
                _ => bad.tip_cold_block_record.block_mmb_leaf_index += 1,
            }
            let err = StorageEngine::bootstrap_from_landmark_state_sync(
                context.child("bad_manifest"),
                "bad-manifest",
                Sequential,
                StorageProfile::simulation_default(),
                None,
                &landmark,
                Some(&validator_pks),
                None,
                &gen_digest,
                &genesis_anchor,
                &bad,
                &peer,
            )
            .await
            .err()
            .expect("inconsistent manifest must fail before sync");
            assert!(err.contains(expected), "{err}");
        }

        // 1. Tampered `ops_root` in `sync_target` MUST be rejected BEFORE `qmdb::sync::sync`!
        let mut bad_ops_manifest = manifest.clone();
        bad_ops_manifest.sync_target.root = Sha256Digest::from([0xDE; 32]);
        let ops_err = match StorageEngine::bootstrap_from_landmark_state_sync(
            context.child("dst_bad_ops"),
            "dst-bad-ops",
            Sequential,
            StorageProfile::simulation_default(),
            None,
            &landmark,
            Some(&validator_pks),
            None,
            &gen_digest,
            &genesis_anchor,
            &bad_ops_manifest,
            &peer,
        )
        .await
        {
            Ok(_) => panic!("expected tampered ops_root rejection"),
            Err(e) => e,
        };
        assert!(
            ops_err.contains("STATE_SYNC_OPS_ROOT_WITNESS_MISMATCH"),
            "unexpected ops_root error: {ops_err}"
        );

        // 2. Malicious peer serving corrupted external value blobs MUST be rejected via SHA-256 leaf check!
        let bad_val_peer = CorruptingValuePeer(std::sync::Arc::clone(&peer));
        let val_err = match StorageEngine::bootstrap_from_landmark_state_sync(
            context.child("dst_bad_val"),
            "dst-bad-val",
            Sequential,
            StorageProfile::simulation_default(),
            None,
            &landmark,
            Some(&validator_pks),
            None,
            &gen_digest,
            &genesis_anchor,
            &manifest,
            &bad_val_peer,
        )
        .await
        {
            Ok(_) => panic!("expected tampered external value rejection"),
            Err(e) => e,
        };
        assert!(
            val_err.contains("CORRUPT_EXTERNAL_STATE_VALUE_LEAF_MISMATCH"),
            "unexpected external value tamper error: {val_err}"
        );

        // 2b. Tampered `tip_cold_block_record.simplex_block` MUST be rejected before QMDB sync!
        let mut bad_tip_manifest = manifest.clone();
        bad_tip_manifest.tip_cold_block_record.simplex_block = ByteBuf::from(b"forged-tip".to_vec());
        let tip_err = match StorageEngine::bootstrap_from_landmark_state_sync(
            context.child("dst_bad_tip"),
            "dst-bad-tip",
            Sequential,
            StorageProfile::simulation_default(),
            None,
            &landmark,
            Some(&validator_pks),
            None,
            &gen_digest,
            &genesis_anchor,
            &bad_tip_manifest,
            &peer,
        )
        .await
        {
            Ok(_) => panic!("expected tampered tip block body rejection"),
            Err(e) => e,
        };
        assert!(
            tip_err.contains("STATE_SYNC_TIP_BLOCK_BODY_INVALID"),
            "unexpected tip body error: {tip_err}"
        );

        // 2c. Forged `PersistedEngineMtcAux` claiming a bogus `post_ct_mmb_root` at tip MUST be rejected!
        let forged_aux = PersistedEngineMtcAux {
            committed_height: 3,
            journal_ordinals: 0,
            post_ct_mmb_leaves: 0,
            post_ct_mmb_root: ByteArray::new([0xAA; 32]),
            portable_store_bytes: ByteBuf::from(Vec::new()),
        };
        let forged_aux_peer = ForgedMtcAuxPeer {
            inner: std::sync::Arc::clone(&peer),
            forged_aux: cbor2::to_canonical_vec(&forged_aux).unwrap(),
        };
        let aux_err = match StorageEngine::bootstrap_from_landmark_state_sync(
            context.child("dst_bad_aux"),
            "dst-bad-aux",
            Sequential,
            StorageProfile::simulation_default(),
            None,
            &landmark,
            Some(&validator_pks),
            None,
            &gen_digest,
            &genesis_anchor,
            &manifest,
            &forged_aux_peer,
        )
        .await
        {
            Ok(_) => panic!("expected forged PersistedEngineMtcAux rejection"),
            Err(e) => e,
        };
        assert!(
            aux_err.contains("STATE_SYNC_MTC_AUX_ROOT_MISMATCH"),
            "unexpected mtc aux error: {aux_err}"
        );

        // Full archive targets must have every cold body covered by the landmark.
        let dir = std::env::temp_dir().join(format!("rta-sync-mtc-{}", std::process::id()));
        let profile = StorageProfile::Simulation {
            archive_mode: ArchiveMode::FullImmutable,
            prune_interval_blocks: 2,
        };
        let (archive, _) = StorageEngine::bootstrap_from_landmark_state_sync(
            context.child("dst_archive"),
            "dst-archive",
            Sequential,
            profile,
            Some(dir.clone()),
            &landmark,
            Some(&validator_pks),
            None,
            &gen_digest,
            &genesis_anchor,
            &manifest,
            &peer,
        )
        .await
        .unwrap();
        assert_eq!(
            archive
                .mtc_tiled_store()
                .current_log_number(MtcCaTrack::TrackAPublicWebPki),
            2
        );
        drop(archive);
        let reopened = StorageEngine::open_with_mtc_dir(
            context.child("reopen_archive"),
            "dst-archive",
            Sequential,
            profile,
            Some(dir.clone()),
        )
        .await
        .unwrap();
        assert_eq!(
            reopened
                .scrub_storage_integrity(8)
                .await
                .unwrap()
                .verified_archive_blocks,
            3
        );
        drop(reopened);
        std::fs::remove_dir_all(dir).unwrap();

        // 3. Honest Landmark state sync succeeds, reconstructs StateDb + Freezer + CollectionIndex,
        //    restores paged Chain state at #3, AND commits Block #4 cleanly!
        let (mut dst_store, summary) = StorageEngine::bootstrap_from_landmark_state_sync(
            context.child("dst_ok"),
            "dst-ok",
            Sequential,
            StorageProfile::simulation_default(),
            None,
            &landmark,
            Some(&validator_pks),
            None,
            &gen_digest,
            &genesis_anchor,
            &manifest,
            &peer,
        )
        .await
        .unwrap();
        assert_eq!(summary.synced_height, 3);
        assert_eq!(summary.state_root, *tip_hdr.state_root);
        assert!(summary.external_values_synced >= 2);
        assert_eq!(dst_store.committed_height(), 3);
        assert_eq!(
            <[u8; 32]>::from(dst_store.state_root()),
            *tip_hdr.state_root
        );

        let synced_docs = dst_store
            .list_collection_records_verified(&ns_owner, "synced-docs", FORMAL_SLOT, None, 10)
            .await
            .unwrap();
        assert_eq!(synced_docs.items.len(), 1);
        assert_eq!(synced_docs.items[0].record_key.as_slice(), b"doc-001");

        let mut dst_chain = make_small_chain(906);
        let (_, used_fast) = dst_store
            .restore_chain_paged(&mut dst_chain, 64 * 1024, true, true)
            .await
            .unwrap();
        assert!(!used_fast);
        assert_eq!(dst_chain.height, 3);
        assert!(dst_chain.beacon_buffer[&(1, user)].ciphertext.is_some());
        assert_eq!(
            dst_chain.beacon_buffer[&(1, user)],
            src_chain.beacon_buffer[&(1, user)]
        );

        // Advance Block #4 directly on top of the Landmark-synced `dst_store`!
        let prep4 = src_chain
            .prepare_simplex_block_speculative(
                proposer,
                4,
                src_chain.last_block_timestamp_ms + 2_000,
                4,
                [0x44; 32],
                vec![],
                vec![],
                false,
            )
            .unwrap();
        let (tok4, comm4) = dst_store
            .prepare_speculative_block(tip_sd, 4, prep4.state_delta())
            .await
            .unwrap();
        let (blk4, delta4) = src_chain
            .finalize_prepared_simplex_block(prep4, Some(comm4))
            .unwrap();
        let sd4 = [0xD4; 32];
        dst_store
            .register_speculative_block(tok4, sd4, blk4.header_hash())
            .unwrap();
        let sum4 = dst_store
            .commit_block(
                FinalizedBlockArchive {
                    ledger_block: &blk4,
                    simplex_digest: sd4,
                    simplex_block: b"p3b-blk4",
                    certificate: b"p3b-qc4",
                    certified_digest: sd4,
                },
                &delta4,
            )
            .await
            .unwrap();
        assert_eq!(sum4.height, 4);
    });
}

#[test]
fn phase4a_detached_witness_bundle_carries_prunable_stateless_witness_into_compact_db() {
    use crate::stateless_witness::StatelessWitnessValidator;
    use rta_core::block::StoredCanonicalBlock;

    let executor = deterministic::Runner::default();
    executor.start(|context| async move {
        let proposer = AccountId::GATEWAY_PROPOSER;
        let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&[0x94; 32]);
        let pk_b = pk.into_bytes();
        let user = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, &pk_b, 0);

        let mut prover_chain = make_small_chain_for_stateless_test(940);
        prover_chain
            .apply_system_op(SystemOp::RegisterAccount {
                account: user,
                credential: PasskeyCredential {
                    webauthn_rp_id_sha256: None,
                    cred_id: "p4a".into(),
                    alg: CosePasskeyAlg::MlDsa65PostQuantum,
                    public_key_bytes: ByteBuf::from(pk_b.to_vec()),
                },
                derivation_nonce: 0,
                pq_lock: true,
                add_bond_urta: 0,
                add_liquid_urta: 250_000 * MICRO_RTA,
            })
            .unwrap();
        prover_chain.clear_genesis_system_ops();
        prover_chain.beacon_window_blocks = 0;
        prover_chain.beacon_window_slots = 0;
        prover_chain.genesis_unix_ms = 1_750_000_000_000;
        prover_chain.last_block_timestamp_ms = prover_chain.genesis_unix_ms;

        let gen_digest = [0x94; 32];
        let mut prover_store =
            StorageEngine::open_simulation(context.child("p4a_prover"), "val-p4a")
                .await
                .unwrap();
        let gen_anchor = prover_store
            .seed_genesis_if_empty(&prover_chain, gen_digest)
            .await
            .unwrap();

        let mut stateless_boot = make_small_chain_for_stateless_test(940);
        stateless_boot
            .restore_ledger_snapshot(prover_chain.export_ledger_snapshot())
            .unwrap();
        let mut stateless = StatelessWitnessValidator::open_simulation(
            context.child("p4a_stateless"),
            "stateless-p4a",
            stateless_boot,
            *gen_anchor.state_root,
        )
        .await
        .unwrap();

        let tx1 = sign_passkey_tx_for_chain(
            &prover_chain.chain_id,
            user,
            "p4a",
            1,
            SystemPrimitivePayload::BurnRtaForGas {
                recipient: user,
                gas_amount: 100,
                max_burn_urta: 50_000 * MICRO_RTA,
            },
            Some(&sk),
            None,
        );
        let out1 = prover_chain
            .prepare_simplex_block_filtered_with_randao(
                proposer,
                1,
                prover_chain.last_block_timestamp_ms + 2_000,
                1,
                [0x14; 32],
                None,
                vec![],
                vec![],
                vec![],
                vec![tx1],
                false,
            )
            .unwrap();
        let (tok1, comm1) = prover_store
            .prepare_speculative_block(gen_digest, 1, out1.prepared.state_delta())
            .await
            .unwrap();
        let (blk1, delta1) = out1
            .prepared
            .seal_standalone(&prover_chain.chain_id, Some(comm1))
            .unwrap();
        let (_, _, mut detached_bundle) = blk1.split_canonical_body();
        let wit_root_before = detached_bundle.subtree_root();

        let mut hdr1 = blk1.to_standalone_simplex_header(
            prover_chain.latest_strong_beacon,
            prover_chain.latest_strong_beacon_round,
            None,
        );
        hdr1.parent_header_log_root = ByteArray::new(prover_store.header_tiled_log().root_hash());
        let sd1 = hdr1.simplex_digest();
        let canonical1 = StoredCanonicalBlock::from_finalized(hdr1.clone(), &blk1, "p4a");

        // Attach `StatelessBlockWitness` into `DetachedWitnessBundle` and verify:
        // 1. `witness_subtree_root` stays bit-for-bit invariant!
        // 2. `StatelessWitnessValidator::verify_and_apply_canonical_with_detached_bundle` succeeds!
        // 3. `ColdCanonicalArchive` strips `DetachedWitnessBundle` (0 permanent witness bloat)!
        prover_store
            .attach_stateless_witness_to_bundle(&prover_chain, &canonical1, &mut detached_bundle)
            .await
            .unwrap();
        assert_eq!(detached_bundle.subtree_root(), wit_root_before);
        let mut bad = detached_bundle.clone();
        bad.tx_witnesses[0].signature[0] ^= 1;
        assert!(stateless
            .verify_and_apply_canonical_with_detached_bundle(&canonical1, &bad)
            .await
            .is_err());
        bad.tx_witnesses.clear();
        assert!(stateless
            .verify_and_apply_canonical_with_detached_bundle(&canonical1, &bad)
            .await
            .is_err());

        let (verified_blk, rec) = stateless
            .verify_and_apply_canonical_with_detached_bundle(&canonical1, &detached_bundle)
            .await
            .unwrap();
        assert_eq!(verified_blk.header_hash(), blk1.header_hash());
        assert_eq!(*rec.post_state_root, comm1.state_root);

        let full_simplex_blk = crate::consensus_node::SimplexBlock {
            epoch: hdr1.epoch,
            view: hdr1.view,
            parent_view: hdr1.parent_view,
            parent_digest: hdr1.parent_digest,
            proposer_pk: ByteArray::new([0u8; rta_core::ring::PK_BYTES]),
            proposer_account: hdr1.proposer_account,
            height: hdr1.height,
            timestamp_unix_ms: hdr1.timestamp_unix_ms,
            block_entropy: hdr1.block_entropy,
            system_ops: Vec::new(),
            txs: Vec::new(),
            expected_block_state_root: hdr1.block_state_root,
            expected_header_hash: hdr1.header_hash,
            randao_reveal: hdr1.randao_reveal,
            next_randao_commit: hdr1.next_randao_commit,
            latest_strong_beacon: hdr1.latest_strong_beacon,
            latest_strong_beacon_round: hdr1.latest_strong_beacon_round,
            settled_strong_beacon: hdr1.settled_strong_beacon.clone(),
            chain_id: hdr1.chain_id.clone(),
            header: Some(hdr1),
            canonical_sys_ops: canonical1.canonical_sys_ops.clone(),
            canonical_txs: canonical1.canonical_txs.clone(),
            detached_witnesses: Some(detached_bundle),
        };
        let encoded_simplex_blk = cbor2::to_canonical_vec(&full_simplex_blk).unwrap();
        prover_store
            .register_speculative_block(tok1, sd1, blk1.header_hash())
            .unwrap();
        prover_store
            .commit_block(
                FinalizedBlockArchive {
                    ledger_block: &blk1,
                    simplex_digest: sd1,
                    simplex_block: &encoded_simplex_blk,
                    certificate: b"p4a-qc",
                    certified_digest: sd1,
                },
                &delta1,
            )
            .await
            .unwrap();
        let cold_rec = prover_store.get_cold_block_record(1).await.unwrap().unwrap();
        let cold_parsed: crate::consensus_node::SimplexBlock =
            cbor2::from_slice(&cold_rec.simplex_block).unwrap();
        assert!(
            cold_parsed.detached_witnesses.is_none(),
            "ColdCanonicalArchive MUST strip DetachedWitnessBundle (including stateless_state_witness)!"
        );
        let hot_rehydrated = prover_store.get_block_record(1).await.unwrap().unwrap();
        let hot_parsed: crate::consensus_node::SimplexBlock =
            cbor2::from_slice(&hot_rehydrated.simplex_block).unwrap();
        assert!(
            hot_parsed
                .detached_witnesses
                .as_ref()
                .and_then(|w| w.stateless_state_witness.as_ref())
                .is_some(),
            "PrunableAuthArchive MUST retain stateless_state_witness during the 24h hot window!"
        );
    });
}

#[test]
fn phase4b_beacon_seeded_archive_retrievability_audit_catches_pruned_blocks_and_missing_freezer_blobs() {
    use crate::storage_engine::retrievability::ArchiveRetrievabilityChallenge;
    use rta_core::{
        block::StoredCanonicalBlock,
        light_client::{decode_fixed_state_leaf_v1, DecodedFixedStateLeaf},
        records::{
            app_record_state_key, AppBlueprint, BondAccountingMode, CollectionDraft,
            CollectionPolicy, CollectionRef, MutationMode, NamespaceOwner, RecordAction,
            RecordInput, RecordRequest, ScalarAttr, VerifyGuard, FORMAL_SLOT,
            MAX_APP_RECORD_WIRE_BYTES,
        },
    };

    let executor = deterministic::Runner::default();
    executor.start(|context| async move {
        let mut chain = make_small_chain(941);
        let proposer = AccountId::GATEWAY_PROPOSER;
        let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&[0x95; 32]);
        let pk_b = pk.into_bytes();
        let user = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, &pk_b, 0);
        chain.genesis_unix_ms = 1_750_000_000_000;
        chain.last_block_timestamp_ms = chain.genesis_unix_ms;
        chain
            .apply_system_op(SystemOp::RegisterAccount {
                account: user,
                credential: PasskeyCredential {
                    webauthn_rp_id_sha256: None,
                    cred_id: "p4b".into(),
                    alg: CosePasskeyAlg::MlDsa65PostQuantum,
                    public_key_bytes: ByteBuf::from(pk_b.to_vec()),
                },
                derivation_nonce: 0,
                pq_lock: true,
                add_bond_urta: 0,
                add_liquid_urta: 1_000_000 * MICRO_RTA,
            })
            .unwrap();
        chain.clear_genesis_system_ops();
        let mut snap = chain.export_ledger_snapshot();
        snap.set_target_gas_per_window(100_000).unwrap();
        snap.schedule_records(1).unwrap();
        snap.schedule_records_q1(1).unwrap();
        chain.restore_ledger_snapshot(snap).unwrap();

        let archive_profile = StorageProfile::Simulation {
            archive_mode: ArchiveMode::FullImmutable,
            prune_interval_blocks: 2,
        };
        let mut archive_store = StorageEngine::open(
            context.child("p4b_archive"),
            "arch-p4b",
            Sequential,
            archive_profile,
        )
        .await
        .unwrap();
        let gen_digest = [0x95; 32];
        archive_store
            .seed_genesis_if_empty(&chain, gen_digest)
            .await
            .unwrap();

        let ns_owner = NamespaceOwner::Account {
            owner_account: user,
        };
        let txs1 = vec![
            sign_passkey_tx_for_chain(
                &chain.chain_id,
                user,
                "p4b",
                1,
                SystemPrimitivePayload::BurnRtaForGas {
                    recipient: user,
                    gas_amount: 6_000,
                    max_burn_urta: 300_000 * MICRO_RTA,
                },
                Some(&sk),
                None,
            ),
            sign_passkey_tx_for_chain(
                &chain.chain_id,
                user,
                "p4b",
                2,
                SystemPrimitivePayload::Records {
                    request: Box::new(RecordRequest {
                        target: CollectionRef {
                            ns_owner: ns_owner.clone(),
                            collection_slug: "por-col".into(),
                            expected_instance_id: 0,
                            expected_policy_seq: 0,
                        },
                        action: RecordAction::ApplyAppBlueprint {
                            blueprint: AppBlueprint {
                                collections: vec![CollectionDraft {
                                    slug: "por-col".into(),
                                    mutation_mode: MutationMode::MonotonicSeq,
                                    bond_mode: BondAccountingMode::CollectionVault,
                                    initial_vault_gas: 2_500,
                                    max_record_bytes: MAX_APP_RECORD_WIRE_BYTES as u16,
                                    policy: CollectionPolicy {
                                        write: VerifyGuard::owner(user),
                                        revoke_or_delete: Some(VerifyGuard::owner(user)),
                                        veto: None,
                                        tkd_read_guard: None,
                                    },
                                }],
                                initial_records: vec![],
                            },
                        },
                        projection: Default::default(),
                        read_collections: vec![],
                        max_debit_gas: 3_000,
                    }),
                },
                Some(&sk),
                None,
            ),
            sign_passkey_tx_for_chain(
                &chain.chain_id,
                user,
                "p4b",
                3,
                SystemPrimitivePayload::Records {
                    request: Box::new(RecordRequest {
                        target: CollectionRef {
                            ns_owner: ns_owner.clone(),
                            collection_slug: "por-col".into(),
                            expected_instance_id: 1,
                            expected_policy_seq: 1,
                        },
                        action: RecordAction::PutAppRecord {
                            value: RecordInput {
                                record_key: b"por-rec-1".to_vec().into(),
                                expected_seq_no: 0,
                                schema_id: [0x4B; 32].into(),
                                expires_at_unix_ms: 0,
                                attrs: vec![ScalarAttr::Uint64 { val: 1 }],
                                body: vec![0x4Bu8; 2_500].into(),
                            },
                        },
                        projection: Default::default(),
                        read_collections: vec![],
                        max_debit_gas: 150,
                    }),
                },
                Some(&sk),
                None,
            ),
        ];

        let mut parent_digest = gen_digest;
        for h in 1..=4u64 {
            let cur_txs = if h == 1 { txs1.clone() } else { Vec::new() };
            let ts = chain.last_block_timestamp_ms + 2_000;
            let parent_hdr_root = archive_store.header_tiled_log().root_hash();
            let prep = chain
                .prepare_simplex_block_speculative(
                    proposer,
                    h,
                    ts,
                    h,
                    [h as u8; 32],
                    vec![],
                    cur_txs,
                    false,
                )
                .unwrap();
            let (tok, comm) = archive_store
                .prepare_speculative_block(parent_digest, h, prep.state_delta())
                .await
                .unwrap();
            let (blk, delta) = chain
                .finalize_prepared_simplex_block(prep, Some(comm))
                .unwrap();
            chain
                .commit_finalized_state_delta(&delta, blk.header_hash(), blk.to_summary("por"))
                .unwrap();
            let mut hdr = blk.to_standalone_simplex_header(
                chain.latest_strong_beacon,
                chain.latest_strong_beacon_round,
                None,
            );
            hdr.parent_header_log_root = ByteArray::new(parent_hdr_root);
            let sd = hdr.simplex_digest();
            let canonical = StoredCanonicalBlock::from_finalized(hdr.clone(), &blk, "por");
            let (_, _, detached) = blk.split_canonical_body();
            let full_simplex = crate::consensus_node::SimplexBlock {
                epoch: hdr.epoch,
                view: hdr.view,
                parent_view: hdr.parent_view,
                parent_digest: hdr.parent_digest,
                proposer_pk: ByteArray::new([0u8; rta_core::ring::PK_BYTES]),
                proposer_account: hdr.proposer_account,
                height: hdr.height,
                timestamp_unix_ms: hdr.timestamp_unix_ms,
                block_entropy: hdr.block_entropy,
                system_ops: Vec::new(),
                txs: Vec::new(),
                expected_block_state_root: hdr.block_state_root,
                expected_header_hash: hdr.header_hash,
                randao_reveal: hdr.randao_reveal,
                next_randao_commit: hdr.next_randao_commit,
                latest_strong_beacon: hdr.latest_strong_beacon,
                latest_strong_beacon_round: hdr.latest_strong_beacon_round,
                settled_strong_beacon: hdr.settled_strong_beacon.clone(),
                chain_id: hdr.chain_id.clone(),
                header: Some(hdr),
                canonical_sys_ops: canonical.canonical_sys_ops,
                canonical_txs: canonical.canonical_txs,
                detached_witnesses: Some(detached),
            };
            let encoded_blk = cbor2::to_canonical_vec(&full_simplex).unwrap();
            archive_store
                .register_speculative_block(tok, sd, blk.header_hash())
                .unwrap();
            archive_store
                .commit_block(
                    FinalizedBlockArchive {
                        ledger_block: &blk,
                        simplex_digest: sd,
                        simplex_block: &encoded_blk,
                        certificate: b"por-qc",
                        certified_digest: sd,
                    },
                    &delta,
                )
                .await
                .unwrap();
            parent_digest = sd;
        }

        let challenge = ArchiveRetrievabilityChallenge {
            chain_id: chain.chain_id.clone(),
            challenge_slot: 42,
            beacon_seed: ByteArray::new([0xBE; 32]),
            archive_node_account: user,
            target_height: 4,
            sample_count: 6,
        };
        let por_proof = archive_store
            .build_archive_retrievability_proof(&challenge)
            .await
            .unwrap();
        let expected_state_root: [u8; 32] = archive_store.state_root().into();
        let expected_hdr_root: [u8; 32] = archive_store.block_mmb_root().unwrap().into();
        let expected_hdr_leaves = archive_store.block_mmb_leaves();
        por_proof
            .verify(
                &challenge,
                &expected_state_root,
                &expected_hdr_root,
                expected_hdr_leaves,
            )
            .unwrap();

        let mut wrong_height = por_proof.clone();
        wrong_height.anchor.height += 1;
        assert!(wrong_height
            .verify(
                &challenge,
                &expected_state_root,
                &expected_hdr_root,
                expected_hdr_leaves,
            )
            .unwrap_err()
            .contains("ARCHIVE_POR_ANCHOR_HEIGHT_MISMATCH"));

        // 1. Tampering any cold block body (`canonical_txs` / header / outer envelope) MUST fail verification!
        let mut bad_blk_proof = por_proof.clone();
        let tail_idx = bad_blk_proof.block_samples[0]
            .cold_simplex_block_cbor
            .len()
            .saturating_sub(8);
        bad_blk_proof.block_samples[0].cold_simplex_block_cbor[tail_idx] ^= 0xFF;
        assert!(bad_blk_proof
            .verify(
                &challenge,
                &expected_state_root,
                &expected_hdr_root,
                expected_hdr_leaves
            )
            .is_err());

        let mut bad_outer_proof = por_proof.clone();
        let mut parsed_cold: crate::consensus_node::SimplexBlock =
            cbor2::from_slice(&bad_outer_proof.block_samples[0].cold_simplex_block_cbor).unwrap();
        parsed_cold.expected_header_hash = ByteArray::new([0xEE; 32]);
        bad_outer_proof.block_samples[0].cold_simplex_block_cbor =
            ByteBuf::from(cbor2::to_canonical_vec(&parsed_cold).unwrap());
        assert!(bad_outer_proof
            .verify(
                &challenge,
                &expected_state_root,
                &expected_hdr_root,
                expected_hdr_leaves
            )
            .unwrap_err()
            .contains("ARCHIVE_POR_OUTER_SIMPLEX_BLOCK_ENVELOPE_MISMATCH"));

        // 2. Stripping `predecessor_inclusion` (attempting to pass with StateDb gap proof alone
        //    after deleting `ExternalValueStore` Freezer blobs!) MUST fail verification!
        let mut stripped_pred = por_proof.clone();
        stripped_pred.state_samples[0].predecessor_inclusion = None;
        assert!(stripped_pred
            .verify(
                &challenge,
                &expected_state_root,
                &expected_hdr_root,
                expected_hdr_leaves
            )
            .unwrap_err()
            .contains("ARCHIVE_POR_MISSING_PREDECESSOR_INCLUSION"));

        // 3. Corrupting an external `Freezer` blob on the prover prevents building a valid PoR proof!
        let rec_key =
            app_record_state_key(&ns_owner, "por-col", FORMAL_SLOT, b"por-rec-1").unwrap();
        let rec_leaf = archive_store
            .try_db_ref()
            .unwrap()
            .get(&FixedBytes::new(rec_key))
            .await
            .unwrap()
            .unwrap();
        let rec_leaf_arr: &[u8; 64] = rec_leaf.as_ref().try_into().unwrap();
        let DecodedFixedStateLeaf::External { value_sha256, .. } =
            decode_fixed_state_leaf_v1(rec_leaf_arr).unwrap()
        else {
            panic!("expected external leaf");
        };
        archive_store
            .try_value_store_mut()
            .unwrap()
            .inject_unverified_blob_for_test(value_sha256, vec![0xDE; 2_500])
            .await
            .unwrap();
        // Probe immediately after `rec_key` so `rec_key` is guaranteed to be the gap predecessor!
        let mut targeted_err = None;
        for seed_byte in 0..=255u8 {
            let probe_chal = ArchiveRetrievabilityChallenge {
                chain_id: chain.chain_id.clone(),
                challenge_slot: 100 + u64::from(seed_byte),
                beacon_seed: ByteArray::new([seed_byte; 32]),
                archive_node_account: user,
                target_height: 4,
                sample_count: 8,
            };
            if let Err(e) = archive_store
                .build_archive_retrievability_proof(&probe_chal)
                .await
            {
                targeted_err = Some(e);
                break;
            }
        }
        assert!(
            targeted_err
                .as_deref()
                .is_some_and(|e| e.contains("CORRUPT_EXTERNAL_STATE_VALUE_LEAF_MISMATCH")),
            "expected Freezer corruption caught by random PoR challenges, got: {targeted_err:?}"
        );
    });
}

#[test]
fn phase2_f10_generational_external_value_store_reclaims_dead_blobs_while_preserving_live_and_immutable() {
    use commonware_parallel::Sequential;
    use commonware_utils::sequence::FixedBytes;
    use fips204::{ml_dsa_65, traits::KeyGen as _, traits::SerDes as _};
    use rta_core::{
        chain_kernel::{
            derive_account_id, sign_passkey_tx_for_chain, CosePasskeyAlg, PasskeyCredential,
            SystemPrimitivePayload, MICRO_RTA,
        },
        light_client::{decode_fixed_state_leaf_v1, DecodedFixedStateLeaf},
        records::{
            app_record_state_key, AppBlueprint, BondAccountingMode, CollectionDraft,
            CollectionPolicy, CollectionRef, MutationMode, NamespaceOwner, RecordAction,
            RecordInput, RecordRequest, ScalarAttr, VerifyGuard, FORMAL_SLOT,
            MAX_APP_RECORD_WIRE_BYTES,
        },
        state_delta::{acct_state_key, global_state_key, tsa_digest_state_key},
        system_ops::SystemOp,
    };

    let executor = deterministic::Runner::default();
    executor.start(|context| async move {
        let mut chain = make_small_chain(910);
        let proposer = AccountId::GATEWAY_PROPOSER;
        let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&[0x9A; 32]);
        let cred = PasskeyCredential {
            cred_id: "f10-gc".into(),
            alg: CosePasskeyAlg::MlDsa65PostQuantum,
            public_key_bytes: pk.into_bytes().to_vec().into(),
            webauthn_rp_id_sha256: None,
        };
        let user = derive_account_id(
            CosePasskeyAlg::MlDsa65PostQuantum,
            &cred.public_key_bytes,
            0,
        );
        chain.genesis_unix_ms = 1_750_000_000_000;
        chain.last_block_timestamp_ms = chain.genesis_unix_ms;
        chain
            .apply_system_op(SystemOp::RegisterAccount {
                account: user,
                credential: cred,
                derivation_nonce: 0,
                pq_lock: true,
                add_bond_urta: 0,
                add_liquid_urta: 1_000_000 * MICRO_RTA,
            })
            .unwrap();
        chain.clear_genesis_system_ops();
        let mut snap = chain.export_ledger_snapshot();
        snap.set_target_gas_per_window(100_000).unwrap();
        snap.schedule_records(1).unwrap();
        snap.schedule_records_q1(1).unwrap();
        chain.restore_ledger_snapshot(snap).unwrap();

        let mut store = StorageEngine::open_simulation(context.child("f10_run1"), "val-f10")
            .await
            .unwrap();
        let gen_digest = [0xF1; 32];
        store
            .seed_genesis_if_empty(&chain, gen_digest)
            .await
            .unwrap();

        let extract_sha = |leaf: &FixedBytes<64>| -> [u8; 32] {
            let arr: &[u8; 64] = leaf.as_ref().try_into().unwrap();
            match decode_fixed_state_leaf_v1(arr).unwrap() {
                DecodedFixedStateLeaf::External { value_sha256, .. } => value_sha256,
                other => panic!("expected external >= 64B leaf, got {other:?}"),
            }
        };

        // Capture genesis GLOBAL and ACCT external hashes (both will become dead once mutated!):
        let gen_global_sha = extract_sha(
            &store
                .try_db_ref()
                .unwrap()
                .get(&FixedBytes::new(global_state_key()))
                .await
                .unwrap()
                .unwrap(),
        );
        let gen_acct_sha = extract_sha(
            &store
                .try_db_ref()
                .unwrap()
                .get(&FixedBytes::new(acct_state_key(&user)))
                .await
                .unwrap()
                .unwrap(),
        );

        let ns_owner = NamespaceOwner::Account {
            owner_account: user,
        };
        let tsa_digest = [0x7A; 32];

        // Block 1: Mint Gas, anchor a permanent write-once TimestampAnchor (`NS_BEACON` `TSA|` ->
        // `immutable_freezer`), create collection `"gc-col"`, and write v1 of `"hot-doc"`:
        let txs1 = vec![
            sign_passkey_tx_for_chain(
                &chain.chain_id,
                user,
                "f10-gc",
                1,
                SystemPrimitivePayload::BurnRtaForGas {
                    recipient: user,
                    gas_amount: 10_000,
                    max_burn_urta: 300_000 * MICRO_RTA,
                },
                Some(&sk),
                None,
            ),
            sign_passkey_tx_for_chain(
                &chain.chain_id,
                user,
                "f10-gc",
                2,
                SystemPrimitivePayload::AnchorTimestampDigest {
                    digest: ByteArray::new(tsa_digest),
                },
                Some(&sk),
                None,
            ),
            sign_passkey_tx_for_chain(
                &chain.chain_id,
                user,
                "f10-gc",
                3,
                SystemPrimitivePayload::Records {
                    request: Box::new(RecordRequest {
                        target: CollectionRef {
                            ns_owner: ns_owner.clone(),
                            collection_slug: "gc-col".into(),
                            expected_instance_id: 0,
                            expected_policy_seq: 0,
                        },
                        action: RecordAction::ApplyAppBlueprint {
                            blueprint: AppBlueprint {
                                collections: vec![CollectionDraft {
                                    slug: "gc-col".into(),
                                    mutation_mode: MutationMode::MonotonicSeq,
                                    bond_mode: BondAccountingMode::CollectionVault,
                                    initial_vault_gas: 2_000,
                                    max_record_bytes: MAX_APP_RECORD_WIRE_BYTES as u16,
                                    policy: CollectionPolicy {
                                        write: VerifyGuard::owner(user),
                                        revoke_or_delete: Some(VerifyGuard::owner(user)),
                                        veto: None,
                                        tkd_read_guard: None,
                                    },
                                }],
                                initial_records: vec![],
                            },
                        },
                        projection: Default::default(),
                        read_collections: vec![],
                        max_debit_gas: 3_000,
                    }),
                },
                Some(&sk),
                None,
            ),
            sign_passkey_tx_for_chain(
                &chain.chain_id,
                user,
                "f10-gc",
                4,
                SystemPrimitivePayload::Records {
                    request: Box::new(RecordRequest {
                        target: CollectionRef {
                            ns_owner: ns_owner.clone(),
                            collection_slug: "gc-col".into(),
                            expected_instance_id: 1,
                            expected_policy_seq: 1,
                        },
                        action: RecordAction::PutAppRecord {
                            value: RecordInput {
                                record_key: b"hot-doc".to_vec().into(),
                                expected_seq_no: 0,
                                schema_id: [0x11; 32].into(),
                                expires_at_unix_ms: 0,
                                attrs: vec![ScalarAttr::Uint64 { val: 1 }],
                                body: vec![0xAAu8; 512].into(),
                            },
                        },
                        projection: Default::default(),
                        read_collections: vec![],
                        max_debit_gas: 200,
                    }),
                },
                Some(&sk),
                None,
            ),
        ];

        let prep1 = chain
            .prepare_simplex_block_speculative(
                proposer,
                1,
                chain.last_block_timestamp_ms + 2_000,
                1,
                [0xB1; 32],
                vec![],
                txs1,
                false,
            )
            .unwrap();
        let (tok1, comm1) = store
            .prepare_speculative_block(gen_digest, 1, prep1.state_delta())
            .await
            .unwrap();
        let (blk1, delta1) = chain
            .finalize_prepared_simplex_block(prep1, Some(comm1))
            .unwrap();
        chain
            .commit_finalized_state_delta(&delta1, blk1.header_hash(), blk1.to_summary("f10-b1"))
            .unwrap();
        let sd1 = [0xC1; 32];
        store
            .register_speculative_block(tok1, sd1, blk1.header_hash())
            .unwrap();
        store
            .commit_block(
                FinalizedBlockArchive {
                    ledger_block: &blk1,
                    simplex_digest: sd1,
                    simplex_block: b"f10-b1",
                    certificate: b"qc",
                    certified_digest: sd1,
                },
                &delta1,
            )
            .await
            .unwrap();

        let rec_key = app_record_state_key(&ns_owner, "gc-col", FORMAL_SLOT, b"hot-doc").unwrap();
        let v1_rec_sha = extract_sha(
            &store
                .try_db_ref()
                .unwrap()
                .get(&FixedBytes::new(rec_key))
                .await
                .unwrap()
                .unwrap(),
        );
        let tsa_key = tsa_digest_state_key(&tsa_digest);
        let tsa_sha = extract_sha(
            &store
                .try_db_ref()
                .unwrap()
                .get(&FixedBytes::new(tsa_key))
                .await
                .unwrap()
                .unwrap(),
        );

        // Block 2: Overwrite `"hot-doc"` with v2 (`expected_seq_no = 1`), rendering `v1_rec_sha`
        // AND Block 1's `GLOBAL` & `ACCT` blobs obsolete!
        let tx2 = sign_passkey_tx_for_chain(
            &chain.chain_id,
            user,
            "f10-gc",
            5,
            SystemPrimitivePayload::Records {
                request: Box::new(RecordRequest {
                    target: CollectionRef {
                        ns_owner: ns_owner.clone(),
                        collection_slug: "gc-col".into(),
                        expected_instance_id: 1,
                        expected_policy_seq: 1,
                    },
                    action: RecordAction::PutAppRecord {
                        value: RecordInput {
                            record_key: b"hot-doc".to_vec().into(),
                            expected_seq_no: 1,
                            schema_id: [0x11; 32].into(),
                            expires_at_unix_ms: 0,
                            attrs: vec![ScalarAttr::Uint64 { val: 2 }],
                            body: vec![0xBBu8; 512].into(),
                        },
                    },
                    projection: Default::default(),
                    read_collections: vec![],
                    max_debit_gas: 200,
                }),
            },
            Some(&sk),
            None,
        );
        let prep2 = chain
            .prepare_simplex_block_speculative(
                proposer,
                2,
                chain.last_block_timestamp_ms + 2_000,
                2,
                [0xB2; 32],
                vec![],
                vec![tx2],
                false,
            )
            .unwrap();
        let (tok2, comm2) = store
            .prepare_speculative_block(sd1, 2, prep2.state_delta())
            .await
            .unwrap();
        let (blk2, delta2) = chain
            .finalize_prepared_simplex_block(prep2, Some(comm2))
            .unwrap();
        chain
            .commit_finalized_state_delta(&delta2, blk2.header_hash(), blk2.to_summary("f10-b2"))
            .unwrap();
        let sd2 = [0xC2; 32];
        store
            .register_speculative_block(tok2, sd2, blk2.header_hash())
            .unwrap();
        store
            .commit_block(
                FinalizedBlockArchive {
                    ledger_block: &blk2,
                    simplex_digest: sd2,
                    simplex_block: b"f10-b2",
                    certificate: b"qc",
                    certified_digest: sd2,
                },
                &delta2,
            )
            .await
            .unwrap();
        store.flush_head().await.unwrap();

        let pre_root = store.state_root();
        // A threshold evidence row is removed at expiry. Stage its external bytes without
        // a live StateDb reference, exactly as they are after the deletion has committed.
        use rta_core::threshold_history::{EvidenceRecord, Record};
        let history = Record::new(
            1,
            EvidenceRecord::Slash {
                event: [0x52; 32].into(),
            },
        )
        .unwrap();
        let key = rta_core::state_delta::history_state_key(&history.id);
        let mut expired = delta2.clone();
        expired.threshold_history.insert(history.id, Some(history));
        let row = expired
            .to_kv_writes()
            .unwrap()
            .into_iter()
            .find(|(k, _)| *k == key)
            .unwrap();
        let leaf = rta_core::light_client::encode_fixed_state_leaf_v1(row.1.as_ref().unwrap());
        let history_sha = extract_sha(&FixedBytes::new(leaf));
        store
            .try_value_store_mut()
            .unwrap()
            .persist_external_writes_and_sync(&[row])
            .await
            .unwrap();
        let dead = [gen_global_sha, gen_acct_sha, v1_rec_sha, history_sha];
        for dead_sha in dead {
            assert!(
                store
                    .try_value_store_ref()
                    .unwrap()
                    .get_raw_external_blob_by_sha256(&dead_sha)
                    .await
                    .unwrap()
                    .is_some(),
                "dead blob should still exist prior to compaction"
            );
        }

        // Run full generational compaction: rotates `s0 -> sealed`, migrates live survivors to `s1`,
        // and destroys `s0` on disk (`F-10`):
        let report = store.compact_external_values().await.unwrap();
        assert_eq!(store.state_root(), pre_root, "StateDb root must be 100% invariant across ExternalValueStore GC");
        assert!(
            report.reclaimed_dead_blobs >= 3,
            "expected at least 3 dead historical blobs reclaimed, got {report:?}"
        );
        assert!(report.compactions_completed >= 1);

        // Dead mutable blobs MUST now be physically reclaimed (`None`) from disk!
        for dead_sha in dead {
            assert!(
                store
                    .try_value_store_ref()
                    .unwrap()
                    .get_raw_external_blob_by_sha256(&dead_sha)
                    .await
                    .unwrap()
                    .is_none(),
                "dead blob {} must be physically reclaimed after compaction",
                hex::encode(dead_sha)
            );
        }
        // Write-once `TimestampAnchor` in permanent `immutable_freezer` AND all live active entries
        // MUST remain 100% intact and pass full cold-disk `scrub_storage_integrity`!
        assert!(store
            .try_value_store_ref()
            .unwrap()
            .get_raw_external_blob_by_sha256(&tsa_sha)
            .await
            .unwrap()
            .is_some());
        let scrub1 = store
            .scrub_storage_integrity_with_options(64, false)
            .await
            .unwrap();
        assert!(scrub1.active_state_entries > 0);
        drop(store);

        // Cold reopen reloads compacted `s1` + `immutable_freezer` cleanly and passes full scrub!
        let reopened = StorageEngine::open(
            context.child("f10_reopen"),
            "val-f10",
            Sequential,
            StorageProfile::simulation_default(),
        )
        .await
        .unwrap();
        assert_eq!(reopened.state_root(), pre_root);
        let stats = reopened.external_value_compaction_stats().unwrap();
        assert_eq!(stats.compactions_completed, report.compactions_completed);
        assert_eq!(stats.reclaimed_blobs_total, report.reclaimed_blobs_total);
        let scrub2 = reopened
            .scrub_storage_integrity_with_options(64, false)
            .await
            .unwrap();
        assert_eq!(scrub2.active_state_entries, scrub1.active_state_entries);
    });
}

/// A block sweeps only a bounded number of leaves, so a sweep spans many blocks and a restart can
/// cut it short. No live value may be lost on the way, and dead ones must be gone at the end.
#[test]
fn phase2_f10_sealed_generation_sweep_spans_blocks_and_survives_a_restart() {
    use crate::storage_engine::value_store::SIMULATION_SWEEP_LEAVES_PER_BLOCK;
    use commonware_utils::sequence::FixedBytes;
    use rta_core::state_delta::global_state_key;

    deterministic::Runner::default().start(|context| async move {
        let mut chain = make_small_chain(912);
        chain.genesis_unix_ms = 1_750_000_000_000;
        chain.last_block_timestamp_ms = chain.genesis_unix_ms;
        for i in 0..4 * SIMULATION_SWEEP_LEAVES_PER_BLOCK as u8 {
            let key = vec![i; ml_dsa_65::PK_LEN];
            let alg = CosePasskeyAlg::MlDsa65PostQuantum;
            chain
                .apply_system_op(SystemOp::RegisterAccount {
                    account: derive_account_id(alg, &key, 0),
                    credential: PasskeyCredential {
                        cred_id: "sweep".into(),
                        alg,
                        public_key_bytes: key.into(),
                        webauthn_rp_id_sha256: None,
                    },
                    derivation_nonce: 0,
                    pq_lock: true,
                    add_bond_urta: 0,
                    add_liquid_urta: MICRO_RTA,
                })
                .unwrap();
        }
        chain.clear_genesis_system_ops();

        let mut store = StorageEngine::open_simulation(context.child("run0"), "val-sweep")
            .await
            .unwrap();
        store
            .seed_genesis_if_empty(&chain, [0; 32])
            .await
            .unwrap();
        let global = store
            .try_db_ref()
            .unwrap()
            .get(&FixedBytes::new(global_state_key()))
            .await
            .unwrap()
            .unwrap();
        let dead_sha: [u8; 32] = global.as_ref()[14..46].try_into().unwrap();
        let mut values = store.take_value_store().unwrap();
        assert!(values.rotate_mutable_generation().await.unwrap());
        store.value_store = Some(values);

        let mut parent = [0; 32];
        let mut blocks_after_restart = 0;
        for h in 1u64.. {
            let ts = chain.last_block_timestamp_ms + 2_000;
            let prep = chain
                .prepare_simplex_block_speculative(
                    AccountId::GATEWAY_PROPOSER,
                    h,
                    ts,
                    h,
                    [h as u8; 32],
                    vec![],
                    vec![],
                    false,
                )
                .unwrap();
            let (tok, comm) = store
                .prepare_speculative_block(parent, h, prep.state_delta())
                .await
                .unwrap();
            let (blk, delta) = chain
                .finalize_prepared_simplex_block(prep, Some(comm))
                .unwrap();
            chain
                .commit_finalized_state_delta(&delta, blk.header_hash(), blk.to_summary("sweep"))
                .unwrap();
            let sd = [h as u8; 32];
            store
                .register_speculative_block(tok, sd, blk.header_hash())
                .unwrap();
            store
                .commit_block(
                    FinalizedBlockArchive {
                        ledger_block: &blk,
                        simplex_digest: sd,
                        simplex_block: b"blk",
                        certificate: b"qc",
                        certified_digest: sd,
                    },
                    &delta,
                )
                .await
                .unwrap();
            parent = sd;
            // Reads every value from disk, whichever generation holds it.
            store
                .scrub_storage_integrity_with_options(4, false)
                .await
                .unwrap();
            if h == 2 {
                assert!(store.external_value_compaction_stats().unwrap().has_sealed_generation);
                drop(store);
                store = StorageEngine::open_simulation(context.child("run1"), "val-sweep")
                    .await
                    .unwrap();
                store
                    .scrub_storage_integrity_with_options(4, false)
                    .await
                    .unwrap();
            }
            if h > 2 {
                blocks_after_restart += 1;
            }
            if !store.external_value_compaction_stats().unwrap().has_sealed_generation {
                break;
            }
        }
        assert!(blocks_after_restart >= 4, "one block swept the whole state");
        let stats = store.external_value_compaction_stats().unwrap();
        assert_eq!(stats.compactions_completed, 1);
        let values = store.try_value_store_ref().unwrap();
        assert!(values
            .get_raw_external_blob_by_sha256(&dead_sha)
            .await
            .unwrap()
            .is_none());
        // The survivors alone must not make the next rotation due.
        assert!(values.mutable_rotation_threshold() >= 2 * values.active_mutable_inserts());
    });
}

#[test]
fn phase3a_opt_in_collection_index_disabled_by_default_in_production_and_rebuilds_on_enable() {
    use crate::storage_engine::StateIndexScale;
    use commonware_parallel::Sequential;
    use fips204::{ml_dsa_65, traits::KeyGen as _, traits::SerDes as _};
    use rta_core::{
        chain_kernel::{
            derive_account_id, sign_passkey_tx_for_chain, CosePasskeyAlg, PasskeyCredential,
            SystemPrimitivePayload, MICRO_RTA,
        },
        records::{
            AppBlueprint, BondAccountingMode, CollectionDraft, CollectionPolicy, CollectionRef,
            MutationMode, NamespaceOwner, RecordAction, RecordInput, RecordRequest, ScalarAttr,
            VerifyGuard, FORMAL_SLOT, MAX_APP_RECORD_WIRE_BYTES,
        },
        system_ops::SystemOp,
    };

    let executor = deterministic::Runner::default();
    executor.start(|context| async move {
        let mut chain = make_small_chain(911);
        let proposer = AccountId::GATEWAY_PROPOSER;
        let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&[0x9B; 32]);
        let cred = PasskeyCredential {
            cred_id: "opt-idx".into(),
            alg: CosePasskeyAlg::MlDsa65PostQuantum,
            public_key_bytes: pk.into_bytes().to_vec().into(),
            webauthn_rp_id_sha256: None,
        };
        let user = derive_account_id(
            CosePasskeyAlg::MlDsa65PostQuantum,
            &cred.public_key_bytes,
            0,
        );
        chain.genesis_unix_ms = 1_750_000_000_000;
        chain.last_block_timestamp_ms = chain.genesis_unix_ms;
        chain
            .apply_system_op(SystemOp::RegisterAccount {
                account: user,
                credential: cred,
                derivation_nonce: 0,
                pq_lock: true,
                add_bond_urta: 0,
                add_liquid_urta: 1_000_000 * MICRO_RTA,
            })
            .unwrap();
        chain.clear_genesis_system_ops();
        let mut snap = chain.export_ledger_snapshot();
        snap.set_target_gas_per_window(100_000).unwrap();
        snap.schedule_records(1).unwrap();
        snap.schedule_records_q1(1).unwrap();
        chain.restore_ledger_snapshot(snap).unwrap();

        // 1. Default Production profile disables `SecondaryCollectionIndex` (`0 B` index RAM):
        let prod_default =
            StorageProfile::production_with_index_scale(16, false, 1, StateIndexScale::StandardP64k);
        assert!(!prod_default.collection_index_enabled());
        let mut store = StorageEngine::open(
            context.child("prod_noidx"),
            "val-opt-idx",
            Sequential,
            prod_default,
        )
        .await
        .unwrap();
        assert!(!store.has_collection_index());
        let gen_digest = [0xE1; 32];
        store
            .seed_genesis_if_empty(&chain, gen_digest)
            .await
            .unwrap();

        let ns_owner = NamespaceOwner::Account {
            owner_account: user,
        };
        let txs1 = vec![
            sign_passkey_tx_for_chain(
                &chain.chain_id,
                user,
                "opt-idx",
                1,
                SystemPrimitivePayload::BurnRtaForGas {
                    recipient: user,
                    gas_amount: 10_000,
                    max_burn_urta: 300_000 * MICRO_RTA,
                },
                Some(&sk),
                None,
            ),
            sign_passkey_tx_for_chain(
                &chain.chain_id,
                user,
                "opt-idx",
                2,
                SystemPrimitivePayload::Records {
                    request: Box::new(RecordRequest {
                        target: CollectionRef {
                            ns_owner: ns_owner.clone(),
                            collection_slug: "opt-col".into(),
                            expected_instance_id: 0,
                            expected_policy_seq: 0,
                        },
                        action: RecordAction::ApplyAppBlueprint {
                            blueprint: AppBlueprint {
                                collections: vec![CollectionDraft {
                                    slug: "opt-col".into(),
                                    mutation_mode: MutationMode::MonotonicSeq,
                                    bond_mode: BondAccountingMode::CollectionVault,
                                    initial_vault_gas: 2_000,
                                    max_record_bytes: MAX_APP_RECORD_WIRE_BYTES as u16,
                                    policy: CollectionPolicy {
                                        write: VerifyGuard::owner(user),
                                        revoke_or_delete: Some(VerifyGuard::owner(user)),
                                        veto: None,
                                        tkd_read_guard: None,
                                    },
                                }],
                                initial_records: vec![],
                            },
                        },
                        projection: Default::default(),
                        read_collections: vec![],
                        max_debit_gas: 3_000,
                    }),
                },
                Some(&sk),
                None,
            ),
            sign_passkey_tx_for_chain(
                &chain.chain_id,
                user,
                "opt-idx",
                3,
                SystemPrimitivePayload::Records {
                    request: Box::new(RecordRequest {
                        target: CollectionRef {
                            ns_owner: ns_owner.clone(),
                            collection_slug: "opt-col".into(),
                            expected_instance_id: 1,
                            expected_policy_seq: 1,
                        },
                        action: RecordAction::PutAppRecord {
                            value: RecordInput {
                                record_key: b"item-b".to_vec().into(),
                                expected_seq_no: 0,
                                schema_id: [0x22; 32].into(),
                                expires_at_unix_ms: 0,
                                attrs: vec![ScalarAttr::Uint64 { val: 2 }],
                                body: vec![0x42u8; 128].into(),
                            },
                        },
                        projection: Default::default(),
                        read_collections: vec![],
                        max_debit_gas: 150,
                    }),
                },
                Some(&sk),
                None,
            ),
            sign_passkey_tx_for_chain(
                &chain.chain_id,
                user,
                "opt-idx",
                4,
                SystemPrimitivePayload::Records {
                    request: Box::new(RecordRequest {
                        target: CollectionRef {
                            ns_owner: ns_owner.clone(),
                            collection_slug: "opt-col".into(),
                            expected_instance_id: 1,
                            expected_policy_seq: 1,
                        },
                        action: RecordAction::PutAppRecord {
                            value: RecordInput {
                                record_key: b"item-a".to_vec().into(),
                                expected_seq_no: 0,
                                schema_id: [0x22; 32].into(),
                                expires_at_unix_ms: 0,
                                attrs: vec![ScalarAttr::Uint64 { val: 1 }],
                                body: vec![0x41u8; 128].into(),
                            },
                        },
                        projection: Default::default(),
                        read_collections: vec![],
                        max_debit_gas: 150,
                    }),
                },
                Some(&sk),
                None,
            ),
        ];

        let prep1 = chain
            .prepare_simplex_block_speculative(
                proposer,
                1,
                chain.last_block_timestamp_ms + 2_000,
                1,
                [0xE2; 32],
                vec![],
                txs1,
                false,
            )
            .unwrap();
        let (tok1, comm1) = store
            .prepare_speculative_block(gen_digest, 1, prep1.state_delta())
            .await
            .unwrap();
        let (blk1, delta1) = chain
            .finalize_prepared_simplex_block(prep1, Some(comm1))
            .unwrap();
        chain
            .commit_finalized_state_delta(&delta1, blk1.header_hash(), blk1.to_summary("opt-b1"))
            .unwrap();
        let sd1 = [0xE3; 32];
        store
            .register_speculative_block(tok1, sd1, blk1.header_hash())
            .unwrap();
        store
            .commit_block(
                FinalizedBlockArchive {
                    ledger_block: &blk1,
                    simplex_digest: sd1,
                    simplex_block: b"opt-b1",
                    certificate: b"qc",
                    certified_digest: sd1,
                },
                &delta1,
            )
            .await
            .unwrap();
        store.flush_head().await.unwrap();

        let disabled_err = store
            .list_collection_records_verified(&ns_owner, "opt-col", FORMAL_SLOT, None, 10)
            .await
            .unwrap_err();
        assert!(
            disabled_err.starts_with("COLLECTION_INDEX_DISABLED"),
            "unexpected disabled error: {disabled_err}"
        );
        let root_h1 = store.state_root();
        drop(store);

        // 2. Restarting with `.with_collection_index(true)` (`--enable-collection-index`)
        //    rebuilds the sorted index from `StateDb::stream_range(..)` with identical `state_root`!
        let prod_enabled = prod_default.with_collection_index(true);
        assert!(prod_enabled.collection_index_enabled());
        let reopened = StorageEngine::open(
            context.child("prod_with_idx"),
            "val-opt-idx",
            Sequential,
            prod_enabled,
        )
        .await
        .unwrap();
        assert!(reopened.has_collection_index());
        assert_eq!(reopened.state_root(), root_h1);
        let page = reopened
            .list_collection_records_verified(&ns_owner, "opt-col", FORMAL_SLOT, None, 10)
            .await
            .unwrap();
        assert_eq!(page.items.len(), 2);
        assert_eq!(page.items[0].record_key.as_slice(), b"item-a");
        assert_eq!(page.items[1].record_key.as_slice(), b"item-b");
        for item in &page.items {
            assert!(item
                .proof
                .verify(item.state_key.as_ref(), &root_h1)
                .unwrap()
                .is_some());
        }
    });
}

#[test]
fn phase1_f05_f06_scrub_covers_cold_archive_draining_mtc_generations_multi_crash_tile_mirror_and_archive_por_gate() {
    use crate::storage_engine::retrievability::ArchiveRetrievabilityChallenge;
    use commonware_parallel::Sequential;
    use commonware_runtime::{Blob as _, Storage as _};
    use rta_core::mtc_plants::{MtcCaTrack, MtcLogEntry};

    let tmp = std::env::temp_dir().join(format!(
        "rta_scrub_draining_mtc_{}_{}",
        std::process::id(),
        0xF06D_u64
    ));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).unwrap();

    let executor = deterministic::Runner::default();
    executor.start(|context| {
        let tile_dir = tmp.clone();
        async move {
            let mut chain = make_small_chain(913);
            let proposer = AccountId::GATEWAY_PROPOSER;
            chain.genesis_unix_ms = 1_750_000_000_000;
            chain.last_block_timestamp_ms = chain.genesis_unix_ms;

            let mut store = StorageEngine::open_with_mtc_dir(
                context.child("scrub_r1"),
                "val-scrub-full",
                Sequential,
                StorageProfile::simulation_default(),
                Some(tile_dir.clone()),
            )
            .await
            .unwrap();
            let gen_digest = [0x61; 32];
            store
                .seed_genesis_if_empty(&chain, gen_digest)
                .await
                .unwrap();

            // 1. Non-`FullImmutable` (`ValidatorPrunable`) node MUST immediately reject
            //    `build_archive_retrievability_proof` with `ARCHIVE_POR_DISABLED`:
            let chal = ArchiveRetrievabilityChallenge {
                chain_id: chain.chain_id.clone(),
                challenge_slot: 1,
                beacon_seed: ByteArray::new([0x11; 32]),
                archive_node_account: proposer,
                target_height: 1,
                sample_count: 2,
            };
            let por_err = store
                .build_archive_retrievability_proof(&chal)
                .await
                .unwrap_err();
            assert!(
                por_err.starts_with("ARCHIVE_POR_DISABLED"),
                "expected ARCHIVE_POR_DISABLED on prunable validator, got: {por_err}"
            );

            // 2. Append 260 Track-A MTC entries into generation #1 (sealing tile #0 with 256 entries),
            //    then rotate Track-A to generation #2 so generation #1 becomes a draining historical
            //    generation, and commit 512 blocks with canonical `SimplexBlock` bodies!
            let track_a = MtcCaTrack::TrackAPublicWebPki;
            let ca_id = track_a.ca_id(rta_core::mtc_plants::RTA_DEFAULT_PEN);
            let ica_ski = chain.ica_ski;
            let mut parent_sd = gen_digest;
            for h in 1..=512u64 {
                let sys_ops = if h <= 260 {
                    let idx = h - 1;
                    let tbs = (rta_core::mtc_plants::TbsCertLogEntryParams {
                        issuer_ca_id: ca_id.clone(),
                        track: track_a,
                        not_before_unix: 1_750_000_000,
                        not_after_unix: 1_750_086_399,
                        common_name: format!("draining-{idx}.example"),
                        dns_sans: vec![format!("draining-{idx}.example")],
                        ip_sans: vec![],
                        uri_sans: vec![],
                        email_sans: vec![],
                        spki_alg_tlv: DER_ALG_ID_ML_DSA_65.to_vec(),
                        spki_sha256: [(idx as u8).wrapping_add(1); 32],
                        subject_key_id: None,
                        authority_key_id: None,
                        aia_ca_issuers_url: None,
                    })
                    .encode_entry()
                    .unwrap();
                    let entry_tls = MtcLogEntry::new_tbs_cert(tbs).encode().unwrap();
                    let serial_u64 = rta_core::mtc_plants::encode_mtc_serial(1, idx).unwrap();
                    let serial_be = serial_u64.to_be_bytes().to_vec();
                    let smt_key = rta_core::mtc_plants::leaf_or_mtc_cert_smt_key(
                        &ica_ski,
                        rta_core::mtc_plants::RTA_DEFAULT_PEN,
                        &serial_be,
                    );
                    vec![SystemOp::AppendMtcLogEntry {
                        track: track_a,
                        expected_log_number: 1,
                        expected_index: idx,
                        entry_tls: ByteBuf::from(entry_tls),
                        record_key: ByteArray::new(smt_key),
                        height: h,
                        record: rta_core::mtc_plants::CtCertRecord {
                            serial_bytes: ByteBuf::from(serial_be),
                            subject_dn: format!("CN=draining-{idx}.example"),
                            spki_sha256: ByteArray::new([(idx as u8).wrapping_add(1); 32]),
                            logged_at_height: h,
                            updated_at_height: h,
                            expires_at_height: h + 43_200,
                            status: rta_core::mtc_plants::CertLifecycleStatus::Active,
                            expires_at_unix_secs: 1_750_086_399,
                        },
                        owner: AccountId::from_bytes([0x55; 16]),
                    }]
                } else if h == 261 {
                    vec![SystemOp::RotateMtcLog {
                        track: track_a,
                        expected_new_log_number: 2,
                        height: h,
                    }]
                } else {
                    vec![]
                };
                let ts = chain.last_block_timestamp_ms + 2_000;
                let parent_hdr_root = store.header_log.root_hash();
                let prep = chain
                    .prepare_simplex_block_speculative(
                        proposer,
                        h,
                        ts,
                        h,
                        [h as u8; 32],
                        sys_ops,
                        vec![],
                        false,
                    )
                    .unwrap();
                let (tok, comm) = store
                    .prepare_speculative_block(parent_sd, h, prep.state_delta())
                    .await
                    .unwrap();
                let (blk, delta) = chain
                    .finalize_prepared_simplex_block(prep, Some(comm))
                    .unwrap();
                chain
                    .commit_finalized_state_delta(&delta, blk.header_hash(), blk.to_summary("sc"))
                    .unwrap();
                let mut hdr = blk.to_standalone_simplex_header(
                    chain.latest_strong_beacon,
                    chain.latest_strong_beacon_round,
                    None,
                );
                hdr.parent_digest = ByteArray::new(parent_sd);
                hdr.parent_header_log_root = ByteArray::new(parent_hdr_root);
                let sd = hdr.simplex_digest();
                let canonical =
                    rta_core::block::StoredCanonicalBlock::from_finalized(hdr.clone(), &blk, "sc");
                let (_, _, detached) = blk.split_canonical_body();
                let cold_simplex = crate::consensus_node::SimplexBlock {
                    epoch: hdr.epoch,
                    view: hdr.view,
                    parent_view: hdr.parent_view,
                    parent_digest: hdr.parent_digest,
                    proposer_pk: ByteArray::new([0u8; rta_core::ring::PK_BYTES]),
                    proposer_account: hdr.proposer_account,
                    height: hdr.height,
                    timestamp_unix_ms: hdr.timestamp_unix_ms,
                    block_entropy: hdr.block_entropy,
                    system_ops: Vec::new(),
                    txs: Vec::new(),
                    expected_block_state_root: hdr.block_state_root,
                    expected_header_hash: hdr.header_hash,
                    randao_reveal: hdr.randao_reveal,
                    next_randao_commit: hdr.next_randao_commit,
                    latest_strong_beacon: hdr.latest_strong_beacon,
                    latest_strong_beacon_round: hdr.latest_strong_beacon_round,
                    settled_strong_beacon: hdr.settled_strong_beacon.clone(),
                    chain_id: hdr.chain_id.clone(),
                    header: Some(hdr),
                    canonical_sys_ops: canonical.canonical_sys_ops,
                    canonical_txs: canonical.canonical_txs,
                    detached_witnesses: Some(detached),
                };
                let encoded_cold = cbor2::to_canonical_vec(&cold_simplex).unwrap();
                store
                    .register_speculative_block(tok, sd, blk.header_hash())
                    .unwrap();
                store
                    .commit_block(
                        FinalizedBlockArchive {
                            ledger_block: &blk,
                            simplex_digest: sd,
                            simplex_block: &encoded_cold,
                            certificate: b"qc",
                            certified_digest: sd,
                        },
                        &delta,
                    )
                    .await
                    .unwrap();
                parent_sd = sd;
            }
            store.flush_head().await.unwrap();

            // Full strict scrub verifies retained cold archive blocks AND draining generation #1's
            // hash tile + entry bundle (`verified_mtc_tiles == 2`):
            let report = store.scrub_storage_integrity(16).await.unwrap();
            assert!(report.verified_archive_blocks > 0);
            assert_eq!(report.verified_header_tiles, 2);
            assert_eq!(report.verified_blob_tiles, 2);
            assert_eq!(
                report.verified_mtc_tiles, 2,
                "draining Track-A generation #1 hash tile + entry bundle must be scrubbed"
            );

            // Simulate multi-crash watermark scenario: reset persisted tile-mirror watermark to 0
            // (as if `#256` crashed mid-mirror AND `#512` crashed in Window B before mirror) while
            // corrupting tile #0 (`L0/0`) on disk — reopening at `#512` MUST start from `0` and
            // repair tile #0 instead of skipping `0` (`start_idx = 1`)!
            {
                let mut hm = store.take_head_meta().unwrap();
                hm.remove(&crate::storage_engine::meta_tile_mirror_key());
                store.head_meta = Some(hm.sync().await.unwrap());
            }
            drop(store);
            {
                let mut tile0 = vec![0u8];
                tile0.extend_from_slice(&0u64.to_be_bytes());
                let (blob, len) = context
                    .child("tear_t0_at_512")
                    .open("val-scrub-full-l1-header-tiles", &tile0)
                    .await
                    .unwrap();
                assert_eq!(len, 8192);
                blob.write_at(
                    4096,
                    vec![0xFFu8; 4096],
                    commonware_runtime::WriteOptions::default(),
                )
                .await
                .unwrap();
                blob.sync().await.unwrap();
            }

            let mut reopened = StorageEngine::open_with_mtc_dir(
                context.child("scrub_r2"),
                "val-scrub-full",
                Sequential,
                StorageProfile::simulation_default(),
                Some(tile_dir.clone()),
            )
            .await
            .unwrap();
            assert!(reopened
                .scrub_storage_integrity_with_options(8, true)
                .await
                .is_err());
            assert_eq!(
                reopened.mirror_sealed_header_tiles_to_blobs().await.unwrap(),
                1,
                "unrecorded watermark at #512 must repair torn tile #0 instead of starting at idx 1"
            );
            reopened
                .scrub_storage_integrity_with_options(8, true)
                .await
                .unwrap();

            // Corrupting a draining historical MTC generation's hash tile file on disk MUST also be
            // caught by `scrub_storage_integrity`!
            let draining_tile = tile_dir
                .join(track_a.slug())
                .join("log-1")
                .join(crate::mtc_tiled_store::format_c2sp_hash_tile_path(0, 0, None));
            assert!(draining_tile.exists(), "expected draining log-1 tile on disk");
            let mut raw_dt = std::fs::read(&draining_tile).unwrap();
            raw_dt[128] ^= 0x5A;
            std::fs::write(&draining_tile, &raw_dt).unwrap();
            assert!(
                reopened
                    .scrub_storage_integrity_with_options(8, true)
                    .await
                    .is_err(),
                "corrupted tile in draining MTC generation #1 must fail storage scrub"
            );
        }
    });
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn phase1_mtc_rebuild_sentinel_recovers_interrupted_tile_rebuild_and_g3_paged_index_tracks_ballots() {
    use crate::mtc_tiled_store::MtcDualTrackTiledStore;
    use commonware_parallel::Sequential;
    use rta_core::mtc_plants::{MtcCaTrack, MtcLogEntry, RTA_DEFAULT_PEN};

    let tmp = std::env::temp_dir().join(format!(
        "rta_mtc_rebuild_sentinel_{}_{}",
        std::process::id(),
        0xF06E_u64
    ));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).unwrap();

    let executor = deterministic::Runner::default();
    executor.start(|context| {
        let tile_dir = tmp.clone();
        async move {
            let mut chain = make_small_chain(917);
            let proposer = AccountId::GATEWAY_PROPOSER;
            let cert_owner = AccountId::from_bytes([0x57; 16]);
            chain.genesis_unix_ms = 1_750_000_000_000;
            chain.last_block_timestamp_ms = chain.genesis_unix_ms;
            let mut snap = chain.export_ledger_snapshot();
            snap.schedule_records(1).unwrap();
            snap.schedule_records_q1(1).unwrap();
            snap.schedule_records_g1(1).unwrap();
            chain.restore_ledger_snapshot(snap).unwrap();

            let mut store = StorageEngine::open_with_mtc_dir(
                context.child("sentinel_boot"),
                "val-sentinel",
                Sequential,
                StorageProfile::simulation_default(),
                Some(tile_dir.clone()),
            )
            .await
            .unwrap();
            let gen_digest = [0x67; 32];
            store
                .seed_genesis_if_empty(&chain, gen_digest)
                .await
                .unwrap();

            let track_a = MtcCaTrack::TrackAPublicWebPki;
            let ca_id = track_a.ca_id(RTA_DEFAULT_PEN);
            let ica_ski = chain.ica_ski;
            let mut parent_sd = gen_digest;
            for h in 1..=2u64 {
                let sys_ops = if h == 1 {
                    let tbs = (rta_core::mtc_plants::TbsCertLogEntryParams {
                        issuer_ca_id: ca_id.clone(),
                        track: track_a,
                        not_before_unix: 1_750_000_000,
                        not_after_unix: 1_750_086_399,
                        common_name: "sentinel.example".into(),
                        dns_sans: vec!["sentinel.example".into()],
                        ip_sans: vec![],
                        uri_sans: vec![],
                        email_sans: vec![],
                        spki_alg_tlv: DER_ALG_ID_ML_DSA_65.to_vec(),
                        spki_sha256: [0x31; 32],
                        subject_key_id: None,
                        authority_key_id: None,
                        aia_ca_issuers_url: None,
                    })
                    .encode_entry()
                    .unwrap();
                    let entry_tls = MtcLogEntry::new_tbs_cert(tbs).encode().unwrap();
                    let serial_be = rta_core::mtc_plants::encode_mtc_serial(1, 0)
                        .unwrap()
                        .to_be_bytes()
                        .to_vec();
                    let smt_key = rta_core::mtc_plants::leaf_or_mtc_cert_smt_key(
                        &ica_ski,
                        RTA_DEFAULT_PEN,
                        &serial_be,
                    );
                    vec![SystemOp::AppendMtcLogEntry {
                        track: track_a,
                        expected_log_number: 1,
                        expected_index: 0,
                        entry_tls: ByteBuf::from(entry_tls),
                        record_key: ByteArray::new(smt_key),
                        height: h,
                        record: rta_core::mtc_plants::CtCertRecord {
                            serial_bytes: ByteBuf::from(serial_be),
                            subject_dn: "CN=sentinel.example".into(),
                            spki_sha256: ByteArray::new([0x31; 32]),
                            logged_at_height: h,
                            updated_at_height: h,
                            expires_at_height: h + 43_200,
                            status: rta_core::mtc_plants::CertLifecycleStatus::Active,
                            expires_at_unix_secs: 1_750_086_399,
                        },
                        owner: cert_owner,
                    }]
                } else {
                    vec![SystemOp::RotateMtcLog {
                        track: track_a,
                        expected_new_log_number: 2,
                        height: h,
                    }]
                };
                let ts = chain.last_block_timestamp_ms + 2_000;
                let parent_hdr_root = store.header_log.root_hash();
                let prep = chain
                    .prepare_simplex_block_speculative(
                        proposer,
                        h,
                        ts,
                        h,
                        [h as u8; 32],
                        sys_ops,
                        vec![],
                        false,
                    )
                    .unwrap();
                let (tok, comm) = store
                    .prepare_speculative_block(parent_sd, h, prep.state_delta())
                    .await
                    .unwrap();
                let (blk, delta) = chain
                    .finalize_prepared_simplex_block(prep, Some(comm))
                    .unwrap();
                chain
                    .commit_finalized_state_delta(&delta, blk.header_hash(), blk.to_summary("sn"))
                    .unwrap();
                let mut hdr = blk.to_standalone_simplex_header(
                    chain.latest_strong_beacon,
                    chain.latest_strong_beacon_round,
                    None,
                );
                hdr.parent_digest = ByteArray::new(parent_sd);
                hdr.parent_header_log_root = ByteArray::new(parent_hdr_root);
                let sd = hdr.simplex_digest();
                store
                    .register_speculative_block(tok, sd, blk.header_hash())
                    .unwrap();
                store
                    .commit_block(
                        FinalizedBlockArchive {
                            ledger_block: &blk,
                            simplex_digest: sd,
                            simplex_block: b"sn",
                            certificate: b"qc",
                            certified_digest: sd,
                        },
                        &delta,
                    )
                    .await
                    .unwrap();
                parent_sd = sd;
            }
            store.flush_head().await.unwrap();
            let expected_ct_root = store.mtc_tiled_store().ct_mmb_root();
            drop(store);

            // Simulate a crash mid-way through `rebuild_tiles`: wipe `tile_dir` to an empty
            // initialized `MtcDualTrackTiledStore` (`store_index.cbor` present at log 1 / size 0,
            // missing log 2 and log 1's entry!) WITH `.mtc_rebuild_in_progress` left on disk!
            let _ = std::fs::remove_dir_all(&tile_dir);
            std::fs::create_dir_all(&tile_dir).unwrap();
            let _partial =
                MtcDualTrackTiledStore::open_or_init(&tile_dir, RTA_DEFAULT_PEN).unwrap();
            drop(_partial);
            assert!(tile_dir.join("store_index.cbor").exists());
            let sentinel = tile_dir.join(".mtc_rebuild_in_progress");
            std::fs::write(&sentinel, b"1").unwrap();

            // Reopening MUST detect `.mtc_rebuild_in_progress`, reset partial MTC files, replay
            // `mtc_journal` + `MTDA` rotation to log 2, verify `ct_mmb_root`, and remove the sentinel!
            let mut reopened = StorageEngine::open_with_mtc_dir(
                context.child("sentinel_recover"),
                "val-sentinel",
                Sequential,
                StorageProfile::simulation_default(),
                Some(tile_dir.clone()),
            )
            .await
            .expect("interrupted MTC tile rebuild with sentinel must recover cleanly");
            assert!(!sentinel.exists(), "rebuild sentinel must be removed after recovery");
            assert_eq!(reopened.mtc_tiled_store().current_log_number(track_a), 2);
            assert_eq!(reopened.mtc_tiled_store().ct_mmb_root(), expected_ct_root);

            // Also verify `PersistedPagedCoreIndex` tracks G3 pending unrevealed sealed ballots
            // across BOTH initial build AND fast-index cold restart (`used_fast == true`), and
            // cascade-evicts them when the parent proposal closes!
            use rta_core::records::{NamespaceOwner, RecordLifecycleStatus};
            let ns_owner = NamespaceOwner::Account {
                owner_account: cert_owner,
            };
            let prop_rec_key = 1u64.to_be_bytes().to_vec();
            let prop_state_key = rta_core::records::app_record_state_key(
                &ns_owner,
                "dao-proposals",
                0,
                &prop_rec_key,
            )
            .unwrap();
            let active_prop = rta_core::records::GovernanceProposal {
                id: 1,
                config_instance: 1,
                config_version: 1,
                proposer: cert_owner,
                action: rta_core::records::GovernanceAction::Signaling {
                    memo_digest: ByteArray::new([0xAA; 32]),
                },
                created_height: 2,
                created_tx_idx: 0,
                start_ms: 1_750_000_002_000,
                deadline_ms: 1_750_086_400_000,
                executable_after_unix_ms: 0,
                expires_ms: 1_750_600_000_000,
                deposit_gas: 20,
                status: rta_core::records::GOV_VOTING,
                tally: Default::default(),
                ballot_rows: 1,
                burned: false,
                native: false,
                control: None,
                sealed: Some(Box::new(rta_core::records::SealedProposal {
                    request: rta_core::records::SealRequest {
                        master: ByteArray::new([0xBB; 32]),
                        end_secs: 1_750_086_400,
                        reveal_period_ms: 86_400_000,
                        slots: 4,
                    },
                    chain: chain.chain_id.clone(),
                    mpk_digest: ByteArray::new([0xCC; 32]),
                    mirrors: [
                        AccountId::from_bytes([0x71; 16]),
                        AccountId::from_bytes([0x72; 16]),
                        AccountId::from_bytes([0x73; 16]),
                    ],
                    delay_ms: 0,
                    retain_until_ms: 1_750_600_000_000,
                    pulse_paid: false,
                    committed: 1,
                    opened_ms: 0,
                    failure: None,
                })),
                grant_veto: None,
            };
            let ballot_rec_key = rta_core::records::governance_ballot_key(
                1,
                cert_owner,
                rta_core::records::VoteRole::Member,
            );
            let ballot_state_key = rta_core::records::app_record_state_key(
                &ns_owner,
                "dao-ballots",
                0,
                &ballot_rec_key,
            )
            .unwrap();
            let pending_ballot = rta_core::records::GovernanceBallot::Sealed {
                voter: cert_owner,
                role: rta_core::records::VoteRole::Member,
                weight: 100,
                ticket: rta_core::records::MirrorTicket {
                    commitment: ByteArray::new([0xDD; 32]),
                    envelope_digest: ByteArray::new([0xEE; 32]),
                    envelope_len: 1024,
                    mirrors: [
                        AccountId::from_bytes([0x71; 16]),
                        AccountId::from_bytes([0x72; 16]),
                    ],
                    retain_until_ms: 1_750_600_000_000,
                },
                opening: None,
            };
            let mut prop_val = rta_core::records::AppValue::Record(
                rta_core::records::AppRecordValueWire::new(
                    ns_owner.clone(),
                    "dao-proposals".into(),
                    0,
                    ByteBuf::from(prop_rec_key.clone()),
                    rta_core::records::AppStateRecord {
                        schema_id: ByteArray::new(rta_core::records::GOV_PROPOSAL_SCHEMA),
                        seq_no: 1,
                        status: RecordLifecycleStatus::Active,
                        updated_at_unix_ms: 1_750_000_004_000,
                        updated_at_height: 3,
                        updated_at_tx_idx: 0,
                        expires_at_unix_ms: 0,
                        attrs: vec![
                            rta_core::records::ScalarAttr::Uint64 {
                                val: active_prop.status.into(),
                            },
                            rta_core::records::ScalarAttr::Bytes32 {
                                digest: ByteArray::new(active_prop.action.digest().unwrap()),
                            },
                            rta_core::records::ScalarAttr::Account { id: cert_owner },
                            rta_core::records::ScalarAttr::ShortAscii {
                                text: String::new(),
                            },
                            rta_core::records::ScalarAttr::Uint64 { val: 0 },
                        ],
                        body: ByteBuf::from(cbor2::to_canonical_vec(&active_prop).unwrap()),
                        locked_bond_gas: 0,
                        bond_payer: None,
                        revocable: false,
                        module_role: Some(rta_core::records::ModuleRole::Proposals),
                        storage_bytes_per_gas: 0,
                    },
                    2,
                ),
            );
            let prop_bond3 = prop_val.required_bond().unwrap();
            if let rta_core::records::AppValue::Record(ref mut w) = prop_val {
                w.record.locked_bond_gas = prop_bond3;
            }
            let mut ballot_val = rta_core::records::AppValue::Record(
                rta_core::records::AppRecordValueWire::new(
                    ns_owner.clone(),
                    "dao-ballots".into(),
                    0,
                    ByteBuf::from(ballot_rec_key),
                    rta_core::records::AppStateRecord {
                        schema_id: ByteArray::new(rta_core::records::GOV_BALLOT_SCHEMA),
                        seq_no: 1,
                        status: RecordLifecycleStatus::Active,
                        updated_at_unix_ms: 1_750_000_004_000,
                        updated_at_height: 3,
                        updated_at_tx_idx: 0,
                        expires_at_unix_ms: 0,
                        attrs: vec![],
                        body: ByteBuf::from(cbor2::to_canonical_vec(&pending_ballot).unwrap()),
                        locked_bond_gas: 0,
                        bond_payer: None,
                        revocable: false,
                        module_role: Some(rta_core::records::ModuleRole::Ballots),
                        storage_bytes_per_gas: 0,
                    },
                    3,
                ),
            );
            let ballot_bond3 = ballot_val.required_bond().unwrap();
            if let rta_core::records::AppValue::Record(ref mut w) = ballot_val {
                w.record.locked_bond_gas = ballot_bond3;
            }

            // Initial paged restore seeds `paged_core_index` at height 2:
            let mut paged_chain = Box::new(make_small_chain(917));
            let (_, used_fast0) = reopened
                .restore_chain_paged(&mut paged_chain, 4096, false, false)
                .await
                .unwrap();
            assert!(!used_fast0);

            // Commit Block #3 inserting BOTH the active sealed proposal AND pending sealed ballot:
            let ts3 = chain.last_block_timestamp_ms + 2_000;
            let parent_hdr3 = reopened.header_log.root_hash();
            let prep3 = chain
                .prepare_simplex_block_speculative(proposer, 3, ts3, 3, [3u8; 32], vec![], vec![], false)
                .unwrap();
            let mut delta3 = prep3.state_delta().clone();
            delta3.app_rows.insert(prop_state_key, Some(prop_val));
            delta3.app_rows.insert(ballot_state_key, Some(ballot_val));
            delta3
                .global_economics
                .records
                .as_mut()
                .unwrap()
                .locked_storage_gas_supply += prop_bond3 + ballot_bond3;
            delta3.global_economics.total_gas_supply += prop_bond3 + ballot_bond3;
            let (tok3, comm3) = reopened
                .prepare_speculative_block(parent_sd, 3, &delta3)
                .await
                .unwrap();
            let (blk3, _) = chain
                .finalize_prepared_simplex_block(prep3, Some(comm3))
                .unwrap();
            chain
                .commit_finalized_state_delta(&delta3, blk3.header_hash(), blk3.to_summary("b3"))
                .unwrap();
            let mut hdr3 = blk3.to_standalone_simplex_header(
                chain.latest_strong_beacon,
                chain.latest_strong_beacon_round,
                None,
            );
            hdr3.parent_digest = ByteArray::new(parent_sd);
            hdr3.parent_header_log_root = ByteArray::new(parent_hdr3);
            let sd3 = hdr3.simplex_digest();
            reopened
                .register_speculative_block(tok3, sd3, blk3.header_hash())
                .unwrap();
            reopened
                .commit_block(
                    FinalizedBlockArchive {
                        ledger_block: &blk3,
                        simplex_digest: sd3,
                        simplex_block: b"b3",
                        certificate: b"qc",
                        certified_digest: sd3,
                    },
                    &delta3,
                )
                .await
                .unwrap();
            reopened.flush_head().await.unwrap();
            drop(reopened);

            // Fast-index reopen at height 3 MUST restore BOTH `active_sealed_proposals` AND
            // `active_sealed_ballots` (`used_fast == true`)!
            let mut reopened3 = StorageEngine::open_with_mtc_dir(
                context.child("sentinel_fast3"),
                "val-sentinel",
                Sequential,
                StorageProfile::simulation_default(),
                Some(tile_dir.clone()),
            )
            .await
            .unwrap();
            let mut paged3 = Box::new(make_small_chain(917));
            let (_, used_fast3) = reopened3
                .restore_chain_paged(&mut paged3, 4096, false, false)
                .await
                .unwrap();
            assert!(used_fast3, "expected fast paged index restore at height 3");
            let pc3 = paged3.paged_cache_ref().unwrap();
            assert!(pc3.active_sealed_proposals.contains_key(&prop_state_key));
            assert!(pc3.active_sealed_ballots.contains_key(&ballot_state_key));

            // Commit Block #4 closing the proposal (`GOV_REJECTED`) WITHOUT touching the ballot:
            // cascade eviction MUST drop the unrevealed ballot across another fast-index restart!
            let mut closed_prop = active_prop;
            closed_prop.status = rta_core::records::GOV_REJECTED;
            let mut closed_prop_val = rta_core::records::AppValue::Record(
                rta_core::records::AppRecordValueWire::new(
                    ns_owner,
                    "dao-proposals".into(),
                    0,
                    ByteBuf::from(prop_rec_key),
                    rta_core::records::AppStateRecord {
                        schema_id: ByteArray::new(rta_core::records::GOV_PROPOSAL_SCHEMA),
                        seq_no: 2,
                        status: RecordLifecycleStatus::Active,
                        updated_at_unix_ms: 1_750_000_006_000,
                        updated_at_height: 4,
                        updated_at_tx_idx: 0,
                        expires_at_unix_ms: 0,
                        attrs: vec![
                            rta_core::records::ScalarAttr::Uint64 {
                                val: closed_prop.status.into(),
                            },
                            rta_core::records::ScalarAttr::Bytes32 {
                                digest: ByteArray::new(closed_prop.action.digest().unwrap()),
                            },
                            rta_core::records::ScalarAttr::Account { id: cert_owner },
                            rta_core::records::ScalarAttr::ShortAscii {
                                text: String::new(),
                            },
                            rta_core::records::ScalarAttr::Uint64 { val: 0 },
                        ],
                        body: ByteBuf::from(cbor2::to_canonical_vec(&closed_prop).unwrap()),
                        locked_bond_gas: 0,
                        bond_payer: None,
                        revocable: false,
                        module_role: Some(rta_core::records::ModuleRole::Proposals),
                        storage_bytes_per_gas: 0,
                    },
                    2,
                ),
            );
            let prop_bond4 = closed_prop_val.required_bond().unwrap();
            if let rta_core::records::AppValue::Record(ref mut w) = closed_prop_val {
                w.record.locked_bond_gas = prop_bond4;
            }
            let ts4 = chain.last_block_timestamp_ms + 2_000;
            let parent_hdr4 = reopened3.header_log.root_hash();
            let prep4 = chain
                .prepare_simplex_block_speculative(proposer, 4, ts4, 4, [4u8; 32], vec![], vec![], false)
                .unwrap();
            let mut delta4 = prep4.state_delta().clone();
            delta4.app_rows.insert(prop_state_key, Some(closed_prop_val));
            if prop_bond4 >= prop_bond3 {
                let diff = prop_bond4 - prop_bond3;
                delta4
                    .global_economics
                    .records
                    .as_mut()
                    .unwrap()
                    .locked_storage_gas_supply += diff;
                delta4.global_economics.total_gas_supply += diff;
            } else {
                let diff = prop_bond3 - prop_bond4;
                delta4
                    .global_economics
                    .records
                    .as_mut()
                    .unwrap()
                    .locked_storage_gas_supply -= diff;
                delta4.global_economics.total_gas_supply -= diff;
            }
            let (tok4, comm4) = reopened3
                .prepare_speculative_block(sd3, 4, &delta4)
                .await
                .unwrap();
            let (blk4, _) = chain
                .finalize_prepared_simplex_block(prep4, Some(comm4))
                .unwrap();
            chain
                .commit_finalized_state_delta(&delta4, blk4.header_hash(), blk4.to_summary("b4"))
                .unwrap();
            let mut hdr4 = blk4.to_standalone_simplex_header(
                chain.latest_strong_beacon,
                chain.latest_strong_beacon_round,
                None,
            );
            hdr4.parent_digest = ByteArray::new(sd3);
            hdr4.parent_header_log_root = ByteArray::new(parent_hdr4);
            let sd4 = hdr4.simplex_digest();
            reopened3
                .register_speculative_block(tok4, sd4, blk4.header_hash())
                .unwrap();
            reopened3
                .commit_block(
                    FinalizedBlockArchive {
                        ledger_block: &blk4,
                        simplex_digest: sd4,
                        simplex_block: b"b4",
                        certificate: b"qc",
                        certified_digest: sd4,
                    },
                    &delta4,
                )
                .await
                .unwrap();
            reopened3.flush_head().await.unwrap();
            drop(reopened3);

            let mut reopened4 = StorageEngine::open_with_mtc_dir(
                context.child("sentinel_fast4"),
                "val-sentinel",
                Sequential,
                StorageProfile::simulation_default(),
                Some(tile_dir.clone()),
            )
            .await
            .unwrap();
            let mut paged4 = Box::new(make_small_chain(917));
            let (_, used_fast4) = reopened4
                .restore_chain_paged(&mut paged4, 4096, false, false)
                .await
                .unwrap();
            assert!(used_fast4, "expected fast paged index restore at height 4");
            let pc4 = paged4.paged_cache_ref().unwrap();
            assert!(pc4.active_sealed_proposals.is_empty());
            assert!(pc4.active_sealed_ballots.is_empty());
            assert!(pc4.sealed_ballots_by_proposal.is_empty());
        }
    });
    let _ = std::fs::remove_dir_all(&tmp);
}
