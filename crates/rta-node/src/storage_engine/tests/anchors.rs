use super::*;

#[test]
fn mtc_large_anchor_round_trips_and_removes_old_chunks() {
    deterministic::Runner::seeded(9961).start(|context| async move {
        let config = || MetadataConfig {
            partition: "large-anchor".into(),
            codec_config: ((0..=QTN_STATE_MAX_VALUE_BYTES).into(), ()),
        };
        let mut meta = Metadata::<_, U64, Vec<u8>>::init(context.child("write"), config())
            .await
            .unwrap();
        let mut aux = PersistedEngineMtcAux {
            committed_height: 3,
            journal_ordinals: 256,
            post_ct_mmb_leaves: 256,
            post_ct_mmb_root: ByteArray::new([8; 32]),
            // Two tracks, 64 checkpoints with 3 signatures each on the root and both covers.
            portable_store_bytes: ByteBuf::from(vec![7; 2 * 64 * 3 * 3 * 2420]),
        };
        write_mtc_aux(&mut meta, cbor2::to_canonical_vec(&aux).unwrap()).unwrap();
        drop(meta.sync().await.unwrap());
        let mut meta = Metadata::<_, U64, Vec<u8>>::init(context.child("read"), config())
            .await
            .unwrap();
        assert_eq!(read_mtc_aux(&meta).unwrap().unwrap(), aux);
        aux.portable_store_bytes = ByteBuf::from(vec![7; 10]);
        write_mtc_aux(&mut meta, cbor2::to_canonical_vec(&aux).unwrap()).unwrap();
        assert!(meta.get(&U64::new(META_PREFIX_MTC_AUX, 1)).is_none());
        assert_eq!(read_mtc_aux(&meta).unwrap().unwrap(), aux);
    });
}

#[test]
fn portable_qmdb_matches_native_across_graft_boundaries() {
    use rta_core::light_client::verify_qmdb_verifiable_state_proof_cbor as verify;
    deterministic::Runner::seeded(0x90DB_0003).start(|context| async move {
        let mut store = QtnStorageEngine::open_simulation(context.child("proofs"), "portable")
            .await
            .unwrap();
        let account = rta_core::chain_kernel::AccountState {
            account_id: AccountId::from_u128(1 << 80),
            credentials: BTreeMap::new(),
            pq_lock: false,
            key_epoch: 1,
            tx_nonce: 7,
            locked_bond_uqtn: 0,
            delegated_uqtn: 0,
            unbonding_uqtn: 0,
            unbond_unlock_height: 0,
            liquid_uqtn: 42,
            minted_gas: 5,
            received_gas: 0,
            guardian_account: None,
            guardian_policy_ref: None,
            pending_recovery: None,
            recovery_frozen_until_unix_ms: 0,
            is_l2_signer: false,
            randao_nonce: 0,
            randao_commit: [0; 32].into(),
            unbond_unlock_unix_ms: 0,
            stake_sheet: None,
            locked_governance_gas: 0,
            locked_storage_gas: 0,
        };
        let key = acct_state_key(&account.account_id);
        let value = rta_core::state_delta::encode_acct_value(&account).unwrap();
        let mut keys = Vec::new();
        for count in [0u64, 1, 290, 640, 930] {
            if count > 0 {
                let db = store.take_db().unwrap();
                let mut batch = db.new_batch();
                for i in keys.len() as u64..count {
                    let k = if i == 0 {
                        key
                    } else {
                        acct_state_key(&AccountId::from_u128((1 << 80) + i as u128))
                    };
                    keys.push(k);
                    let bytes = if i == 0 {
                        value.clone()
                    } else {
                        vec![i as u8; 160]
                    };
                    batch = batch.write(FixedBytes::new(k), Some(bytes));
                }
                let batch = batch.merkleize(&db).await.unwrap();
                store.db = Some(db.apply_batch(batch).await.unwrap());
            }
            for k in keys
                .iter()
                .step_by(13)
                .copied()
                .chain([[0; 32], [0x70; 32], [255; 32]])
            {
                let (root, proof) = store.prove_state_key(&k).await.unwrap();
                let bytes = cbor2::to_canonical_vec(&proof).unwrap();
                let expected = proof.verify(&k, &root).unwrap();
                let root = <[u8; 32]>::from(root);
                assert_eq!(verify(&k, &root, &bytes).unwrap().as_deref(), expected);
                assert!(verify(&k, &[1; 32], &bytes).is_err());
                if count != 0 && expected.is_none() {
                    assert!(verify(&key, &root, &bytes).is_err());
                }
                let mut bad = proof;
                let raw = match &mut bad {
                    QtnVerifiableStateProof::Inclusion { proof_bytes, .. }
                    | QtnVerifiableStateProof::Exclusion { proof_bytes } => proof_bytes,
                };
                raw.push(0);
                assert!(verify(&k, &root, &cbor2::to_canonical_vec(&bad).unwrap()).is_err());
            }
        }
    });
}

#[test]
fn threshold_proofs_omits_beacon_batch_when_unseeded_and_attaches_when_seeded_or_frozen() {
    use rta_core::chain_kernel::{EmissionEmaState, GasRateState};
    use rta_core::state_delta::GlobalEconomicsState;
    use rta_core::threshold::{Accounting, MasterUsage, MASTER_LIMIT};

    let mut g = GlobalEconomicsState {
        governed_dacme: None,
        height: 10,
        last_block_timestamp_ms: 20_000,
        total_liquid_and_locked_supply_uqtn: 0,
        cumulative_burned_uqtn: 0,
        cumulative_slashed_uqtn: 0,
        total_gas_supply: 0,
        g0: None,
        qvsp: None,
        cumulative_gas_minted: 0,
        cumulative_gas_consumed: 0,
        cumulative_gas_refunded: 0,
        gas_rate: GasRateState::genesis(0),
        emission_ema: EmissionEmaState::genesis(0),
        validator_reward_carry_uqtn: 0,
        signer_reward_carry_uqtn: 0,
        next_call_id: 1,
        threshold_accounting: Accounting {
            master: MasterUsage {
                master_key_id: [0u8; 32].into(),
                used: 0,
                limit: MASTER_LIMIT,
                retired: false,
            },
            spent_bundles: BTreeMap::new(),
            retired_masters: BTreeMap::new(),
            rotation_seq: BTreeMap::new(),
            signed_genesis: true,
            crls: BTreeMap::new(),
            ceremonies: BTreeMap::new(),
            vetkd_epoch_used: BTreeMap::new(),
            vetkd_epoch_capacity: BTreeMap::new(),
            vetkd_policy: None,
            rootance_issuer_urls: true,
        },
        next_bundle_id: 1,
        clock_genesis_unix_ms: 0,
        genesis_unix_ms: 0,
        fast_beacon: [0u8; 32].into(),
        latest_strong_beacon: [0u8; 32].into(),
        latest_strong_beacon_round: 11,
        beacon_window_blocks: 30,
        beacon_l1_validators: Vec::new(),
        beacon_window_slots: 30,
        active_beacon_round_start_height: 1,
        active_beacon_round_start_slot: 0,
        active_beacon_batch_id: Some(7),
        frozen_beacon: None,
        seeded_beacon_round: None,
    };
    type SimStore =
        QtnStorageEngine<commonware_runtime::deterministic::Context, commonware_parallel::Sequential>;
    assert_eq!(
        SimStore::threshold_proof_beacon_batch_id(&g),
        None,
        "P2-8: active batch with 0 seeds must NOT attach ~283 KiB batch proof"
    );
    g.seeded_beacon_round = Some((7, 12));
    assert_eq!(SimStore::threshold_proof_beacon_batch_id(&g), Some(7));
    g.seeded_beacon_round = None;
    g.frozen_beacon = Some((7, 12, [0xAB; 32].into()));
    assert_eq!(SimStore::threshold_proof_beacon_batch_id(&g), Some(7));
}
