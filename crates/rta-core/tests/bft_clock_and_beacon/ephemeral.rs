use super::*;

#[test]
fn ephemeral_beacon_batch_1round_settle_zero_mp12_usage_slash_and_replay() {
    use fips204::traits::Signer;
    use rta_core::beacon_pke::{
        beacon_pke_encrypt, reconstruct_beacon_round_secret, run_beacon_batch_keygen,
        sign_beacon_batch_manifest, verify_beacon_reveal_share, BeaconPkBatchRecord,
        BEACON_PKE_CT_KEM_BYTES,
    };
    use rta_core::state_delta::beacon_batch_state_key;

    let (mut chain, mut rng) = build_headless_test_chain(0xBE4C_004A);
    let genesis_ms = 1_760_000_000_000u64;
    chain.genesis_unix_ms = genesis_ms;
    chain.last_block_timestamp_ms = genesis_ms;
    chain.beacon_window_blocks = 4;
    chain.beacon_window_slots = 0;
    chain.active_beacon_round_start_height = 0;

    let (l2_seeds, l2_auth_pks) = setup_2_of_4_l2_committee(&mut chain, &mut rng);

    let (val1, _, _) =
        register_pq_account(&mut chain, &mut rng, "val1", 1_000 * MICRO_RTA, 0);
    let (val2, _, _) =
        register_pq_account(&mut chain, &mut rng, "val2", 1_000 * MICRO_RTA, 0);
    let (val3, _, _) =
        register_pq_account(&mut chain, &mut rng, "val3", 1_000 * MICRO_RTA, 0);
    let mut l1_roster: std::collections::BTreeSet<AccountId> = [val1, val2, val3].into_iter().collect();
    // 7-validator roster -> f = 2, K = f + 1 = 3 commitments per round.
    for extra in 4..=7u128 {
        l1_roster.insert(AccountId::from_u128((1u128 << 64) + extra));
    }
    chain.beacon_l1_validators = l1_roster;
    assert_eq!(chain.max_beacon_seed_contributors(), 3);
    chain.clear_genesis_system_ops();

    // Advance height 1 baseline so pre-batch snapshot has genesis state.
    chain.last_block_timestamp_ms = genesis_ms + 2_000;
    chain
        .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![])
        .unwrap();
    let pre_batch_snap = chain.export_ledger_snapshot();
    let mut recorded_blocks = Vec::new();

    // 0. Guardrails: forged wrong-epoch batch must be rejected before registering valid batch 1.
    let (bad_ep_manifest, _, _) =
        run_beacon_batch_keygen(&chain.chain_id, 99, 99, 1, 4, 3, &[1, 2, 3, 4], &mut rng).unwrap();
    let mut bad_ep_sigs = BTreeMap::new();
    for nid in [1u32, 2, 3] {
        bad_ep_sigs.insert(
            nid,
            sign_beacon_batch_manifest(&chain.chain_id, &bad_ep_manifest, &l2_seeds[&nid]).unwrap(),
        );
    }
    assert!(chain
        .apply_system_op(SystemOp::RegisterBeaconPkBatch {
            batch: BeaconPkBatchRecord {
                manifest: bad_ep_manifest,
                committee_signatures: bad_ep_sigs,
                round_pks: Vec::new(),
            },
        })
        .unwrap_err()
        .contains("BEACON_BATCH_EPOCH_MISMATCH"));

    // 1. Dealerless 2-of-4 batch keygen for rounds 1..=4 (zero MP12 interaction).
    let (manifest, round_pks, vaults) =
        run_beacon_batch_keygen(&chain.chain_id, 1, 1, 1, 4, 3, &[1, 2, 3, 4], &mut rng).unwrap();
    let mut batch_sigs = BTreeMap::new();
    for nid in [1u32, 2, 3] {
        batch_sigs.insert(
            nid,
            sign_beacon_batch_manifest(&chain.chain_id, &manifest, &l2_seeds[&nid]).unwrap(),
        );
    }
    let batch_record = BeaconPkBatchRecord {
        manifest: manifest.clone(),
        committee_signatures: batch_sigs,
        round_pks: round_pks.values().map(|(pk, _)| pk.pk_packed.clone()).collect(),
    };
    chain
        .apply_system_op(SystemOp::RegisterBeaconPkBatch {
            batch: batch_record,
        })
        .unwrap();
    let b1 = chain
        .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![])
        .unwrap();
    recorded_blocks.push(b1);
    assert_eq!(chain.active_beacon_batch_id, Some(1));
    assert!(chain
        .beacon_entries
        .contains_key(&beacon_batch_state_key(1)));

    // 2. Submit 2 honest compact 4.7 KiB ephemeral seeds (val1, val2) + 1 garbage seed (val3).
    let (ref pk1, ref pk1_proof) = round_pks[&1];
    let seed1 = [0x11u8; 32];
    let seed2 = [0x22u8; 32];
    let ct1 = beacon_pke_encrypt(&chain.chain_id, pk1, &seed1, &mut rng).unwrap();
    let ct2 = beacon_pke_encrypt(&chain.chain_id, pk1, &seed2, &mut rng).unwrap();
    assert_eq!(ct1.kem_packed.len(), BEACON_PKE_CT_KEM_BYTES);
    let mut ct3_bad = beacon_pke_encrypt(&chain.chain_id, pk1, &[0x33u8; 32], &mut rng).unwrap();
    ct3_bad.aead_tag[0] ^= 0xFF;

    // Guardrail: legacy MP12 SubmitBeaconSeed MUST be rejected while ephemeral batch covers round 1!
    let legacy_scope = TkdIdentityScope::BeaconRound { round: 1 }
        .canonical_scope_for_chain(&chain.chain_id);
    let legacy_ct = pq_tkd_encrypt(
        &chain.tkd_mpk,
        &legacy_scope,
        DEFAULT_STRONG_BEACON_IDENTITY,
        &seed1,
        &mut rng,
    );
    assert_eq!(
        chain
            .apply_system_op(SystemOp::SubmitBeaconSeed {
                round: 1,
                account: val1,
                ciphertext: legacy_ct,
            })
            .unwrap_err(),
        "USE_EPHEMERAL_BEACON_SEED_FOR_ACTIVE_BATCH"
    );

    chain
        .apply_system_op(SystemOp::SubmitEphemeralBeaconSeed {
            round: 1,
            account: val1,
            ephemeral_ciphertext: ct1,
        })
        .unwrap();
    // Guardrail: cannot switch batches mid-round once commitments are buffered for round 1!
    let (mid_manifest, mid_pks, _) =
        run_beacon_batch_keygen(&chain.chain_id, 2, 1, 1, 4, 3, &[1, 2, 3, 4], &mut rng).unwrap();
    let mut mid_sigs = BTreeMap::new();
    for nid in [1u32, 2, 3] {
        mid_sigs.insert(
            nid,
            sign_beacon_batch_manifest(&chain.chain_id, &mid_manifest, &l2_seeds[&nid]).unwrap(),
        );
    }
    assert!(chain
        .apply_system_op(SystemOp::RegisterBeaconPkBatch {
            batch: BeaconPkBatchRecord {
                manifest: mid_manifest,
                committee_signatures: mid_sigs,
                round_pks: mid_pks.values().map(|(pk, _)| pk.pk_packed.clone()).collect(),
            },
        })
        .unwrap_err()
        .contains("BEACON_BATCH_SWITCH_MID_ROUND_FORBIDDEN"));
    // `P1-3` / `P1-5`: From the very first buffered seed (BEFORE freeze!), `GlobalEconomicsState`
    // MUST expose `seeded_beacon_round == Some((1, 1))` while `frozen_beacon` is still `None`!
    {
        let g_seeded = chain.export_global_economics_state();
        assert_eq!(g_seeded.seeded_beacon_round, Some((1, 1)));
        assert!(g_seeded.frozen_beacon.is_none());
    }
    // `P1-3` / `P1-5`: Even if the Tkd committee rotates (`epoch 1 -> 2`) while round 1 already
    // has `>= 1` buffered seed under epoch-1 batch 1, additional seeds for round 1 MUST STILL be
    // accepted so round 1 finishes collecting seeds and settles cleanly at full security!
    let saved_tkd_epoch = chain
        .committee_epochs
        .get(&ThresholdKeySlot::Tkd)
        .map(|s| s.epoch);
    if let Some(st) = chain.committee_epochs.get_mut(&ThresholdKeySlot::Tkd) {
        st.epoch += 1;
    }
    chain
        .apply_system_op(SystemOp::SubmitEphemeralBeaconSeed {
            round: 1,
            account: val2,
            ephemeral_ciphertext: ct2,
        })
        .unwrap();
    if let (Some(st), Some(ep)) = (
        chain.committee_epochs.get_mut(&ThresholdKeySlot::Tkd),
        saved_tkd_epoch,
    ) {
        st.epoch = ep;
    }
    chain
        .apply_system_op(SystemOp::SubmitEphemeralBeaconSeed {
            round: 1,
            account: val3,
            ephemeral_ciphertext: ct3_bad,
        })
        .unwrap();
    let b2 = chain
        .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![])
        .unwrap();
    recorded_blocks.push(b2);

    // At height 3 (window = 3), collection freezes — verify ZERO MP12 StrongBeacon syscall was enqueued!
    assert!(
        chain.pending_syscalls.is_empty(),
        "ephemeral beacon batch must NOT enqueue MP12 TKD StrongBeacon syscalls"
    );

    // 3. 1-round reveal: corrupt node 3's share and re-sign to verify 0-STARK linear attribution!
    let r1 = vaults[&1]
        .reveal_round(&chain.chain_id, 1, &l2_seeds[&1])
        .unwrap();
    let r2 = vaults[&2]
        .reveal_round(&chain.chain_id, 1, &l2_seeds[&2])
        .unwrap();
    let mut r3_bad = vaults[&3]
        .reveal_round(&chain.chain_id, 1, &l2_seeds[&3])
        .unwrap();
    r3_bad.s_share_packed[0] ^= 0x01;
    let d3 = r3_bad.signing_digest(&chain.chain_id);
    let (_, sk3) = ml_dsa_65::KG::keygen_from_seed(&l2_seeds[&3]);
    r3_bad.auth_sig = ByteBuf::from(
        sk3.try_sign(&d3, b"RTA-BEACON-PKE-REVEAL-SIG-V1")
            .unwrap()
            .to_vec(),
    );
    assert!(verify_beacon_reveal_share(&chain.chain_id, &manifest, &r3_bad, &l2_auth_pks[&3])
        .unwrap_err()
        .starts_with("BEACON_REVEAL_INVALID_SHARE_ATTRIBUTED"));

    let r4 = vaults[&4]
        .reveal_round(&chain.chain_id, 1, &l2_seeds[&4])
        .unwrap();

    let (sk1, bad_members) = reconstruct_beacon_round_secret(
        &chain.chain_id,
        &manifest,
        pk1,
        pk1_proof,
        &[r1, r2, r3_bad, r4],
        &l2_auth_pks,
    )
    .unwrap();
    assert_eq!(bad_members, vec![3]);

    // 4. Settle round 1 on-chain via 1-round `SettleEphemeralBeaconRound`.
    let val1_bond_before = chain.accounts[&val1].validator_bond();
    let val2_bond_before = chain.accounts[&val2].validator_bond();
    let val3_bond_before = chain.accounts[&val3].validator_bond();
    let settlement = |c: &Chain| SystemOp::SettleEphemeralBeaconRound {
        round: 1,
        height: c.next_block_height().unwrap(),
        timestamp_unix_ms: c.last_block_timestamp_ms + 2_000,
        pk: pk1.clone(),
        pk_proof: pk1_proof.clone(),
        sk_s_packed: sk1.pack_s().into(),
        sk_e_packed: sk1.pack_e().into(),
    };
    let prior = (chain.active_beacon_round_start_slot,chain.beacon_window_slots);
    let certified_slot = rta_core::clock::wall_slot(chain.genesis_unix_ms,chain.last_block_timestamp_ms);
    chain.active_beacon_round_start_slot = certified_slot;
    chain.beacon_window_slots = 2;
    assert!(chain.is_beacon_round_frozen_at(1,chain.height+1,certified_slot+2));
    assert!(chain.export_global_economics_state().frozen_beacon.is_none());
    (chain.active_beacon_round_start_slot,chain.beacon_window_slots) = prior;
    assert!(chain.frozen_ephemeral_beacon().is_none());
    assert_eq!(
        chain.apply_system_op(settlement(&chain)).unwrap_err(),
        "BEACON_FREEZE_NOT_FINALIZED"
    );
    recorded_blocks.push(
        chain
            .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![])
            .unwrap(),
    );
    let g = chain.export_global_economics_state();
    let (batch, round, root) = g.frozen_beacon.unwrap();
    g.require_frozen_beacon(chain.height, batch, round, root)
        .unwrap();
    assert!(g
        .require_frozen_beacon(chain.height, batch, round, [0; 32].into())
        .is_err());
    assert!(g
        .require_frozen_beacon(chain.height - 1, batch, round, root)
        .is_err());
    assert!(g
        .require_frozen_beacon(chain.height, batch, round + 1, root)
        .is_err());
    let op = settlement(&chain);
    let commit = chain.beacon_buffer[&(1, val1)].clone();
    chain
        .beacon_buffer
        .get_mut(&(1, val1))
        .unwrap()
        .ephemeral_ciphertext = None;
    assert_eq!(
        chain.apply_system_op(op.clone()).unwrap_err(),
        "BEACON_SEED_WITNESS_MISSING"
    );
    let other = chain.beacon_buffer[&(1, val2)].ephemeral_ciphertext.clone();
    chain
        .beacon_buffer
        .get_mut(&(1, val1))
        .unwrap()
        .ephemeral_ciphertext = other;
    assert_eq!(
        chain.apply_system_op(op.clone()).unwrap_err(),
        "BEACON_EPHEMERAL_SEED_WITNESS_MISMATCH"
    );
    assert_eq!(chain.accounts[&val1].validator_bond(), val1_bond_before);
    assert_eq!(chain.beacon_buffer.len(), 3);
    chain.beacon_buffer.insert((1, val1), commit);
    chain.apply_system_op(op).unwrap();
    let b3 = chain
        .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![])
        .unwrap();
    recorded_blocks.push(b3);

    assert_eq!(chain.latest_strong_beacon_round, 1);
    assert_ne!(chain.latest_strong_beacon, [0u8; 32]);
    assert_eq!(
        chain.threshold_accounting.master.used, 0,
        "ephemeral StrongBeacon settlement MUST consume 0 MP12 trapdoor derivations"
    );
    assert_eq!(chain.accounts[&val1].validator_bond(), val1_bond_before);
    assert_eq!(chain.accounts[&val2].validator_bond(), val2_bond_before);
    assert_eq!(
        chain.accounts[&val3].validator_bond(),
        val3_bond_before - val3_bond_before / 100
    );
    assert!(chain.beacon_buffer.is_empty());
    assert_eq!(
        chain.export_global_economics_state().seeded_beacon_round,
        None,
        "settling round 1 must clear seeded_beacon_round"
    );
    // `P1-3` / `P1-5`: Once round 1 settles and round 2 has `0` seeds, if the Tkd committee has
    // rotated to `epoch 2` while `active_beacon_batch_id` is still epoch-1 batch 1, opening a
    // brand-new round 2 under the stale epoch-1 batch MUST be rejected so rotation is not starved!
    {
        let st = chain
            .committee_epochs
            .get_mut(&ThresholdKeySlot::Tkd)
            .expect("Tkd committee epoch present");
        st.epoch += 1;
        let (pk2, _) = round_pks.get(&2).unwrap();
        let ct_r2 = beacon_pke_encrypt(&chain.chain_id, pk2, &[0x22; 32], &mut rng).unwrap();
        let err = chain
            .apply_system_op(SystemOp::SubmitEphemeralBeaconSeed {
                round: 2,
                account: val1,
                ephemeral_ciphertext: ct_r2,
            })
            .unwrap_err();
        chain
            .committee_epochs
            .get_mut(&ThresholdKeySlot::Tkd)
            .unwrap()
            .epoch -= 1;
        assert!(
            err.contains("STALE_EPOCH_BEACON_BATCH_NEW_ROUND_FORBIDDEN"),
            "expected stale-epoch new-round rejection, got: {err}"
        );
    }
    let Some(BeaconNamespaceEntry::StrongBeacon { strong_beacon }) =
        chain.beacon_entries.get(&beacon_round_state_key(1))
    else {
        panic!("missing settled StrongBeacon record for round 1");
    };
    assert!(!strong_beacon.weak);
    assert_eq!(strong_beacon.contributor_count, 2);
    assert_eq!(strong_beacon.slashed_contributors, vec![val3]);
    assert_eq!(strong_beacon.master_key_id, None);

    // 5. Replay EVERY recorded block from pre-batch snapshot and assert bit-exact state roots!
    let expected_root = chain.v8_state_root();
    let expected_beacon = chain.latest_strong_beacon;
    let exported_entries: Vec<([u8; 32], Vec<u8>)> = chain
        .export_full_state_delta()
        .to_kv_writes()
        .unwrap()
        .into_iter()
        .filter_map(|(k, v)| Some((k, v?)))
        .collect();
    let static_anchor = chain.export_genesis_static_anchor();
    let last_hdr = chain.last_block_header_hash;

    let fast_pk = chain.fast_consensus.pk.clone();
    chain.restore_ledger_snapshot(pre_batch_snap).unwrap();
    for blk in &recorded_blocks {
        chain.replay_block(blk, &fast_pk).unwrap();
        assert_eq!(chain.v8_state_root(), blk.state_root);
    }
    assert_eq!(chain.v8_state_root(), expected_root);
    assert_eq!(chain.latest_strong_beacon, expected_beacon);

    // 6. Cold restore from raw V8 KV entries reproduces `active_beacon_batch_id` & `EphemeralBatch`.
    let (mut restored, _) = build_headless_test_chain(0xBE4C_004A);
    restored
        .restore_from_state_entries(&static_anchor, last_hdr, exported_entries)
        .unwrap();
    assert_eq!(restored.v8_state_root(), expected_root);
    assert_eq!(restored.active_beacon_batch_id, Some(1));
    assert_eq!(restored.latest_strong_beacon, expected_beacon);
    assert!(restored
        .beacon_entries
        .contains_key(&beacon_batch_state_key(1)));
}

#[test]
fn ephemeral_batch_switch_prunes_superseded_batch_and_supports_rollback() {
    use rta_core::beacon_pke::{
        run_beacon_batch_keygen, sign_beacon_batch_manifest, BeaconPkBatchRecord,
    };
    use rta_core::state_delta::beacon_batch_state_key;

    let (mut chain, mut rng) = build_headless_test_chain(0xBE4C_9001);
    chain.beacon_window_blocks = 3;
    chain.beacon_window_slots = 0;
    let (l2_seeds, _) = setup_2_of_4_l2_committee(&mut chain, &mut rng);
    let chain_id = chain.chain_id.clone();

    let make_batch = |batch_id: u64, rng: &mut ChaCha20Rng| {
        let (manifest, pks, _) =
            run_beacon_batch_keygen(&chain_id, batch_id, 1, 1, 4, 3, &[1, 2, 3, 4], rng).unwrap();
        let mut sigs = BTreeMap::new();
        for nid in [1u32, 2, 3] {
            sigs.insert(
                nid,
                sign_beacon_batch_manifest(&chain_id, &manifest, &l2_seeds[&nid]).unwrap(),
            );
        }
        BeaconPkBatchRecord {
            manifest,
            committee_signatures: sigs,
            round_pks: pks.values().map(|(pk, _)| pk.pk_packed.clone()).collect(),
        }
    };

    let pre_snap = chain.export_ledger_snapshot();
    let batch1 = make_batch(1, &mut rng);
    chain
        .apply_system_op(SystemOp::RegisterBeaconPkBatch { batch: batch1 })
        .unwrap();
    let b1 = chain
        .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![])
        .unwrap();
    assert_eq!(chain.active_beacon_batch_id, Some(1));
    assert!(chain.beacon_entries.contains_key(&beacon_batch_state_key(1)));

    // Speculative Simplex filter registering batch 2 must emit a Delete (`None`) for batch 1
    // AND roll `chain` cleanly back to batch 1 when speculative execution returns!
    let batch2 = make_batch(2, &mut rng);
    let mut premature = batch2.clone();
    let (manifest, pks, _) =
        run_beacon_batch_keygen(&chain_id, 2, 1, 2, 4, 3, &[1, 2, 3, 4], &mut rng).unwrap();
    premature.manifest = manifest;
    premature.round_pks = pks.values().map(|(pk, _)| pk.pk_packed.clone()).collect();
    for (nid, sig) in &mut premature.committee_signatures {
        *sig = sign_beacon_batch_manifest(&chain_id, &premature.manifest, &l2_seeds[nid]).unwrap();
    }
    let op = SystemOp::RegisterBeaconPkBatch { batch: premature };
    // The first batch and a batch replacing an old epoch have identical coverage requirements.
    chain.active_beacon_batch_id = None;
    assert_eq!(
        chain
            .capture_beacon_op_preflight(&op)
            .unwrap()
            .verify(&op)
            .unwrap_err(),
        "BEACON_BATCH_SWITCH_TOO_EARLY"
    );
    assert_eq!(
        chain.apply_system_op(op.clone()).unwrap_err(),
        "BEACON_BATCH_SWITCH_TOO_EARLY"
    );
    chain.active_beacon_batch_id = Some(1);
    assert_eq!(
        chain
            .capture_beacon_op_preflight(&op)
            .unwrap()
            .verify(&op)
            .unwrap_err(),
        "BEACON_BATCH_SWITCH_TOO_EARLY"
    );
    assert_eq!(
        chain.apply_system_op(op).unwrap_err(),
        "BEACON_BATCH_SWITCH_TOO_EARLY"
    );
    let member = chain.committee_epochs[&rta_core::committee::ThresholdKeySlot::Tkd].members[&1];
    let bond = chain.accounts[&member].signer_bond();
    chain
        .accounts
        .get_mut(&member)
        .unwrap()
        .stake
        .as_mut()
        .unwrap()
        .l2_signer_bond_urta = 0;
    assert!(!chain.l2_committee_auth_pks().contains_key(&1));
    chain
        .accounts
        .get_mut(&member)
        .unwrap()
        .stake
        .as_mut()
        .unwrap()
        .l2_signer_bond_urta = bond;
    let mut subset = batch2.clone();
    subset.manifest.member_share_roots.remove(&3);
    let op = SystemOp::RegisterBeaconPkBatch { batch: subset };
    assert_eq!(
        chain.apply_system_op(op).unwrap_err(),
        "BEACON_BATCH_MEMBER_NOT_IN_COMMITTEE"
    );
    let proposer = *chain
        .accounts
        .keys()
        .find(|id| !id.is_system_reserved())
        .unwrap();
    let filt = chain
        .prepare_simplex_block_filtered_with_randao(
            proposer,
            chain.next_block_height().unwrap(),
            chain.last_block_timestamp_ms + 2_000,
            1,
            [0x22; 32],
            None,
            vec![SystemOp::RegisterBeaconPkBatch {
                batch: batch2.clone(),
            }],
            vec![],
            vec![],
            vec![],
            false,
        )
        .unwrap();
    assert!(filt.rejected_pre_sys_ops.is_empty());
    assert_eq!(
        filt.prepared
            .state_delta()
            .beacon_entries
            .get(&beacon_batch_state_key(1)),
        Some(&None),
        "StateDelta must explicitly delete superseded batch 1 on batch switch"
    );
    assert!(
        filt.prepared
            .state_delta()
            .beacon_entries
            .get(&beacon_batch_state_key(2))
            .is_some_and(Option::is_some),
        "StateDelta must insert active batch 2"
    );
    // Rollback verified: `chain` still holds batch 1 and NOT batch 2.
    assert_eq!(chain.active_beacon_batch_id, Some(1));
    assert!(chain.beacon_entries.contains_key(&beacon_batch_state_key(1)));
    assert!(!chain.beacon_entries.contains_key(&beacon_batch_state_key(2)));

    // Now actually apply and finalize batch 2: batch 1 must be pruned from live `beacon_entries`.
    chain
        .apply_system_op(SystemOp::RegisterBeaconPkBatch { batch: batch2 })
        .unwrap();
    let b2 = chain
        .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![])
        .unwrap();
    assert_eq!(chain.active_beacon_batch_id, Some(2));
    assert!(!chain.beacon_entries.contains_key(&beacon_batch_state_key(1)));
    assert!(chain.beacon_entries.contains_key(&beacon_batch_state_key(2)));

    // Replay and V8 cold restore reproduce bit-exact roots with only batch 2 present.
    let expected_root = chain.v8_state_root();
    let exported_entries: Vec<([u8; 32], Vec<u8>)> = chain
        .export_full_state_delta()
        .to_kv_writes()
        .unwrap()
        .into_iter()
        .filter_map(|(k, v)| Some((k, v?)))
        .collect();
    let static_anchor = chain.export_genesis_static_anchor();
    let last_hdr = chain.last_block_header_hash;
    let fast_pk = chain.fast_consensus.pk.clone();
    chain.restore_ledger_snapshot(pre_snap).unwrap();
    for blk in [&b1, &b2] {
        chain.replay_block(blk, &fast_pk).unwrap();
        assert_eq!(chain.v8_state_root(), blk.state_root);
    }
    assert_eq!(chain.v8_state_root(), expected_root);
    assert!(!chain.beacon_entries.contains_key(&beacon_batch_state_key(1)));

    let (mut restored, _) = build_headless_test_chain(0xBE4C_9001);
    restored
        .restore_from_state_entries(&static_anchor, last_hdr, exported_entries)
        .unwrap();
    assert_eq!(restored.v8_state_root(), expected_root);
    assert_eq!(restored.active_beacon_batch_id, Some(2));
    assert!(!restored.beacon_entries.contains_key(&beacon_batch_state_key(1)));
    assert!(restored.beacon_entries.contains_key(&beacon_batch_state_key(2)));
}
