use super::*;

#[test]
fn multi_master_directory_lifecycle_batch_handover_light_client_and_replay() {
    use fips204::traits::Signer;
    use rta_core::light_client::{verify_vetkd_directory_json, verify_vetkd_master_json};
    use rta_core::pq_vetkd::lifecycle::{MasterBudget, MasterLifecycleStatus, Purpose};
    use rta_core::pq_vetkd::run_pq_vetkd_dkg_with_rho;
    use rta_core::state_delta::{
        vetkd_directory_state_key, vetkd_master_state_key, VetKdMasterRecord,
    };

    let (mut chain, mut rng) = build_headless_test_chain(0x5A5E_0005);
    let genesis_ms = 1_780_000_000_000u64;
    chain.genesis_unix_ms = genesis_ms;
    chain.last_block_timestamp_ms = genesis_ms;
    chain.beacon_window_blocks = 0;
    chain.beacon_window_slots = 0;

    let (l2_seeds, _) = setup_2_of_4_l2_committee(&mut chain, &mut rng);
    let rho = *chain.vetkd_mpk.rho_a;
    let chain_id_for_master = chain.chain_id.clone();
    let prf_e1 = setup_pairwise_prf_network(4, &mut rng);

    let sign_quorum = |digest: &[u8; 32], domain: &[u8]| -> BTreeMap<u32, ByteBuf> {
        let mut sigs = BTreeMap::new();
        for nid in [1u32, 2, 3, 4] {
            let (_, sk) = ml_dsa_65::KG::keygen_from_seed(&l2_seeds[&nid]);
            sigs.insert(
                nid,
                ByteBuf::from(sk.try_sign(digest, domain).unwrap().to_vec()),
            );
        }
        sigs
    };
    let sign_three = |digest: &[u8; 32], domain: &[u8]| -> BTreeMap<u32, ByteBuf> {
        let mut sigs = BTreeMap::new();
        for nid in [1u32, 2, 3] {
            let (_, sk) = ml_dsa_65::KG::keygen_from_seed(&l2_seeds[&nid]);
            sigs.insert(
                nid,
                ByteBuf::from(sk.try_sign(digest, domain).unwrap().to_vec()),
            );
        }
        sigs
    };
    let make_master = |gen: u64,
                       purpose: Purpose,
                       activated_height: u64,
                       rho_val: [u8; 32],
                       r: &mut ChaCha20Rng| {
        let (mpk, shares) =
            run_pq_vetkd_dkg_with_rho(1, 3, &[1, 2, 3, 4], 2, &prf_e1, rho_val, r).unwrap();
        let kid = mpk.master_key_id().unwrap();
        let anchors: BTreeMap<u32, ByteArray<32>> = shares
            .iter()
            .map(|(&nid, sh)| {
                (
                    nid,
                    ByteArray::new(sh.public_anchor.anchor_commitment(1, nid).unwrap()),
                )
            })
            .collect();
        let pair_roots: BTreeMap<_, _> = [(1, 2), (1, 3), (2, 3), (1, 4), (2, 4), (3, 4)]
            .into_iter()
            .map(|(i, j)| {
                (
                    (i, j),
                    rta_core::pq_vetkd::protocol::epoch_pair_commitment(
                        &chain_id_for_master,
                        &kid,
                        1,
                        (i, j),
                        1,
                        prf_e1[&i].peer_seed(j).unwrap(),
                    )
                    .unwrap()
                    .into(),
                )
            })
            .collect();
        let rec = VetKdMasterRecord {
            master_key_id: ByteArray::new(kid),
            generation: gen,
            purpose,
            status: MasterLifecycleStatus::Active,
            mpk,
            budget: MasterBudget::prepare(kid.into(), purpose).unwrap(),
            activated_epoch: 1,
            activated_height,
            anchor_commitments: anchors,
            epoch_slots_used: BTreeMap::new(),
            epoch_pool_capacity: [(1, 64)].into(),
            pair_commitments: pair_roots,
            prior_anchor_generations: BTreeMap::new(),
            retired_effective_height: None,
            authority: None,
            plan_id: ByteArray::new([gen as u8; 32]),
        };
        (kid, rec, shares)
    };

    let pre_snap = chain.export_ledger_snapshot();
    let mut blocks = Vec::new();

    // 1. Register K1 (30-year tiered UtcLong) and K2 (Identity gen 2).
    let next_h = chain.next_block_height().unwrap();
    let (k1_id, k1_rec, k1_shares) = make_master(
        1,
        Purpose::UtcLong {
            first_year: 2027,
            span_years: 30,
            tiered: true,
        },
        next_h,
        rho,
        &mut rng,
    );
    let (k2_id, k2_rec, k2_shares) = make_master(2, Purpose::Identity, next_h, rho, &mut rng);

    // A smaller active pool must not invalidate past attempts on replay.
    let mut history = k1_rec.clone();
    history.activated_epoch = 2;
    history.budget.used = 100;
    history.epoch_slots_used.insert(1, 100);
    history.epoch_pool_capacity = [(1, 128), (2, 64)].into();
    assert_eq!(history.pool_capacity(), 64);
    let view = history.order_accounting(&chain.threshold_accounting);
    assert_eq!(view.vetkd_epoch_capacity[&1], 128);
    assert_eq!(view.vetkd_epoch_capacity[&2], 64);
    let decode = |record: &rta_core::state_delta::VetKdMasterRecord| {
        use rta_core::state_delta::{decode_state_db_entry, encode_vetkd_master_value, vetkd_master_state_key};
        decode_state_db_entry(&vetkd_master_state_key(&record.master_key_id), &encode_vetkd_master_value(record).unwrap())
    };
    decode(&history).unwrap();
    history.epoch_pool_capacity.insert(1, 99);
    assert!(decode(&history).is_err());

    let mut malformed = k1_rec.clone();
    malformed.retired_effective_height = Some(42);
    let bad = SystemOp::RegisterVetKdMaster {
        master_record: malformed,
        readiness_signatures: BTreeMap::new(),
    };
    assert_eq!(
        chain
            .capture_beacon_op_preflight(&bad)
            .unwrap()
            .verify(&bad)
            .unwrap_err(),
        "INVALID_INITIAL_VETKD_EPOCH_SLOTS"
    );
    assert_eq!(
        chain.apply_system_op(bad).unwrap_err(),
        "INVALID_INITIAL_VETKD_EPOCH_SLOTS"
    );

    let d1 = Chain::vetkd_master_readiness_digest(&chain.chain_id, &k1_rec).unwrap();
    let d2 = Chain::vetkd_master_readiness_digest(&chain.chain_id, &k2_rec).unwrap();
    chain
        .apply_system_op(SystemOp::RegisterVetKdMaster {
            master_record: k1_rec,
            readiness_signatures: sign_quorum(&d1, b"QTN-VETKD-MASTER-READY-SIG-V1"),
        })
        .unwrap();
    chain
        .apply_system_op(SystemOp::RegisterVetKdMaster {
            master_record: k2_rec,
            readiness_signatures: sign_quorum(&d2, b"QTN-VETKD-MASTER-READY-SIG-V1"),
        })
        .unwrap();
    blocks.push(
        chain
            .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![])
            .unwrap(),
    );

    let dir = chain.vetkd_directory.as_ref().unwrap();
    assert_eq!(dir.entries.len(), 2);
    assert_eq!(dir.active_identity_key, Some(ByteArray::new(k2_id)));

    // 2. Reject overlapping UTC range, premature Identity switch, and mismatched rho_a!
    let next_h2 = chain.next_block_height().unwrap();
    let (_, overlap_rec, _) = make_master(
        3,
        Purpose::Utc { first_year: 2030 },
        next_h2,
        rho,
        &mut rng,
    );
    let do_ov =
        Chain::vetkd_master_readiness_digest(&chain.chain_id, &overlap_rec).unwrap();
    assert_eq!(
        chain
            .apply_system_op(SystemOp::RegisterVetKdMaster {
                master_record: overlap_rec,
                readiness_signatures: sign_quorum(&do_ov, b"QTN-VETKD-MASTER-READY-SIG-V1"),
            })
            .unwrap_err(),
        "OVERLAPPING_VETKD_MASTER_RANGE"
    );

    let (_, mut stale, _) =
        make_master(1, Purpose::Utc { first_year: 2058 }, next_h2, rho, &mut rng);
    let valid = Chain::vetkd_master_readiness_digest(&chain.chain_id, &stale).unwrap();
    assert_eq!(
        chain
            .apply_system_op(SystemOp::RegisterVetKdMaster {
                master_record: stale.clone(),
                readiness_signatures: sign_quorum(&valid, b"QTN-VETKD-MASTER-READY-SIG-V1")
            })
            .unwrap_err(),
        "STALE_VETKD_DIRECTORY"
    );
    stale.generation = 7;
    stale.purpose = Purpose::Utc { first_year: 2023 };
    stale.budget = MasterBudget::prepare(stale.master_key_id, stale.purpose).unwrap();
    let valid = Chain::vetkd_master_readiness_digest(&chain.chain_id, &stale).unwrap();
    assert_eq!(
        chain
            .apply_system_op(SystemOp::RegisterVetKdMaster {
                master_record: stale,
                readiness_signatures: sign_quorum(&valid, b"QTN-VETKD-MASTER-READY-SIG-V1")
            })
            .unwrap_err(),
        "OVERLAPPING_VETKD_MASTER_RANGE"
    );

    let (k3_id, k3_rec, k3_shares) = make_master(3, Purpose::Identity, next_h2, rho, &mut rng);
    let d3 = Chain::vetkd_master_readiness_digest(&chain.chain_id, &k3_rec).unwrap();
    assert_eq!(
        chain
            .apply_system_op(SystemOp::RegisterVetKdMaster {
                master_record: k3_rec.clone(),
                readiness_signatures: sign_quorum(&d3, b"QTN-VETKD-MASTER-READY-SIG-V1"),
            })
            .unwrap_err(),
        "PREMATURE_IDENTITY_MASTER_SWITCH"
    );

    let mut bad_rho = rho;
    bad_rho[0] ^= 0xFF;
    let (_, bad_rho_rec, _) = make_master(
        4,
        Purpose::Height {
            start: 1000,
            end: 2000,
        },
        next_h2,
        bad_rho,
        &mut rng,
    );
    let d_bad =
        Chain::vetkd_master_readiness_digest(&chain.chain_id, &bad_rho_rec).unwrap();
    assert_eq!(
        chain
            .apply_system_op(SystemOp::RegisterVetKdMaster {
                master_record: bad_rho_rec,
                readiness_signatures: sign_quorum(&d_bad, b"QTN-VETKD-MASTER-READY-SIG-V1"),
            })
            .unwrap_err(),
        "VETKD_MASTER_KEY_OR_RHO_MISMATCH"
    );

    // 3. Unauthorized status transition MUST fail; quorum-signed Active -> ExtractOnly succeeds,
    //    allowing K3 (Identity gen 3) to register as the new active identity master!
    let sunset_h = next_h2 + 2;
    let extract_only = MasterLifecycleStatus::ExtractOnly {
        sunset_height: sunset_h,
    };
    assert!(chain
        .apply_system_op(SystemOp::TransitionVetKdMasterStatus {
            target_master_key_id: ByteArray::new(k2_id),
            new_status: extract_only,
            height: next_h2,
            readiness_signatures: BTreeMap::new(),
        })
        .unwrap_err()
        .contains("VETKD_COMMITTEE_QUORUM_INSUFFICIENT"));

    let t_digest = Chain::vetkd_master_status_transition_digest(
        &chain.chain_id,
        &k2_id,
        extract_only,
        next_h2,
    )
    .unwrap();
    chain
        .apply_system_op(SystemOp::TransitionVetKdMasterStatus {
            target_master_key_id: ByteArray::new(k2_id),
            new_status: extract_only,
            height: next_h2,
            readiness_signatures: sign_quorum(&t_digest, b"QTN-VETKD-MASTER-STATUS-SIG-V1"),
        })
        .unwrap();
    // K2 in ExtractOnly is still permitted for extraction!
    let id_scope = VetKdIdentityScope::AccountPrivate {
        owner: AccountId::from_bytes([7; 16]),
    };
    assert!(chain
        .resolve_vetkd_master_for_extraction(&k2_id, &id_scope)
        .is_ok());

    // Now K3 can activate as Identity gen 3!
    chain
        .apply_system_op(SystemOp::RegisterVetKdMaster {
            master_record: k3_rec,
            readiness_signatures: sign_quorum(&d3, b"QTN-VETKD-MASTER-READY-SIG-V1"),
        })
        .unwrap();
    blocks.push(
        chain
            .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![])
            .unwrap(),
    );
    assert_eq!(
        chain.vetkd_directory.as_ref().unwrap().active_identity_key,
        Some(ByteArray::new(k3_id))
    );
    assert_eq!(chain.vetkd_directory.as_ref().unwrap().entries.len(), 3);

    // This is the last head at which the next block can extract under the old master.
    let app_scope = VetKdIdentityScope::AppStateGuarded {
        ns_owner: rta_core::qvsp::NamespaceOwner::Account {
            owner_account: AccountId::from_bytes([7; 16]),
        },
        collection_slug: "docs".into(),
        expected_instance_id: 2,
        expected_policy_seq: 1,
    };
    let old = chain
        .resolve_vetkd_master_for_extraction(&k2_id, &app_scope)
        .unwrap();
    assert_eq!(old.master_key_id.as_slice(), k2_id);
    let mut original = build_standalone_proof_bundle(&chain, &vetkd_master_state_key(&k2_id));
    original["directoryProof"] =
        build_standalone_proof_bundle(&chain, &vetkd_directory_state_key());
    let original_pin = chain.fast_consensus.pk.digest();
    let trust = SimplexVerifierTrust {
        pinned_validator_set_digest: Some(&original_pin),
        ..Default::default()
    };
    let verify = |usage| verify_app_master_json_with_trust(
        &original, &chain.chain_id, chain.height, &trust, &k2_id, usage,
    );
    assert!(verify(AppMasterUse::Encrypt).is_err());
    assert!(verify(AppMasterUse::Extract).is_ok());
    assert_eq!(chain.height + 2, sunset_h);

    // 4. Cross-epoch batch handover (epoch 1 -> epoch 2) across ALL 3 live masters (K1, K2, K3).
    // Canonical 8-limb KoalaBear Poseidon2 digests (`< 2,130,706,433` per limb, `P1-6`).
    let make_epoch2_anchors = |tag: u8| -> BTreeMap<u32, ByteArray<32>> {
        [1u32, 2, 3, 4]
            .into_iter()
            .map(|nid| {
                let d = rta_zk::vetkd_air::pair::derive(&[tag; 32], &[nid as u8; 32]);
                (nid, ByteArray::new(d))
            })
            .collect()
    };
    let mut full_anchors = BTreeMap::new();
    full_anchors.insert(ByteArray::new(k1_id), make_epoch2_anchors(0xA0));
    full_anchors.insert(ByteArray::new(k2_id), make_epoch2_anchors(0xB0));
    full_anchors.insert(ByteArray::new(k3_id), make_epoch2_anchors(0xC0));

    let pairs: BTreeMap<_, _> = full_anchors
        .keys()
        .map(|&k| {
            (
                k,
                BTreeMap::from([
                    ((1, 2), [1; 32].into()),
                    ((1, 3), [2; 32].into()),
                    ((2, 3), [3; 32].into()),
                    ((1, 4), [4; 32].into()),
                    ((2, 4), [5; 32].into()),
                    ((3, 4), [6; 32].into()),
                ]),
            )
        })
        .collect();
    let capacities: BTreeMap<_, _> = full_anchors
        .keys()
        .map(|&k| (k, if *k == k1_id { 3 } else { 64 }))
        .collect();
    let dh = Chain::vetkd_batch_handover_digest(
        &chain.chain_id,
        2,
        &full_anchors,
        &pairs,
        &capacities,
        &chain.vetkd_handover_roster_root().unwrap(),
    )
    .unwrap();
    assert_eq!(
        chain
            .apply_system_op(SystemOp::CompleteVetKdBatchHandover {
                target_epoch: 2,
                master_anchors: full_anchors.clone(),
                master_pairs: pairs.clone(),
                master_capacities: capacities.clone(),
                outgoing_signatures: sign_quorum(&dh, b"QTN-VETKD-HANDOVER-OUTGOING-V1"),
                test_keys: BTreeMap::new(),
                readiness_signatures: sign_quorum(&dh, b"QTN-VETKD-BATCH-HANDOVER-SIG-V1"),
            })
            .unwrap_err(),
        "INVALID_HANDOVER_EPOCH"
    );
    let premature_retirement = MasterLifecycleStatus::Retired {
        retired_height: sunset_h,
    };
    let digest = Chain::vetkd_master_status_transition_digest(
        &chain.chain_id,
        &k2_id,
        premature_retirement,
        sunset_h,
    )
    .unwrap();
    assert!(chain
        .apply_system_op(SystemOp::TransitionVetKdMasterStatus {
            target_master_key_id: k2_id.into(),
            new_status: premature_retirement,
            height: sunset_h,
            readiness_signatures: sign_quorum(&digest, b"QTN-VETKD-MASTER-STATUS-SIG-V1")
        })
        .is_err());
    // Replay the epoch-one prefix before installing a fixture for the independently activated target committee.
    let end = chain.v8_state_root();
    let pk = chain.fast_consensus.pk.clone();
    chain.restore_ledger_snapshot(pre_snap).unwrap();
    for block in blocks.drain(..) {
        chain.replay_block(&block, &pk).unwrap();
    }
    assert_eq!(chain.v8_state_root(), end);
    chain
        .committee_epochs
        .get_mut(&ThresholdKeySlot::VetKd)
        .unwrap()
        .epoch = 2;
    let pre_snap = chain.export_ledger_snapshot();
    assert!(chain
        .apply_system_op(SystemOp::CompleteVetKdBatchHandover {
            target_epoch: 2,
            master_anchors: full_anchors.clone(),
            master_pairs: pairs.clone(),
            master_capacities: capacities.clone(),
            outgoing_signatures: sign_quorum(&dh, b"QTN-VETKD-HANDOVER-OUTGOING-V1"),
            test_keys: BTreeMap::new(),
            readiness_signatures: sign_quorum(&dh, b"QTN-VETKD-BATCH-HANDOVER-SIG-V1"),
        })
        .is_err());
    let (_, mut extra, _) = make_master(
        4,
        Purpose::Height {
            start: 5000,
            end: 8000,
        },
        chain.next_block_height().unwrap(),
        rho,
        &mut rng,
    );
    extra.activated_epoch = 2;
    extra.epoch_pool_capacity = [(2, 64)].into();
    let early_register = SystemOp::RegisterVetKdMaster {
        master_record: extra,
        readiness_signatures: BTreeMap::new(),
    };
    assert!(
        matches!(chain.capture_beacon_op_preflight(&early_register), Err(e) if e == "VETKD_PREVIOUS_HANDOVER_INCOMPLETE")
    );
    assert_eq!(
        chain.apply_system_op(early_register).unwrap_err(),
        "VETKD_PREVIOUS_HANDOVER_INCOMPLETE"
    );
    // Incomplete handover (missing K3) MUST fail!
    let mut partial_anchors = full_anchors.clone();
    partial_anchors.remove(&ByteArray::new(k3_id));
    let dp = Chain::vetkd_batch_handover_digest(
        &chain.chain_id,
        2,
        &partial_anchors,
        &pairs,
        &capacities,
        &chain.vetkd_handover_roster_root().unwrap(),
    )
    .unwrap();
    assert_eq!(
        chain
            .apply_system_op(SystemOp::CompleteVetKdBatchHandover {
                target_epoch: 2,
                master_anchors: partial_anchors,
                master_pairs: pairs.clone(),
                master_capacities: capacities.clone(),
                outgoing_signatures: sign_quorum(&dp, b"QTN-VETKD-HANDOVER-OUTGOING-V1"),
                test_keys: BTreeMap::new(),
                readiness_signatures: sign_quorum(&dp, b"QTN-VETKD-BATCH-HANDOVER-SIG-V1"),
            })
            .unwrap_err(),
        "INCOMPLETE_VETKD_BATCH_HANDOVER"
    );

    let dh = Chain::vetkd_batch_handover_digest(
        &chain.chain_id,
        2,
        &full_anchors,
        &pairs,
        &capacities,
        &chain.vetkd_handover_roster_root().unwrap(),
    )
    .unwrap();
    let test_keys = [
        (
            k1_id.into(),
            handover_key(&chain.chain_id, &dh, &k1_shares, &mut rng),
        ),
        (
            k2_id.into(),
            handover_key(&chain.chain_id, &dh, &k2_shares, &mut rng),
        ),
        (
            k3_id.into(),
            handover_key(&chain.chain_id, &dh, &k3_shares, &mut rng),
        ),
    ]
    .into();
    let ready = Chain::vetkd_handover_readiness_digest(&dh, &test_keys).unwrap();
    let handover = SystemOp::CompleteVetKdBatchHandover {
        target_epoch: 2,
        master_anchors: full_anchors.clone(),
        master_pairs: pairs.clone(),
        master_capacities: capacities.clone(),
        outgoing_signatures: sign_three(&dh, b"QTN-VETKD-HANDOVER-OUTGOING-V1"),
        test_keys,
        readiness_signatures: sign_quorum(&ready, b"QTN-VETKD-BATCH-HANDOVER-SIG-V2"),
    };
    assert!(!chain.is_beacon_pool_op_stale(&handover));
    let mut stale = handover.clone();
    if let SystemOp::CompleteVetKdBatchHandover { master_anchors, .. } = &mut stale {
        master_anchors.remove(&ByteArray::new(k3_id));
    }
    assert!(chain.is_beacon_pool_op_stale(&stale));
    // A still slashable outgoing signer can authorize the handover. Only the
    // bonded signers count for readiness on the incoming side.
    let outgoing = chain.vetkd_masters[&k1_id]
        .authority
        .as_ref()
        .unwrap()
        .members[&1]
        .0;
    let bond = chain.accounts[&outgoing].locked_bond_uqtn;
    {
        let mut a = chain.accounts.get_mut(&outgoing).unwrap();
        a.locked_bond_uqtn = 0;
        a.unbonding_uqtn += bond;
    }
    let old_deadlines = {
        let mut a = chain.accounts.get_mut(&outgoing).unwrap();
        let original = (a.unbond_unlock_height, a.unbond_unlock_unix_ms, a.unbonding_uqtn);
        a.unbond_unlock_height = u64::MAX;
        a.unbond_unlock_unix_ms = u64::MAX;
        a.unbonding_uqtn = rta_core::chain_kernel::MIN_L2_SIGNER_BOND_UQTN;
        original
    };
    let (_, outgoing_sk) = ml_dsa_65::KG::keygen_from_seed(&l2_seeds[&1]);
    let claim = sign_passkey_tx(
        outgoing,
        "l2-p4-1",
        1,
        SystemPrimitivePayload::ClaimUnbonded,
        Some(&outgoing_sk),
        None,
    );
    let before_gas = chain.accounts[&outgoing].minted_gas;
    chain.accounts.get_mut(&outgoing).unwrap().minted_gas = 100;
    let err = chain
        .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![claim])
        .unwrap_err();
    assert!(err.contains("VETKD_HANDOVER_BOND_LOCKED"), "{err}");
    {
        let mut a = chain.accounts.get_mut(&outgoing).unwrap();
        (a.unbond_unlock_height, a.unbond_unlock_unix_ms, a.unbonding_uqtn) = old_deadlines;
    }
    // Pending authority also pins the registration after the signer exits
    // the active roster and its ordinary key-change cooldown has elapsed.
    let member = chain
        .committee_epochs
        .get_mut(&ThresholdKeySlot::VetKd)
        .unwrap()
        .members
        .remove(&1)
        .unwrap();
    assert_eq!(outgoing, member);
    let replacement =
        &chain.l2_signers[&chain.committee_epochs[&ThresholdKeySlot::VetKd].members[&2]];
    let rotate = sign_passkey_tx(
        outgoing,
        "l2-p4-1",
        1,
        SystemPrimitivePayload::RegisterL2Signer {
            auth_pk: replacement.auth_pk,
            kem_ek: replacement.kem_ek.clone(),
            endpoint_hint: replacement.endpoint_hint.clone(),
        },
        Some(&outgoing_sk),
        None,
    );
    {
        let mut a = chain.accounts.get_mut(&outgoing).unwrap();
        a.locked_bond_uqtn = bond;
        a.unbonding_uqtn -= bond;
    }
    let err = chain
        .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![rotate])
        .unwrap_err();
    assert!(err.contains("L2_SIGNER_KEYS_LOCKED"), "{err}");
    chain
        .committee_epochs
        .get_mut(&ThresholdKeySlot::VetKd)
        .unwrap()
        .members
        .insert(1, member);
    // P2 #7 regression: an outgoing signer whose unbonding cooldown + 24h handover grace have
    // expired (`unbond_unlock == 0`, so `handover_reserve == 0` and stake is immediately
    // withdrawable) MUST NOT count as a slashable outgoing handover endorser; once within the
    // cooldown/grace window, `handover_reserve` protects their stake and endorsement succeeds.
    {
        let mut a = chain.accounts.get_mut(&outgoing).unwrap();
        a.minted_gas = before_gas;
        a.locked_bond_uqtn = 0;
        a.unbonding_uqtn += bond;
        a.unbond_unlock_height = 0;
        a.unbond_unlock_unix_ms = 0;
    }
    let pending_exit = handover.clone();
    assert!(
        chain
            .capture_beacon_op_preflight(&pending_exit)
            .unwrap()
            .verify(&pending_exit)
            .is_err(),
        "expired-grace unbonding signer must not endorse handover with zero handover_reserve"
    );
    {
        let mut a = chain.accounts.get_mut(&outgoing).unwrap();
        a.unbond_unlock_height = u64::MAX;
        a.unbond_unlock_unix_ms = u64::MAX;
    }
    chain
        .capture_beacon_op_preflight(&pending_exit)
        .unwrap()
        .verify(&pending_exit)
        .unwrap();
    {
        let mut a = chain.accounts.get_mut(&outgoing).unwrap();
        a.locked_bond_uqtn = bond;
        a.unbonding_uqtn -= bond;
        (a.unbond_unlock_height, a.unbond_unlock_unix_ms, _) = old_deadlines;
    }
    let mut invalid = handover.clone();
    if let SystemOp::CompleteVetKdBatchHandover {
        outgoing_signatures,
        ..
    } = &mut invalid
    {
        outgoing_signatures.clear();
    }
    assert!(chain
        .capture_beacon_op_preflight(&invalid)
        .unwrap()
        .verify(&invalid)
        .is_err());
    assert!(chain
        .apply_system_op(invalid)
        .unwrap_err()
        .contains("QUORUM_INSUFFICIENT"));
    let mut stale_readiness = handover.clone();
    if let SystemOp::CompleteVetKdBatchHandover {
        readiness_signatures,
        ..
    } = &mut stale_readiness
    {
        *readiness_signatures = sign_quorum(&dh, b"QTN-VETKD-BATCH-HANDOVER-SIG-V2");
    }
    assert!(chain
        .capture_beacon_op_preflight(&stale_readiness)
        .unwrap()
        .verify(&stale_readiness)
        .unwrap_err()
        .contains("INVALID_VETKD_QUORUM_SIG"));
    let mut wrong_test = handover.clone();
    if let SystemOp::CompleteVetKdBatchHandover { test_keys, .. } = &mut wrong_test {
        test_keys.values_mut().next().unwrap().identity.push('0');
    }
    assert_eq!(
        chain.apply_system_op(wrong_test).unwrap_err(),
        "INVALID_VETKD_HANDOVER_CHALLENGE"
    );
    assert_eq!(chain.vetkd_masters[&k1_id].budget.used, 0);
    chain
        .capture_beacon_op_preflight(&handover)
        .unwrap()
        .verify(&handover)
        .unwrap();
    chain.apply_system_op(handover).unwrap();
    assert_eq!(chain.vetkd_masters[&k1_id].budget.used, 1);
    blocks.push(
        chain
            .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![])
            .unwrap(),
    );
    for id in [k1_id, k2_id, k3_id] {
        assert_eq!(chain.vetkd_masters[&id].activated_epoch, 2);
        assert_eq!(
            chain.vetkd_masters[&id].anchor_commitments,
            full_anchors[&ByteArray::new(id)]
        );
    }

    assert_eq!(chain.vetkd_masters[&k1_id].pool_capacity(), 3);
    // 5. Retire K2 via bounded transition window (`signed_h < retire_h <= signed_h + 64`, `[P1-5]`),
    //    verify `Opt-4` retired `b_packed` pruning, and replenish K3's pool online (`[P1-3]`)!
    let retire_h = chain.next_block_height().unwrap();
    assert_eq!(retire_h, sunset_h);
    // Advance 2 extra blocks first so `signed_h = sunset_h` is strictly `< next_block_height()`
    // while still within `VETKD_MASTER_OP_HEIGHT_WINDOW_BLOCKS = 64`!
    for _ in 0..2 {
        blocks.push(
            chain
                .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![])
                .unwrap(),
        );
    }
    let stale_h = chain.next_block_height().unwrap().saturating_add(70);
    let retired_stale = MasterLifecycleStatus::Retired {
        retired_height: stale_h,
    };
    let stale_digest = Chain::vetkd_master_status_transition_digest(
        &chain.chain_id,
        &k2_id,
        retired_stale,
        stale_h,
    )
    .unwrap();
    assert_eq!(
        chain
            .apply_system_op(SystemOp::TransitionVetKdMasterStatus {
                target_master_key_id: ByteArray::new(k2_id),
                new_status: retired_stale,
                height: stale_h,
                readiness_signatures: sign_quorum(&stale_digest, b"QTN-VETKD-MASTER-STATUS-SIG-V1"),
            })
            .unwrap_err(),
        "INVALID_TRANSITION_HEIGHT"
    );

    // `[P2-12]`: `retired_height` earlier than `signed_height` (`retire_h - 1 >= sunset_h` when
    // advancing 1 block, or mismatching `signed_height`) MUST be rejected so tombstones always
    // distinguish exact `signed_height` from `retired_effective_height`!
    blocks.push(
        chain
            .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![])
            .unwrap(),
    );
    let signed_retire_h = chain.next_block_height().unwrap();
    let backdated_retired = MasterLifecycleStatus::Retired {
        retired_height: retire_h,
    };
    let backdated_d = Chain::vetkd_master_status_transition_digest(
        &chain.chain_id,
        &k2_id,
        backdated_retired,
        signed_retire_h,
    )
    .unwrap();
    assert_eq!(
        chain
            .apply_system_op(SystemOp::TransitionVetKdMasterStatus {
                target_master_key_id: ByteArray::new(k2_id),
                new_status: backdated_retired,
                height: signed_retire_h,
                readiness_signatures: sign_quorum(&backdated_d, b"QTN-VETKD-MASTER-STATUS-SIG-V1"),
            })
            .unwrap_err(),
        "VETKD_MASTER_BEFORE_SUNSET"
    );

    let retired_status = MasterLifecycleStatus::Retired {
        retired_height: signed_retire_h,
    };
    let r_digest = Chain::vetkd_master_status_transition_digest(
        &chain.chain_id,
        &k2_id,
        retired_status,
        signed_retire_h,
    )
    .unwrap();
    chain
        .apply_system_op(SystemOp::TransitionVetKdMasterStatus {
            target_master_key_id: ByteArray::new(k2_id),
            new_status: retired_status,
            height: signed_retire_h,
            readiness_signatures: sign_quorum(&r_digest, b"QTN-VETKD-MASTER-STATUS-SIG-V1"),
        })
        .unwrap();
    // `[P1-8]` & `[P2-12]`: Retired master preserves read-only `mpk.b_packed` for historical
    // timelock verification while clearing mutable epoch anchors/pairs and recording effective height!
    assert!(!chain.vetkd_masters[&k2_id].mpk.b_packed.is_empty());
    assert!(chain.vetkd_masters[&k2_id].anchor_commitments.is_empty());
    assert!(chain.vetkd_masters[&k2_id].pair_commitments.is_empty());
    assert_eq!(
        chain.vetkd_masters[&k2_id].retired_effective_height,
        Some(signed_retire_h)
    );

    // `[P1-6]`: Non-canonical Poseidon2 anchor bytes (`0xFF >= Q_KOALA`) MUST be rejected!
    let bad_poseidon_anchors: BTreeMap<u32, ByteArray<32>> = [1u32, 2, 3, 4]
        .into_iter()
        .map(|nid| (nid, ByteArray::new([0xFF; 32])))
        .collect();
    let bad_repl_d = Chain::vetkd_master_pool_replenish_digest(
        &chain.chain_id,
        &k3_id,
        2,
        160,
        &bad_poseidon_anchors,
    )
    .unwrap();
    assert_eq!(
        chain
            .apply_system_op(SystemOp::ReplenishVetKdMasterPool {
                target_master_key_id: ByteArray::new(k3_id),
                target_epoch: 2,
                new_pool_slots: 160,
                anchor_commitments: bad_poseidon_anchors,
                readiness_signatures: sign_quorum(
                    &bad_repl_d,
                    b"QTN-VETKD-MASTER-REPLENISH-SIG-V1",
                ),
            })
            .unwrap_err(),
        "INVALID_VETKD_MASTER_ANCHORS"
    );

    // `[P1-6]`: Online intra-epoch perturbation pool replenishment for K3 (`32 -> 160` slots)
    // with canonical Poseidon2 anchor commitments!
    let repl_anchors = make_epoch2_anchors(0xD8);
    let repl_digest = Chain::vetkd_master_pool_replenish_digest(
        &chain.chain_id,
        &k3_id,
        2,
        160,
        &repl_anchors,
    )
    .unwrap();
    chain
        .apply_system_op(SystemOp::ReplenishVetKdMasterPool {
            target_master_key_id: ByteArray::new(k3_id),
            target_epoch: 2,
            new_pool_slots: 160,
            anchor_commitments: repl_anchors.clone(),
            readiness_signatures: sign_quorum(
                &repl_digest,
                b"QTN-VETKD-MASTER-REPLENISH-SIG-V1",
            ),
        })
        .unwrap();
    assert_eq!(chain.vetkd_masters[&k3_id].pool_capacity(), 160);
    assert_eq!(chain.vetkd_masters[&k3_id].anchor_commitments, repl_anchors);

    // `[P1-4]`: Unconditional `validate_pair_roots` rejects empty `pair_commitments`!
    let (_, mut bad_pair_rec, _) = make_master(
        6,
        Purpose::Height {
            start: 7000,
            end: 8000,
        },
        chain.next_block_height().unwrap(),
        rho,
        &mut rng,
    );
    bad_pair_rec.activated_epoch = 2;
    bad_pair_rec.epoch_pool_capacity = [(2, 64)].into();
    bad_pair_rec.pair_commitments.clear();
    let bad_pair_d =
        Chain::vetkd_master_readiness_digest(&chain.chain_id, &bad_pair_rec).unwrap();
    assert_eq!(
        chain
            .apply_system_op(SystemOp::RegisterVetKdMaster {
                master_record: bad_pair_rec,
                readiness_signatures: sign_quorum(&bad_pair_d, b"QTN-VETKD-MASTER-READY-SIG-V1"),
            })
            .unwrap_err(),
        "INVALID_VETKD_MASTER_PAIR_ROOTS"
    );

    blocks.push(
        chain
            .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![])
            .unwrap(),
    );
    assert_eq!(chain.vetkd_directory.as_ref().unwrap().entries.len(), 2);
    assert_eq!(
        chain
            .resolve_vetkd_master_for_extraction(&k2_id, &id_scope)
            .unwrap_err(),
        "VETKD_MASTER_RETIRED"
    );

    // 6. Verify light-client V8 state proofs for directory (`/pki/vetkd/keys`) and master (`/pki/vetkd/keys/{K3}`)!
    let pin = chain.fast_consensus.pk.digest();
    let mut dir_outer = build_standalone_proof_bundle(&chain, &global_state_key());
    dir_outer["directoryProof"] =
        build_standalone_proof_bundle(&chain, &vetkd_directory_state_key());
    let (dir_h, verified_dir) =
        verify_vetkd_directory_json(&dir_outer, &chain.chain_id, chain.height, &pin).unwrap();
    assert_eq!(dir_h, chain.height);
    assert_eq!(verified_dir.entries.len(), 2);
    assert_eq!(verified_dir.active_identity_key, Some(ByteArray::new(k3_id)));
    assert!(verify_vetkd_directory_json(&dir_outer, &chain.chain_id, chain.height, &[0u8; 32]).is_err());

    let mut k3_bundle = build_standalone_proof_bundle(&chain, &vetkd_master_state_key(&k3_id));
    k3_bundle["masterKeyId"] = json!(hex::encode(k3_id));
    let (m_h, verified_rec, validated_mpk) =
        verify_vetkd_master_json(&k3_bundle, &chain.chain_id, chain.height, &pin, &k3_id).unwrap();
    assert_eq!(m_h, chain.height);
    assert_eq!(verified_rec.activated_epoch, 2);
    assert_eq!(validated_mpk.master_key_id(), k3_id);
    use rta_core::light_client::{
        verify_app_master_json_with_trust, AppMasterUse, SimplexVerifierTrust,
    };
    let app_trust = SimplexVerifierTrust {
        pinned_validator_set_digest: Some(&pin),
        ..Default::default()
    };
    let app_master = |proof: &serde_json::Value, key: &[u8; 32], usage| {
        verify_app_master_json_with_trust(
            proof,
            &chain.chain_id,
            chain.height,
            &app_trust,
            key,
            usage,
        )
    };
    assert!(app_master(&k3_bundle, &k3_id, AppMasterUse::Encrypt).is_err());
    k3_bundle["directoryProof"] = dir_outer["directoryProof"].clone();
    assert!(app_master(&k3_bundle, &k3_id, AppMasterUse::Encrypt).is_ok());
    assert!(app_master(&k3_bundle, &k2_id, AppMasterUse::Extract).is_err());
    let mut mixed = k3_bundle.clone();
    mixed["directoryProof"] = original["directoryProof"].clone();
    assert!(app_master(&mixed, &k3_id, AppMasterUse::Encrypt).is_err());
    assert!(
        verify_vetkd_master_json(&k3_bundle, &chain.chain_id, chain.height, &pin, &k1_id).is_err()
    );

    // `[P1-8]`: Retired master `k2_id` remains light-client verifiable and returns its full
    // read-only `ValidatedVetKdMpk` for historical timelock decryption!
    let mut k2_bundle = build_standalone_proof_bundle(&chain, &vetkd_master_state_key(&k2_id));
    k2_bundle["masterKeyId"] = json!(hex::encode(k2_id));
    k2_bundle["directoryProof"] = dir_outer["directoryProof"].clone();
    assert!(app_master(&k2_bundle, &k2_id, AppMasterUse::Extract).is_err());
    let (k2_h, k2_verified_rec, k2_validated_mpk) =
        verify_vetkd_master_json(&k2_bundle, &chain.chain_id, chain.height, &pin, &k2_id).unwrap();
    assert_eq!(k2_h, chain.height);
    assert_eq!(
        k2_verified_rec.status,
        MasterLifecycleStatus::Retired {
            retired_height: signed_retire_h
        }
    );
    assert_eq!(k2_validated_mpk.master_key_id(), k2_id);

    // 7. Replay EVERY block & cold restore from raw KV entries — assert bit-exact V8 roots!
    let expected_root = chain.v8_state_root();
    let expected_dir = chain.vetkd_directory.clone();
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
    for blk in &blocks {
        chain.replay_block(blk, &fast_pk).unwrap();
        assert_eq!(chain.v8_state_root(), blk.state_root);
    }
    assert_eq!(chain.v8_state_root(), expected_root);
    assert_eq!(chain.vetkd_directory, expected_dir);

    // Guardrail: Simplex proposal filter under `signed_genesis = true` MUST accept
    // Phase 4-5 quorum-signed `SystemOp`s (not silently drop them).
    let (k4_id, mut k4_rec, _) = make_master(
        5,
        Purpose::Height {
            start: 5000,
            end: 6000,
        },
        chain.next_block_height().unwrap(),
        rho,
        &mut rng,
    );
    k4_rec.activated_epoch = chain.committee_epochs[&ThresholdKeySlot::VetKd].epoch;
    k4_rec.epoch_pool_capacity = [(k4_rec.activated_epoch, 64)].into();
    let d4 = Chain::vetkd_master_readiness_digest(&chain.chain_id, &k4_rec).unwrap();
    let reg_k4_op = SystemOp::RegisterVetKdMaster {
        master_record: k4_rec,
        readiness_signatures: sign_quorum(&d4, b"QTN-VETKD-MASTER-READY-SIG-V1"),
    };
    let proposer = *chain
        .accounts
        .keys()
        .find(|id| !id.is_system_reserved())
        .unwrap();
    let prev_randao_commit = chain.accounts[&proposer].randao_commit;
    let randao_nonce = chain.accounts[&proposer].randao_nonce;
    let randao_reveal = [0x55; 32];
    let randao_c0 = compute_randao_commit(&chain.chain_id, proposer, randao_nonce, &randao_reveal);
    chain.accounts.get_mut(&proposer).unwrap().randao_commit = ByteArray::new(randao_c0);
    let prev_signed_gen = chain.threshold_accounting.signed_genesis;
    chain.threshold_accounting.signed_genesis = true;
    let filt = chain
        .prepare_simplex_block_filtered_with_randao(
            proposer,
            chain.next_block_height().unwrap(),
            chain.last_block_timestamp_ms + 2_000,
            1,
            [0x44; 32],
            Some((randao_reveal, [0x66; 32])),
            vec![reg_k4_op],
            vec![],
            vec![],
            vec![],
            false,
        )
        .unwrap();
    chain.threshold_accounting.signed_genesis = prev_signed_gen;
    chain.accounts.get_mut(&proposer).unwrap().randao_commit = prev_randao_commit;
    assert!(
        filt.rejected_pre_sys_ops.is_empty(),
        "Simplex filter must accept RegisterVetKdMaster under signed_genesis=true"
    );
    assert!(
        filt.prepared.state_delta().vetkd_masters.contains_key(&k4_id),
        "Simplex filter delta must include newly registered multi-master"
    );

    let (mut restored, _) = build_headless_test_chain(0x5A5E_0005);
    restored
        .restore_from_state_entries(&static_anchor, last_hdr, exported_entries)
        .unwrap();
    assert_eq!(restored.v8_state_root(), expected_root);
    assert_eq!(restored.vetkd_directory, expected_dir);
    assert_eq!(restored.vetkd_masters.len(), 3);
    assert_eq!(restored.vetkd_masters[&k3_id].activated_epoch, 2);
    assert_eq!(restored.vetkd_masters[&k3_id].pool_capacity(), 160);
    assert!(!restored.vetkd_masters[&k2_id].mpk.b_packed.is_empty());
    assert!(restored.vetkd_masters[&k2_id].retired_effective_height.is_some());
}

#[test]
fn zero_budget_handover_anchor_consent_tpk_registry_and_reservations() {
    use fips204::traits::Signer;
    use rta_core::committee::CommitteeEpochState;
    use rta_core::pq_vetkd::lifecycle::{MasterBudget, MasterLifecycleStatus, Purpose};
    use rta_core::pq_vetkd::{
        compute_transport_key_id, generate_transport_keypair, reshare_pq_vetkd_committee_with_ids,
        run_pq_vetkd_dkg_with_rho, TransportKeyRef,
    };
    use rta_core::state_delta::{
        registered_tpk_state_key, vetkd_plan_state_key, vetkd_reservation_state_key,
        VetKdMasterRecord,
    };
    use rta_core::threshold::MASTER_LIMIT;

    let (mut chain, mut rng) = build_headless_test_chain(0x5A5E_0099);
    let genesis_ms = 1_780_000_000_000u64;
    chain.genesis_unix_ms = genesis_ms;
    chain.last_block_timestamp_ms = genesis_ms;
    chain.beacon_window_blocks = 0;
    chain.beacon_window_slots = 0;

    let (l2_seeds, _) = setup_2_of_4_l2_committee(&mut chain, &mut rng);
    let rho = *chain.vetkd_mpk.rho_a;
    let prf_e1 = setup_pairwise_prf_network(4, &mut rng);

    let sign_subset =
        |nodes: &[u32], digest: &[u8; 32], domain: &[u8]| -> BTreeMap<u32, ByteBuf> {
            nodes
                .iter()
                .map(|&nid| {
                    let (_, sk) = ml_dsa_65::KG::keygen_from_seed(&l2_seeds[&nid]);
                    (
                        nid,
                        ByteBuf::from(sk.try_sign(digest, domain).unwrap().to_vec()),
                    )
                })
                .collect()
        };

    // 1. Register Identity gen 1: `< n` signatures (missing node 4) MUST fail with
    //    `INCOMPLETE_VETKD_ANCHOR_CONSENT`; `4-of-4` consent succeeds (`二.3`).
    let h1 = chain.next_block_height().unwrap();
    let (mpk1, shares1) =
        run_pq_vetkd_dkg_with_rho(1, 3, &[1, 2, 3, 4], 2, &prf_e1, rho, &mut rng).unwrap();
    let k1_id = mpk1.master_key_id().unwrap();
    let anchors1: BTreeMap<u32, ByteArray<32>> = shares1
        .iter()
        .map(|(&nid, sh)| {
            (
                nid,
                ByteArray::new(sh.public_anchor.anchor_commitment(1, nid).unwrap()),
            )
        })
        .collect();
    let pairs1: BTreeMap<_, _> = [(1, 2), (1, 3), (2, 3), (1, 4), (2, 4), (3, 4)]
        .into_iter()
        .map(|(i, j)| {
            (
                (i, j),
                rta_core::pq_vetkd::protocol::epoch_pair_commitment(
                    &chain.chain_id,
                    &k1_id,
                    1,
                    (i, j),
                    1,
                    prf_e1[&i].peer_seed(j).unwrap(),
                )
                .unwrap()
                .into(),
            )
        })
        .collect();
    let rec1 = VetKdMasterRecord {
        master_key_id: ByteArray::new(k1_id),
        generation: 1,
        purpose: Purpose::Identity,
        status: MasterLifecycleStatus::Active,
        mpk: mpk1,
        budget: MasterBudget::prepare(k1_id.into(), Purpose::Identity).unwrap(),
        activated_epoch: 1,
        activated_height: h1,
        anchor_commitments: anchors1.clone(),
        epoch_slots_used: BTreeMap::new(),
        epoch_pool_capacity: [(1, 64)].into(),
        pair_commitments: pairs1,
        prior_anchor_generations: BTreeMap::new(),
        retired_effective_height: None,
        authority: None,
        plan_id: ByteArray::new([1u8; 32]),
    };
    let d1 = Chain::vetkd_master_readiness_digest(&chain.chain_id, &rec1).unwrap();
    let err = chain
        .apply_system_op(SystemOp::RegisterVetKdMaster {
            master_record: rec1.clone(),
            readiness_signatures: sign_subset(&[1, 2, 3], &d1, b"QTN-VETKD-MASTER-READY-SIG-V1"),
        })
        .unwrap_err();
    assert!(err.contains("INCOMPLETE_VETKD_ANCHOR_CONSENT"), "{err}");

    chain
        .apply_system_op(SystemOp::RegisterVetKdMaster {
            master_record: rec1,
            readiness_signatures: sign_subset(&[1, 2, 3, 4], &d1, b"QTN-VETKD-MASTER-READY-SIG-V1"),
        })
        .unwrap();
    chain
        .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![])
        .unwrap();

    // 2. `ReplenishVetKdMasterPool` mutating node 4's anchor without node 4's signature MUST fail
    //    with `UNATTESTED_VETKD_ANCHOR_MUTATION`, while `3-of-4` (`m-of-n`) refill leaving node 4's
    //    anchor unchanged succeeds (`二.3`, `四.2`)!
    let mut forged_anchors = anchors1.clone();
    forged_anchors.insert(4, ByteArray::new([4u8; 32]));
    let forged_dig = Chain::vetkd_master_pool_replenish_digest(
        &chain.chain_id,
        &k1_id,
        1,
        96,
        &forged_anchors,
    )
    .unwrap();
    let err = chain
        .apply_system_op(SystemOp::ReplenishVetKdMasterPool {
            target_master_key_id: ByteArray::new(k1_id),
            target_epoch: 1,
            new_pool_slots: 96,
            anchor_commitments: forged_anchors,
            readiness_signatures: sign_subset(
                &[1, 2, 3],
                &forged_dig,
                b"QTN-VETKD-MASTER-REPLENISH-SIG-V1",
            ),
        })
        .unwrap_err();
    assert!(err.contains("UNATTESTED_VETKD_ANCHOR_MUTATION"), "{err}");

    let mut subset_anchors = anchors1.clone();
    for nid in [1u32, 2, 3] {
        subset_anchors.insert(nid, ByteArray::new([nid as u8; 32]));
    }
    let sub_dig = Chain::vetkd_master_pool_replenish_digest(
        &chain.chain_id,
        &k1_id,
        1,
        96,
        &subset_anchors,
    )
    .unwrap();
    chain
        .apply_system_op(SystemOp::ReplenishVetKdMasterPool {
            target_master_key_id: ByteArray::new(k1_id),
            target_epoch: 1,
            new_pool_slots: 96,
            anchor_commitments: subset_anchors,
            readiness_signatures: sign_subset(
                &[1, 2, 3],
                &sub_dig,
                b"QTN-VETKD-MASTER-REPLENISH-SIG-V1",
            ),
        })
        .unwrap();
    assert_eq!(chain.vetkd_masters[&k1_id].pool_capacity(), 96);

    // 3. `RegisterVetKdTransportKey` (`NS_TPK`), `ReserveVetKdUse`, and `DeriveVetKdByKey` via
    //    `TransportKeyRef::Registered { tpk_id }` (`三.3.1`, `三.3.2`)!
    let pre_order_snap = chain.export_ledger_snapshot();
    {
        let (alice, _, alice_sk) =
            register_pq_account(&mut chain, &mut rng, "alice-tpk", 5_000 * MICRO_QTN, MICRO_QTN);
        chain
            .apply_system_op(SystemOp::FaucetCredit {
                account: alice,
                opening: None,
                add_bond_uqtn: 0,
                add_liquid_uqtn: 0,
                add_gas: 5_000,
            })
            .unwrap();
        chain.pending_system_ops.clear();
        chain.threshold_accounting.vetkd_policy =
            Some(rta_core::threshold::VetKdPolicy::at_height(1).unwrap());
        chain.threshold_accounting.signed_genesis = true;
        {
            let st = chain
                .committee_epochs
                .get_mut(&ThresholdKeySlot::VetKd)
                .unwrap();
            for &(i, j) in [(1u32, 2u32), (1, 3), (2, 3), (1, 4), (2, 4), (3, 4)].iter() {
                st.pair_versions.insert((i, j), 1);
                st.pairwise_seed_commitments
                    .insert((i, j), ByteArray::new([1u8; 32]));
            }
        }
        chain.threshold_accounting.ceremonies.insert(
            ThresholdKeySlot::VetKd,
            rta_core::threshold::CeremonyState {
                active_epoch: 1,
                sequence: 1,
                passed_rotation: None,
            },
        );
        let randao_seed = [0x42; 32];
        let r0 = derive_randao_step(&randao_seed, &chain.chain_id, alice, 0).0;
        let c0 = compute_randao_commit(&chain.chain_id, alice, 0, &r0);
        chain.accounts.get_mut(&alice).unwrap().randao_commit = ByteArray::new(c0);

        let seal_simplex = |c: &mut Chain, txs: Vec<rta_core::chain_kernel::SignedPasskeyTx>| {
            let h = c.height + 1;
            let randao = derive_randao_step(
                &randao_seed,
                &c.chain_id,
                alice,
                c.accounts[&alice].randao_nonce,
            );
            c.execute_simplex_block_with_randao(
                alice,
                h,
                c.last_block_timestamp_ms + 2_000,
                h,
                [h as u8; 32],
                Some(randao),
                vec![],
                txs,
            )
            .unwrap();
        };

        let alice_nonce = chain.accounts[&alice].tx_nonce + 1;
        let (tpk, _) = generate_transport_keypair(&mut rng);
        let tpk_id = compute_transport_key_id(&tpk);
        let tx_reg_tpk = sign_passkey_tx(
            alice,
            "alice-tpk",
            alice_nonce,
            SystemPrimitivePayload::RegisterVetKdTransportKey {
                tpk: tpk.clone(),
                periods: 1,
            },
            Some(&alice_sk),
            None,
        );
        let tx_reserve = sign_passkey_tx(
            alice,
            "alice-tpk",
            alice_nonce + 1,
            SystemPrimitivePayload::ReserveVetKdUse {
                master_key_id: ByteArray::new(k1_id),
                from_recovery: false,
                periods: 1,
            },
            Some(&alice_sk),
            None,
        );
        let gas_before = chain.accounts[&alice].total_gas();
        seal_simplex(&mut chain, vec![tx_reg_tpk, tx_reserve]);
        assert_eq!(gas_before - chain.accounts[&alice].total_gas(), 50 + 10);
        assert!(chain
            .beacon_entries
            .contains_key(&registered_tpk_state_key(&tpk_id)));
        assert!(chain
            .beacon_entries
            .contains_key(&vetkd_reservation_state_key(&k1_id, &alice)));
        assert_eq!(chain.vetkd_masters[&k1_id].budget.targeted, 5);

        let tx_derive_reg = sign_passkey_tx(
            alice,
            "alice-tpk",
            alice_nonce + 2,
            SystemPrimitivePayload::DeriveVetKdByKey {
                app_read_deps: vec![],
                master_key_id: ByteArray::new(k1_id),
                scope: VetKdIdentityScope::AccountPrivate { owner: alice },
                sub_identity: "doc-1".into(),
                transport: TransportKeyRef::Registered {
                    tpk_id: ByteArray::new(tpk_id),
                },
            },
            Some(&alice_sk),
            None,
        );
        seal_simplex(&mut chain, vec![tx_derive_reg]);
        assert_eq!(chain.vetkd_masters[&k1_id].budget.targeted, 0);
        assert_eq!(chain.vetkd_masters[&k1_id].budget.pending, 5);
        match &chain.beacon_entries[&vetkd_reservation_state_key(&k1_id, &alice)] {
            BeaconNamespaceEntry::VetKdUseReservation { slots, .. } => {
                assert_eq!(slots.len(), 1);
                assert!(slots[0].in_use);
            }
            other => panic!("unexpected entry: {other:?}"),
        }
        // Snapshot round-trip while a targeted slot is `in_use` MUST validate 1-to-1 with `pending_syscalls`!
        let inflight_snap = chain.export_ledger_snapshot();
        chain.restore_ledger_snapshot(inflight_snap).unwrap();
    }
    chain.restore_ledger_snapshot(pre_order_snap).unwrap();
    {
        let m = chain.vetkd_masters.get_mut(&k1_id).unwrap();
        // Simulate >= 60% lifetime usage (`400_000 / 500_000` >= 60%) for `PlanVetKdMaster`,
        // then exhaust both `used = MASTER_LIMIT` and `maintenance = 0` in `ExtractOnly`!
        m.budget.used = 400_000;
        m.epoch_slots_used.insert(1, 400_000);
    }
    let plan_h = chain.next_block_height().unwrap();
    let plan_dig =
        Chain::vetkd_master_plan_digest(&chain.chain_id, Purpose::Identity, 2, plan_h).unwrap();
    // Below 60% (`400_000 < 60% * MASTER_LIMIT`), `PlanVetKdMaster` MUST reject prematurely!
    assert_eq!(
        chain
            .apply_system_op(SystemOp::PlanVetKdMaster {
                purpose: Purpose::Identity,
                target_generation: 2,
                height: plan_h,
                readiness_signatures: sign_subset(
                    &[1, 2, 3],
                    &plan_dig,
                    b"QTN-VETKD-MASTER-PLAN-SIG-V1",
                ),
            })
            .unwrap_err(),
        "PREMATURE_IDENTITY_MASTER_PLAN"
    );
    {
        let sixty_pct = (MASTER_LIMIT * 3) / 5 + 1_000;
        let m = chain.vetkd_masters.get_mut(&k1_id).unwrap();
        m.budget.used_new = sixty_pct;
        m.budget.used = sixty_pct;
        m.epoch_slots_used.insert(1, sixty_pct);
        m.epoch_pool_capacity.insert(1, MASTER_LIMIT);
    }
    chain
        .apply_system_op(SystemOp::PlanVetKdMaster {
            purpose: Purpose::Identity,
            target_generation: 2,
            height: plan_h,
            readiness_signatures: sign_subset(
                &[1, 2, 3],
                &plan_dig,
                b"QTN-VETKD-MASTER-PLAN-SIG-V1",
            ),
        })
        .unwrap();
    assert!(chain
        .beacon_entries
        .contains_key(&vetkd_plan_state_key(Purpose::Identity, 2)));
    assert_eq!(
        chain
            .vetkd_directory
            .as_ref()
            .unwrap()
            .planned_identity_generation,
        Some(2)
    );

    let prf_e2 = setup_pairwise_prf_network(4, &mut rng);
    let (_, shares2) =
        reshare_pq_vetkd_committee_with_ids(&shares1, 2, 3, &[1, 2, 3, 4], 2, &prf_e2, &mut rng)
            .unwrap();
    let anchors2: BTreeMap<u32, ByteArray<32>> = shares2
        .iter()
        .map(|(&nid, sh)| {
            (
                nid,
                ByteArray::new(sh.public_anchor.anchor_commitment(2, nid).unwrap()),
            )
        })
        .collect();
    let pairs2: BTreeMap<_, _> = [(1, 2), (1, 3), (2, 3), (1, 4), (2, 4), (3, 4)]
        .into_iter()
        .map(|(i, j)| {
            (
                (i, j),
                rta_core::pq_vetkd::protocol::epoch_pair_commitment(
                    &chain.chain_id,
                    &k1_id,
                    2,
                    (i, j),
                    1,
                    prf_e2[&i].peer_seed(j).unwrap(),
                )
                .unwrap()
                .into(),
            )
        })
        .collect();
    let full_anchors = BTreeMap::from([(ByteArray::new(k1_id), anchors2)]);
    let full_pairs = BTreeMap::from([(ByteArray::new(k1_id), pairs2)]);
    let full_caps = BTreeMap::from([(ByteArray::new(k1_id), 64u64)]);
    let empty_tests = BTreeMap::new();

    // First verify RFC §3.3 `0 U, 0 M` handover while `k1_id` is still `Active` with full
    // `maintenance == MAINTENANCE (4,096) > 0` and `used < MASTER_LIMIT`: omitting `k1_id` from
    // `test_keys` MUST succeed and consume `0 U` and `0 M`!
    let pre_handover_snap = chain.export_ledger_snapshot();
    {
        let maint_before = chain.vetkd_masters[&k1_id].budget.maintenance;
        let used_before = chain.vetkd_masters[&k1_id].budget.used;
        assert!(maint_before > 0 && used_before < MASTER_LIMIT);
        let e1_state = chain.committee_epochs[&ThresholdKeySlot::VetKd].clone();
        chain.committee_epochs.insert(
            ThresholdKeySlot::VetKd,
            CommitteeEpochState {
                epoch: 2,
                ..e1_state
            },
        );
        let dh_active = Chain::vetkd_batch_handover_digest(
            &chain.chain_id,
            2,
            &full_anchors,
            &full_pairs,
            &full_caps,
            &chain.vetkd_handover_roster_root().unwrap(),
        )
        .unwrap();
        let ready_active =
            Chain::vetkd_handover_readiness_digest(&dh_active, &empty_tests).unwrap();
        chain
            .apply_system_op(SystemOp::CompleteVetKdBatchHandover {
                target_epoch: 2,
                master_anchors: full_anchors.clone(),
                master_pairs: full_pairs.clone(),
                master_capacities: full_caps.clone(),
                outgoing_signatures: sign_subset(
                    &[1, 2, 3],
                    &dh_active,
                    b"QTN-VETKD-HANDOVER-OUTGOING-V1",
                ),
                test_keys: empty_tests.clone(),
                readiness_signatures: sign_subset(
                    &[1, 2, 3, 4],
                    &ready_active,
                    b"QTN-VETKD-BATCH-HANDOVER-SIG-V2",
                ),
            })
            .unwrap();
        assert_eq!(chain.vetkd_masters[&k1_id].activated_epoch, 2);
        assert_eq!(chain.vetkd_masters[&k1_id].budget.maintenance, maint_before);
        assert_eq!(chain.vetkd_masters[&k1_id].budget.used, used_before);
    }
    chain.restore_ledger_snapshot(pre_handover_snap).unwrap();

    // Also exhaust `k1_id` completely (`used = MASTER_LIMIT, maintenance = 0`) in `ExtractOnly`,
    // rotate committee to epoch 2, and execute `CompleteVetKdBatchHandover` with `test_keys = empty`!
    {
        let m = chain.vetkd_masters.get_mut(&k1_id).unwrap();
        m.status = MasterLifecycleStatus::ExtractOnly {
            sunset_height: chain.height + 500,
        };
        m.budget.maintenance = 0;
        m.budget.recovery = 0;
        m.budget.retry_pool = 0;
        m.budget.used_new = 0;
        m.budget.used = MASTER_LIMIT;
        // `sum(epoch_slots_used) + (MAINTENANCE - 0) == MASTER_LIMIT`.
        m.epoch_slots_used
            .insert(1, MASTER_LIMIT - rta_core::pq_vetkd::lifecycle::MAINTENANCE);
    }
    let e1_state = chain.committee_epochs[&ThresholdKeySlot::VetKd].clone();
    chain.committee_epochs.insert(
        ThresholdKeySlot::VetKd,
        CommitteeEpochState {
            epoch: 2,
            ..e1_state
        },
    );
    let dh = Chain::vetkd_batch_handover_digest(
        &chain.chain_id,
        2,
        &full_anchors,
        &full_pairs,
        &full_caps,
        &chain.vetkd_handover_roster_root().unwrap(),
    )
    .unwrap();
    let ready = Chain::vetkd_handover_readiness_digest(&dh, &empty_tests).unwrap();

    // Missing node 4's readiness signature MUST fail (`INCOMPLETE_VETKD_ANCHOR_CONSENT`).
    let err = chain
        .apply_system_op(SystemOp::CompleteVetKdBatchHandover {
            target_epoch: 2,
            master_anchors: full_anchors.clone(),
            master_pairs: full_pairs.clone(),
            master_capacities: full_caps.clone(),
            outgoing_signatures: sign_subset(&[1, 2, 3], &dh, b"QTN-VETKD-HANDOVER-OUTGOING-V1"),
            test_keys: empty_tests.clone(),
            readiness_signatures: sign_subset(
                &[1, 2, 3],
                &ready,
                b"QTN-VETKD-BATCH-HANDOVER-SIG-V2",
            ),
        })
        .unwrap_err();
    assert!(err.contains("INCOMPLETE_VETKD_ANCHOR_CONSENT"), "{err}");

    // Full `4-of-4` target consent + `0 U, 0 M` (`test_keys = empty`) succeeds even at `used == MASTER_LIMIT, maintenance == 0`!
    chain
        .apply_system_op(SystemOp::CompleteVetKdBatchHandover {
            target_epoch: 2,
            master_anchors: full_anchors,
            master_pairs: full_pairs,
            master_capacities: full_caps,
            outgoing_signatures: sign_subset(&[1, 2, 3], &dh, b"QTN-VETKD-HANDOVER-OUTGOING-V1"),
            test_keys: empty_tests,
            readiness_signatures: sign_subset(
                &[1, 2, 3, 4],
                &ready,
                b"QTN-VETKD-BATCH-HANDOVER-SIG-V2",
            ),
        })
        .unwrap();
    assert_eq!(chain.vetkd_masters[&k1_id].activated_epoch, 2);
    assert_eq!(chain.vetkd_masters[&k1_id].budget.used, MASTER_LIMIT);
    assert_eq!(chain.vetkd_masters[&k1_id].budget.maintenance, 0);
}

#[test]
fn vetkd_tpk_and_reservation_limits_expiry_renewal_retirement_and_replay() {
    use fips204::ml_dsa_65;
    use fips204::traits::{KeyGen, Signer};
    use rta_core::pq_vetkd::lifecycle::{
        MasterBudget, MasterLifecycleStatus, Purpose, GAS_PER_RESERVATION_PERIOD,
        GAS_PER_TPK_PERIOD, MAX_ACCOUNT_REGISTERED_TPKS, MAX_RESERVATION_SLOTS_PER_ACCOUNT,
        VETKD_LIMIT_PERIOD_MS,
    };
    use rta_core::pq_vetkd::{
        compute_transport_key_id, generate_transport_keypair, run_pq_vetkd_dkg_with_rho,
        TransportKeyRef,
    };
    use rta_core::state_delta::{
        registered_tpk_state_key, vetkd_reservation_state_key, VetKdMasterRecord,
    };

    let (mut chain, mut rng) = build_headless_test_chain(0x5A5E_7711);
    let genesis_ms = 1_780_000_000_000u64;
    chain.genesis_unix_ms = genesis_ms;
    chain.last_block_timestamp_ms = genesis_ms;
    chain.beacon_window_blocks = 0;
    chain.beacon_window_slots = 0;

    let (l2_seeds, _) = setup_2_of_4_l2_committee(&mut chain, &mut rng);
    let rho = *chain.vetkd_mpk.rho_a;
    let prf = setup_pairwise_prf_network(4, &mut rng);
    let sign_all = |digest: &[u8; 32], domain: &[u8]| -> BTreeMap<u32, ByteBuf> {
        [1u32, 2, 3, 4]
            .into_iter()
            .map(|nid| {
                let (_, sk) = ml_dsa_65::KG::keygen_from_seed(&l2_seeds[&nid]);
                (
                    nid,
                    ByteBuf::from(sk.try_sign(digest, domain).unwrap().to_vec()),
                )
            })
            .collect()
    };

    let h1 = chain.next_block_height().unwrap();
    let (mpk, shares) =
        run_pq_vetkd_dkg_with_rho(1, 3, &[1, 2, 3, 4], 2, &prf, rho, &mut rng).unwrap();
    let k_id = mpk.master_key_id().unwrap();
    let anchors: BTreeMap<u32, ByteArray<32>> = shares
        .iter()
        .map(|(&nid, sh)| {
            (
                nid,
                ByteArray::new(sh.public_anchor.anchor_commitment(1, nid).unwrap()),
            )
        })
        .collect();
    let pairs: BTreeMap<_, _> = [(1, 2), (1, 3), (2, 3), (1, 4), (2, 4), (3, 4)]
        .into_iter()
        .map(|(i, j)| {
            (
                (i, j),
                rta_core::pq_vetkd::protocol::epoch_pair_commitment(
                    &chain.chain_id,
                    &k_id,
                    1,
                    (i, j),
                    1,
                    prf[&i].peer_seed(j).unwrap(),
                )
                .unwrap()
                .into(),
            )
        })
        .collect();
    let rec = VetKdMasterRecord {
        master_key_id: ByteArray::new(k_id),
        generation: 1,
        purpose: Purpose::Identity,
        status: MasterLifecycleStatus::Active,
        mpk,
        budget: MasterBudget::prepare(k_id.into(), Purpose::Identity).unwrap(),
        activated_epoch: 1,
        activated_height: h1,
        anchor_commitments: anchors,
        epoch_slots_used: BTreeMap::new(),
        epoch_pool_capacity: [(1, 64)].into(),
        pair_commitments: pairs,
        prior_anchor_generations: BTreeMap::new(),
        retired_effective_height: None,
        authority: None,
        plan_id: ByteArray::new([7u8; 32]),
    };
    let d_reg = Chain::vetkd_master_readiness_digest(&chain.chain_id, &rec).unwrap();
    chain
        .apply_system_op(SystemOp::RegisterVetKdMaster {
            master_record: rec,
            readiness_signatures: sign_all(&d_reg, b"QTN-VETKD-MASTER-READY-SIG-V1"),
        })
        .unwrap();
    chain
        .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![])
        .unwrap();

    let (alice, _, alice_sk) =
        register_pq_account(&mut chain, &mut rng, "alice-lim", 20_000 * MICRO_QTN, MICRO_QTN);
    let (bob, _, bob_sk) =
        register_pq_account(&mut chain, &mut rng, "bob-lim", 20_000 * MICRO_QTN, MICRO_QTN);
    for acct in [alice, bob] {
        chain
            .apply_system_op(SystemOp::FaucetCredit {
                account: acct,
                opening: None,
                add_bond_uqtn: 0,
                add_liquid_uqtn: 0,
                add_gas: 50_000,
            })
            .unwrap();
    }
    chain.pending_system_ops.clear();
    chain.threshold_accounting.vetkd_policy =
        Some(rta_core::threshold::VetKdPolicy::at_height(1).unwrap());
    chain.threshold_accounting.signed_genesis = true;
    {
        let st = chain
            .committee_epochs
            .get_mut(&ThresholdKeySlot::VetKd)
            .unwrap();
        for &(i, j) in [(1u32, 2u32), (1, 3), (2, 3), (1, 4), (2, 4), (3, 4)].iter() {
            st.pair_versions.insert((i, j), 1);
            st.pairwise_seed_commitments
                .insert((i, j), ByteArray::new([1u8; 32]));
        }
    }
    chain.threshold_accounting.ceremonies.insert(
        ThresholdKeySlot::VetKd,
        rta_core::threshold::CeremonyState {
            active_epoch: 1,
            sequence: 1,
            passed_rotation: None,
        },
    );
    let randao_seed = [0x77; 32];
    let r0 = derive_randao_step(&randao_seed, &chain.chain_id, alice, 0).0;
    let c0 = compute_randao_commit(&chain.chain_id, alice, 0, &r0);
    chain.accounts.get_mut(&alice).unwrap().randao_commit = ByteArray::new(c0);

    let seal_at = |c: &mut Chain,
                   ts_ms: u64,
                   sys_ops: Vec<SystemOp>,
                   txs: Vec<rta_core::chain_kernel::SignedPasskeyTx>| {
        let h = c.height + 1;
        let randao = derive_randao_step(
            &randao_seed,
            &c.chain_id,
            alice,
            c.accounts[&alice].randao_nonce,
        );
        let prepared = c.prepare_simplex_block_with_randao(
            alice,
            h,
            ts_ms,
            h,
            [h as u8; 32],
            Some(randao),
            sys_ops,
            txs,
        )?;
        c.finalize_prepared_simplex_block(prepared, None)
    };

    // 1. Invalid `periods` (`0`, `13`, `37`) rejected cleanly without debiting Gas.
    let (tpk0, _) = generate_transport_keypair(&mut rng);
    let tpk0_id = compute_transport_key_id(&tpk0);
    for bad_p in [0u8, 13u8] {
        let n = chain.accounts[&alice].tx_nonce + 1;
        let tx = sign_passkey_tx(
            alice,
            "alice-lim",
            n,
            SystemPrimitivePayload::RegisterVetKdTransportKey {
                tpk: tpk0.clone(),
                periods: bad_p,
            },
            Some(&alice_sk),
            None,
        );
        let ts = chain.last_block_timestamp_ms + 2_000;
        let err = seal_at(&mut chain, ts, vec![], vec![tx]).unwrap_err();
        assert!(err.contains("INVALID_VETKD_TPK_PERIODS"), "{err}");
    }
    for bad_p in [0u8, 37u8] {
        let n = chain.accounts[&alice].tx_nonce + 1;
        let tx = sign_passkey_tx(
            alice,
            "alice-lim",
            n,
            SystemPrimitivePayload::ReserveVetKdUse {
                master_key_id: ByteArray::new(k_id),
                from_recovery: false,
                periods: bad_p,
            },
            Some(&alice_sk),
            None,
        );
        let ts = chain.last_block_timestamp_ms + 2_000;
        let err = seal_at(&mut chain, ts, vec![], vec![tx]).unwrap_err();
        assert!(err.contains("INVALID_VETKD_RESERVATION_PERIODS"), "{err}");
    }

    // 2. Per-account TPK cap (`16` succeeds, `17`th fails) + renewal horizon clamping + third-party
    //    renewal quota ownership transfer + per-block automatic expiry reclamation + replay!
    let mut alice_tpks = Vec::new();
    let base_ts = chain.last_block_timestamp_ms + 10_000;
    {
        let mut batch = Vec::new();
        let base_nonce = chain.accounts[&alice].tx_nonce;
        for i in 0..MAX_ACCOUNT_REGISTERED_TPKS {
            let (t, _) = if i == 0 {
                (tpk0.clone(), ())
            } else {
                let (t, _) = generate_transport_keypair(&mut rng);
                (t, ())
            };
            let periods = if i == 0 { 12u8 } else { 1u8 };
            alice_tpks.push((compute_transport_key_id(&t), t.clone()));
            batch.push(sign_passkey_tx(
                alice,
                "alice-lim",
                base_nonce + 1 + i as u64,
                SystemPrimitivePayload::RegisterVetKdTransportKey { tpk: t, periods },
                Some(&alice_sk),
                None,
            ));
        }
        let gas_pre = chain.accounts[&alice].total_gas();
        seal_at(&mut chain, base_ts, vec![], batch).unwrap();
        let expected_gas =
            12 * GAS_PER_TPK_PERIOD + (MAX_ACCOUNT_REGISTERED_TPKS as u64 - 1) * GAS_PER_TPK_PERIOD;
        assert_eq!(gas_pre - chain.accounts[&alice].total_gas(), expected_gas);
    }
    // 17th distinct TPK for Alice MUST fail with `ACCOUNT_VETKD_TPK_LIMIT_REACHED`!
    {
        let (t17, _) = generate_transport_keypair(&mut rng);
        let tx17 = sign_passkey_tx(
            alice,
            "alice-lim",
            chain.accounts[&alice].tx_nonce + 1,
            SystemPrimitivePayload::RegisterVetKdTransportKey {
                tpk: t17.clone(),
                periods: 1,
            },
            Some(&alice_sk),
            None,
        );
        let err = seal_at(&mut chain, base_ts + 2_000, vec![], vec![tx17]).unwrap_err();
        assert!(err.contains("ACCOUNT_VETKD_TPK_LIMIT_REACHED"), "{err}");

        // Advance `0.4` period (`11.6` periods remaining on `tpk0`):
        // - Renewing `tpk0` with `periods = 2` fails `VETKD_TPK_RENEWAL_EXCEEDS_MAX_HORIZON`;
        // - Bob renewing `tpk0` with `periods = 1` succeeds, tops up `tpk0` to `now + 12` periods,
        //   AND transfers quota ownership of `tpk0` to Bob, freeing 1 of Alice's 16 slots so Alice
        //   can immediately register `t17`!
        let ts_mid = base_ts + (VETKD_LIMIT_PERIOD_MS * 2) / 5;
        let tx_over = sign_passkey_tx(
            alice,
            "alice-lim",
            chain.accounts[&alice].tx_nonce + 1,
            SystemPrimitivePayload::RegisterVetKdTransportKey {
                tpk: tpk0.clone(),
                periods: 2,
            },
            Some(&alice_sk),
            None,
        );
        let err = seal_at(&mut chain, ts_mid, vec![], vec![tx_over]).unwrap_err();
        assert!(
            err.contains("VETKD_TPK_RENEWAL_EXCEEDS_MAX_HORIZON"),
            "{err}"
        );

        let tx_bob_renew = sign_passkey_tx(
            bob,
            "bob-lim",
            chain.accounts[&bob].tx_nonce + 1,
            SystemPrimitivePayload::RegisterVetKdTransportKey {
                tpk: tpk0.clone(),
                periods: 1,
            },
            Some(&bob_sk),
            None,
        );
        let tx_alice_17 = sign_passkey_tx(
            alice,
            "alice-lim",
            chain.accounts[&alice].tx_nonce + 1,
            SystemPrimitivePayload::RegisterVetKdTransportKey {
                tpk: t17,
                periods: 1,
            },
            Some(&alice_sk),
            None,
        );
        seal_at(&mut chain, ts_mid, vec![], vec![tx_bob_renew, tx_alice_17]).unwrap();
        match &chain.beacon_entries[&registered_tpk_state_key(&tpk0_id)] {
            BeaconNamespaceEntry::RegisteredTransportKey {
                owner,
                expires_at_unix_ms,
                ..
            } => {
                assert_eq!(*owner, bob);
                assert_eq!(*expires_at_unix_ms, ts_mid + 12 * VETKD_LIMIT_PERIOD_MS);
            }
            other => panic!("unexpected entry: {other:?}"),
        }
    }

    // Snapshot BEFORE the 1-period TPKs expire, seal the block at `base_ts + 1 period`, verify
    // immediate reclamation + `UNKNOWN_TRANSPORT_KEY` on expired handle + deterministic replay!
    let pre_tpk_expiry_snap = chain.export_ledger_snapshot();
    let expired_tpk_id = alice_tpks[1].0;
    assert!(chain
        .beacon_entries
        .contains_key(&registered_tpk_state_key(&expired_tpk_id)));
    let expiry_ts = base_ts + VETKD_LIMIT_PERIOD_MS;
    let (cleanup_blk, cleanup_delta) = seal_at(&mut chain, expiry_ts, vec![], vec![]).unwrap();
    assert!(!chain
        .beacon_entries
        .contains_key(&registered_tpk_state_key(&expired_tpk_id)));
    assert!(chain
        .beacon_entries
        .contains_key(&registered_tpk_state_key(&tpk0_id)));
    let expected_root_after_cleanup = chain.v8_state_root();

    // Replay the cleanup block via `StateDelta` reversible apply + rollback + full Simplex re-execution!
    {
        let mut replayer = build_headless_test_chain(0x5A5E_7711).0;
        replayer
            .restore_ledger_snapshot(pre_tpk_expiry_snap)
            .unwrap();
        let undo = replayer
            .apply_state_delta_reversible(&cleanup_delta, cleanup_blk.header_hash(), None)
            .unwrap();
        assert_eq!(replayer.v8_state_root(), expected_root_after_cleanup);
        undo.rollback(&mut replayer).unwrap();
        assert!(replayer
            .beacon_entries
            .contains_key(&registered_tpk_state_key(&expired_tpk_id)));
        let (replayed_blk, _) = seal_at(&mut replayer, expiry_ts, vec![], vec![]).unwrap();
        assert_eq!(replayed_blk.block_state_root, cleanup_blk.block_state_root);
        assert_eq!(replayed_blk.header_hash(), cleanup_blk.header_hash());
    }
    // Referencing the expired handle MUST fail with `UNKNOWN_TRANSPORT_KEY`!
    {
        let tx_use_expired = sign_passkey_tx(
            alice,
            "alice-lim",
            chain.accounts[&alice].tx_nonce + 1,
            SystemPrimitivePayload::DeriveVetKdByKey {
                app_read_deps: vec![],
                master_key_id: ByteArray::new(k_id),
                scope: VetKdIdentityScope::AccountPrivate { owner: alice },
                sub_identity: "expired-tpk".into(),
                transport: TransportKeyRef::Registered {
                    tpk_id: ByteArray::new(expired_tpk_id),
                },
            },
            Some(&alice_sk),
            None,
        );
        let err = seal_at(&mut chain, expiry_ts + 2_000, vec![], vec![tx_use_expired]).unwrap_err();
        assert!(err.contains("UNKNOWN_TRANSPORT_KEY"), "{err}");
    }

    // 3. Multi-slot reservations (`0..8`, 36-period 3-year horizon), earliest-expiring idle slot
    //    selection, AND both 0-attempt order settlements (before vs after slot expiry)!
    let res_start_ts = chain.last_block_timestamp_ms + 2_000;
    {
        // Slot 0: 36 periods (3 years); Slot 1: 1 period; Slots 2..8: 2 periods -> 8 slots total.
        let mut batch = Vec::new();
        let base_n = chain.accounts[&alice].tx_nonce;
        let periods_list = [36u8, 1, 2, 2, 2, 2, 2, 2];
        assert_eq!(periods_list.len(), MAX_RESERVATION_SLOTS_PER_ACCOUNT);
        for (idx, &p) in periods_list.iter().enumerate() {
            batch.push(sign_passkey_tx(
                alice,
                "alice-lim",
                base_n + 1 + idx as u64,
                SystemPrimitivePayload::ReserveVetKdUse {
                    master_key_id: ByteArray::new(k_id),
                    from_recovery: false,
                    periods: p,
                },
                Some(&alice_sk),
                None,
            ));
        }
        let gas_pre = chain.accounts[&alice].total_gas();
        seal_at(&mut chain, res_start_ts, vec![], batch).unwrap();
        let total_p: u64 = periods_list.iter().map(|&p| u64::from(p)).sum();
        assert_eq!(
            gas_pre - chain.accounts[&alice].total_gas(),
            total_p * GAS_PER_RESERVATION_PERIOD
        );
        assert_eq!(chain.vetkd_masters[&k_id].budget.targeted, 40);

        // 9th slot for `(k_id, alice)` MUST fail with `ACCOUNT_VETKD_RESERVATION_SLOTS_FULL`!
        let tx9 = sign_passkey_tx(
            alice,
            "alice-lim",
            chain.accounts[&alice].tx_nonce + 1,
            SystemPrimitivePayload::ReserveVetKdUse {
                master_key_id: ByteArray::new(k_id),
                from_recovery: false,
                periods: 1,
            },
            Some(&alice_sk),
            None,
        );
        let err = seal_at(&mut chain, res_start_ts + 2_000, vec![], vec![tx9]).unwrap_err();
        assert!(err.contains("ACCOUNT_VETKD_RESERVATION_SLOTS_FULL"), "{err}");
    }

    // Submit private `DeriveVetKdByKey` using `tpk0_id` (12-period live handle): MUST select
    // `slot_id == 1` (1-period earliest expiry) rather than `slot_id == 0` (36-period)!
    {
        let tx_d1 = sign_passkey_tx(
            alice,
            "alice-lim",
            chain.accounts[&alice].tx_nonce + 1,
            SystemPrimitivePayload::DeriveVetKdByKey {
                app_read_deps: vec![],
                master_key_id: ByteArray::new(k_id),
                scope: VetKdIdentityScope::AccountPrivate { owner: alice },
                sub_identity: "order-unexpired-close".into(),
                transport: TransportKeyRef::Registered {
                    tpk_id: ByteArray::new(tpk0_id),
                },
            },
            Some(&alice_sk),
            None,
        );
        seal_at(&mut chain, res_start_ts + 4_000, vec![], vec![tx_d1]).unwrap();
        assert_eq!(chain.vetkd_masters[&k_id].budget.targeted, 35);
        assert_eq!(chain.vetkd_masters[&k_id].budget.pending, 5);
        let exp_h = chain.pending_syscalls[0]
            .execution()
            .unwrap()
            .context
            .expires_at_height;
        assert_eq!(
            chain.pending_syscalls[0].execution().unwrap().registered_hold,
            Some(rta_core::threshold::RegisteredHold::Targeted {
                slot: 1,
                from_recovery: false,
            })
        );
        // Case A: Advance height past `exp_h` BEFORE `slot 1`'s 30-day timestamp expires ->
        // 0-attempt order settlement MUST restore `slot 1` to `in_use = false` and `targeted == 40`!
        while chain.height <= exp_h {
            let next_ts = chain.last_block_timestamp_ms + 2_000;
            seal_at(&mut chain, next_ts, vec![], vec![]).unwrap();
        }
        assert!(chain.pending_syscalls.is_empty());
        assert_eq!(chain.vetkd_masters[&k_id].budget.targeted, 40);
        assert_eq!(chain.vetkd_masters[&k_id].budget.pending, 0);

        // Case B: Re-claim `slot 1` right before its 30-day deadline, then let the order expire
        // AFTER `res_start_ts + VETKD_LIMIT_PERIOD_MS` -> 0-attempt order settlement MUST delete
        // `slot 1` and return all 5 attempts to `Free` (`targeted == 35`, 7 slots left)!
        let free_before_claim = chain.vetkd_masters[&k_id].budget.free().unwrap();
        let tx_d2 = sign_passkey_tx(
            alice,
            "alice-lim",
            chain.accounts[&alice].tx_nonce + 1,
            SystemPrimitivePayload::DeriveVetKdByKey {
                app_read_deps: vec![],
                master_key_id: ByteArray::new(k_id),
                scope: VetKdIdentityScope::AccountPrivate { owner: alice },
                sub_identity: "order-expired-close".into(),
                transport: TransportKeyRef::Registered {
                    tpk_id: ByteArray::new(tpk0_id),
                },
            },
            Some(&alice_sk),
            None,
        );
        seal_at(
            &mut chain,
            res_start_ts + VETKD_LIMIT_PERIOD_MS - 10_000,
            vec![],
            vec![tx_d2],
        )
        .unwrap();
        let exp_h2 = chain.pending_syscalls[0]
            .execution()
            .unwrap()
            .context
            .expires_at_height;
        while chain.height <= exp_h2 {
            let next_ts = (chain.last_block_timestamp_ms + 5_000)
                .max(res_start_ts + VETKD_LIMIT_PERIOD_MS + 1_000);
            seal_at(&mut chain, next_ts, vec![], vec![]).unwrap();
        }
        assert!(chain.pending_syscalls.is_empty());
        assert_eq!(chain.vetkd_masters[&k_id].budget.targeted, 35);
        assert_eq!(
            chain.vetkd_masters[&k_id].budget.free().unwrap(),
            free_before_claim + 5
        );
    }

    // 4. Transition `k_id` to `ExtractOnly`:
    //    - Lingering `targeted_free == 35` does NOT block `from_recovery = true` reservations,
    //      even when `recovery` is shrunk to `10` (`< targeted_free == 35`)!
    //    - Half-pool cap on `Recovery` (`recovery == 10` -> 1st `from_recovery` reservation succeeds
    //      leaving `recovery == 5 == targeted_recovery`; 2nd fails `VETKD_RESERVATION_POOL_CAP_EXCEEDED`)!
    //    - When Alice's 2-period `Active`-phase slots (`6 × 5 = 30` attempts) expire during
    //      `ExtractOnly`, they merge into `Recovery` (`+30`, zero dead capacity in `Free`!)!
    //    - Transitioning `k_id` to `Retired` after `sunset_height` immediately purges all remaining
    //      reservations (`slot 0` 36-period & Bob's recovery slot) and sets `targeted = 0`!
    let sunset_h = chain.height + 20;
    {
        let h_eo = chain.height + 1;
        let d_eo = Chain::vetkd_master_status_transition_digest(
            &chain.chain_id,
            &k_id,
            MasterLifecycleStatus::ExtractOnly {
                sunset_height: sunset_h,
            },
            h_eo,
        )
        .unwrap();
        let op_eo = SystemOp::TransitionVetKdMasterStatus {
            target_master_key_id: ByteArray::new(k_id),
            new_status: MasterLifecycleStatus::ExtractOnly {
                sunset_height: sunset_h,
            },
            height: h_eo,
            readiness_signatures: sign_all(&d_eo, b"QTN-VETKD-MASTER-STATUS-SIG-V1"),
        };
        let ts = chain.last_block_timestamp_ms + 2_000;
        seal_at(&mut chain, ts, vec![op_eo], vec![]).unwrap();
    }
    {
        // Shrink `recovery` to `10` while keeping budget accounting exact (`used` + `epoch_slots_used`).
        let m = chain.vetkd_masters.get_mut(&k_id).unwrap();
        let drain_r = m.budget.recovery - 10;
        m.budget.recovery = 10;
        m.budget.used += drain_r;
        m.epoch_slots_used.insert(1, drain_r);
        m.epoch_pool_capacity.insert(1, drain_r + 64);
        assert_eq!(m.budget.targeted_free(), 35);
        assert_eq!(m.budget.recovery, 10);
    }
    // Bob reserves 1 recovery slot (`5` out of `10` < `targeted_free == 35`!) -> succeeds;
    // Bob's 2nd recovery slot fails `VETKD_RESERVATION_POOL_CAP_EXCEEDED`!
    {
        let tx_r1 = sign_passkey_tx(
            bob,
            "bob-lim",
            chain.accounts[&bob].tx_nonce + 1,
            SystemPrimitivePayload::ReserveVetKdUse {
                master_key_id: ByteArray::new(k_id),
                from_recovery: true,
                periods: 6,
            },
            Some(&bob_sk),
            None,
        );
        let ts = chain.last_block_timestamp_ms + 2_000;
        seal_at(&mut chain, ts, vec![], vec![tx_r1]).unwrap();
        assert_eq!(chain.vetkd_masters[&k_id].budget.recovery, 5);
        assert_eq!(chain.vetkd_masters[&k_id].budget.targeted_recovery, 5);
        assert_eq!(chain.vetkd_masters[&k_id].budget.targeted, 40);

        let tx_r2 = sign_passkey_tx(
            bob,
            "bob-lim",
            chain.accounts[&bob].tx_nonce + 1,
            SystemPrimitivePayload::ReserveVetKdUse {
                master_key_id: ByteArray::new(k_id),
                from_recovery: true,
                periods: 1,
            },
            Some(&bob_sk),
            None,
        );
        let err = seal_at(&mut chain, ts + 2_000, vec![], vec![tx_r2]).unwrap_err();
        assert!(
            err.contains("VETKD_RESERVATION_POOL_CAP_EXCEEDED"),
            "{err}"
        );
    }

    // Advance timestamp past `res_start_ts + 2 * VETKD_LIMIT_PERIOD_MS`: Alice's 6 two-period
    // `Active`-phase slots (`30` attempts) expire while `k_id` is `ExtractOnly` -> all `30` attempts
    // MUST return to `Recovery` (`5 + 30 == 35`), NOT dead `Free`!
    let free_eo_before = chain.vetkd_masters[&k_id].budget.free().unwrap();
    seal_at(
        &mut chain,
        res_start_ts + 2 * VETKD_LIMIT_PERIOD_MS + 2_000,
        vec![],
        vec![],
    )
    .unwrap();
    assert_eq!(
        chain.vetkd_masters[&k_id].budget.free().unwrap(),
        free_eo_before
    );
    assert_eq!(chain.vetkd_masters[&k_id].budget.recovery, 35);
    // Remaining targeted: Alice's 36-period `slot 0` (`5` free-targeted) + Bob's 6-period recovery slot (`5` recovery-targeted) == `10`.
    assert_eq!(chain.vetkd_masters[&k_id].budget.targeted, 10);
    assert_eq!(chain.vetkd_masters[&k_id].budget.targeted_recovery, 5);

    // Advance height to `sunset_h` and retire `k_id`: remaining reservations for BOTH Alice and Bob
    // MUST be purged in the retirement block and `targeted` / `targeted_recovery` zeroed!
    while chain.height + 1 < sunset_h {
        let ts = chain.last_block_timestamp_ms + 2_000;
        seal_at(&mut chain, ts, vec![], vec![]).unwrap();
    }
    let h_ret = chain.height + 1;
    let d_ret = Chain::vetkd_master_status_transition_digest(
        &chain.chain_id,
        &k_id,
        MasterLifecycleStatus::Retired {
            retired_height: h_ret,
        },
        h_ret,
    )
    .unwrap();
    let op_ret = SystemOp::TransitionVetKdMasterStatus {
        target_master_key_id: ByteArray::new(k_id),
        new_status: MasterLifecycleStatus::Retired {
            retired_height: h_ret,
        },
        height: h_ret,
        readiness_signatures: sign_all(&d_ret, b"QTN-VETKD-MASTER-STATUS-SIG-V1"),
    };
    let ts_ret = chain.last_block_timestamp_ms + 2_000;
    seal_at(&mut chain, ts_ret, vec![op_ret], vec![]).unwrap();
    assert!(!chain
        .beacon_entries
        .contains_key(&vetkd_reservation_state_key(&k_id, &alice)));
    assert!(!chain
        .beacon_entries
        .contains_key(&vetkd_reservation_state_key(&k_id, &bob)));
    assert_eq!(chain.vetkd_masters[&k_id].budget.targeted, 0);
    assert_eq!(chain.vetkd_masters[&k_id].budget.targeted_recovery, 0);

    // Final snapshot round-trip verifies all budget, queue, and derived index invariants!
    let final_snap = chain.export_ledger_snapshot();
    chain.restore_ledger_snapshot(final_snap).unwrap();
}
