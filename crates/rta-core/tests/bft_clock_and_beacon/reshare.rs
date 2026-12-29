use super::*;

#[test]
fn reshare_ceremony_preserves_inflight_multi_master_orders_across_batch_handover() {
    use fips204::traits::Signer;
    use rta_core::{
        committee::{CommitteeEpochPhase, ReshareSession},
        p2p_node::sign_threshold_vote,
        pq_tkd::{
            lifecycle::{MasterBudget, MasterLifecycleStatus, Purpose},
            protocol::{epoch_pair_commitment, Session},
            run_pq_tkd_dkg_with_rho, run_quorum_distributed_sample_g, TransportKeyRef,
        },
        state_delta::{timelock_utc_key_scoped_state_key, TkdMasterRecord},
        threshold::{
            Action, CeremonyState, Command, Id, RotationPass, Roster, TestTarget,
            TkdAggregatedReceipt,
        },
    };
    use rta_zk::threshold::hash;

    let (mut c, mut rng, genesis_shares) = headless_chain_with_shares(0x40c2);
    let purpose = Purpose::UtcLong {
        first_year: 2027,
        span_years: 2,
        tiered: true,
    };
    let tau_a = purpose.range().unwrap().unwrap().start;
    let tau_b = tau_a + 3600;
    c.genesis_unix_ms = tau_b * 1000;
    c.last_block_timestamp_ms = c.genesis_unix_ms;
    c.beacon_window_blocks = 0;
    c.beacon_window_slots = 0;
    let (seeds, keys) = setup_2_of_4_l2_committee(&mut c, &mut rng);
    let genesis_key = c.tkd_mpk.master_key_id().unwrap();
    let genesis_committee = c
        .committee_epochs
        .get_mut(&ThresholdKeySlot::Tkd)
        .unwrap();
    for (&id, rep) in &genesis_shares {
        genesis_committee.share_commitments.insert(
            id,
            rep.public_anchor.anchor_commitment(1, id).unwrap().into(),
        );
        for j in 1..id {
            genesis_committee.pair_versions.insert((j, id), 1);
            let root = epoch_pair_commitment(
                &c.chain_id,
                &genesis_key,
                1,
                (j, id),
                1,
                rep.prf_book.peer_seed(j).unwrap(),
            )
            .unwrap();
            genesis_committee
                .pairwise_seed_commitments
                .insert((j, id), root.into());
        }
    }
    let (alice, _, sk_a) =
        register_pq_account(&mut c, &mut rng, "alice", 5_000 * MICRO_RTA, MICRO_RTA);
    let (bob, _, sk_b) =
        register_pq_account(&mut c, &mut rng, "bob", 5_000 * MICRO_RTA, MICRO_RTA);
    for acct in [alice, bob] {
        c.apply_system_op(SystemOp::FaucetCredit {
            account: acct,
            opening: None,
            add_bond_urta: 0,
            add_liquid_urta: 0,
            add_gas: 1_000,
        })
        .unwrap();
    }
    c.clear_genesis_system_ops();
    // `[P0-2]` regression: keep `tkd_policy == None` (legacy `K_0` unprovisioned!) while
    // `signed_genesis = true` so registered multi-masters `K_1..K_16` operate purely on their own budget!
    c.threshold_accounting.tkd_policy = None;
    c.threshold_accounting.signed_genesis = true;
    c.threshold_accounting.ceremonies.insert(
        ThresholdKeySlot::Tkd,
        CeremonyState {
            active_epoch: 1,
            sequence: 1,
            passed_rotation: None,
        },
    );
    let randao_seed = [0x77; 32];
    let reveal0 = derive_randao_step(&randao_seed, &c.chain_id, alice, 0).0;
    c.accounts
        .get_mut(&alice)
        .unwrap()
        .set_randao_commit(compute_randao_commit(&c.chain_id, alice, 0, &reveal0));

    let books1 = setup_pairwise_prf_network(4, &mut rng);
    let (mpk, shares1) = run_pq_tkd_dkg_with_rho(
        1,
        3,
        &[1, 2, 3, 4],
        3,
        &books1,
        *c.tkd_mpk.rho_a,
        &mut rng,
    )
    .unwrap();
    let key = mpk.master_key_id().unwrap();
    let anchors1: BTreeMap<_, _> = shares1
        .iter()
        .map(|(&id, sh)| {
            (
                id,
                sh.public_anchor.anchor_commitment(1, id).unwrap().into(),
            )
        })
        .collect();
    let pairs1: BTreeMap<_, _> = [(1, 2), (1, 3), (2, 3), (1, 4), (2, 4), (3, 4)]
        .into_iter()
        .map(|(i, j)| {
            (
                (i, j),
                epoch_pair_commitment(
                    &c.chain_id,
                    &key,
                    1,
                    (i, j),
                    1,
                    books1[&i].peer_seed(j).unwrap(),
                )
                .unwrap()
                .into(),
            )
        })
        .collect();
    let rec = TkdMasterRecord {
        master_key_id: key.into(),
        generation: 1,
        purpose,
        status: MasterLifecycleStatus::Active,
        plan_id: [0x21; 32].into(),
        activated_height: 1,
        activated_epoch: 1,
        mpk: mpk.clone(),
        anchor_commitments: anchors1,
        budget: MasterBudget::prepare(key.into(), purpose).unwrap(),
        epoch_slots_used: BTreeMap::new(),
        epoch_pool_capacity: [(1, 3)].into(),
        pair_commitments: pairs1,
        prior_anchor_generations: BTreeMap::new(),
        retired_effective_height: None,
        authority: None,
    };
    let ready_d = Chain::tkd_master_readiness_digest(&c.chain_id, &rec).unwrap();
    let sign_quorum = |msg: &[u8], ctx: &[u8]| -> BTreeMap<u32, ByteBuf> {
        [1u32, 2, 3, 4]
            .into_iter()
            .map(|i| {
                (
                    i,
                    ByteBuf::from(
                        ml_dsa_65::KG::keygen_from_seed(&seeds[&i])
                            .1
                            .try_sign(msg, ctx)
                            .unwrap()
                            .to_vec(),
                    ),
                )
            })
            .collect()
    };
    let votes = |stage: &str, msg: &[u8; 32]| {
        [1u32, 2, 3]
            .into_iter()
            .map(|i| {
                (
                    i,
                    sign_threshold_vote(
                        i,
                        stage,
                        msg,
                        &ml_dsa_65::KG::keygen_from_seed(&seeds[&i]).1.into_bytes(),
                    )
                    .unwrap(),
                )
            })
            .collect()
    };
    let next = |c: &mut Chain,
                ops: Vec<SystemOp>,
                txs: Vec<rta_core::chain_kernel::SignedPasskeyTx>| {
        let h = c.height + 1;
        let randao = derive_randao_step(
            &randao_seed,
            &c.chain_id,
            alice,
            c.accounts[&alice].randao_nonce(),
        );
        c.execute_simplex_block_with_randao(
            alice,
            h,
            c.genesis_unix_ms + h * 2000,
            h,
            [h as u8; 32],
            Some(randao),
            ops,
            txs,
        )
        .unwrap()
    };
    let start_snap = c.export_ledger_snapshot();
    let mut blocks = Vec::new();

    // Block 1: Register K1 + enqueue Order A (Alice, tau_a) & Order B (Bob, tau_b) with `tkd_policy == None`!
    let scope_a = TkdIdentityScope::TimeLockUnixSec {
        unlock_unix_secs: tau_a,
    };
    let scope_b = TkdIdentityScope::TimeLockUnixSec {
        unlock_unix_secs: tau_b,
    };
    let tx_a = sign_passkey_tx(
        alice,
        "alice",
        1,
        SystemPrimitivePayload::DeriveTkdByKey {
            app_read_deps: vec![],
            master_key_id: key.into(),
            scope: scope_a.clone(),
            sub_identity: String::new(),
            transport: TransportKeyRef::PublicDeterministic,
        },
        Some(&sk_a),
        None,
    );
    let tx_b = sign_passkey_tx(
        bob,
        "bob",
        1,
        SystemPrimitivePayload::DeriveTkdByKey {
            app_read_deps: vec![],
            master_key_id: key.into(),
            scope: scope_b.clone(),
            sub_identity: String::new(),
            transport: TransportKeyRef::PublicDeterministic,
        },
        Some(&sk_b),
        None,
    );
    blocks.push(next(
        &mut c,
        vec![SystemOp::RegisterTkdMaster {
            master_record: rec,
            readiness_signatures: sign_quorum(&ready_d, b"RTA-TKD-MASTER-READY-SIG-V1"),
        }],
        vec![tx_a, tx_b],
    ));
    assert_eq!(c.pending_syscalls.len(), 2);
    let call_a_id = c.pending_syscalls[0].call_id();

    // Block 2: Authorize Order A under Epoch 1 (so Order A has an open attempt while Order B is unauthorized).
    let st1 = c.tkd_masters[&key]
        .order_committee(&c.committee_epochs[&ThresholdKeySlot::Tkd])
        .unwrap();
    let ids = vec![1u32, 2, 3];
    let roster1 = Roster {
        state: &st1,
        registrations: &c.l2_signers,
    };
    let auth1 = c.pending_syscalls[0]
        .execution()
        .unwrap()
        .authorization(&roster1, &(&ids, roster1.pair_root().unwrap()))
        .unwrap();
    blocks.push(next(
        &mut c,
        vec![SystemOp::Threshold {
            command: Command {
                call_id: call_a_id,
                action: Action::AuthorizeTkdAttempt {
                    signers: ids.clone(),
                    votes: votes("AuthorizeTkdAttempt", &auth1.authorization_id),
                },
            },
        }],
        vec![],
    ));
    assert!(c.pending_syscalls[0].execution().unwrap().current().is_some());

    // Block 3 (`[P0-1]` regression!): Activate Epoch 2 BEFORE `CompleteTkdBatchHandover(2)`!
    // Stage a finalized SelfTest rotation on `ThresholdKeySlot::Tkd` and execute `ActivateResharedEpoch`.
    let books2 = setup_pairwise_prf_network(4, &mut rng);
    let shares2: BTreeMap<_, _> = shares1
        .iter()
        .map(|(&id, sh)| {
            let mut s2 = sh.clone();
            s2.epoch = 2;
            s2.prf_book = books2[&id].clone();
            *s2.runtime_slots.lock().unwrap() = Default::default();
            (id, s2)
        })
        .collect();
    let rotation_id = Id::new([0x5E; 32]);
    {
        let st = c
            .committee_epochs
            .get_mut(&ThresholdKeySlot::Tkd)
            .unwrap();
        let mut target_pairs = BTreeMap::new();
        let mut target_pair_versions = BTreeMap::new();
        for (i, j) in [(1u32, 2u32), (1, 3), (2, 3), (1, 4), (2, 4), (3, 4)] {
            target_pair_versions.insert((i, j), 2);
            target_pairs.insert(
                (i, j),
                epoch_pair_commitment(
                    &c.chain_id,
                    &genesis_key,
                    2,
                    (i, j),
                    2,
                    books2[&i].peer_seed(j).unwrap(),
                )
                .unwrap()
                .into(),
            );
        }
        let transport_keys = st
            .members
            .iter()
            .map(|(&id, acct)| (id, c.l2_signers[acct].kem_ek.clone()))
            .collect();
        st.pending_reshare = Some(ReshareSession {
            rotation_id: Some(rotation_id),
            target_epoch: 2,
            target_threshold: 3,
            target_members: st.members.clone(),
            transport_keys,
            phase: CommitteeEpochPhase::SelfTest {
                deadline_height: 100,
            },
            attempt: 0,
            dealings: BTreeMap::new(),
            qualified_dealers: Vec::new(),
            complaints: Vec::new(),
            new_share_commitments: st.share_commitments.clone(),
            target_pairs,
            target_pair_versions,
            test_message_digest: Id::new([0x99; 32]),
            phase_deadline_unix_ms: 0,
        });
    }
    let next_h = c.height + 1;
    let target = TestTarget::next(
        &c.chain_id,
        &c.threshold_accounting,
        &c.committee_epochs[&ThresholdKeySlot::Tkd],
        &c.l2_signers,
        next_h,
    )
    .unwrap();
    let pass_receipt = Id::new([0xAA; 32]);
    {
        let cer = c
            .threshold_accounting
            .ceremonies
            .get_mut(&ThresholdKeySlot::Tkd)
            .unwrap();
        cer.sequence = target.sequence;
        cer.passed_rotation = Some(RotationPass {
            target,
            receipt: pass_receipt,
        });
    }
    // Re-snapshot right before Block 3 since `pending_reshare` & `passed_rotation` were seeded directly.
    let pre_act_snap = c.export_ledger_snapshot();
    let mut post_act_blocks = Vec::new();

    let act_tx = sign_passkey_tx(
        alice,
        "alice",
        2,
        SystemPrimitivePayload::ActivateResharedEpoch {
            rotation_id,
            key_slot: ThresholdKeySlot::Tkd,
            target_epoch: 2,
            test_msg_sig: ByteBuf::from(pass_receipt.as_slice().to_vec()),
        },
        Some(&sk_a),
        None,
    );
    post_act_blocks.push(next(&mut c, vec![], vec![act_tx]));

    // CRITICAL `[P0-1]` assertions:
    assert_eq!(c.committee_epochs[&ThresholdKeySlot::Tkd].epoch, 2);
    assert_eq!(c.tkd_masters[&key].activated_epoch, 1);
    assert_eq!(
        c.pending_syscalls.len(),
        2,
        "BOTH in-flight multi-master orders MUST survive ActivateResharedEpoch before batch handover!"
    );
    assert!(
        c.pending_syscalls[0].execution().unwrap().current().is_none(),
        "Order A's stale epoch-1 attempt must close cleanly for epoch-2 re-authorization"
    );
    assert!(
        !c.beacon_entries
            .contains_key(&timelock_utc_key_scoped_state_key(&key, tau_a)),
        "NO premature SpentPublicPulse may be written before delivery!"
    );
    assert!(
        !c.beacon_entries
            .contains_key(&timelock_utc_key_scoped_state_key(&key, tau_b)),
        "NO premature SpentPublicPulse may be written before delivery!"
    );

    // Filtered Simplex block before handover MUST defer premature threshold commands instead of killing orders!
    let dummy_cmd = Command {
        call_id: call_a_id,
        action: Action::AuthorizeTkdAttempt {
            signers: ids.clone(),
            votes: BTreeMap::new(),
        },
    };
    let randao_peek = derive_randao_step(
        &randao_seed,
        &c.chain_id,
        alice,
        c.accounts[&alice].randao_nonce(),
    );
    let filt = c
        .prepare_simplex_block_filtered_with_randao(
            alice,
            c.height + 1,
            c.genesis_unix_ms + (c.height + 1) * 2000,
            c.height + 1,
            [0xEE; 32],
            Some(randao_peek),
            vec![],
            vec![dummy_cmd.clone()],
            vec![],
            vec![],
            false,
        )
        .unwrap();
    assert_eq!(
        filt.deferred_threshold_keys,
        vec![dummy_cmd.pool_key()],
        "threshold commands before CompleteTkdBatchHandover must defer, not evict or fail the order"
    );

    // Block 4: CompleteTkdBatchHandover(2) updates K1 to Epoch 2!
    let anchors2: BTreeMap<_, _> = shares2
        .iter()
        .map(|(&id, sh)| {
            (
                id,
                sh.public_anchor.anchor_commitment(2, id).unwrap().into(),
            )
        })
        .collect();
    let pairs2: BTreeMap<_, _> = [(1u32, 2u32), (1, 3), (2, 3), (1, 4), (2, 4), (3, 4)]
        .into_iter()
        .map(|(i, j)| {
            (
                (i, j),
                epoch_pair_commitment(
                    &c.chain_id,
                    &key,
                    2,
                    (i, j),
                    2,
                    books2[&i].peer_seed(j).unwrap(),
                )
                .unwrap()
                .into(),
            )
        })
        .collect();
    let master_anchors = BTreeMap::from([(ByteArray::new(key), anchors2.clone())]);
    let master_pairs = BTreeMap::from([(ByteArray::new(key), pairs2)]);
    let dh = Chain::tkd_batch_handover_digest(
        &c.chain_id,
        2,
        &master_anchors,
        &master_pairs,
        &[(ByteArray::new(key), 3)].into(),
        &c.tkd_handover_roster_root().unwrap(),
    )
    .unwrap();
    let test_key = handover_key(&c.chain_id, &dh, &shares2, &mut rng);
    let test_keys = [(key.into(), test_key)].into();
    let ready = Chain::tkd_handover_readiness_digest(&dh, &test_keys).unwrap();
    post_act_blocks.push(next(
        &mut c,
        vec![SystemOp::CompleteTkdBatchHandover {
            target_epoch: 2,
            master_anchors,
            master_pairs,
            master_capacities: [(ByteArray::new(key), 3)].into(),
            outgoing_signatures: sign_quorum(&dh, b"RTA-TKD-HANDOVER-OUTGOING-V1"),
            test_keys,
            readiness_signatures: sign_quorum(&ready, b"RTA-TKD-BATCH-HANDOVER-SIG-V2"),
        }],
        vec![],
    ));
    assert_eq!(c.tkd_masters[&key].activated_epoch, 2);

    // Block 5 & 6: Re-authorize and deliver Order A under Epoch 2!
    let st2 = c.tkd_masters[&key]
        .order_committee(&c.committee_epochs[&ThresholdKeySlot::Tkd])
        .unwrap();
    let roster2 = Roster {
        state: &st2,
        registrations: &c.l2_signers,
    };
    let auth2 = c.pending_syscalls[0]
        .execution()
        .unwrap()
        .authorization(&roster2, &(&ids, roster2.pair_root().unwrap()))
        .unwrap();
    post_act_blocks.push(next(
        &mut c,
        vec![SystemOp::Threshold {
            command: Command {
                call_id: call_a_id,
                action: Action::AuthorizeTkdAttempt {
                    signers: ids.clone(),
                    votes: votes("AuthorizeTkdAttempt", &auth2.authorization_id),
                },
            },
        }],
        vec![],
    ));
    let d2 = c.pending_syscalls[0]
        .execution()
        .unwrap()
        .derivation
        .clone()
        .unwrap();
    assert_eq!(d2.attempt.exec_epoch, 2);
    let tag_a = scope_a.canonical_scope_for_chain(&c.chain_id);
    let (tpk_a, tsk_a) = derive_public_transport_keypair(&c.chain_id, &tag_a, "public");
    let session2 = Session {
        chain: &c.chain_id,
        epoch: 2,
        sid: d2.session_id,
        use_index: d2.use_index,
        slot_id: d2.slot_id,
        decision: hash("TkdDecision", &d2).unwrap(),
        request: *c.pending_syscalls[0].execution().unwrap().context.request_digest,
        signers: &ids,
        master: &mpk,
        scope: &tag_a,
        identity: "public",
        ct: None,
        tpk: &tpk_a,
        versions: &st2.pair_versions,
    };
    let (delta2, _) = run_quorum_distributed_sample_g(
        &shares2,
        &ids,
        d2.session_id,
        d2.slot_id,
        &tag_a,
        "public",
        &mut rng,
    )
    .unwrap();
    let contributions2: Vec<_> = ids
        .iter()
        .map(|i| {
            session2
                .contribute(
                    &shares2[i],
                    &delta2,
                    &ml_dsa_65::KG::keygen_from_seed(&seeds[i]).1.into_bytes(),
                )
                .unwrap()
        })
        .collect();
    let aggregate2 = session2
        .aggregate(&contributions2, &keys, &anchors2)
        .unwrap();
    let _ =
        client_recover_and_verify_identity_key(&mpk, &tsk_a, &tag_a, "public", &aggregate2).unwrap();
    let output_digests2: BTreeMap<_, _> = contributions2
        .iter()
        .map(|c| (c.node, c.claim().unwrap().output_digest))
        .collect();
    let contributions_root2 = ByteArray::new(hash("TkdContributions", &contributions2).unwrap());
    let sig_hash2 = hash(
        "TkdAggregatedReceipt",
        &(&d2, contributions_root2, &output_digests2, &aggregate2),
    )
    .unwrap();
    post_act_blocks.push(next(
        &mut c,
        vec![SystemOp::Threshold {
            command: Command {
                call_id: call_a_id,
                action: Action::DeliverTkdReceipt {
                    derivation: TkdAggregatedReceipt {
                        aggregate: aggregate2,
                        contributions_root: contributions_root2,
                        output_digests: output_digests2,
                        witnesses: votes("TkdAggregatedReceipt", &sig_hash2),
                    },
                },
            },
        }],
        vec![],
    ));
    assert_eq!(c.pending_syscalls.len(), 1, "Order A delivered, Order B still live");

    // `[P1-1]`, `[P1-5]` & `[P1-6]` end-to-end verification:
    // 1. Authorize Order B (`slot_id = 1`, leaving `slot_id = 2` unallocated in `pool_slots = 3`!).
    let call_b_id = c.pending_syscalls[0].call_id();
    let roster2_b = Roster {
        state: &st2,
        registrations: &c.l2_signers,
    };
    let auth_b = c.pending_syscalls[0]
        .execution()
        .unwrap()
        .authorization(&roster2_b, &(&ids, roster2_b.pair_root().unwrap()))
        .unwrap();
    post_act_blocks.push(next(
        &mut c,
        vec![SystemOp::Threshold {
            command: Command {
                call_id: call_b_id,
                action: Action::AuthorizeTkdAttempt {
                    signers: ids.clone(),
                    votes: votes("AuthorizeTkdAttempt", &auth_b.authorization_id),
                },
            },
        }],
        vec![],
    ));
    let d_b = c.pending_syscalls[0]
        .execution()
        .unwrap()
        .derivation
        .clone()
        .unwrap();
    assert_eq!(d_b.slot_id, 1);

    // 2. Compute Order B's shares BEFORE replenishment (bound to pre-replenishment `anchors2`),
    //    then replenish the SAME master key (`2 -> 4` slots) on chain WHILE Order B is in flight!
    let tag_b = scope_b.canonical_scope_for_chain(&c.chain_id);
    let (tpk_b, tsk_b) = derive_public_transport_keypair(&c.chain_id, &tag_b, "public");
    let session_b = Session {
        chain: &c.chain_id,
        epoch: 2,
        sid: d_b.session_id,
        use_index: d_b.use_index,
        slot_id: d_b.slot_id,
        decision: hash("TkdDecision", &d_b).unwrap(),
        request: *c.pending_syscalls[0].execution().unwrap().context.request_digest,
        signers: &ids,
        master: &mpk,
        scope: &tag_b,
        identity: "public",
        ct: None,
        tpk: &tpk_b,
        versions: &st2.pair_versions,
    };
    let (delta_b, _) = run_quorum_distributed_sample_g(
        &shares2,
        &ids,
        d_b.session_id,
        d_b.slot_id,
        &tag_b,
        "public",
        &mut rng,
    )
    .unwrap();
    let contributions_b: Vec<_> = ids
        .iter()
        .map(|i| {
            session_b
                .contribute(
                    &shares2[i],
                    &delta_b,
                    &ml_dsa_65::KG::keygen_from_seed(&seeds[i]).1.into_bytes(),
                )
                .unwrap()
        })
        .collect();
    let aggregate_b = session_b
        .aggregate(&contributions_b, &keys, &anchors2)
        .unwrap();
    let _ =
        client_recover_and_verify_identity_key(&mpk, &tsk_b, &tag_b, "public", &aggregate_b)
            .unwrap();

    let mut shares2_repl = shares2.clone();
    let added = rta_core::pq_tkd::replenish_tkd_perturbation_pool_dev(
        &mut shares2_repl,
        2,
        &mut rng,
    )
    .unwrap();
    assert_eq!(added, vec![3, 4]);
    let anchors2_repl1: BTreeMap<_, _> = shares2_repl
        .iter()
        .map(|(&id, sh)| (id, sh.public_anchor.anchor_commitment(2, id).unwrap().into()))
        .collect();
    let repl_d1 = Chain::tkd_master_pool_replenish_digest(
        &c.chain_id,
        &key,
        2,
        5,
        &anchors2_repl1,
    )
    .unwrap();
    // Back-to-back second early replenishment (`5 -> 6`) with zero authorizations in between
    // (`epoch_slots_used == 2`) must preserve `anchors2` at cutoff `2` without clobbering it!
    let added2 = rta_core::pq_tkd::replenish_tkd_perturbation_pool_dev(
        &mut shares2_repl,
        1,
        &mut rng,
    )
    .unwrap();
    assert_eq!(added2, vec![5]);
    let anchors2_repl: BTreeMap<_, _> = shares2_repl
        .iter()
        .map(|(&id, sh)| (id, sh.public_anchor.anchor_commitment(2, id).unwrap().into()))
        .collect();
    let repl_d2 = Chain::tkd_master_pool_replenish_digest(
        &c.chain_id,
        &key,
        2,
        6,
        &anchors2_repl,
    )
    .unwrap();
    // Also enqueue Order C (which will be authorized AFTER replenishment on `slot_id = 2`,
    // testing the exact `P1-1` low-water boundary where `slot_id = 2 < old_pool_slots = 3`!).
    let tau_c = tau_b + 5;
    let scope_c = TkdIdentityScope::TimeLockUnixSec {
        unlock_unix_secs: tau_c,
    };
    let (tag_c, _) = scope_c.extraction_input(&c.chain_id, "").unwrap();
    let (tpk_c, tsk_c) =
        rta_core::pq_tkd::derive_public_transport_keypair(&c.chain_id, &tag_c, "public");
    let tx_c = sign_passkey_tx(
        alice,
        "alice",
        c.accounts[&alice].tx_nonce + 1,
        SystemPrimitivePayload::DeriveTkdByKey {
            app_read_deps: vec![],
            master_key_id: key.into(),
            scope: scope_c,
            sub_identity: String::new(),
            transport: TransportKeyRef::PublicDeterministic,
        },
        Some(&sk_a),
        None,
    );
    post_act_blocks.push(next(
        &mut c,
        vec![
            SystemOp::ReplenishTkdMasterPool {
                target_master_key_id: key.into(),
                target_epoch: 2,
                new_pool_slots: 5,
                anchor_commitments: anchors2_repl1,
                readiness_signatures: sign_quorum(&repl_d1, b"RTA-TKD-MASTER-REPLENISH-SIG-V1"),
            },
            SystemOp::ReplenishTkdMasterPool {
                target_master_key_id: key.into(),
                target_epoch: 2,
                new_pool_slots: 6,
                anchor_commitments: anchors2_repl.clone(),
                readiness_signatures: sign_quorum(&repl_d2, b"RTA-TKD-MASTER-REPLENISH-SIG-V1"),
            },
        ],
        vec![tx_c],
    ));
    assert_eq!(c.tkd_masters[&key].pool_capacity(), 6);
    assert_eq!(
        c.tkd_masters[&key].prior_anchor_generations.get(&2),
        Some(&anchors2),
        "P1-1: prior_anchor_generations must be keyed by epoch_slots_used=2 (not old pool_slots=3) and preserved across back-to-back refills"
    );
    assert!(!c.tkd_masters[&key].prior_anchor_generations.contains_key(&3));

    // 3. `[P1-5]`: Deliver Order B AFTER `ReplenishTkdMasterPool` — MUST NOT hit `stale attempt`!
    //    AND simultaneously authorize Order C on newly replenished `slot_id = 2`!
    let call_c_id = c.pending_syscalls[1].call_id();
    let st2_repl = c.tkd_masters[&key]
        .order_committee(&c.committee_epochs[&ThresholdKeySlot::Tkd])
        .unwrap();
    let roster2_repl = Roster {
        state: &st2_repl,
        registrations: &c.l2_signers,
    };
    let auth_c = c.pending_syscalls[1]
        .execution()
        .unwrap()
        .authorization(&roster2_repl, &(&ids, roster2_repl.pair_root().unwrap()))
        .unwrap();
    let out_digests_b: BTreeMap<_, _> = contributions_b
        .iter()
        .map(|ch| (ch.node, ch.claim().unwrap().output_digest))
        .collect();
    let contrib_root_b = ByteArray::new(hash("TkdContributions", &contributions_b).unwrap());
    let sig_hash_b = hash(
        "TkdAggregatedReceipt",
        &(&d_b, contrib_root_b, &out_digests_b, &aggregate_b),
    )
    .unwrap();
    post_act_blocks.push(next(
        &mut c,
        vec![
            SystemOp::Threshold {
                command: Command {
                    call_id: call_b_id,
                    action: Action::DeliverTkdReceipt {
                        derivation: TkdAggregatedReceipt {
                            aggregate: aggregate_b,
                            contributions_root: contrib_root_b,
                            output_digests: out_digests_b,
                            witnesses: votes("TkdAggregatedReceipt", &sig_hash_b),
                        },
                    },
                },
            },
            SystemOp::Threshold {
                command: Command {
                    call_id: call_c_id,
                    action: Action::AuthorizeTkdAttempt {
                        signers: ids.clone(),
                        votes: votes("AuthorizeTkdAttempt", &auth_c.authorization_id),
                    },
                },
            },
        ],
        vec![],
    ));
    assert_eq!(c.pending_syscalls.len(), 1, "Order B delivered post-replenishment; Order C authorized");

    // 4. `[P1-6]`: Extract & deliver Order C using newly replenished `slot_id = 2` on the SAME master key!
    let d_c = c.pending_syscalls[0]
        .execution()
        .unwrap()
        .derivation
        .clone()
        .unwrap();
    assert_eq!(d_c.slot_id, 2);
    let session_c = Session {
        chain: &c.chain_id,
        epoch: 2,
        sid: d_c.session_id,
        use_index: d_c.use_index,
        slot_id: d_c.slot_id,
        decision: hash("TkdDecision", &d_c).unwrap(),
        request: *c.pending_syscalls[0].execution().unwrap().context.request_digest,
        signers: &ids,
        master: &mpk,
        scope: &tag_c,
        identity: "public",
        ct: None,
        tpk: &tpk_c,
        versions: &st2_repl.pair_versions,
    };
    let (delta_c, _) = run_quorum_distributed_sample_g(
        &shares2_repl,
        &ids,
        d_c.session_id,
        d_c.slot_id,
        &tag_c,
        "public",
        &mut rng,
    )
    .unwrap();
    let contributions_c: Vec<_> = ids
        .iter()
        .map(|i| {
            session_c
                .contribute(
                    &shares2_repl[i],
                    &delta_c,
                    &ml_dsa_65::KG::keygen_from_seed(&seeds[i]).1.into_bytes(),
                )
                .unwrap()
        })
        .collect();
    let aggregate_c = session_c
        .aggregate(&contributions_c, &keys, &anchors2_repl)
        .unwrap();
    let _ =
        client_recover_and_verify_identity_key(&mpk, &tsk_c, &tag_c, "public", &aggregate_c)
            .unwrap();
    let out_digests_c: BTreeMap<_, _> = contributions_c
        .iter()
        .map(|ch| (ch.node, ch.claim().unwrap().output_digest))
        .collect();
    let contrib_root_c = ByteArray::new(hash("TkdContributions", &contributions_c).unwrap());
    let sig_hash_c = hash(
        "TkdAggregatedReceipt",
        &(&d_c, contrib_root_c, &out_digests_c, &aggregate_c),
    )
    .unwrap();
    post_act_blocks.push(next(
        &mut c,
        vec![SystemOp::Threshold {
            command: Command {
                call_id: call_c_id,
                action: Action::DeliverTkdReceipt {
                    derivation: TkdAggregatedReceipt {
                        aggregate: aggregate_c,
                        contributions_root: contrib_root_c,
                        output_digests: out_digests_c,
                        witnesses: votes("TkdAggregatedReceipt", &sig_hash_c),
                    },
                },
            },
        }],
        vec![],
    ));
    assert!(c.pending_syscalls.is_empty());

    // Verify full Simplex replay & cold KV restore reproduce bit-exact V8 state roots!
    let expected_root = c.v8_state_root();
    let exported_entries: Vec<([u8; 32], Vec<u8>)> = c
        .export_full_state_delta()
        .to_kv_writes()
        .unwrap()
        .into_iter()
        .filter_map(|(k, v)| Some((k, v?)))
        .collect();
    let static_anchor = c.export_genesis_static_anchor();
    let last_hdr = c.last_block_header_hash;

    c.restore_ledger_snapshot(start_snap).unwrap();
    for blk in &blocks {
        c.replay_simplex_block(blk).unwrap();
        assert_eq!(c.v8_state_root(), blk.state_root);
    }
    c.restore_ledger_snapshot(pre_act_snap).unwrap();
    for blk in &post_act_blocks {
        c.replay_simplex_block(blk).unwrap();
        assert_eq!(c.v8_state_root(), blk.state_root);
    }
    assert_eq!(c.v8_state_root(), expected_root);

    let (mut restored, _) = build_headless_test_chain(0x40c2);
    restored
        .restore_from_state_entries(&static_anchor, last_hdr, exported_entries)
        .unwrap();
    assert_eq!(restored.v8_state_root(), expected_root);
}
