use super::*;

#[test]
fn registered_master_signed_order_authorization_delivery_archive_and_replay() {
    exercise_registered_master(false, false);
}

#[test]
fn registered_beacon_with_exhausted_k0_settles_and_replays() {
    exercise_registered_master(true, false);
}

#[test]
fn qvsp_guarded_identity_delivery_after_deletion_and_historical_challenge() {
    exercise_registered_master(false, true);
}

fn exercise_registered_master(beacon: bool, app: bool) {
    use rta_core::qvsp::{
        AppBlueprint, BondAccountingMode, CollectionDraft, CollectionPolicy, CollectionRef,
        GuardNode, MutationMode, NamespaceOwner, QvspAction, QvspRequest, SubjectRef, VerifyGuard,
    };
    use fips204::traits::Signer;
    use rta_core::{
        p2p_node::sign_threshold_vote,
        pq_vetkd::{
            lifecycle::{MasterBudget, MasterLifecycleStatus, Purpose},
            protocol::{epoch_pair_commitment, Session},
            run_pq_vetkd_dkg_with_rho, run_quorum_distributed_sample_g, TransportKeyRef,
        },
        state_delta::{timelock_utc_key_scoped_state_key, VetKdMasterRecord},
        threshold::{Action, Command, RegisteredHold, Roster, VetKdAggregatedReceipt, VetKdPolicy},
    };
    use rta_zk::threshold::hash;
    let (mut c, mut rng, genesis_shares) = headless_chain_with_shares(0x40c1);
    let utc = Purpose::UtcLong {
        first_year: 2027,
        span_years: 2,
        tiered: true,
    };
    if app {
        let mut start = c.export_ledger_snapshot();
        start.schedule_qvsp(1).unwrap();
        start.schedule_qvsp_q1(1).unwrap();
        start.schedule_qvsp_q2(1, false).unwrap();
        c.restore_ledger_snapshot(start).unwrap();
    }
    let purpose = if app {
        Purpose::Identity
    } else if beacon {
        Purpose::Beacon { first: 1 }
    } else {
        utc
    };
    let tau = utc.range().unwrap().unwrap().start;
    c.genesis_unix_ms = tau * 1000;
    c.last_block_timestamp_ms = c.genesis_unix_ms;
    c.beacon_window_blocks = if beacon { 3 } else { 0 };
    c.beacon_window_slots = 0;
    let (seeds, keys) = setup_2_of_4_l2_committee(&mut c, &mut rng);
    let genesis_key = c.vetkd_mpk.master_key_id().unwrap();
    let genesis_committee = c
        .committee_epochs
        .get_mut(&ThresholdKeySlot::VetKd)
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
    let (alice, _, sk) =
        register_pq_account(&mut c, &mut rng, "alice", 5_000 * MICRO_QTN, MICRO_QTN);
    c.apply_system_op(SystemOp::FaucetCredit {
        account: alice,
        opening: None,
        add_bond_uqtn: 0,
        add_liquid_uqtn: 0,
        add_gas: 1_000,
    })
    .unwrap();
    c.pending_system_ops.clear();
    c.threshold_accounting.vetkd_policy = Some(VetKdPolicy::at_height(1).unwrap());
    c.threshold_accounting.signed_genesis = true;
    c.threshold_accounting.master.used = rta_core::threshold::MASTER_LIMIT;
    c.threshold_accounting.ceremonies.insert(
        ThresholdKeySlot::VetKd,
        rta_core::threshold::CeremonyState {
            active_epoch: 1,
            sequence: 1,
            passed_rotation: None,
        },
    );
    let randao_seed = [42; 32];
    let reveal = derive_randao_step(&randao_seed, &c.chain_id, alice, 0).0;
    let initial = compute_randao_commit(&c.chain_id, alice, 0, &reveal);
    c.accounts.get_mut(&alice).unwrap().randao_commit = initial.into();
    let books = setup_pairwise_prf_network(4, &mut rng);
    let (mpk, shares) =
        run_pq_vetkd_dkg_with_rho(1, 3, &[1, 2, 3, 4], 2, &books, *c.vetkd_mpk.rho_a, &mut rng)
            .unwrap();
    let key = mpk.master_key_id().unwrap();
    let anchors: BTreeMap<_, _> = shares
        .iter()
        .map(|(&id, sh)| {
            (
                id,
                sh.public_anchor.anchor_commitment(1, id).unwrap().into(),
            )
        })
        .collect();
    let pair_roots = [(1, 2), (1, 3), (2, 3), (1, 4), (2, 4), (3, 4)]
        .map(|(i, j)| {
            (
                (i, j),
                epoch_pair_commitment(
                    &c.chain_id,
                    &key,
                    1,
                    (i, j),
                    1,
                    books[&i].peer_seed(j).unwrap(),
                )
                .unwrap()
                .into(),
            )
        })
        .into_iter()
        .collect();
    let budget = MasterBudget::prepare(key.into(), purpose).unwrap();
    let rec = VetKdMasterRecord {
        master_key_id: key.into(),
        generation: 1,
        purpose,
        status: MasterLifecycleStatus::Active,
        plan_id: [1; 32].into(),
        activated_height: 1,
        activated_epoch: 1,
        mpk: mpk.clone(),
        anchor_commitments: anchors.clone(),
        budget: budget.clone(),
        epoch_slots_used: BTreeMap::new(),
        epoch_pool_capacity: [(1, 2)].into(),
        pair_commitments: pair_roots,
        prior_anchor_generations: BTreeMap::new(),
        retired_effective_height: None,
        authority: None,
    };
    let h = Chain::vetkd_master_readiness_digest(&c.chain_id, &rec).unwrap();
    let signatures = [1, 2, 3, 4]
        .map(|i| {
            (
                i,
                ByteBuf::from(
                    ml_dsa_65::KG::keygen_from_seed(&seeds[&i])
                        .1
                        .try_sign(&h, b"QTN-VETKD-MASTER-READY-SIG-V1")
                        .unwrap()
                        .to_vec(),
                ),
            )
        })
        .into_iter()
        .collect();
    if beacon {
        c.set_beacon_l1_validators([alice]);
    }
    let start = c.export_ledger_snapshot();
    let next = |c: &mut Chain,
                ops: Vec<SystemOp>,
                txs: Vec<rta_core::chain_kernel::SignedPasskeyTx>| {
        let h = c.height + 1;
        let randao = derive_randao_step(
            &randao_seed,
            &c.chain_id,
            alice,
            c.accounts[&alice].randao_nonce,
        );
        let projected = if !ops.is_empty() || !txs.is_empty() {
            let before = c.v8_state_root();
            let candidate = c
                .prepare_simplex_block_speculative_with_randao(
                    alice,
                    h,
                    c.genesis_unix_ms + h * 2000,
                    h,
                    [h as u8; 32],
                    Some(randao),
                    ops.clone(),
                    txs.clone(),
                    true,
                )
                .unwrap();
            if let [SystemOp::Threshold { command }] = ops.as_slice() {
                let filtered = c
                    .prepare_simplex_block_filtered_with_randao(
                        alice,
                        h,
                        c.genesis_unix_ms + h * 2000,
                        h,
                        [h as u8; 32],
                        Some(randao),
                        vec![],
                        vec![command.clone()],
                        vec![],
                        txs.clone(),
                        false,
                    )
                    .unwrap();
                assert_eq!(filtered.prepared.system_ops(), ops.as_slice());
                assert_eq!(
                    filtered.prepared.state_delta().pending_syscalls,
                    candidate.state_delta().pending_syscalls
                );
            }
            assert_eq!(
                c.v8_state_root(),
                before,
                "speculation changed the committed tip"
            );
            candidate
                .state_delta()
                .vetkd_masters
                .get(&key)
                .cloned()
                .flatten()
        } else {
            None
        };
        let block = c
            .execute_simplex_block_with_randao(
                alice,
                h,
                c.genesis_unix_ms + h * 2000,
                h,
                [h as u8; 32],
                Some(randao),
                ops,
                txs,
            )
            .unwrap();
        if let Some(master) = projected {
            assert_eq!(master, c.vetkd_masters[&key]);
        }
        block
    };
    let target = CollectionRef {
        ns_owner: NamespaceOwner::Account {
            owner_account: alice,
        },
        collection_slug: "docs".into(),
        expected_instance_id: 1,
        expected_policy_seq: 1,
    };
    let app_tx = |nonce, target, action| {
        let request = QvspRequest {
            target,
            action,
            projection: Default::default(),
            read_collections: vec![],
            max_debit_gas: 100,
        };
        sign_passkey_tx(
            alice,
            "alice",
            nonce,
            SystemPrimitivePayload::Qvsp {
                request: Box::new(request),
            },
            Some(&sk),
            None,
        )
    };
    let scope = if app {
        VetKdIdentityScope::from(target.clone())
    } else if beacon {
        VetKdIdentityScope::BeaconRound { round: 1 }
    } else {
        VetKdIdentityScope::TimeLockUnixSec {
            unlock_unix_secs: tau,
        }
    };
    let tag = scope.canonical_scope_for_chain(&c.chain_id);
    let sub = if app {
        "team/doc"
    } else if beacon {
        "seed"
    } else {
        "public"
    };
    let (tpk, tsk) = if app {
        rta_core::pq_vetkd::generate_transport_keypair(&mut rng)
    } else {
        derive_public_transport_keypair(&c.chain_id, &tag, sub)
    };
    let plaintext: &[u8] = if beacon {
        &[17; 32]
    } else {
        b"online delivery"
    };
    let mut ct = pq_vetkd_encrypt(&mpk, &tag, sub, plaintext, &mut rng);
    let register = SystemOp::RegisterVetKdMaster {
        master_record: rec,
        readiness_signatures: signatures,
    };
    let mut blocks = Vec::new();
    if beacon {
        blocks.push(next(&mut c, vec![register], vec![]));
        assert_eq!(*c.beacon_master_for_round(1).unwrap().master_key_id, key);
        let seed = |ct| SystemOp::SubmitBeaconSeed {
            round: 1,
            account: alice,
            ciphertext: ct,
        };
        assert!(c
            .apply_system_op(seed(ct.clone()))
            .unwrap_err()
            .contains("BEACON_SEED_MASTER_MISMATCH"));
        ct = rta_core::pq_vetkd::ValidatedVetKdMpk::try_new(mpk.clone())
            .unwrap()
            .encrypt_registered_beacon_seed(&c.chain_id, 1, &[17; 32], &mut rng)
            .unwrap();
        blocks.push(next(&mut c, vec![seed(ct.clone())], vec![]));
        let change = SystemOp::TransitionVetKdMasterStatus {
            target_master_key_id: key.into(),
            new_status: MasterLifecycleStatus::ExtractOnly { sunset_height: 200 },
            height: c.height + 1,
            readiness_signatures: Default::default(),
        };
        assert!(c
            .apply_system_op(change)
            .unwrap_err()
            .contains("BEACON_MASTER_ROUND_IN_PROGRESS"));
        blocks.push(next(&mut c, vec![], vec![]));
    } else {
        let mut txs = vec![];
        if app {
            let doc = CollectionDraft {
                slug: "docs".into(),
                mutation_mode: MutationMode::MonotonicSeq,
                bond_mode: BondAccountingMode::RecordCreatorPayer,
                initial_vault_gas: 0,
                max_record_bytes: 4096,
                policy: CollectionPolicy {
                    write: VerifyGuard::owner(alice),
                    revoke_or_delete: Some(VerifyGuard::owner(alice)),
                    veto: None,
                    vetkd_read_guard: Some(VerifyGuard {
                        nodes: vec![
                            GuardNode::CallerMatches {
                                subject: SubjectRef::PinnedAccount { account: alice },
                            },
                            GuardNode::DepRecordActive {
                                dep_idx: 0,
                                expected_ns_owner: None,
                                expected_collection_slug: "docs".into(),
                                expected_instance_id: 0,
                                expected_policy_seq: 0,
                                pinned_record_key: Some(b"disabled".to_vec().into()),
                                expected_schema_id: None,
                            },
                            GuardNode::Not { child: 1 },
                            GuardNode::AllOf {
                                children: vec![0, 2],
                            },
                        ],
                    }),
                },
            };
            txs.push(app_tx(
                1,
                CollectionRef {
                    expected_instance_id: 0,
                    expected_policy_seq: 0,
                    ..target.clone()
                },
                QvspAction::ApplyAppBlueprint {
                    blueprint: AppBlueprint {
                        collections: vec![doc],
                        initial_records: vec![],
                    },
                },
            ));
        }
        let tx = sign_passkey_tx(
            alice,
            "alice",
            if app { 2 } else { 1 },
            SystemPrimitivePayload::DeriveVetKdByKey {
                app_read_deps: if app {
                    vec![target
                        .record_key(rta_core::qvsp::FORMAL_SLOT, b"disabled")
                        .unwrap()
                        .into()]
                } else {
                    vec![]
                },
                master_key_id: key.into(),
                scope: scope.clone(),
                sub_identity: if app { sub.into() } else { String::new() },
                transport: if app {
                    TransportKeyRef::Inline { tpk: tpk.clone() }
                } else {
                    TransportKeyRef::PublicDeterministic
                },
            },
            Some(&sk),
            None,
        );
        assert_eq!(tx.split_witness().0.tx_id(), tx.signing_digest());
        if app {
            let mut other = tx.clone();
            let SystemPrimitivePayload::DeriveVetKdByKey { app_read_deps, .. } = &mut other.payload
            else {
                unreachable!()
            };
            app_read_deps.clear();
            assert_ne!(other.signing_digest(), tx.signing_digest());
        }
        txs.push(tx);
        blocks.push(next(&mut c, vec![register], txs));
    }
    let call = c.pending_syscalls[0].clone();
    let e = call.execution().unwrap();
    assert_eq!(e.context.key_id.as_slice(), key);
    if app {
        assert_eq!(
            call.app_derivation(&c.chain_id)
                .unwrap()
                .unwrap()
                .deps
                .len(),
            1
        );
    }
    assert_eq!(
        e.registered_hold,
        Some(if app {
            RegisteredHold::NewIdentity
        } else if beacon {
            RegisteredHold::Scheduled
        } else {
            RegisteredHold::Pooled
        })
    );
    assert_eq!(c.vetkd_masters[&key].budget.pending, 5);
    assert_eq!(
        c.vetkd_masters[&key].budget.retry_pool,
        budget.retry_pool - if beacon || app { 0 } else { 4 }
    );
    let k0 = c.threshold_accounting.clone();
    assert_eq!(k0.vetkd_budget().unwrap().unwrap().pending, 0);
    let st = c.vetkd_masters[&key]
        .order_committee(&c.committee_epochs[&ThresholdKeySlot::VetKd])
        .unwrap();
    let ids = vec![1, 2, 3];
    let roster = Roster {
        state: &st,
        registrations: &c.l2_signers,
    };
    let auth = e
        .authorization(&roster, &(&ids, roster.pair_root().unwrap()))
        .unwrap();
    let votes = |stage: &str, msg: &[u8; 32]| {
        [1, 2, 3]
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
            .into_iter()
            .collect()
    };
    let cmd = |action| SystemOp::Threshold {
        command: Command {
            call_id: call.call_id(),
            action,
        },
    };
    let authorize = cmd(Action::AuthorizeVetKdAttempt {
        signers: ids.clone(),
        votes: votes("AuthorizeVetKdAttempt", &auth.authorization_id),
    });
    let delete = || app_tx(3, target.clone(), QvspAction::DeleteAppCollection);
    if app {
        let before = c.export_ledger_snapshot();
        next(&mut c, vec![], vec![delete()]);
        let h = c.height + 1;
        let err = c
            .execute_simplex_block_with_randao(
                alice,
                h,
                c.genesis_unix_ms + h * 2000,
                h,
                [h as u8; 32],
                Some(derive_randao_step(
                    &randao_seed,
                    &c.chain_id,
                    alice,
                    c.accounts[&alice].randao_nonce,
                )),
                vec![authorize.clone()],
                vec![],
            )
            .unwrap_err();
        assert!(err.contains("missing application collection"), "{err}");
        c.restore_ledger_snapshot(before).unwrap();
    }
    blocks.push(next(&mut c, vec![authorize], vec![]));
    let pending = c.export_ledger_snapshot();
    c.restore_ledger_snapshot(pending.clone()).unwrap();
    let mut bad_source = pending.clone();
    let rta_core::chain_kernel::QueuedThresholdSyscall::VetKdDerive {
        execution: Some(bad_execution), ..
    } = &mut bad_source.pending_syscalls[0]
    else {
        panic!("expected a pending derivation")
    };
    bad_execution.registered_hold = Some(RegisteredHold::Recovery);
    assert!(c.restore_ledger_snapshot(bad_source).is_err());
    let mut bad = pending.clone();
    bad.vetkd_masters[0].budget.pending += 1;
    assert!(c.restore_ledger_snapshot(bad).is_err());
    let d = c.pending_syscalls[0]
        .execution()
        .unwrap()
        .derivation
        .clone()
        .unwrap();
    assert_eq!((d.slot_id, d.use_index), (0, 1));
    let chain_id = c.chain_id.clone();
    let session = Session {
        chain: &chain_id,
        epoch: 1,
        sid: d.session_id,
        use_index: 1,
        slot_id: 0,
        decision: hash("VetKdDecision", &d).unwrap(),
        request: *e.context.request_digest,
        signers: &ids,
        master: &mpk,
        scope: &tag,
        identity: sub,
        ct: None,
        tpk: &tpk,
        versions: &st.pair_versions,
    };
    let (delta, _) =
        run_quorum_distributed_sample_g(&shares, &ids, d.session_id, 0, &tag, sub, &mut rng)
            .unwrap();
    let contributions: Vec<_> = ids
        .iter()
        .map(|i| {
            session
                .check_local_roots(&shares[i], &st.pairwise_seed_commitments)
                .unwrap();
            session
                .contribute(
                    &shares[i],
                    &delta,
                    &ml_dsa_65::KG::keygen_from_seed(&seeds[i]).1.into_bytes(),
                )
                .unwrap()
        })
        .collect();
    let aggregate = session.aggregate(&contributions, &keys, &anchors).unwrap();
    let identity =
        client_recover_and_verify_identity_key(&mpk, &tsk, &tag, sub, &aggregate).unwrap();
    assert_eq!(vetkd_ibe_decrypt(&mpk, &identity, &ct).unwrap(), plaintext);
    if app {
        let verified = rta_core::pq_vetkd::ValidatedVetKdMpk::try_new(mpk.clone()).unwrap();
        let envelope = verified
            .seal(&c.chain_id, scope.clone(), sub, plaintext, &mut rng)
            .unwrap();
        assert_eq!(
            verified.open(&c.chain_id, &identity, envelope).unwrap(),
            plaintext
        );
        // Release happened under a live grant. The aggregate can settle after deletion.
        blocks.push(next(&mut c, vec![], vec![delete()]));
        assert!(c.app_row(&target.key().unwrap()).is_none());
        c.restore_ledger_snapshot(c.export_ledger_snapshot())
            .unwrap();
    }
    let output_digests: BTreeMap<_, _> = contributions
        .iter()
        .map(|c| (c.node, c.claim().unwrap().output_digest))
        .collect();
    let contributions_root = ByteArray::new(hash("VetKdContributions", &contributions).unwrap());
    let sig_hash = hash(
        "VetKdAggregatedReceipt",
        &(&d, contributions_root, &output_digests, &aggregate),
    )
    .unwrap();
    blocks.push(next(
        &mut c,
        vec![cmd(Action::DeliverVetKdReceipt {
            derivation: VetKdAggregatedReceipt {
                aggregate,
                contributions_root,
                output_digests,
                witnesses: votes("VetKdAggregatedReceipt", &sig_hash),
            },
        })],
        vec![],
    ));
    assert!(c.pending_syscalls.is_empty());
    if beacon {
        // Settlement restored the entire unused hold and opened the original seed under K1.
        assert_eq!(c.threshold_accounting, k0);
        let budget1 = &c.vetkd_masters[&key].budget;
        assert_eq!(
            (budget1.used, budget1.pending, budget1.scheduled),
            (1, 0, budget.scheduled - 5)
        );
        let BeaconNamespaceEntry::StrongBeacon {
            strong_beacon: settled,
        } = &c.beacon_entries[&rta_core::state_delta::beacon_round_state_key(1)]
        else {
            panic!("missing round")
        };
        let settled = settled.clone();
        assert_eq!(settled.master_key_id, Some(key.into()));
        assert_eq!(settled.contributor_count, 1);
        assert!(!settled.weak && settled.slashed_contributors.is_empty());
        assert!(c.beacon_buffer.is_empty());
        let digest = c.latest_strong_beacon;
        let end = c.v8_state_root();
        c.restore_ledger_snapshot(start.clone()).unwrap();
        let old_head = c.latest_strong_beacon;
        for block in &blocks {
            c.replay_simplex_block(block).unwrap();
            assert_eq!(c.v8_state_root(), block.state_root);
        }
        c.restore_ledger_snapshot(start).unwrap();
        for block in &blocks {
            let header = if block.height == settled.resolved_height {
                block.to_standalone_simplex_header(digest, 1, Some(settled.clone()))
            } else {
                block.to_standalone_simplex_header(old_head, 0, None)
            };
            let cold = rta_core::block::StoredCanonicalBlock::from_finalized(
                header,
                block,
                "registered beacon",
            );
            c.replay_canonical_block(&cold, None).unwrap();
        }
        assert_eq!(c.v8_state_root(), end);

        // An ExtractOnly Beacon master no longer routes active rounds; retiring it
        // after sunset must succeed even while K0 has buffered seeds for round 2.
        let sign_status = |chain_id: &str, status: MasterLifecycleStatus, height: u64| {
            let digest = Chain::vetkd_master_status_transition_digest(
                chain_id, &key, status, height,
            )
            .unwrap();
            let sigs = [1, 2, 3]
                .map(|i| {
                    (
                        i,
                        ByteBuf::from(
                            ml_dsa_65::KG::keygen_from_seed(&seeds[&i])
                                .1
                                .try_sign(&digest, b"QTN-VETKD-MASTER-STATUS-SIG-V1")
                                .unwrap()
                                .to_vec(),
                        ),
                    )
                })
                .into_iter()
                .collect();
            SystemOp::TransitionVetKdMasterStatus {
                target_master_key_id: key.into(),
                new_status: status,
                height,
                readiness_signatures: sigs,
            }
        };
        let sunset_h = c.height + 2;
        let to_extract_only = sign_status(
            &c.chain_id,
            MasterLifecycleStatus::ExtractOnly {
                sunset_height: sunset_h,
            },
            c.height + 1,
        );
        next(&mut c, vec![to_extract_only], vec![]);
        assert!(c.beacon_master_for_round(2).is_none());
        let r2_scope = VetKdIdentityScope::BeaconRound { round: 2 }
            .canonical_scope_for_chain(&c.chain_id);
        let k0_seed = pq_vetkd_encrypt(&c.vetkd_mpk, &r2_scope, "seed", &[29; 32], &mut rng);
        next(
            &mut c,
            vec![SystemOp::SubmitBeaconSeed {
                round: 2,
                account: alice,
                ciphertext: k0_seed,
            }],
            vec![],
        );
        assert!(c.beacon_buffer.contains_key(&(2, alice)));
        let retire_op = sign_status(
            &c.chain_id,
            MasterLifecycleStatus::Retired {
                retired_height: sunset_h,
            },
            sunset_h,
        );
        let preflight = c.capture_beacon_op_preflight(&retire_op).unwrap();
        preflight.verify(&retire_op).unwrap();
        next(&mut c, vec![retire_op], vec![]);
        assert_eq!(
            c.vetkd_masters[&key].status,
            MasterLifecycleStatus::Retired {
                retired_height: sunset_h,
            }
        );
        assert!(c.beacon_buffer.contains_key(&(2, alice)));
        return;
    }
    let (derivation_anchor, aggregate_digest) = c
        .threshold_history
        .iter()
        .find_map(|(_, record)| match &record.body {
            rta_core::threshold_history::EvidenceRecord::VetKdDelivery {
                derivation_anchor,
                aggregate_digest,
                ..
            } => Some((*derivation_anchor, *aggregate_digest)),
            _ => None,
        })
        .unwrap();
    let rta_core::chain_kernel::ThresholdSyscallReceipt::VetKdDerived {
        aggregated_share,
        delivery_epoch: Some(delivery_epoch),
        ..
    } = &c.completed_receipts[&call.call_id()]
    else {
        panic!("expected a delivered key")
    };
    assert_eq!(delivery_epoch.master_key_id, d.attempt.order.key_id);
    assert_eq!(delivery_epoch.epoch, d.attempt.exec_epoch);
    assert_eq!(delivery_epoch.roster_root, d.attempt.roster_root);
    assert_eq!((delivery_epoch.threshold, delivery_epoch.members), (3, 4));
    let input = rta_core::pq_vetkd::protocol::ShareInput::from_call(&call, &d).unwrap();
    assert_eq!(
        rta_core::threshold_history::verify_vetkd_invalid_delivery_refund_proof(
            &c.chain_id,
            c.height,
            &c.threshold_history,
            derivation_anchor,
            aggregate_digest,
            &c.vetkd_mpk,
            &input,
            aggregated_share,
            &tsk.to_cbor_bytes().unwrap(),
        )
        .unwrap_err(),
        "VETKD_DELIVERED_AGGREGATE_IS_VALID",
    );
    assert_eq!(c.threshold_accounting, k0);
    let b = &c.vetkd_masters[&key].budget;
    if app {
        assert_eq!((b.used, b.pending, b.pending_new), (1, 0, 0));
        assert!(!c
            .beacon_entries
            .contains_key(&timelock_utc_key_scoped_state_key(&key, tau)));
        let delivery_anchor = rta_core::threshold_history::vetkd_delivery_anchor_id(
            derivation_anchor,
            contributions_root,
        )
        .unwrap();
        let challenge = sign_passkey_tx(
            alice,
            "alice",
            4,
            SystemPrimitivePayload::ChallengeDeliveredVetKd { delivery_anchor },
            Some(&sk),
            None,
        );
        blocks.push(next(&mut c, vec![], vec![challenge]));
        assert!(c
            .threshold_history
            .open_vetkd_challenge_ids()
            .any(|id| id == &delivery_anchor));

        // Any proof may slash and close the challenge, so a proposal takes one dispute op per
        // delivery: a second one used to fail at settlement and stall block production.
        let decision = hash("VetKdDecision", &d).unwrap();
        let mut prove = |i: u32| {
            let sk = ml_dsa_65::KG::keygen_from_seed(&seeds[&i]).1.into_bytes();
            let proof = session
                .prove_dispute_contribution(&shares[&i], &delta, &sk, &mut rng)
                .unwrap();
            (proof, sk)
        };
        let (honest, _) = prove(1);
        let (mut forged, forged_sk) = prove(2);
        forged.proof[0] ^= 1;
        let claim = forged.claim().unwrap();
        forged.signature = sign_threshold_vote(
            2,
            "VetKdShare",
            &claim.message(decision, d.session_id, d.use_index).unwrap(),
            &forged_sk,
        )
        .unwrap();
        let op = |contribution| SystemOp::SubmitVetKdDisputeProof {
            delivery_anchor,
            share_input: input.clone(),
            contribution,
        };
        let before = c.export_ledger_snapshot();
        let h = c.height + 1;
        let randao = derive_randao_step(
            &randao_seed,
            &c.chain_id,
            alice,
            c.accounts[&alice].randao_nonce,
        );
        let outcome = c
            .prepare_simplex_block_filtered_with_randao(
                alice,
                h,
                c.genesis_unix_ms + h * 2000,
                h,
                [h as u8; 32],
                Some(randao),
                vec![op(forged), op(honest)],
                vec![],
                vec![],
                vec![],
                false,
            )
            .unwrap();
        let rejected: Vec<_> = outcome
            .rejected_pre_sys_op_errors
            .iter()
            .map(|(_, e)| e.as_str())
            .collect();
        assert_eq!(rejected, ["DEFER_VETKD_DISPUTE_CONFLICT"]);
        c.restore_ledger_snapshot(before).unwrap();
    } else {
        assert_eq!(
            (b.used, b.pending, b.scheduled, b.retry_pool),
            (1, 0, budget.scheduled - 1, budget.retry_pool)
        );
        let archive = &c.beacon_entries[&timelock_utc_key_scoped_state_key(&key, tau)];
        let BeaconNamespaceEntry::PublicTimelockKey { timelock_key } = archive else {
            panic!("missing archive")
        };
        assert_eq!(timelock_key.master_key_id, Some(key.into()));
        assert_eq!(
            timelock_key.packed_sk_cbor.as_slice(),
            identity.to_compact_cbor_bytes().unwrap()
        );
        assert!(!c.beacon_entries.contains_key(&timelock_utc_state_key(tau)));
    }
    let anchor = c.export_genesis_static_anchor();
    let final_root = c.v8_state_root();
    c.restore_from_state_entries(
        &anchor,
        c.last_block_header_hash,
        c.build_standalone_v8_kv_map().unwrap(),
    )
    .unwrap();
    assert_eq!(c.v8_state_root(), final_root);
    c.restore_ledger_snapshot(start.clone()).unwrap();
    for block in &blocks {
        c.replay_simplex_block(block).unwrap();
        assert_eq!(c.v8_state_root(), block.state_root);
    }
    c.restore_ledger_snapshot(start).unwrap();
    for block in &blocks {
        let header = block.to_standalone_simplex_header(c.latest_strong_beacon, 0, None);
        let cold = rta_core::block::StoredCanonicalBlock::from_finalized(
            header,
            block,
            "registered master",
        );
        c.replay_canonical_block(&cold, None).unwrap();
        assert_eq!(c.v8_state_root(), block.state_root);
    }
    // An interrupted authorized delivery must not charge another UTC instant's scheduled reserve.
    c.restore_ledger_snapshot(pending).unwrap();
    let expiry = c.pending_syscalls[0]
        .execution()
        .unwrap()
        .context
        .expires_at_height;
    while c.height < expiry {
        next(&mut c, vec![], vec![]);
    }
    assert!(c.pending_syscalls.is_empty());
    if app {
        assert_eq!(c.accounts[&alice].received_gas, 40);
        assert_eq!(c.vetkd_masters[&key].budget.pending, 0);
        return;
    }
    assert!(c
        .beacon_entries
        .contains_key(&rta_core::state_delta::spent_pulse_state_key(&key, tau)));
    let retry = sign_passkey_tx(
        alice,
        "alice",
        2,
        SystemPrimitivePayload::DeriveVetKdByKey {
            app_read_deps: vec![],
            master_key_id: key.into(),
            scope,
            sub_identity: "public".into(),
            transport: TransportKeyRef::PublicDeterministic,
        },
        Some(&sk),
        None,
    );
    next(&mut c, vec![], vec![retry]);
    assert_eq!(
        c.pending_syscalls[0].execution().unwrap().registered_hold,
        Some(RegisteredHold::Free)
    );
    assert_eq!(c.vetkd_masters[&key].budget.scheduled, budget.scheduled - 1);
}
