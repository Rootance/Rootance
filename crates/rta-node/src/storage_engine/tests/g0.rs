//! The first indexed block replaces DELEG bytes in place and adds STKCP.
use super::*;
use rta_core::records::{
    self, AppValue, CollectionRef, GovernanceAction as Act, GovernanceCommand as Cmd,
    GovernanceProposal, NamespaceOwner, RecordAction, RecordRequest,
};
use rta_core::stake::*;

#[test]
fn records_g0_qmdb_cutover_proofs_and_restart() {
    check_restart(0);
}

#[test]
fn records_g1_qmdb_native_escrow_ballot_and_checkpoint_restart() {
    check_restart(1);
}

#[test]
fn records_g2_qmdb_system_proposal_and_council_restart() {
    check_restart(2);
}

#[test]
fn records_g3_qmdb_recovers_pulse_escrow_and_reservation() {
    check_restart(3);
}

fn check_restart(wave: u8) {
    let (g1, g2, g3) = (wave == 1, wave >= 2, wave == 3);
    deterministic::Runner::seeded(0x90DB_C004).start(|context| async move {
        let mut chain = make_small_chain(50);
        let mut users = vec![];
        let mut mapping = StakeMapping::default();
        for i in 1..=if g3 {
            9
        } else if g2 {
            6
        } else {
            2
        } {
            let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&[i; 32]);
            let alg = CosePasskeyAlg::MlDsa65PostQuantum;
            let bytes = pk.into_bytes();
            let account = derive_account_id(alg, &bytes, 0);
            chain
                .apply_system_op(SystemOp::RegisterAccount {
                    account,
                    add_bond_uqtn: 100 * MICRO_QTN,
                    add_liquid_uqtn: 500 * MICRO_QTN,
                    credential: PasskeyCredential {
                        cred_id: "g0".into(),
                        alg,
                        public_key_bytes: bytes.to_vec().into(),
                        webauthn_rp_id_sha256: None,
                    },
                    derivation_nonce: 0,
                    pq_lock: true,
                })
                .unwrap();
            users.push((account, sk));
            mapping.accounts.insert(
                account,
                StakeSources {
                    l1_self: 100 * MICRO_QTN,
                    ..Default::default()
                },
            );
        }
        let (d, v) = (users[0].0, users[1].0);
        if g2 {
            chain
                .apply_system_op(SystemOp::FaucetCredit {
                    account: d,
                    opening: None,
                    add_bond_uqtn: 0,
                    add_liquid_uqtn: 0,
                    add_gas: 4000,
                })
                .unwrap();
        }
        if g3 {
            chain.genesis_unix_ms = 1;
            chain.last_block_timestamp_ms = 1;
            chain.beacon_window_slots = 0;
            chain.beacon_window_blocks = 0;
        }
        let mut s = chain.export_ledger_snapshot();
        s.pending_system_ops.clear();
        s.schedule_records(1).unwrap();
        s.schedule_records_q1(1).unwrap();
        if g1 || g2 {
            s.schedule_records_g1(1).unwrap();
        }
        if g2 {
            s.schedule_records_g2(1, d, users[5].0, std::array::from_fn(|i| users[i].0), 500)
                .unwrap();
        }
        if g3 {
            use rta_core::{
                pq_tkd::{
                    lifecycle::{MasterBudget, MasterLifecycleStatus, Purpose},
                    run_pq_tkd_dkg_with_rho,
                },
                state_delta::{TkdDirectoryEntry, TkdDirectorySummary, TkdMasterRecord},
            };
            s.schedule_records_g3(1, [users[6].0, users[7].0, users[8].0])
                .unwrap();
            let mut rng = ChaCha20Rng::seed_from_u64(710);
            let (mpk, replicas) = run_pq_tkd_dkg_with_rho(
                1,
                3,
                &[1, 2, 3, 4],
                1,
                &BTreeMap::new(),
                *chain.tkd_mpk.rho_a,
                &mut rng,
            )
            .unwrap();
            let master_key_id = ByteArray::new(mpk.master_key_id().unwrap());
            let purpose = Purpose::Utc { first_year: 1970 };
            let status = MasterLifecycleStatus::Active;
            s.tkd_directory = Some(TkdDirectorySummary {
                version: 1,
                rho_a: mpk.rho_a,
                active_identity_key: None,
                entries: vec![TkdDirectoryEntry {
                    master_key_id,
                    generation: 1,
                    purpose,
                    status,
                    mpk_digest: mpk.mpk_digest,
                    activated_epoch: 1,
                }],
                planned_identity_generation: None,
                active_sharded_identity_keys: BTreeMap::new(),
            });
            let slot = rta_core::committee::ThresholdKeySlot::Tkd;
            s.committee_epochs.push((
                slot,
                rta_core::committee::CommitteeEpochState {
                    key_slot: slot,
                    epoch: 1,
                    threshold: 3,
                    public_key_bytes: cbor2::to_canonical_vec(&chain.tkd_mpk).unwrap().into(),
                    members: (1..=4).map(|i| (i, users[i as usize - 1].0)).collect(),
                    share_commitments: (1..=4).map(|i| (i, [i as u8; 32].into())).collect(),
                    transport_keys: Default::default(),
                    pending_reshare: None,
                    pairwise_seed_commitments: Default::default(),
                    pair_versions: Default::default(),
                    active_signing_disputes: Default::default(),
                },
            ));
            s.tkd_masters.push(TkdMasterRecord {
                master_key_id,
                generation: 1,
                purpose,
                status,
                mpk,
                plan_id: [3; 32].into(),
                activated_epoch: 1,
                activated_height: 1,
                budget: MasterBudget::prepare(master_key_id, purpose).unwrap(),
                anchor_commitments: replicas
                    .iter()
                    .map(|(&i, r)| (i, r.public_anchor.anchor_commitment(1, i).unwrap().into()))
                    .collect(),
                epoch_slots_used: Default::default(),
                epoch_pool_capacity: [(1, 32)].into(),
                pair_commitments: [
                    ((1, 2), [1; 32].into()),
                    ((1, 3), [2; 32].into()),
                    ((2, 3), [3; 32].into()),
                    ((1, 4), [4; 32].into()),
                    ((2, 4), [5; 32].into()),
                    ((3, 4), [6; 32].into()),
                ]
                .into(),
                prior_anchor_generations: Default::default(),
                retired_effective_height: None,
                authority: None,
            });
        }
        let owner = s.accounts.iter_mut().find(|a| a.account_id == d).unwrap();
        owner.delegated_uqtn = 100;
        owner.liquid_uqtn -= 100;
        s.delegations.push((d, v, 100));
        mapping.edge_history.insert((d, v), Default::default());
        let id = WindowId {
            instance: 2,
            proposal: 3,
        };
        mapping.observations.push(Observation {
            id,
            created_height: 1,
            created_tx_idx: 1,
            period_ms: DAY_MS,
        });
        let audit = s.review_g0(1, &mapping).unwrap();
        s.schedule_g0(1, mapping, *audit.digest).unwrap();
        chain.restore_ledger_snapshot(s).unwrap();
        let mut store = StorageEngine::open_simulation(context.child("g0"), "g0")
            .await
            .unwrap();
        let genesis = [0x35; 32];
        store.seed_genesis_if_empty(&chain, genesis).await.unwrap();
        let sign = |nonce, p| sign_passkey_tx(d, "g0", nonce, p, Some(&users[0].1), None);
        let mut txs = vec![
            sign(
                1,
                SystemPrimitivePayload::BurnQtnForGas {
                    recipient: d,
                    gas_amount: if g1 { 400 } else { 200 },
                    max_burn_uqtn: 100 * MICRO_QTN,
                },
            ),
            sign(
                2,
                SystemPrimitivePayload::UndelegateStake {
                    validator_account: v,
                    amount_uqtn: 30,
                },
            ),
        ];
        if g2 {
            let g = chain.records_economics().unwrap().g2.unwrap();
            let cmd = if g3 {
                Cmd::SubmitSealedGovernanceProposal {
                    proposal_id: 1,
                    deposit_gas: 1000,
                    action: Box::new(Act::System {
                        system_action: Box::new(records::SystemGovAction::UpdateDacmeOrBeaconRoster {
                            next_dacme_attestor_pks_digest: Some([3; 32].into()),
                            next_beacon_l1_validators: None,
                            roster_grant_ttl_ms: DAY_MS,
                        }),
                    }),
                    reservation: records::SealRequest {
                        master: chain.tkd_directory.as_ref().unwrap().entries[0].master_key_id,
                        end_secs: 604800,
                        reveal_period_ms: DAY_MS,
                        slots: 12,
                    },
                }
            } else {
                Cmd::SubmitGovernanceProposal {
                    proposal_id: 1,
                    deposit_gas: 200,
                    action: Box::new(Act::System {
                        system_action: Box::new(records::SystemGovAction::UpdateProtocolParams {
                            target_gas_per_window: None,
                            storage_bond_bytes_per_gas: Some(64),
                            beacon_window_slots: None,
                        }),
                    }),
                }
            };
            txs.push(sign(
                3,
                SystemPrimitivePayload::Records {
                    request: Box::new(RecordRequest {
                        target: g.config(),
                        projection: Default::default(),
                        read_collections: vec![],
                        max_debit_gas: if g3 { 1500 } else { 500 },
                        action: RecordAction::GovernanceV1 {
                            command: Box::new(cmd),
                        },
                    }),
                },
            ));
        }
        let owner = NamespaceOwner::Account { owner_account: d };
        let proposal_key =
            records::app_record_state_key(&owner, "dao-proposals", 0, &1u64.to_be_bytes()).unwrap();
        let ballot_key = records::app_record_state_key(
            &owner,
            "dao-ballots",
            0,
            &records::governance_ballot_key(1, d, records::VoteRole::Delegator { validator: v }),
        )
        .unwrap();
        if g1 {
            let command = |nonce, id, cmd| {
                sign(
                    nonce,
                    SystemPrimitivePayload::Records {
                        request: Box::new(RecordRequest {
                            target: CollectionRef {
                                ns_owner: owner.clone(),
                                collection_slug: "dao-config".into(),
                                expected_instance_id: id,
                                expected_policy_seq: id,
                            },
                            action: RecordAction::GovernanceV1 {
                                command: Box::new(cmd),
                            },
                            projection: Default::default(),
                            read_collections: vec![],
                            max_debit_gas: 300,
                        }),
                    },
                )
            };
            let cfg = records::GovernanceModuleConfig {
                weight_source: records::VoteWeightSource::NativeL1MatureStake,
                permissions_mask: records::GOV_SIGNAL,
                allowed_target_collections: vec![],
                max_spend_per_proposal_uqtn: 0,
                proposer_guard: records::VerifyGuard::owner(d),
                security_veto_guard: None,
                quorum_bps: 4000,
                pass_threshold_bps: 6670,
                veto_threshold_bps: 3340,
                voting_period_ms: DAY_MS,
                timelock_delay_ms: 0,
                min_proposal_deposit_gas: 17,
                allow_sealed_ballots: false,
            };
            let action = Act::Signaling {
                memo_digest: [7; 32].into(),
            };
            let proposal = records::ProposalRef {
                proposal_id: 1,
                action_digest: action.digest().unwrap().into(),
            };
            txs.truncate(1);
            txs.extend([
                command(
                    2,
                    0,
                    Cmd::InstallAppModule {
                        config: Box::new(cfg),
                        vault_bond_gas: 100,
                    },
                ),
                command(
                    3,
                    1,
                    Cmd::SubmitGovernanceProposal {
                        proposal_id: 1,
                        action: Box::new(action),
                        deposit_gas: 17,
                    },
                ),
                sign(
                    4,
                    SystemPrimitivePayload::UndelegateStake {
                        validator_account: v,
                        amount_uqtn: 30,
                    },
                ),
                command(
                    5,
                    1,
                    Cmd::CastGovernanceVote {
                        proposal,
                        role: records::VoteRole::Delegator { validator: v },
                        choice: records::VoteChoice::Yes,
                    },
                ),
            ]);
        }
        let prepared = chain
            .prepare_simplex_block(
                AccountId::GATEWAY_PROPOSER,
                1,
                2000,
                1,
                [9; 32],
                vec![],
                txs,
            )
            .unwrap();
        let (token, roots) = store
            .prepare_speculative_block(genesis, 1, prepared.state_delta())
            .await
            .unwrap();
        let (block, delta) = chain
            .finalize_prepared_simplex_block(prepared, Some(roots))
            .unwrap();
        let mut header = block.to_standalone_simplex_header([0; 32], 0, None);
        header.parent_header_log_root = ByteArray::new(store.header_log().root_hash());
        let digest = header.simplex_digest();
        store
            .register_speculative_block(token, digest, block.header_hash())
            .unwrap();
        store
            .commit_block(
                FinalizedBlockArchive {
                    ledger_block: &block,
                    simplex_digest: digest,
                    simplex_block: b"g0",
                    certificate: b"cert",
                    certified_digest: digest,
                },
                &delta,
            )
            .await
            .unwrap();
        drop(store);
        let reopened = StorageEngine::open_simulation(context.child("g0_reopen"), "g0")
            .await
            .unwrap();
        let edge = StakeObject::Edge {
            owner: d,
            validator: v,
        };
        for (key, tag) in [
            (StakeKey::Delegation(d, v), TAG_STAKE_EDGE),
            (StakeKey::Checkpoint(id, edge), TAG_STAKE_CHECKPOINT),
        ] {
            let (root, proof) = reopened.prove_state_key(&key.state_key()).await.unwrap();
            assert_eq!(<[u8; 32]>::from(root), block.state_root);
            let wire = proof.verify(&key.state_key(), &root).unwrap().unwrap();
            assert_eq!(wire[0], tag);
            assert_eq!(StakeRow::decode(wire).unwrap().key(), key);
        }
        let mut restored = make_small_chain(50);
        reopened
            .restore_chain_state(&mut restored)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(restored.v8_state_root(), chain.v8_state_root());
        if g2 {
            let q = restored.records_economics().unwrap();
            let g = q.g2.unwrap();
            assert_eq!(q.locked_governance_gas_supply, if g3 { 1050 } else { 200 });
            if g3 {
                let cap = q.reveal_capacity.unwrap();
                assert_eq!(cap.slots, 12);
                assert_eq!(cap.bytes, 12 * records::MAX_REVEAL_BYTES);
            }
            for (slug, key) in [
                ("proposals", &1u64.to_be_bytes()[..]),
                (records::COUNCIL, records::CONFIG_KEY),
            ] {
                let t = g.table(slug).unwrap();
                for k in [t.key().unwrap(), t.record_key(0, key).unwrap()] {
                    let (root, proof) = reopened.prove_state_key(&k).await.unwrap();
                    assert_eq!(<[u8; 32]>::from(root), block.state_root);
                    let v = AppValue::decode(proof.verify(&k, &root).unwrap().unwrap()).unwrap();
                    assert_eq!(restored.app_row(&k), Some(&v));
                }
            }
        }
        assert_eq!(restored.stake_at(id, edge).unwrap().mature, 100);
        assert_eq!(restored.validator_delegated_stake_uqtn(&v), 70);
        if g1 {
            let Some(AppValue::Record(row)) = restored.app_row(&proposal_key) else {
                panic!()
            };
            let p = GovernanceProposal::decode(&row.record).unwrap();
            assert_eq!(p.created_tx_idx, 2);
            assert_eq!(p.tally.yes, 100);
            assert_eq!(
                restored
                    .records_economics()
                    .unwrap()
                    .locked_governance_gas_supply,
                17
            );
            let window = p.observation().unwrap().id;
            assert_eq!(restored.stake_at(window, edge).unwrap().mature, 100);
            for key in [
                proposal_key,
                ballot_key,
                StakeKey::Checkpoint(window, edge).state_key(),
            ] {
                let (root, proof) = reopened.prove_state_key(&key).await.unwrap();
                assert_eq!(<[u8; 32]>::from(root), block.state_root);
                let raw = proof.verify(&key, &root).unwrap().unwrap();
                if let Some(expected) = restored.app_row(&key) {
                    assert_eq!(&AppValue::decode(raw).unwrap(), expected)
                } else {
                    assert_eq!(StakeRow::decode(raw).unwrap().key().state_key(), key)
                }
            }
        }
        assert_eq!(
            restored.staking_reward_balance(&d),
            chain.staking_reward_balance(&d)
        );
    });
}

#[test]
fn records_g0_approved_existing_ledger_cutover_restarts_and_withdraws_only_before_h() {
    use crate::mldsa_scheme::MlDsa65PrivateKey;
    use rta_core::p2p_node::sign_threshold_vote;
    deterministic::Runner::seeded(701).start(|context| async move {
        let mut chain = make_small_chain(40);
        let mut signers: Vec<_> = (1..=4)
            .map(|i| MlDsa65PrivateKey::from_seed_bytes([i; 32]))
            .collect();
        signers.sort_by_key(|k| *k.raw_pk_bytes());
        let validators: Vec<_> = signers.iter().map(|k| *k.raw_pk_bytes()).collect();
        let ordinary = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, &validators[0], 1);
        chain.apply_system_op(SystemOp::RegisterAccount {
            account: ordinary,
            add_bond_uqtn: 0,
            add_liquid_uqtn: MICRO_QTN,
            credential: PasskeyCredential {
                cred_id: "ordinary".into(),
                alg: CosePasskeyAlg::MlDsa65PostQuantum,
                public_key_bytes: validators[0].to_vec().into(),
                webauthn_rp_id_sha256: None,
            },
            derivation_nonce: 1,
            pq_lock: true,
        }).unwrap();
        let mut mapping = StakeMapping::default();
        for key in &validators {
            let alg = CosePasskeyAlg::MlDsa65PostQuantum;
            let account = derive_account_id(alg, key, 0);
            chain
                .apply_system_op(SystemOp::RegisterAccount {
                    account,
                    add_bond_uqtn: 20 * MICRO_QTN,
                    add_liquid_uqtn: 0,
                    credential: PasskeyCredential {
                        cred_id: "validator".into(),
                        alg,
                        public_key_bytes: key.to_vec().into(),
                        webauthn_rp_id_sha256: None,
                    },
                    derivation_nonce: 0,
                    pq_lock: true,
                })
                .unwrap();
            mapping.accounts.insert(
                account,
                StakeSources {
                    l1_self: 20 * MICRO_QTN,
                    ..Default::default()
                },
            );
        }
        chain.pending_system_ops.clear();
        let genesis = [37; 32];
        let mut store = StorageEngine::open_simulation(context.child("initial"), "upgrade")
            .await
            .unwrap();
        store.seed_genesis_if_empty(&chain, genesis).await.unwrap();
        let original = chain.export_genesis_static_anchor();
        let mut parent = genesis;
        let mut approved = None;
        let mut paged_cutover = None;
        for h in [1, 2] {
            let prepared = chain
                .prepare_simplex_block(
                    AccountId::GATEWAY_PROPOSER,
                    h,
                    h * 2000,
                    h,
                    [9; 32],
                    vec![],
                    vec![],
                )
                .unwrap();
            let (token, roots) = store
                .prepare_speculative_block(parent, h, prepared.state_delta())
                .await
                .unwrap();
            let (block, delta) = chain
                .finalize_prepared_simplex_block(prepared, Some(roots))
                .unwrap();
            let mut header = block.to_standalone_simplex_header([0; 32], 0, None);
            header.parent_header_log_root = ByteArray::new(store.header_log().root_hash());
            let digest = header.simplex_digest();
            store
                .register_speculative_block(token, digest, block.header_hash())
                .unwrap();
            store
                .commit_block(
                    FinalizedBlockArchive {
                        ledger_block: &block,
                        simplex_digest: digest,
                        simplex_block: b"g0",
                        certificate: b"cert",
                        certified_digest: digest,
                    },
                    &delta,
                )
                .await
                .unwrap();
            parent = digest;
            if h == 1 {
                let mut snap = chain.export_ledger_snapshot();
                let audit = snap.review_g0(2, &mapping).unwrap();
                snap.schedule_g0(2, mapping.clone(), *audit.digest).unwrap();
                let mut envelope = G0Approval {
                    genesis: genesis.into(),
                    plan: *snap.g0_cutover.unwrap(),
                    votes: Default::default(),
                };
                let id = envelope.digest().unwrap();
                for (i, sk) in signers.iter().take(3).enumerate() {
                    let voter = i as u32 + 1;
                    envelope.votes.insert(
                        voter,
                        sign_threshold_vote(voter, G0Approval::PURPOSE, &id, sk.raw_sk_bytes())
                            .unwrap(),
                    );
                }
                let bytes = cbor2::to_canonical_vec(&envelope).unwrap();
                let mut invalid = envelope.clone();
                invalid.votes.remove(&2);
                let bad = cbor2::to_canonical_vec(&invalid).unwrap();
                assert!(store
                    .restore_validator_state(&mut chain, genesis, &validators, Some(&bad), None)
                    .await
                    .is_err());
                assert!(store
                    .restore_validator_state(&mut chain, [8; 32], &validators, Some(&bytes), None)
                    .await
                    .is_err());
                assert!(store.restore_chain_state(&mut chain).await.is_ok());
                let root = chain.v8_state_root();
                store
                    .restore_validator_state(&mut chain, genesis, &validators, Some(&bytes), None)
                    .await
                    .unwrap();
                assert_eq!(chain.v8_state_root(), root);
                assert!(store
                    .restore_validator_state(&mut chain, genesis, &validators, None, Some([0; 32]))
                    .await
                    .is_err());
                store
                    .restore_validator_state(&mut chain, genesis, &validators, None, Some(id))
                    .await
                    .unwrap();
                assert!(chain.export_ledger_snapshot().g0_cutover.is_none());
                store
                    .restore_validator_state(&mut chain, genesis, &validators, Some(&bytes), None)
                    .await
                    .unwrap();
                drop(store);
                store = StorageEngine::open_simulation(context.child("parent"), "upgrade")
                    .await
                    .unwrap();
                store.check_genesis(&genesis, &original).unwrap();
                store
                    .restore_validator_state(&mut chain, genesis, &validators, None, None)
                    .await
                    .unwrap();
                assert_eq!(chain.v8_state_root(), root);
                approved = Some(id);

                let mut paged = Box::new(make_small_chain(40));
                store.restore_validator_state_paged(
                    &mut paged, genesis, &validators, None, None, 2048, true, false,
                ).await.unwrap();
                let pf = chain.build_in_memory_strict_prefetch_view(
                    AccountId::GATEWAY_PROPOSER, 4000, &[], &[], true,
                );
                let prepared = paged.prepare_simplex_block_speculative_with_randao_mode_hints_and_prefetch(
                    AccountId::GATEWAY_PROPOSER, 2, 4000, 2, [9; 32], None,
                    vec![], vec![], None, Some(&pf), false, false, None,
                ).unwrap();
                paged_cutover = Some((paged, prepared));
            } else {
                let (mut paged, prepared) = paged_cutover.take().unwrap();
                let (paged_block, paged_delta) = prepared.seal_standalone(&paged.chain_id, Some(roots)).unwrap();
                assert_eq!(paged_delta.to_kv_writes().unwrap(), delta.to_kv_writes().unwrap());
                assert_eq!(paged_block.header_hash(), block.header_hash());
                assert!(paged_delta.accounts[&ordinary].as_ref().unwrap().stake_sheet.is_some());
                paged.commit_finalized_state_delta(&paged_delta, block.header_hash(), block.to_summary("cutover")).unwrap();
                assert_eq!(paged.resident_non_staker_account_count(), 0);
                assert_eq!(paged.paged_cache_ref().unwrap().total_paged_accounts, 1);
            }
        }
        drop(store);
        let mut store = StorageEngine::open_simulation(context.child("active"), "upgrade")
            .await
            .unwrap();
        let mut restored = make_small_chain(40);
        assert!(store
            .restore_validator_state(&mut restored, genesis, &validators, None, approved)
            .await
            .is_err());
        store
            .restore_validator_state(&mut restored, genesis, &validators, None, None)
            .await
            .unwrap();
        assert_eq!(restored.v8_state_root(), chain.v8_state_root());
        assert_eq!(
            restored
                .staking_rewards
                .g0
                .as_ref()
                .unwrap()
                .activation_height,
            2
        );
        store.check_genesis(&genesis, &original).unwrap();

        // 1. After an abrupt crash (`drop(store)` without `flush_head` at non-multiple-of-16 height 2),
        //    `restore_validator_state_paged` safely rebuilds and flushes `PersistedPagedCoreIndex`.
        let mut restored_paged = Box::new(make_small_chain(40));
        let (paged_anchor, _) = store
            .restore_validator_state_paged(
                &mut restored_paged,
                genesis,
                &validators,
                None,
                None,
                2048,
                true,
                false,
            )
            .await
            .unwrap();
        assert_eq!(
            paged_anchor.unwrap().state_root.as_slice(),
            &<[u8; 32]>::from(store.state_root())
        );
        assert_eq!(restored_paged.resident_non_staker_account_count(), 0);
        assert_eq!(
            restored_paged.paged_cache_ref().unwrap().total_paged_accounts,
            1
        );
        assert_eq!(
            restored_paged.paged_cache_ref().unwrap().total_stake_rows,
            restored.resident_unpaged_row_counts().1
        );
    });
}

#[test]
fn rfc005_paged_and_stateless_g0_cutover_live_from_genesis_without_restart() {
    std::thread::Builder::new()
        .name("g0-paged-stateless".into())
        .stack_size(16 * 1024 * 1024)
        .spawn(|| {
            use crate::mldsa_scheme::MlDsa65PrivateKey;
            use crate::stateless_witness::StatelessWitnessValidator;
            use rta_core::block::StoredCanonicalBlock;
            deterministic::Runner::seeded(702).start(|context| async move {
        let mut chain = make_small_chain(41);
        let mut signers: Vec<_> = (1..=4)
            .map(|i| MlDsa65PrivateKey::from_seed_bytes([i + 10; 32]))
            .collect();
        signers.sort_by_key(|k| *k.raw_pk_bytes());
        let validators: Vec<_> = signers.iter().map(|k| *k.raw_pk_bytes()).collect();
        let ordinary_sk = signers[0].clone();
        let ordinary_pk = *ordinary_sk.raw_pk_bytes();
        let ordinary = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, &ordinary_pk, 1);
        chain
            .apply_system_op(SystemOp::RegisterAccount {
                account: ordinary,
                add_bond_uqtn: 0,
                add_liquid_uqtn: MICRO_QTN,
                credential: PasskeyCredential {
                    cred_id: "ordinary".into(),
                    alg: CosePasskeyAlg::MlDsa65PostQuantum,
                    public_key_bytes: ordinary_pk.to_vec().into(),
                    webauthn_rp_id_sha256: None,
                },
                derivation_nonce: 1,
                pq_lock: true,
            })
            .unwrap();
        chain
            .apply_system_op(SystemOp::FaucetCredit {
                account: ordinary,
                opening: None,
                add_bond_uqtn: 0,
                add_liquid_uqtn: 0,
                add_gas: 20,
            })
            .unwrap();
        let mut mapping = StakeMapping::default();
        for key in &validators {
            let alg = CosePasskeyAlg::MlDsa65PostQuantum;
            let account = derive_account_id(alg, key, 0);
            chain
                .apply_system_op(SystemOp::RegisterAccount {
                    account,
                    add_bond_uqtn: 20 * MICRO_QTN,
                    add_liquid_uqtn: 0,
                    credential: PasskeyCredential {
                        cred_id: "validator".into(),
                        alg,
                        public_key_bytes: key.to_vec().into(),
                        webauthn_rp_id_sha256: None,
                    },
                    derivation_nonce: 0,
                    pq_lock: true,
                })
                .unwrap();
            mapping.accounts.insert(
                account,
                StakeSources {
                    l1_self: 20 * MICRO_QTN,
                    ..Default::default()
                },
            );
        }
        chain.pending_system_ops.clear();
        // Genesis-scheduled `G0` activates at `H = 1` (`0 + 1 == 1`).
        let mut snap = chain.export_ledger_snapshot();
        let audit = snap.review_g0(1, &mapping).unwrap();
        snap.schedule_g0(1, mapping, *audit.digest).unwrap();
        chain.restore_ledger_snapshot(snap.clone()).unwrap();

        let genesis = [38; 32];
        let mut store = StorageEngine::open_simulation(context.child("prover"), "g0-live")
            .await
            .unwrap();
        let gen_anchor = store.seed_genesis_if_empty(&chain, genesis).await.unwrap();

        // Boot BOTH a live paged validator (`restore_chain_paged` at height 0 < 1, which also
        // persists the pre-G0 `PersistedPagedCoreIndex` snapshot!) AND a zero-index
        // `StatelessWitnessValidator` at height 0, then drive BOTH live across block 1 (G0 cutover)
        // and block 2 (post-G0 paged ordinary account transaction)!
        let mut live_paged = Box::new(make_small_chain(41));
        store
            .restore_chain_paged(&mut live_paged, 2048, true, false)
            .await
            .unwrap();
        assert!(live_paged.accounts.contains_key(&ordinary));
        assert_eq!(live_paged.paged_cache_ref().unwrap().total_paged_accounts, 0);

        let mut stateless_genesis = Box::new(make_small_chain(41));
        stateless_genesis.restore_ledger_snapshot(snap).unwrap();
        let mut stateless = StatelessWitnessValidator::open_simulation(
            context.child("stateless"),
            "g0-stateless",
            stateless_genesis,
            *gen_anchor.state_root,
        )
        .await
        .unwrap();

        let mut parent = genesis;
        for h in [1u64, 2] {
            let txs = if h == 2 {
                let kp = fips204::ml_dsa_65::PrivateKey::try_from_bytes(*ordinary_sk.raw_sk_bytes())
                    .unwrap();
                vec![rta_core::chain_kernel::sign_passkey_tx_for_chain(
                    &chain.chain_id,
                    ordinary,
                    "ordinary",
                    1,
                    rta_core::chain_kernel::SystemPrimitivePayload::AnchorTimestampDigest {
                        digest: ByteArray::new([0x5A; 32]),
                    },
                    Some(&kp),
                    None,
                )]
            } else {
                vec![]
            };
            let ts = h * 2_000;
            let pf = chain.build_in_memory_strict_prefetch_view(
                AccountId::GATEWAY_PROPOSER,
                ts,
                &txs,
                &[],
                true,
            );
            let paged_prep = live_paged
                .prepare_simplex_block_speculative_with_randao_mode_hints_and_prefetch(
                    AccountId::GATEWAY_PROPOSER,
                    h,
                    ts,
                    h,
                    [h as u8; 32],
                    None,
                    vec![],
                    txs.clone(),
                    None,
                    Some(&pf),
                    false,
                    false,
                    None,
                )
                .unwrap();
            let (token, roots) = store
                .prepare_speculative_block(parent, h, paged_prep.state_delta())
                .await
                .unwrap();
            let (paged_blk, paged_delta) = paged_prep
                .seal_standalone(&live_paged.chain_id, Some(roots))
                .unwrap();
            let mut header = paged_blk.to_standalone_simplex_header(parent, h - 1, None);
            header.parent_header_log_root = ByteArray::new(store.header_log().root_hash());
            let digest = header.simplex_digest();
            let canonical =
                StoredCanonicalBlock::from_finalized(header, &paged_blk, "g0");
            let witness = store
                .build_stateless_block_witness(&chain, &canonical)
                .await
                .unwrap();
            let (verified_blk, _) = stateless
                .verify_and_apply_block(&witness, &canonical, roots)
                .await
                .unwrap();
            assert_eq!(verified_blk.header_hash(), paged_blk.header_hash());

            let full_prep = chain
                .prepare_simplex_block(
                    AccountId::GATEWAY_PROPOSER,
                    h,
                    ts,
                    h,
                    [h as u8; 32],
                    vec![],
                    txs,
                )
                .unwrap();
            assert_eq!(
                paged_delta.to_kv_writes().unwrap(),
                full_prep.state_delta().to_kv_writes().unwrap()
            );
            let (block, delta) = chain
                .finalize_prepared_simplex_block(full_prep, Some(roots))
                .unwrap();
            assert_eq!(paged_blk.header_hash(), block.header_hash());
            live_paged
                .commit_finalized_state_delta(&paged_delta, block.header_hash(), block.to_summary("g0"))
                .unwrap();
            store
                .register_speculative_block(token, digest, block.header_hash())
                .unwrap();
            store
                .commit_block(
                    FinalizedBlockArchive {
                        ledger_block: &block,
                        simplex_digest: digest,
                        simplex_block: b"g0-live",
                        certificate: b"cert",
                        certified_digest: digest,
                    },
                    &delta,
                )
                .await
                .unwrap();
            parent = digest;

            assert_eq!(live_paged.resident_non_staker_account_count(), 0);
            assert_eq!(live_paged.paged_cache_ref().unwrap().total_paged_accounts, 1);
            assert_eq!(stateless.chain().resident_non_staker_account_count(), 0);
            assert_eq!(
                stateless.chain().paged_cache_ref().unwrap().total_paged_accounts,
                1
            );
        }

        // Flush `paged_index_journal` + `HeadMeta` (just as idle `spawn_qmdb_committer` does) and
        // prove cold paged reopen across `H - 1 -> H -> H + 1` hits `used_fast_index == true`
        // with exact `total_paged_accounts` and `total_stake_rows`!
        store.flush_head().await.unwrap();
        store.sync().await.unwrap();
        drop(store);
        let mut reopened = StorageEngine::open_simulation(context.child("reopen"), "g0-live")
            .await
            .unwrap();
        let mut cold_paged = Box::new(make_small_chain(41));
        let (_, used_fast) = reopened
            .restore_chain_paged(&mut cold_paged, 2048, true, false)
            .await
            .unwrap();
        assert!(used_fast, "flushed post-G0 store must fast-restore from paged_index_journal");
        assert_eq!(cold_paged.resident_non_staker_account_count(), 0);
        assert_eq!(cold_paged.paged_cache_ref().unwrap().total_paged_accounts, 1);
        assert_eq!(
            cold_paged.paged_cache_ref().unwrap().total_stake_rows,
            chain.resident_unpaged_row_counts().1
        );
            });
        })
        .unwrap()
        .join()
        .unwrap();
}
