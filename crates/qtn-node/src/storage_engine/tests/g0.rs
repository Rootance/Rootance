//! The first indexed block replaces DELEG bytes in place and adds STKCP.
use super::*;
use qtn_core::qvsp::{
    self, AppValue, CollectionRef, GovernanceAction as Act, GovernanceCommand as Cmd,
    GovernanceProposal, NamespaceOwner, QvspAction, QvspRequest,
};
use qtn_core::stake::*;

#[test]
fn qvsp_g0_qmdb_cutover_proofs_and_restart() {
    check_restart(false, false);
}

#[test]
fn qvsp_g1_qmdb_native_escrow_ballot_and_checkpoint_restart() {
    check_restart(true, false);
}

#[test]
fn qvsp_g2_qmdb_system_proposal_and_council_restart() {
    check_restart(false, true);
}

fn check_restart(g1: bool, g2: bool) {
    deterministic::Runner::seeded(0x90DB_C004).start(|context| async move {
        let mut chain = make_small_chain(50);
        let mut users = vec![];
        let mut mapping = StakeMapping::default();
        for i in 1..=if g2 { 6 } else { 2 } {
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
        let mut s = chain.export_ledger_snapshot();
        s.pending_system_ops.clear();
        s.schedule_qvsp(1).unwrap();
        s.schedule_qvsp_q1(1).unwrap();
        if g1 || g2 {
            s.schedule_qvsp_g1(1).unwrap();
        }
        if g2 {
            s.schedule_qvsp_g2(1, d, users[5].0, std::array::from_fn(|i| users[i].0), 500)
                .unwrap();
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
        let mut store = QtnStorageEngine::open_simulation(context.child("g0"), "g0")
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
            let g = chain.qvsp_economics().unwrap().g2.unwrap();
            let action = Act::System {
                system_action: Box::new(qvsp::SystemGovAction::UpdateProtocolParams {
                    target_gas_per_window: None,
                    storage_bond_bytes_per_gas: Some(64),
                    beacon_window_slots: None,
                }),
            };
            txs.push(sign(
                3,
                SystemPrimitivePayload::Qvsp {
                    request: Box::new(QvspRequest {
                        target: g.config(),
                        projection: Default::default(),
                        read_collections: vec![],
                        max_debit_gas: 500,
                        action: QvspAction::GovernanceV1 {
                            command: Box::new(Cmd::SubmitGovernanceProposal {
                                proposal_id: 1,
                                action: Box::new(action),
                                deposit_gas: 200,
                            }),
                        },
                    }),
                },
            ));
        }
        let owner = NamespaceOwner::Account { owner_account: d };
        let proposal_key =
            qvsp::app_record_state_key(&owner, "dao-proposals", 0, &1u64.to_be_bytes()).unwrap();
        let ballot_key = qvsp::app_record_state_key(
            &owner,
            "dao-ballots",
            0,
            &qvsp::governance_ballot_key(1, d, qvsp::VoteRole::Delegator { validator: v }),
        )
        .unwrap();
        if g1 {
            let command = |nonce, id, cmd| {
                sign(
                    nonce,
                    SystemPrimitivePayload::Qvsp {
                        request: Box::new(QvspRequest {
                            target: CollectionRef {
                                ns_owner: owner.clone(),
                                collection_slug: "dao-config".into(),
                                expected_instance_id: id,
                                expected_policy_seq: id,
                            },
                            action: QvspAction::GovernanceV1 {
                                command: Box::new(cmd),
                            },
                            projection: Default::default(),
                            read_collections: vec![],
                            max_debit_gas: 300,
                        }),
                    },
                )
            };
            let cfg = qvsp::GovernanceModuleConfig {
                weight_source: qvsp::VoteWeightSource::NativeL1MatureStake,
                permissions_mask: qvsp::GOV_SIGNAL,
                allowed_target_collections: vec![],
                max_spend_per_proposal_uqtn: 0,
                proposer_guard: qvsp::VerifyGuard::owner(d),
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
            let proposal = qvsp::ProposalRef {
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
                        role: qvsp::VoteRole::Delegator { validator: v },
                        choice: qvsp::VoteChoice::Yes,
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
        let reopened = QtnStorageEngine::open_simulation(context.child("g0_reopen"), "g0")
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
            let q = restored.qvsp_economics().unwrap();
            let g = q.g2.unwrap();
            assert_eq!(q.locked_governance_gas_supply, 200);
            for (slug, key) in [
                ("proposals", &1u64.to_be_bytes()[..]),
                (qvsp::COUNCIL, qvsp::CONFIG_KEY),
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
                    .qvsp_economics()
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
