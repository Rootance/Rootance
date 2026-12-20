//! The first indexed block replaces DELEG bytes in place and adds STKCP.
use super::*;
use qtn_core::stake::*;

#[test]
fn qvsp_g0_qmdb_cutover_proofs_and_restart() {
    deterministic::Runner::seeded(0x90DB_C004).start(|context| async move {
        let mut chain = make_small_chain(50);
        let mut users = vec![];
        let mut mapping = StakeMapping::default();
        for i in 1..=2 {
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
        let mut s = chain.export_ledger_snapshot();
        s.pending_system_ops.clear();
        s.schedule_qvsp(1).unwrap();
        s.schedule_qvsp_q1(1).unwrap();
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
        let txs = vec![
            sign(
                1,
                SystemPrimitivePayload::BurnQtnForGas {
                    recipient: d,
                    gas_amount: 200,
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
        assert_eq!(restored.stake_at(id, edge).unwrap().mature, 100);
        assert_eq!(restored.validator_delegated_stake_uqtn(&v), 70);
        assert_eq!(
            restored.staking_reward_balance(&d),
            chain.staking_reward_balance(&d)
        );
    });
}
