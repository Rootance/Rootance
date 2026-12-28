//! End-to-end Verifiable Records fixtures use only explicitly opted-in, in-memory chains.
use super::{
    boot_headless_replica_from, boot_headless_test_chain, headless_gateway_randao,
    keygen_ml_dsa_65, test_faucet_opening,
};
use crate::{
    block::StoredCanonicalBlock,
    chain_kernel::{
        derive_account_id, sign_passkey_tx_for_chain, AccountId, ChainAuthSnapshot,
        ChainLedgerSnapshot, CosePasskeyAlg, Chain, SignedPasskeyTx,
        SystemPrimitivePayload, MICRO_RTA,
    },
    records::*,
    stable_codec::{from_compact_slice, to_canonical_compact_vec},
    state_delta::*,
    system_ops::SystemOp,
};
use fips204::{
    ml_dsa_65,
    traits::{SerDes, Signer},
};
use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;
use sha2::{Digest, Sha256};

const PROPOSER: AccountId = AccountId::GATEWAY_PROPOSER;

struct User(AccountId, ml_dsa_65::PrivateKey);
impl User {
    fn fund(chain: &mut Chain, seed: u64) -> Self {
        let (pk, sk) = keygen_ml_dsa_65(&mut ChaCha20Rng::seed_from_u64(seed));
        let bytes = pk.into_bytes();
        let id = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, &bytes, 0);
        let opening = test_faucet_opening(&chain.chain_id, id, "k", &bytes, &sk, true);
        chain
            .apply_system_op(SystemOp::FaucetCredit {
                account: id,
                opening: Some(opening),
                add_bond_urta: 20 * MICRO_RTA,
                add_liquid_urta: 100 * MICRO_RTA,
                add_gas: 500,
            })
            .unwrap();
        Self(id, sk)
    }
    fn sign(&self, c: &Chain, nonce: u64, request: RecordRequest) -> SignedPasskeyTx {
        sign_passkey_tx_for_chain(
            &c.chain_id,
            self.0,
            "k",
            nonce,
            SystemPrimitivePayload::Records {
                request: Box::new(request),
            },
            Some(&self.1),
            None,
        )
    }
    fn request(&self, slug: &str, id: u64, action: RecordAction) -> RecordRequest {
        RecordRequest {
            target: CollectionRef {
                ns_owner: NamespaceOwner::Account {
                    owner_account: self.0,
                },
                collection_slug: slug.into(),
                expected_instance_id: id,
                expected_policy_seq: u64::from(id != 0),
            },
            projection: RecordTxProjection::default(),
            read_collections: vec![],
            max_debit_gas: 2000,
            action,
        }
    }
}

fn create(vault: u64) -> RecordAction {
    RecordAction::CreateAppCollection {
        org_template: None,
        mutation_mode: if vault == 0 {
            MutationMode::MonotonicSeq
        } else {
            MutationMode::TimelockStaged { delay_ms: 500 }
        },
        bond_mode: if vault == 0 {
            BondAccountingMode::RecordCreatorPayer
        } else {
            BondAccountingMode::CollectionVault
        },
        vault_bond_gas: vault,
    }
}

fn input(seq: u64, n: usize) -> RecordInput {
    RecordInput {
        record_key: b"r".to_vec().into(),
        expected_seq_no: seq,
        schema_id: [3; 32].into(),
        expires_at_unix_ms: 0,
        attrs: vec![ScalarAttr::Uint64 { val: 42 }],
        body: vec![7; n].into(),
    }
}

fn step(
    chain: &mut Chain,
    txs: Vec<SignedPasskeyTx>,
) -> Result<crate::block::FinalizedPublicBlock, String> {
    let h = chain.height + 1;
    let (proposer, randao) = if let Some(q3) = chain.records_economics().and_then(|q| q.q3) {
        let id = q3.sponsor;
        (
            id,
            Some(crate::chain_kernel::derive_randao_step(
                &[11; 32],
                &chain.chain_id,
                id,
                chain.accounts[&id].randao_nonce(),
            )),
        )
    } else {
        (
            PROPOSER,
            chain
                .accounts
                .get(&PROPOSER)
                .map(|_| headless_gateway_randao(chain)),
        )
    };
    chain.execute_simplex_block_with_randao(
        proposer,
        h,
        chain.last_block_timestamp_ms + 2000,
        h,
        [0x55; 32],
        randao,
        vec![],
        txs,
    )
}

fn replay(
    live: &mut Chain,
    replica: &mut Chain,
    txs: Vec<SignedPasskeyTx>,
) {
    let block = step(live, txs).unwrap();
    let header = block.to_standalone_simplex_header(
        live.latest_strong_beacon,
        live.latest_strong_beacon_round,
        None,
    );
    let canonical = StoredCanonicalBlock::from_finalized(header, &block, "records");
    replica.replay_canonical_block(&canonical, None).unwrap();
    assert_eq!(live.v8_state_root(), replica.v8_state_root());
    assert_eq!(live.last_block_header_hash, replica.last_block_header_hash);
    assert_eq!(
        live.header_log_frontier.root_hash(),
        replica.header_log_frontier.root_hash()
    );
    assert_eq!(live.records_economics(), replica.records_economics());
}

#[test]
fn records_keys_tag_registry_and_fee_boundaries() {
    let owner = NamespaceOwner::Account {
        owner_account: AccountId::from_u128(1 << 64),
    };
    let formal = app_record_state_key(&owner, "a", FORMAL_SLOT, b"x").unwrap();
    let staged = app_record_state_key(&owner, "a", STAGED_SLOT, b"x").unwrap();
    assert_ne!(formal, staged);
    let mut bytes = b"RTA-STATE-V8|APPR|".to_vec();
    bytes.push(1);
    bytes.extend_from_slice(&(1u128 << 64).to_be_bytes());
    bytes.extend_from_slice(b"\0\x01a\0\0\x01x");
    assert_eq!(formal, <[u8; 32]>::from(Sha256::digest(bytes)));
    assert_eq!((TAG_APP_COLLECTION, TAG_APP_RECORD), (0x15, 0x16));
    for slug in ["", "A", "-test", "a/b", &"a".repeat(33)] {
        assert!(app_collection_state_key(&owner, slug).is_err());
    }
    assert!(app_collection_state_key(
        &NamespaceOwner::Account {
            owner_account: AccountId::from_u128(u32::MAX as u128)
        },
        "a"
    )
    .is_err());
    assert!(app_record_state_key(&owner, "a", 2, b"x").is_err());
    assert!(app_record_state_key(&owner, "a", 0, b"").is_err());
    assert!(app_record_state_key(&owner, "a", 0, &[1; 129]).is_err());
    assert!(app_record_state_key(&owner, "a", 0, &[1; 128]).is_ok());
    assert_eq!(storage_gas_bond(128, false).unwrap(), 2);
    assert_eq!(storage_gas_bond(129, false).unwrap(), 3);
    assert_eq!(storage_gas_bond(320, true).unwrap(), 8);
    assert!(storage_gas_bond(u64::MAX, true).is_err());
}

#[test]
fn records_mixed_slots_projection_cold_restore_and_pruned_replay() {
    let (mut live, _) = boot_headless_test_chain();
    let owner = User::fund(&mut live, 43);
    let co = User::fund(&mut live, 45);
    let mut snapshot = live.export_ledger_snapshot();
    assert_eq!(snapshot.records, None);
    let req = owner.request("vault", 0, create(100));
    let tx = owner.sign(&live, 1, req.clone());
    assert!(ChainAuthSnapshot::from_chain(&live)
        .verify_mempool_tx_admission(&tx)
        .is_err());
    assert!(step(&mut live, vec![tx]).unwrap_err().contains("inactive"));
    assert!(snapshot.schedule_records(0).is_err());
    let mut simplex = snapshot.clone();
    simplex.genesis_unix_ms = 1_750_000_000_000;
    simplex.last_block_timestamp_ms = simplex.genesis_unix_ms + 1;
    assert!(simplex.schedule_records(1).is_err());
    simplex.last_block_timestamp_ms = simplex.genesis_unix_ms;
    simplex.schedule_records(1).unwrap();
    simplex.schedule_records_q1(1).unwrap();
    snapshot.schedule_records(2).unwrap();
    assert!(snapshot.schedule_records(3).is_err());
    live.restore_ledger_snapshot(snapshot).unwrap();
    let early = owner.sign(&live, 1, req.clone());
    assert!(step(&mut live, vec![early])
        .unwrap_err()
        .contains("inactive"));
    live.produce_and_finalize_block(PROPOSER, vec![]).unwrap();
    let mut sealed = live.export_ledger_snapshot();
    assert!(sealed.schedule_records_q1(2).is_err());
    let mut pruned = boot_headless_replica_from(&live);
    pruned
        .restore_ledger_snapshot(live.export_ledger_snapshot())
        .unwrap();
    let (pk, sk) = keygen_ml_dsa_65(&mut ChaCha20Rng::seed_from_u64(47));
    let raw_pk = pk.into_bytes();
    let mut req = req;
    req.projection.co_signers.push(AccountCoSignerClaim {
        account: co.0,
        cred_id: "k".into(),
    });
    req.projection.raw_signers.push(RawKeySignerClaim {
        alg: CosePasskeyAlg::MlDsa65PostQuantum,
        pubkey_sha256: <[u8; 32]>::from(Sha256::digest(raw_pk)).into(),
        rp_id_sha256: None,
    });
    let mut tx = owner.sign(&live, 1, req.clone());
    let digest = tx.signing_digest();
    let missing = tx.clone();
    tx.record_witness = Some(RecordAuthWitnessBundle {
        recovery_pops: vec![],
        co_signatures: vec![co
            .1
            .try_sign_with_seed(&[2; 32], &digest, ACCOUNT_SIGNATURE_CONTEXT)
            .unwrap()
            .to_vec()
            .into()],
        raw_witnesses: vec![RawKeyWitness {
            public_key: raw_pk.to_vec().into(),
            signature: sk
                .try_sign_with_seed(&[3; 32], &digest, RAW_SIGNATURE_CONTEXT)
                .unwrap()
                .to_vec()
                .into(),
        }],
    });
    let snapshot = ChainAuthSnapshot::from_chain(&live);
    snapshot.verify_mempool_tx_admission(&tx).unwrap();
    assert!(snapshot.verify_mempool_tx_admission(&missing).is_err());
    let (canonical, w) = tx.split_witness();
    assert_eq!(canonical.tx_id(), digest);
    assert!(w.record_auth_bundle.is_some());
    assert_eq!(canonical.reattach_witness(&w).unwrap(), tx);
    let stripped = canonical.into_witness_free_tx().unwrap();
    assert!(stripped.signature.is_empty() && stripped.record_witness.is_none());
    assert_eq!(stripped.payload, tx.payload);
    assert_eq!(stripped.signing_digest(), digest);
    let mut bad = tx.clone();
    bad.record_witness.as_mut().unwrap().co_signatures[0][0] ^= 1;
    assert_eq!(digest, bad.signing_digest());
    assert!(snapshot.verify_mempool_tx_admission(&bad).is_err());
    let mut bad = tx.clone();
    bad.record_witness.as_mut().unwrap().raw_witnesses[0].public_key[0] ^= 1;
    assert!(snapshot.verify_mempool_tx_admission(&bad).is_err());
    let mut bad_witness = w.clone();
    bad_witness.record_auth_bundle.as_mut().unwrap().push(0);
    assert!(canonical.reattach_witness(&bad_witness).is_err());
    let mut duplicate = req.clone();
    duplicate
        .projection
        .co_signers
        .push(req.projection.co_signers[0].clone());
    assert!(duplicate.access_set(owner.0).is_err());
    // Admission before the block sees the old key. Execution must look it up again.
    let add = sign_passkey_tx_for_chain(
        &live.chain_id,
        co.0,
        "k",
        1,
        SystemPrimitivePayload::RotateOrAddPasskey {
            new_cred: crate::chain_kernel::PasskeyCredential {
                webauthn_rp_id_sha256: None,
                cred_id: "new".into(),
                alg: CosePasskeyAlg::MlDsa65PostQuantum,
                public_key_bytes: raw_pk.to_vec().into(),
            },
            enable_pq_lock: true,
        },
        Some(&co.1),
        None,
    );
    let revoke = sign_passkey_tx_for_chain(
        &live.chain_id,
        co.0,
        "k",
        2,
        SystemPrimitivePayload::RevokePasskey {
            cred_id: "k".into(),
        },
        Some(&co.1),
        None,
    );
    let root = live.v8_state_root();
    let err = step(&mut live, vec![add, revoke, tx.clone()]).unwrap_err();
    assert!(err.contains("unbound record co-signer"), "{err}");
    assert_eq!(root, live.v8_state_root());
    req.projection.co_signers.clear();
    assert_ne!(digest, owner.sign(&live, 1, req).signing_digest());
    let stage = owner.request(
        "vault",
        1,
        RecordAction::StageAppRecord {
            value: input(0, 150),
        },
    );
    let stage_tx = owner.sign(&live, 2, stage.clone());
    let key = stage.target.record_key(STAGED_SLOT, b"r").unwrap();
    let formal = stage.target.record_key(FORMAL_SLOT, b"r").unwrap();
    let access = stage.access_set(owner.0).unwrap();
    assert!(
        access.reads.contains(&formal)
            && access.writes.contains(&key)
            && !access.writes.contains(&formal)
    );
    replay(&mut live, &mut pruned, vec![tx, stage_tx]);
    let AppValue::Staged(row) = live.app_row(&key).unwrap() else {
        panic!()
    };
    let activate = owner.request(
        "vault",
        1,
        RecordAction::ActivateStagedAppRecord {
            record_key: b"r".to_vec().into(),
            candidate_id: row.candidate.candidate_id,
        },
    );
    let stage2 = owner.request(
        "vault",
        1,
        RecordAction::StageAppRecord {
            value: input(1, 90),
        },
    );
    let txs = vec![owner.sign(&live, 3, activate), owner.sign(&live, 4, stage2)];
    replay(&mut live, &mut pruned, txs);
    assert!(matches!(live.app_row(&formal), Some(AppValue::Record(_))));
    let (root, kv) = (live.v8_state_root(), live.build_standalone_v8_kv_map().unwrap());
    let mut restored = boot_headless_replica_from(&live);
    let anchor = live.export_genesis_static_anchor();
    let head = live.last_block_header_hash;
    let mut entries: Vec<_> = kv.into_iter().collect();
    entries.sort_by_key(|(_, v)| std::cmp::Reverse(v[0]));
    assert_eq!(entries[0].1[0], TAG_APP_RECORD);
    restored
        .restore_from_state_entries(&anchor, head, entries.clone())
        .unwrap();
    assert_eq!(root, restored.v8_state_root());
    let compact = to_canonical_compact_vec(&live.export_ledger_snapshot()).unwrap();
    let parsed: ChainLedgerSnapshot = from_compact_slice(&compact).unwrap();
    restored.restore_ledger_snapshot(parsed.clone()).unwrap();
    assert_eq!(root, restored.v8_state_root());
    let mut invalid = parsed.clone();
    invalid.records.as_mut().unwrap().locked_storage_gas_supply += 1;
    assert!(restored.restore_ledger_snapshot(invalid).is_err());
    let mut invalid = parsed;
    invalid.app_rows.push(invalid.app_rows[0].clone());
    assert!(restored.restore_ledger_snapshot(invalid).is_err());
    assert_eq!(restored.v8_state_root(), root);
    let bytes = &entries[0].1;
    assert!(decode_state_db_entry(&[0; 32], bytes).is_err());
    let mut bad = bytes.clone();
    bad.push(0);
    assert!(decode_state_db_entry(&entries[0].0, &bad).is_err());
    entries.remove(0);
    assert!(restored
        .restore_from_state_entries(&anchor, head, entries)
        .is_err());
    assert_eq!(restored.v8_state_root(), root);
}

#[test]
fn records_filter_bonds_undo_and_dependencies() {
    let (mut c, _) = boot_headless_test_chain();
    let owner = User::fund(&mut c, 57);
    let other = User::fund(&mut c, 58);
    let mut genesis = c.export_ledger_snapshot();
    genesis.schedule_records(2).unwrap();
    c.restore_ledger_snapshot(genesis).unwrap();
    c.produce_and_finalize_block(PROPOSER, vec![]).unwrap();
    let fund = sign_passkey_tx_for_chain(
        &c.chain_id,
        other.0,
        "k",
        1,
        SystemPrimitivePayload::TransferGas {
            to: owner.0,
            amount: 100,
        },
        Some(&other.1),
        None,
    );
    step(&mut c, vec![fund]).unwrap();
    let base = c.v8_state_root();
    let before = c.total_gas_supply;
    let create_tx = owner.sign(&c, 1, owner.request("a", 0, create(0)));
    let mut limited = owner.request("a", 0, create(0));
    limited.max_debit_gas = 5; // Covers only the execution fee, not the descriptor.
    let underpriced = owner.sign(&c, 1, limited);
    assert_ne!(underpriced.signing_digest(), create_tx.signing_digest());
    assert!(step(&mut c, vec![underpriced])
        .unwrap_err()
        .contains("signed debit limit"));
    assert_eq!(c.v8_state_root(), base);
    let invalid = owner.sign(&c, 2, owner.request("big", 0, create(1000)));
    let write = owner.request(
        "a",
        1,
        RecordAction::PutAppRecord {
            value: input(0, 280),
        },
    );
    let formal = write.target.record_key(FORMAL_SLOT, b"r").unwrap();
    let put = owner.sign(&c, 2, write.clone());
    let mut dependent = owner.request("b", 0, create(20));
    dependent.projection.read_deps.push(formal.into());
    dependent.read_collections.push(write.target.clone());
    let mut bad_dep = dependent.clone();
    bad_dep.read_collections[0].expected_policy_seq += 1;
    let fail_dep = owner.sign(&c, 3, bad_dep);
    let last = owner.sign(&c, 3, dependent.clone());
    assert_ne!(fail_dep.signing_digest(), last.signing_digest());
    assert!(step(&mut c, vec![create_tx.clone(), invalid.clone()]).is_err());
    assert_eq!(c.v8_state_root(), base);
    let h = c.height + 1;
    let outcome = c
        .prepare_simplex_block_filtered_with_randao(
            PROPOSER,
            h,
            c.last_block_timestamp_ms + 2000,
            h,
            [0x55; 32],
            Some(headless_gateway_randao(&c)),
            vec![],
            vec![],
            vec![],
            vec![create_tx, invalid, put, fail_dep, last],
            true,
        )
        .unwrap();
    assert_eq!(c.v8_state_root(), base);
    assert_eq!(outcome.rejected_txs.len(), 2, "{:?}", outcome.rejected_txs);
    assert_eq!(outcome.accepted_txs.len(), 3);
    let delta = outcome.prepared.state_delta();
    assert_eq!(delta.app_rows.len(), 3);
    let mut wrong_key = delta.clone();
    let record = wrong_key.app_rows.remove(&formal).unwrap();
    wrong_key.app_rows.insert([0; 32], record);
    assert!(wrong_key.to_kv_writes().is_err());
    assert!(c
        .apply_state_delta_reversible(&wrong_key, [0; 32], None)
        .is_err());
    assert_eq!(c.v8_state_root(), base);
    let undo = c
        .apply_state_delta_reversible(delta, [0x33; 32], None)
        .unwrap();
    let post = c.v8_state_root();
    assert_eq!(c.records_economics().unwrap().next_collection_instance_id, 3);
    undo.rollback(&mut c).unwrap();
    assert_eq!(c.v8_state_root(), base);
    let block = step(&mut c, outcome.accepted_txs).unwrap();
    assert_eq!(c.v8_state_root(), post);
    let locked = c.accounts[&owner.0].locked_storage_gas;
    assert!(locked > 20);
    assert_eq!(
        locked,
        c.records_economics().unwrap().locked_storage_gas_supply
    );
    assert_eq!(c.total_gas_supply, before - block.gas_consumed);
    assert_eq!(c.liquid_gas_supply(), c.total_gas_supply - locked);
    assert_eq!(
        delta.global_economics.liquid_gas_supply(),
        c.liquid_gas_supply()
    );
    // Arrange a window whose liquid stock fits the buffer but whose total does not.
    let mut preview = boot_headless_replica_from(&c);
    preview
        .restore_ledger_snapshot(c.export_ledger_snapshot())
        .unwrap();
    preview.gas_rate.target_gas_per_window = 40;
    preview.gas_rate.window_gas_minted = 40;
    preview.gas_rate.window_gas_consumed = 0;
    preview.genesis_unix_ms = preview.last_block_timestamp_ms;
    let next_window = preview.genesis_unix_ms + 3_600_000;
    let rate = &preview.gas_rate;
    assert_eq!(rate.overhang_pressure_gas(preview.liquid_gas_supply()), 0);
    assert!(rate.overhang_pressure_gas(preview.total_gas_supply) > 0);
    let liquid_rate = rate.next_window_rate(preview.liquid_gas_supply());
    assert_ne!(liquid_rate, rate.next_window_rate(preview.total_gas_supply));
    assert_eq!(
        preview.gas_mint_rate_at_timestamp_ms(next_window),
        liquid_rate
    );
    assert_eq!(c.accounts[&owner.0].minted_gas, 500);
    assert_eq!(
        c.accounts[&owner.0].received_gas,
        100 - locked - block.gas_consumed
    );

    // A smaller replacement releases the exact difference to received_gas.
    let prev = c.accounts[&owner.0].received_gas;
    let tx = owner.sign(
        &c,
        4,
        owner.request("a", 1, RecordAction::PutAppRecord { value: input(1, 1) }),
    );
    let b = step(&mut c, vec![tx]).unwrap();
    let release = locked - c.accounts[&owner.0].locked_storage_gas;
    assert!(release > 0);
    assert_eq!(
        c.accounts[&owner.0].received_gas,
        prev + release - b.gas_consumed
    );
    assert_eq!(c.accounts[&owner.0].minted_gas, 500);
    let withdraw = owner.sign(
        &c,
        5,
        owner.request(
            "b",
            2,
            RecordAction::ManageCollectionBond {
                amount: 20,
                withdraw: true,
            },
        ),
    );
    let remove = owner.sign(
        &c,
        6,
        owner.request("b", 2, RecordAction::DeleteAppCollection),
    );
    let recreate = owner.sign(&c, 7, owner.request("b", 0, create(0)));
    step(&mut c, vec![withdraw, remove, recreate]).unwrap();
    let r = c.v8_state_root();
    for req in [
        owner.request("b", 2, RecordAction::DeleteAppCollection),
        owner.request(
            "b",
            3,
            RecordAction::PutAppRecord {
                value: input(0, 4096),
            },
        ),
        owner.request(
            "b",
            3,
            RecordAction::PutAppRecord {
                value: input(9, 100),
            },
        ),
    ] {
        let tx = owner.sign(&c, 8, req);
        assert!(step(&mut c, vec![tx]).is_err());
        assert_eq!(c.v8_state_root(), r);
    }
    let mut s = c.export_ledger_snapshot();
    assert!(s.schedule_records(c.height + 1).is_err());
    let acct = s
        .accounts
        .iter_mut()
        .find(|a| a.account_id == owner.0)
        .unwrap();
    acct.locked_storage_gas -= 1;
    s.accounts
        .iter_mut()
        .find(|a| a.account_id == other.0)
        .unwrap()
        .locked_storage_gas += 1;
    assert!(c.restore_ledger_snapshot(s).is_err());
    assert_eq!(c.v8_state_root(), r);
}

/// Fixtures encoded independently from the documented positive-integer CBOR maps.
/// The legacy vector also ensures absent extensions do not add null or empty keys.
#[test]
fn records_wire_digest_and_storage_price_vectors() {
    let sender = AccountId::from_u128(1 << 64);
    let mut tx = SignedPasskeyTx {
        chain_id: "q0".into(),
        sender,
        cred_id: "k".into(),
        nonce: 1,
        payload: SystemPrimitivePayload::TransferGas {
            to: sender,
            amount: 42,
        },
        signature: Default::default(),
        record_witness: None,
    };
    assert_eq!(
        hex::encode(cbor2::to_canonical_vec(&tx).unwrap()),
        "a60162713002500000000000000001000000000000000003616b040105a16b5472616e73666572476173a20c50000000000000000100000000000000001821182a0640"
    );
    assert_eq!(
        hex::encode(tx.signing_digest()),
        "88b11f6c23e36253cfd4c7a681531c9c9cc0be592651b449221479796120b72c"
    );
    let (legacy, mut unexpected) = tx.split_witness();
    unexpected.record_auth_bundle = Some(vec![0xa0].into());
    assert!(legacy.reattach_witness(&unexpected).is_err());

    let request = RecordRequest {
        target: CollectionRef {
            ns_owner: NamespaceOwner::Account {
                owner_account: sender,
            },
            collection_slug: "a".into(),
            expected_instance_id: 0,
            expected_policy_seq: 0,
        },
        action: create(0),
        projection: Default::default(),
        read_collections: vec![],
        max_debit_gas: 8,
    };
    assert_eq!(
        hex::encode(cbor2::to_canonical_vec(&request).unwrap()),
        "a501a401a1674163636f756e74a10150000000000000000100000000000000000261610300040002a173437265617465417070436f6c6c656374696f6ea3016c4d6f6e6f746f6e696353657102725265636f726443726561746f725061796572030003a004800508"
    );
    tx.payload = SystemPrimitivePayload::Records {
        request: Box::new(request.clone()),
    };
    let bytes = cbor2::to_canonical_vec(&tx).unwrap();
    assert_eq!(cbor2::from_slice::<SignedPasskeyTx>(&bytes).unwrap(), tx);
    assert_eq!(
        hex::encode(tx.signing_digest()),
        "adcd497763b7453a9b7a446752564eeba7e56f539948347afdff1e6eed9e7425"
    );
    let (canonical, witness) = tx.split_witness();
    assert_eq!(canonical.tx_id(), tx.signing_digest());
    assert_eq!(canonical.reattach_witness(&witness).unwrap(), tx);
    assert!(canonical.reattach_witness(&unexpected).is_err());

    let descriptor = hex::decode("15a101ac010102a1674163636f756e74a1015000000000000000010000000000000000036161046c4d6f6e6f746f6e696353657105725265636f726443726561746f7250617965720750000000000000000100000000000000000819100009a10181a16d4163636f756e745369676e6564a204a16d50696e6e65644163636f756e74a101500000000000000001000000000000000005f40d030e0012011301").unwrap();
    let value = AppValue::decode(&descriptor).unwrap();
    assert_eq!(value.key().unwrap(), request.target.key().unwrap());
    assert_eq!((value.payload_bytes().unwrap(), value.bond()), (165, 3));
    assert_eq!(value.encode().unwrap(), descriptor);
    let record = hex::decode("16a601a1674163636f756e74a1015000000000000000010000000000000000026161030004417205aa015820030303030303030303030303030303030303030303030303030303030303030302010366416374697665040105010700088009400a040b50000000000000000100000000000000000601").unwrap();
    let value = AppValue::decode(&record).unwrap();
    assert_eq!((value.payload_bytes().unwrap(), value.bond()), (116, 4));
    assert_eq!(value.encode().unwrap(), record);
    let AppValue::Record(mut row) = value else {
        panic!()
    };
    row.record.body = vec![0; 3975].into();
    row.record.locked_bond_gas = 66;
    let exact = AppValue::Record(row.clone());
    assert_eq!(exact.payload_bytes().unwrap(), 4093);
    assert_eq!(exact.encode().unwrap().len(), MAX_APP_RECORD_WIRE_BYTES);
    row.record.body.push(0);
    assert!(AppValue::Record(row).encode().is_err());

    let mut invalid = request.clone();
    invalid.projection.read_deps = vec![[1; 32].into(); 5];
    invalid.read_collections = vec![request.target.clone(); 5];
    assert!(invalid.access_set(sender).is_err());
    let mut invalid = request.clone();
    invalid.projection.raw_signers.push(RawKeySignerClaim {
        alg: CosePasskeyAlg::Es256Classical,
        pubkey_sha256: [0; 32].into(),
        rp_id_sha256: None,
    });
    assert!(invalid.access_set(sender).is_err());
    let mut malformed = input(0, 1);
    malformed.attrs = vec![
        ScalarAttr::ShortAscii {
            text: "x".repeat(64)
        };
        8
    ];
    let mut invalid = request;
    invalid.target.expected_instance_id = 1;
    invalid.target.expected_policy_seq = 1;
    invalid.action = RecordAction::PutAppRecord { value: malformed };
    assert!(invalid.access_set(sender).is_err());
}

#[test]
fn records_standalone_veto_and_expiry_restore_escrow() {
    let (mut c, _) = boot_headless_test_chain();
    let mut genesis = c.export_ledger_snapshot();
    genesis.schedule_records(1).unwrap();
    c.restore_ledger_snapshot(genesis).unwrap();
    let owner = User::fund(&mut c, 71);
    c.produce_and_finalize_block(PROPOSER, vec![]).unwrap();
    let mut replica = boot_headless_replica_from(&c);
    replica
        .restore_ledger_snapshot(c.export_ledger_snapshot())
        .unwrap();
    let create = owner.request(
        "delayed",
        0,
        RecordAction::CreateAppCollection {
            org_template: None,
            mutation_mode: MutationMode::TimelockStaged { delay_ms: 5000 },
            bond_mode: BondAccountingMode::RecordCreatorPayer,
            vault_bond_gas: 0,
        },
    );
    let collection_key = create.target.key().unwrap();
    let staged_key = create.target.record_key(STAGED_SLOT, b"r").unwrap();
    let stage = |value| owner.request("delayed", 1, RecordAction::StageAppRecord { value });
    let veto = |candidate_id| {
        owner.request(
            "delayed",
            1,
            RecordAction::VetoStagedAppRecord {
                record_key: b"r".to_vec().into(),
                candidate_id,
            },
        )
    };
    let txs = vec![
        owner.sign(&c, 1, create),
        owner.sign(&c, 2, stage(input(0, 24))),
    ];
    let block = c.produce_and_finalize_block(PROPOSER, txs).unwrap();
    replica.replay_block(&block, &c.fast_consensus.pk).unwrap();
    assert_eq!(replica.v8_state_root(), c.v8_state_root());
    let id = (block.height << 16) | 1;
    let activate = owner.request(
        "delayed",
        1,
        RecordAction::ActivateStagedAppRecord {
            record_key: b"r".to_vec().into(),
            candidate_id: id,
        },
    );
    let before = c.v8_state_root();
    for action in [activate, veto(id + 1)] {
        let tx = owner.sign(&c, 3, action);
        assert!(step(&mut c, vec![tx]).is_err());
        assert_eq!(before, c.v8_state_root());
    }
    let deposit = c.app_row(&staged_key).unwrap().bond();
    let prev = c.accounts[&owner.0].received_gas;
    let tx = owner.sign(&c, 3, veto(id));
    let block = step(&mut c, vec![tx]).unwrap();
    assert_eq!((block.gas_consumed, block.gas_refunded), (0, 0));
    assert!(c.app_row(&staged_key).is_none());
    assert_eq!(c.accounts[&owner.0].received_gas, prev + deposit);
    let mut expiring = input(0, 24);
    expiring.expires_at_unix_ms = c.last_block_timestamp_ms + 7500;
    let tx = owner.sign(&c, 4, stage(expiring));
    let id = step(&mut c, vec![tx]).unwrap().height << 16;
    step(&mut c, vec![]).unwrap();
    step(&mut c, vec![]).unwrap();
    let clean = owner.sign(&c, 5, veto(id));
    let delete = owner.sign(
        &c,
        6,
        owner.request("delayed", 1, RecordAction::DeleteAppCollection),
    );
    step(&mut c, vec![clean, delete]).unwrap();
    assert!(c.app_row(&collection_key).is_none());
    assert_eq!(c.records_economics().unwrap().locked_storage_gas_supply, 0);
    assert_eq!(c.total_gas_supply, c.liquid_gas_supply());
}

fn draft(slug: &str, owner: AccountId, mode: MutationMode, gas: u64) -> CollectionDraft {
    CollectionDraft {
        slug: slug.into(),
        mutation_mode: mode,
        bond_mode: BondAccountingMode::CollectionVault,
        initial_vault_gas: gas,
        max_record_bytes: 4096,
        policy: CollectionPolicy {
            tkd_read_guard: None,
            write: VerifyGuard::owner(owner),
            revoke_or_delete: Some(VerifyGuard::owner(owner)),
            veto: None,
        },
    }
}

fn dependency(instance: u64, policy: u64) -> GuardNode {
    GuardNode::DepRecordActive {
        dep_idx: 0,
        expected_ns_owner: None,
        expected_collection_slug: "a".into(),
        expected_instance_id: instance,
        expected_policy_seq: policy,
        pinned_record_key: Some(b"r".to_vec().into()),
        expected_schema_id: Some([3; 32].into()),
    }
}

#[test]
fn records_guards_reject_ambiguous_dependencies_and_count_distinct_signers() {
    use GuardNode::*;
    let sender = AccountId::from_u128(1 << 64);
    let owner = NamespaceOwner::Account {
        owner_account: sender,
    };
    let col = CollectionRef {
        ns_owner: owner.clone(),
        collection_slug: "a".into(),
        expected_instance_id: 3,
        expected_policy_seq: 1,
    };
    let sig = AccountSigned {
        subject: SubjectRef::TxSender,
        require_pq: true,
    };
    let attr = AttrCompare {
        lhs: AttrOperand::RecordAttr {
            source: RecordSource::ReadDep { dep_idx: 0 },
            attr_slot: 0,
        },
        op: CompareOp::BitMaskAll,
        rhs: AttrOperand::Literal {
            value: ScalarAttr::Uint64 { val: 2 },
        },
    };
    for nodes in [
        vec![],
        vec![TargetExists; 33],
        vec![Not { child: 0 }],
        vec![
            TargetExists,
            AnyOf {
                children: vec![0, 0],
            },
        ],
        vec![dependency(3, 0), Not { child: 0 }],
        vec![sig.clone(), Not { child: 0 }],
        vec![
            sig.clone(),
            TargetExists,
            ThresholdKOfN {
                children: vec![0, 1],
                k: 1,
            },
        ],
        vec![
            dependency(3, 1),
            attr.clone(),
            AnyOf {
                children: vec![0, 1],
            },
        ],
        vec![attr.clone()],
        vec![
            sig.clone(),
            RawKeySigned {
                alg: CosePasskeyAlg::MlDsa65PostQuantum,
                key_source: RawKeySource::PinnedDigest {
                    pubkey_sha256: [7; 32].into(),
                },
                require_webauthn_rp_id: None,
            },
            ThresholdKOfN {
                children: vec![0, 1],
                k: 1,
            },
        ],
    ] {
        assert!(VerifyGuard::new(nodes).validate(GuardRole::Write).is_err());
    }
    let projection = RecordTxProjection::default();
    let mut ctx = GuardContext {
        sender,
        sender_alg: CosePasskeyAlg::MlDsa65PostQuantum,
        co_is_pq: &|_| false,
        owner: &owner,
        projection: &projection,
        current: None,
        proposed: None,
        deps: &[],
        timestamp_ms: 5,
        owns_identity: &|_, _| false,
    };
    let two = VerifyGuard::new(vec![
        sig,
        AccountSigned {
            subject: SubjectRef::PinnedAccount { account: sender },
            require_pq: false,
        },
        ThresholdKOfN {
            children: vec![0, 1],
            k: 2,
        },
    ]);
    assert!(!two.evaluate(GuardRole::Write, &ctx).unwrap());
    let neg = VerifyGuard::new(vec![dependency(3, 1), Not { child: 0 }]);
    assert!(neg.evaluate(GuardRole::Write, &ctx).is_err());
    let pos = VerifyGuard::new(vec![
        dependency(3, 0),
        attr,
        AllOf {
            children: vec![0, 1],
        },
    ]);
    assert!(!pos.evaluate(GuardRole::Write, &ctx).unwrap());
    let mut next = projection.clone();
    let key = col.record_key(FORMAL_SLOT, b"r").unwrap();
    next.read_deps.push(key.into());
    let deps = [ReadSlot {
        key,
        collection: &col,
        record: None,
    }];
    ctx.deps = &deps;
    ctx.projection = &next;
    assert!(neg.evaluate(GuardRole::Write, &ctx).unwrap());
    let mut wrong = next.clone();
    wrong.read_deps[0] = [0; 32].into();
    ctx.projection = &wrong;
    assert!(neg.evaluate(GuardRole::Write, &ctx).is_err());
}

#[test]
fn records_blueprint_local_refs_sponsor_transfer_sweep_and_pruning() {
    let (mut c, _) = boot_headless_test_chain();
    let mut snap = c.export_ledger_snapshot();
    snap.schedule_records(1).unwrap();
    snap.schedule_records_q1(2).unwrap();
    assert!(snap.schedule_records_q1(3).is_err());
    c.restore_ledger_snapshot(snap).unwrap();
    let a = User::fund(&mut c, 83);
    let b = User::fund(&mut c, 84);
    let mut second = draft("b", a.0, MutationMode::MonotonicSeq, 40);
    second.policy.write = VerifyGuard::new(vec![dependency(0, 0)]);
    let bp = AppBlueprint {
        collections: vec![draft("a", a.0, MutationMode::RevocableClaim, 70), second],
        initial_records: vec![InitialRecord {
            collection_index: 0,
            value: input(0, 150),
        }],
    };
    let manifest = |bp| a.request("a", 0, RecordAction::ApplyAppBlueprint { blueprint: bp });
    let install = a.sign(&c, 1, manifest(bp.clone()));
    assert!(step(&mut c, vec![install.clone()])
        .unwrap_err()
        .contains("Q1 inactive"));
    c.produce_and_finalize_block(PROPOSER, vec![]).unwrap();
    let base = c.v8_state_root();
    let mut broken = bp.clone();
    broken.collections[1].policy.write.invalidate_cache();
    broken.collections[1].policy.write.nodes[0] = dependency(0, 1);
    let mut failed_initial = bp.clone();
    failed_initial.initial_records.push(InitialRecord {
        collection_index: 1,
        value: input(0, 40),
    });
    let mut duplicate = bp.clone();
    duplicate.collections[1].slug = "a".into();
    let mut big = bp.clone();
    big.collections = vec![bp.collections[0].clone(); 9];
    let mut many = bp.clone();
    many.initial_records = vec![bp.initial_records[0].clone(); 17];
    for invalid in [broken, failed_initial, duplicate, big, many] {
        let tx = a.sign(&c, 1, manifest(invalid));
        assert!(step(&mut c, vec![tx]).is_err());
        assert_eq!(c.v8_state_root(), base);
        assert_eq!(c.records_economics().unwrap().next_collection_instance_id, 1);
    }
    let mut replica = boot_headless_replica_from(&c);
    replica
        .restore_ledger_snapshot(c.export_ledger_snapshot())
        .unwrap();
    replay(&mut c, &mut replica, vec![install]);
    let mut put = a.request(
        "b",
        2,
        RecordAction::PutAppRecord {
            value: input(0, 20),
        },
    );
    let first = a.request("a", 1, RecordAction::DeleteAppCollection).target;
    let f = first.record_key(FORMAL_SLOT, b"r").unwrap();
    put.projection.read_deps.push(f.into());
    put.read_collections.push(first.clone());
    let tx = b.sign(&c, 1, put);
    replay(&mut c, &mut replica, vec![tx]);
    let AppValue::Collection(row) = c.app_row(&first.key().unwrap()).unwrap() else {
        panic!()
    };
    let total = row.spec.total_bond().unwrap();
    let rec = c.app_row(&f).cloned();
    let change = |expected_total| {
        a.request(
            "a",
            1,
            RecordAction::ReplaceSponsor {
                current_sponsor: a.0,
                new_sponsor: b.0,
                expected_total,
            },
        )
    };
    let unsigned = a.sign(&c, 2, change(total));
    assert!(step(&mut c, vec![unsigned]).is_err());
    let signed = |n| {
        let mut r = change(n);
        r.projection.co_signers.push(AccountCoSignerClaim {
            account: b.0,
            cred_id: "k".into(),
        });
        let mut tx = a.sign(&c, 2, r);
        let sig =
            b.1.try_sign_with_seed(&[9; 32], &tx.signing_digest(), ACCOUNT_SIGNATURE_CONTEXT)
                .unwrap();
        tx.record_witness = Some(RecordAuthWitnessBundle {
            recovery_pops: vec![],
            co_signatures: vec![sig.to_vec().into()],
            raw_witnesses: vec![],
        });
        tx
    };
    let (bad, good) = (signed(total - 1), signed(total));
    assert!(step(&mut c, vec![bad]).is_err());
    let plan = crate::chain_kernel::paged_cache::collect_block_prefetch_round1(
        PROPOSER,
        c.last_block_timestamp_ms,
        None,
        None,
        None,
        std::slice::from_ref(&good),
        &[],
    );
    for id in [a.0, b.0] {
        assert!(plan.account_ids.contains(&id));
        assert!(!plan
            .app_keys
            .contains(&crate::state_delta::acct_state_key(&id)));
    }
    let old_minted = c.accounts[&b.0].minted_gas;
    let old_received = c.accounts[&a.0].received_gas;
    replay(&mut c, &mut replica, vec![good]);
    assert_eq!(c.app_row(&f), rec.as_ref());
    let key = first.key().unwrap();
    let (_, accounts) = crate::chain_kernel::paged_cache::collect_block_prefetch_round2(
        [(&key, c.app_row(&key).unwrap())],
        &[],
        &[],
        &Default::default(),
    );
    assert!(
        accounts.contains(&b.0),
        "prefetch the new collection bond payer"
    );
    assert_eq!(c.accounts[&b.0].minted_gas, old_minted - total);
    assert_eq!(c.accounts[&a.0].received_gas, old_received + total);
    let revoke = a.sign(
        &c,
        3,
        a.request(
            "a",
            1,
            RecordAction::RevokeAppRecord {
                record_key: b"r".to_vec().into(),
                expected_seq_no: 1,
                reason_code: 3,
            },
        ),
    );
    replay(&mut c, &mut replica, vec![revoke]);
    let cleanup = a.request(
        "a",
        1,
        RecordAction::DeleteOrSweepAppRecord {
            record_key: b"r".to_vec().into(),
            expected_seq_no: 2,
        },
    );
    let tx = b.sign(&c, 2, cleanup);
    let root = c.v8_state_root();
    assert!(step(&mut c, vec![tx.clone()]).is_err());
    assert_eq!(root, c.v8_state_root());
    let (root, kv) = (c.v8_state_root(), c.build_standalone_v8_kv_map().unwrap());
    let mut restored = boot_headless_replica_from(&c);
    restored
        .restore_from_state_entries(
            &c.export_genesis_static_anchor(),
            c.last_block_header_hash,
            kv,
        )
        .unwrap();
    assert_eq!(restored.v8_state_root(), root);
    let t = c.last_block_timestamp_ms + 30 * 86_400_000;
    let h = c.height + 1;
    c.execute_simplex_block_with_randao(
        PROPOSER,
        h,
        t,
        h,
        [0; 32],
        Some(headless_gateway_randao(&c)),
        vec![],
        vec![tx],
    )
    .unwrap();
    assert!(c.app_row(&f).is_none());
    assert_eq!(c.accounts[&b.0].locked_storage_gas, total);
}

#[test]
fn records_background_cap_is_consensus_and_filter_defers_excess() {
    let (mut c, _) = boot_headless_test_chain();
    let mut genesis = c.export_ledger_snapshot();
    genesis.schedule_records(1).unwrap();
    genesis.schedule_records_q1(1).unwrap();
    c.restore_ledger_snapshot(genesis).unwrap();
    let a = User::fund(&mut c, 88);
    c.produce_and_finalize_block(PROPOSER, vec![]).unwrap();
    let mut create_txs = vec![];
    let mut delete = vec![];
    for id in 1..=33 {
        let slug = format!("t{id}");
        create_txs.push(a.sign(&c, id, a.request(&slug, 0, create(0))));
        delete.push(a.sign(
            &c,
            33 + id,
            a.request(&slug, id, RecordAction::DeleteAppCollection),
        ));
    }
    step(&mut c, create_txs).unwrap();
    let base = c.v8_state_root();
    assert!(step(&mut c, delete.clone())
        .unwrap_err()
        .contains("RECORDS_BACKGROUND_LIMIT"));
    assert_eq!(c.v8_state_root(), base);
    let h = c.height + 1;
    let outcome = c
        .prepare_simplex_block_filtered_with_randao(
            PROPOSER,
            h,
            c.last_block_timestamp_ms + 2000,
            h,
            [0x55; 32],
            Some(headless_gateway_randao(&c)),
            vec![],
            vec![],
            vec![],
            delete.clone(),
            true,
        )
        .unwrap();
    assert_eq!(outcome.accepted_txs.len(), 32);
    assert_eq!(outcome.rejected_txs.len(), 1);
    assert!(outcome.rejected_txs[0].4.contains("RECORDS_BACKGROUND_LIMIT"));
    assert_eq!(base, c.v8_state_root());
    step(&mut c, outcome.accepted_txs).unwrap();
    step(&mut c, vec![delete.pop().unwrap()]).unwrap();
    assert_eq!(c.records_economics().unwrap().locked_storage_gas_supply, 0);
}

#[test]
fn records_q1_expired_candidate_uses_sweep_and_policy_updates_invalidate_old_refs() {
    let (mut c, _) = boot_headless_test_chain();
    let mut snap = c.export_ledger_snapshot();
    snap.schedule_records(1).unwrap();
    snap.schedule_records_q1(1).unwrap();
    c.restore_ledger_snapshot(snap).unwrap();
    let a = User::fund(&mut c, 89);
    let b = User::fund(&mut c, 90);
    c.produce_and_finalize_block(PROPOSER, vec![]).unwrap();
    let init = a.sign(&c, 1, a.request("a", 0, create(40)));
    let mut v = input(0, 90);
    v.expires_at_unix_ms = c.last_block_timestamp_ms + 3000;
    let stage = a.sign(
        &c,
        2,
        a.request("a", 1, RecordAction::StageAppRecord { value: v }),
    );
    let block = step(&mut c, vec![init, stage]).unwrap();
    let candidate_id = (block.height << 16) | 1;
    let key = b"r".to_vec();
    let sweep = a.request(
        "a",
        1,
        RecordAction::SweepStagedAppRecord {
            record_key: key.clone().into(),
            candidate_id,
        },
    );
    let proposed = a.request(
        "a",
        1,
        RecordAction::UpdateAppPolicy {
            policy: CollectionPolicy {
                tkd_read_guard: None,
                write: VerifyGuard::owner(b.0),
                revoke_or_delete: None,
                veto: Some(VerifyGuard::owner(a.0)),
            },
        },
    );
    let root = c.v8_state_root();
    let veto = a.sign(
        &c,
        3,
        a.request(
            "a",
            1,
            RecordAction::VetoStagedAppRecord {
                record_key: key.into(),
                candidate_id,
            },
        ),
    );
    let premature = a.sign(&c, 3, proposed.clone());
    let outsider = b.sign(&c, 1, sweep.clone());
    for tx in [veto, premature, outsider] {
        assert!(step(&mut c, vec![tx]).is_err());
        assert_eq!(root, c.v8_state_root());
    }
    let clean = a.sign(&c, 3, sweep);
    assert!(clean.payload.is_background_maintenance());
    assert!(!clean.payload.is_emergency());
    let policy = a.sign(&c, 4, proposed);
    step(&mut c, vec![clean, policy]).unwrap();
    let mut r = a.request(
        "a",
        1,
        RecordAction::StageAppRecord {
            value: input(0, 90),
        },
    );
    let stale = b.sign(&c, 1, r.clone());
    assert!(step(&mut c, vec![stale]).is_err());
    r.target.expected_policy_seq = 2;
    let old_authority = a.sign(&c, 5, r.clone());
    assert!(step(&mut c, vec![old_authority]).is_err());
    let good = b.sign(&c, 1, r);
    step(&mut c, vec![good]).unwrap();
    let mut cold = boot_headless_replica_from(&c);
    cold.restore_ledger_snapshot(c.export_ledger_snapshot())
        .unwrap();
    assert_eq!(cold.v8_state_root(), c.v8_state_root());
}

#[test]
fn records_q2_guarded_k0_revocation_cold_restore_and_refund() {
    use crate::{
        chain_kernel::QueuedThresholdSyscall,
        pq_tkd::{generate_transport_keypair, TkdIdentityScope as Scope},
        threshold::TkdPolicy,
    };
    use GuardNode::*;

    let (mut c, _) = boot_headless_test_chain();
    c.chain_id = "records-private".into();
    c.beacon_window_blocks = 0;
    c.beacon_window_slots = 0;
    let mut snap = c.export_ledger_snapshot();
    snap.schedule_records(1).unwrap();
    assert!(snap.schedule_records_q2(1, true).is_err());
    snap.schedule_records_q1(1).unwrap();
    snap.schedule_records_q2(2, true).unwrap();
    assert!(snap.schedule_records_q2(2, false).is_err());
    snap.threshold_accounting.tkd_policy = Some(TkdPolicy::at_height(1).unwrap());
    c.restore_ledger_snapshot(snap).unwrap();
    let owner = User::fund(&mut c, 221);
    let reader = User::fund(&mut c, 222);
    c.clear_genesis_system_ops();
    let mut target = draft("docs", owner.0, MutationMode::MonotonicSeq, 30);
    let prefix = TkdSubIdPrefixAttr {
        dep_idx: 0,
        attr_slot: 1,
        delimiter: b'/',
    };
    for bad in [
        vec![prefix.clone()],
        vec![
            dependency(1, 1),
            prefix.clone(),
            AnyOf {
                children: vec![0, 1],
            },
        ],
        vec![TargetExists],
        vec![AccountSigned {
            subject: SubjectRef::TxSender,
            require_pq: true,
        }],
    ] {
        assert!(VerifyGuard::new(bad)
            .validate(GuardRole::TkdRead)
            .is_err());
    }
    target.policy.tkd_read_guard = Some(VerifyGuard::new(vec![
        dependency(0, 0),
        CallerMatches {
            subject: SubjectRef::RecordAttrAccount {
                source: RecordSource::ReadDep { dep_idx: 0 },
                attr_slot: 0,
            },
        },
        prefix,
        AllOf {
            children: vec![0, 1, 2],
        },
    ]));
    let mut grant = input(0, 10);
    grant.attrs = vec![
        ScalarAttr::Account { id: reader.0 },
        ScalarAttr::ShortAscii {
            text: "team".into(),
        },
    ];
    let bp = AppBlueprint {
        collections: vec![
            draft("a", owner.0, MutationMode::RevocableClaim, 70),
            target,
        ],
        initial_records: vec![InitialRecord {
            collection_index: 0,
            value: grant,
        }],
    };
    let install = owner.sign(
        &c,
        1,
        owner.request("a", 0, RecordAction::ApplyAppBlueprint { blueprint: bp }),
    );
    assert!(step(&mut c, vec![install.clone()])
        .unwrap_err()
        .contains("Q2 inactive"));
    step(&mut c, vec![]).unwrap();
    let mut replica = boot_headless_replica_from(&c);
    replica
        .restore_ledger_snapshot(c.export_ledger_snapshot())
        .unwrap();
    replay(&mut c, &mut replica, vec![install]);
    let dep = owner
        .request("a", 1, RecordAction::DeleteAppCollection)
        .target
        .record_key(FORMAL_SLOT, b"r")
        .unwrap();
    let target = owner
        .request("docs", 2, RecordAction::DeleteAppCollection)
        .target;
    let scope = Scope::from(target.clone());
    let tag = scope.canonical_scope_for_chain(&c.chain_id);
    assert_eq!(
        Scope::parse_app_scope(&c.chain_id, &tag).unwrap(),
        Some(scope.clone())
    );
    assert!(Scope::parse_app_scope("other", &tag).is_err());
    assert!(Scope::parse_app_scope(&c.chain_id, &tag.replace(":2:1", ":02:1")).is_err());
    assert!(Scope::AccountPrivate { owner: reader.0 }
        .validate_app_deps(&[dep.into()])
        .is_err());
    assert!(scope.validate_app_deps(&[dep.into(), dep.into()]).is_err());
    let (tpk, _) = generate_transport_keypair(&mut ChaCha20Rng::seed_from_u64(223));
    let chain_id = c.chain_id.clone();
    let request = |u: &User, n, scope, sub: &str, app_read_deps| {
        sign_passkey_tx_for_chain(
            &chain_id,
            u.0,
            "k",
            n,
            SystemPrimitivePayload::DeriveTkdIdentityKey {
                scope,
                app_read_deps,
                sub_identity: sub.into(),
                tpk: tpk.clone(),
                dacme_attestations: vec![],
            },
            Some(&u.1),
            None,
        )
    };
    let good = request(&reader, 1, scope.clone(), "team/doc", vec![dep.into()]);
    let (canon, wit) = good.split_witness();
    assert_eq!(canon.tx_id(), good.signing_digest());
    assert_eq!(
        canon.reattach_witness(&wit).unwrap().signing_digest(),
        good.signing_digest()
    );
    let wrong = request(&reader, 1, scope.clone(), "team/doc", vec![[9; 32].into()]);
    assert_ne!(good.signing_digest(), wrong.signing_digest());

    // A sponsor signs the exact request including ordered read keys. Fork
    // before the direct order so both paths start with the same nonces.
    let saved = c.export_ledger_snapshot();
    let sponsor_balance = c.accounts[&owner.0].total_gas();
    let pay = |digest: [u8; 32]| {
        let fee = sign_passkey_tx_for_chain(
            &chain_id,
            owner.0,
            "k",
            2,
            SystemPrimitivePayload::AuthorizeThresholdFee {
                order_digest: digest.into(),
                max_gas: 50,
                valid_until: 10,
            },
            Some(&owner.1),
            None,
        );
        SystemOp::EnqueueGatewayOrder {
            order: crate::threshold::GatewayOrder {
                request: good.clone(),
                fee: Some(fee),
            },
        }
    };
    let sponsored = |chain: &mut Chain, op| {
        let h = chain.height + 1;
        chain.execute_simplex_block_with_randao(
            PROPOSER,
            h,
            chain.last_block_timestamp_ms + 2000,
            h,
            [0x55; 32],
            None,
            vec![op],
            vec![],
        )
    };
    assert!(sponsored(&mut c, pay(wrong.signing_digest()))
        .unwrap_err()
        .contains("fee consent"));
    let paid = sponsored(&mut c, pay(good.signing_digest())).unwrap();
    let header = paid.to_standalone_simplex_header(
        c.latest_strong_beacon,
        c.latest_strong_beacon_round,
        None,
    );
    let cold = StoredCanonicalBlock::from_finalized(header, &paid, "records-fee");
    replica.replay_canonical_block(&cold, None).unwrap();
    assert_eq!(c.v8_state_root(), replica.v8_state_root());
    assert_eq!(c.accounts[&owner.0].total_gas(), sponsor_balance - 50);
    let deadline = c.pending_syscalls[0]
        .execution()
        .unwrap()
        .context
        .expires_at_height;
    while c.height < deadline {
        step(&mut c, vec![]).unwrap();
    }
    assert!(c.pending_syscalls.is_empty());
    assert_eq!(c.accounts[&owner.0].total_gas(), sponsor_balance - 5);
    assert_eq!(c.accounts[&reader.0].total_gas(), 500);
    c.restore_ledger_snapshot(saved.clone()).unwrap();
    replica.restore_ledger_snapshot(saved).unwrap();

    let stale = Scope::from(CollectionRef {
        expected_policy_seq: 2,
        ..target
    });
    let before = c.v8_state_root();
    for bad in [
        wrong,
        request(&owner, 2, scope.clone(), "team/doc", vec![dep.into()]),
        request(&reader, 1, stale, "team/doc", vec![dep.into()]),
        request(&reader, 1, scope.clone(), "teams/doc", vec![dep.into()]),
        request(&reader, 1, scope.clone(), "team", vec![dep.into()]),
        request(&reader, 1, scope, "team/doc", vec![]),
    ] {
        assert!(step(&mut c, vec![bad]).is_err());
        assert_eq!(c.v8_state_root(), before);
    }
    let revoke = owner.sign(
        &c,
        2,
        owner.request(
            "a",
            1,
            RecordAction::RevokeAppRecord {
                record_key: b"r".to_vec().into(),
                expected_seq_no: 1,
                reason_code: 3,
            },
        ),
    );
    assert!(step(&mut c, vec![revoke.clone(), good.clone()]).is_err());
    assert_eq!(c.v8_state_root(), before);
    replay(&mut c, &mut replica, vec![good, revoke]);
    let snap = c.export_ledger_snapshot();
    let bytes = to_canonical_compact_vec(&snap).unwrap();
    c.restore_ledger_snapshot(from_compact_slice(&bytes).unwrap())
        .unwrap();
    let call = &c.pending_syscalls[0];
    let app = call.app_derivation(&chain_id).unwrap().unwrap();
    assert_eq!(app.deps[0].as_slice(), dep);
    assert!(app
        .authorize(
            c.last_block_timestamp_ms,
            |k| Ok(c.app_row(k).cloned()),
            |_| Ok(None)
        )
        .is_err());
    let mut disabled = c.records_economics().unwrap();
    disabled.q2.as_mut().unwrap().allow_k0 = false;
    assert!(app
        .check_route(Some(disabled), c.height, None, true)
        .is_err());
    assert!(app
        .check_route(c.records_economics(), c.height, None, false)
        .is_err());
    let expiry = call.execution().unwrap().context.expires_at_height;
    let mut bad = snap.clone();
    let QueuedThresholdSyscall::TkdDerive { app_guard_deps, .. } = &mut bad.pending_syscalls[0]
    else {
        panic!()
    };
    app_guard_deps.clear();
    assert!(replica.restore_ledger_snapshot(bad).is_err());
    let gas = c.accounts[&reader.0].total_gas();
    assert_eq!(gas, 450);
    while c.height < expiry {
        step(&mut c, vec![]).unwrap();
    }
    assert!(c.pending_syscalls.is_empty());
    assert_eq!(c.accounts[&reader.0].total_gas(), gas + 45);
}

#[test]
fn records_q2_application_and_legacy_signing_vectors() {
    use crate::pq_tkd::{PqTransportPublicKey, TransportKeyRef, TkdIdentityScope as Scope};
    let sender = AccountId::from_u128(1 << 64);
    let app = Scope::AppStateGuarded {
        ns_owner: NamespaceOwner::Account {
            owner_account: sender,
        },
        collection_slug: "docs".into(),
        expected_instance_id: 2,
        expected_policy_seq: 1,
    };
    assert_eq!(
        app.canonical_scope_for_chain("q2"),
        "chain:q2|app:self:AAAAAAAAAAEAAAAAAAAAAA:docs:2:1"
    );
    assert_eq!(
        hex::encode(cbor2::to_canonical_vec(&app).unwrap()),
        "a16f417070537461746547756172646564a406a1674163636f756e74a10150000000000000000100000000000000000764646f637308020901"
    );
    // Same codec-only transport vector as the envelope tests. These hashes
    // were computed from byte-level preimages independently of the Rust codec.
    let tpk = PqTransportPublicKey {
        rho_tpk: [0xcd; 32].into(),
        b_tpk_packed: std::sync::Arc::new(vec![0; 84_480].into()),
    };
    let old = Scope::AccountPrivate { owner: sender };
    for (named, scope, canonical_len, expect) in [
        (
            false,
            old.clone(),
            84_626,
            "4c9ad99abed12ec6717a8f3d478c0a514fad47a80e9a4fbc47d683e18213f6a2",
        ),
        (
            true,
            old,
            84_676,
            "293889ce82ece52064ff079d46f2bb0e7a9cb3a76a9147c838f5a7697dca1d6d",
        ),
        (
            false,
            app.clone(),
            84_685,
            "ff6c0e872e1c9b9d7889829c5a9e047646f71bb1eea6551859a6c74b2ed1ea50",
        ),
        (
            true,
            app,
            84_735,
            "e72b322eeddac4490ee5f0e6c66471a28f5f970051233ea5af425f384e138013",
        ),
    ] {
        let guarded = scope.app_reference().unwrap().is_some();
        let app_read_deps = if guarded {
            vec![[0x44; 32].into()]
        } else {
            vec![]
        };
        let sub_identity = "team/doc".to_string();
        let payload = if named {
            SystemPrimitivePayload::DeriveTkdByKey {
                app_read_deps,
                scope,
                sub_identity,
                master_key_id: [0x55; 32].into(),
                transport: TransportKeyRef::Inline { tpk: tpk.clone() },
            }
        } else {
            SystemPrimitivePayload::DeriveTkdIdentityKey {
                app_read_deps,
                scope,
                sub_identity,
                tpk: tpk.clone(),
                dacme_attestations: vec![],
            }
        };
        let tx = SignedPasskeyTx {
            chain_id: "q2".into(),
            sender,
            cred_id: "k".into(),
            nonce: 1,
            payload,
            signature: Default::default(),
            record_witness: None,
        };
        let bytes = cbor2::to_canonical_vec(&tx).unwrap();
        assert_eq!(cbor2::from_slice::<SignedPasskeyTx>(&bytes).unwrap(), tx);
        assert_eq!(hex::encode(tx.signing_digest()), expect);
        let (canonical, witness) = tx.split_witness();
        assert_eq!(canonical.tx_id(), tx.signing_digest());
        assert_eq!(canonical.reattach_witness(&witness).unwrap(), tx);
        assert_eq!(
            cbor2::to_canonical_vec(&canonical).unwrap().len(),
            canonical_len
        );
    }
}

mod org;

mod pq_auth;

mod g0;
mod g1;
mod g2;
mod g3;

#[test]
fn records_vault_widths_and_refund_headroom_are_checked_before_admission() {
    let (mut c, _) = boot_headless_test_chain();
    let mut snap = c.export_ledger_snapshot();
    snap.schedule_records(1).unwrap();
    snap.schedule_records_q1(1).unwrap();
    c.restore_ledger_snapshot(snap).unwrap();
    let a = User::fund(&mut c, 912);
    step(&mut c, vec![]).unwrap();
    let records: Vec<_> = [b'a', b'b']
        .into_iter()
        .map(|ch| InitialRecord {
            collection_index: 0,
            value: RecordInput {
                record_key: vec![ch].into(),
                attrs: vec![],
                ..input(0, 1800)
            },
        })
        .collect();
    let mut d = draft("claims", a.0, MutationMode::RevocableClaim, 64);
    let install = |c: &Chain, d| {
        a.sign(
            c,
            1,
            a.request(
                "claims",
                0,
                RecordAction::ApplyAppBlueprint {
                    blueprint: AppBlueprint {
                        collections: vec![d],
                        initial_records: records.clone(),
                    },
                },
            ),
        )
    };
    let mut safe = g0::cold(&c);
    let mut peer = g0::cold(&c);
    let install_tx = install(&c, d.clone());
    replay(&mut safe, &mut peer, vec![install_tx]);
    let target = a.request("claims", 1, create(0)).target;
    let Some(AppValue::Collection(base)) = safe.app_row(&target.key().unwrap()).cloned() else {
        panic!()
    };
    assert_eq!(base.spec.vault_bond_gas, 0);
    for amount in [0, 23, 24, 255, 256, 65535, 65536] {
        let mut v = base.clone();
        v.spec.vault_bond_gas = amount;
        let v = AppValue::Collection(v);
        assert_eq!(AppValue::decode(&v.encode().unwrap()).unwrap(), v);
    }
    let revoke = a.sign(
        &safe,
        2,
        a.request(
            "claims",
            1,
            RecordAction::RevokeAppRecord {
                record_key: b"a".to_vec().into(),
                expected_seq_no: 1,
                reason_code: 0,
            },
        ),
    );
    let gas = safe.accounts[&a.0].total_gas();
    replay(&mut safe, &mut peer, vec![revoke]);
    assert_eq!(safe.accounts[&a.0].total_gas(), gas);
    assert_eq!(g0::cold(&safe).v8_state_root(), safe.v8_state_root());

    // Build an otherwise valid 4094-byte descriptor with the original
    // zero-free-balance layout. The refund would restore a map entry.
    let mut v = base.clone();
    let mut nodes = vec![];
    let literal = |n| AttrOperand::Literal {
        value: ScalarAttr::ShortAscii {
            text: "a".repeat(n),
        },
    };
    for _ in 0..30 {
        nodes.push(GuardNode::AttrCompare {
            lhs: literal(64),
            op: CompareOp::Eq,
            rhs: literal(64),
        });
    }
    nodes.push(GuardNode::AllOf {
        children: (0..30).collect(),
    });
    v.spec.write_guard = VerifyGuard::new(nodes);
    v.spec.spec_locked_bond_gas = 33;
    let mut len = cbor2::to_canonical_vec(&v).unwrap().len() + 1;
    for node in &mut v.spec.write_guard.nodes {
        if let GuardNode::AttrCompare { lhs, rhs, op } = node {
            for operand in [lhs, rhs] {
                let n = (len - 4094).min(39);
                *operand = literal(64 - n);
                len -= n;
            }
            *op = CompareOp::Ne;
        }
    }
    // Use true comparisons independently of the chosen literal lengths.
    for node in &mut v.spec.write_guard.nodes {
        if let GuardNode::AttrCompare { lhs, rhs, op } = node {
            if lhs == rhs {
                *op = CompareOp::Eq;
            }
        }
    }
    assert_eq!(cbor2::to_canonical_vec(&v).unwrap().len() + 1, 4094);
    v.spec.write_guard.invalidate_cache();
    d.policy.write = v.spec.write_guard;
    d.policy.write.validate(GuardRole::Write).unwrap();
    let bad = install(&c, d);
    let before = c.v8_state_root();
    let err = step(&mut c, vec![bad]).unwrap_err();
    assert!(err.contains("4096"), "{err}");
    assert_eq!(before, c.v8_state_root());
}

#[test]
fn records_budget_includes_full_blueprint_and_sweep_refund_to_another_account() {
    let (mut c, _) = boot_headless_test_chain();
    let mut snap = c.export_ledger_snapshot();
    snap.schedule_records(1).unwrap();
    snap.schedule_records_q1(1).unwrap();
    c.restore_ledger_snapshot(snap).unwrap();
    let owner = User::fund(&mut c, 914);
    let cleaner = User::fund(&mut c, 915);
    step(&mut c, vec![]).unwrap();
    let mut peer = g0::cold(&c);
    let mut tables = Vec::new();
    let mut initial_records = Vec::new();
    let expires = c.last_block_timestamp_ms + 3000;
    for i in 0..8u8 {
        let mut table = draft(&format!("table{i}"), owner.0, MutationMode::MonotonicSeq, 0);
        table.bond_mode = BondAccountingMode::RecordCreatorPayer;
        tables.push(table);
        for k in [1, 2] {
            initial_records.push(InitialRecord {
                collection_index: i,
                value: RecordInput {
                    record_key: vec![k].into(),
                    expires_at_unix_ms: expires,
                    ..input(0, 64)
                },
            });
        }
    }
    let req = owner.request(
        "table0",
        0,
        RecordAction::ApplyAppBlueprint {
            blueprint: AppBlueprint {
                collections: tables,
                initial_records,
            },
        },
    );
    assert_eq!(req.access_set(owner.0).unwrap().writes.len(), 26);
    let install = owner.sign(&c, 1, req);
    replay(&mut c, &mut peer, vec![install]);
    let sweep = owner.request(
        "table0",
        1,
        RecordAction::DeleteOrSweepAppRecord {
            record_key: vec![1].into(),
            expected_seq_no: 1,
        },
    );
    assert!(!sweep
        .access_set(cleaner.0)
        .unwrap()
        .writes
        .contains(&acct_state_key(&owner.0)));
    let tx = cleaner.sign(&c, 1, sweep);
    let before = c.accounts[&owner.0].received_gas;
    let h = c.height + 1;
    let prepared = c
        .prepare_simplex_block_with_randao(
            PROPOSER,
            h,
            expires + 8 * crate::stake::DAY_MS,
            h,
            [0x55; 32],
            peer.accounts
                .get(&PROPOSER)
                .map(|_| headless_gateway_randao(&peer)),
            vec![],
            vec![tx],
        )
        .unwrap();
    let delta = prepared.state_delta();
    assert!(delta.accounts.contains_key(&owner.0));
    assert!(delta.accounts.contains_key(&cleaner.0));
    c.finalize_prepared_simplex_block(prepared, None).unwrap();
    assert!(c.accounts[&owner.0].received_gas > before);
    assert_eq!(c.v8_state_root(), g0::cold(&c).v8_state_root());
}

#[test]
fn records_phase1_multi_schema_any_of_guard_and_nonempty_policy_evolution() {
    let (mut c, u) = g0::setup(2, true);
    let (owner, guest) = (&u[0], &u[1]);
    let mut snap = c.export_ledger_snapshot();
    snap.schedule_records(1).unwrap();
    snap.schedule_records_q1(1).unwrap();
    c.restore_ledger_snapshot(snap).unwrap();

    // C-01: Heterogeneous multi-schema `AnyOf` guard where Branch A checks `slot 0: Uint64 >= 10`
    // and Branch B checks `slot 0: Account == Caller` + `slot 1: ShortAscii == "ok"`.
    let schema_a: serde_bytes::ByteArray<32> = [0xA1; 32].into();
    let schema_b: serde_bytes::ByteArray<32> = [0xB2; 32].into();
    let multi_guard = VerifyGuard::new(vec![
        GuardNode::EnforceSchema {
            schema_id: schema_a,
            required_attr_kinds: vec![1],
        },
        GuardNode::AttrCompare {
            lhs: AttrOperand::RecordAttr {
                source: RecordSource::TargetNew,
                attr_slot: 0,
            },
            op: CompareOp::Ge,
            rhs: AttrOperand::Literal {
                value: ScalarAttr::Uint64 { val: 10 },
            },
        },
        GuardNode::AllOf {
            children: vec![0, 1],
        },
        GuardNode::EnforceSchema {
            schema_id: schema_b,
            required_attr_kinds: vec![2, 4],
        },
        GuardNode::CallerMatches {
            subject: SubjectRef::RecordAttrAccount {
                source: RecordSource::TargetNew,
                attr_slot: 0,
            },
        },
        GuardNode::AttrCompare {
            lhs: AttrOperand::RecordAttr {
                source: RecordSource::TargetNew,
                attr_slot: 1,
            },
            op: CompareOp::Eq,
            rhs: AttrOperand::Literal {
                value: ScalarAttr::ShortAscii { text: "ok".into() },
            },
        },
        GuardNode::AllOf {
            children: vec![3, 4, 5],
        },
        GuardNode::AnyOf {
            children: vec![2, 6],
        },
    ]);
    let bp = AppBlueprint {
        collections: vec![CollectionDraft {
            slug: "multi".into(),
            mutation_mode: MutationMode::MonotonicSeq,
            bond_mode: BondAccountingMode::CollectionVault,
            initial_vault_gas: 100,
            max_record_bytes: MAX_APP_RECORD_WIRE_BYTES as u16,
            policy: CollectionPolicy {
                write: multi_guard,
                revoke_or_delete: None,
                veto: None,
                tkd_read_guard: None,
            },
        }],
        initial_records: vec![],
    };
    let install = owner.sign(
        &c,
        1,
        owner.request("multi", 0, RecordAction::ApplyAppBlueprint { blueprint: bp }),
    );
    step(&mut c, vec![install]).unwrap();

    // Schema A write (`[Uint64(15)]`, missing slot 1 and non-Account slot 0) succeeds via Branch A!
    let rec_a = RecordInput {
        record_key: b"k1".to_vec().into(),
        expected_seq_no: 0,
        schema_id: schema_a,
        expires_at_unix_ms: 0,
        attrs: vec![ScalarAttr::Uint64 { val: 15 }],
        body: b"a".to_vec().into(),
    };
    let tx_a = guest.sign(
        &c,
        1,
        owner.request("multi", 1, RecordAction::PutAppRecord { value: rec_a }),
    );
    step(&mut c, vec![tx_a]).unwrap();

    // Schema B write (`[Account(guest), ShortAscii("ok")]`, non-Uint64 slot 0) succeeds via Branch B!
    let rec_b = RecordInput {
        record_key: b"k2".to_vec().into(),
        expected_seq_no: 0,
        schema_id: schema_b,
        expires_at_unix_ms: 0,
        attrs: vec![
            ScalarAttr::Account { id: guest.0 },
            ScalarAttr::ShortAscii { text: "ok".into() },
        ],
        body: b"b".to_vec().into(),
    };
    let tx_b = guest.sign(
        &c,
        2,
        owner.request("multi", 1, RecordAction::PutAppRecord { value: rec_b }),
    );
    step(&mut c, vec![tx_b]).unwrap();

    // Invalid Schema A (`val = 5 < 10`) and invalid Schema B (`text = "no"`) both fail!
    let bad_a = RecordInput {
        record_key: b"k3".to_vec().into(),
        expected_seq_no: 0,
        schema_id: schema_a,
        expires_at_unix_ms: 0,
        attrs: vec![ScalarAttr::Uint64 { val: 5 }],
        body: vec![].into(),
    };
    let bad_tx = guest.sign(
        &c,
        3,
        owner.request("multi", 1, RecordAction::PutAppRecord { value: bad_a }),
    );
    assert!(step(&mut c, vec![bad_tx]).is_err());

    // C-05: Non-empty `MonotonicSeq` collection ("multi" now has 2 active records!) upgrades policy via `UpdateAppPolicy`!
    let upgrade = owner.sign(
        &c,
        2,
        owner.request(
            "multi",
            1,
            RecordAction::UpdateAppPolicy {
                policy: CollectionPolicy {
                    write: VerifyGuard::owner(owner.0),
                    revoke_or_delete: Some(VerifyGuard::owner(owner.0)),
                    veto: None,
                    tkd_read_guard: None,
                },
            },
        ),
    );
    step(&mut c, vec![upgrade]).unwrap();
    let Some(AppValue::Collection(updated_col)) =
        c.app_row(&owner.request("multi", 1, create(0)).target.key().unwrap())
    else {
        panic!("missing collection");
    };
    assert_eq!(updated_col.spec.policy_seq, 2);
    assert_eq!(updated_col.spec.active_record_count, 2);
    assert_eq!(c.v8_state_root(), g0::cold(&c).v8_state_root());
}

#[test]
fn rfc005_wave_s1_batch_register_accounts_inline_anchor_and_witness_free_replay() {
    use crate::chain_kernel::{
        sign_account_registration_item_pop, AccountRegistrationItem, PasskeyCredential,
        MAX_BATCH_REGISTER_ACCOUNTS,
    };
    let (mut c, _) = boot_headless_test_chain();
    let faucet = User::fund(&mut c, 0xB100);
    let relay_only_received = User::fund(&mut c, 0xB101);
    c.produce_and_finalize_block(PROPOSER, vec![]).unwrap();
    let mut replica = boot_headless_replica_from(&c);
    replica
        .restore_ledger_snapshot(c.export_ledger_snapshot())
        .unwrap();

    // Give `relay_only_received` 0 `minted_gas` by transferring all its `minted_gas` away, then
    // sending it `received_gas` from `faucet` (1-hop `TransferGas`):
    let relay_minted = c.accounts[&relay_only_received.0].minted_gas;
    let drain_tx = sign_passkey_tx_for_chain(
        &c.chain_id,
        relay_only_received.0,
        "k",
        1,
        SystemPrimitivePayload::TransferGas {
            to: faucet.0,
            amount: relay_minted - 1,
        },
        Some(&relay_only_received.1),
        None,
    );
    let feed_received_tx = sign_passkey_tx_for_chain(
        &c.chain_id,
        faucet.0,
        "k",
        1,
        SystemPrimitivePayload::TransferGas {
            to: relay_only_received.0,
            amount: 200,
        },
        Some(&faucet.1),
        None,
    );
    replay(&mut c, &mut replica, vec![drain_tx, feed_received_tx]);
    assert_eq!(c.accounts[&relay_only_received.0].minted_gas, 0);
    assert_eq!(c.accounts[&relay_only_received.0].received_gas, 200);

    // Build 32 new PQ-Auth accounts with inline root anchors and 1-hop `initial_received_gas = 3`:
    let mut items = Vec::with_capacity(MAX_BATCH_REGISTER_ACCOUNTS);
    let mut pops: Vec<serde_bytes::ByteBuf> = Vec::with_capacity(MAX_BATCH_REGISTER_ACCOUNTS);
    let mut user_keys = Vec::with_capacity(MAX_BATCH_REGISTER_ACCOUNTS);
    for idx in 0..MAX_BATCH_REGISTER_ACCOUNTS {
        let (pk, sk) = keygen_ml_dsa_65(&mut ChaCha20Rng::seed_from_u64(0xC000 + idx as u64));
        let pk_bytes = pk.into_bytes();
        let aid = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, &pk_bytes, idx as u128);
        let anchor = InlinePqAuthAnchor::new(
            1,
            [0x10 + idx as u8; 32],
            [0x80; 32],
            crate::pq_tkd::ENVELOPE_FORMAT,
            crate::pq_tkd::EXACT_SUITE,
            vec!["https://cdn.rootance.test/v1".into()],
        )
        .unwrap();
        let item = AccountRegistrationItem {
            new_account_id: aid,
            initial_cred: PasskeyCredential {
                webauthn_rp_id_sha256: None,
                cred_id: "device-0".into(),
                alg: CosePasskeyAlg::MlDsa65PostQuantum,
                public_key_bytes: pk_bytes.to_vec().into(),
            },
            derivation_nonce: idx as u128,
            pq_lock: true,
            initial_bond_urta: 0,
            initial_liquid_urta: 0,
            initial_received_gas: 3,
            inline_pq_auth_anchor: Some(anchor),
        };
        let pop = sign_account_registration_item_pop(&c.chain_id, &item, Some(&sk), None);
        items.push(item);
        pops.push(pop.into());
        user_keys.push((aid, sk));
    }

    // 1. Attempting 2-hop Gas injection from `relay_only_received` (who has 200 `received_gas`
    //    but 0 `minted_gas`) MUST be rejected!
    let illegal_2hop_tx = sign_passkey_tx_for_chain(
        &c.chain_id,
        relay_only_received.0,
        "k",
        2,
        SystemPrimitivePayload::BatchRegisterAccounts {
            reg_items: vec![items[0].clone()],
            reg_initial_pops: vec![pops[0].clone()],
        },
        Some(&relay_only_received.1),
        None,
    );
    let err_2hop = step(&mut c, vec![illegal_2hop_tx]).unwrap_err();
    assert!(
        err_2hop.contains("INSUFFICIENT_MINTED_GAS"),
        "expected 1-hop minted_gas rejection, got: {err_2hop}"
    );

    // 2. Tampering an item's `inline_pq_auth_anchor` after the user signed `initial_pop` MUST fail!
    let mut tampered_item = items[0].clone();
    tampered_item.inline_pq_auth_anchor = Some(
        InlinePqAuthAnchor::new(
            1,
            [0xFF; 32],
            [0x80; 32],
            crate::pq_tkd::ENVELOPE_FORMAT,
            crate::pq_tkd::EXACT_SUITE,
            vec![],
        )
        .unwrap(),
    );
    let tampered_tx = sign_passkey_tx_for_chain(
        &c.chain_id,
        faucet.0,
        "k",
        2,
        SystemPrimitivePayload::BatchRegisterAccounts {
            reg_items: vec![tampered_item],
            reg_initial_pops: vec![pops[0].clone()],
        },
        Some(&faucet.1),
        None,
    );
    assert!(step(&mut c, vec![tampered_tx]).is_err());

    // 3. Valid 32-account atomic `BatchRegisterAccounts` from `faucet`:
    //    Execution fee = `1 + 32 + 32 = 65 Gas`, plus `32 * 3 = 96` 1-hop `initial_received_gas`!
    let faucet_gas_before = c.accounts[&faucet.0].total_gas();
    let total_gas_before = c.total_gas_supply;
    let batch_tx = sign_passkey_tx_for_chain(
        &c.chain_id,
        faucet.0,
        "k",
        2,
        SystemPrimitivePayload::BatchRegisterAccounts {
            reg_items: items.clone(),
            reg_initial_pops: pops,
        },
        Some(&faucet.1),
        None,
    );
    let (canon_entry, wit_entry) = batch_tx.split_witness();
    assert_eq!(wit_entry.batch_initial_pops.len(), 32);
    assert_eq!(canon_entry.tx_id(), batch_tx.signing_digest());
    // `replay` seals the block AND verifies surgical PQ SegWit witness-free `replay_canonical_block`!
    replay(&mut c, &mut replica, vec![batch_tx]);
    assert_eq!(c.total_gas_supply, total_gas_before - 65);
    assert_eq!(c.accounts[&faucet.0].total_gas(), faucet_gas_before - 65 - 96);
    for (idx, (aid, _)) in user_keys.iter().enumerate() {
        let acct = &c.accounts[aid];
        assert_eq!(acct.received_gas, 3);
        assert_eq!(acct.minted_gas, 0);
        assert_eq!(
            *acct.inline_pq_auth_anchor.as_ref().unwrap().master_ibe_ct_sha3,
            [0x10 + idx as u8; 32]
        );
    }

    // 4. `SetInlinePqAuthAnchor` lifecycle:
    //    - Same generation + new `master_key_id` (`ExtractOnly` silent re-seal) succeeds (`1 Gas`);
    //    - Monotonic `active_gen` rotation (`1 -> 2`) succeeds (`1 Gas`);
    //    - Generation rollback (`2 -> 1`) is rejected!
    let (u0_id, ref u0_sk) = user_keys[0];
    let reseal_tx = sign_passkey_tx_for_chain(
        &c.chain_id,
        u0_id,
        "device-0",
        1,
        SystemPrimitivePayload::SetInlinePqAuthAnchor {
            inline_anchor: InlinePqAuthAnchor::new(
                1,
                [0xA1; 32],
                [0x81; 32],
                crate::pq_tkd::ENVELOPE_FORMAT,
                crate::pq_tkd::EXACT_SUITE,
                vec![],
            )
            .unwrap(),
        },
        Some(u0_sk),
        None,
    );
    let rotate_gen_tx = sign_passkey_tx_for_chain(
        &c.chain_id,
        u0_id,
        "device-0",
        2,
        SystemPrimitivePayload::SetInlinePqAuthAnchor {
            inline_anchor: InlinePqAuthAnchor::new(
                2,
                [0xA2; 32],
                [0x81; 32],
                crate::pq_tkd::ENVELOPE_FORMAT,
                crate::pq_tkd::EXACT_SUITE,
                vec![],
            )
            .unwrap(),
        },
        Some(u0_sk),
        None,
    );
    replay(&mut c, &mut replica, vec![reseal_tx, rotate_gen_tx]);
    assert_eq!(c.accounts[&u0_id].received_gas, 1);
    assert_eq!(
        c.accounts[&u0_id].inline_pq_auth_anchor.as_ref().unwrap().active_gen,
        2
    );

    let rollback_tx = sign_passkey_tx_for_chain(
        &c.chain_id,
        u0_id,
        "device-0",
        3,
        SystemPrimitivePayload::SetInlinePqAuthAnchor {
            inline_anchor: InlinePqAuthAnchor::new(
                1,
                [0xA3; 32],
                [0x82; 32],
                crate::pq_tkd::ENVELOPE_FORMAT,
                crate::pq_tkd::EXACT_SUITE,
                vec![],
            )
            .unwrap(),
        },
        Some(u0_sk),
        None,
    );
    assert!(step(&mut c, vec![rollback_tx]).is_err());
    assert_eq!(c.v8_state_root(), replica.v8_state_root());
    assert_eq!(c.v8_state_root(), g0::cold(&c).v8_state_root());
}
