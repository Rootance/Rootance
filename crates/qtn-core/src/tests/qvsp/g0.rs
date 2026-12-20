//! The G0 bridge is independent of application profiles. These fixtures use
//! a real finalized legacy block, then exercise both execution and replay.
use super::*;
use crate::{
    chain_kernel::{L2_SIGNER_UNBOND_COOLDOWN_MS, UNBOND_COOLDOWN_BLOCKS, UNBOND_COOLDOWN_MS},
    stake::*,
};
use SystemPrimitivePayload as P;

const DAY: u64 = 20_000;
pub(super) fn setup(count: u64, clocked: bool) -> (Box<QuantumTrustChain>, Vec<User>) {
    let (mut c, _) = boot_headless_test_chain();
    let users = (800..800 + count).map(|i| User::fund(&mut c, i)).collect();
    c.pending_system_ops.clear();
    c.beacon_window_slots = 0;
    c.beacon_window_blocks = 0;
    if clocked {
        c.genesis_unix_ms = DAY * DAY_MS;
    }
    c.last_block_timestamp_ms = DAY * DAY_MS;
    (c, users)
}
pub(super) fn tx(c: &QuantumTrustChain, u: &User, n: u64, p: P) -> SignedPasskeyTx {
    sign_passkey_tx_for_chain(&c.chain_id, u.0, "k", n, p, Some(&u.1), None)
}
pub(super) fn at(
    c: &mut QuantumTrustChain,
    ms: u64,
    txs: Vec<SignedPasskeyTx>,
) -> Result<crate::block::FinalizedPublicBlock, String> {
    let h = c.height + 1;
    let randao = c
        .accounts
        .get(&PROPOSER)
        .map(|_| headless_gateway_randao(c));
    c.execute_simplex_block_with_randao(PROPOSER, h, ms, h, [0x55; 32], randao, vec![], txs)
}
pub(super) fn mapped(c: &QuantumTrustChain) -> StakeMapping {
    let mut m = StakeMapping::default();
    for a in c
        .accounts
        .values()
        .filter(|a| !a.account_id.is_system_reserved())
    {
        let l2 = if a.is_l2_signer { 10 * MICRO_QTN } else { 0 };
        let unbonding = if a.unbonding_uqtn == 0 {
            vec![]
        } else {
            vec![UnbondTranche {
                source: if a.is_l2_signer {
                    UnbondSource::L2SignerSelf
                } else {
                    UnbondSource::L1ValidatorSelf
                },
                amount_uqtn: a.unbonding_uqtn,
                unlock_height: a.unbond_unlock_height,
                unlock_unix_ms: a.unbond_unlock_unix_ms,
                previous: None,
            }]
        };
        m.accounts.insert(
            a.account_id,
            StakeSources {
                l1_self: a.locked_bond_uqtn - l2,
                l2_self: l2,
                l1_history: Default::default(),
                unbonding,
            },
        );
    }
    for &key in c.delegations.keys() {
        m.edge_history.insert(key, Default::default());
    }
    m
}
pub(super) fn enable(c: &mut QuantumTrustChain, mapping: StakeMapping) -> StakeAudit {
    let mut snap = c.export_ledger_snapshot();
    let h = snap.height + 1;
    let root = c.v8_state_root();
    let audit = snap.review_g0(h, &mapping).unwrap();
    assert!(snap.schedule_g0(h, mapping.clone(), [0; 32]).is_err());
    snap.schedule_g0(h, mapping, *audit.digest).unwrap();
    let bytes = to_canonical_compact_vec(&snap).unwrap();
    c.restore_ledger_snapshot(from_compact_slice(&bytes).unwrap())
        .unwrap();
    assert_eq!(
        root,
        c.v8_state_root(),
        "the H-1 commitment must not change"
    );
    audit
}
pub(super) fn cold(c: &QuantumTrustChain) -> Box<QuantumTrustChain> {
    let (root, kv) = c.export_v8_state_index().unwrap();
    let mut peer = boot_headless_replica_from(c);
    peer.restore_from_state_entries(
        &c.export_genesis_static_anchor(),
        c.last_block_header_hash,
        kv,
    )
    .unwrap();
    assert_eq!(root, peer.v8_state_root());
    let snap = c.export_ledger_snapshot();
    peer.restore_ledger_snapshot(
        from_compact_slice(&to_canonical_compact_vec(&snap).unwrap()).unwrap(),
    )
    .unwrap();
    assert_eq!(peer.staking_rewards, c.staking_rewards);
    assert_eq!(root, peer.v8_state_root());
    peer
}
fn solvency(c: &QuantumTrustChain) {
    super::super::assert_reward_pools_solvent(c);
    let mut total = 0u128;
    for a in c.accounts.values() {
        total += a.liquid_uqtn as u128
            + a.locked_bond_uqtn as u128
            + a.delegated_uqtn as u128
            + a.unbonding_uqtn as u128;
    }
    assert_eq!(total, c.total_liquid_and_locked_supply_uqtn as u128);
    c.export_ledger_snapshot().validate_g0().unwrap();
}
fn window(n: u64, height: u64, idx: u32) -> Observation {
    Observation {
        id: WindowId {
            instance: 1,
            proposal: n,
        },
        created_height: height,
        created_tx_idx: idx,
        period_ms: MAX_WINDOW_MS,
    }
}
pub(super) fn delegate(v: AccountId, amount: u64) -> P {
    P::DelegateStake {
        validator_account: v,
        amount_uqtn: amount,
    }
}
pub(super) fn withdraw(v: AccountId, amount: u64) -> P {
    P::UndelegateStake {
        validator_account: v,
        amount_uqtn: amount,
    }
}
pub(super) fn switch(from: AccountId, to: AccountId, amount: u64) -> P {
    P::RedelegateStake {
        validator_account: from,
        new_validator_account: to,
        amount_uqtn: amount,
    }
}

#[test]
fn qvsp_g0_cutover_reconciliation_preview_undo_and_cold_replay() {
    let (mut c, u) = setup(3, true);
    let (a, b, d) = (&u[0], &u[1], &u[2]);
    c.set_l2_signer_status(a.0, true).unwrap();
    let inactive = tx(&c, a, 1, P::BondL2SignerStake { amount_uqtn: 5 });
    assert!(ChainAuthSnapshot::from_chain(&c)
        .verify_mempool_tx_admission(&inactive)
        .is_err());
    assert!(step(&mut c, vec![inactive]).is_err());
    let genesis_actions = vec![
        tx(&c, a, 1, P::InitiateUnbond { amount_uqtn: 10 }),
        tx(&c, d, 1, delegate(b.0, 100)),
    ];
    step(&mut c, genesis_actions).unwrap();
    let snap = c.export_ledger_snapshot();
    let mut m = mapped(&c);
    let observed = window(1, 2, 0);
    m.observations.push(observed);
    let mut bad = m.clone();
    bad.accounts.remove(&a.0);
    assert!(snap.review_g0(2, &bad).is_err());
    let mut bad = m.clone();
    bad.accounts.get_mut(&a.0).unwrap().l2_self += 1;
    assert!(snap.review_g0(2, &bad).is_err());
    let mut bad = m.clone();
    bad.accounts.get_mut(&a.0).unwrap().unbonding[0].unlock_unix_ms -= 1;
    assert!(snap.review_g0(2, &bad).is_err());
    let mut bad = m.clone();
    bad.edge_history.clear();
    assert!(snap.review_g0(2, &bad).is_err());
    let mut insolvent = snap.clone();
    insolvent.staking_rewards.signer_carry_uqtn += 1;
    assert!(insolvent.review_g0(2, &m).is_err());
    let audit = enable(&mut c, m);
    let old = &audit.accounts[&a.0];
    assert_eq!(old.before_principal, 20 * MICRO_QTN);
    assert_eq!(old.before_principal, old.after_principal);
    assert_eq!(old.old_weights, [20 * MICRO_QTN - 10; 2]);
    assert_eq!(old.new_weights, [10 * MICRO_QTN - 10, 10 * MICRO_QTN]);
    assert_eq!(old.cooling, 10);
    assert_eq!(old.pending, c.staking_rewards.pending[&a.0]);
    for i in 0..2 {
        assert_eq!(audit.pool_balances[i], audit.pending[i] + audit.carry[i]);
    }
    let mut peer = cold(&c);
    let root = c.v8_state_root();
    let first = tx(&c, d, 2, withdraw(b.0, 30));
    let rejected = tx(&c, d, 2, switch(b.0, AccountId::from_u128(1u128 << 90), 30));
    let outcome = c
        .prepare_simplex_block_filtered_with_randao(
            PROPOSER,
            2,
            c.last_block_timestamp_ms + 2000,
            2,
            [0x55; 32],
            c.accounts
                .get(&PROPOSER)
                .map(|_| headless_gateway_randao(&c)),
            vec![],
            vec![],
            vec![],
            vec![rejected, first.clone()],
            true,
        )
        .unwrap();
    assert_eq!(outcome.rejected_txs.len(), 1);
    assert_eq!(outcome.accepted_txs, vec![first.clone()]);
    assert_eq!(root, c.v8_state_root());
    let delta = outcome.prepared.state_delta();
    let writes = delta.to_kv_writes().unwrap();
    let key = deleg_state_key(&d.0, &b.0);
    assert_eq!(writes.iter().filter(|(k, _)| *k == key).count(), 1);
    assert_eq!(
        writes
            .iter()
            .find(|(k, _)| *k == key)
            .unwrap()
            .1
            .as_ref()
            .unwrap()[0],
        TAG_STAKE_EDGE
    );
    let undo = c
        .apply_state_delta_reversible(delta, [0x33; 32], None)
        .unwrap();
    let expected = c.v8_state_root();
    undo.rollback(&mut c).unwrap();
    assert_eq!(c.v8_state_root(), root);
    replay(&mut c, &mut peer, vec![first]);
    assert_eq!(expected, c.v8_state_root());
    assert!(c.delegations.is_empty());
    assert_eq!(c.validator_delegated_stake_uqtn(&b.0), 70);
    let edge = StakeObject::Edge {
        owner: d.0,
        validator: b.0,
    };
    assert_eq!(c.stake_at(observed.id, edge).unwrap().mature, 100);
    assert_eq!(
        c.stake_at(observed.id, StakeObject::Inbound { account: b.0 })
            .unwrap()
            .mature,
        100
    );
    assert_eq!(
        c.stake_at(observed.id, StakeObject::Global).unwrap().mature,
        audit.new_weights[0]
    );
    assert_eq!(
        c.accounts[&a.0].signer_cooldown(),
        (old.cooling, old.unlock_height, old.unlock_ms)
    );
    solvency(&c);
    let mut other = cold(&c);
    let mut corrupt = c.export_ledger_snapshot();
    corrupt
        .accounts
        .iter_mut()
        .find(|acct| acct.account_id == a.0)
        .unwrap()
        .locked_bond_uqtn += 1;
    assert!(other.restore_ledger_snapshot(corrupt).is_err());
    let mut corrupt = c.export_ledger_snapshot();
    corrupt
        .staking_rewards
        .g0
        .as_mut()
        .unwrap()
        .validator
        .division_remainder ^= 1;
    assert!(other.restore_ledger_snapshot(corrupt).is_err());
    let mut corrupt = c.export_ledger_snapshot();
    corrupt.stake_rows.pop();
    assert!(other.restore_ledger_snapshot(corrupt).is_err());
    let mut corrupt = c.export_ledger_snapshot();
    corrupt
        .g0_cutover
        .as_mut()
        .unwrap()
        .mapping
        .observations
        .clear();
    assert!(other.restore_ledger_snapshot(corrupt).is_err());
    assert_eq!(other.v8_state_root(), c.v8_state_root());
}

#[test]
fn qvsp_g0_two_sources_rewards_and_independent_unbond_deadlines() {
    let (mut c, u) = setup(2, true);
    let a = &u[0];
    c.set_l2_signer_status(a.0, true).unwrap();
    let m = mapped(&c);
    enable(&mut c, m);
    let mut r = cold(&c);
    let actions = vec![
        tx(
            &c,
            a,
            1,
            P::BondL2SignerStake {
                amount_uqtn: 2 * MICRO_QTN,
            },
        ),
        tx(
            &c,
            a,
            2,
            P::InitiateL2Unbond {
                amount_uqtn: 5 * MICRO_QTN,
            },
        ),
        tx(
            &c,
            a,
            3,
            P::InitiateUnbond {
                amount_uqtn: 3 * MICRO_QTN,
            },
        ),
    ];
    replay(&mut c, &mut r, actions);
    let first = c.last_block_timestamp_ms;
    assert_eq!(c.accounts[&a.0].total_gas(), 497);
    let acct = &c.accounts[&a.0];
    assert_eq!(acct.signer_bond(), 7 * MICRO_QTN);
    assert_eq!(acct.validator_bond(), 7 * MICRO_QTN);
    assert_eq!(acct.locked_bond_uqtn, 14 * MICRO_QTN);
    assert_eq!(acct.unbonding_uqtn, 8 * MICRO_QTN);
    assert_eq!(
        acct.unbond_unlock_unix_ms,
        first + L2_SIGNER_UNBOND_COOLDOWN_MS
    );
    assert_eq!(acct.stake_sheet.as_ref().unwrap().unbonding.len(), 2);
    let paid = c.staking_reward_balance(&a.0).unwrap();
    let v = c.accounts[&AccountId::VALIDATOR_POOL].liquid_uqtn;
    assert!(paid.validator_uqtn.abs_diff(v / 3) <= 1);
    assert!(paid.signer_uqtn > 0);
    let liquid = acct.liquid_uqtn;
    let claim = tx(&c, a, 4, P::ClaimStakingRewards);
    replay(&mut c, &mut r, vec![claim]);
    assert_eq!(c.accounts[&a.0].liquid_uqtn, liquid + paid.total().unwrap());
    let early = tx(&c, a, 5, P::ClaimUnbonded);
    assert!(at(&mut c, first + UNBOND_COOLDOWN_MS - 1, vec![early.clone()]).is_err());
    at(&mut c, first + UNBOND_COOLDOWN_MS, vec![early]).unwrap();
    assert_eq!(c.accounts[&a.0].unbonding_uqtn, 5 * MICRO_QTN);
    let mut c = cold(&c);
    let unlock = tx(&c, a, 6, P::ClaimUnbonded);
    assert!(at(
        &mut c,
        first + L2_SIGNER_UNBOND_COOLDOWN_MS - 1,
        vec![unlock.clone()]
    )
    .is_err());
    at(&mut c, first + L2_SIGNER_UNBOND_COOLDOWN_MS, vec![unlock]).unwrap();
    assert_eq!(c.accounts[&a.0].unbonding_uqtn, 0);
    assert_eq!(c.accounts[&a.0].unbond_unlock_height, 0);
    solvency(&c);
}

#[test]
fn qvsp_g0_redelegation_original_dates_and_liability_no_snapshot_reassignment() {
    let (mut c, u) = setup(4, true);
    let (d, other, v, w) = (&u[0], &u[1], u[2].0, u[3].0);
    let h1 = vec![
        tx(&c, d, 1, delegate(v, 100)),
        tx(&c, other, 1, delegate(v, 77)),
    ];
    step(&mut c, h1).unwrap();
    let mut m = mapped(&c);
    m.edge_history.insert(
        (other.0, v),
        WarmupRing16 {
            slots: vec![(DAY as u32, 77)],
        },
    );
    let before = window(1, 2, 0);
    let after = window(2, 2, 1);
    m.observations = vec![before, after];
    enable(&mut c, m);
    let mut r = cold(&c);
    let txs = vec![
        tx(&c, d, 2, switch(v, w, 70)),
        tx(&c, d, 3, withdraw(v, 10)),
    ];
    replay(&mut c, &mut r, txs);
    let start = c.last_block_timestamp_ms;
    assert_eq!(c.accounts[&d.0].total_gas(), 497);
    let src = StakeObject::Edge {
        owner: d.0,
        validator: v,
    };
    let dst = StakeObject::Edge {
        owner: d.0,
        validator: w,
    };
    assert_eq!(c.stake_at(before.id, src).unwrap().mature, 100);
    assert_eq!(c.stake_at(before.id, dst).unwrap().mature, 0);
    assert_eq!(c.stake_at(after.id, src).unwrap().mature, 30);
    assert_eq!(c.stake_at(after.id, dst).unwrap().mature, 70);
    assert_eq!(
        c.stake_at(after.id, StakeObject::Inbound { account: v })
            .unwrap()
            .mature,
        30
    );
    assert_eq!(
        c.accounts[&v]
            .stake_sheet
            .as_ref()
            .unwrap()
            .inbound_warmup
            .slots,
        vec![(DAY as u32, 77)]
    );
    let original = c.delegated_position(d.0, w).unwrap().lots[0]
        .previous
        .unwrap();
    assert_eq!(original.validator, v);
    assert_eq!(original.until_unix_ms, start + UNBOND_COOLDOWN_MS);
    let withdraw_moved = tx(&c, d, 4, withdraw(w, 20));
    replay(&mut c, &mut r, vec![withdraw_moved]);
    let s = c.accounts[&d.0].stake_sheet.as_ref().unwrap();
    assert!(s
        .unbonding
        .iter()
        .any(|t| t.previous == Some(original) && t.amount_uqtn == 20));
    let root = c.v8_state_root();
    let locked = tx(&c, d, 5, switch(w, v, 50));
    assert!(at(&mut c, start + UNBOND_COOLDOWN_MS - 1, vec![locked.clone()]).is_err());
    assert_eq!(root, c.v8_state_root());
    at(&mut c, start + UNBOND_COOLDOWN_MS, vec![locked]).unwrap();
    assert!(c.delegated_position(d.0, w).is_none());
    assert!(c.stake_at(before.id, src).is_err());
    assert!(c.staking_rewards.g0.as_ref().unwrap().windows.is_empty());
    assert_eq!(c.validator_delegated_stake_uqtn(&v), 147);
    solvency(&c);
    cold(&c);
}

#[test]
fn qvsp_g0_clockless_height_eight_slots_and_merge_only_same_source() {
    let (mut c, u) = setup(10, false);
    let a = &u[0];
    let m = mapped(&c);
    enable(&mut c, m);
    let mut txs = vec![];
    for (i, v) in u[1..].iter().enumerate() {
        txs.push(tx(&c, a, 1 + i as u64, delegate(v.0, 40)));
    }
    step(&mut c, txs).unwrap();
    let txs = u[1..9]
        .iter()
        .enumerate()
        .map(|(i, v)| tx(&c, a, 10 + i as u64, withdraw(v.0, 10)))
        .collect();
    step(&mut c, txs).unwrap();
    let root = c.v8_state_root();
    let no_slot = tx(&c, a, 18, withdraw(u[9].0, 1));
    assert!(step(&mut c, vec![no_slot])
        .unwrap_err()
        .contains("SLOTS_FULL"));
    assert_eq!(c.v8_state_root(), root);
    let merge = tx(&c, a, 18, withdraw(u[1].0, 11));
    step(&mut c, vec![merge]).unwrap();
    let s = c.accounts[&a.0].stake_sheet.as_ref().unwrap();
    assert_eq!(s.unbonding.len(), MAX_UNBOND_TRANCHES);
    assert_eq!(s.unbonding[0].amount_uqtn, 21);
    assert_eq!(
        s.unbonding[0].unlock_height,
        c.height + UNBOND_COOLDOWN_BLOCKS
    );
    let claim = tx(&c, a, 19, P::ClaimUnbonded);
    assert!(at(&mut c, (DAY + 100) * DAY_MS, vec![claim]).is_err());
    solvency(&c);
    cold(&c);
}

#[test]
fn qvsp_g0_split_penalties_and_gateway_rollback() {
    let (mut c, users) = setup(2, true);
    let a = &users[0];
    c.set_l2_signer_status(a.0, true).unwrap();
    let mut m = mapped(&c);
    let w = window(1, 1, 0);
    m.observations.push(w);
    enable(&mut c, m);
    let penalty = |slash_uqtn| SystemOp::SlashValidator {
        account: a.0,
        slash_uqtn,
    };
    assert!(c.apply_system_op(penalty(1)).is_err());
    assert!(c.pending_system_ops.is_empty());
    let txs = vec![
        tx(
            &c,
            a,
            1,
            P::InitiateL2Unbond {
                amount_uqtn: 3 * MICRO_QTN,
            },
        ),
        tx(&c, a, 2, delegate(users[1].0, 10)),
    ];
    step(&mut c, txs).unwrap();
    let obj = StakeObject::SelfBond { account: a.0 };
    let old = c.stake_at(w.id, obj).unwrap();
    let before = c.export_ledger_snapshot();
    let credit = SystemOp::FaucetCredit {
        account: a.0,
        opening: None,
        add_bond_uqtn: 37,
        add_liquid_uqtn: 1,
        add_gas: 0,
    };
    assert!(c
        .apply_system_ops_atomic(vec![credit.clone(), penalty(3), penalty(11 * MICRO_QTN)])
        .is_err());
    assert_eq!(
        to_canonical_compact_vec(&before).unwrap(),
        to_canonical_compact_vec(&c.export_ledger_snapshot()).unwrap()
    );
    let mut signer = c.accounts[&a.0].clone();
    let mut header = c.staking_rewards.g0.clone();
    let now = StakeTime {
        height: c.height,
        timestamp_ms: c.last_block_timestamp_ms,
        clocked: true,
    };
    let mut rows = crate::mtc_plants::OverlayMap::new(&c.stake_rows);
    assert_eq!(
        signer.slashable(true).unwrap(),
        (7 * MICRO_QTN, 10 * MICRO_QTN)
    );
    signer
        .apply_slash(
            header.as_deref_mut(),
            &mut rows,
            now,
            true,
            7 * MICRO_QTN,
            2 * MICRO_QTN,
        )
        .unwrap();
    assert_eq!(signer.signer_cooldown().0, MICRO_QTN);
    assert_eq!(signer.signer_bond(), 0);
    assert_eq!(signer.validator_bond(), 10 * MICRO_QTN);
    assert_eq!(signer.delegated_uqtn, 10);
    assert_eq!(header, c.staking_rewards.g0);
    c.apply_system_ops_atomic(vec![credit, penalty(10 * MICRO_QTN)])
        .unwrap();
    let acct = &c.accounts[&a.0];
    assert_eq!(acct.validator_bond(), 37);
    assert_eq!(acct.signer_bond(), 7 * MICRO_QTN);
    assert_eq!(acct.signer_cooldown().0, 3 * MICRO_QTN);
    assert_eq!(acct.delegated_uqtn, 10);
    assert_eq!(c.stake_at(w.id, obj).unwrap(), old);
    assert_eq!(old.mature, 10 * MICRO_QTN);
    solvency(&c);
}

#[test]
fn qvsp_g0_action_wire_and_signing_vectors() {
    // Independent canonical CBOR and SHA3-256 vectors, chain g0, account
    // 1 << 64, credential k, nonce 1, amount 42 micro-QTN.
    for (payload, wire, digest) in [
        (P::BondL2SignerStake { amount_uqtn:42 },"a171426f6e644c325369676e65725374616b65a10d182a","38810522aa37ce5a98657dcceb6b5896393912c1f2eb6c00e4ea9d42999d2dad"),
        (P::InitiateL2Unbond { amount_uqtn:42 },"a170496e6974696174654c32556e626f6e64a10d182a","4494130a2b6a4faa10c392074183278c8af83cde04ff7b54d1327888a43485a3"),
        (switch(AccountId::from_u128(2 << 64),AccountId::from_u128(3 << 64),42),"a16f526564656c65676174655374616b65a30d182a0e500000000000000002000000000000000018695000000000000000030000000000000000","016757e98cfdc2d6b5fb8922a2042edefb5acb45d5aef36bc460a19956d38d11"),
    ] {
        let tx = SignedPasskeyTx {
            chain_id:"g0".into(),
            sender:AccountId::from_u128(1<<64),
            cred_id:"k".into(),
            nonce:1,
            payload,
            signature:Default::default(),
            qvsp_witness:None,
        };
        assert_eq!(hex::encode(cbor2::to_canonical_vec(&tx.payload).unwrap()),wire);
        assert_eq!(hex::encode(tx.signing_digest()),digest);
    }
}

#[test]
fn qvsp_g0_system_weights_wait_for_the_executing_block() {
    let (mut c, u) = setup(2, true);
    let mapping = mapped(&c);
    enable(&mut c, mapping);
    let midnight = (DAY + 1) * DAY_MS;
    at(&mut c, midnight - 2000, vec![]).unwrap();
    let mut peer = cold(&c);
    let newcomer = User::fund(&mut c, 981);
    let mut c = cold(&c); // persist the unsealed journal too
    let amount = 20 * MICRO_QTN;
    let ms = midnight + 3_600_000;
    let bond = tx(
        &c,
        &u[0],
        1,
        P::BondStake {
            amount_uqtn: amount,
        },
    );
    let before = c.v8_state_root();
    assert!(at(&mut c, ms, vec![bond.clone(), bond.clone()]).is_err());
    assert_eq!(c.v8_state_root(), before);
    let block = at(&mut c, ms, vec![bond]).unwrap();
    let header = block.to_standalone_simplex_header(
        c.latest_strong_beacon,
        c.latest_strong_beacon_round,
        None,
    );
    peer.replay_canonical_block(
        &StoredCanonicalBlock::from_finalized(header, &block, "g0"),
        None,
    )
    .unwrap();
    assert_eq!(c.v8_state_root(), peer.v8_state_root());
    for id in [u[0].0, newcomer.0] {
        let sheet = c.accounts[&id].stake_sheet.as_ref().unwrap();
        assert_eq!(sheet.l1_self_warmup.slots, vec![((DAY + 1) as u32, amount)]);
        assert!(sheet.pending_system.is_none());
    }
    assert_eq!(
        c.staking_reward_balance(&newcomer.0)
            .unwrap()
            .validator_uqtn,
        0
    );
    assert_eq!(
        c.staking_reward_balance(&u[0].0).unwrap(),
        c.staking_reward_balance(&u[1].0).unwrap()
    );
    solvency(&cold(&c));
    let next = User::fund(&mut c, 982);
    let same = at(&mut c, ms + 1, vec![]).unwrap();
    assert_eq!(same.emission_slots, 0);
    assert_eq!(c.staking_reward_balance(&next.0).unwrap().validator_uqtn, 0);
    solvency(&cold(&c));
}
