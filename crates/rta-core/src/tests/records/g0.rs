//! Native genesis-first per-source stake, lazy `Q64.64` F1 rewards, active-committee L2
//! `SIGNER_POOL` gating, zero-stake auto-collapse, and on-chain `VestingSchedule` fixtures.
use super::*;
use crate::{
    chain_kernel::{
        GatewayOperation, L2_SIGNER_UNBOND_COOLDOWN_MS, UNBOND_COOLDOWN_BLOCKS, UNBOND_COOLDOWN_MS,
    },
    committee::{CommitteeEpochState, L2SignerRegistration, ThresholdKeySlot},
    stake::*,
};
use fips204::traits::KeyGen;
use std::collections::BTreeMap;
use SystemPrimitivePayload as P;

const DAY: u64 = 20_000;

pub(super) fn setup(count: u64, clocked: bool) -> (Box<Chain>, Vec<User>) {
    let (mut c, _) = boot_headless_test_chain();
    // Fund users while `last_block_timestamp_ms == 0` (`day == 0`) so their 20 RTA genesis
    // self-bond is already >= 7 days mature at `DAY = 20_000`.
    let users = (800..800 + count).map(|i| User::fund(&mut c, i)).collect();
    c.clear_genesis_system_ops();
    c.beacon_window_slots = 0;
    c.beacon_window_blocks = 0;
    if clocked {
        c.genesis_unix_ms = DAY * DAY_MS;
    }
    c.last_block_timestamp_ms = DAY * DAY_MS;
    (c, users)
}

pub(super) fn tx(c: &Chain, u: &User, n: u64, p: P) -> SignedPasskeyTx {
    sign_passkey_tx_for_chain(&c.chain_id, u.0, "k", n, p, Some(&u.1), None)
}

pub(super) fn at(
    c: &mut Chain,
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

pub(super) fn cold(c: &Chain) -> Box<Chain> {
    let (root, kv) = (c.v8_state_root(), c.build_standalone_v8_kv_map().unwrap());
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

fn solvency(c: &Chain) {
    super::super::assert_reward_pools_solvent(c);
    let mut total = 0u128;
    for a in c.accounts.values() {
        total += a.own_total_urta().unwrap() as u128;
    }
    assert_eq!(total, c.total_liquid_and_locked_supply_urta as u128);
    let _ = cold(c);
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

fn open_window_on_chain(c: &mut Chain, obs: Observation) {
    let now = StakeTime {
        height: c.height,
        timestamp_ms: c.last_block_timestamp_ms,
        clocked: c.genesis_unix_ms != 0,
    };
    c.staking_rewards.header.open(obs, now).unwrap();
}

fn seed_active_ica_committee(c: &mut Chain, members: &[AccountId], l2_bond_each: u64) {
    assert!(members.len() >= 2);
    for (idx, &acct) in members.iter().enumerate() {
        c.seed_genesis_l2_signer_bond(acct, l2_bond_each).unwrap();
        let (ek, _) =
            rta_zk::ml_kem_768_keygen_from_seed([idx as u8 + 1; 32], [idx as u8 + 41; 32]);
        c.l2_signers.insert(
            acct,
            L2SignerRegistration {
                account: acct,
                auth_pk: ml_dsa_65::KG::keygen_from_seed(&[71 + idx as u8; 32])
                    .0
                    .into_bytes()
                    .into(),
                kem_ek: ek.to_vec().into(),
                endpoint_hint: "127.0.0.1:9100".into(),
                registered_height: 0,
                active: true,
                key_lock_until_height: 0,
            },
        );
    }
    let pk = ml_dsa_65::KG::keygen_from_seed(&[91; 32]).0.into_bytes();
    c.bootstrap_committee_epoch(CommitteeEpochState {
        key_slot: ThresholdKeySlot::Ica,
        epoch: 1,
        threshold: 2,
        public_key_bytes: pk.to_vec().into(),
        members: members
            .iter()
            .enumerate()
            .map(|(i, &id)| (i as u32 + 1, id))
            .collect(),
        share_commitments: members
            .iter()
            .enumerate()
            .map(|(i, _)| (i as u32 + 1, [i as u8 + 1; 32].into()))
            .collect(),
        transport_keys: BTreeMap::new(),
        pending_reshare: None,
        pairwise_seed_commitments: BTreeMap::new(),
        pair_versions: BTreeMap::new(),
        active_signing_disputes: BTreeMap::new(),
    })
    .unwrap();
    c.clear_genesis_system_ops();
}

pub(super) fn delegate(v: AccountId, amount: u64) -> P {
    P::DelegateStake {
        validator_account: v,
        amount_urta: amount,
        max_commission_bps: 2_000,
    }
}

pub(super) fn withdraw(v: AccountId, amount: u64) -> P {
    P::UndelegateStake {
        validator_account: v,
        amount_urta: amount,
    }
}

pub(super) fn switch(from: AccountId, to: AccountId, amount: u64) -> P {
    P::RedelegateStake {
        validator_account: from,
        new_validator_account: to,
        amount_urta: amount,
        max_commission_bps: 2_000,
    }
}

#[test]
fn genesis_bond_minimum_updates_existing_committee_weights() {
    let (mut c, u) = setup(7, true);
    seed_active_ica_committee(&mut c, &[u[0].0, u[1].0], 1000 * MICRO_RTA);
    let mut s = c.export_ledger_snapshot();
    s.schedule_records(1).unwrap();
    s.schedule_records_q1(1).unwrap();
    s.schedule_records_q2(1, false).unwrap();
    s.schedule_records_g1(1).unwrap();
    let council = std::array::from_fn(|i| u[i].0);
    s.schedule_records_g2(1, u[5].0, u[6].0, council, 10)
        .unwrap();
    assert_eq!(s.staking_rewards.header.signer.weight, 4 * 500 * MICRO_RTA);
    s.set_genesis_min_bonds(10 * MICRO_RTA, 200 * MICRO_RTA)
        .unwrap();
    assert_eq!(s.staking_rewards.header.signer.weight, 4 * 1000 * MICRO_RTA);
    c.restore_ledger_snapshot(s.clone()).unwrap();
    let seat = s
        .accounts
        .iter_mut()
        .find(|a| a.account_id == u[0].0)
        .unwrap();
    // The effective weight is unchanged, but this would misprice a later top-up.
    seat.stake.as_mut().unwrap().l2_reward_bond_cap_urta += 1;
    assert!(c
        .restore_ledger_snapshot(s)
        .unwrap_err()
        .contains("L2 reward cap"));
}

#[test]
fn records_g0_filtered_undo_checkpoints_and_snapshot_invariants() {
    let (mut c, u) = setup(3, true);
    let (a, b, d) = (&u[0], &u[1], &u[2]);
    let setup_txs = vec![
        tx(&c, a, 1, P::InitiateUnbond { amount_urta: 10 }),
        tx(&c, d, 1, delegate(b.0, 100)),
    ];
    step(&mut c, setup_txs).unwrap();
    // Advance 8 days so the 100 uRTA delegation from `d -> b` matures before checkpointing.
    let mature_ts = c.last_block_timestamp_ms + 8 * DAY_MS;
    at(&mut c, mature_ts, vec![]).unwrap();
    let observed = window(1, c.height, 0);
    open_window_on_chain(&mut c, observed);
    let mature_global_at_open = c.staking_rewards.header.global.principal;

    let mut peer = cold(&c);
    let root = c.v8_state_root();
    let next_h = c.height + 1;
    let first = tx(&c, d, 2, withdraw(b.0, 30));
    let rejected = tx(&c, d, 2, switch(b.0, AccountId::from_u128(1u128 << 90), 30));
    let outcome = c
        .prepare_simplex_block_filtered_with_randao(
            PROPOSER,
            next_h,
            c.last_block_timestamp_ms + 2000,
            next_h,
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
    assert_eq!(c.validator_delegated_stake_urta(&b.0), 70);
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
        mature_global_at_open
    );
    solvency(&c);

    let mut other = cold(&c);
    let mut corrupt = c.export_ledger_snapshot();
    corrupt
        .accounts
        .iter_mut()
        .find(|acct| acct.account_id == a.0)
        .unwrap()
        .stake
        .as_mut()
        .unwrap()
        .l1_self_bond_urta += 1;
    assert!(other.restore_ledger_snapshot(corrupt).is_err());

    let mut corrupt = c.export_ledger_snapshot();
    corrupt.staking_rewards.header.validator.division_remainder ^= 1;
    assert!(other.restore_ledger_snapshot(corrupt).is_err());

    let mut corrupt = c.export_ledger_snapshot();
    corrupt.stake_rows.pop();
    assert!(other.restore_ledger_snapshot(corrupt).is_err());

    let mut corrupt = c.export_ledger_snapshot();
    corrupt
        .accounts
        .iter_mut()
        .find(|acct| acct.account_id == a.0)
        .unwrap()
        .stake
        .as_mut()
        .unwrap()
        .l2_reward_active = true;
    assert!(
        other.restore_ledger_snapshot(corrupt).is_err(),
        "forged l2_reward_active without active committee membership must fail restore"
    );
    assert_eq!(other.v8_state_root(), c.v8_state_root());
}

#[test]
fn records_g0_two_sources_rewards_and_independent_unbond_deadlines() {
    let (mut c, u) = setup(3, true);
    // `u[0]` and `u[1]` serve on the active Ica committee (10 RTA L2 bond each); `u[2]` is a
    // registered L2 signer NOT on any active committee (`l2_reward_active == false`).
    let (a, b, standby) = (&u[0], &u[1], &u[2]);
    // Move 10 RTA of `a`'s 20 RTA L1 bond into L2 bond so `a` starts with 10 L1 + 10 L2;
    // keep `b` at 20 L1 and add 10 L2; give `standby` 10 L2 outside the committee.
    c.move_genesis_l1_bond_to_l2_signer(a.0, 10 * MICRO_RTA)
        .unwrap();
    c.seed_genesis_l2_signer_bond(a.0, 100 * MICRO_RTA).unwrap();
    c.seed_genesis_l2_signer_bond(b.0, 110 * MICRO_RTA).unwrap();
    c.seed_genesis_l2_signer_bond(standby.0, 110 * MICRO_RTA)
        .unwrap();
    for (idx, acct) in [a.0, b.0, standby.0].into_iter().enumerate() {
        let (ek, _) =
            rta_zk::ml_kem_768_keygen_from_seed([idx as u8 + 1; 32], [idx as u8 + 31; 32]);
        c.l2_signers.insert(
            acct,
            L2SignerRegistration {
                account: acct,
                auth_pk: ml_dsa_65::KG::keygen_from_seed(&[81 + idx as u8; 32])
                    .0
                    .into_bytes()
                    .into(),
                kem_ek: ek.to_vec().into(),
                endpoint_hint: "127.0.0.1:9100".into(),
                registered_height: 0,
                active: true,
                key_lock_until_height: 0,
            },
        );
    }
    let pk = ml_dsa_65::KG::keygen_from_seed(&[92; 32]).0.into_bytes();
    c.bootstrap_committee_epoch(CommitteeEpochState {
        key_slot: ThresholdKeySlot::Ica,
        epoch: 1,
        threshold: 2,
        public_key_bytes: pk.to_vec().into(),
        members: [(1, a.0), (2, b.0)].into(),
        share_commitments: [(1, [1; 32].into()), (2, [2; 32].into())].into(),
        transport_keys: BTreeMap::new(),
        pending_reshare: None,
        pairwise_seed_commitments: BTreeMap::new(),
        pair_versions: BTreeMap::new(),
        active_signing_disputes: BTreeMap::new(),
    })
    .unwrap();
    c.clear_genesis_system_ops();
    assert!(c.accounts[&a.0].l2_reward_active());
    assert!(c.accounts[&b.0].l2_reward_active());
    assert!(!c.accounts[&standby.0].l2_reward_active());

    let mut r = cold(&c);
    let actions = vec![
        tx(
            &c,
            a,
            1,
            P::BondL2SignerStake {
                amount_urta: 2 * MICRO_RTA,
            },
        ),
        tx(
            &c,
            a,
            2,
            P::InitiateL2Unbond {
                amount_urta: 5 * MICRO_RTA,
            },
        ),
        tx(
            &c,
            a,
            3,
            P::InitiateUnbond {
                amount_urta: 3 * MICRO_RTA,
            },
        ),
    ];
    replay(&mut c, &mut r, actions);
    let first = c.last_block_timestamp_ms;
    assert_eq!(c.accounts[&a.0].total_gas(), 497);
    let acct = &c.accounts[&a.0];
    assert_eq!(acct.signer_bond(), 107 * MICRO_RTA);
    assert_eq!(acct.validator_bond(), 7 * MICRO_RTA);
    assert_eq!(acct.unbonding_total(), 8 * MICRO_RTA);
    assert_eq!(acct.stake.as_ref().unwrap().unbonding.len(), 2);
    assert_eq!(
        acct.signer_cooldown(),
        (
            5 * MICRO_RTA,
            c.height + crate::chain_kernel::L2_SIGNER_UNBOND_COOLDOWN_BLOCKS,
            first + L2_SIGNER_UNBOND_COOLDOWN_MS
        )
    );
    let paid = c.staking_reward_balance(&a.0).unwrap();
    assert!(paid.validator_urta > 0);
    assert!(paid.signer_urta > 0);
    assert_eq!(
        c.staking_reward_balance(&standby.0).unwrap().signer_urta,
        0,
        "non-committee L2 registrant must earn 0 SIGNER_POOL"
    );

    let liquid = acct.liquid_urta;
    let claim = tx(&c, a, 4, P::ClaimStakingRewards);
    replay(&mut c, &mut r, vec![claim]);
    assert_eq!(c.accounts[&a.0].liquid_urta, liquid + paid.total().unwrap());

    let early = tx(&c, a, 5, P::ClaimUnbonded);
    assert!(at(&mut c, first + UNBOND_COOLDOWN_MS - 1, vec![early.clone()]).is_err());
    at(&mut c, first + UNBOND_COOLDOWN_MS, vec![early]).unwrap();
    assert_eq!(c.accounts[&a.0].unbonding_total(), 5 * MICRO_RTA);

    let mut c = cold(&c);
    let unlock = tx(&c, a, 6, P::ClaimUnbonded);
    assert!(at(
        &mut c,
        first + L2_SIGNER_UNBOND_COOLDOWN_MS - 1,
        vec![unlock.clone()]
    )
    .is_err());
    at(&mut c, first + L2_SIGNER_UNBOND_COOLDOWN_MS, vec![unlock]).unwrap();
    assert_eq!(c.accounts[&a.0].unbonding_total(), 0);
    solvency(&c);
}

#[test]
fn records_g0_redelegation_original_dates_and_liability_no_snapshot_reassignment() {
    let (mut c, u) = setup(4, true);
    let (d, other, v, w) = (&u[0], &u[1], u[2].0, u[3].0);
    // Delegate `d -> v` (100) 8 days before `other -> v` (77) so `d`'s lot is mature at `DAY + 8`
    // while `other`'s lot is still in warmup on `DAY + 8`.
    let d_tx = tx(&c, d, 1, delegate(v, 100));
    step(&mut c, vec![d_tx]).unwrap();
    let day_plus_8_ms = (DAY + 8) * DAY_MS;
    let other_tx = tx(&c, other, 1, delegate(v, 77));
    at(&mut c, day_plus_8_ms, vec![other_tx]).unwrap();
    let before = window(1, c.height, 0);
    let after = window(2, c.height, 1);
    open_window_on_chain(&mut c, before);
    open_window_on_chain(&mut c, after);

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
    assert_eq!(c.stake_at(after.id, src).unwrap().mature, 100);
    assert_eq!(c.stake_at(after.id, dst).unwrap().mature, 0);
    assert_eq!(
        c.stake_at(after.id, StakeObject::Inbound { account: v })
            .unwrap()
            .mature,
        100
    );
    assert_eq!(
        c.accounts[&v]
            .stake
            .as_ref()
            .unwrap()
            .inbound_warmup
            .slots,
        vec![(DAY as u32, 20), ((DAY + 8) as u32, 77)]
    );
    assert_eq!(c.delegated_position(d.0, w).unwrap().amount_urta, 70);
    let withdraw_moved = tx(&c, d, 4, withdraw(w, 20));
    replay(&mut c, &mut r, vec![withdraw_moved]);
    let s = c.accounts[&d.0].stake.as_ref().unwrap();
    assert!(s.unbonding.iter().any(|t| {
        t.source == crate::stake::UnbondSource::Delegated { validator: w } && t.amount_urta == 20
    }));
    // Instant multi-hop RedelegateStake succeeds immediately without a 14-day redelegation lock!
    let instant_switch = tx(&c, d, 5, switch(w, v, 50));
    at(&mut c, start + UNBOND_COOLDOWN_MS - 1, vec![instant_switch]).unwrap();
    at(&mut c, start + UNBOND_COOLDOWN_MS, vec![]).unwrap();
    assert!(c.delegated_position(d.0, w).is_none());
    assert!(c.stake_at(before.id, src).is_err());
    assert!(c.staking_rewards.header.windows.is_empty());
    assert_eq!(c.validator_delegated_stake_urta(&v), 147);
    solvency(&c);
}

#[test]
fn records_g0_clockless_height_eight_slots_and_merge_only_same_source() {
    let (mut c, u) = setup(10, false);
    let a = &u[0];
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
    let s = c.accounts[&a.0].stake.as_ref().unwrap();
    assert_eq!(s.unbonding.len(), MAX_UNBOND_TRANCHES);
    assert_eq!(s.unbonding[0].amount_urta, 21);
    assert_eq!(
        s.unbonding[0].unlock_height,
        c.height + UNBOND_COOLDOWN_BLOCKS
    );
    let claim = tx(&c, a, 19, P::ClaimUnbonded);
    assert!(at(&mut c, (DAY + 100) * DAY_MS, vec![claim]).is_err());
    solvency(&c);
}

#[test]
fn records_g0_split_penalties_and_gateway_rollback() {
    let (mut c, users) = setup(2, true);
    let a = &users[0];
    c.move_genesis_l1_bond_to_l2_signer(a.0, 10 * MICRO_RTA)
        .unwrap();
    c.seed_genesis_l2_signer_bond(a.0, 100 * MICRO_RTA).unwrap();
    seed_active_ica_committee(&mut c, &[a.0, users[1].0], 0);
    step(&mut c, vec![]).unwrap();
    let w = window(1, c.height, 0);
    open_window_on_chain(&mut c, w);
    let penalty = |slash_urta| SystemOp::SlashValidator {
        account: a.0,
        slash_urta,
    };
    assert!(c.apply_system_op(penalty(10 * MICRO_RTA + 1)).is_err());
    assert!(c.pending_system_ops.is_empty());
    let txs = vec![
        tx(
            &c,
            a,
            1,
            P::InitiateL2Unbond {
                amount_urta: 3 * MICRO_RTA,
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
        add_bond_urta: 37,
        add_liquid_urta: 1,
        add_gas: 0,
    };
    assert!(c
        .apply_system_ops_atomic(vec![credit.clone(), penalty(3), penalty(11 * MICRO_RTA)])
        .is_err());
    assert_eq!(
        to_canonical_compact_vec(&before).unwrap(),
        to_canonical_compact_vec(&c.export_ledger_snapshot()).unwrap()
    );
    let mut signer = c.accounts[&a.0].clone();
    let mut header = c.staking_rewards.header.clone();
    let now = StakeTime {
        height: c.height,
        timestamp_ms: c.last_block_timestamp_ms,
        clocked: true,
    };
    let mut rows = crate::mtc_plants::OverlayMap::new(&c.stake_rows);
    assert_eq!(
        signer.slashable(true).unwrap(),
        (107 * MICRO_RTA, 110 * MICRO_RTA)
    );
    signer
        .apply_slash(
            &mut header,
            &mut rows,
            now,
            true,
            107 * MICRO_RTA,
            2 * MICRO_RTA,
            &std::collections::BTreeSet::new(),
        )
        .unwrap();
    assert_eq!(signer.signer_cooldown().0, MICRO_RTA);
    assert_eq!(signer.signer_bond(), 0);
    assert_eq!(signer.validator_bond(), 10 * MICRO_RTA);
    assert_eq!(signer.outbound_delegated(), 10);
    c.apply_system_ops_atomic(vec![credit, penalty(10 * MICRO_RTA)])
        .unwrap();
    let acct = &c.accounts[&a.0];
    assert_eq!(acct.validator_bond(), 37);
    assert_eq!(acct.signer_bond(), 107 * MICRO_RTA);
    assert_eq!(acct.signer_cooldown().0, 3 * MICRO_RTA);
    assert_eq!(acct.outbound_delegated(), 10);
    assert_eq!(c.stake_at(w.id, obj).unwrap(), old);
    assert_eq!(old.mature, 10 * MICRO_RTA);
    solvency(&c);
}

#[test]
fn records_g0_action_wire_and_signing_vectors() {
    // Independent canonical CBOR and SHA3-256 vectors, chain g0, account
    // 1 << 64, credential k, nonce 1, amount 42 micro-RTA.
    for (payload, wire, digest) in [
        (P::BondL2SignerStake { amount_urta:42 },"a171426f6e644c325369676e65725374616b65a10d182a","c730fd4dc1fa73b0eac6438ab71857027a020cab09a5e527bebb008fba06fc31"),
        (P::InitiateL2Unbond { amount_urta:42 },"a170496e6974696174654c32556e626f6e64a10d182a","c974542cb796b5ecdcff7193f48648b1712a55fdb36a695a5e24ea33dd195f22"),
        (switch(AccountId::from_u128(2 << 64),AccountId::from_u128(3 << 64),42),"a16f526564656c65676174655374616b65a40d182a0e500000000000000002000000000000000018695000000000000000030000000000000000189c1907d0","34b04a7855abb1860dae5a28446b3b19f937080af09efb908b5d8542a60b4d08"),
    ] {
        let tx = SignedPasskeyTx {
            chain_id:"g0".into(),
            sender:AccountId::from_u128(1<<64),
            cred_id:"k".into(),
            nonce:1,
            payload,
            signature:Default::default(),
            record_witness:None,
        };
        assert_eq!(hex::encode(cbor2::to_canonical_vec(&tx.payload).unwrap()),wire);
        assert_eq!(hex::encode(tx.signing_digest()),digest);
    }
}

#[test]
fn records_g0_system_weights_wait_for_the_executing_block() {
    let (mut c, u) = setup(2, true);
    let midnight = (DAY + 1) * DAY_MS;
    at(&mut c, midnight - 2000, vec![]).unwrap();
    let mut peer = cold(&c);
    let newcomer = User::fund(&mut c, 981);
    let mut c = cold(&c); // persist the unsealed journal too
    let amount = 20 * MICRO_RTA;
    let ms = midnight + 3_600_000;
    let bond = tx(
        &c,
        &u[0],
        1,
        P::BondStake {
            amount_urta: amount,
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
        &StoredCanonicalBlock::from_finalized(header, &block, "stake"),
        None,
    )
    .unwrap();
    assert_eq!(c.v8_state_root(), peer.v8_state_root());
    for id in [u[0].0, newcomer.0] {
        let sheet = c.accounts[&id].stake.as_ref().unwrap();
        assert_eq!(sheet.l1_self_warmup.slots, vec![((DAY + 1) as u32, amount)]);
        assert!(sheet.pending_system.is_none());
    }
    assert_eq!(
        c.staking_reward_balance(&newcomer.0)
            .unwrap()
            .validator_urta,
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
    assert_eq!(
        c.staking_reward_balance(&next.0).unwrap().validator_urta,
        0
    );
    solvency(&cold(&c));
}

#[test]
fn records_g0_vesting_allows_staking_blocks_unvested_debits_clamps_on_slash_and_clears() {
    let (mut c, u) = setup(3, true);
    let (founder, validator, recipient) = (&u[0], &u[1], &u[2]);
    // Anchor the vesting test clock ahead of host wall-clock (`25_000` days > 2038) so
    // `settle_gateway_operation` (`SystemTime::now().max(last_ts + 1)`) stays before the cliff.
    c.genesis_unix_ms = 25_000 * DAY_MS;
    c.last_block_timestamp_ms = 25_000 * DAY_MS;
    let t0 = c.last_block_timestamp_ms;
    // `founder` starts with 20 RTA bonded + 100 RTA liquid = 120 RTA `own_total_urta`.
    // Lock 100 RTA under a 30-day cliff / 100-day linear vesting schedule -> 20 RTA unlocked!
    c.accounts.get_mut(&founder.0).unwrap().vesting = Some(Box::new(VestingSchedule {
        initial_locked_urta: 100 * MICRO_RTA,
        start_unix_ms: t0,
        cliff_unix_ms: t0 + 30 * DAY_MS,
        end_unix_ms: t0 + 100 * DAY_MS,
    }));
    solvency(&c);
    assert_eq!(
        c.accounts[&founder.0].spendable_liquid_urta(t0).unwrap(),
        20 * MICRO_RTA
    );

    // 1. Before cliff: staking and delegating unvested liquid principal is ALLOWED!
    let stake_txs = vec![
        tx(
            &c,
            founder,
            1,
            P::BondStake {
                amount_urta: 40 * MICRO_RTA,
            },
        ),
        tx(&c, founder, 2, delegate(validator.0, 30 * MICRO_RTA)),
    ];
    step(&mut c, stake_txs).unwrap();
    assert_eq!(c.accounts[&founder.0].liquid_urta, 30 * MICRO_RTA);
    assert_eq!(
        c.accounts[&founder.0].own_total_urta().unwrap(),
        120 * MICRO_RTA
    );
    assert_eq!(
        c.accounts[&founder.0]
            .spendable_liquid_urta(c.last_block_timestamp_ms)
            .unwrap(),
        20 * MICRO_RTA
    );

    // 2. Outbound debits exceeding unlocked balance (20 RTA) fail with `VESTING_LOCKED`.
    let over_transfer = tx(
        &c,
        founder,
        3,
        P::TransferRta {
            to: recipient.0,
            amount_urta: 21 * MICRO_RTA,
        },
    );
    assert!(step(&mut c, vec![over_transfer])
        .unwrap_err()
        .contains("VESTING_LOCKED"));

    let rate = c.gas_rate.gas_price_urta;
    let over_gas_burn = tx(
        &c,
        founder,
        3,
        P::BurnRtaForGas {
            recipient: founder.0,
            gas_amount: (21 * MICRO_RTA) / rate,
            max_burn_urta: 30 * MICRO_RTA,
        },
    );
    assert!(step(&mut c, vec![over_gas_burn])
        .unwrap_err()
        .contains("VESTING_LOCKED"));

    // Gateway auto-mint fee burn also respects `VestingSchedule`.
    let founder_gas = c.accounts[&founder.0].minted_gas;
    c.accounts.get_mut(&founder.0).unwrap().minted_gas = 0;
    c.total_gas_supply -= founder_gas;
    assert!(c
        .settle_gateway_operation(
            PROPOSER,
            GatewayOperation {
                payer_account: recipient.0,
                sponsor: Some((founder.0, "vested-eab".into())),
                gas_cost: (21 * MICRO_RTA) / rate,
                note: "vesting-gw-check".into(),
                ..Default::default()
            }
        )
        .unwrap_err()
        .contains("VESTING_LOCKED"));
    c.accounts.get_mut(&founder.0).unwrap().minted_gas = founder_gas;
    c.total_gas_supply += founder_gas;

    // 3. Spending within unlocked head-room (15 RTA <= 20 RTA) + claiming earned rewards works!
    let ok_transfer = tx(
        &c,
        founder,
        3,
        P::TransferRta {
            to: recipient.0,
            amount_urta: 15 * MICRO_RTA,
        },
    );
    let claim = tx(&c, founder, 4, P::ClaimStakingRewards);
    step(&mut c, vec![ok_transfer, claim]).unwrap();
    assert!(c.accounts[&founder.0].own_total_urta().unwrap() > 105 * MICRO_RTA);

    // 4. Slashing below `unvested_floor` clamps `vesting.initial_locked_urta` so snapshot validation
    //    stays clean.
    c.slash_validator(founder.0, 50 * MICRO_RTA).unwrap();
    assert!(
        c.accounts[&founder.0]
            .vesting
            .as_ref()
            .unwrap()
            .initial_locked_urta
            <= c.accounts[&founder.0].own_total_urta().unwrap()
    );
    step(&mut c, vec![]).unwrap();
    solvency(&c);

    // 5. After `end_unix_ms`, an outbound debit auto-clears `vesting` to `None`.
    let final_tx = tx(
        &c,
        founder,
        5,
        P::TransferRta {
            to: recipient.0,
            amount_urta: MICRO_RTA,
        },
    );
    at(&mut c, t0 + 100 * DAY_MS, vec![final_tx]).unwrap();
    assert!(c.accounts[&founder.0].vesting.is_none());
    solvency(&c);
}

#[test]
fn records_g0_zero_stake_and_zero_reward_auto_collapses_stake_extension() {
    let (mut c, u) = setup(2, true);
    let (leaver, _stayer) = (&u[0], &u[1]);
    assert!(c.accounts[&leaver.0].stake.is_some());

    // Unbond all 20 RTA of `leaver`'s L1 bond.
    let unbond_tx = tx(
        &c,
        leaver,
        1,
        P::InitiateUnbond {
            amount_urta: 20 * MICRO_RTA,
        },
    );
    step(&mut c, vec![unbond_tx]).unwrap();
    let unbond_ts = c.last_block_timestamp_ms;

    // Wait 14 days, then claim both unbonded principal and accrued rewards in the same block:
    // because `leaver` has 0 active stake weight during this block, post-block reward accrual is 0
    // too, so `leaver.stake` collapses cleanly back to `None` (`!is_resident_core_account`)!
    let claim_txs = vec![
        tx(&c, leaver, 2, P::ClaimUnbonded),
        tx(&c, leaver, 3, P::ClaimStakingRewards),
    ];
    at(&mut c, unbond_ts + UNBOND_COOLDOWN_MS, claim_txs).unwrap();
    assert!(
        c.accounts[&leaver.0].stake.is_none(),
        "zero-principal zero-reward account must auto-collapse stake extension to None"
    );
    assert!(!crate::chain_kernel::is_resident_core_account(
        &c.accounts[&leaver.0]
    ));
    solvency(&c);
}

#[test]
fn records_g0_exited_voter_does_not_require_cold_prefetch() {
    let (mut c, users) = setup(2, true);
    let voter = &users[0];
    let vote = tx(
        &c,
        voter,
        1,
        P::SetReserveGasRateVote {
            reserve_rate_urta: 500,
        },
    );
    let exit = tx(
        &c,
        voter,
        2,
        P::InitiateUnbond {
            amount_urta: 20 * MICRO_RTA,
        },
    );
    step(&mut c, vec![vote, exit]).unwrap();
    let unlock = c.last_block_timestamp_ms + UNBOND_COOLDOWN_MS;
    let claims = vec![
        tx(&c, voter, 3, P::ClaimUnbonded),
        tx(&c, voter, 4, P::ClaimStakingRewards),
    ];
    at(&mut c, unlock, claims).unwrap();
    assert!(c.accounts[&voter.0].stake.is_none());
    assert_eq!(c.current_reserve_vote_median_urta(), None);

    let ts = unlock + 2_000;
    let h = c.height + 1;
    let pf = c.build_in_memory_strict_prefetch_view(PROPOSER, ts, &[], &[], false);
    let randao = c
        .accounts
        .get(&PROPOSER)
        .map(|_| headless_gateway_randao(&c));
    c.strip_to_stateless_core();
    assert!(!c.accounts.contains_key(&voter.0));
    c.prepare_simplex_block_speculative_with_randao_mode_hints_and_prefetch(
        PROPOSER,
        h,
        ts,
        h,
        [0x55; 32],
        randao,
        vec![],
        vec![],
        None,
        Some(&pf),
        false,
        false,
        None,
    )
    .unwrap();
}

#[test]
fn records_g0_create_collection_after_final_claim_in_same_block() {
    let (mut c, users) = setup(2, true);
    let mut genesis = c.export_ledger_snapshot();
    genesis.schedule_records(1).unwrap();
    c.restore_ledger_snapshot(genesis).unwrap();
    let owner = &users[0];
    let exit = tx(
        &c,
        owner,
        1,
        P::InitiateUnbond {
            amount_urta: 20 * MICRO_RTA,
        },
    );
    step(&mut c, vec![exit]).unwrap();
    let unlock = c.last_block_timestamp_ms + UNBOND_COOLDOWN_MS;
    let actions = vec![
        tx(&c, owner, 2, P::ClaimUnbonded),
        tx(&c, owner, 3, P::ClaimStakingRewards),
        owner.sign(&c, 4, owner.request("a", 0, create(0))),
    ];
    at(&mut c, unlock, actions).unwrap();
    assert!(c.accounts[&owner.0].stake.is_none());
    assert!(c.accounts[&owner.0].locked_storage_gas > 0);
    solvency(&c);
}

#[test]
fn records_g0_cooling_only_slash_to_zero_collapses_and_restores_on_rollback() {
    let (mut c, u) = setup(2, true);
    let (leaver, _stayer) = (&u[0], &u[1]);
    let unbond_tx = tx(
        &c,
        leaver,
        1,
        P::InitiateUnbond {
            amount_urta: 20 * MICRO_RTA,
        },
    );
    step(&mut c, vec![unbond_tx]).unwrap();
    let claim_tx = tx(&c, leaver, 2, P::ClaimStakingRewards);
    step(&mut c, vec![claim_tx]).unwrap();
    assert_eq!(c.accounts[&leaver.0].validator_bond(), 0);
    assert_eq!(c.accounts[&leaver.0].unbonding_total(), 20 * MICRO_RTA);

    // Atomic rollback restores both `stake` and any recycled reward carries.
    let before = c.export_ledger_snapshot();
    assert!(c
        .apply_system_ops_atomic(vec![
            SystemOp::SlashValidator {
                account: leaver.0,
                slash_urta: 20 * MICRO_RTA,
            },
            SystemOp::SlashValidator {
                account: leaver.0,
                slash_urta: 1,
            },
        ])
        .is_err());
    assert_eq!(
        to_canonical_compact_vec(&before).unwrap(),
        to_canonical_compact_vec(&c.export_ledger_snapshot()).unwrap()
    );

    // Slashing all remaining cooling stake collapses `stake` immediately and stays valid across seal + cold restore.
    c.apply_system_op(SystemOp::SlashValidator {
        account: leaver.0,
        slash_urta: 20 * MICRO_RTA,
    })
    .unwrap();
    assert!(c.accounts[&leaver.0].stake.is_none());
    solvency(&c);
    step(&mut c, vec![]).unwrap();
    assert!(c.accounts[&leaver.0].stake.is_none());
    solvency(&c);
}

#[test]
fn records_g0_ambient_prefetch_includes_committee_members() {
    let (mut c, u) = setup(2, true);
    seed_active_ica_committee(&mut c, &[u[0].0, u[1].0], 10 * MICRO_RTA);
    let mut ids = std::collections::BTreeSet::new();
    c.collect_ambient_prefetch_accounts(&[], &mut ids);
    assert!(ids.contains(&u[0].0));
    assert!(ids.contains(&u[1].0));
}
