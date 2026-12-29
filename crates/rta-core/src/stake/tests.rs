use super::*;
use crate::rewards::StakingRewardLedger;

fn id(n: u128) -> AccountId {
    AccountId::from_u128(n << 64)
}

#[test]
fn blended_commission_rounds_the_remaining_weight_up_within_the_cap() {
    let mut edge = DelegatedStake::default();
    let warmup = WarmupRing16::default();
    edge.deposit(100, &warmup, 0, 1_000).unwrap();
    edge.deposit(1, &warmup, 0, 500).unwrap();
    assert_eq!(edge.locked_commission_urta, 6);
    edge.withdraw(1, 0).unwrap();
    assert_eq!(edge.locked_commission_urta, 6);
    for amount in (0..100).rev() {
        edge.withdraw(1, 0).unwrap();
        assert!(edge.locked_commission_urta <= DelegatedStake::max_allowed_commission(amount));
    }
    assert_eq!(edge, DelegatedStake::default());
}

#[test]
fn duty_deadlines_follow_the_wall_clock_when_blocks_come_fast() {
    let start = StakeTime {
        height: 100,
        timestamp_ms: 1_000_000,
        clocked: true,
    };
    let (h, ms) = start.duty_deadline(450).unwrap();
    assert_eq!((h, ms), (550, 1_900_000));
    let at = |height, timestamp_ms, clocked| StakeTime {
        height,
        timestamp_ms,
        clocked,
    };
    // 450 blocks at 250 ms: the height is past, the 15 minutes are not.
    assert!(!at(551, 1_112_750, true).overdue(h, ms));
    assert!(!at(200, ms, true).overdue(h, ms));
    assert!(at(200, ms + 1, true).overdue(h, ms));
    // Clockless snapshots keep the height rule.
    assert!(!at(550, 0, false).overdue(h, 0));
    assert!(at(551, 0, false).overdue(h, 0));
}

fn now(day: u64) -> StakeTime {
    StakeTime {
        height: day + 1,
        timestamp_ms: day * DAY_MS,
        clocked: true,
    }
}

#[test]
fn f1_index_precision_empty_pool_drift_dust_recycle_and_overflow() {
    let (mut a, mut b) = (RewardCursor::default(), RewardCursor::default());
    let mut pool = F1Pool::default();
    let mut carry = 0;
    pool.advance(90, &mut carry).unwrap();
    assert_eq!(carry, 90);
    assert_eq!(pool, F1Pool::default());
    pool.change(0, 1).unwrap();
    pool.change(0, 3).unwrap();
    pool.advance(4, &mut carry).unwrap();
    assert_eq!(carry, 86);
    assert_eq!(pool.index_x64, [2, 0]);
    a.settle(&pool, 1).unwrap();
    b.settle(&pool, 3).unwrap();
    assert_eq!((a.earned_urta, b.earned_urta), (2, 6));
    pool.change(3, 2).unwrap();
    let mut carry2 = 0;
    let mut baseline = pool;
    baseline.advance(3, &mut carry2).unwrap();
    for _ in 0..3 {
        pool.advance(1, &mut carry2).unwrap();
        a.settle(&pool, 1).unwrap();
    }
    b.settle(&pool, 2).unwrap();
    assert_eq!(pool, baseline);
    assert_eq!((a.earned_urta, b.earned_urta), (3, 8));
    assert_eq!((a.fraction, b.fraction, pool.division_remainder), (0, 0, 0));
    pool.advance(1, &mut carry2).unwrap();
    a.settle(&pool, 1).unwrap();
    b.settle(&pool, 2).unwrap();
    assert_eq!(a.fraction, u64::MAX / 3);
    assert_eq!(pool.division_remainder, 1);

    // Exiting stakers recycle sub-unit fractions back into `division_remainder` (and roll over
    // exact 2^64 units back into `carry2`) while keeping `(outstanding << 64)` exact!
    pool.outstanding_urta -= a.earned_urta + b.earned_urta;
    a.earned_urta = 0;
    b.earned_urta = 0;
    pool.change(1, 0).unwrap();
    pool.change(2, 0).unwrap();
    pool.recycle_fraction(a.fraction, &mut carry2).unwrap();
    pool.recycle_fraction(b.fraction, &mut carry2).unwrap();
    assert_eq!(pool.division_remainder, 0);
    assert_eq!(pool.outstanding_urta, 0);
    assert_eq!(carry2, 1);

    let mut exhausted = F1Pool {
        weight: 1,
        index_x64: [u64::MAX, u64::MAX],
        ..Default::default()
    };
    let old = exhausted;
    assert!(exhausted.advance(1, &mut carry2).is_err());
    assert_eq!(old, exhausted);
    let mut large = F1Pool {
        weight: u64::MAX,
        holders: 1,
        ..Default::default()
    };
    let mut carry3 = 0;
    large.advance(u64::MAX, &mut carry3).unwrap();
    let mut c = RewardCursor::default();
    c.settle(&large, u64::MAX).unwrap();
    assert_eq!(c.earned_urta, u64::MAX);
    let mut stale = RewardCursor {
        paid_x64: [1, 0],
        ..Default::default()
    };
    assert!(stale.settle(&F1Pool::default(), 2).is_err());
}

#[test]
fn f1_exact_scaled_conservation_across_two_pools() {
    let weights = [(1u64, false), (2, true), (4, true)];
    let mut ledger = StakingRewardLedger::default();
    for &(w, active_l2) in &weights {
        ledger
            .header
            .reweight([0, 0], [w, if active_l2 { w } else { 0 }])
            .unwrap();
    }
    let mut expected = [0u64; 2];
    let mut cursors = [[RewardCursor::default(); 2]; 3];
    for (v, s) in [
        (1, 1),
        (5, 3),
        (7, 6),
        (0, 0),
        (23, 9),
        (41, 17),
        (10_000, 12_345),
    ] {
        expected[0] += v;
        expected[1] += s;
        ledger.distribute_block(v, s).unwrap();
        let (a, b) = ledger.checked_pending_totals().unwrap();
        assert_eq!(
            [a + ledger.validator_carry_urta, b + ledger.signer_carry_urta],
            expected
        );
        let h = &ledger.header;
        for (j, pool) in [h.validator, h.signer].into_iter().enumerate() {
            let mut precise = pool.division_remainder as u128;
            for (i, &(w_raw, active_l2)) in weights.iter().enumerate() {
                let w = if j == 1 && !active_l2 { 0 } else { w_raw };
                let cursor = &mut cursors[i][j];
                cursor.settle(&pool, w).unwrap();
                precise += ((cursor.earned_urta as u128) << 64) + cursor.fraction as u128;
                let ideal = expected[j] * w / pool.weight;
                assert!(cursor.earned_urta.abs_diff(ideal) <= 1);
            }
            assert_eq!(precise, (pool.outstanding_urta as u128) << 64);
        }
    }
}

#[test]
fn rollover_freezes_first_write_and_bounds_checkpoint_cleanup() {
    let mut ring = WarmupRing16::default();
    for day in 1..=16 {
        ring.deposit(day, 10).unwrap();
    }
    assert_eq!(ring.mature(160, 16).unwrap(), 80);
    assert!(ring.mature(160, 15).is_err());
    assert!(gov_day(u64::MAX).is_err());
    let mut h = StakeHeader {
        global: StakeWeight {
            principal: 160,
            warmup: ring.clone(),
        },
        ..Default::default()
    };
    let base = BTreeMap::new();
    let mut rows = StakeRows::new(&base);
    let t = now(16);
    let observe = |n| Observation {
        id: WindowId {
            instance: 1,
            proposal: n,
        },
        created_height: t.height,
        created_tx_idx: n as u32,
        period_ms: MAX_WINDOW_MS,
    };
    assert!(h
        .open(
            Observation {
                period_ms: MAX_WINDOW_MS + 1,
                ..observe(1)
            },
            t
        )
        .is_err());
    h.open(observe(1), t).unwrap();
    let mut full = h.clone();
    full.windows[0].rows = MAX_CHECKPOINT_ROWS;
    assert!(!full.checkpoint_capacity(1));
    assert!(full.open(observe(2), t).is_err());
    let mut backlog = StakeRows::new(&base);
    let mut account = crate::chain_kernel::test_account_template();
    account.account_id = id(1);
    account.stake = Some(Box::new(AccountStakeState {
        l1_self_bond_urta: 160,
        l1_self_warmup: ring.clone(),
        ..Default::default()
    }));
    let empty_roster = BTreeSet::new();
    full.remove_self(&mut backlog, &mut account, false, 10, 0, true, t, &empty_roster)
        .unwrap();
    full.remove_self(&mut backlog, &mut account, false, 10, 5, false, t, &empty_roster)
        .unwrap();
    assert_eq!(account.validator_bond(), 140);
    assert_eq!(account.unbonding_total(), 5);
    assert_eq!(full.windows[0].rows, MAX_CHECKPOINT_ROWS + 2);
    assert_eq!(full.global.principal, 140);
    for n in 2..=MAX_STAKE_WINDOWS as u64 {
        h.open(observe(n), t).unwrap();
    }
    assert!(h.open(observe(MAX_STAKE_WINDOWS as u64 + 1), t).is_err());
    // Scoped team vs protocol window & row quota isolation (`S-01`).
    {
        let mut isolated = StakeHeader {
            global: StakeWeight {
                principal: 160,
                warmup: ring.clone(),
            },
            ..Default::default()
        };
        let obs = |inst, prop| Observation {
            id: WindowId {
                instance: inst,
                proposal: prop,
            },
            created_height: t.height,
            created_tx_idx: prop as u32,
            period_ms: MAX_WINDOW_MS,
        };
        for inst in 10..16 {
            for prop in 1..=MAX_TEAM_INSTANCE_STAKE_WINDOWS as u64 {
                isolated.open_scoped(obs(inst, prop), t, false).unwrap();
            }
            assert!(isolated
                .open_scoped(obs(inst, MAX_TEAM_INSTANCE_STAKE_WINDOWS as u64 + 1), t, false)
                .is_err());
        }
        assert_eq!(
            isolated.windows.len(),
            MAX_STAKE_WINDOWS - PROTOCOL_RESERVED_STAKE_WINDOWS
        );
        assert!(isolated.open_scoped(obs(99, 1), t, false).is_err());
        isolated.windows[0].rows = MAX_CHECKPOINT_ROWS;
        for prop in 1..=PROTOCOL_RESERVED_STAKE_WINDOWS as u64 {
            isolated.open_scoped(obs(1, prop), t, true).unwrap();
        }
        assert!(isolated
            .open_scoped(obs(1, PROTOCOL_RESERVED_STAKE_WINDOWS as u64 + 1), t, true)
            .is_err());
    }
    let day = now(17);
    h.adjust_global(
        &mut rows,
        day,
        1,
        &WarmupRing16 {
            slots: vec![(17, 1)],
        },
        true,
    )
    .unwrap();
    assert_eq!(h.global.warmup.slots.first().unwrap().0, 2);
    assert_eq!(h.global.mature(17).unwrap(), 90);
    for i in 1..=10 {
        let key = StakeObject::Inbound { account: id(i) };
        h.freeze(&mut rows, key, &StakeWeight::default(), day)
            .unwrap();
        h.freeze(&mut rows, key, &h.global.clone(), day).unwrap();
    }
    let mut table = BTreeMap::new();
    rows.detach().apply(&mut table);
    let expected_rows = MAX_STAKE_WINDOWS * 11;
    assert_eq!(table.len(), expected_rows);
    let mut total = 0;
    for row in table.values() {
        let wire = row.encode().unwrap();
        total += wire.len();
        assert_eq!(StakeRow::decode(&wire).unwrap(), *row);
        let StakeRow::Checkpoint {
            object, balance, ..
        } = row
        else {
            unreachable!()
        };
        if *object == StakeObject::Global {
            assert_eq!(balance.mature, 80);
        } else {
            assert_eq!(*balance, FrozenStake::default());
        }
    }
    assert!(encode(&h).unwrap().len() <= MAX_STAKE_ROW);
    for remaining in [
        expected_rows - CHECKPOINT_GC_PER_BLOCK,
        expected_rows - 2 * CHECKPOINT_GC_PER_BLOCK,
        0,
    ] {
        let mut rows = StakeRows::new(&table);
        h.cleanup(&table, &mut rows, t.timestamp_ms + MAX_WINDOW_MS)
            .unwrap();
        rows.detach().apply(&mut table);
        assert_eq!(table.len(), remaining);
    }
    assert!(table.is_empty() && h.windows.is_empty());
    let _ = total;
}

#[test]
fn cross_day_same_source_tranches_do_not_stretch_cooldowns_and_multi_slash() {
    let mut s = AccountStakeState::default();
    assert_eq!(encode(&s).unwrap(), vec![0xa0]);

    // Day 1: unbond 1,000 L1 self-stake -> unlocks Day 15.
    s.queue(UnbondSource::L1ValidatorSelf, 1_000, now(1))
        .unwrap();
    // Same UTC Day 1 (+2 hours): unbond 50 more -> merges into Day 15 slot.
    let same_day_later = StakeTime {
        height: 100,
        timestamp_ms: DAY_MS + 7_200_000,
        clocked: true,
    };
    s.queue(UnbondSource::L1ValidatorSelf, 50, same_day_later)
        .unwrap();
    assert_eq!(s.unbonding.len(), 1);
    assert_eq!(s.unbonding[0].amount_urta, 1_050);

    // Day 13: unbond 1 more L1 self-stake -> MUST NOT stretch the 1,050 tranche!
    s.queue(UnbondSource::L1ValidatorSelf, 1, now(13)).unwrap();
    assert_eq!(s.unbonding.len(), 2);
    assert_eq!(s.cooling_for(UnbondSource::L1ValidatorSelf).unwrap(), 1_051);

    // Multi-tranche slashing takes newest (Day 27) tranche first, preserving older maturity!
    s.slash_cooling(UnbondSource::L1ValidatorSelf, 51).unwrap();
    assert_eq!(s.unbonding.len(), 1);
    assert_eq!(s.unbonding[0].amount_urta, 1_000);

    // Day 15 (+2h): the 1,000 tranche claims right on schedule!
    let day_15_ready = StakeTime {
        height: 700_000,
        timestamp_ms: 15 * DAY_MS + 7_200_000,
        clocked: true,
    };
    assert_eq!(s.claim(day_15_ready, 0).unwrap(), 1_000);
    assert!(s.is_collapsible());

    // Wire budget check for wide 16-day ring and single-row blended commission edge.
    let history = WarmupRing16 {
        slots: (0..16).map(|i| (100_000 + i, 1 << 45)).collect(),
    };
    let value = StakeRow::Delegation {
        owner: id(1),
        validator: id(2),
        stake: DelegatedStake {
            amount_urta: 1 << 53,
            warmup: history,
            locked_commission_urta: (1 << 53) / 5,
        },
    };
    let wire = value.encode().unwrap();
    assert!(wire.len() <= MAX_STAKE_ROW);
    assert_eq!(StakeRow::decode(&wire).unwrap(), value);
}

#[test]
fn vesting_schedule_allows_staking_and_reward_spending_while_locking_principal() {
    let mut acct = crate::chain_kernel::test_account_template();
    acct.account_id = id(7);
    acct.liquid_urta = 400_000;
    acct.stake = Some(Box::new(AccountStakeState {
        l1_self_bond_urta: 600_000,
        ..Default::default()
    }));
    // 1y cliff (start = cliff = 100), then 3y linear to 400 (initial_locked = 1,000,000).
    acct.vesting = Some(Box::new(VestingSchedule {
        initial_locked_urta: 1_000_000,
        start_unix_ms: 100,
        cliff_unix_ms: 100,
        end_unix_ms: 400,
    }));
    acct.vesting.as_ref().unwrap().validate().unwrap();
    // Before cliff (`t = 50`): own_total = 1,000,000 == floor(1,000,000), spendable liquid = 0!
    assert_eq!(acct.unvested_floor(50), 1_000_000);
    assert_eq!(acct.spendable_liquid_urta(50).unwrap(), 0);
    assert!(acct.debit_unlocked_liquid(1, 50).is_err());

    // Simulate claiming 50,000 staking rewards -> liquid = 450,000, own_total = 1,050,000.
    // Spendable liquid before cliff is exact 50,000 rewards!
    acct.liquid_urta += 50_000;
    assert_eq!(acct.spendable_liquid_urta(50).unwrap(), 50_000);
    acct.debit_unlocked_liquid(50_000, 50).unwrap();
    assert_eq!(acct.liquid_urta, 400_000);

    // Halfway through linear post-cliff period (`t = 250`, 150 / 300 = 50% vested):
    // floor = 500,000; since 600,000 is staked (>= 500,000), all 400,000 liquid is spendable!
    assert_eq!(acct.unvested_floor(250), 500_000);
    assert_eq!(acct.spendable_liquid_urta(250).unwrap(), 400_000);
    acct.debit_unlocked_liquid(300_000, 250).unwrap();
    assert_eq!(acct.liquid_urta, 100_000);

    // At `t = 400` (`>= end_unix_ms`), spending auto-clears `acct.vesting = None`.
    acct.debit_unlocked_liquid(100_000, 400).unwrap();
    assert!(acct.vesting.is_none());
}
