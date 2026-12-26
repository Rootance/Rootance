use super::*;
use crate::rewards::StakingRewardLedger;

fn id(n: u128) -> AccountId {
    AccountId::from_u128(n << 64)
}
fn now(day: u64) -> StakeTime {
    StakeTime {
        height: day + 1,
        timestamp_ms: day * DAY_MS,
        clocked: true,
    }
}

#[test]
fn g0_f1_index_precision_empty_pool_drift_and_overflow() {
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
    assert_eq!((a.earned_uqtn, b.earned_uqtn), (2, 6));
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
    assert_eq!((a.earned_uqtn, b.earned_uqtn), (3, 8));
    assert_eq!((a.fraction, b.fraction, pool.division_remainder), (0, 0, 0));
    pool.advance(1, &mut carry2).unwrap();
    a.settle(&pool, 1).unwrap();
    assert_eq!(a.fraction, u64::MAX / 3);
    assert_eq!(pool.division_remainder, 1);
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
    large.advance(u64::MAX, &mut carry2).unwrap();
    let mut c = RewardCursor::default();
    c.settle(&large, u64::MAX).unwrap();
    assert_eq!(c.earned_uqtn, u64::MAX);
    let mut stale = RewardCursor {
        paid_x64: [1, 0],
        ..Default::default()
    };
    assert!(stale.settle(&F1Pool::default(), 2).is_err());
}

#[test]
fn g0_f1_per_block_differential_against_two_legacy_pools() {
    // Feed deliberately tiny, indivisible emissions through the actual
    // old splitter. The difference is rounding ownership, never lost units.
    let mut admin = BTreeMap::new();
    for (i, weight) in [1, 2, 4].into_iter().enumerate() {
        let account = id(i as u128 + 1);
        let mut a = crate::chain_kernel::test_account_template();
        a.account_id = account;
        a.locked_bond_uqtn = weight;
        a.is_l2_signer = i != 0;
        admin.insert(account, a);
    }
    let mut legacy = StakingRewardLedger::default();
    let mut ledger = StakingRewardLedger::default();
    let mut h = G0Header::default();
    for a in admin.values() {
        let w = a.locked_bond_uqtn;
        h.reweight([0, 0], [w, if a.is_l2_signer { w } else { 0 }])
            .unwrap();
    }
    ledger.g0 = Some(Box::new(h));
    let mut expected = [0; 2];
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
        legacy.distribute_block(&admin, v, s).unwrap();
        ledger.distribute_block(&admin, v, s).unwrap();
        for l in [&legacy, &ledger] {
            let (a, b) = l.checked_pending_totals().unwrap();
            assert_eq!(
                [a + l.validator_carry_uqtn, b + l.signer_carry_uqtn],
                expected
            );
        }
        let h = ledger.g0.as_ref().unwrap();
        for (j, pool) in [h.validator, h.signer].into_iter().enumerate() {
            let mut precise = pool.division_remainder as u128;
            for (i, (id, a)) in admin.iter().enumerate() {
                let w = if j == 1 && !a.is_l2_signer {
                    0
                } else {
                    a.locked_bond_uqtn
                };
                let cursor = &mut cursors[i][j];
                cursor.settle(&pool, w).unwrap();
                precise += ((cursor.earned_uqtn as u128) << 64) + cursor.fraction as u128;
                let ideal = expected[j] * w / pool.weight;
                assert!(cursor.earned_uqtn.abs_diff(ideal) <= 1);
                let old = legacy.pending.get(id).copied().unwrap_or_default();
                let old_credit = [old.validator_uqtn, old.signer_uqtn][j];
                assert!(cursor.earned_uqtn.abs_diff(old_credit) <= 6);
            }
            assert_eq!(precise, (expected[j] as u128) << 64);
        }
    }
}

#[test]
fn g0_rollover_freezes_first_write_and_bounds_checkpoint_cleanup() {
    let mut ring = WarmupRing16::default();
    for day in 1..=16 {
        ring.deposit(day, 10).unwrap();
    }
    assert_eq!(ring.mature(160, 16).unwrap(), 80);
    assert!(ring.mature(160, 15).is_err());
    assert!(gov_day(u64::MAX).is_err());
    let mut h = G0Header {
        activation_height: 1,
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
    account.stake_sheet = Some(Box::new(StakeSheet {
        l1_self_bond_uqtn: 160,
        l1_self_warmup: ring.clone(),
        ..Default::default()
    }));
    full.remove_self(&mut backlog, &mut account, false, 10, 0, true, t)
        .unwrap();
    full.remove_self(&mut backlog, &mut account, false, 10, 5, false, t)
        .unwrap();
    assert_eq!(account.validator_bond(), 140);
    assert_eq!(account.unbonding_uqtn, 5);
    assert_eq!(full.windows[0].rows, MAX_CHECKPOINT_ROWS + 2);
    assert_eq!(full.global.principal, 140);
    for n in 2..=MAX_STAKE_WINDOWS as u64 {
        h.open(observe(n), t).unwrap();
    }
    assert!(h.open(observe(MAX_STAKE_WINDOWS as u64 + 1), t).is_err());
    // Scoped team vs protocol window & row quota isolation (`S-01`).
    {
        let mut isolated = G0Header {
            activation_height: 1,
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
            // Third concurrent window on the same team instance is rejected.
            assert!(isolated
                .open_scoped(obs(inst, MAX_TEAM_INSTANCE_STAKE_WINDOWS as u64 + 1), t, false)
                .is_err());
        }
        // All 12 non-protocol team slots are now full; a 7th team is rejected.
        assert_eq!(
            isolated.windows.len(),
            MAX_STAKE_WINDOWS - PROTOCOL_RESERVED_STAKE_WINDOWS
        );
        assert!(isolated.open_scoped(obs(99, 1), t, false).is_err());
        // Rows written to team windows after admission cannot use up the protocol's reserve.
        isolated.windows[0].rows = MAX_CHECKPOINT_ROWS;
        // `sys:gov` protocol domain still opens all 4 reserved windows.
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
    eprintln!("G0 checkpoint fixture {MAX_STAKE_WINDOWS} windows, {expected_rows} rows, {total} tagged bytes");
}

#[test]
fn g0_maximum_wire_budgets_and_no_invented_cooldowns() {
    let mut s = StakeSheet::default();
    assert_eq!(encode(&s).unwrap(), vec![0xa0]);
    for i in 1..=8 {
        s.queue(
            UnbondSource::Delegated { validator: id(i) },
            1,
            now(i as u64),
            None,
        )
        .unwrap();
    }
    assert!(s
        .queue(UnbondSource::L2SignerSelf, 1, now(10), None)
        .is_err());
    let source = UnbondSource::Delegated { validator: id(1) };
    let old = s.unbonding[0].unlock_height;
    s.queue(source, 10, now(0), None).unwrap();
    assert_eq!(s.unbonding[0].unlock_height, old);
    let h = s.unbonding[0].unlock_height;
    let clockless = |height| StakeTime {
        height,
        timestamp_ms: 999 * DAY_MS,
        clocked: false,
    };
    assert!(s.claim(clockless(h - 1), 0).is_err());
    assert_eq!(s.claim(clockless(h), 0).unwrap(), 11);
    let history = WarmupRing16 {
        slots: (0..16).map(|i| (100_000 + i, 1 << 45)).collect(),
    };
    let value = StakeRow::Delegation {
        owner: id(1),
        validator: id(2),
        stake: DelegatedStake {
            lots: (1..=8)
                .map(|n| StakeLot {
                    amount_uqtn: 1 << 50,
                    warmup: history.clone(),
                    previous: Some(Liability {
                        validator: id(n + 3),
                        moved_height: 1_000_000,
                        until_height: 1_000_000 + UNBOND_COOLDOWN_BLOCKS,
                        until_unix_ms: 9_000_000_000_000,
                    }),
                })
                .collect(),
        },
    };
    let wire = value.encode().unwrap();
    assert!(wire.len() <= MAX_STAKE_ROW);
    assert_eq!(StakeRow::decode(&wire).unwrap(), value);
    eprintln!(
        "G0 wide 16-day ring {} bytes, eight-lot edge {} bytes",
        encode(&history).unwrap().len(),
        wire.len()
    );
}
