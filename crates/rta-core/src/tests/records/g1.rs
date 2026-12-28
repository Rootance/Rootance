//! Signed execution, sequential overlays, escrow, cold restore and pruned replay.
use super::g0::{at, cold, delegate, enable, mapped, setup, switch, tx, withdraw};
use super::*;
use crate::stake::{StakeObject, DAY_MS};
use std::collections::BTreeMap;
use GovernanceAction as Act;
use GovernanceCommand as Cmd;
use VoteChoice::*;
const HOUR: u64 = 3_600_000;
fn boot(n: u64) -> (Box<Chain>, Vec<User>) {
    let (mut c, users) = setup(n, true);
    let mut snap = c.export_ledger_snapshot();
    snap.schedule_records(1).unwrap();
    assert!(snap.schedule_records_g1(1).is_err());
    snap.schedule_records_q1(1).unwrap();
    snap.schedule_records_g1(1).unwrap();
    assert!(snap.schedule_records_g1(1).is_err());
    c.restore_ledger_snapshot(snap).unwrap();
    (c, users)
}
pub(super) fn config(owner: &User) -> GovernanceModuleConfig {
    GovernanceModuleConfig {
        weight_source: VoteWeightSource::FixedAccountWeights {
            weights: BTreeMap::from([(owner.0, 100)]),
        },
        permissions_mask: GOV_SIGNAL,
        allowed_target_collections: vec![],
        max_spend_per_proposal_uqtn: 0,
        proposer_guard: VerifyGuard::owner(owner.0),
        security_veto_guard: Some(VerifyGuard::owner(owner.0)),
        quorum_bps: 4000,
        pass_threshold_bps: 6670,
        veto_threshold_bps: 3340,
        voting_period_ms: HOUR,
        timelock_delay_ms: 0,
        min_proposal_deposit_gas: 17,
        allow_sealed_ballots: false,
    }
}
fn install(config: GovernanceModuleConfig) -> Cmd {
    Cmd::InstallAppModule {
        config: Box::new(config),
        vault_bond_gas: 100,
    }
}
fn signal() -> Act {
    Act::Signaling {
        memo_digest: [4; 32].into(),
    }
}
fn propose(id: u64, action: Act) -> Cmd {
    Cmd::SubmitGovernanceProposal {
        proposal_id: id,
        action: Box::new(action),
        deposit_gas: 17,
    }
}
fn reference(id: u64, a: &Act) -> ProposalRef {
    ProposalRef {
        proposal_id: id,
        action_digest: a.digest().unwrap().into(),
    }
}
fn vote(p: ProposalRef, choice: VoteChoice) -> Cmd {
    Cmd::CastGovernanceVote {
        proposal: p,
        role: VoteRole::Member,
        choice,
    }
}
fn close(p: ProposalRef) -> Cmd {
    Cmd::ExecuteGovernanceProposal { proposal: p }
}
fn veto(p: ProposalRef) -> Cmd {
    Cmd::VetoOrCancelGovernanceProposal { proposal: p }
}
fn action(cmd: Cmd) -> RecordAction {
    RecordAction::GovernanceV1 {
        command: Box::new(cmd),
    }
}
fn gov(
    c: &Chain,
    a: &User,
    signer: &User,
    n: u64,
    instance: u64,
    cmd: Cmd,
) -> SignedPasskeyTx {
    signer.sign(c, n, a.request("dao-config", instance, action(cmd)))
}
fn spec(c: &Chain, owner: &User, slug: &str) -> AppCollectionSpec {
    let r = owner.request(slug, 0, create(0)).target;
    let Some(AppValue::Collection(v)) = c.app_row(&r.key().unwrap()) else {
        panic!("missing {slug}")
    };
    v.spec.clone()
}
fn proposal(c: &Chain, a: &User, id: u64) -> GovernanceProposal {
    let r = a.request("dao-proposals", 1, create(0)).target;
    let Some(AppValue::Record(row)) = c.app_row(&r.record_key(0, &id.to_be_bytes()).unwrap())
    else {
        panic!("missing proposal")
    };
    assert_eq!(row.record.attrs.len(), 5);
    GovernanceProposal::decode(&row.record).unwrap()
}
fn send(
    c: &mut Chain,
    a: &User,
    instance: u64,
    cmd: Cmd,
) -> Result<crate::block::FinalizedPublicBlock, String> {
    let t = gov(c, a, a, c.accounts[&a.0].tx_nonce + 1, instance, cmd);
    step(c, vec![t])
}
fn invalid(c: &mut Chain, a: &User, instance: u64, cmd: Cmd) {
    let root = c.v8_state_root();
    assert!(send(c, a, instance, cmd).is_err());
    assert_eq!(root, c.v8_state_root());
}
fn check(c: &Chain) {
    let q = c.records_economics().unwrap();
    let liquid = c.accounts.values().map(|a| a.total_gas()).sum::<u64>();
    assert_eq!(liquid, c.liquid_gas_supply());
    assert_eq!(
        c.total_gas_supply,
        liquid + q.locked_storage_gas_supply + q.locked_governance_gas_supply
    );
    assert_eq!(
        q.locked_governance_gas_supply,
        c.accounts
            .values()
            .map(|a| a.locked_governance_gas)
            .sum::<u64>()
    );
    cold(c);
}

#[test]
fn records_g1_fixed_replay_close_prune_and_refund() {
    let (mut c, u) = boot(2);
    let (a, b) = (&u[0], &u[1]);
    let mut cfg = config(a);
    cfg.weight_source = VoteWeightSource::FixedAccountWeights {
        weights: BTreeMap::from([(a.0, 7), (b.0, 3)]),
    };
    let mut r = cold(&c);
    let p = reference(1, &signal());
    let bad = gov(&c, a, b, 1, 0, install(cfg.clone()));
    assert!(step(&mut c, vec![bad]).is_err());
    let txs = vec![
        gov(&c, a, a, 1, 0, install(cfg)),
        gov(&c, a, a, 2, 1, propose(1, signal())),
        gov(&c, a, a, 3, 1, vote(p, Yes)),
        gov(&c, a, b, 1, 1, vote(p, Abstain)),
    ];
    replay(&mut c, &mut r, txs);
    let first = proposal(&c, a, 1);
    assert_eq!(hex::encode(cbor2::to_canonical_vec(&signal()).unwrap()),"a1695369676e616c696e67a10158200404040404040404040404040404040404040404040404040404040404040404");
    assert_eq!(
        hex::encode(*p.action_digest),
        "bd1a9ad83c239606172c8c98d8d3760a7945072b4a7bd47ff47aa4d99296d36d"
    );
    // The widest possible closure must fit and must not debit a later
    // caller or the original proposer a second time.
    let key = a
        .request("dao-proposals", 2, create(0))
        .target
        .record_key(0, &1u64.to_be_bytes())
        .unwrap();
    let Some(AppValue::Record(row)) = c.app_row(&key) else {
        panic!()
    };
    let mut row = row.clone();
    let mut widest = first.clone();
    widest.status = GOV_CANCELLED;
    widest.ballot_rows = u64::MAX;
    widest.tally.yes = u64::MAX;
    widest.tally.no = u64::MAX;
    widest.tally.abstain = u64::MAX;
    widest.tally.veto = u64::MAX;
    row.record.attrs[0] = ScalarAttr::Uint64 {
        val: GOV_CANCELLED.into(),
    };
    row.record.body = cbor2::to_canonical_vec(&widest).unwrap().into();
    row.record.seq_no = u64::MAX;
    row.record.updated_at_tx_idx = u32::MAX;
    row.record.updated_at_height = u64::MAX;
    row.record.updated_at_unix_ms = u64::MAX;
    let v = AppValue::Record(row);
    let max_bytes = v.encode().unwrap().len();
    assert!(max_bytes <= MAX_APP_RECORD_WIRE_BYTES);
    eprintln!(
        "G1 signaling proposal wide row {max_bytes} bytes, reserve {} Gas",
        v.bond()
    );
    assert_eq!((first.created_height, first.created_tx_idx), (1, 1));
    assert_eq!(first.tally.turnout().unwrap(), 10);
    assert_eq!((first.tally.yes, first.tally.abstain), (7, 3));
    assert_eq!(c.accounts[&a.0].locked_governance_gas, 17);
    check(&c);
    invalid(&mut c, a, 1, vote(p, No));
    invalid(&mut c, a, 1, close(p));
    invalid(&mut c, a, 1, Cmd::UninstallAppModule);
    let drain = a.sign(
        &c,
        4,
        a.request(
            "dao-ballots",
            3,
            RecordAction::ManageCollectionBond {
                amount: 1,
                withdraw: true,
            },
        ),
    );
    assert!(step(&mut c, vec![drain])
        .unwrap_err()
        .contains("outstanding proposals"));
    let mut bad = c.export_ledger_snapshot();
    bad.accounts
        .iter_mut()
        .find(|x| x.account_id == a.0)
        .unwrap()
        .locked_governance_gas = 0;
    assert!(r.restore_ledger_snapshot(bad).is_err());
    let mut bad = c.export_ledger_snapshot();
    bad.records.as_mut().unwrap().locked_governance_gas_supply += 1;
    assert!(r.restore_ledger_snapshot(bad).is_err());
    let mut bad = c.export_ledger_snapshot();
    for wire in &mut bad.app_rows {
        if let AppValue::Record(mut row) = AppValue::decode(wire).unwrap() {
            if row.record.module_role == Some(ModuleRole::Proposals) {
                let mut forged = GovernanceProposal::decode(&row.record).unwrap();
                forged.tally.yes -= 1;
                row.record.body = cbor2::to_canonical_vec(&forged).unwrap().into();
                *wire = AppValue::Record(row).encode().unwrap().into();
            }
        }
    }
    assert!(r.restore_ledger_snapshot(bad).is_err());
    let final_tx = gov(&c, a, a, 4, 1, close(p));
    at(&mut c, first.deadline_ms, vec![final_tx]).unwrap();
    assert_eq!(proposal(&c, a, 1).status, GOV_EXECUTED);
    assert_eq!(c.accounts[&a.0].locked_governance_gas, 0);
    assert_eq!(c.accounts[&a.0].received_gas, 17);
    invalid(&mut c, a, 1, close(p));
    invalid(&mut c, a, 1, Cmd::UninstallAppModule);
    for voter in [a.0, b.0] {
        send(
            &mut c,
            a,
            1,
            Cmd::PruneGovernanceProposal {
                proposal_id: 1,
                ballot_keys: vec![governance_ballot_key(1, voter, VoteRole::Member).into()],
            },
        )
        .unwrap();
        check(&c);
    }
    invalid(&mut c, a, 1, Cmd::UninstallAppModule);
    let drain = a.sign(
        &c,
        7,
        a.request(
            "dao-ballots",
            3,
            RecordAction::ManageCollectionBond {
                amount: 100,
                withdraw: true,
            },
        ),
    );
    step(&mut c, vec![drain]).unwrap();
    send(&mut c, a, 1, Cmd::UninstallAppModule).unwrap();
    assert_eq!(c.accounts[&a.0].locked_storage_gas, 0);
    assert_eq!(c.accounts[&a.0].total_gas(), 500 - 10 - 10 - 1 - 5 - 1);
    assert!(c.accounts[&a.0].received_gas > 100);
    assert!(c.export_ledger_snapshot().app_rows.is_empty());
    send(&mut c, a, 0, install(config(a))).unwrap();
    assert_eq!(spec(&c, a, "dao-config").instance_id, 4);
    invalid(&mut c, a, 1, propose(1, signal()));
    check(&c);
}

#[test]
fn records_g1_emergency_and_no_with_veto_have_distinct_settlements() {
    let (mut c, u) = boot(2);
    let (a, b) = (&u[0], &u[1]);
    send(&mut c, a, 0, install(config(a))).unwrap();
    let p = reference(1, &signal());
    send(&mut c, a, 1, propose(1, signal())).unwrap();
    let unauthorized = gov(&c, a, b, 1, 1, veto(p));
    assert!(unauthorized.payload.is_emergency());
    assert!(step(&mut c, vec![unauthorized]).is_err());
    let before = c.total_gas_supply;
    let block = send(&mut c, a, 1, veto(p)).unwrap();
    assert_eq!(block.gas_consumed, 0);
    assert_eq!(before, c.total_gas_supply);
    assert_eq!(c.accounts[&a.0].received_gas, 17);
    assert_eq!(proposal(&c, a, 1).status, GOV_CANCELLED);
    invalid(&mut c, a, 1, veto(p));
    send(&mut c, a, 1, propose(2, signal())).unwrap();
    let p = reference(2, &signal());
    send(&mut c, a, 1, vote(p, NoWithVeto)).unwrap();
    let before = c.total_gas_supply;
    let old = c.cumulative_gas_consumed;
    let deadline = proposal(&c, a, 2).deadline_ms;
    let t = gov(&c, a, b, 1, 1, close(p));
    let block = at(&mut c, deadline, vec![t]).unwrap();
    assert_eq!(block.gas_consumed, 22);
    assert_eq!(c.total_gas_supply, before - 22);
    assert_eq!(c.cumulative_gas_consumed, old + 22);
    let p2 = proposal(&c, a, 2);
    assert_eq!(p2.status, GOV_REJECTED);
    assert!(p2.burned);
    invalid(&mut c, a, 1, close(p));
    check(&c);
}

fn member(id: AccountId, weight: Option<u64>, expected_seq_no: u64) -> Cmd {
    Cmd::SetGovernanceMember {
        member: id,
        weight,
        expected_seq_no,
    }
}

#[test]
fn records_g1_roster_same_block_freeze_and_no_direct_crud() {
    let (mut c, u) = boot(3);
    let (a, b, d) = (&u[0], &u[1], &u[2]);
    let make = a.request(
        "members",
        0,
        action(Cmd::CreateMemberCollection {
            weight_attr_slot: 2,
            vault_bond_gas: 50,
        }),
    );
    let mut cfg = config(a);
    cfg.weight_source = VoteWeightSource::AppMemberCollection {
        collection: a.request("members", 1, create(0)).target,
        weight_attr_slot: 2,
    };
    let mut r = cold(&c);
    let list = vec![
        a.sign(&c, 1, make),
        gov(&c, a, a, 2, 0, install(cfg.clone())),
        gov(&c, a, a, 3, 2, member(b.0, Some(100), 0)),
        gov(&c, a, a, 4, 2, propose(1, signal())),
        gov(&c, a, b, 1, 2, vote(reference(1, &signal()), Yes)),
    ];
    replay(&mut c, &mut r, list);
    let p = proposal(&c, a, 1);
    assert_eq!(
        (p.created_height, p.created_tx_idx, p.tally.yes),
        (1, 3, 100)
    );
    assert_eq!(spec(&c, a, "members").total_active_weight, 100);
    check(&c);
    invalid(&mut c, a, 2, member(b.0, None, 1));
    invalid(&mut c, a, 2, member(d.0, Some(1), 0));
    let mut value = input(1, 0);
    value.record_key = b.0.as_bytes().to_vec().into();
    value.expires_at_unix_ms = p.deadline_ms + 1;
    for (slug, id, op) in [
        (
            "members",
            1,
            RecordAction::PutAppRecord {
                value: value.clone(),
            },
        ),
        (
            "members",
            1,
            RecordAction::RevokeAppRecord {
                record_key: value.record_key.clone(),
                expected_seq_no: 1,
                reason_code: 1,
            },
        ),
        ("members", 1, RecordAction::DeleteAppCollection),
        (
            "dao-config",
            2,
            RecordAction::PutAppRecord {
                value: value.clone(),
            },
        ),
        (
            "dao-proposals",
            3,
            RecordAction::DeleteOrSweepAppRecord {
                record_key: 1u64.to_be_bytes().to_vec().into(),
                expected_seq_no: 2,
            },
        ),
        ("dao-ballots", 4, RecordAction::PutAppRecord { value }),
    ] {
        let t = a.sign(&c, 5, a.request(slug, id, op));
        assert!(step(&mut c, vec![t]).is_err())
    }
    let install2 = a.sign(&c, 5, a.request("other-config", 0, action(install(cfg))));
    assert!(step(&mut c, vec![install2]).is_err());
    send(&mut c, a, 2, propose(2, signal())).unwrap();
    let until = proposal(&c, a, 2).deadline_ms;
    let update = gov(&c, a, a, 6, 2, member(b.0, Some(70), 1));
    assert!(at(&mut c, p.deadline_ms, vec![update.clone()]).is_err());
    at(&mut c, until, vec![update]).unwrap();
    invalid(&mut c, a, 2, member(b.0, Some(70), 2));
    invalid(&mut c, a, 2, member(b.0, Some(0), 2));
    assert_eq!(proposal(&c, a, 1).tally.quorum_denominator, 100);
    assert_eq!(spec(&c, a, "members").total_active_weight, 70);
    check(&c);
    send(&mut c, a, 2, member(b.0, None, 2)).unwrap();
    assert_eq!(spec(&c, a, "members").total_active_weight, 0);
    invalid(&mut c, a, 2, propose(3, signal()));
    check(&c);
}

#[test]
fn records_g1_native_proxy_order_cap_redelegate_and_historical_penalty() {
    let (mut c, u) = boot(8);
    let (v, d, w) = (&u[0], &u[1], &u[2]);
    let mut cfg = config(v);
    cfg.weight_source = VoteWeightSource::NativeL1MatureStake;
    invalid(&mut c, v, 0, install(cfg.clone()));
    let old = tx(&c, d, 1, delegate(v.0, 100 * MICRO_QTN));
    step(&mut c, vec![old]).unwrap();
    let mapping = mapped(&c);
    enable(&mut c, mapping);
    let mut peer = cold(&c);
    let start = vec![
        gov(&c, v, v, 1, 0, install(cfg)),
        gov(&c, v, v, 2, 1, propose(1, signal())),
        tx(&c, d, 2, withdraw(v.0, 30 * MICRO_QTN)),
        gov(&c, v, v, 3, 1, propose(2, signal())),
    ];
    replay(&mut c, &mut peer, start);
    let p = proposal(&c, v, 1);
    let p2 = proposal(&c, v, 2);
    assert_eq!(p.tally.quorum_denominator, 260 * MICRO_QTN);
    assert_eq!(p.tally.proxy_cap(), 39 * MICRO_QTN);
    assert_eq!(p2.tally.quorum_denominator, 230 * MICRO_QTN);
    let edge = StakeObject::Edge {
        owner: d.0,
        validator: v.0,
    };
    assert_eq!(
        c.stake_at(p.observation().unwrap().id, edge)
            .unwrap()
            .mature,
        100 * MICRO_QTN
    );
    assert_eq!(
        c.stake_at(p2.observation().unwrap().id, edge)
            .unwrap()
            .mature,
        70 * MICRO_QTN
    );
    let shift = tx(&c, d, 3, switch(v.0, w.0, 70 * MICRO_QTN));
    replay(&mut c, &mut peer, vec![shift]);
    check(&c);
    let before = proposal(&c, v, 1);
    let mut reverse = cold(&c);
    let cast = |role, choice| Cmd::CastGovernanceVote {
        proposal: before.reference().unwrap(),
        role,
        choice,
    };
    let delegated = gov(
        &c,
        v,
        d,
        4,
        1,
        cast(VoteRole::Delegator { validator: v.0 }, No),
    );
    let proxy = gov(&c, v, v, 4, 1, cast(VoteRole::Validator, Yes));
    let moved = gov(
        &c,
        v,
        d,
        4,
        1,
        cast(VoteRole::Delegator { validator: w.0 }, Yes),
    );
    assert!(step(&mut c, vec![moved]).is_err());
    let duplicate = gov(
        &c,
        v,
        d,
        5,
        1,
        cast(VoteRole::Delegator { validator: v.0 }, Yes),
    );
    replay(&mut c, &mut peer, vec![proxy.clone()]);
    assert_eq!(proposal(&c, v, 1).tally.yes, 39 * MICRO_QTN);
    replay(&mut c, &mut peer, vec![delegated.clone()]);
    step(&mut reverse, vec![delegated, proxy]).unwrap();
    assert!(step(&mut c, vec![duplicate]).is_err());
    let tally = proposal(&c, v, 1).tally;
    assert_eq!(tally, proposal(&reverse, v, 1).tally);
    assert_eq!((tally.yes, tally.no), (20 * MICRO_QTN, 100 * MICRO_QTN));
    check(&c);
    check(&reverse);
    // Only the module's proxy accumulator may advance past sequence 1.
    let mut changed = c.export_ledger_snapshot();
    let mut found_vote = false;
    for wire in &mut changed.app_rows {
        if let AppValue::Record(mut row) = AppValue::decode(wire).unwrap() {
            if matches!(
                GovernanceBallot::decode(&row.record),
                Ok(GovernanceBallot::Vote { .. })
            ) {
                found_vote = true;
                row.record.seq_no = 2;
                *wire = AppValue::Record(row).encode().unwrap().into();
                break;
            }
        }
    }
    assert!(found_vote && reverse.restore_ledger_snapshot(changed).is_err());
    let old = c
        .stake_at(
            p2.observation().unwrap().id,
            StakeObject::SelfBond { account: v.0 },
        )
        .unwrap();
    c.apply_system_op(SystemOp::SlashValidator {
        account: v.0,
        slash_uqtn: 3 * MICRO_QTN,
    })
    .unwrap();
    assert_eq!(c.accounts[&v.0].validator_bond(), 17 * MICRO_QTN);
    assert_eq!(old.mature, 20 * MICRO_QTN);
    assert_eq!(
        old,
        c.stake_at(
            p2.observation().unwrap().id,
            StakeObject::SelfBond { account: v.0 }
        )
        .unwrap()
    );
    check(&c);
}

#[test]
fn records_g1_checked_thresholds_and_cap_crossing() {
    let (c, u) = boot(1);
    let mut cfg = config(&u[0]);
    let mut t = GovernanceTallyState {
        quorum_denominator: 10000,
        yes: 667,
        no: 333,
        abstain: 3000,
        ..Default::default()
    };
    assert_eq!(t.outcome(&cfg).unwrap(), (true, false));
    t.abstain -= 1;
    assert_eq!(t.outcome(&cfg).unwrap(), (false, false));
    t.abstain += 1;
    t.yes -= 1;
    t.no = 0;
    t.veto = 334;
    assert_eq!(t.outcome(&cfg).unwrap(), (false, true));
    t = GovernanceTallyState {
        quorum_denominator: u64::MAX,
        abstain: u64::MAX,
        ..Default::default()
    };
    assert_eq!(t.outcome(&cfg).unwrap(), (false, false));
    t.yes = 1;
    assert!(t.outcome(&cfg).is_err());
    cfg.allow_sealed_ballots = true;
    let mut c = c;
    invalid(&mut c, &u[0], 0, install(cfg));
}

#[test]
fn records_g1_scoped_records_budget_and_stale_policy_expiry() {
    let (mut c, u) = boot(2);
    let (a, b) = (&u[0], &u[1]);
    let target = a.request("business", 1, create(0)).target;
    let t = a.sign(&c, 1, a.request("business", 0, create(0)));
    step(&mut c, vec![t]).unwrap();
    let mut cfg = config(a);
    cfg.permissions_mask = GOV_RECORDS | GOV_POLICY;
    cfg.allowed_target_collections.push(target.clone());
    send(&mut c, a, 0, install(cfg.clone())).unwrap();
    let put = |target_collection: CollectionRef, n| Act::AppPutRecord {
        target_collection,
        value: input(0, n),
    };
    let mut other = target.clone();
    other.ns_owner = NamespaceOwner::Account { owner_account: b.0 };
    invalid(&mut c, a, 2, propose(1, put(other, 10)));
    let self_table = a.request("dao-config", 2, create(0)).target;
    invalid(&mut c, a, 2, propose(1, put(self_table, 10)));
    invalid(&mut c, a, 2, propose(1, signal()));
    invalid(&mut c, a, 2, propose(1, put(target.clone(), 3860)));
    assert_eq!(c.accounts[&a.0].locked_governance_gas, 0);
    let act = put(target.clone(), 3000);
    let p = reference(1, &act);
    send(&mut c, a, 2, propose(1, act)).unwrap();
    send(&mut c, a, 2, vote(p, Yes)).unwrap();
    let deadline = proposal(&c, a, 1).deadline_ms;
    let t = gov(&c, a, b, 1, 2, close(p));
    at(&mut c, deadline, vec![t]).unwrap();
    assert_eq!(proposal(&c, a, 1).status, GOV_EXECUTED);
    let key = target.record_key(0, b"r").unwrap();
    let Some(AppValue::Record(row)) = c.app_row(&key) else {
        panic!()
    };
    assert_eq!(row.record.body.len(), 3000);
    assert_eq!(row.record.bond_payer, Some(b.0));
    check(&c);

    // Direct policy updates change the pinned sequence. Execution cannot
    // silently follow even an equivalent replacement policy.
    let (mut c, u) = boot(1);
    let a = &u[0];
    let t = a.sign(&c, 1, a.request("business", 0, create(0)));
    step(&mut c, vec![t]).unwrap();
    send(&mut c, a, 0, install(cfg)).unwrap();
    let act = put(target.clone(), 10);
    let p = reference(1, &act);
    send(&mut c, a, 2, propose(1, act)).unwrap();
    send(&mut c, a, 2, vote(p, Yes)).unwrap();
    let t = a.sign(
        &c,
        5,
        a.request(
            "business",
            1,
            RecordAction::UpdateAppPolicy {
                policy: CollectionPolicy {
                    write: VerifyGuard::owner(a.0),
                    revoke_or_delete: None,
                    veto: None,
                    tkd_read_guard: None,
                },
            },
        ),
    );
    step(&mut c, vec![t]).unwrap();
    let item = proposal(&c, a, 1);
    let execute = gov(&c, a, a, 6, 2, close(p));
    let root = c.v8_state_root();
    assert!(at(&mut c, item.deadline_ms, vec![execute.clone()])
        .unwrap_err()
        .contains("stale"));
    assert_eq!(root, c.v8_state_root());
    at(&mut c, item.expires_ms, vec![execute]).unwrap();
    assert!(c.app_row(&key).is_none());
    assert_eq!(proposal(&c, a, 1).status, GOV_CANCELLED);
    assert_eq!(c.accounts[&a.0].locked_governance_gas, 0);
    check(&c);
}

#[test]
fn records_g1_immutable_scope_timelock_and_treasury_replay() {
    let (mut c, u) = boot(2);
    let (a, b) = (&u[0], &u[1]);
    let mut cfg = config(a);
    cfg.permissions_mask |= GOV_SPEND;
    cfg.max_spend_per_proposal_uqtn = 50;
    cfg.timelock_delay_ms = 2 * DAY_MS - 1;
    invalid(&mut c, a, 0, install(cfg.clone()));
    cfg.timelock_delay_ms += 1;
    send(&mut c, a, 0, install(cfg.clone())).unwrap();
    let amend = |next_config| Act::UpdateGovernanceModuleConfig {
        next_config: Box::new(next_config),
    };
    for i in 0..4 {
        let mut changed = cfg.clone();
        match i {
            0 => changed.permissions_mask |= GOV_RECORDS,
            1 => changed.max_spend_per_proposal_uqtn += 1,
            2 => changed.timelock_delay_ms -= 1,
            _ => changed
                .allowed_target_collections
                .push(a.request("unbound", 42, create(0)).target),
        }
        invalid(&mut c, a, 1, propose(1, amend(changed)));
    }
    let spend = |amount_uqtn| Act::AccountTreasurySpend {
        recipient: b.0,
        amount_uqtn,
        memo_digest: [7; 32].into(),
    };
    invalid(&mut c, a, 1, propose(1, spend(51)));
    let p = reference(1, &spend(50));
    send(&mut c, a, 1, propose(1, spend(50))).unwrap();
    invalid(&mut c, a, 1, propose(2, amend(cfg.clone())));
    send(&mut c, a, 1, vote(p, Yes)).unwrap();
    let before = c.accounts[&b.0].liquid_uqtn;
    let item = proposal(&c, a, 1);
    let close1 = gov(&c, a, b, 1, 1, close(p));
    at(&mut c, item.deadline_ms, vec![close1]).unwrap();
    assert_eq!(proposal(&c, a, 1).status, GOV_TIMELOCK);
    let mut peer = cold(&c);
    let close2 = gov(&c, a, b, 2, 1, close(p));
    assert!(at(
        &mut c,
        item.executable_after_unix_ms - 1,
        vec![close2.clone()]
    )
    .is_err());
    let block = at(&mut c, item.executable_after_unix_ms, vec![close2]).unwrap();
    let header = block.to_standalone_simplex_header(
        c.latest_strong_beacon,
        c.latest_strong_beacon_round,
        None,
    );
    peer.replay_canonical_block(
        &StoredCanonicalBlock::from_finalized(header, &block, "g1"),
        None,
    )
    .unwrap();
    assert_eq!(peer.v8_state_root(), c.v8_state_root());
    assert_eq!(c.accounts[&b.0].liquid_uqtn, before + 50);
    invalid(&mut c, a, 1, close(p));
    cfg.permissions_mask = GOV_SIGNAL;
    let amend = amend(cfg);
    let p = reference(2, &amend);
    send(&mut c, a, 1, propose(2, amend)).unwrap();
    invalid(&mut c, a, 1, propose(3, signal()));
    send(&mut c, a, 1, vote(p, Yes)).unwrap();
    let after = proposal(&c, a, 2).executable_after_unix_ms;
    let t = gov(&c, a, b, 3, 1, close(p));
    at(&mut c, after, vec![t]).unwrap();
    assert_eq!(spec(&c, a, "dao-config").policy_seq, 2);
    invalid(&mut c, a, 1, propose(3, signal()));
    let mut req = a.request("dao-config", 1, action(propose(3, spend(1))));
    req.target.expected_policy_seq = 2;
    let t = a.sign(&c, c.accounts[&a.0].tx_nonce + 1, req);
    assert!(step(&mut c, vec![t]).is_err());
    check(&c);
}

#[test]
fn records_g1_filtered_ordinal_and_speculative_undo() {
    let (mut c, u) = boot(1);
    let a = &u[0];
    let m = mapped(&c);
    enable(&mut c, m);
    let mut cfg = config(a);
    cfg.weight_source = VoteWeightSource::NativeL1MatureStake;
    let mut limited = a.request("dao-config", 1, action(propose(1, signal())));
    limited.max_debit_gas = 10;
    let rejected = a.sign(&c, 2, limited);
    let mut peer = cold(&c);
    let t = gov(&c, a, a, 1, 0, install(cfg));
    let submit = gov(&c, a, a, 2, 1, propose(1, signal()));
    let root = c.v8_state_root();
    let out = c
        .prepare_simplex_block_filtered_with_randao(
            PROPOSER,
            1,
            c.last_block_timestamp_ms + 2000,
            1,
            [0x55; 32],
            c.accounts
                .get(&PROPOSER)
                .map(|_| headless_gateway_randao(&c)),
            vec![],
            vec![],
            vec![],
            vec![t.clone(), rejected, submit.clone()],
            true,
        )
        .unwrap();
    assert_eq!(out.accepted_txs, vec![t, submit]);
    assert_eq!(out.rejected_txs.len(), 1);
    assert_eq!(root, c.v8_state_root());
    let undo = c
        .apply_state_delta_reversible(out.prepared.state_delta(), [0x59; 32], None)
        .unwrap();
    assert_eq!(proposal(&c, a, 1).created_tx_idx, 1);
    assert_eq!(c.staking_rewards.g0.as_ref().unwrap().windows.len(), 1);
    let expected = c.v8_state_root();
    undo.rollback(&mut c).unwrap();
    assert_eq!(root, c.v8_state_root());
    replay(&mut c, &mut peer, out.accepted_txs);
    assert_eq!(c.v8_state_root(), expected);
    check(&c);
}

fn pass(c: &mut Chain, a: &User, instance: u64, id: u64, action: Act) {
    let p = reference(id, &action);
    send(c, a, instance, propose(id, action)).unwrap();
    send(c, a, instance, vote(p, Yes)).unwrap();
    let deadline = proposal(c, a, id).deadline_ms;
    let t = gov(c, a, a, c.accounts[&a.0].tx_nonce + 1, instance, close(p));
    at(c, deadline, vec![t]).unwrap();
    assert_eq!(proposal(c, a, id).status, GOV_EXECUTED);
}
#[test]
fn records_g1_target_retention_stage_veto_revoke_and_guard_change() {
    let (mut c, u) = boot(2);
    let (a, b) = (&u[0], &u[1]);
    let bp = AppBlueprint {
        collections: vec![
            draft(
                "staged",
                a.0,
                MutationMode::TimelockStaged { delay_ms: HOUR },
                30,
            ),
            draft("claims", a.0, MutationMode::RevocableClaim, 30),
            draft("notes", a.0, MutationMode::MonotonicSeq, 30),
        ],
        initial_records: vec![InitialRecord {
            collection_index: 1,
            value: input(0, 8),
        }],
    };
    let t = a.sign(
        &c,
        1,
        a.request("staged", 0, RecordAction::ApplyAppBlueprint { blueprint: bp }),
    );
    step(&mut c, vec![t]).unwrap();
    let mut cfg = config(a);
    cfg.permissions_mask = GOV_RECORDS | GOV_POLICY;
    let staged = a.request("staged", 1, create(0)).target;
    let claims = a.request("claims", 2, create(0)).target;
    let notes = a.request("notes", 3, create(0)).target;
    cfg.allowed_target_collections = vec![staged.clone(), claims.clone(), notes.clone()];
    send(&mut c, a, 0, install(cfg)).unwrap();
    let stage = |value| Act::AppStageRecord {
        target_collection: staged.clone(),
        value,
    };
    let mut short = input(0, 8);
    short.expires_at_unix_ms = c.last_block_timestamp_ms + HOUR;
    invalid(&mut c, a, 4, propose(1, stage(short)));
    pass(&mut c, a, 4, 1, stage(input(0, 8)));
    let Some(AppValue::Staged(r)) = c.app_row(&staged.record_key(STAGED_SLOT, b"r").unwrap())
    else {
        panic!()
    };
    let id = r.candidate.candidate_id;
    let prune = Cmd::PruneGovernanceProposal {
        proposal_id: 1,
        ballot_keys: vec![governance_ballot_key(1, a.0, VoteRole::Member).into()],
    };
    invalid(&mut c, a, 4, prune.clone());
    let t = a.sign(
        &c,
        c.accounts[&a.0].tx_nonce + 1,
        a.request(
            "staged",
            1,
            RecordAction::VetoStagedAppRecord {
                record_key: b"r".to_vec().into(),
                candidate_id: id,
            },
        ),
    );
    step(&mut c, vec![t]).unwrap();
    send(&mut c, a, 4, prune).unwrap();
    let revoke = |physical| Act::AppRevokeOrDeleteRecord {
        target_collection: claims.clone(),
        record_key: b"r".to_vec().into(),
        expected_seq_no: if physical { 2 } else { 1 },
        is_physical_delete: physical,
        reason_code: 1,
    };
    pass(&mut c, a, 4, 2, revoke(false));
    invalid(&mut c, a, 4, propose(3, revoke(true)));
    let Some(AppValue::Record(r)) = c.app_row(&claims.record_key(0, b"r").unwrap()) else {
        panic!()
    };
    assert!(matches!(
        r.record.status,
        RecordLifecycleStatus::Revoked { .. }
    ));
    let put = a.request("notes", 3, RecordAction::PutAppRecord { value: input(0, 8) });
    let t = a.sign(&c, c.accounts[&a.0].tx_nonce + 1, put);
    step(&mut c, vec![t]).unwrap();
    let before = spec(&c, a, "notes");
    assert_ne!(before.allocated_record_bond_gas, 0);
    pass(
        &mut c,
        a,
        4,
        3,
        Act::AppUpdateGuard {
            target_collection: notes.clone(),
            policy: CollectionPolicy {
                write: VerifyGuard::owner(b.0),
                revoke_or_delete: None,
                veto: None,
                tkd_read_guard: None,
            },
        },
    );
    assert_eq!(spec(&c, a, "notes").policy_seq, 2);
    assert_eq!(spec(&c, a, "notes").write_guard, VerifyGuard::owner(b.0));
    // The bond of the record that is already there is neither charged again nor released.
    assert_eq!(spec(&c, a, "notes").total_bond(), before.total_bond());
    invalid(
        &mut c,
        a,
        4,
        propose(
            4,
            Act::AppPutRecord {
                target_collection: notes,
                value: input(0, 2),
            },
        ),
    );
    check(&c);
}

#[test]
fn records_g1_disabled_mempool_signed_limits_and_names() {
    let (mut c, u) = setup(1, true);
    let a = &u[0];
    let mut snapshot = c.export_ledger_snapshot();
    snapshot.schedule_records(1).unwrap();
    snapshot.schedule_records_q1(1).unwrap();
    snapshot.schedule_records_g1(2).unwrap();
    c.restore_ledger_snapshot(snapshot).unwrap();
    let t = gov(&c, a, a, 1, 0, install(config(a)));
    assert!(ChainAuthSnapshot::from_chain(&c)
        .verify_mempool_tx_admission(&t)
        .is_err());
    assert!(step(&mut c, vec![t.clone()]).is_err());
    step(&mut c, vec![]).unwrap();
    ChainAuthSnapshot::from_chain(&c)
        .verify_mempool_tx_admission(&t)
        .unwrap();
    let bad = a.sign(
        &c,
        1,
        a.request(
            &format!("{}-config", "a".repeat(23)),
            0,
            action(install(config(a))),
        ),
    );
    assert!(step(&mut c, vec![bad]).is_err());
    let mut tamper = t.clone();
    if let SystemPrimitivePayload::Records { request } = &mut tamper.payload {
        request.max_debit_gas += 1;
    }
    assert_ne!(tamper.signing_digest(), t.signing_digest());
    assert!(step(&mut c, vec![tamper]).is_err());
    step(&mut c, vec![t]).unwrap();
    let mut r = a.request("dao-config", 1, action(propose(1, signal())));
    r.max_debit_gas = 26;
    let t = a.sign(&c, 2, r);
    let root = c.v8_state_root();
    assert!(step(&mut c, vec![t]).is_err());
    assert_eq!(root, c.v8_state_root());
    assert_eq!(c.accounts[&a.0].locked_governance_gas, 0);
    check(&c);
}

#[test]
fn records_g1_proposer_and_veto_guards_read_real_proposal_attributes() {
    let (mut c, u) = boot(2);
    let (owner, proposer) = (&u[0], &u[1]);
    let subject = |source| GuardNode::CallerMatches {
        subject: SubjectRef::RecordAttrAccount {
            source,
            attr_slot: 2,
        },
    };
    let mut cfg = config(owner);
    cfg.proposer_guard = VerifyGuard::new(vec![subject(RecordSource::TargetNew)]);
    cfg.security_veto_guard = Some(VerifyGuard::new(vec![
        GuardNode::TargetExists,
        subject(RecordSource::TargetCurrent),
        GuardNode::AllOf {
            children: vec![0, 1],
        },
    ]));
    send(&mut c, owner, 0, install(cfg)).unwrap();
    let mut peer = cold(&c);
    let submit = gov(&c, owner, proposer, 1, 1, propose(1, signal()));
    replay(&mut c, &mut peer, vec![submit]);
    let p = reference(1, &signal());
    invalid(&mut c, owner, 1, veto(p));
    let cancel = gov(&c, owner, proposer, 2, 1, veto(p));
    replay(&mut c, &mut peer, vec![cancel]);
    assert_eq!(proposal(&c, owner, 1).status, GOV_CANCELLED);
    assert_eq!(c.accounts[&proposer.0].received_gas, 17);
    check(&c);
}
