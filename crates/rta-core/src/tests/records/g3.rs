//! End-to-end G3 tests on a deliberately small, explicitly scheduled network.
use super::*;
use super::{
    g0::{at, cold},
    g2::{nonce, rejected},
};
use crate::{
    pq_tkd::{
        self as pq,
        lifecycle::{MasterBudget, MasterLifecycleStatus, Purpose},
    },
    stake::DAY_MS,
};
use std::collections::BTreeMap;
use GovernanceCommand as Cmd;
use VoteChoice as Choice;
use VoteRole as Role;

fn material(
    rho: [u8; 32],
) -> (
    pq::PqTkdMasterPublicKey,
    BTreeMap<u32, pq::ReplicaTkdShare>,
) {
    let mut rng = ChaCha20Rng::seed_from_u64(768);
    pq::run_pq_tkd_dkg_with_rho(1, 3, &[1, 2, 3, 4], 1, &BTreeMap::new(), rho, &mut rng).unwrap()
}
pub(super) fn register(s: &mut ChainLedgerSnapshot, rho: [u8; 32]) {
    let (mpk, reps) = material(rho);
    let id = mpk.master_key_id().unwrap();
    let purpose = Purpose::Utc { first_year: 2024 };
    let status = MasterLifecycleStatus::Active;
    s.tkd_directory = Some(TkdDirectorySummary {
        version: 1,
        rho_a: mpk.rho_a,
        active_identity_key: None,
        entries: vec![TkdDirectoryEntry {
            master_key_id: id.into(),
            generation: 1,
            purpose,
            status,
            mpk_digest: mpk.mpk_digest,
            activated_epoch: 1,
        }],
        planned_identity_generation: None,
        active_sharded_identity_keys: BTreeMap::new(),
    });
    s.tkd_masters.push(TkdMasterRecord {
        master_key_id: id.into(),
        generation: 1,
        purpose,
        status,
        plan_id: [1; 32].into(),
        activated_height: 1,
        activated_epoch: 1,
        mpk,
        anchor_commitments: reps
            .iter()
            .map(|(&i, r)| {
                (
                    i,
                    r.public_anchor
                        .anchor_commitment(r.epoch, i)
                        .unwrap()
                        .into(),
                )
            })
            .collect(),
        budget: MasterBudget::prepare(id.into(), purpose).unwrap(),
        epoch_slots_used: Default::default(),
        epoch_pool_capacity: [(1, 64)].into(),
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
fn reserve(c: &Chain, period: u64, slots: u32) -> SealRequest {
    SealRequest {
        master: (*c.tkd_masters.keys().next().unwrap()).into(),
        end_secs: ((c.last_block_timestamp_ms + 2000 + period) / 600_000) * 600,
        slots,
        reveal_period_ms: DAY_MS,
    }
}
fn tx(
    c: &Chain,
    signer: &User,
    t: &CollectionRef,
    cmd: Cmd,
    cosign: &[&User],
) -> SignedPasskeyTx {
    let req = RecordRequest {
        target: t.clone(),
        action: RecordAction::GovernanceV1 {
            command: Box::new(cmd),
        },
        read_collections: vec![],
        projection: Default::default(),
        max_debit_gas: 5000,
    };
    if cosign.is_empty() {
        signer.sign(c, nonce(c, signer), req)
    } else {
        org::approve(signer, c, nonce(c, signer), req, cosign)
    }
}
fn team(c: &mut Chain, u: &[User], native: bool) -> CollectionRef {
    team_with_delay(c, u, native, DAY_MS)
}
fn team_with_delay(
    c: &mut Chain,
    u: &[User],
    native: bool,
    delay: u64,
) -> CollectionRef {
    let a = &u[0];
    let mut t = a.request("dao-config", 0, create(0)).target;
    let mut cfg = g1::config(a);
    cfg.allow_sealed_ballots = true;
    cfg.voting_period_ms = 2 * DAY_MS;
    cfg.timelock_delay_ms = delay;
    if native {
        cfg.weight_source = VoteWeightSource::NativeL1MatureStake;
        cfg.quorum_bps = 1;
    }
    let install = tx(
        c,
        a,
        &t,
        Cmd::InstallAppModule {
            config: Box::new(cfg),
            vault_bond_gas: 500,
        },
        &[],
    );
    t.expected_instance_id = c.records_economics().unwrap().next_collection_instance_id;
    t.expected_policy_seq = 1;
    step(c, vec![install]).unwrap();
    t
}
fn pending(c: &Chain, t: &CollectionRef, id: u64) -> GovernanceProposal {
    if t.ns_owner.is_gov() {
        return g2::proposal(c, id);
    }
    let k = app_record_state_key(&t.ns_owner, "dao-proposals", 0, &id.to_be_bytes()).unwrap();
    let Some(AppValue::Record(v)) = c.app_row(&k) else {
        panic!()
    };
    GovernanceProposal::decode(&v.record).unwrap()
}
fn submit(id: u64, r: SealRequest) -> Cmd {
    Cmd::SubmitSealedGovernanceProposal {
        proposal_id: id,
        action: Box::new(GovernanceAction::Signaling {
            memo_digest: [1; 32].into(),
        }),
        deposit_gas: 17,
        reservation: r,
    }
}
fn start(
    c: &mut Chain,
    u: &[User],
    t: &CollectionRef,
    slots: u32,
) -> GovernanceProposal {
    let r = reserve(c, 2 * DAY_MS, slots);
    let a = tx(c, &u[0], t, submit(1, r), &[]);
    step(c, vec![a]).unwrap();
    pending(c, t, 1)
}
fn mpk(c: &Chain) -> pq::ValidatedTkdMpk {
    pq::ValidatedTkdMpk::try_new(c.tkd_masters.values().next().unwrap().mpk.clone()).unwrap()
}
fn opening(a: &User, role: Role, choice: Choice) -> BallotOpening {
    BallotOpening {
        voter: a.0,
        role,
        choice,
        salt: [5; 32].into(),
    }
}
fn ticket(
    c: &Chain,
    t: &CollectionRef,
    p: &GovernanceProposal,
    o: &BallotOpening,
) -> (MirrorTicket, Vec<u8>) {
    let m = p.seal().unwrap().mirrors;
    p.encrypt_vote(&t.ns_owner, o, &mpk(c), [m[0], m[1]])
        .unwrap()
}
fn cast(
    c: &Chain,
    u: &[User],
    t: &CollectionRef,
    p: &GovernanceProposal,
    o: &BallotOpening,
    receipts: usize,
) -> SignedPasskeyTx {
    let (ticket, _) = ticket(c, t, p, o);
    let by_id = |id| u.iter().find(|v| v.0 == id).unwrap();
    let m = ticket.mirrors.map(by_id);
    tx(
        c,
        by_id(o.voter),
        t,
        Cmd::CastSealedGovernanceVote {
            proposal: p.reference().unwrap(),
            role: o.role,
            ticket,
        },
        &m[..receipts],
    )
}
fn reveal(p: &GovernanceProposal, opening: BallotOpening) -> Cmd {
    Cmd::RevealGovernanceVote {
        proposal: p.reference().unwrap(),
        opening,
    }
}
fn execute(p: &GovernanceProposal) -> Cmd {
    Cmd::ExecuteGovernanceProposal {
        proposal: p.reference().unwrap(),
    }
}
fn archive(c: &mut Chain, r: SealRequest, ms: u64) -> PublicTimelockKeyRecord {
    let (mpk, reps) = material(*c.tkd_mpk.rho_a);
    let tag = r.scope().canonical_scope_for_chain(&c.chain_id);
    let (tpk, tsk) = pq::derive_public_transport_keypair(&c.chain_id, &tag, "public");
    let mut rng = ChaCha20Rng::seed_from_u64(127);
    let (shares, _) = pq::derive_quorum_encrypted_tkd_shares(
        &reps,
        &[1, 2, 3],
        1,
        0,
        &tag,
        "public",
        None,
        &tpk,
        &mut rng,
    )
    .unwrap();
    let agg = pq::aggregate_encrypted_tkd_shares(&shares, 3).unwrap();
    let sk = pq::client_recover_and_verify_identity_key(&mpk, &tsk, &tag, "public", &agg).unwrap();
    c.apply_system_op(SystemOp::ArchivePublicTimelockKey {
        unlock_unix_secs: r.end_secs,
        height: c.height + 1,
        timestamp_unix_ms: ms,
        packed_sk_cbor: sk.to_compact_cbor_bytes().unwrap().into(),
        master_key_id: Some(r.master),
    })
    .unwrap();
    at(c, ms, vec![]).unwrap();
    let BeaconNamespaceEntry::PublicTimelockKey { timelock_key } =
        &c.beacon_entries[&r.archive_key()]
    else {
        panic!()
    };
    timelock_key.clone()
}
fn service(c: &mut Chain, open: u64) {
    let bucket = DAY_MS / 2;
    let start = (open / bucket + 1) * bucket;
    for i in 0..MAX_RESERVED_REVEALS.div_ceil(MAX_REVEALS_PER_BLOCK as u32) {
        at(c, start + u64::from(i) * 2000, vec![]).unwrap();
    }
}
#[test]
fn records_g3_named_envelope_receipts_permissionless_reveal_replay_and_timelock() {
    let (mut c, u) = g2::boot_profile(false, true);
    let t = team(&mut c, &u, false);
    let p = start(&mut c, &u, &t, 8);
    assert_eq!(c.accounts[&u[0].0].locked_governance_gas, 17 + PULSE_FEE);
    let mut broken = c.export_ledger_snapshot();
    let cap = broken
        .records
        .as_mut()
        .unwrap()
        .reveal_capacity
        .as_mut()
        .unwrap();
    cap.slots -= 1;
    cap.bytes -= MAX_REVEAL_BYTES;
    assert!(c.restore_ledger_snapshot(broken).is_err());
    let seal = p.seal().unwrap();
    let r = seal.request;
    let o = opening(&u[0], Role::Member, Choice::Yes);
    let transparent = tx(
        &c,
        &u[0],
        &t,
        Cmd::CastGovernanceVote {
            proposal: p.reference().unwrap(),
            role: o.role,
            choice: o.choice,
        },
        &[],
    );
    rejected(&mut c, transparent);
    let one = cast(&c, &u, &t, &p, &o, 1);
    rejected(&mut c, one);
    let (ticket, bytes) = ticket(&c, &t, &p, &o);
    for choice in [Choice::No, Choice::Abstain, Choice::NoWithVeto] {
        let alt = BallotOpening { choice, ..o };
        let (different, wire) = p
            .encrypt_vote(&t.ns_owner, &alt, &mpk(&c), ticket.mirrors)
            .unwrap();
        assert_eq!(wire.len(), bytes.len());
        assert_ne!(ticket.commitment, different.commitment);
    }
    let mirrors = ticket
        .mirrors
        .map(|id| u.iter().find(|v| v.0 == id).unwrap());
    let signed = tx(
        &c,
        &u[0],
        &t,
        Cmd::CastSealedGovernanceVote {
            proposal: p.reference().unwrap(),
            role: o.role,
            ticket: ticket.clone(),
        },
        &mirrors,
    );
    assert!(signed
        .record_witness
        .as_ref()
        .is_some_and(|w| w.co_signatures.len() == 2));
    assert!((cbor2::serialized_size(&signed).unwrap() as usize) < bytes.len());
    let mut replica = cold(&c);
    replay(&mut c, &mut replica, vec![signed]);
    assert_eq!(pending(&c, &t, 1).tally.turnout().unwrap(), 0);
    let early = tx(&c, &u[1], &t, reveal(&p, o), &[]);
    assert!(ChainAuthSnapshot::from_chain(&c)
        .verify_mempool_tx_admission(&early)
        .is_err());
    rejected(&mut c, early);
    let open = p.deadline_ms + 3600_000;
    let record = archive(&mut c, r, open);

    assert!(ticket.envelope(&[], &c.chain_id, r).is_err());
    let mut damaged = bytes.clone();
    damaged[50] ^= 1;
    assert!(ticket.envelope(&damaged, &c.chain_id, r).is_err());
    let mut foreign = p.clone();
    foreign.sealed.as_mut().unwrap().chain.push('x');
    assert_ne!(
        foreign.opening_digest(&t.ns_owner, &o).unwrap(),
        ticket.commitment
    );
    let mut other_key = p.clone();
    other_key.sealed.as_mut().unwrap().request.master = [6; 32].into();
    assert_ne!(
        other_key.opening_digest(&t.ns_owner, &o).unwrap(),
        ticket.commitment
    );
    assert_eq!(
        ticket
            .open(&t.ns_owner, &p, &mpk(&c), &record, &bytes)
            .unwrap(),
        o
    );
    let mut wrong = record.clone();
    wrong.master_key_id = Some([88; 32].into());
    assert!(ticket
        .open(&t.ns_owner, &p, &mpk(&c), &wrong, &bytes)
        .is_err());
    let mut bad = o;
    bad.salt[2] ^= 1;
    let invalid = tx(&c, &u[2], &t, reveal(&p, bad), &[]);
    let snapshot = ChainAuthSnapshot::from_chain(&c);
    assert!(snapshot.verify_mempool_tx_admission(&invalid).is_err());
    rejected(&mut c, invalid);
    let publish = tx(&c, &u[2], &t, reveal(&p, o), &[]);
    snapshot.verify_mempool_tx_admission(&publish).unwrap();
    assert!(publish.payload.is_background_maintenance());
    let mut peer = cold(&c);
    replay(&mut c, &mut peer, vec![publish]);
    let seen = pending(&c, &t, 1);
    assert_eq!(seen.status, GOV_REVEAL);
    assert_eq!(seen.tally.yes, 100);
    assert_eq!(seen.executable_after_unix_ms, open + 2 * DAY_MS);
    let dup = tx(&c, &u[3], &t, reveal(&p, o), &[]);
    assert!(ChainAuthSnapshot::from_chain(&c)
        .verify_mempool_tx_admission(&dup)
        .is_err());
    rejected(&mut c, dup);
    service(&mut c, open);
    let close = tx(&c, &u[3], &t, execute(&p), &[]);
    at(&mut c, open + DAY_MS, vec![close]).unwrap();
    assert_eq!(pending(&c, &t, 1).status, GOV_TIMELOCK);
    assert_eq!(c.accounts[&u[0].0].locked_governance_gas, 17);
    let finish = tx(&c, &u[3], &t, execute(&p), &[]);
    at(&mut c, open + 2 * DAY_MS, vec![finish]).unwrap();
    assert_eq!(pending(&cold(&c), &t, 1).status, GOV_EXECUTED);
    assert_eq!(c.accounts[&u[0].0].locked_governance_gas, 0);
}
#[test]
fn records_g3_capacity_rejects_overbooking_and_times_out_late_archive() {
    let (mut c, u) = g2::boot_profile(false, true);
    let t = team(&mut c, &u, false);
    let mut r = reserve(&c, 2 * DAY_MS, 1);
    r.end_secs += 1;
    let bad = tx(&c, &u[0], &t, submit(1, r), &[]);
    rejected(&mut c, bad);
    let over = tx(
        &c,
        &u[0],
        &t,
        submit(1, reserve(&c, 2 * DAY_MS, MAX_TEAM_SEALED_PROPOSAL_VOTES + 1)),
        &[],
    );
    rejected(&mut c, over);
    let p = start(&mut c, &u, &t, MAX_TEAM_SEALED_PROPOSAL_VOTES);
    let r = p.seal().unwrap().request;
    let more = tx(&c, &u[0], &t, submit(2, reserve(&c, 2 * DAY_MS, 1)), &[]);
    rejected(&mut c, more);
    let mut replica = cold(&c);
    let wait = tx(&c, &u[1], &t, execute(&p), &[]);
    assert!(at(&mut c, p.deadline_ms + DAY_MS - 1, vec![wait]).is_err());
    archive(&mut c, r, p.deadline_ms + DAY_MS);
    let end = tx(&c, &u[1], &t, execute(&p), &[]);
    step(&mut c, vec![end]).unwrap();
    assert_eq!(
        pending(&cold(&c), &t, 1).seal().unwrap().failure,
        Some(SealFailure::ArchiveTimeout)
    );
    let cancel = tx(&replica, &u[1], &t, execute(&p), &[]);
    at(&mut replica, p.deadline_ms + DAY_MS, vec![cancel]).unwrap();
    assert_eq!(pending(&replica, &t, 1).status, GOV_CANCELLED);
    assert_eq!(c.accounts[&u[0].0].locked_governance_gas, 0);
    assert_eq!(
        c.records_economics().unwrap().reveal_capacity.unwrap().slots,
        0
    );
}

#[test]
fn records_g3_sealed_proxy_freezes_unopened_edges_in_both_orders() {
    let (mut c, u) = g2::boot_profile(false, true);
    let (v, d) = (&u[1], &u[2]);
    let del = g0::tx(&c, d, nonce(&c, d), g0::delegate(v.0, 10 * MICRO_RTA));
    step(&mut c, vec![del]).unwrap();
    let mature = c.last_block_timestamp_ms + 9 * DAY_MS;
    at(&mut c, mature, vec![]).unwrap();
    let t = team(&mut c, &u, true);
    let p = start(&mut c, &u, &t, 4);
    let val = opening(v, Role::Validator, Choice::Yes);
    let own = opening(d, Role::Delegator { validator: v.0 }, Choice::No);
    let vv = cast(&c, &u, &t, &p, &val, 2);
    let dv = cast(&c, &u, &t, &p, &own, 2);
    let mut other = cold(&c);
    step(&mut other, vec![dv.clone(), vv.clone()]).unwrap();
    step(&mut c, vec![vv, dv]).unwrap();
    for chain in [&mut c, &mut other] {
        let mut restarted = cold(chain);
        let r = p.seal().unwrap().request;
        let open = p.deadline_ms + 2000;
        archive(&mut restarted, r, open);
        let vshow = tx(&restarted, &u[3], &t, reveal(&p, val), &[]);
        step(&mut restarted, vec![vshow]).unwrap();
        let count = pending(&cold(&restarted), &t, 1).tally;
        assert_eq!(count.yes, 20 * MICRO_RTA);
        assert_eq!(count.no, 0);
        assert_eq!(count.turnout().unwrap(), count.yes);
        assert_eq!(count.quorum_denominator, p.tally.quorum_denominator);
        let late = tx(&restarted, &u[3], &t, reveal(&p, own), &[]);
        assert!(at(&mut restarted, open + DAY_MS, vec![late]).is_err());
        let stop = tx(&restarted, &u[3], &t, execute(&p), &[]);
        at(&mut restarted, open + DAY_MS, vec![stop]).unwrap();
        assert_eq!(
            pending(&cold(&restarted), &t, 1).seal().unwrap().failure,
            Some(SealFailure::Capacity)
        );
    }
}
#[test]
fn records_g3_mirror_outage_requires_joint_evidence_and_never_burns() {
    let (mut c, u) = g2::boot_profile(false, true);
    let t = team(&mut c, &u, false);
    let p = start(&mut c, &u, &t, 7);
    let outage = Cmd::ReportGovernanceMirrorOutage {
        proposal: p.reference().unwrap(),
        evidence: [9; 32].into(),
    };
    let minority = tx(&c, &u[0], &t, outage.clone(), &[&u[1], &u[2], &u[8], &u[9]]);
    rejected(&mut c, minority);
    let no_council = tx(&c, &u[0], &t, outage.clone(), &[&u[8], &u[9], &u[10]]);
    rejected(&mut c, no_council);
    let full = tx(&c, &u[0], &t, outage, &[&u[1], &u[2], &u[8], &u[9], &u[10]]);
    assert!(full.payload.is_emergency());
    assert!(!full.payload.is_background_maintenance());
    let mut peer = cold(&c);
    replay(&mut c, &mut peer, vec![full]);
    let closed = pending(&cold(&c), &t, 1);
    assert_eq!(closed.status, GOV_CANCELLED);
    assert!(!closed.burned);
    assert_eq!(c.accounts[&u[0].0].locked_governance_gas, 0);
    assert_eq!(
        c.records_economics().unwrap().reveal_capacity.unwrap().bytes,
        0
    );
}
#[test]
fn records_g3_public_pulse_consumes_one_reservation_and_uses_named_queue() {
    let (mut c, u) = g2::boot_profile(false, true);
    let t = team(&mut c, &u, false);
    let p = start(&mut c, &u, &t, 2);
    let r = p.seal().unwrap().request;
    let cmd = Cmd::RequestGovernancePulse {
        proposal: p.reference().unwrap(),
        reservation: r,
    };
    let early = tx(&c, &u[0], &t, cmd.clone(), &[]);
    rejected(&mut c, early);
    at(&mut c, p.deadline_ms, vec![]).unwrap();
    let wrong = tx(&c, &u[1], &t, cmd.clone(), &[]);
    rejected(&mut c, wrong);
    let mut peer = cold(&c);
    let pulse = tx(&c, &u[0], &t, cmd.clone(), &[]);
    let balance = c.accounts[&u[0].0].total_gas();
    replay(&mut c, &mut peer, vec![pulse]);
    assert_eq!(c.accounts[&u[0].0].locked_governance_gas, 17);
    assert_eq!(c.accounts[&u[0].0].total_gas(), balance);
    assert!(pending(&cold(&c), &t, 1).seal().unwrap().pulse_paid);
    assert!(c
        .pending_syscalls
        .iter()
        .any(|v| v.execution().is_some_and(|e| e.context.key_id == r.master)));
    let repeated = tx(&c, &u[0], &t, cmd, &[]);
    rejected(&mut c, repeated);
}
#[test]
fn records_g3_system_upgrade_freezes_both_chambers_and_rejects_class_one() {
    let (mut c, u) = g2::boot_profile(false, true);
    let t = c.records_economics().unwrap().g2.unwrap().config();
    let reservation = reserve(&c, 7 * DAY_MS, 9);
    let submit = |action, deposit_gas| Cmd::SubmitSealedGovernanceProposal {
        proposal_id: 1,
        action: Box::new(GovernanceAction::System {
            system_action: Box::new(action),
        }),
        deposit_gas,
        reservation,
    };
    let class1 = submit(
        SystemGovAction::UpdateProtocolParams {
            target_gas_per_window: None,
            storage_bond_bytes_per_gas: Some(128),
            beacon_window_slots: None,
            treasury_pool_bps: None,
            min_l2_signer_bond_urta: None,
            max_l2_unit_reward_per_slot_urta: None,
            min_l1_validator_bond_urta: None,
        },
        200,
    );
    let bad = tx(&c, &u[0], &t, class1, &[]);
    rejected(&mut c, bad);
    let mut upgrade = g2::upgrade(&c, 1, false, 0);
    let SystemGovAction::ScheduleProtocolUpgrade { spec, .. } = &mut upgrade else {
        panic!()
    };
    spec.min_activation_unix_ms += 4 * DAY_MS;
    let t0 = tx(&c, &u[0], &t, submit(upgrade, 2000), &[]);
    step(&mut c, vec![t0]).unwrap();
    let p = pending(&c, &t, 1);
    let mut openings = vec![];
    for (n, role) in [(6, Role::Validator), (3, Role::L2Seat)] {
        let mut batch = vec![];
        for a in &u[..n] {
            let o = opening(a, role, Choice::Yes);
            batch.push(cast(&c, &u, &t, &p, &o, 2));
            openings.push(o);
        }
        step(&mut c, batch).unwrap();
    }
    let sealed = pending(&cold(&c), &t, 1);
    assert_eq!(sealed.tally.yes, 0);
    assert_eq!(sealed.control.unwrap().yes, 0);
    archive(&mut c, reservation, p.deadline_ms);
    for o in openings.iter().take(8) {
        let sign = tx(&c, &u[7], &t, reveal(&p, *o), &[]);
        step(&mut c, vec![sign]).unwrap();
    }
    let opened = pending(&cold(&c), &t, 1);
    assert_eq!(opened.tally.yes, 120 * MICRO_RTA);
    assert_eq!(opened.control.unwrap().yes, 2);
    service(&mut c, p.deadline_ms);
    let end = tx(&c, &u[0], &t, execute(&p), &[]);
    at(&mut c, p.deadline_ms + DAY_MS, vec![end]).unwrap();
    assert_eq!(pending(&cold(&c), &t, 1).status, GOV_REJECTED);
    assert!(c
        .records_economics()
        .unwrap()
        .protocol
        .unwrap()
        .pending
        .is_none());
}

#[test]
fn records_g3_delayed_first_close_preserves_service_evidence() {
    let (mut c, u) = g2::boot_profile(false, true);
    let t = team_with_delay(&mut c, &u, false, 40 * DAY_MS);
    let p = start(&mut c, &u, &t, 1);
    let o = opening(&u[0], Role::Member, Choice::Yes);
    let signed = cast(&c, &u, &t, &p, &o, 2);
    step(&mut c, vec![signed]).unwrap();
    let open = p.deadline_ms + 1000;
    archive(&mut c, p.seal().unwrap().request, open);
    let publish = tx(&c, &u[2], &t, reveal(&p, o), &[]);
    step(&mut c, vec![publish]).unwrap();
    let mut missed = cold(&c);
    service(&mut c, open);
    let mut early = cold(&c);
    let close = tx(&early, &u[3], &t, execute(&p), &[]);
    at(&mut early, open + DAY_MS, vec![close]).unwrap();
    for (chain, status) in [
        (&mut c, GOV_EXECUTED),
        (&mut early, GOV_EXECUTED),
        (&mut missed, GOV_CANCELLED),
    ] {
        at(chain, open + 32 * DAY_MS, vec![]).unwrap();
        let mut restored = cold(chain);
        let finish = tx(&restored, &u[3], &t, execute(&p), &[]);
        at(&mut restored, open + 41 * DAY_MS, vec![finish]).unwrap();
        assert_eq!(pending(&cold(&restored), &t, 1).status, status);
        assert_eq!(restored.accounts[&u[0].0].locked_governance_gas, 0);
        assert_eq!(
            restored
                .records_economics()
                .unwrap()
                .reveal_capacity
                .unwrap()
                .slots,
            0
        );
    }
}

#[test]
fn records_g3_sealed_record_ttl_includes_pulse_reveal_and_candidate_delay() {
    for stage in [false, true] {
        let (mut c, u) = g2::boot_profile(false, true);
        let a = &u[0];
        let target = a
            .request(
                "business",
                c.records_economics().unwrap().next_collection_instance_id,
                create(0),
            )
            .target;
        let make = a.sign(
            &c,
            nonce(&c, a),
            a.request("business", 0, create(if stage { 50 } else { 0 })),
        );
        step(&mut c, vec![make]).unwrap();
        let mut cfg = g1::config(a);
        cfg.allow_sealed_ballots = true;
        cfg.voting_period_ms = 2 * DAY_MS;
        cfg.permissions_mask = GOV_RECORDS;
        cfg.allowed_target_collections.push(target.clone());
        let mut t = a.request("dao-config", 0, create(0)).target;
        let install = tx(
            &c,
            a,
            &t,
            Cmd::InstallAppModule {
                config: Box::new(cfg),
                vault_bond_gas: 500,
            },
            &[],
        );
        t.expected_instance_id = c.records_economics().unwrap().next_collection_instance_id;
        t.expected_policy_seq = 1;
        step(&mut c, vec![install]).unwrap();
        let r = reserve(&c, 2 * DAY_MS, 1);
        let earliest = r.end_ms().unwrap() + DAY_MS + if stage { 500 } else { 0 };
        for expiry in [
            c.last_block_timestamp_ms + 54 * 3_600_000,
            earliest,
            earliest + 1,
        ] {
            let mut value = input(0, 8);
            value.expires_at_unix_ms = expiry;
            let target_collection = target.clone();
            let action = if stage {
                GovernanceAction::AppStageRecord {
                    target_collection,
                    value,
                }
            } else {
                GovernanceAction::AppPutRecord {
                    target_collection,
                    value,
                }
            };
            let t = tx(
                &c,
                a,
                &t,
                Cmd::SubmitSealedGovernanceProposal {
                    proposal_id: 1,
                    action: Box::new(action),
                    deposit_gas: 17,
                    reservation: r,
                },
                &[],
            );
            if expiry <= earliest {
                rejected(&mut c, t);
                assert_eq!(
                    c.records_economics().unwrap().reveal_capacity.unwrap().slots,
                    0
                );
            } else {
                step(&mut c, vec![t]).unwrap();
            }
        }
    }
}

#[test]
fn records_phase1_security_and_governance_invariants() {
    use crate::stake::{MAX_STAKE_WINDOWS, MAX_TEAM_INSTANCE_STAKE_WINDOWS, PROTOCOL_RESERVED_STAKE_WINDOWS};
    use SystemGovAction as Sys;

    // 1. R-02: Unsealed genesis `set_target_gas_per_window` & G2 `[50%, 200%]` adjustment envelope.
    let (mut c, u) = g2::boot_profile(false, true);
    {
        let (mut fresh, _) = boot_headless_test_chain();
        let mut snap = fresh.export_ledger_snapshot();
        assert!(snap.set_target_gas_per_window(0).is_err());
        assert!(snap.set_target_gas_per_window(u64::MAX / 10).is_err());
        snap.set_target_gas_per_window(250_000).unwrap();
        fresh.restore_ledger_snapshot(snap).unwrap();
        assert_eq!(fresh.gas_rate.x509_target_gas_per_window, 250_000);
    }
    let sys_target = c.records_economics().unwrap().g2.unwrap().config();
    let base_target = c.gas_rate.x509_target_gas_per_window;
    // > 200% rejected, == 200% accepted!
    let too_high = g2::tx(
        &c,
        &u[0],
        Cmd::SubmitGovernanceProposal {
            proposal_id: 1,
            action: Box::new(GovernanceAction::System {
                system_action: Box::new(Sys::UpdateProtocolParams {
                    target_gas_per_window: Some(base_target * 2 + 1),
                    storage_bond_bytes_per_gas: None,
                    beacon_window_slots: None,
                    treasury_pool_bps: None,
                    min_l2_signer_bond_urta: None,
                    max_l2_unit_reward_per_slot_urta: None,
                    min_l1_validator_bond_urta: None,
                }),
            }),
            deposit_gas: 200,
        },
    );
    rejected(&mut c, too_high);
    let double_ok = g2::tx(
        &c,
        &u[0],
        Cmd::SubmitGovernanceProposal {
            proposal_id: 1,
            action: Box::new(GovernanceAction::System {
                system_action: Box::new(Sys::UpdateProtocolParams {
                    target_gas_per_window: Some(base_target * 2),
                    storage_bond_bytes_per_gas: None,
                    beacon_window_slots: None,
                    treasury_pool_bps: None,
                    min_l2_signer_bond_urta: None,
                    max_l2_unit_reward_per_slot_urta: None,
                    min_l1_validator_bond_urta: None,
                }),
            }),
            deposit_gas: 200,
        },
    );
    step(&mut c, vec![double_ok]).unwrap();
    let p1 = g2::proposal(&c, 1).reference().unwrap();
    let votes: Vec<_> = u[..5]
        .iter()
        .map(|v| {
            g2::tx(
                &c,
                v,
                Cmd::CastGovernanceVote {
                    proposal: p1,
                    role: Role::Validator,
                    choice: Choice::Yes,
                },
            )
        })
        .collect();
    step(&mut c, votes).unwrap();
    let unlock = g2::proposal(&c, 1).executable_after_unix_ms;
    let exec_double = g2::tx(&c, &u[6], Cmd::ExecuteGovernanceProposal { proposal: p1 });
    at(&mut c, unlock, vec![exec_double]).unwrap();
    assert_eq!(c.gas_rate.x509_target_gas_per_window, base_target * 2);

    // 2. C-03: Permissionless third-party (`u[6] != g.sponsor u[0]`) executes `ManageSystemCollection`
    //    to create and later delete `sys:gov/bulletins` via `sys:gov/config` vault transfer.
    let mut bul_ref = CollectionRef {
        ns_owner: NamespaceOwner::gov(),
        collection_slug: BULLETINS.into(),
        expected_instance_id: 0,
        expected_policy_seq: 0,
    };
    let create_bul = g2::tx(
        &c,
        &u[0],
        Cmd::SubmitGovernanceProposal {
            proposal_id: 2,
            action: Box::new(GovernanceAction::System {
                system_action: Box::new(Sys::ManageSystemCollection {
                    target: bul_ref.clone(),
                    policy: Some(CollectionPolicy {
                        write: VerifyGuard::owner(u[6].0),
                        revoke_or_delete: Some(VerifyGuard::owner(u[6].0)),
                        veto: None,
                        tkd_read_guard: None,
                    }),
                }),
            }),
            deposit_gas: 1000,
        },
    );
    step(&mut c, vec![create_bul]).unwrap();
    let p2 = g2::proposal(&c, 2).reference().unwrap();
    let votes: Vec<_> = u[..5]
        .iter()
        .map(|v| {
            g2::tx(
                &c,
                v,
                Cmd::CastGovernanceVote {
                    proposal: p2,
                    role: Role::Validator,
                    choice: Choice::Yes,
                },
            )
        })
        .collect();
    step(&mut c, votes).unwrap();
    bul_ref.expected_instance_id = c.records_economics().unwrap().next_collection_instance_id;
    bul_ref.expected_policy_seq = 1;
    let unlock = g2::proposal(&c, 2).executable_after_unix_ms;
    let sponsor_locked_before = c.accounts[&u[0].0].locked_storage_gas;
    // Third-party `u[6]` (NOT `g.sponsor` `u[0]`) settles `ManageSystemCollection`!
    let exec_bul = g2::tx(&c, &u[6], Cmd::ExecuteGovernanceProposal { proposal: p2 });
    at(&mut c, unlock, vec![exec_bul]).unwrap();
    assert!(c.app_row(&bul_ref.key().unwrap()).is_some());
    assert_eq!(c.accounts[&u[0].0].locked_storage_gas, sponsor_locked_before);
    assert_eq!(cold(&c).v8_state_root(), c.v8_state_root());

    // 3. C-04 & R-04: Low-turnout `NoWithVeto` (< quorum) and early `VetoOrCancel` do NOT burn deposit;
    //    stale `key_epoch` credential handover cancels immediately before `handover_until`.
    {
        let (mut tc, tu) = g2::boot_profile(false, false);
        let owner = &tu[6];
        let voter_small = &tu[7];
        let mut cfg = g1::config(owner);
        cfg.weight_source = VoteWeightSource::FixedAccountWeights {
            weights: BTreeMap::from([(owner.0, 90), (voter_small.0, 10)]),
        };
        cfg.quorum_bps = 5000;
        cfg.permissions_mask |= GOV_ROTATE;
        cfg.timelock_delay_ms = 3 * DAY_MS;
        let inst = tc.records_economics().unwrap().next_collection_instance_id;
        let t_ref = CollectionRef {
            ns_owner: NamespaceOwner::Account {
                owner_account: owner.0,
            },
            collection_slug: "dao-config".into(),
            expected_instance_id: inst,
            expected_policy_seq: 1,
        };
        let install_tx = tx(
            &tc,
            owner,
            &owner.request("dao-config", 0, create(0)).target,
            Cmd::InstallAppModule {
                config: Box::new(cfg),
                vault_bond_gas: 300,
            },
            &[],
        );
        step(&mut tc, vec![install_tx]).unwrap();
        let sig_act = GovernanceAction::Signaling {
            memo_digest: [0xAB; 32].into(),
        };
        let pref1 = ProposalRef {
            proposal_id: 1,
            action_digest: sig_act.digest().unwrap().into(),
        };
        // Proposal 1: 10% turnout votes NoWithVeto (< 50% quorum) -> rejected WITHOUT burning deposit!
        let sub1 = tx(
            &tc,
            owner,
            &t_ref,
            Cmd::SubmitGovernanceProposal {
                proposal_id: 1,
                action: Box::new(sig_act.clone()),
                deposit_gas: 17,
            },
            &[],
        );
        step(&mut tc, vec![sub1]).unwrap();
        let v1 = tx(
            &tc,
            voter_small,
            &t_ref,
            Cmd::CastGovernanceVote {
                proposal: pref1,
                role: Role::Member,
                choice: Choice::NoWithVeto,
            },
            &[],
        );
        step(&mut tc, vec![v1]).unwrap();
        let dl1 = pending(&tc, &t_ref, 1).deadline_ms;
        let close1 = tx(&tc, voter_small, &t_ref, Cmd::ExecuteGovernanceProposal { proposal: pref1 }, &[]);
        at(&mut tc, dl1, vec![close1]).unwrap();
        let closed1 = pending(&tc, &t_ref, 1);
        assert_eq!(closed1.status, GOV_REJECTED);
        assert!(!closed1.burned);

        // Proposal 2: 100% turnout votes NoWithVeto, then security guard vetoes BEFORE `deadline_ms` -> NO burn!
        let pref2 = ProposalRef {
            proposal_id: 2,
            action_digest: sig_act.digest().unwrap().into(),
        };
        let sub2 = tx(
            &tc,
            owner,
            &t_ref,
            Cmd::SubmitGovernanceProposal {
                proposal_id: 2,
                action: Box::new(sig_act),
                deposit_gas: 17,
            },
            &[],
        );
        step(&mut tc, vec![sub2]).unwrap();
        let v2a = tx(
            &tc,
            owner,
            &t_ref,
            Cmd::CastGovernanceVote {
                proposal: pref2,
                role: Role::Member,
                choice: Choice::NoWithVeto,
            },
            &[],
        );
        step(&mut tc, vec![v2a]).unwrap();
        let early_veto = tx(
            &tc,
            owner,
            &t_ref,
            Cmd::VetoOrCancelGovernanceProposal { proposal: pref2 },
            &[],
        );
        step(&mut tc, vec![early_veto]).unwrap();
        let closed2 = pending(&tc, &t_ref, 2);
        assert_eq!(closed2.status, GOV_CANCELLED);
        assert!(!closed2.burned);

        // Proposal 3 (R-04): Pending `AccountRotateCredentials` handover immediately cancelled when `key_epoch` changes!
        let (new_pk, _) = <ml_dsa_65::KG as fips204::traits::KeyGen>::keygen_from_seed(&[0xEE; 32]);
        let new_pk_bytes: serde_bytes::ByteBuf = fips204::traits::SerDes::into_bytes(new_pk).to_vec().into();
        let next_creds = vec![crate::chain_kernel::PasskeyCredential {
            cred_id: "k".into(),
            alg: CosePasskeyAlg::MlDsa65PostQuantum,
            public_key_bytes: new_pk_bytes.clone(),
            webauthn_rp_id_sha256: None,
        }];
        let rot_act = GovernanceAction::AccountRotateCredentials {
            next_credentials_digest: credential_commitment(&next_creds).unwrap(),
            enable_pq_lock: true,
            grant_ttl_ms: 5 * DAY_MS,
        };
        let pref3 = ProposalRef {
            proposal_id: 3,
            action_digest: rot_act.digest().unwrap().into(),
        };
        let sub3 = tx(
            &tc,
            owner,
            &t_ref,
            Cmd::SubmitGovernanceProposal {
                proposal_id: 3,
                action: Box::new(rot_act),
                deposit_gas: 17,
            },
            &[],
        );
        step(&mut tc, vec![sub3]).unwrap();
        let v3 = tx(
            &tc,
            owner,
            &t_ref,
            Cmd::CastGovernanceVote {
                proposal: pref3,
                role: Role::Member,
                choice: Choice::Yes,
            },
            &[],
        );
        step(&mut tc, vec![v3]).unwrap();
        let unlock3 = pending(&tc, &t_ref, 3).executable_after_unix_ms;
        let exec3 = tx(&tc, owner, &t_ref, Cmd::ExecuteGovernanceProposal { proposal: pref3 }, &[]);
        at(&mut tc, unlock3, vec![exec3]).unwrap();
        assert!(pending(&tc, &t_ref, 3).pending_handover());
        // Advance `owner`'s `key_epoch` via `RotateOrAddPasskey` while `now < handover_until`.
        let bump_epoch = g0::tx(
            &tc,
            owner,
            nonce(&tc, owner),
            SystemPrimitivePayload::RotateOrAddPasskey {
                new_cred: crate::chain_kernel::PasskeyCredential {
                    cred_id: "k2".into(),
                    alg: CosePasskeyAlg::MlDsa65PostQuantum,
                    public_key_bytes: new_pk_bytes,
                    webauthn_rp_id_sha256: None,
                },
                enable_pq_lock: true,
            },
        );
        step(&mut tc, vec![bump_epoch]).unwrap();
        assert!(tc.last_block_timestamp_ms < pending(&tc, &t_ref, 3).control.unwrap().handover_until);
        // Any account (`voter_small`) can immediately close the stale handover without waiting 5 days!
        let release_stale = tx(
            &tc,
            voter_small,
            &t_ref,
            Cmd::ExecuteGovernanceProposal { proposal: pref3 },
            &[],
        );
        step(&mut tc, vec![release_stale]).unwrap();
        assert_eq!(pending(&tc, &t_ref, 3).status, GOV_CANCELLED);
        assert_eq!(cold(&tc).v8_state_root(), tc.v8_state_root());
    }

    // 4. S-01 & S-02: Cross-tenant quota isolation for G0 native stake windows and G3 sealed reveal slots.
    {
        let (mut ic, iu) = g2::boot_profile(false, true);
        // Low-deposit team native stake module (< 16 Gas) must be rejected (`S-01`).
        let mut cheap = g1::config(&iu[0]);
        cheap.weight_source = VoteWeightSource::NativeL1MatureStake;
        cheap.min_proposal_deposit_gas = 15;
        let bad_install = tx(
            &ic,
            &iu[0],
            &iu[0].request("cheap-config", 0, create(0)).target,
            Cmd::InstallAppModule {
                config: Box::new(cheap),
                vault_bond_gas: 100,
            },
            &[],
        );
        rejected(&mut ic, bad_install);

        // Fill all 6 * 512 = 3,072 non-protocol G3 reveal slots AND 6 * 2 = 12 non-protocol G0 windows!
        let team_cap = (MAX_STAKE_WINDOWS - PROTOCOL_RESERVED_STAKE_WINDOWS) / MAX_TEAM_INSTANCE_STAKE_WINDOWS;
        assert_eq!(team_cap, 6);
        for (idx, owner) in iu.iter().take(team_cap).enumerate() {
            let slug = format!("t{idx}-config");
            let mut cfg = g1::config(owner);
            cfg.weight_source = VoteWeightSource::NativeL1MatureStake;
            cfg.allow_sealed_ballots = true;
            cfg.voting_period_ms = 2 * DAY_MS;
            let inst = ic.records_economics().unwrap().next_collection_instance_id;
            let install_tx = tx(
                &ic,
                owner,
                &owner.request(&slug, 0, create(0)).target,
                Cmd::InstallAppModule {
                    config: Box::new(cfg),
                    vault_bond_gas: 200,
                },
                &[],
            );
            step(&mut ic, vec![install_tx]).unwrap();
            let tref = CollectionRef {
                ns_owner: NamespaceOwner::Account {
                    owner_account: owner.0,
                },
                collection_slug: slug,
                expected_instance_id: inst,
                expected_policy_seq: 1,
            };
            // First proposal: sealed with 512 votes (takes 1 G0 window + 512 G3 team reveal slots).
            let r_seal = reserve(&ic, 2 * DAY_MS, MAX_TEAM_SEALED_PROPOSAL_VOTES);
            let p_seal = tx(&ic, owner, &tref, submit(1, r_seal), &[]);
            step(&mut ic, vec![p_seal]).unwrap();
            // Second concurrent sealed proposal on same team must be rejected (`sealed_pending == true`).
            let p_seal_dup = tx(&ic, owner, &tref, submit(2, reserve(&ic, 2 * DAY_MS, 1)), &[]);
            rejected(&mut ic, p_seal_dup);
            // Second transparent proposal on same team succeeds (2nd G0 window for this team).
            let p_trans = tx(
                &ic,
                owner,
                &tref,
                Cmd::SubmitGovernanceProposal {
                    proposal_id: 2,
                    action: Box::new(GovernanceAction::Signaling {
                        memo_digest: [idx as u8 + 1; 32].into(),
                    }),
                    deposit_gas: 17,
                },
                &[],
            );
            step(&mut ic, vec![p_trans]).unwrap();
            // Third G0 window on same team is rejected (`MAX_TEAM_INSTANCE_STAKE_WINDOWS = 2`).
            let p_third = tx(
                &ic,
                owner,
                &tref,
                Cmd::SubmitGovernanceProposal {
                    proposal_id: 3,
                    action: Box::new(GovernanceAction::Signaling {
                        memo_digest: [99; 32].into(),
                    }),
                    deposit_gas: 17,
                },
                &[],
            );
            rejected(&mut ic, p_third);
        }

        // Now 12 G0 windows and 3,072 G3 reveal slots are held by teams.
        // A 7th team cannot open EITHER a G0 native proposal OR a FixedAccountWeights G3 sealed proposal!
        let seventh = &iu[6];
        let mut cfg_native = g1::config(seventh);
        cfg_native.weight_source = VoteWeightSource::NativeL1MatureStake;
        let inst7 = ic.records_economics().unwrap().next_collection_instance_id;
        let install7 = tx(
            &ic,
            seventh,
            &seventh.request("t7-config", 0, create(0)).target,
            Cmd::InstallAppModule {
                config: Box::new(cfg_native),
                vault_bond_gas: 200,
            },
            &[],
        );
        step(&mut ic, vec![install7]).unwrap();
        let tref7 = CollectionRef {
            ns_owner: NamespaceOwner::Account {
                owner_account: seventh.0,
            },
            collection_slug: "t7-config".into(),
            expected_instance_id: inst7,
            expected_policy_seq: 1,
        };
        let blocked_g0 = tx(
            &ic,
            seventh,
            &tref7,
            Cmd::SubmitGovernanceProposal {
                proposal_id: 1,
                action: Box::new(GovernanceAction::Signaling {
                    memo_digest: [7; 32].into(),
                }),
                deposit_gas: 17,
            },
            &[],
        );
        rejected(&mut ic, blocked_g0);

        let mut cfg_fixed_seal = g1::config(seventh);
        cfg_fixed_seal.allow_sealed_ballots = true;
        cfg_fixed_seal.voting_period_ms = 2 * DAY_MS;
        let inst8 = ic.records_economics().unwrap().next_collection_instance_id;
        let install8 = tx(
            &ic,
            seventh,
            &seventh.request("t8-config", 0, create(0)).target,
            Cmd::InstallAppModule {
                config: Box::new(cfg_fixed_seal),
                vault_bond_gas: 200,
            },
            &[],
        );
        step(&mut ic, vec![install8]).unwrap();
        let tref8 = CollectionRef {
            ns_owner: NamespaceOwner::Account {
                owner_account: seventh.0,
            },
            collection_slug: "t8-config".into(),
            expected_instance_id: inst8,
            expected_policy_seq: 1,
        };
        let blocked_g3 = tx(&ic, seventh, &tref8, submit(1, reserve(&ic, 2 * DAY_MS, 1)), &[]);
        rejected(&mut ic, blocked_g3);

        // Yet `sys:gov` protocol governance STILL succeeds for BOTH a sealed Class 2 proposal
        // (using the reserved 1,024 protocol reveal slots + reserved G0 window) AND an emergency hotfix!
        let sys_cfg = ic.records_economics().unwrap().g2.unwrap().config();
        let r_gov = reserve(&ic, 7 * DAY_MS, PROTOCOL_RESERVED_REVEALS);
        let gov_sealed = tx(
            &ic,
            &iu[0],
            &sys_cfg,
            Cmd::SubmitSealedGovernanceProposal {
                proposal_id: 1,
                action: Box::new(GovernanceAction::System {
                    system_action: Box::new(Sys::RotateSecurityCouncil {
                        members: ic.records_economics().unwrap().g2.unwrap().council,
                    }),
                }),
                deposit_gas: 1000,
                reservation: r_gov,
            },
            &[],
        );
        step(&mut ic, vec![gov_sealed]).unwrap();
        let cap = ic.records_economics().unwrap().reveal_capacity.unwrap();
        assert_eq!((cap.slots, cap.team_slots), (MAX_RESERVED_REVEALS, 3072));

        let hotfix = org::approve(
            &iu[0],
            &ic,
            nonce(&ic, &iu[0]),
            RecordRequest {
                target: sys_cfg,
                action: RecordAction::GovernanceV1 {
                    command: Box::new(Cmd::SubmitGovernanceProposal {
                        proposal_id: 2,
                        action: Box::new(GovernanceAction::System {
                            system_action: Box::new(g2::upgrade(&ic, 1, true, 0)),
                        }),
                        deposit_gas: 0,
                    }),
                },
                read_collections: vec![],
                projection: Default::default(),
                max_debit_gas: 100,
            },
            &[&iu[1], &iu[2]],
        );
        step(&mut ic, vec![hotfix]).unwrap();
        // Verify order-independent cold restore reconciliation (`reconcile_governance`)!
        assert_eq!(cold(&ic).v8_state_root(), ic.v8_state_root());
    }

    // 5. S-03: `ChainAuthSnapshot` rejects zero-balance 0-Gas pipelining and missing 0-Gas targets.
    {
        let mut zc = cold(&c);
        let broke = &u[7];
        let drained = {
            let acct = zc.accounts.get_mut(&broke.0).unwrap();
            let d = acct.minted_gas + acct.received_gas;
            acct.minted_gas = 0;
            acct.received_gas = 0;
            d
        };
        zc.total_gas_supply -= drained;
        let snap = ChainAuthSnapshot::from_chain(&zc);
        let n1 = zc.accounts[&broke.0].tx_nonce + 1;
        // Missing cert serial at nonce == min_nonce -> rejected immediately at mempool admission!
        let fake_cert = g0::tx(
            &zc,
            broke,
            n1,
            SystemPrimitivePayload::RevokeCert {
                serial_be: vec![0x99; 16].into(),
                reason_code: 0,
                revocation_utc: String::new(),
            },
        );
        assert!(snap
            .verify_mempool_tx_admission(&fake_cert)
            .unwrap_err()
            .contains("ZERO_GAS_TARGET_MISSING"));
        // Pipelined nonce `n1 + 1` from zero-balance account -> rejected immediately!
        let pipelined = g0::tx(
            &zc,
            broke,
            n1 + 1,
            SystemPrimitivePayload::VetoAccountRecovery {
                recovery_id: [1u8; 32].into(),
            },
        );
        assert!(snap
            .verify_mempool_tx_admission(&pipelined)
            .unwrap_err()
            .contains("ZERO_GAS_PIPELINE_DENIED"));
        // Missing record revocation -> rejected immediately!
        let fake_app = broke.sign(
            &zc,
            n1,
            broke.request(
                "nonexistent",
                99,
                RecordAction::RevokeAppRecord {
                    record_key: b"missing".to_vec().into(),
                    expected_seq_no: 1,
                    reason_code: 1,
                },
            ),
        );
        assert!(snap
            .verify_mempool_tx_admission(&fake_app)
            .unwrap_err()
            .contains("ZERO_GAS_TARGET_MISSING"));
        let _ = sys_target;
    }
}

#[test]
fn records_phase5_strict_prefetch_covers_all_tx_families_with_zero_misses() {
    let (mut c, u) = g2::boot_profile(false, true);

    // Helper: execute a block through `build_in_memory_strict_prefetch_view(..., panic_on_miss = true)`
    // AND assert zero missed keys + identical `StateDelta` to unprefetched execution!
    let step_strict_prefetch = |chain: &mut Chain, now_ms: u64, txs: Vec<SignedPasskeyTx>| {
        let h = chain.height + 1;
        let randao = chain
            .accounts
            .get(&PROPOSER)
            .map(|_| headless_gateway_randao(chain));
        let pf =
            chain.build_in_memory_strict_prefetch_view(PROPOSER, now_ms, &txs, &[], true);
        let out_pf = chain
            .prepare_simplex_block_filtered_with_randao_hints_and_prefetch(
                PROPOSER,
                h,
                now_ms,
                h,
                [0x61; 32],
                randao,
                vec![],
                vec![],
                vec![],
                txs.clone(),
                None,
                Some(&pf),
                false,
            )
            .unwrap();
        assert!(
            pf.missed_app_keys().is_empty(),
            "unexpected missed app keys: {:?}",
            pf.missed_app_keys()
        );
        assert!(
            pf.missed_stake_keys().is_empty(),
            "unexpected missed stake keys: {:?}",
            pf.missed_stake_keys()
        );
        let out_ref = chain
            .prepare_simplex_block_filtered_with_randao(
                PROPOSER,
                h,
                now_ms,
                h,
                [0x61; 32],
                randao,
                vec![],
                vec![],
                vec![],
                txs.clone(),
                false,
            )
            .unwrap();
        assert_eq!(out_pf.accepted_txs.len(), out_ref.accepted_txs.len());
        assert_eq!(
            out_pf.prepared.state_delta().to_kv_writes().unwrap(),
            out_ref.prepared.state_delta().to_kv_writes().unwrap()
        );
        chain
            .execute_simplex_block_with_randao(
                PROPOSER,
                h,
                now_ms,
                h,
                [0x61; 32],
                randao,
                vec![],
                out_pf.accepted_txs,
            )
            .unwrap();
    };

    // 1. Q0/Q1 collections, member collection & G1 governance installation.
    let owner = &u[4];
    let first_inst = c.records_economics().unwrap().next_collection_instance_id;
    let t1 = c.last_block_timestamp_ms + 2_000;
    let create_biz = owner.sign(
        &c,
        c.accounts[&owner.0].tx_nonce + 1,
        owner.request("biz", 0, create(0)),
    );
    let create_mem = owner.sign(
        &c,
        c.accounts[&owner.0].tx_nonce + 2,
        owner.request(
            "members",
            0,
            RecordAction::GovernanceV1 {
                command: Box::new(GovernanceCommand::CreateMemberCollection {
                    weight_attr_slot: 0,
                    vault_bond_gas: 40,
                }),
            },
        ),
    );
    step_strict_prefetch(&mut c, t1, vec![create_biz, create_mem]);

    let biz_ref = owner.request("biz", first_inst, create(0)).target;
    let mem_ref = owner.request("members", first_inst + 1, create(0)).target;
    let mut cfg_mod = g1::config(owner);
    cfg_mod.weight_source = VoteWeightSource::AppMemberCollection {
        collection: mem_ref.clone(),
        weight_attr_slot: 0,
    };
    cfg_mod.voting_period_ms = DAY_MS;
    cfg_mod.timelock_delay_ms = DAY_MS;
    cfg_mod.allowed_target_collections = vec![biz_ref.clone()];
    cfg_mod.allow_sealed_ballots = false;
    let team_inst = c.records_economics().unwrap().next_collection_instance_id;
    let t2 = c.last_block_timestamp_ms + 2_000;
    let install_gov = owner.sign(
        &c,
        c.accounts[&owner.0].tx_nonce + 1,
        RecordRequest {
            target: owner.request("team-config", 0, create(0)).target,
            action: RecordAction::GovernanceV1 {
                command: Box::new(GovernanceCommand::InstallAppModule {
                    config: Box::new(cfg_mod.clone()),
                    vault_bond_gas: 500,
                }),
            },
            projection: Default::default(),
            read_collections: vec![],
            max_debit_gas: 1_000,
        },
    );
    step_strict_prefetch(&mut c, t2, vec![install_gov]);

    // 2. Indirect Round-2 lookups: `SetGovernanceMember`, `SubmitGovernanceProposal`,
    //    `CastGovernanceVote` (reads member table via GovernanceState), `ExecuteGovernanceProposal`
    //    (reads target record via GovernanceProposal), and G0 `DelegateStake`!
    let team_cfg = owner.request("team-config", team_inst, create(0)).target;
    let set_m1 = owner.sign(
        &c,
        c.accounts[&owner.0].tx_nonce + 1,
        RecordRequest {
            target: team_cfg.clone(),
            action: RecordAction::GovernanceV1 {
                command: Box::new(GovernanceCommand::SetGovernanceMember {
                    member: owner.0,
                    weight: Some(100),
                    expected_seq_no: 0,
                }),
            },
            projection: Default::default(),
            read_collections: vec![],
            max_debit_gas: 50,
        },
    );
    let prop_action = GovernanceAction::AppPutRecord {
        target_collection: biz_ref.clone(),
        value: input(0, 1),
    };
    let prop_hash: serde_bytes::ByteArray<32> = prop_action.digest().unwrap().into();
    let submit_prop = owner.sign(
        &c,
        c.accounts[&owner.0].tx_nonce + 2,
        RecordRequest {
            target: team_cfg.clone(),
            action: RecordAction::GovernanceV1 {
                command: Box::new(GovernanceCommand::SubmitGovernanceProposal {
                    proposal_id: 1,
                    action: Box::new(prop_action),
                    deposit_gas: cfg_mod.min_proposal_deposit_gas,
                }),
            },
            projection: Default::default(),
            read_collections: vec![],
            max_debit_gas: 200,
        },
    );
    let deleg = g0::tx(
        &c,
        &u[5],
        c.accounts[&u[5].0].tx_nonce + 1,
        SystemPrimitivePayload::DelegateStake {
            validator_account: u[0].0,
            amount_urta: 5_000_000,
            max_commission_bps: 2_000,
        },
    );
    step_strict_prefetch(&mut c, t2 + 2_000, vec![set_m1, submit_prop, deleg]);

    // Vote on proposal #1 (indirectly reads `members` table + voter member row!).
    let cast_vote = owner.sign(
        &c,
        c.accounts[&owner.0].tx_nonce + 1,
        RecordRequest {
            target: team_cfg.clone(),
            action: RecordAction::GovernanceV1 {
                command: Box::new(GovernanceCommand::CastGovernanceVote {
                    proposal: ProposalRef {
                        proposal_id: 1,
                        action_digest: prop_hash,
                    },
                    role: VoteRole::Member,
                    choice: VoteChoice::Yes,
                }),
            },
            projection: Default::default(),
            read_collections: vec![],
            max_debit_gas: 50,
        },
    );
    step_strict_prefetch(&mut c, t2 + 4_000, vec![cast_vote]);

    // Execute proposal #1 after voting + timelock (indirectly reads & writes `biz` formal/staged APPR!).
    let exec_prop = owner.sign(
        &c,
        c.accounts[&owner.0].tx_nonce + 1,
        RecordRequest {
            target: team_cfg,
            action: RecordAction::GovernanceV1 {
                command: Box::new(GovernanceCommand::ExecuteGovernanceProposal {
                    proposal: ProposalRef {
                        proposal_id: 1,
                        action_digest: prop_hash,
                    },
                }),
            },
            projection: Default::default(),
            read_collections: vec![],
            max_debit_gas: 200,
        },
    );
    step_strict_prefetch(&mut c, t2 + 2 * DAY_MS + 10_000, vec![exec_prop]);
}

#[test]
fn revoke_cert_admission_validates_reason_utc_and_pipelined_nonces() {
    use crate::mtc_plants::{cert_smt_key, CertLifecycleStatus, CtCertRecord};
    use crate::system_ops::SystemOp;

    let (mut c, u) = g0::setup(2, true);
    let (owner, stranger) = (&u[0], &u[1]);
    let serial: Vec<u8> = vec![0x01, 0x23, 0x45, 0x67, 0x89];
    let smt_key = cert_smt_key(&c.ica_ski, &serial);
    let h = c.next_block_height().unwrap();
    c.apply_system_op(SystemOp::UpsertCertRecord {
        record_key: smt_key.into(),
        height: h,
        record: CtCertRecord {
            serial_bytes: serial.clone().into(),
            subject_dn: "CN=rev-test.example".into(),
            spki_sha256: [0x42; 32].into(),
            logged_at_height: h,
            updated_at_height: h,
            expires_at_height: h + 100_000,
            status: CertLifecycleStatus::Active,
            expires_at_unix_secs: 0,
        },
    })
    .unwrap();
    c.apply_system_op(SystemOp::SetCertOwner {
        serial_be: serial.clone().into(),
        owner: owner.0,
    })
    .unwrap();
    c.pending_system_ops.clear();

    let snap = ChainAuthSnapshot::from_chain(&c);
    let min_nonce = c.accounts[&owner.0].tx_nonce + 1;
    assert!(c.accounts[&owner.0].total_gas() > 0);

    for n in [min_nonce, min_nonce + 1] {
        // Invalid subscriber revocation reason (`99`) rejected at any pipelined nonce.
        let bad_reason = g0::tx(
            &c,
            owner,
            n,
            SystemPrimitivePayload::RevokeCert {
                serial_be: serial.clone().into(),
                reason_code: 99,
                revocation_utc: String::new(),
            },
        );
        assert!(snap.verify_mempool_tx_admission(&bad_reason).is_err());

        // Invalid RFC 5280 `revocation_utc` rejected at any pipelined nonce.
        let bad_utc = g0::tx(
            &c,
            owner,
            n,
            SystemPrimitivePayload::RevokeCert {
                serial_be: serial.clone().into(),
                reason_code: 1,
                revocation_utc: "not-a-timestamp".into(),
            },
        );
        assert!(snap.verify_mempool_tx_admission(&bad_utc).is_err());

        // Unknown serial rejected even at future pipelined nonce on a funded account.
        let missing_serial = g0::tx(
            &c,
            owner,
            n,
            SystemPrimitivePayload::RevokeCert {
                serial_be: vec![0xFF; 8].into(),
                reason_code: 1,
                revocation_utc: String::new(),
            },
        );
        assert!(snap.verify_mempool_tx_admission(&missing_serial).is_err());

        // Valid owner revocation passes at both `min_nonce` and `min_nonce + 1`.
        let valid = g0::tx(
            &c,
            owner,
            n,
            SystemPrimitivePayload::RevokeCert {
                serial_be: serial.clone().into(),
                reason_code: 1,
                revocation_utc: String::new(),
            },
        );
        assert!(snap.verify_mempool_tx_admission(&valid).is_ok());
    }

    // Non-owner revocation is rejected at admission.
    let unowned = g0::tx(
        &c,
        stranger,
        c.accounts[&stranger.0].tx_nonce + 1,
        SystemPrimitivePayload::RevokeCert {
            serial_be: serial.into(),
            reason_code: 1,
            revocation_utc: String::new(),
        },
    );
    assert!(snap.verify_mempool_tx_admission(&unowned).is_err());
}

/// Runs one block on the full chain and on a paged copy whose row cache retains nothing, and
/// returns the paged copy after both committed the same delta.
fn paged_twin(c: &mut Chain, ms: u64, txs: Vec<SignedPasskeyTx>) -> Box<Chain> {
    let mut paged = cold(c);
    paged.enable_paged_row_cache(0, true, false);
    let h = c.height + 1;
    let randao = c
        .accounts
        .get(&PROPOSER)
        .map(|_| headless_gateway_randao(c));
    let pf = c.build_in_memory_strict_prefetch_view(PROPOSER, ms, &txs, &[], false);
    let out = paged
        .prepare_simplex_block_filtered_with_randao_hints_and_prefetch(
            PROPOSER,
            h,
            ms,
            h,
            [0x55; 32],
            randao,
            vec![],
            vec![],
            vec![],
            txs.clone(),
            None,
            Some(&pf),
            false,
        )
        .unwrap();
    assert_eq!(
        out.accepted_txs.len(),
        txs.len(),
        "paged replica rejected a transaction that the full chain accepts"
    );
    let full = c
        .prepare_simplex_block_filtered_with_randao(
            PROPOSER,
            h,
            ms,
            h,
            [0x55; 32],
            randao,
            vec![],
            vec![],
            vec![],
            txs.clone(),
            false,
        )
        .unwrap();
    let delta = out.prepared.state_delta();
    assert_eq!(
        delta.to_kv_writes().unwrap(),
        full.prepared.state_delta().to_kv_writes().unwrap()
    );
    let block = at(c, ms, txs).unwrap();
    paged
        .commit_finalized_state_delta(delta, block.header_hash(), block.to_summary("paged"))
        .unwrap();
    paged
}

/// Validators page archived pulse keys out of RAM by default, so every G3 command must plan the
/// key it reads: a silent miss rejects a reveal that a full-state node accepts.
#[test]
fn records_g3_paged_replica_matches_full_state_through_reveal_and_close() {
    let (mut c, u) = g2::boot_profile(false, true);
    let mut t = u[0].request("dao-config", 0, create(0)).target;
    let mut cfg = g1::config(&u[0]);
    cfg.weight_source = VoteWeightSource::FixedAccountWeights {
        weights: BTreeMap::from([(u[0].0, 100), (u[1].0, 10)]),
    };
    cfg.allow_sealed_ballots = true;
    cfg.voting_period_ms = 2 * DAY_MS;
    cfg.timelock_delay_ms = DAY_MS;
    let install = tx(
        &c,
        &u[0],
        &t,
        Cmd::InstallAppModule {
            config: Box::new(cfg),
            vault_bond_gas: 500,
        },
        &[],
    );
    t.expected_instance_id = c.records_economics().unwrap().next_collection_instance_id;
    t.expected_policy_seq = 1;
    step(&mut c, vec![install]).unwrap();
    let p = start(&mut c, &u, &t, 8);
    let r = p.seal().unwrap().request;
    let o = opening(&u[0], Role::Member, Choice::Yes);
    let vote = cast(&c, &u, &t, &p, &o, 2);
    let ms = c.last_block_timestamp_ms + 2_000;
    paged_twin(&mut c, ms, vec![vote]);
    // Cast a second sealed ballot that will intentionally remain unrevealed when the proposal
    // closes, verifying that closing the proposal evicts abandoned unrevealed ballots too.
    let o_unrevealed = opening(&u[1], Role::Member, Choice::No);
    let vote_unrevealed = cast(&c, &u, &t, &p, &o_unrevealed, 2);
    paged_twin(&mut c, ms + 2_000, vec![vote_unrevealed]);

    let open = p.deadline_ms + 3_600_000;
    archive(&mut c, r, open);
    let publish = tx(&c, &u[2], &t, reveal(&p, o), &[]);
    // Full and paged nodes must plan the same key: a stateless verifier rejects any difference.
    let mut paged = cold(&c);
    paged.enable_paged_row_cache(0, true, false);
    assert_eq!(
        paged.paged_cache_ref().unwrap().active_sealed_ballots.size(),
        2
    );
    // Mempool admission on a freshly restarted paged node MUST admit `RevealGovernanceVote`
    // for ballots cast before the restart!
    {
        let auth_snap = crate::chain_kernel::ChainAuthSnapshot::from_chain(&paged);
        let missing_ids = auth_snap.missing_cold_accounts_for_txs(std::slice::from_ref(&publish));
        let seeded: Vec<_> = missing_ids
            .into_iter()
            .map(|id| (id, c.accounts.get(&id).cloned()))
            .collect();
        auth_snap.seed_cold_accounts(&seeded);
        auth_snap
            .verify_mempool_tx_admission(&publish)
            .expect("paged cold restart ChainAuthSnapshot must admit RevealGovernanceVote");
    }
    for chain in [&*c, &*paged] {
        let mut planned = std::collections::BTreeSet::new();
        let txs = std::slice::from_ref(&publish);
        chain.collect_ambient_prefetch_beacon_keys(&[], txs, &[], &mut planned);
        assert!(planned.contains(&r.archive_key()));
    }
    // Omitting the pulse archive key from the prefetch view MUST fail closed with
    // `PAGED_PREFETCH_KEY_MISS` instead of silently treating the key as absent!
    {
        let mut missing_beacon_pf = c.build_in_memory_strict_prefetch_view(
            PROPOSER,
            open + 2_000,
            std::slice::from_ref(&publish),
            &[],
            false,
        );
        missing_beacon_pf
            .beacon
            .remove_entry_for_test(&r.archive_key());
        let h_next = paged.height + 1;
        let randao = paged
            .accounts
            .get(&PROPOSER)
            .map(|_| headless_gateway_randao(&paged));
        let err = paged
            .prepare_simplex_block_filtered_with_randao_hints_and_prefetch(
                PROPOSER,
                h_next,
                open + 2_000,
                h_next,
                [0x55; 32],
                randao,
                vec![],
                vec![],
                vec![],
                vec![publish.clone()],
                None,
                Some(&missing_beacon_pf),
                false,
            )
            .err()
            .expect("omitted paged beacon archive key must fail closed");
        assert!(
            err.starts_with("PAGED_PREFETCH_KEY_MISS"),
            "expected PAGED_PREFETCH_KEY_MISS, got: {err}"
        );
    }
    let revealed = paged_twin(&mut c, open + 2_000, vec![publish]);
    assert_eq!(pending(&c, &t, 1).tally.yes, 100);
    assert_eq!(
        revealed.paged_cache_ref().unwrap().active_sealed_ballots.size(),
        1,
        "revealed ballot must leave active_sealed_ballots while unrevealed ballot stays until close"
    );

    service(&mut c, open);
    let close = tx(&c, &u[3], &t, execute(&p), &[]);
    let closed = paged_twin(&mut c, open + DAY_MS, vec![close]);
    assert_eq!(pending(&c, &t, 1).status, GOV_TIMELOCK);
    let pc = closed.paged_cache_ref().unwrap();
    assert!(pc.active_sealed_proposals.is_empty());
    assert!(pc.active_sealed_ballots.is_empty());
    assert!(pc.sealed_ballots_by_proposal.is_empty());
    assert!(!pc.active_sealed_timelock_keys.contains(&r.archive_key()));
    assert!(!pc.active_sealed_timelocks.contains_key(&r.archive_key()));
}

/// Row totals feed the stateless witness, so they must not depend on what the cache holds.
#[test]
fn records_g3_paged_row_totals_stay_exact_with_a_cold_cache() {
    let (mut c, u) = g2::boot_profile(false, true);
    let t = team(&mut c, &u, false);
    let r = reserve(&c, 2 * DAY_MS, 2);
    let create = tx(&c, &u[0], &t, submit(1, r), &[]);
    let ms = c.last_block_timestamp_ms + 2_000;
    let before = c.resident_unpaged_row_counts();
    let paged = paged_twin(&mut c, ms, vec![create]);
    let pc = paged.paged_cache_ref().unwrap();
    assert!(c.resident_unpaged_row_counts() > before);
    assert_eq!(
        (pc.total_app_rows, pc.total_stake_rows),
        c.resident_unpaged_row_counts()
    );
}

/// Unfinalized ancestors are applied and rolled back around every proposal, so the sealed
/// proposal index must come back exactly as it was.
#[test]
fn records_g3_paged_rollback_restores_the_sealed_proposal_index() {
    use crate::chain_kernel::paged_cache::PagedChainCache;
    let (mut c, u) = g2::boot_profile(false, true);
    let t = team(&mut c, &u, false);
    let p = start(&mut c, &u, &t, 2);
    let archive_key = p.seal().unwrap().request.archive_key();
    let key = app_record_state_key(&t.ns_owner, "dao-proposals", 0, &1u64.to_be_bytes()).unwrap();
    let row = c.app_row(&key).unwrap().clone();
    let (none, no_beacons) = (BTreeMap::new(), BTreeMap::new());
    let mut pc = PagedChainCache::new(0, true, false);

    let created = BTreeMap::from([(key, Some(row.clone()))]);
    let undo =
        pc.apply_delta_reversible(&none, 0, &BTreeMap::new(), &created, &no_beacons, 0, None);
    assert!(pc.active_sealed_timelock_keys.contains(&archive_key));
    pc.rollback_undo(undo);
    assert!(pc.active_sealed_proposals.is_empty());
    assert!(pc.active_sealed_timelock_keys.is_empty());

    pc.seed_app_row(key, row.clone());
    let removed = BTreeMap::from([(key, None)]);
    let undo =
        pc.apply_delta_reversible(&none, 0, &BTreeMap::new(), &removed, &no_beacons, 0, None);
    assert_eq!((pc.total_app_rows, pc.active_sealed_proposals.len()), (0, 0));
    pc.rollback_undo(undo);
    assert_eq!(pc.total_app_rows, 1);
    assert_eq!(pc.active_sealed_proposals.get(&key), Some(&row));
    assert!(pc.active_sealed_timelock_keys.contains(&archive_key));
}
