//! End-to-end G3 tests on a deliberately small, explicitly scheduled network.
use super::*;
use super::{
    g0::{at, cold},
    g2::{nonce, rejected},
};
use crate::{
    pq_vetkd::{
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
    pq::PqVetKdMasterPublicKey,
    BTreeMap<u32, pq::ReplicaVetKdShare>,
) {
    let mut rng = ChaCha20Rng::seed_from_u64(768);
    pq::run_pq_vetkd_dkg_with_rho(1, 2, &[1, 2, 3, 4], 1, &BTreeMap::new(), rho, &mut rng).unwrap()
}
pub(super) fn register(s: &mut ChainLedgerSnapshot, rho: [u8; 32]) {
    let (mpk, reps) = material(rho);
    let id = mpk.master_key_id().unwrap();
    let purpose = Purpose::Utc { first_year: 2024 };
    let status = MasterLifecycleStatus::Active;
    s.vetkd_directory = Some(VetKdDirectorySummary {
        version: 1,
        rho_a: mpk.rho_a,
        active_identity_key: None,
        entries: vec![VetKdDirectoryEntry {
            master_key_id: id.into(),
            generation: 1,
            purpose,
            status,
            mpk_digest: mpk.mpk_digest,
            activated_epoch: 1,
        }],
    });
    s.vetkd_masters.push(VetKdMasterRecord {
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
fn reserve(c: &QuantumTrustChain, period: u64, slots: u32) -> SealRequest {
    SealRequest {
        master: (*c.vetkd_masters.keys().next().unwrap()).into(),
        end_secs: ((c.last_block_timestamp_ms + 2000 + period) / 600_000) * 600,
        slots,
        reveal_period_ms: DAY_MS,
    }
}
fn tx(
    c: &QuantumTrustChain,
    signer: &User,
    t: &CollectionRef,
    cmd: Cmd,
    cosign: &[&User],
) -> SignedPasskeyTx {
    let req = QvspRequest {
        target: t.clone(),
        action: QvspAction::GovernanceV1 {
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
fn team(c: &mut QuantumTrustChain, u: &[User], native: bool) -> CollectionRef {
    team_with_delay(c, u, native, DAY_MS)
}
fn team_with_delay(
    c: &mut QuantumTrustChain,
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
    t.expected_instance_id = c.qvsp_economics().unwrap().next_collection_instance_id;
    t.expected_policy_seq = 1;
    step(c, vec![install]).unwrap();
    t
}
fn pending(c: &QuantumTrustChain, t: &CollectionRef, id: u64) -> GovernanceProposal {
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
    c: &mut QuantumTrustChain,
    u: &[User],
    t: &CollectionRef,
    slots: u32,
) -> GovernanceProposal {
    let r = reserve(c, 2 * DAY_MS, slots);
    let a = tx(c, &u[0], t, submit(1, r), &[]);
    step(c, vec![a]).unwrap();
    pending(c, t, 1)
}
fn mpk(c: &QuantumTrustChain) -> pq::ValidatedVetKdMpk {
    pq::ValidatedVetKdMpk::try_new(c.vetkd_masters.values().next().unwrap().mpk.clone()).unwrap()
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
    c: &QuantumTrustChain,
    t: &CollectionRef,
    p: &GovernanceProposal,
    o: &BallotOpening,
) -> (MirrorTicket, Vec<u8>) {
    let m = p.seal().unwrap().mirrors;
    p.encrypt_vote(&t.ns_owner, o, &mpk(c), [m[0], m[1]])
        .unwrap()
}
fn cast(
    c: &QuantumTrustChain,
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
fn archive(c: &mut QuantumTrustChain, r: SealRequest, ms: u64) -> PublicTimelockKeyRecord {
    let (mpk, reps) = material(*c.vetkd_mpk.rho_a);
    let tag = r.scope().canonical_scope_for_chain(&c.chain_id);
    let (tpk, tsk) = pq::derive_public_transport_keypair(&c.chain_id, &tag, "public");
    let mut rng = ChaCha20Rng::seed_from_u64(127);
    let (shares, _) = pq::derive_quorum_encrypted_vetkd_shares(
        &reps,
        &[1, 2],
        1,
        0,
        &tag,
        "public",
        None,
        &tpk,
        &mut rng,
    )
    .unwrap();
    let agg = pq::aggregate_encrypted_vetkd_shares(&shares, 2).unwrap();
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
fn service(c: &mut QuantumTrustChain, open: u64) {
    let bucket = DAY_MS / 2;
    let start = (open / bucket + 1) * bucket;
    for i in 0..MAX_RESERVED_REVEALS.div_ceil(MAX_REVEALS_PER_BLOCK as u32) {
        at(c, start + u64::from(i) * 2000, vec![]).unwrap();
    }
}
#[test]
fn qvsp_g3_named_envelope_receipts_permissionless_reveal_replay_and_timelock() {
    let (mut c, u) = g2::boot_profile(false, true);
    let t = team(&mut c, &u, false);
    let p = start(&mut c, &u, &t, 8);
    assert_eq!(c.accounts[&u[0].0].locked_governance_gas, 17 + PULSE_FEE);
    let mut broken = c.export_ledger_snapshot();
    let cap = broken
        .qvsp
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
        .qvsp_witness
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
fn qvsp_g3_capacity_rejects_overbooking_and_times_out_late_archive() {
    let (mut c, u) = g2::boot_profile(false, true);
    let t = team(&mut c, &u, false);
    let mut r = reserve(&c, 2 * DAY_MS, 1);
    r.end_secs += 1;
    let bad = tx(&c, &u[0], &t, submit(1, r), &[]);
    rejected(&mut c, bad);
    let p = start(&mut c, &u, &t, MAX_RESERVED_REVEALS);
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
        c.qvsp_economics().unwrap().reveal_capacity.unwrap().slots,
        0
    );
}

#[test]
fn qvsp_g3_sealed_proxy_freezes_unopened_edges_in_both_orders() {
    let (mut c, u) = g2::boot_profile(false, true);
    let (v, d) = (&u[1], &u[2]);
    let del = g0::tx(&c, d, nonce(&c, d), g0::delegate(v.0, 10 * MICRO_QTN));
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
        assert_eq!(count.yes, 20 * MICRO_QTN);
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
fn qvsp_g3_mirror_outage_requires_joint_evidence_and_never_burns() {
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
        c.qvsp_economics().unwrap().reveal_capacity.unwrap().bytes,
        0
    );
}
#[test]
fn qvsp_g3_public_pulse_consumes_one_reservation_and_uses_named_queue() {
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
fn qvsp_g3_system_upgrade_freezes_both_chambers_and_rejects_class_one() {
    let (mut c, u) = g2::boot_profile(false, true);
    let t = c.qvsp_economics().unwrap().g2.unwrap().config();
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
    assert_eq!(opened.tally.yes, 120 * MICRO_QTN);
    assert_eq!(opened.control.unwrap().yes, 2);
    service(&mut c, p.deadline_ms);
    let end = tx(&c, &u[0], &t, execute(&p), &[]);
    at(&mut c, p.deadline_ms + DAY_MS, vec![end]).unwrap();
    assert_eq!(pending(&cold(&c), &t, 1).status, GOV_REJECTED);
    assert!(c
        .qvsp_economics()
        .unwrap()
        .protocol
        .unwrap()
        .pending
        .is_none());
}

#[test]
fn qvsp_g3_delayed_first_close_preserves_service_evidence() {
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
                .qvsp_economics()
                .unwrap()
                .reveal_capacity
                .unwrap()
                .slots,
            0
        );
    }
}

#[test]
fn qvsp_g3_sealed_record_ttl_includes_pulse_reveal_and_candidate_delay() {
    for stage in [false, true] {
        let (mut c, u) = g2::boot_profile(false, true);
        let a = &u[0];
        let target = a
            .request(
                "business",
                c.qvsp_economics().unwrap().next_collection_instance_id,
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
        t.expected_instance_id = c.qvsp_economics().unwrap().next_collection_instance_id;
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
                    c.qvsp_economics().unwrap().reveal_capacity.unwrap().slots,
                    0
                );
            } else {
                step(&mut c, vec![t]).unwrap();
            }
        }
    }
}
