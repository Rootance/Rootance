//! G2 fixtures use real detached signatures and the native stake electorate.
use super::g0::{at, cold};
use super::*;
use crate::{
    committee::{CommitteeEpochState, L2SignerRegistration, ThresholdKeySlot as Slot},
    stake::DAY_MS,
};
use fips204::traits::KeyGen;
use std::collections::BTreeMap;
use GovernanceCommand as Cmd;
use SystemGovAction as Sys;

fn boot() -> (Box<Chain>, Vec<User>) {
    boot_with_ra(false)
}
fn boot_with_ra(ra: bool) -> (Box<Chain>, Vec<User>) {
    boot_profile(ra, false)
}
pub(super) fn boot_profile(ra: bool, sealed: bool) -> (Box<Chain>, Vec<User>) {
    let (mut c, u) = g0::setup(if sealed { 11 } else { 8 }, true);
    let signer_count = if sealed { 4 } else { 3 };
    for (i, a) in u.iter().enumerate() {
        c.apply_system_op(SystemOp::FaucetCredit {
            account: a.0,
            opening: None,
            add_bond_urta: 0,
            add_liquid_urta: 0,
            add_gas: 20_000,
        })
        .unwrap();
        if i < signer_count {
            c.seed_genesis_l2_signer_bond(a.0, 100 * MICRO_RTA).unwrap();
            let (ek, _) = rta_zk::ml_kem_768_keygen_from_seed([i as u8; 32], [40 + i as u8; 32]);
            c.l2_signers.insert(
                a.0,
                L2SignerRegistration {
                    account: a.0,
                    auth_pk: ml_dsa_65::KG::keygen_from_seed(&[61 + i as u8; 32])
                        .0
                        .into_bytes()
                        .into(),
                    kem_ek: ek.to_vec().into(),
                    endpoint_hint: "localhost".into(),
                    registered_height: 0,
                    active: true,
                    key_lock_until_height: 0,
                },
            );
        }
    }
    let slot = Slot::Ica;
    c.ica_transcript.pk_bytes = ml_dsa_65::KG::keygen_from_seed(&[56; 32]).0.into_bytes();
    c.ica_ski = crate::x509::compute_ski_20(&c.ica_transcript.pk_bytes);
    c.committee_epochs.insert(
        slot,
        CommitteeEpochState {
            key_slot: slot,
            epoch: 1,
            threshold: 2,
            public_key_bytes: c.ica_transcript.pk_bytes.to_vec().into(),
            members: (1..=3).map(|i| (i, u[i as usize - 1].0)).collect(),
            share_commitments: (1..=3).map(|i| (i, [i as u8; 32].into())).collect(),
            transport_keys: Default::default(),
            pending_reshare: None,
            pairwise_seed_commitments: Default::default(),
            pair_versions: Default::default(),
            active_signing_disputes: Default::default(),
        },
    );
    if ra {
        let reveal = crate::chain_kernel::derive_randao_step(&[11; 32], &c.chain_id, u[0].0, 0).0;
        c.accounts
            .get_mut(&u[0].0)
            .unwrap()
            .set_randao_commit(crate::chain_kernel::compute_randao_commit(
                &c.chain_id,
                u[0].0,
                0,
                &reveal,
            ));
    }
    if sealed {
        let mut committee = c.committee_epochs[&Slot::Ica].clone();
        committee.key_slot = Slot::Tkd;
        committee.threshold = 3;
        committee.members.insert(4, u[3].0);
        committee.share_commitments.insert(4, [4; 32].into());
        committee.public_key_bytes = cbor2::to_canonical_vec(&c.tkd_mpk).unwrap().into();
        c.committee_epochs.insert(Slot::Tkd, committee);
    }
    c.clear_genesis_system_ops();
    let mut s = c.export_ledger_snapshot();
    s.schedule_records(1).unwrap();
    s.schedule_records_q1(1).unwrap();
    s.schedule_records_q2(1, false).unwrap();
    let council = std::array::from_fn(|i| u[i].0);
    if ra {
        s.schedule_records_q3(1, u[0].0, council, &[org::authority(u[0].0)], &[])
            .unwrap();
    }
    s.schedule_records_q4(1, u[0].0, council, "https://id.example.test")
        .unwrap();
    s.schedule_records_g1(1).unwrap();
    assert!(s
        .schedule_records_g2(1, u[0].0, u[0].0, council, 2000)
        .is_err());
    s.schedule_records_g2(1, u[0].0, u[5].0, council, 2000)
        .unwrap();
    if sealed {
        assert!(s.schedule_records_g3(1, [u[8].0; 3]).is_err());
        s.schedule_records_g3(1, [u[8].0, u[9].0, u[10].0]).unwrap();
        super::g3::register(&mut s, *c.tkd_mpk.rho_a);
    }
    c.restore_ledger_snapshot(s).unwrap();
    step(&mut c, vec![]).unwrap();
    (c, u)
}
fn schedule(c: &Chain) -> G2Schedule {
    c.records_economics().unwrap().g2.unwrap()
}
fn runtime(c: &Chain) -> ProtocolRuntime {
    c.records_economics().unwrap().protocol.unwrap()
}
fn req(c: &Chain, cmd: Cmd) -> RecordRequest {
    RecordRequest {
        target: schedule(c).config(),
        action: RecordAction::GovernanceV1 {
            command: Box::new(cmd),
        },
        max_debit_gas: 6000,
        projection: Default::default(),
        read_collections: vec![],
    }
}
pub(super) fn nonce(c: &Chain, a: &User) -> u64 {
    c.accounts[&a.0].tx_nonce + 1
}
pub(super) fn tx(c: &Chain, a: &User, cmd: Cmd) -> SignedPasskeyTx {
    a.sign(c, nonce(c, a), req(c, cmd))
}
fn council(c: &Chain, u: &[User], cmd: Cmd) -> SignedPasskeyTx {
    org::approve(&u[0], c, nonce(c, &u[0]), req(c, cmd), &[&u[1], &u[2]])
}
pub(super) fn rejected(c: &mut Chain, t: SignedPasskeyTx) {
    let root = c.v8_state_root();
    assert!(step(c, vec![t]).is_err());
    assert_eq!(c.v8_state_root(), root);
}
pub(super) fn proposal(c: &Chain, id: u64) -> GovernanceProposal {
    let t = schedule(c).table("proposals").unwrap();
    let Some(AppValue::Record(r)) = c.app_row(&t.record_key(0, &id.to_be_bytes()).unwrap()) else {
        panic!()
    };
    GovernanceProposal::decode(&r.record).unwrap()
}
fn close(p: ProposalRef) -> Cmd {
    Cmd::ExecuteGovernanceProposal { proposal: p }
}
fn yes(p: ProposalRef, role: VoteRole) -> Cmd {
    Cmd::CastGovernanceVote {
        proposal: p,
        role,
        choice: VoteChoice::Yes,
    }
}
fn open(c: &mut Chain, u: &[User], id: u64, action: Sys) -> ProposalRef {
    let class = action.class();
    let cmd = Cmd::SubmitGovernanceProposal {
        proposal_id: id,
        action: Box::new(GovernanceAction::System {
            system_action: Box::new(action),
        }),
        deposit_gas: class.terms().0,
    };
    let t = if class == ProtocolClass::Hotfix {
        council(c, u, cmd)
    } else {
        tx(c, &u[0], cmd)
    };
    step(c, vec![t]).unwrap();
    let p = proposal(c, id).reference().unwrap();
    let votes = u
        .iter()
        .take(5)
        .map(|v| tx(c, v, yes(p.clone(), VoteRole::Validator)))
        .collect();
    step(c, votes).unwrap();
    p
}
fn execute(c: &mut Chain, u: &[User], p: &ProposalRef) {
    let ms = proposal(c, p.proposal_id).executable_after_unix_ms;
    let t = tx(c, &u[0], close(p.clone()));
    at(c, ms, vec![t]).unwrap();
}
#[test]
fn records_g2_price_pins_each_collection_and_council_is_threshold_only() {
    let (mut c, u) = boot();
    let a = &u[0];
    let create_table =
        |c: &Chain, name: &str, n| a.sign(c, n, a.request(name, 0, create(0)));
    let t = create_table(&c, "before", nonce(&c, a));
    step(&mut c, vec![t]).unwrap();
    // Write a pre-G2-hike record into "before": pinned at 128 B/Gas.
    {
        let key = a.request("before", 0, create(0)).target.key().unwrap();
        let Some(AppValue::Collection(col)) = c.app_row(&key) else {
            panic!()
        };
        let id = col.spec.instance_id;
        let pre_tx = a.sign(
            &c,
            nonce(&c, a),
            a.request(
                "before",
                id,
                RecordAction::PutAppRecord {
                    value: RecordInput {
                        record_key: b"pre".to_vec().into(),
                        ..input(0, 300)
                    },
                },
            ),
        );
        step(&mut c, vec![pre_tx]).unwrap();
    }
    let original = c.gas_rate.x509_target_gas_per_window;
    let next_target = original + original / 4;
    let p = open(
        &mut c,
        &u,
        1,
        Sys::UpdateProtocolParams {
            target_gas_per_window: Some(next_target),
            storage_bond_bytes_per_gas: Some(32),
            beacon_window_slots: None,
            treasury_pool_bps: None,
            min_l2_signer_bond_urta: None,
            target_l2_workload_units: None,
            min_l1_validator_bond_urta: None,
        },
    );
    let early = tx(&c, a, close(p.clone()));
    rejected(&mut c, early);
    let ms = proposal(&c, 1).executable_after_unix_ms;
    let t = tx(&c, a, close(p));
    let after = create_table(&c, "after", nonce(&c, a) + 1);
    at(&mut c, ms, vec![t, after]).unwrap();
    assert_eq!(runtime(&c).storage_bytes_per_gas, 32);
    assert_eq!(c.gas_rate.x509_target_gas_per_window, next_target);
    let mut peer = cold(&c);
    for name in ["before", "after"] {
        let key = a.request(name, 0, create(0)).target.key().unwrap();
        let Some(AppValue::Collection(col)) = c.app_row(&key) else {
            panic!()
        };
        let id = col.spec.instance_id;
        let t = a.sign(
            &c,
            nonce(&c, a),
            a.request(
                name,
                id,
                RecordAction::PutAppRecord {
                    value: input(0, 300),
                },
            ),
        );
        replay(&mut c, &mut peer, vec![t]);
        let row = c
            .app_row(
                &a.request(name, id, create(0))
                    .target
                    .record_key(0, b"r")
                    .unwrap(),
            )
            .unwrap();
        // New writes into BOTH legacy ("before") and new ("after") collections pay the live governed 32 B/Gas rate!
        assert_eq!(
            row.bond(),
            2 * (row.payload_bytes().unwrap() + 128).div_ceil(32)
        );
    }
    // Untouched pre-hike row in "before" retains its original 128 B/Gas bond without forced migration.
    {
        let key = a.request("before", 0, create(0)).target.key().unwrap();
        let Some(AppValue::Collection(col)) = c.app_row(&key) else {
            panic!()
        };
        let pre_row = c
            .app_row(
                &a.request("before", col.spec.instance_id, create(0))
                    .target
                    .record_key(0, b"pre")
                    .unwrap(),
            )
            .unwrap();
        assert_eq!(
            pre_row.bond(),
            2 * (pre_row.payload_bytes().unwrap() + 128).div_ceil(128)
        );
    }
    let pause = Cmd::EmergencyRestriction {
        restriction: SecurityAction::PauseDerivations {
            reason_digest: [9; 32].into(),
        },
    };
    let one = tx(&c, a, pause.clone());
    rejected(&mut c, one);
    let three = council(&c, &u, pause);
    replay(&mut c, &mut peer, vec![three]);
    assert!(runtime(&cold(&c)).paused);
}
#[test]
fn records_g2_roster_requires_exact_bytes_and_survives_pruned_replay() {
    let (mut c, u) = boot();
    let roster: DacmeRoster = (1..=13)
        .map(|i| {
            (
                i,
                ml_dsa_65::KG::keygen_from_seed(&[i as u8; 32])
                    .0
                    .into_bytes()
                    .into(),
            )
        })
        .collect();
    let p = open(
        &mut c,
        &u,
        1,
        Sys::UpdateDacmeOrBeaconRoster {
            next_dacme_attestor_pks_digest: Some(dacme_commitment(&roster).unwrap()),
            next_beacon_l1_validators: Some(vec![u[1].0]),
            roster_grant_ttl_ms: DAY_MS,
        },
    );
    execute(&mut c, &u, &p);
    assert!(proposal(&c, 1).pending_handover());
    let mut peer = cold(&c);
    let before = c.export_ledger_snapshot();
    let original = c.dacme_attestor_pks.clone();
    let cmd = |roster_pks| Cmd::CompleteDacmeRosterUpdate {
        proposal: p.clone(),
        roster_pks,
    };
    let mut wrong = roster.clone();
    wrong.remove(&1);
    let bad = tx(&c, &u[6], cmd(wrong));
    rejected(&mut c, bad);
    let good = tx(&c, &u[6], cmd(roster.clone()));
    let (_, old) = boot_headless_test_chain();
    let new = (1..=13)
        .map(|i| (i, ml_dsa_65::KG::keygen_from_seed(&[i as u8; 32]).1))
        .collect();
    let root = c.v8_state_root();
    let mut mixed = vec![good, mtc(&c, &u[7], &old)];
    for a in &u[..2] {
        mixed.push(a.sign(&c, nonce(&c, a), a.request("mixed", 0, create(0))));
    }
    assert!(step(&mut c, mixed.clone()).is_err());
    assert_eq!(root, c.v8_state_root());
    mixed[1] = mtc(&c, &u[7], &new);
    replay(&mut c, &mut peer, mixed);
    assert!(!proposal(&c, 1).pending_handover());
    assert!(
        crate::state_delta::encode_global_value(&c.export_global_economics_state())
            .unwrap()
            .len()
            < 2048,
        "NS_GLOBAL must exclude the full governed_dacme public-key roster"
    );
    assert!(c
        .build_standalone_v8_kv_map()
        .unwrap()
        .contains_key(&crate::state_delta::dacme_roster_state_key()));
    assert_eq!(cold(&c).dacme_attestor_pks, dacme_map(&roster));
    let idle_prep = c
        .prepare_simplex_block_speculative(
            PROPOSER,
            c.height + 1,
            c.last_block_timestamp_ms + 2000,
            1,
            [0xAB; 32],
            vec![],
            vec![],
            false,
        )
        .unwrap();
    assert!(idle_prep.state_delta().governed_dacme.is_none());
    assert_eq!(c.dacme_quorum(), 9);
    let after = c.export_ledger_snapshot();
    let mut wrong = after.clone();
    wrong.governed_dacme.as_mut().unwrap().remove(&1);
    assert!(c.restore_ledger_snapshot(wrong).is_err());
    c.restore_ledger_snapshot(before).unwrap();
    assert_eq!(c.dacme_attestor_pks, original);
    assert_eq!(c.v8_state_root(), root);
    c.restore_ledger_snapshot(after).unwrap();
    assert_eq!(c.dacme_attestor_pks, dacme_map(&roster));
    assert_eq!(c.v8_state_root(), peer.v8_state_root());
    let stale = tx(&c, &u[6], cmd(roster));
    rejected(&mut c, stale);
}

fn mtc(
    c: &Chain,
    a: &User,
    sks: &BTreeMap<u32, ml_dsa_65::PrivateKey>,
) -> SignedPasskeyTx {
    mtc_with_quorum(c, a, sks, 9)
}
fn mtc_with_quorum(
    c: &Chain,
    a: &User,
    sks: &BTreeMap<u32, ml_dsa_65::PrivateKey>,
    quorum: usize,
) -> SignedPasskeyTx {
    use crate::{
        pki_chain::{DAcmeReplicaAttestation, RootTrack},
        x509::encode_spki_ml_dsa_44,
    };
    let der = encode_spki_ml_dsa_44(
        &fips204::ml_dsa_44::KG::keygen_from_seed(&[71; 32]).0.into_bytes(),
    );
    let sha: [u8; 32] = Sha256::digest(&der).into();
    let attestations = sks
        .iter()
        .take(quorum)
        .map(|(&i, sk)| {
            DAcmeReplicaAttestation::sign_bound(
                i,
                "mtb.dmsg.net".into(),
                true,
                true,
                sha,
                a.0,
                c.height,
                c.height + 100,
                u64::from(i) + 10,
                sk,
            )
        })
        .collect();
    g0::tx(
        c,
        a,
        nonce(c, a),
        SystemPrimitivePayload::RegisterMtcCert {
            root_track: RootTrack::PublicCqrpCompliant,
            identity_uri: "https://mtb.dmsg.net".into(),
            spki_sha256: sha.into(),
            dacme_attestations: attestations,
            shortlived: true,
            spki_der: Some(der.into()),
        },
    )
}
fn team(c: &Chain, owner: &User, signer: &User, id: u64, cmd: Cmd) -> SignedPasskeyTx {
    signer.sign(
        c,
        nonce(c, signer),
        owner.request(
            "dao-config",
            id,
            RecordAction::GovernanceV1 {
                command: Box::new(cmd),
            },
        ),
    )
}
fn ticket(c: &mut Chain, owner: &User, action: GovernanceAction) -> (u64, ProposalRef) {
    let id = c.records_economics().unwrap().next_collection_instance_id;
    let mut cfg = g1::config(owner);
    cfg.permissions_mask |= GOV_ROTATE;
    cfg.timelock_delay_ms = 3 * DAY_MS;
    let install = team(
        c,
        owner,
        owner,
        0,
        Cmd::InstallAppModule {
            config: Box::new(cfg),
            vault_bond_gas: 200,
        },
    );
    step(c, vec![install]).unwrap();
    let p = ProposalRef {
        proposal_id: 1,
        action_digest: action.digest().unwrap().into(),
    };
    let submit = team(
        c,
        owner,
        owner,
        id,
        Cmd::SubmitGovernanceProposal {
            proposal_id: 1,
            action: Box::new(action),
            deposit_gas: 17,
        },
    );
    step(c, vec![submit]).unwrap();
    let ms = c.last_block_timestamp_ms + 3 * DAY_MS + 3_600_000;
    let vote = team(c, owner, owner, id, yes(p.clone(), VoteRole::Member));
    step(c, vec![vote]).unwrap();
    let exec = team(c, owner, owner, id, close(p.clone()));
    at(c, ms, vec![exec]).unwrap();
    (id, p)
}
#[test]
fn records_g2_rotation_checks_pop_epoch_and_invalidates_preverified_old_key() {
    use crate::chain_kernel::PasskeyCredential;
    let (mut c, u) = boot();
    let a = &u[6];
    let courier = &u[7];
    let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&[42; 32]);
    let replacement = PasskeyCredential {
        cred_id: "k".into(),
        public_key_bytes: pk.into_bytes().to_vec().into(),
        alg: CosePasskeyAlg::MlDsa65PostQuantum,
        webauthn_rp_id_sha256: None,
    };
    let keys = vec![replacement.clone()];
    let (id, p) = ticket(
        &mut c,
        a,
        GovernanceAction::AccountRotateCredentials {
            next_credentials_digest: credential_commitment(&keys).unwrap(),
            enable_pq_lock: true,
            grant_ttl_ms: DAY_MS,
        },
    );
    let complete = |c: &Chain| {
        let mut t = team(
            c,
            a,
            courier,
            id,
            Cmd::CompleteGovCredentialRotation {
                proposal: p.clone(),
                credentials: keys.clone(),
            },
        );
        let msg = replacement
            .challenge(POP_CONTEXT, &t.signing_digest(), 0)
            .unwrap();
        t.record_witness = Some(RecordAuthWitnessBundle {
            co_signatures: vec![],
            raw_witnesses: vec![],
            recovery_pops: vec![sk
                .try_sign_with_seed(&[7; 32], &msg, POP_CONTEXT)
                .unwrap()
                .to_vec()
                .into()],
        });
        t
    };
    let mut bad = complete(&c);
    bad.record_witness.as_mut().unwrap().recovery_pops[0][0] ^= 1;
    rejected(&mut c, bad);
    let mut expired = cold(&c);
    let late = complete(&expired);
    let expiry = expired.last_block_timestamp_ms + DAY_MS;
    assert!(at(&mut expired, expiry, vec![late]).is_err());
    let end = team(&expired, a, courier, id, close(p.clone()));
    at(&mut expired, expiry, vec![end]).unwrap();
    cold(&expired);
    let mut peer = cold(&c);
    let prev = c.accounts[&a.0].key_epoch;
    let n = nonce(&c, a);
    let request = a.request("signed", 0, create(0));
    let mut list = vec![complete(&c), a.sign(&c, n, request.clone())];
    for v in &u[..2] {
        list.push(v.sign(&c, nonce(&c, v), v.request("other", 0, create(0))));
    }
    let root = c.v8_state_root();
    assert!(step(&mut c, list.clone()).is_err());
    assert_eq!(root, c.v8_state_root());
    list[1] = User(a.0, sk.clone()).sign(&c, n, request);
    replay(&mut c, &mut peer, list);
    assert_eq!(c.accounts[&a.0].key_epoch, prev + 1);
    assert_eq!(cold(&c).accounts[&a.0].credentials["k"], replacement);
    let stale = complete(&c);
    rejected(&mut c, stale);
}

pub(super) fn upgrade(c: &Chain, id: u64, hotfix: bool, mode: u8) -> Sys {
    let spec = ProtocolUpgradeSpec {
        upgrade_id: id,
        target_protocol_version: 5,
        activation_height: c.height + if hotfix { 6 } else { UPGRADE_BLOCKS + 50 },
        mode,
        min_validator_semver: "1.0.0".into(),
        min_signer_semver: "1.0.0".into(),
        binary_sha3_256: BTreeMap::from([(
            "linux".into(),
            <[u8; 32]>::from(sha3::Sha3_256::digest(b"image")).into(),
        )]),
        source_commit_sha: "a".repeat(40),
        audit_report_sha3_256: [5; 32].into(),
        feature_flags: vec![EXACT_TEAM_DEPOSIT.into()],
        min_activation_unix_ms: c.last_block_timestamp_ms
            + if hotfix { 3 * DAY_MS } else { 15 * DAY_MS },
    };
    Sys::ScheduleProtocolUpgrade { spec, hotfix }
}
#[test]
fn records_g2_upgrade_requires_frozen_seats_and_confirmed_double_boundary() {
    let (mut c, u) = boot();
    for id in 1..=2 {
        let plan = upgrade(&c, id, false, 0);
        let p = open(&mut c, &u, id, plan);
        let n = if id == 1 { 2 } else { 3 };
        let votes = u[..n]
            .iter()
            .map(|a| tx(&c, a, yes(p.clone(), VoteRole::L2Seat)))
            .collect();
        step(&mut c, votes).unwrap();
        let dup = tx(&c, &u[0], yes(p.clone(), VoteRole::L2Seat));
        rejected(&mut c, dup);
        execute(&mut c, &u, &p);
        if id == 1 {
            assert_eq!(proposal(&c, id).status, GOV_REJECTED);
            assert!(runtime(&c).pending.is_none());
            continue;
        }
        let view = plan_view(&c);
        assert_eq!(
            UpgradePlan::verify_binary(&view, "linux", b"image", c.height)
                .unwrap()
                .proposal_id,
            id
        );
        assert!(UpgradePlan::verify_binary(&view, "linux", b"wrong", c.height).is_err());
        assert!(UpgradePlan::verify_binary(&view, "other", b"image", c.height).is_err());
        assert!(UpgradePlan::verify_binary(&view, "linux", b"image", c.height + 1).is_err());
        let mut rt = runtime(&cold(&c));
        let b = rt.pending.unwrap();
        rt.advance(b.height, b.timestamp_ms - 1).unwrap();
        rt.advance(b.height - 1, b.timestamp_ms).unwrap();
        assert!(rt.active.is_none());
        rt.advance(b.height, b.timestamp_ms).unwrap();
        assert_eq!(rt.active, Some(b));
        assert!(rt.pending.is_none());
        let cancel = Cmd::VetoOrCancelGovernanceProposal { proposal: p };
        let single = tx(&c, &u[0], cancel.clone());
        rejected(&mut c, single);
        let mut peer = cold(&c);
        let t = council(&c, &u, cancel);
        replay(&mut c, &mut peer, vec![t]);
        assert!(runtime(&cold(&c)).pending.is_none());
        assert!(UpgradePlan::verify_binary(&plan_view(&c), "linux", b"image", c.height).is_err());
    }
    let plan = upgrade(&c, 3, true, 1);
    let p = open(&mut c, &u, 3, plan);
    execute(&mut c, &u, &p);
    let b = runtime(&c).pending.unwrap();
    while c.height + 1 < b.height {
        step(&mut c, vec![]).unwrap();
    }
    let root = c.v8_state_root();
    let err = at(&mut c, b.timestamp_ms, vec![]).unwrap_err();
    assert!(err.contains(UPGRADE_REQUIRED), "{err}");
    assert_eq!(root, cold(&c).v8_state_root());
    let cancel = council(&c, &u, Cmd::VetoOrCancelGovernanceProposal { proposal: p });
    assert!(at(&mut c, b.timestamp_ms, vec![cancel]).is_err());
    at(&mut c, b.timestamp_ms - 1, vec![]).unwrap();
    assert_eq!(runtime(&cold(&c)).pending, Some(b));
    let q = c.records_economics().unwrap();
    assert_eq!(q.required_halt(c.height, b.timestamp_ms - 2), None);
    assert_eq!(q.required_halt(c.height, b.timestamp_ms - 1), Some(3));
}

#[test]
fn records_g2_endorsement_rotation_consent_and_mandate_selftest_consumption() {
    use crate::{
        committee::{CommitteeEpochPhase, RESHARE_SELFTEST_SIG_CTX},
        threshold::{Roster, RotationConsent},
    };
    let (mut c, u) = boot();
    let slot = Slot::Ica;
    let target = c.committee_epochs[&slot].members.clone();
    let action = Sys::AuthorizeCommitteeMandate {
        key_slot: slot,
        target_members: target.clone(),
        new_threshold: 2,
        mandate_ttl_ms: DAY_MS,
        source_epoch: 1,
    };
    let missing = open(&mut c, &u, 1, action.clone());
    execute(&mut c, &u, &missing);
    assert_eq!(proposal(&c, 1).status, GOV_REJECTED);
    let p = open(&mut c, &u, 2, action);
    let review = Cmd::SubmitTrackAComplianceReview {
        proposal: p.clone(),
        endorsed: true,
    };
    let wrong = tx(&c, &u[1], review.clone());
    rejected(&mut c, wrong);
    let endorsed = tx(&c, &u[5], review);
    step(&mut c, vec![endorsed]).unwrap();
    execute(&mut c, &u, &p);
    let g = schedule(&c);
    let [d, r] = ActiveCommitteeMandate::keys(g, slot).unwrap();
    let verify = |c: &Chain, id, ms| {
        ActiveCommitteeMandate::verify(
            g,
            slot,
            1,
            &target,
            2,
            id,
            ms,
            c.app_row(&d).unwrap(),
            c.app_row(&r).unwrap(),
        )
    };
    let m = verify(&c, None, c.last_block_timestamp_ms).unwrap();
    assert!(m.endorsed);
    assert!(verify(&c, None, m.expires_ms).is_err());
    let mut consent = RotationConsent {
        transport: (1..=3)
            .map(|i| {
                (
                    i,
                    rta_zk::ml_kem_768_keygen_from_seed([i as u8 + 6; 32], [i as u8 + 15; 32])
                        .0
                        .to_vec()
                        .into(),
                )
            })
            .collect(),
        pairs: Default::default(),
        reserve_digest: [4; 32].into(),
        old_votes: Default::default(),
        joining_votes: Default::default(),
        pair_versions: Default::default(),
    };
    let id = consent
        .rotation_id(
            &c.chain_id,
            1,
            &Roster {
                state: &c.committee_epochs[&slot],
                registrations: &c.l2_signers,
            },
            &target,
            2,
        )
        .unwrap();
    for i in 1..=3 {
        let sk = ml_dsa_65::KG::keygen_from_seed(&[60 + i as u8; 32])
            .1
            .into_bytes();
        let vote = |purpose| crate::p2p_node::sign_threshold_vote(i, purpose, &id, &sk).unwrap();
        consent.old_votes.insert(i, vote("Rotation"));
        consent.joining_votes.insert(i, vote("JoinRotation"));
    }
    let begin = |c: &Chain, consent| {
        g0::tx(
            c,
            &u[0],
            nonce(c, &u[0]),
            SystemPrimitivePayload::ProposeCommitteeRotation {
                key_slot: slot,
                target_members: target.clone(),
                new_threshold: 2,
                consent,
            },
        )
    };
    let absent = begin(&c, None);
    rejected(&mut c, absent);
    let start = begin(&c, Some(consent));
    let mut peer = cold(&c);
    replay(&mut c, &mut peer, vec![start]);
    assert!(verify(&c, None, c.last_block_timestamp_ms).is_err());
    verify(&c, Some(id), c.last_block_timestamp_ms).unwrap();
    // The reshare lifecycle suite covers the dealing proofs. Use its post-accumulation
    // phase here to exercise the real activation signature and both ledger writes.
    let digest = crate::committee::compute_reshare_selftest_digest(
        &c.chain_id,
        slot,
        2,
        1,
        &[2; 32],
        &c.latest_strong_beacon,
    );
    let session = c
        .committee_epochs
        .get_mut(&slot)
        .unwrap()
        .pending_reshare
        .as_mut()
        .unwrap();
    session.phase = CommitteeEpochPhase::SelfTest {
        deadline_height: c.height + 30,
    };
    session.new_share_commitments = (1..=3).map(|i| (i, [80 + i as u8; 32].into())).collect();
    session.test_message_digest = digest.into();
    let snap = c.export_ledger_snapshot();
    c.restore_ledger_snapshot(snap).unwrap();
    let activate = |c: &Chain, sig: Vec<u8>| {
        g0::tx(
            c,
            &u[0],
            nonce(c, &u[0]),
            SystemPrimitivePayload::ActivateResharedEpoch {
                key_slot: slot,
                target_epoch: 2,
                rotation_id: id,
                test_msg_sig: sig.into(),
            },
        )
    };
    let signature = ml_dsa_65::KG::keygen_from_seed(&[56; 32])
        .1
        .try_sign_with_seed(&[5; 32], &digest, RESHARE_SELFTEST_SIG_CTX)
        .unwrap()
        .to_vec();
    let mut invalid = signature.clone();
    invalid[0] ^= 1;
    let bad = activate(&c, invalid);
    rejected(&mut c, bad);
    verify(&c, Some(id), c.last_block_timestamp_ms).unwrap();
    let mut peer = cold(&c);
    let good = activate(&c, signature);
    replay(&mut c, &mut peer, vec![good]);
    assert_eq!(cold(&c).committee_epochs[&slot].epoch, 2);
    assert!(verify(&c, Some(id), c.last_block_timestamp_ms).is_err());
}

#[test]
fn records_g2_decrypt_grant_binds_named_master_subject_path_and_live_status() {
    let (mut c, u) = boot();
    let a = &u[6];
    let (id, p) = ticket(
        &mut c,
        a,
        GovernanceAction::SignalingOrDecryptGrant {
            memo_digest: [3; 32].into(),
            authorized_subject: u[7].0,
            scope_or_sub_id_prefix: "escrow".into(),
        },
    );
    let collection = a.request("dao-proposals", id + 1, create(0)).target;
    let deps = [collection
        .record_key(0, &1u64.to_be_bytes())
        .unwrap()
        .into()];
    let t = a.sign(&c, nonce(&c, a), a.request("secret", 0, create(0)));
    let target = a
        .request(
            "secret",
            c.records_economics().unwrap().next_collection_instance_id,
            create(0),
        )
        .target;
    step(&mut c, vec![t]).unwrap();
    let read_guard = VerifyGuard::new(vec![GuardNode::DepRecordActive {
        dep_idx: 0,
        expected_ns_owner: None,
        expected_collection_slug: collection.collection_slug.clone(),
        pinned_record_key: None,
        expected_schema_id: Some(GOV_PROPOSAL_SCHEMA.into()),
        expected_instance_id: id + 1,
        expected_policy_seq: 1,
    }]);
    let change = RecordAction::UpdateAppPolicy {
        policy: CollectionPolicy {
            write: VerifyGuard::owner(a.0),
            revoke_or_delete: None,
            veto: None,
            tkd_read_guard: Some(read_guard),
        },
    };
    let update = a.sign(
        &c,
        nonce(&c, a),
        a.request("secret", target.expected_instance_id, change),
    );
    step(&mut c, vec![update]).unwrap();
    let target = CollectionRef {
        expected_policy_seq: 2,
        ..target
    };
    let check = |c: &Chain, caller, suffix: &str, named| {
        let d = AppDerivation {
            target: target.clone(),
            caller,
            suffix,
            deps: &deps,
        };
        d.authorize_at(
            c.records_economics(),
            c.height,
            named,
            c.last_block_timestamp_ms,
            |k| Ok(c.app_row(k).cloned()),
            |_| Ok(None),
        )
    };
    check(&c, u[7].0, "escrow/item", true).unwrap();
    assert!(check(&c, u[7].0, "escrow/item", false).is_err());
    assert!(check(&c, u[7].0, "escrows/item", true).is_err());
    assert!(check(&c, a.0, "escrow/item", true).is_err());
    let prune = |ballot_keys| Cmd::PruneGovernanceProposal {
        proposal_id: 1,
        ballot_keys,
    };
    let clean = team(
        &c,
        a,
        &u[5],
        id,
        prune(vec![governance_ballot_key(1, a.0, VoteRole::Member).into()]),
    );
    let mut peer = cold(&c);
    replay(&mut c, &mut peer, vec![clean]);
    check(&cold(&c), u[7].0, "escrow/item", true).unwrap();
    let premature = team(&c, a, &u[5], id, prune(vec![]));
    rejected(&mut c, premature);

    let mut cfg = g1::config(a);
    cfg.timelock_delay_ms = 3 * DAY_MS;
    cfg.permissions_mask |= GOV_ROTATE;
    cfg.quorum_bps = 5100;
    cfg.security_veto_guard = Some(VerifyGuard::owner(u[5].0));
    let action = GovernanceAction::UpdateGovernanceModuleConfig {
        next_config: Box::new(cfg),
    };
    let reference = ProposalRef {
        proposal_id: 2,
        action_digest: action.digest().unwrap().into(),
    };
    let proposal = team(
        &c,
        a,
        a,
        id,
        Cmd::SubmitGovernanceProposal {
            proposal_id: 2,
            action: Box::new(action),
            deposit_gas: 17,
        },
    );
    step(&mut c, vec![proposal]).unwrap();
    let ms = c.last_block_timestamp_ms + 3 * DAY_MS + 3_600_000;
    let vote = team(&c, a, a, id, yes(reference.clone(), VoteRole::Member));
    step(&mut c, vec![vote]).unwrap();
    let exec = team(&c, a, a, id, close(reference));
    at(&mut c, ms, vec![exec]).unwrap();
    check(&cold(&c), u[7].0, "escrow/item", true).unwrap();

    let updated = |c: &Chain, signer: &User, command| {
        let mut req = a.request(
            "dao-config",
            id,
            RecordAction::GovernanceV1 {
                command: Box::new(command),
            },
        );
        req.target.expected_policy_seq = 2;
        signer.sign(c, nonce(c, signer), req)
    };
    let cancel = Cmd::VetoOrCancelGovernanceProposal { proposal: p };
    let wrong = updated(&c, &u[5], cancel.clone());
    rejected(&mut c, wrong);
    let cancel = updated(&c, a, cancel);
    let mut peer = cold(&c);
    replay(&mut c, &mut peer, vec![cancel]);
    assert!(check(&cold(&c), u[7].0, "escrow/item", true).is_err());
    let locked = c.accounts[&a.0].locked_storage_gas;
    let clean = updated(&c, &u[5], prune(vec![]));
    step(&mut c, vec![clean]).unwrap();
    assert!(c.accounts[&a.0].locked_storage_gas < locked);
    let again = updated(&c, &u[5], prune(vec![]));
    rejected(&mut c, again);
}

#[test]
fn records_g2_ra_admission_binds_operator_and_emergency_revocation_is_final() {
    let (mut c, u) = boot_with_ra(true);
    let target = accreditation_ref();
    let mut deposit = u[0].request(
        "unused",
        1,
        RecordAction::ManageCollectionBond {
            amount: 100,
            withdraw: false,
        },
    );
    deposit.target = target.clone();
    let t = u[0].sign(&c, nonce(&c, &u[0]), deposit);
    step(&mut c, vec![t]).unwrap();
    let id = u[6].0;
    let slug = "second-ra";
    let body = org::authority(id).body;
    let value = RecordInput {
        record_key: slug.as_bytes().to_vec().into(),
        schema_id: SCHEMA_RA_ACCRED_V1.into(),
        expected_seq_no: 0,
        expires_at_unix_ms: c.last_block_timestamp_ms + 60 * DAY_MS,
        attrs: vec![
            ScalarAttr::Account { id },
            ScalarAttr::Uint64 { val: 15 },
            ScalarAttr::Uint64 { val: 0 },
        ],
        body: cbor2::to_canonical_vec(&body).unwrap().into(),
    };
    let p = open(
        &mut c,
        &u,
        1,
        Sys::UpdateAuthorityRecord {
            target: target.clone(),
            value,
        },
    );
    let review = tx(
        &c,
        &u[5],
        Cmd::SubmitTrackAComplianceReview {
            proposal: p.clone(),
            endorsed: true,
        },
    );
    step(&mut c, vec![review]).unwrap();
    let ms = proposal(&c, 1).executable_after_unix_ms;
    let exec = tx(&c, &u[2], close(p));
    let reveal = crate::chain_kernel::derive_randao_step(
        &[11; 32],
        &c.chain_id,
        u[0].0,
        c.accounts[&u[0].0].randao_nonce(),
    );
    c.execute_simplex_block_with_randao(
        u[0].0,
        c.height + 1,
        ms,
        c.height + 1,
        [0x55; 32],
        Some(reveal),
        vec![],
        vec![exec],
    )
    .unwrap();
    let mut peer = cold(&c);
    let k = target.record_key(0, slug.as_bytes()).unwrap();
    assert!(matches!(c.app_row(&k),Some(AppValue::Record(r)) if r.record.active_at(ms)));
    let revoke = Cmd::EmergencyRestriction {
        restriction: SecurityAction::RevokeAuthority {
            slug: slug.into(),
            expected_seq_no: 1,
        },
    };
    let t = council(&c, &u, revoke.clone());
    replay(&mut c, &mut peer, vec![t]);
    assert!(
        matches!(cold(&c).app_row(&k),Some(AppValue::Record(r)) if !r.record.active_at(c.last_block_timestamp_ms))
    );
    let t = council(&c, &u, revoke);
    rejected(&mut c, t);
}

fn plan_view(c: &Chain) -> VerifiedAppView {
    let r = schedule(c).table(UPGRADE).unwrap();
    let Some(AppValue::Collection(s)) = c.app_row(&r.key().unwrap()) else {
        panic!()
    };
    let Some(AppValue::Record(v)) = c.app_row(&r.record_key(0, CONFIG_KEY).unwrap()) else {
        panic!()
    };
    VerifiedAppView {
        height: c.height,
        timestamp_ms: c.last_block_timestamp_ms,
        state_root: c.v8_state_root(),
        state: None,
        staged: None,
        formal: Some(v.record.clone()),
        collection: Some(s.spec.clone()),
    }
}
#[test]
fn records_g2_soft_switch_uses_first_eligible_block_and_persists() {
    let (mut c, u) = boot();
    let plan = upgrade(&c, 1, true, 0);
    let p = open(&mut c, &u, 1, plan);
    execute(&mut c, &u, &p);
    let b = runtime(&c).pending.unwrap();
    while c.height + 1 < b.height {
        step(&mut c, vec![]).unwrap();
    }
    at(&mut c, b.timestamp_ms - 2000, vec![]).unwrap();
    assert!(runtime(&c).active.is_none());
    let mut peer = cold(&c);
    replay(&mut c, &mut peer, vec![]);
    assert_eq!(runtime(&cold(&c)).active, Some(b));
    assert!(b.exact_team_deposit);
}

#[test]
fn records_g2_allowlisted_table_and_pool_spending_use_separate_authority() {
    let (mut c, u) = boot();
    let publisher = &u[6];
    let mut r = CollectionRef {
        ns_owner: NamespaceOwner::gov(),
        collection_slug: BULLETINS.into(),
        expected_instance_id: 0,
        expected_policy_seq: 0,
    };
    let p = open(
        &mut c,
        &u,
        1,
        Sys::ManageSystemCollection {
            target: r.clone(),
            policy: Some(CollectionPolicy {
                write: VerifyGuard::owner(publisher.0),
                revoke_or_delete: Some(VerifyGuard::owner(publisher.0)),
                veto: None,
                tkd_read_guard: None,
            }),
        },
    );
    r.expected_instance_id = c.records_economics().unwrap().next_collection_instance_id;
    r.expected_policy_seq = 1;
    execute(&mut c, &u, &p);
    let send = |c: &Chain, a: &User, target: CollectionRef, action| {
        let mut req = a.request("unused", 1, action);
        req.target = target;
        a.sign(c, nonce(c, a), req)
    };
    let fund = send(
        &c,
        &u[0],
        r.clone(),
        RecordAction::ManageCollectionBond {
            amount: 100,
            withdraw: false,
        },
    );
    step(&mut c, vec![fund]).unwrap();
    let put = RecordAction::PutAppRecord {
        value: input(0, 48),
    };
    let wrong = send(&c, &u[0], r.clone(), put.clone());
    rejected(&mut c, wrong);
    let forged = send(&c, publisher, schedule(&c).config(), put.clone());
    rejected(&mut c, forged);
    let publish = send(&c, publisher, r.clone(), put);
    let mut peer = cold(&c);
    replay(&mut c, &mut peer, vec![publish]);
    assert!(cold(&c).app_row(&r.record_key(0, b"r").unwrap()).is_some());
    let report = Sys::DisburseSystemPool {
        source_pool: 1,
        recipient: publisher.0,
        amount_urta: 1,
        audit_or_claim_report_sha3: [7; 32].into(),
    };
    let before = c.accounts[&publisher.0].liquid_urta;
    let p = open(&mut c, &u, 2, report);
    execute(&mut c, &u, &p);
    assert_eq!(cold(&c).accounts[&publisher.0].liquid_urta, before + 1);
    let stale = tx(&c, &u[0], close(p));
    rejected(&mut c, stale);
}

#[test]
fn records_g2_upgrade_preparation_cannot_count_the_submission_block() {
    for hotfix in [true, false] {
        let (mut c, u) = boot();
        let mut action = upgrade(&c, 1, hotfix, 0);
        let class = action.class();
        let Sys::ScheduleProtocolUpgrade { spec, .. } = &mut action else {
            unreachable!()
        };
        spec.activation_height = c.height + 1 + if hotfix { 1 } else { UPGRADE_BLOCKS };
        let cmd = Cmd::SubmitGovernanceProposal {
            proposal_id: 1,
            deposit_gas: class.terms().0,
            action: Box::new(GovernanceAction::System {
                system_action: Box::new(action),
            }),
        };
        let bad = if hotfix {
            council(&c, &u, cmd)
        } else {
            tx(&c, &u[0], cmd)
        };
        rejected(&mut c, bad);
    }
}

#[test]
fn records_g2_dacme_handover_resamples_at_effective_height() {
    let (mut c, u) = boot();
    for (id, range) in [(1, 1..=20), (2, 21..=40), (3, 31..=40)] {
        let roster: DacmeRoster = range
            .map(|i| {
                (
                    i,
                    ml_dsa_65::KG::keygen_from_seed(&[i as u8; 32])
                        .0
                        .into_bytes()
                        .into(),
                )
            })
            .collect();
        let p = open(
            &mut c,
            &u,
            id,
            Sys::UpdateDacmeOrBeaconRoster {
                next_dacme_attestor_pks_digest: Some(dacme_commitment(&roster).unwrap()),
                next_beacon_l1_validators: None,
                roster_grant_ttl_ms: DAY_MS,
            },
        );
        execute(&mut c, &u, &p);
        let previous = c.height;
        let old = c.dacme_subset_at(previous, "one.example").unwrap();
        let t = tx(
            &c,
            &u[6],
            Cmd::CompleteDacmeRosterUpdate {
                proposal: p,
                roster_pks: roster.clone(),
            },
        );
        let mut peer = cold(&c);
        let mut batch = vec![t.clone()];
        if id == 1 {
            // The next transaction must see the same draw as the handover
            // height, even though its signed challenges name the parent tip.
            let mut preview = cold(&c);
            step(&mut preview, vec![t]).unwrap();
            let keys: BTreeMap<_, _> = preview
                .dacme_subset_at(preview.height, "mtb.dmsg.net")
                .unwrap()
                .into_iter()
                .take(preview.dacme_quorum())
                .map(|i| (i, ml_dsa_65::KG::keygen_from_seed(&[i as u8; 32]).1))
                .collect();
            assert_eq!(keys.len(), 14);
            batch.push(mtc_with_quorum(&c, &u[7], &keys, preview.dacme_quorum()));
        }
        replay(&mut c, &mut peer, batch);
        let restored = cold(&c);
        assert_ne!(c.height % DACME_CHECKPOINT_BLOCKS, 0);
        for domain in ["one.example", "two.example"] {
            let ids = restored.dacme_subset_at(c.height, domain).unwrap();
            assert!(ids.len() >= restored.dacme_quorum());
            assert!(ids.iter().all(|i| roster.contains_key(i)));
            assert_eq!(ids, peer.dacme_subset_at(c.height, domain).unwrap());
        }
        if id == 1 {
            assert_eq!(
                old,
                restored.dacme_subset_at(previous, "one.example").unwrap()
            );
        }
    }
}

#[test]
fn records_g2_aborted_reshare_consumes_mandate_and_unblocks_replacement() {
    use crate::{
        committee::CommitteeEpochPhase,
        threshold::{Roster, RotationConsent},
    };
    let (mut c, u) = boot();
    let slot = Slot::Ica;
    let target = c.committee_epochs[&slot].members.clone();
    let action = Sys::AuthorizeCommitteeMandate {
        key_slot: slot,
        target_members: target.clone(),
        new_threshold: 2,
        mandate_ttl_ms: 7 * DAY_MS,
        source_epoch: 1,
    };
    let p1 = open(&mut c, &u, 1, action.clone());
    let endorsed = tx(
        &c,
        &u[5],
        Cmd::SubmitTrackAComplianceReview {
            proposal: p1.clone(),
            endorsed: true,
        },
    );
    step(&mut c, vec![endorsed]).unwrap();
    execute(&mut c, &u, &p1);
    let g = schedule(&c);
    let [d, r] = ActiveCommitteeMandate::keys(g, slot).unwrap();
    let original = ActiveCommitteeMandate::verify(
        g,
        slot,
        1,
        &target,
        2,
        None,
        c.last_block_timestamp_ms,
        c.app_row(&d).unwrap(),
        c.app_row(&r).unwrap(),
    )
    .unwrap();
    let mut consent = RotationConsent {
        transport: (1..=3)
            .map(|i| {
                (
                    i,
                    rta_zk::ml_kem_768_keygen_from_seed([i as u8 + 16; 32], [i as u8 + 25; 32])
                        .0
                        .to_vec()
                        .into(),
                )
            })
            .collect(),
        pairs: Default::default(),
        reserve_digest: [7; 32].into(),
        old_votes: Default::default(),
        joining_votes: Default::default(),
        pair_versions: Default::default(),
    };
    let id = consent
        .rotation_id(
            &c.chain_id,
            1,
            &Roster {
                state: &c.committee_epochs[&slot],
                registrations: &c.l2_signers,
            },
            &target,
            2,
        )
        .unwrap();
    for i in 1..=3 {
        let sk = ml_dsa_65::KG::keygen_from_seed(&[60 + i as u8; 32])
            .1
            .into_bytes();
        let vote = |purpose| crate::p2p_node::sign_threshold_vote(i, purpose, &id, &sk).unwrap();
        consent.old_votes.insert(i, vote("Rotation"));
        consent.joining_votes.insert(i, vote("JoinRotation"));
    }
    let start = g0::tx(
        &c,
        &u[0],
        nonce(&c, &u[0]),
        SystemPrimitivePayload::ProposeCommitteeRotation {
            key_slot: slot,
            target_members: target.clone(),
            new_threshold: 2,
            consent: Some(consent),
        },
    );
    let mut peer = cold(&c);
    replay(&mut c, &mut peer, vec![start]);
    // Time out the dealing phase and abort via AdvanceResharePhase.
    {
        let now_ms = c.last_block_timestamp_ms;
        let cur_h = c.height;
        let session = c
            .committee_epochs
            .get_mut(&slot)
            .unwrap()
            .pending_reshare
            .as_mut()
            .unwrap();
        session.phase = CommitteeEpochPhase::Dealing {
            deadline_height: cur_h,
        };
        session.phase_deadline_unix_ms = now_ms;
    }
    let snap = c.export_ledger_snapshot();
    c.restore_ledger_snapshot(snap).unwrap();
    let mut peer = cold(&c);
    let abort = g0::tx(
        &c,
        &u[0],
        nonce(&c, &u[0]),
        SystemPrimitivePayload::AdvanceResharePhase {
            key_slot: slot,
            rotation_id: id,
        },
    );
    replay(&mut c, &mut peer, vec![abort]);
    assert!(cold(&c).committee_epochs[&slot].pending_reshare.is_none());
    assert!(ActiveCommitteeMandate::verify(
        g,
        slot,
        1,
        &target,
        2,
        Some(id),
        c.last_block_timestamp_ms,
        c.app_row(&d).unwrap(),
        c.app_row(&r).unwrap(),
    )
    .is_err());
    // Replacement mandate must succeed immediately before original.expires_ms.
    assert!(c.last_block_timestamp_ms < original.expires_ms);
    let p2 = open(&mut c, &u, 2, action);
    let endorsed2 = tx(
        &c,
        &u[5],
        Cmd::SubmitTrackAComplianceReview {
            proposal: p2.clone(),
            endorsed: true,
        },
    );
    step(&mut c, vec![endorsed2]).unwrap();
    execute(&mut c, &u, &p2);
    let replacement = ActiveCommitteeMandate::verify(
        g,
        slot,
        1,
        &target,
        2,
        None,
        c.last_block_timestamp_ms,
        c.app_row(&d).unwrap(),
        c.app_row(&r).unwrap(),
    )
    .unwrap();
    assert_eq!(replacement.proposal_id, 2);

    // Filtered Simplex block building must reject (not abort on) a malformed
    // CompleteGovCredentialRotation targeting SystemAuthority.
    let bad_rot = g0::tx(
        &c,
        &u[6],
        nonce(&c, &u[6]),
        SystemPrimitivePayload::Records {
            request: Box::new(RecordRequest {
                target: g.table("config").unwrap(),
                action: RecordAction::GovernanceV1 {
                    command: Box::new(Cmd::CompleteGovCredentialRotation {
                        proposal: p2,
                        credentials: vec![],
                    }),
                },
                read_collections: vec![],
                projection: Default::default(),
                max_debit_gas: 10,
            }),
        },
    );
    let valid_tx = g0::tx(
        &c,
        &u[7],
        nonce(&c, &u[7]),
        SystemPrimitivePayload::TransferRta {
            to: u[6].0,
            amount_urta: 1,
        },
    );
    let outcome = c
        .prepare_simplex_block_filtered_with_randao(
            AccountId::GATEWAY_PROPOSER,
            c.height + 1,
            c.last_block_timestamp_ms + 2000,
            1,
            [9; 32],
            None,
            vec![],
            vec![],
            vec![],
            vec![bad_rot.clone(), valid_tx.clone()],
            false,
        )
        .unwrap();
    assert_eq!(outcome.rejected_txs.len(), 1);
    assert_eq!(outcome.rejected_txs[0].0, bad_rot.signing_digest());
    assert_eq!(outcome.accepted_txs.len(), 1);
    assert_eq!(outcome.accepted_txs[0].signing_digest(), valid_tx.signing_digest());
}

#[test]
fn rfc005_wave_s2_g2_governed_portal_origins_72h_timelock() {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    let (mut c, u) = boot();
    let apk_b64 = URL_SAFE_NO_PAD.encode([0x5Au8; 32]);
    let android_orig = format!("android:apk-key-hash:{apk_b64}");
    let mirror_orig = "https://id-eu.rootance.test".to_string();

    let action = Sys::UpdatePortalOrigins {
        extra_portal_origins: vec![mirror_orig.clone(), android_orig.clone()],
    };
    assert_eq!(action.class(), ProtocolClass::Authority);
    assert_eq!(action.class().terms().2, 3 * DAY_MS);

    let p = open(&mut c, &u, 1, action);
    execute(&mut c, &u, &p);

    let q4 = c.records_economics().unwrap().q4_at(c.height).unwrap();
    let mirror_hash: [u8; 32] = Sha256::digest(mirror_orig.as_bytes()).into();
    let android_hash: [u8; 32] = Sha256::digest(android_orig.as_bytes()).into();
    assert!(q4.allows_extra_origin(&mirror_hash));
    assert!(q4.allows_extra_origin(&android_hash));
    assert_eq!(c.v8_state_root(), cold(&c).v8_state_root());
}

#[test]
fn records_g2_minimum_reweights_serving_signers_without_rotation() {
    let (mut c, u) = boot();
    let id = u[0].0;
    c.faucet_credit_devnet(id, None, 0, 900 * MICRO_RTA, 0)
        .unwrap();
    let bond = g0::tx(
        &c,
        &u[0],
        nonce(&c, &u[0]),
        SystemPrimitivePayload::BondL2SignerStake {
            amount_urta: 900 * MICRO_RTA,
        },
    );
    step(&mut c, vec![bond]).unwrap();
    assert_eq!(c.accounts[&id].active_signer_weight(), 2 * 500 * MICRO_RTA);
    let change = Sys::UpdateProtocolParams {
        target_gas_per_window: None,
        storage_bond_bytes_per_gas: None,
        beacon_window_slots: None,
        treasury_pool_bps: None,
        min_l2_signer_bond_urta: Some(200 * MICRO_RTA),
        target_l2_workload_units: Some(120),
        min_l1_validator_bond_urta: None,
    };
    let p = open(&mut c, &u, 1, change);
    execute(&mut c, &u, &p);
    assert_eq!(c.effective_target_l2_workload_units(), 120);
    assert_eq!(
        c.accounts[&id].active_signer_weight(),
        2 * 1_000 * MICRO_RTA
    );
    assert_eq!(
        c.staking_rewards.header.signer.weight,
        2 * 1_200 * MICRO_RTA
    );
    assert_eq!(cold(&c).staking_rewards.header.active_l2_workload_units, 6);
}

#[test]
fn records_g2_roster_reentry_requires_backing_for_existing_delegations() {
    let (mut c, u) = boot();
    let validator = &u[1];
    c.set_beacon_l1_validators([validator.0]);
    let deposits = u[2..5]
        .iter()
        .map(|d| g0::tx(&c, d, nonce(&c, d), g0::delegate(validator.0, 80 * MICRO_RTA)))
        .collect();
    step(&mut c, deposits).unwrap();
    c.set_beacon_l1_validators([u[0].0]);
    let exit = g0::tx(
        &c,
        validator,
        nonce(&c, validator),
        SystemPrimitivePayload::InitiateUnbond {
            amount_urta: 10 * MICRO_RTA,
        },
    );
    step(&mut c, vec![exit]).unwrap();
    // 10 RTA meets the minimum, but cannot back 240 RTA at the 20x limit.
    let action = Sys::UpdateDacmeOrBeaconRoster {
        next_dacme_attestor_pks_digest: None,
        next_beacon_l1_validators: Some(vec![validator.0]),
        roster_grant_ttl_ms: 0,
    };
    let submit = tx(
        &c,
        &u[0],
        Cmd::SubmitGovernanceProposal {
            proposal_id: 1,
            deposit_gas: action.class().terms().0,
            action: Box::new(GovernanceAction::System {
                system_action: Box::new(action),
            }),
        },
    );
    assert!(step(&mut c, vec![submit])
        .unwrap_err()
        .contains("beacon roster"));
}

#[test]
fn records_g2_governed_l1_minimum_gates_roster_admission() {
    let (mut c, u) = boot();
    let minimum = |urta| Sys::UpdateProtocolParams {
        target_gas_per_window: None,
        storage_bond_bytes_per_gas: None,
        beacon_window_slots: None,
        treasury_pool_bps: None,
        min_l2_signer_bond_urta: None,
        target_l2_workload_units: None,
        min_l1_validator_bond_urta: Some(urta),
    };
    let refused = |c: &mut Chain, id, action: Sys| {
        let deposit_gas = action.class().terms().0;
        let t = tx(
            c,
            &u[0],
            Cmd::SubmitGovernanceProposal {
                proposal_id: id,
                action: Box::new(GovernanceAction::System {
                    system_action: Box::new(action),
                }),
                deposit_gas,
            },
        );
        step(c, vec![t]).unwrap_err()
    };
    let e = refused(&mut c, 1, minimum(1));
    assert!(e.contains("L1 minimum validator bond"), "{e}");

    let raised = c.accounts[&u[1].0].validator_bond() + 1;
    let p = open(&mut c, &u, 1, minimum(raised));
    execute(&mut c, &u, &p);
    assert_eq!(runtime(&cold(&c)).min_l1_validator_bond_urta, raised);
    assert_eq!(c.effective_min_l1_validator_bond_urta(), raised);
    let e = refused(
        &mut c,
        2,
        Sys::UpdateDacmeOrBeaconRoster {
            next_dacme_attestor_pks_digest: None,
            next_beacon_l1_validators: Some(vec![u[1].0]),
            roster_grant_ttl_ms: 0,
        },
    );
    assert!(e.contains("beacon roster"), "{e}");
}
