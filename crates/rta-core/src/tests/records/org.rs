use super::*;
use crate::{
    chain_kernel::QueuedThresholdSyscall,
    committee::{CommitteeEpochState, ThresholdKeySlot},
    pki_chain::DAcmeReplicaAttestation,
    time_util::{format_x509_time_from_unix, leaf_validity_window_clamped},
    x509::*,
};
use fips204::traits::KeyGen;
use std::collections::BTreeMap;

const NOW: u64 = 1_780_000_000;
const SLUG: &str = "test-ra";
const LEI: &[u8; 20] = b"5493001KJTIIGC8Y1R12";

fn dn(tier: u64) -> VerifiedOrgSubjectDn {
    let ev = tier == 2;
    VerifiedOrgSubjectDn {
        organization_name: "Rootance Labs".into(),
        country_iso2: (*b"US").into(),
        state_or_province: Some("California".into()),
        locality_name: Some("Oakland".into()),
        registration_number: Some("TEST-123".into()),
        business_category: ev.then(|| "Private Organization".into()),
        jurisdiction_country_iso2: ev.then(|| (*b"US").into()),
        jurisdiction_state_or_province: ev.then(|| "California".into()),
        jurisdiction_locality_name: ev.then(|| "Oakland".into()),
        lei: Some((*LEI).into()),
    }
}
pub(super) fn authority(ra: AccountId) -> RaGrant {
    RaGrant {
        slug: SLUG.into(),
        operator: ra,
        tier_mask: 15,
        global: false,
        expires_at_unix_ms: 0,
        body: RaAccreditationBody {
            accredited_countries_iso2: vec![(*b"US").into()],
            audit_framework_label: "GLEIF-QVI-2.0".into(),
            cps_document_sha256: [5; 32].into(),
            audit_seal_sha256: [6; 32].into(),
        },
    }
}
fn with_grant(mut request: RecordRequest) -> RecordRequest {
    request.read_collections.push(accreditation_ref());
    request
        .projection
        .read_deps
        .push(OrgTemplate::new(SLUG.into()).ra_key().unwrap().into());
    request
}
pub(super) fn approve(
    primary: &User,
    c: &Chain,
    nonce: u64,
    mut request: RecordRequest,
    others: &[&User],
) -> SignedPasskeyTx {
    let mut others = others.to_vec();
    others.sort_by_key(|x| x.0);
    request.projection.co_signers = others
        .iter()
        .map(|u| AccountCoSignerClaim {
            account: u.0,
            cred_id: "k".into(),
        })
        .collect();
    let mut tx = primary.sign(c, nonce, request);
    let digest = tx.signing_digest();
    tx.record_witness = Some(RecordAuthWitnessBundle {
        recovery_pops: vec![],
        co_signatures: others
            .iter()
            .map(|u| {
                u.1.try_sign_with_seed(&[4; 32], &digest, ACCOUNT_SIGNATURE_CONTEXT)
                    .unwrap()
                    .to_vec()
                    .into()
            })
            .collect(),
        raw_witnesses: vec![],
    });
    tx
}
fn setup() -> (
    Box<Chain>,
    Vec<User>,
    BTreeMap<u32, ml_dsa_65::PrivateKey>,
) {
    let (mut c, att) = boot_headless_test_chain();
    let users = (300..307)
        .map(|n| User::fund(&mut c, n))
        .collect::<Vec<_>>();
    let ra = users[0].0;
    c.clear_genesis_system_ops();
    let reveal = crate::chain_kernel::derive_randao_step(&[11; 32], &c.chain_id, ra, 0).0;
    let commit = crate::chain_kernel::compute_randao_commit(&c.chain_id, ra, 0, &reveal);
    c.accounts.get_mut(&ra).unwrap().set_randao_commit(commit);
    c.beacon_window_blocks = 0;
    c.beacon_window_slots = 0;
    c.genesis_unix_ms = NOW * 1000;
    c.last_block_timestamp_ms = c.genesis_unix_ms;
    let (pk, _) = ml_dsa_65::KG::keygen_from_seed(&[55; 32]);
    c.ica_transcript.pk_bytes = pk.into_bytes();
    c.ica_ski = compute_ski_20(&c.ica_transcript.pk_bytes);
    let slot = ThresholdKeySlot::Ica;
    c.committee_epochs.insert(
        slot,
        CommitteeEpochState {
            key_slot: slot,
            epoch: 1,
            threshold: 2,
            public_key_bytes: c.ica_transcript.pk_bytes.to_vec().into(),
            members: (1..=3).map(|i| (i, users[i as usize + 1].0)).collect(),
            share_commitments: (1..=3).map(|i| (i, [i as u8; 32].into())).collect(),
            transport_keys: Default::default(),
            pending_reshare: None,
            pairwise_seed_commitments: Default::default(),
            pair_versions: Default::default(),
            active_signing_disputes: Default::default(),
        },
    );
    c.threshold_accounting.signed_genesis = true;
    c.threshold_accounting.ceremonies.insert(
        slot,
        crate::threshold::CeremonyState {
            active_epoch: 1,
            sequence: 1,
            passed_rotation: None,
        },
    );
    let mut s = c.export_ledger_snapshot();
    s.schedule_records(1).unwrap();
    s.schedule_records_q1(1).unwrap();
    s.schedule_records_q2(1, false).unwrap();
    let council = std::array::from_fn(|i| users[i + 2].0);
    let mut broken = authority(ra);
    broken.body.accredited_countries_iso2.push((*b"US").into());
    assert!(s.schedule_records_q3(1, ra, council, &[broken], &[]).is_err());
    assert!(s.app_rows.is_empty());
    s.schedule_records_q3(
        1,
        ra,
        council,
        &[authority(ra)],
        &[AuditGrant {
            ra_slug: SLUG.into(),
            auditor: users[1].0,
            expires_at_unix_ms: 0,
        }],
    )
    .unwrap();
    assert_eq!(s.app_rows.len(), 4);
    let mut combined = s.clone();
    combined
        .schedule_records_q4(1, ra, council, "https://id.example.test")
        .unwrap();
    assert_eq!(combined.records.unwrap().q4.unwrap().instance_id, 3);
    let mut other = boot_headless_replica_from(&c);
    other.restore_ledger_snapshot(combined).unwrap();
    assert!(s
        .schedule_records_q3(1, ra, council, &[authority(ra)], &[])
        .is_err());
    c.restore_ledger_snapshot(s).unwrap();
    assert_eq!(
        c.accounts[&ra].locked_storage_gas,
        c.records_economics().unwrap().locked_storage_gas_supply
    );
    (c, users, att)
}

fn create_request(ra: &User) -> RecordRequest {
    with_grant(ra.request(
        ORG_CLAIMS,
        0,
        RecordAction::CreateAppCollection {
            mutation_mode: MutationMode::RevocableClaim,
            bond_mode: BondAccountingMode::CollectionVault,
            vault_bond_gas: 100,
            org_template: Some(OrgTemplate::new(SLUG.into())),
        },
    ))
}
fn claim_request(ra: &User, corp: &User, tier: u64, expiry: u64) -> RecordRequest {
    let value = dn(tier)
        .claim(
            vec![tier as u8; 16].into(),
            0,
            corp.0,
            tier,
            [3; 32],
            expiry,
        )
        .unwrap();
    with_grant(ra.request(ORG_CLAIMS, 3, RecordAction::PutAppRecord { value }))
}
fn reference(c: &Chain, ra: &User, tier: u64) -> OrgClaimInputRef {
    let org_claims = ra
        .request(ORG_CLAIMS, 3, RecordAction::DeleteAppCollection)
        .target;
    let key = vec![tier as u8; 16];
    let Some(AppValue::Record(r)) = c.app_row(&org_claims.record_key(FORMAL_SLOT, &key).unwrap())
    else {
        panic!()
    };
    OrgClaimInputRef {
        ra_slug: SLUG.into(),
        org_claims,
        accreditation_ref: accreditation_ref(),
        claim_key: key.into(),
        claim_seq_no: 1,
        tier_code: tier,
        claim_digest: claim_digest(&r.record).unwrap(),
    }
}

#[test]
fn records_q3_genesis_template_and_revocations() {
    let (mut c, u, _) = setup();
    let (ra, corp) = (&u[0], &u[1]);
    let snap = c.export_ledger_snapshot();
    let mut rogue = snap.clone();
    rogue.app_rows.pop();
    assert!(c.restore_ledger_snapshot(rogue).is_err());
    let mut standard = create_request(ra);
    if let RecordAction::CreateAppCollection { org_template, .. } = &mut standard.action {
        *org_template = None;
    }
    let tx = ra.sign(&c, 1, standard);
    step(&mut c, vec![tx]).unwrap();
    let desc = ra
        .request(ORG_CLAIMS, 3, RecordAction::DeleteAppCollection)
        .target;
    let policy = OrgTemplate::new(SLUG.into()).policy(ra.0).unwrap();
    let tx = ra.sign(
        &c,
        2,
        ra.request(
            ORG_CLAIMS,
            3,
            RecordAction::UpdateAppPolicy {
                policy: policy.clone(),
            },
        ),
    );
    step(&mut c, vec![tx]).unwrap();
    let Some(AppValue::Collection(row)) = c.app_row(&desc.key().unwrap()) else {
        panic!()
    };
    assert!(row.spec.org_template().is_err());
    c.restore_ledger_snapshot(snap).unwrap();
    let mut replica = boot_headless_replica_from(&c);
    replica
        .restore_ledger_snapshot(c.export_ledger_snapshot())
        .unwrap();
    let tx = ra.sign(&c, 1, create_request(ra));
    replay(&mut c, &mut replica, vec![tx]);
    let tx = ra.sign(
        &c,
        2,
        ra.request(ORG_CLAIMS, 3, RecordAction::UpdateAppPolicy { policy }),
    );
    assert!(step(&mut c, vec![tx]).is_err());
    let expiry = (NOW + 50_000) * 1000;
    let root = c.v8_state_root();
    let put = claim_request(ra, corp, 2, expiry);
    let tx = ra.sign(&c, 2, put.clone());
    assert!(step(&mut c, vec![tx]).is_err());
    let mut abroad = put.clone();
    let mut bad = dn(2);
    bad.jurisdiction_country_iso2 = Some((*b"CA").into());
    if let RecordAction::PutAppRecord { value } = &mut abroad.action {
        value.body = cbor2::to_canonical_vec(&bad).unwrap().into();
    }
    for req in [abroad, claim_request(ra, corp, 2, expiry + ORG_MAX_TTL_MS)] {
        let tx = approve(ra, &c, 2, req, &[corp]);
        assert!(step(&mut c, vec![tx]).is_err());
        assert_eq!(root, c.v8_state_root());
    }
    let good = approve(ra, &c, 2, put, &[corp]);
    replay(&mut c, &mut replica, vec![good]);
    let claim = reference(&c, ra, 2);
    let verify = |r: &OrgClaimInputRef, c: &Chain| {
        r.resolve(corp.0, c.height, c.last_block_timestamp_ms, |k| {
            c.app_row(k).cloned().ok_or("missing".into())
        })
    };
    verify(&claim, &c).unwrap();
    for field in 0..4 {
        let mut old = claim.clone();
        match field {
            0 => old.org_claims.expected_instance_id += 1,
            1 => old.claim_seq_no += 1,
            2 => old.org_claims.expected_policy_seq += 1,
            _ => old.accreditation_ref.expected_instance_id += 1,
        }
        assert!(verify(&old, &c).is_err());
    }
    let revoke = RecordAction::RevokeAppRecord {
        record_key: SLUG.as_bytes().to_vec().into(),
        expected_seq_no: 1,
        reason_code: 1,
    };
    let mut req = ra.request(ACCREDITATIONS, 1, revoke);
    req.target = accreditation_ref();
    req.max_debit_gas = 0;
    let insufficient = approve(&u[2], &c, 1, req.clone(), &[&u[3]]);
    assert!(step(&mut c, vec![insufficient]).is_err());
    let tx = approve(&u[2], &c, 1, req, &[&u[3], &u[4]]);
    let before = c.accounts[&u[2].0].total_gas();
    replay(&mut c, &mut replica, vec![tx]);
    assert_eq!(before, c.accounts[&u[2].0].total_gas());
    assert!(verify(&claim, &c).is_err());
    c.restore_ledger_snapshot(c.export_ledger_snapshot())
        .unwrap();
    let audit = audit_access_ref();
    let scope = crate::pq_tkd::TkdIdentityScope::from(audit.clone());
    let tag = scope.canonical_scope_for_chain(&c.chain_id);
    assert_eq!(
        crate::pq_tkd::TkdIdentityScope::parse_app_scope(&c.chain_id, &tag).unwrap(),
        Some(scope.clone())
    );
    let deps = [audit
        .record_key(FORMAL_SLOT, format!("{SLUG}:{}", corp.0).as_bytes())
        .unwrap()
        .into()];
    for (caller, sub, ok) in [
        (corp.0, "test-ra/report", true),
        (corp.0, "another/report", false),
        (ra.0, "test-ra/report", false),
    ] {
        let app = AppDerivation::new(&scope, caller, sub, &deps).unwrap();
        assert_eq!(
            app.authorize(
                c.last_block_timestamp_ms,
                |k| Ok(c.app_row(k).cloned()),
                |_| Ok(None)
            )
            .is_ok(),
            ok
        );
        assert!(app
            .check_route(c.records_economics(), c.height, None, true)
            .is_err());
    }
}

fn csr(names: &[Vec<u8>], cn: &str) -> Vec<u8> {
    let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&[33; 32]);
    let requested = DistinguishedName {
        country: "DE".into(),
        organization: "UNTRUSTED CSR".into(),
        common_name: cn.into(),
    };
    let san = der_seq(&[der_oid(OID_EXT_SAN), der_octet_string(&der_seq(names))]);
    let ext = der_seq(&[
        der_oid(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 9, 14]),
        der_set(&[der_seq(&[san])]),
    ]);
    let info = der_seq(&[
        der_uint_u64(0),
        requested.to_der(),
        encode_spki_ml_dsa_65(&pk.into_bytes()),
        der_tlv(0xa0, &ext),
    ]);
    let sig = sk.try_sign_with_seed(&[3; 32], &info, b"").unwrap();
    der_seq(&[info, alg_id_ml_dsa_65(), der_bit_string(&sig, 0)])
}

/// Optional isolated export of the real queued TBS bytes. Only this test
/// harness holds the fixture CA keys. No production or devnet key files.
fn export_fixture(issuer: &DistinguishedName, name: &str, tbs: &[u8]) {
    let Some(out) = std::env::var_os("RTA_Q3_CERT_DIR") else {
        return;
    };
    let dir = std::path::Path::new(&out);
    std::fs::create_dir_all(dir).unwrap();
    let write = |file: &str, tbs: &[u8], key: &ml_dsa_65::PrivateKey| {
        let sig = key.try_sign_with_seed(&[23; 32], tbs, b"").unwrap();
        let pem = to_pem("CERTIFICATE", &assemble_x509_certificate_der(tbs, &sig));
        std::fs::write(dir.join(format!("{file}.pem")), pem).unwrap();
    };
    let (root_pk, root_sk) = ml_dsa_65::KG::keygen_from_seed(&[54; 32]);
    let (ica_pk, ica_sk) = ml_dsa_65::KG::keygen_from_seed(&[55; 32]);
    let root_dn = DistinguishedName {
        country: "US".into(),
        organization: "Test Only".into(),
        common_name: "Rootance Org Test Root".into(),
    };
    let mut params = TbsCertParams {
        serial_be: vec![1; 16],
        issuer: root_dn.clone(),
        subject: root_dn,
        not_before_utc: format_x509_time_from_unix(NOW - 86_400),
        not_after_utc: format_x509_time_from_unix(NOW + 400 * 86_400),
        subject_pk: root_pk.clone().into_bytes(),
        issuer_ski: compute_ski_20(&root_pk.into_bytes()),
        profile: CertProfile::RootCa { path_len: 1 },
        dns_sans: vec![],
        uri_sans: vec![],
        email_sans: vec![],
        crl_dp_url: None,
        ca_issuers_url: None,
    };
    write("root", &build_tbs_certificate_der(&params), &root_sk);
    params.serial_be = vec![2; 16];
    params.subject = issuer.clone();
    params.subject_pk = ica_pk.into_bytes();
    params.profile = CertProfile::IntermediateCa { path_len: 0 };
    write("issuer", &build_tbs_certificate_der(&params), &root_sk);
    write(name, tbs, &ica_sk);
}

#[test]
fn records_q3_subject_and_window_vectors() {
    assert!(is_valid_rfc5280_printable_string("AZ09 '()+,-./:=?"));
    assert!(!is_valid_rfc5280_printable_string("abc@"));
    assert!(validate_iso17442_lei(LEI).is_ok());
    let mut invalid = *LEI;
    invalid[19] = b'3';
    assert!(validate_iso17442_lei(&invalid).is_err());
    for tier in [0, 3, 16] {
        assert!(dn(1).validate(tier).is_err())
    }
    for (tier, mut bad) in [(2, dn(2)), (8, dn(8)), (1, dn(1)), (4, dn(4))] {
        match tier {
            2 => bad.registration_number = None,
            8 => bad.lei = None,
            1 => bad.locality_name = Some("bad\nvalue".into()),
            _ => bad.registration_number = Some("bad@".into()),
        }
        assert!(bad.validate(tier).is_err());
    }
    assert!(leaf_validity_window_clamped(NOW, 7, Some(NOW + 3599)).is_err());
    assert_eq!(
        leaf_validity_window_clamped(NOW, 7, Some(NOW + 3600))
            .unwrap()
            .1,
        NOW + 3600
    );
    assert!(leaf_validity_window_clamped(NOW, 44, None).is_err());
    for days in [7, 45, 90] {
        let (nb, na, _, _) = leaf_validity_window_clamped(NOW, days, None).unwrap();
        assert_eq!((nb, na), (NOW - 300, NOW - 300 + days as u64 * 86400 - 1));
    }
}

#[test]
fn records_q3_signed_orders_independent_tbs_and_pruned_replay() {
    let (mut c, u, att) = setup();
    let (ra, corp) = (&u[0], &u[1]);
    let create = ra.sign(&c, 1, create_request(ra));
    step(&mut c, vec![create]).unwrap();
    let mut txs = vec![];
    for (i, tier) in [1, 2, 4, 8].into_iter().enumerate() {
        let expiry = if tier == 2 {
            (NOW + 10_000) * 1000 + 999
        } else {
            (NOW + 200 * 86_400) * 1000
        };
        txs.push(approve(
            ra,
            &c,
            i as u64 + 2,
            claim_request(ra, corp, tier, expiry),
            &[corp],
        ));
    }
    step(&mut c, txs).unwrap();
    let mut replica = boot_headless_replica_from(&c);
    replica
        .restore_ledger_snapshot(c.export_ledger_snapshot())
        .unwrap();
    let (pk, _) = ml_dsa_65::KG::keygen_from_seed(&[33; 32]);
    let spki = Sha256::digest(encode_spki_ml_dsa_65(&pk.into_bytes())).into();
    let evidence = |name: &str, nonce, checked, count| {
        (1..=count)
            .map(|i| {
                DAcmeReplicaAttestation::sign_bound_at(
                    i,
                    name.into(),
                    true,
                    true,
                    spki,
                    corp.0,
                    1,
                    200,
                    nonce,
                    checked,
                    &att[&i],
                )
            })
            .collect::<Vec<_>>()
    };
    for (i, (tier, name)) in [
        (1, "ov-tls-7d"),
        (2, "ev-tls-45d"),
        (4, "ov-code-signing"),
        (8, "vlei-agent-mtls"),
    ]
    .into_iter()
    .enumerate()
    {
        let claim = reference(&c, ra, tier);
        let nonce = i as u64 + 1;
        let cn = match tier {
            1 => "ov.example".to_owned(),
            2 => "ev.example".to_owned(),
            4 => format!("rta://{}/release", corp.0),
            _ => format!("urn:lei:{}", std::str::from_utf8(LEI).unwrap()),
        };
        let mut names = vec![der_tlv(if tier < 4 { 0x82 } else { 0x86 }, cn.as_bytes())];
        let mut atts = if tier < 4 {
            evidence(&cn, nonce, NOW, 9)
        } else {
            vec![]
        };
        if tier == 1 {
            names.push(der_tlv(0x82, b"second.example"));
            atts.extend(evidence("second.example", 51, NOW, 9));
        }
        let csr_der = csr(&names, &cn);
        let quote = c
            .next_block_gas_quote()
            .unwrap()
            .threshold_x509(organization_shortlived(name).unwrap());
        let payload =
            organization_request_from_csr(name, claim.clone(), &csr_der, atts.clone(), quote)
                .unwrap();
        for bad in [quote - 1, quote * crate::chain_kernel::X509_MAX_SURGE_MULTIPLIER + 1] {
            assert!(
                organization_request_from_csr(name, claim.clone(), &csr_der, atts.clone(), bad)
                    .unwrap_err()
                    .contains("max_gas")
            );
        }
        let request = |p| {
            sign_passkey_tx_for_chain(
                &replica.chain_id,
                corp.0,
                "k",
                nonce,
                p,
                Some(&corp.1),
                None,
            )
        };
        let good = request(payload.clone());
        let (canon, wit) = good.split_witness();
        assert_eq!(canon.tx_id(), good.signing_digest());
        assert_eq!(canon.reattach_witness(&wit).unwrap(), good);
        let before = c.v8_state_root();
        for case in 0..4 {
            let mut bad = payload.clone();
            let SystemPrimitivePayload::RequestThresholdX509Cert {
                org_claim_ref,
                shortlived,
                validity_days_override,
                uri_sans,
                dacme_attestations,
                common_name,
                ..
            } = &mut bad
            else {
                unreachable!()
            };
            match case {
                0 => *shortlived = !*shortlived,
                1 => *validity_days_override = Some(44),
                2 => org_claim_ref.as_mut().unwrap().claim_seq_no += 1,
                _ if tier == 1 => {
                    dacme_attestations.pop();
                }
                _ if tier == 2 => *dacme_attestations = evidence(&cn, nonce, NOW - 28_801, 9),
                _ => {
                    *common_name = format!("rta://{}/unauthorized", ra.0);
                    *uri_sans = vec![common_name.clone()]
                }
            }
            let bad = request(bad);
            assert_ne!(good.signing_digest(), bad.signing_digest());
            assert!(step(&mut c, vec![bad]).is_err());
            assert_eq!(before, c.v8_state_root());
        }
        let balance = c.accounts[&corp.0].total_gas();
        replay(&mut c, &mut replica, vec![good]);
        let QueuedThresholdSyscall::ThresholdX509Sign {
            execution: Some(e),
            tbs_der,
            paid_gas,
            ..
        } = c.pending_syscalls.last().unwrap()
        else {
            panic!()
        };
        let spec = e.spec.as_ref().unwrap();
        assert_eq!(*paid_gas, if tier == 4 { 120 } else { 80 });
        assert_eq!(c.accounts[&corp.0].total_gas(), balance - *paid_gas);
        assert_eq!(spec.org_claim_ref.as_ref().unwrap().input(), claim);
        assert_eq!(
            crate::orders::build_canonical_order_tbs_v2(&e.context, spec).unwrap(),
            **tbs_der
        );
        assert!(!tbs_der.windows(13).any(|w| w == b"UNTRUSTED CSR"));
        assert!(tbs_der.windows(13).any(|w| w == b"Rootance Labs"));
        if tier == 2 {
            assert_eq!(spec.registration.expires_at_unix_secs, NOW + 10_000)
        }
        let mut forged = spec.clone();
        forged
            .org_claim_ref
            .as_mut()
            .unwrap()
            .verified_dn
            .organization_name = "wrong".into();
        assert!(crate::orders::build_canonical_order_tbs_v2(&e.context, &forged).is_err());
        export_fixture(&c.ica_dn, name, tbs_der);
    }
    let saved = c.export_ledger_snapshot();
    c.restore_ledger_snapshot(
        from_compact_slice(&to_canonical_compact_vec(&saved).unwrap()).unwrap(),
    )
    .unwrap();
    // A signed genesis also schedules an independent, unpaid ICA CRL.
    let pending = |chain: &Chain| {
        chain
            .pending_syscalls
            .iter()
            .filter(|call| {
                call.execution()
                    .and_then(|e| e.spec.as_ref())
                    .is_some_and(|spec| spec.org_claim_ref.is_some())
            })
            .count()
    };
    assert_eq!(pending(&c), 4);
    assert!(c
        .pending_syscalls
        .iter()
        .any(|call| call.execution().is_some_and(|e| e.crl.is_some())));
    let mut revoke = ra.request(
        ORG_CLAIMS,
        3,
        RecordAction::RevokeAppRecord {
            record_key: vec![2; 16].into(),
            expected_seq_no: 1,
            reason_code: 1,
        },
    );
    revoke.max_debit_gas = 0;
    let tx = corp.sign(&c, 5, revoke);
    let gas = c.accounts[&corp.0].total_gas();
    replay(&mut c, &mut replica, vec![tx]);
    assert_eq!(pending(&c), 3);
    assert_eq!(c.accounts[&corp.0].total_gas(), gas + 80);
    let mut r = ra.request(
        ACCREDITATIONS,
        1,
        RecordAction::RevokeAppRecord {
            record_key: SLUG.as_bytes().to_vec().into(),
            expected_seq_no: 1,
            reason_code: 1,
        },
    );
    r.target = accreditation_ref();
    let tx = approve(&u[2], &c, 1, r, &[&u[4], &u[6]]);
    replay(&mut c, &mut replica, vec![tx]);
    assert_eq!(pending(&c), 0);
    assert!(c
        .pending_syscalls
        .iter()
        .all(|call| call.execution().is_some_and(|e| e.crl.is_some())));
    assert_eq!(c.accounts[&corp.0].total_gas(), 500);
}

#[test]
fn records_q3_swept_key_and_recreated_table_do_not_rebind() {
    let (mut c, u, _) = setup();
    let (ra, corp) = (&u[0], &u[1]);
    let create = ra.sign(&c, 1, create_request(ra));
    let put = approve(
        ra,
        &c,
        2,
        claim_request(ra, corp, 1, (NOW + 3) * 1000),
        &[corp],
    );
    step(&mut c, vec![create, put]).unwrap();
    let original = reference(&c, ra, 1);
    let sweep = |c: &Chain, n| {
        ra.sign(
            c,
            n,
            ra.request(
                ORG_CLAIMS,
                3,
                RecordAction::DeleteOrSweepAppRecord {
                    record_key: original.claim_key.clone(),
                    expected_seq_no: 1,
                },
            ),
        )
    };
    let clear = sweep(&c, 3);
    let replace = approve(
        ra,
        &c,
        4,
        claim_request(ra, corp, 1, (NOW + 5) * 1000),
        &[corp],
    );
    step(&mut c, vec![clear, replace]).unwrap();
    let new = reference(&c, ra, 1);
    assert_eq!(new.claim_seq_no, original.claim_seq_no);
    assert_ne!(new.claim_digest, original.claim_digest);
    assert!(original
        .resolve(corp.0, c.height, c.last_block_timestamp_ms, |k| c
            .app_row(k)
            .cloned()
            .ok_or("missing".into()))
        .is_err());
    let txs = vec![
        sweep(&c, 5),
        ra.sign(
            &c,
            6,
            ra.request(
                ORG_CLAIMS,
                3,
                RecordAction::ManageCollectionBond {
                    amount: 100,
                    withdraw: true,
                },
            ),
        ),
        ra.sign(
            &c,
            7,
            ra.request(ORG_CLAIMS, 3, RecordAction::DeleteAppCollection),
        ),
        ra.sign(&c, 8, create_request(ra)),
    ];
    step(&mut c, txs).unwrap();
    let Some(AppValue::Collection(rebuilt)) = c.app_row(&new.org_claims.key().unwrap()) else {
        panic!()
    };
    assert_eq!(rebuilt.spec.instance_id, 4);
    assert_eq!(rebuilt.spec.active_record_count, 0);
    let stale = approve(
        ra,
        &c,
        9,
        claim_request(ra, corp, 1, (NOW + 9000) * 1000),
        &[corp],
    );
    assert!(step(&mut c, vec![stale])
        .unwrap_err()
        .contains("stale record reference"));
}
