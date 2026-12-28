use super::*;
use crate::chain_kernel::{
    account_registration_pop_digest, validate_credential_addition, validate_passkey_credential,
    PasskeyCredential,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use fips204::traits::KeyGen;
use p256::ecdsa::{signature::Signer as _, Signature, SigningKey};
use serde_bytes::{ByteArray, ByteBuf};
use SystemPrimitivePayload as P;
const ORIGIN: &str = "https://id.example.test";

struct Device {
    cred: PasskeyCredential,
    es: SigningKey,
    pq: ml_dsa_65::PrivateKey,
}
impl Device {
    fn new(seed: u8) -> Self {
        let es = SigningKey::from_slice(&[seed; 32]).unwrap();
        let (pk, pq) = ml_dsa_65::KG::keygen_from_seed(&[seed; 32]);
        let rp: [u8; 32] = Sha256::digest(b"id.example.test").into();
        let mut key = es.verifying_key().to_sec1_point(true).as_bytes().to_vec();
        key.extend(pk.into_bytes());
        key.extend(rp);
        Self {
            es,
            pq,
            cred: PasskeyCredential {
                alg: CosePasskeyAlg::HybridBiometricPq,
                public_key_bytes: key.into(),
                cred_id: "k".into(),
                webauthn_rp_id_sha256: Some(rp.into()),
            },
        }
    }
    fn proof(
        &self,
        role: &[u8],
        digest: &[u8; 32],
        origin: &str,
        flags: u8,
        extra: &str,
    ) -> WebAuthnAssertion {
        let challenge = self.cred.challenge(role, digest, 0).unwrap();
        let mut data = self.cred.webauthn_rp_id_sha256.unwrap().to_vec();
        data.extend([flags, 0, 0, 0, 0]);
        let json = format!(
            r#"{{"type":"webauthn.get","challenge":"{}","origin":"{}","extra":true{}}}"#,
            URL_SAFE_NO_PAD.encode(challenge),
            origin,
            extra
        );
        let mut msg = data.clone();
        msg.extend(Sha256::digest(json.as_bytes()));
        let sig: Signature = self.es.sign(&msg);
        WebAuthnAssertion {
            authenticator_data: data.into(),
            client_data_json: json.into_bytes().into(),
            signature_der: sig.to_der().as_bytes().to_vec().into(),
            pq_signature: self.cred.alg.is_pq().then(|| {
                self.pq
                    .try_sign_with_seed(&[5; 32], &challenge, role)
                    .unwrap()
                    .to_vec()
                    .into()
            }),
        }
    }
    fn sign(&self, role: &[u8], digest: &[u8; 32]) -> ByteBuf {
        wire(&self.proof(role, digest, ORIGIN, 5, ""))
    }
}
fn wire(value: &impl serde::Serialize) -> ByteBuf {
    cbor2::to_canonical_vec(value).unwrap().into()
}
fn tx(c: &Chain, u: &User, payload: P) -> SignedPasskeyTx {
    sign_passkey_tx_for_chain(
        &c.chain_id,
        u.0,
        "k",
        c.accounts[&u.0].tx_nonce + 1,
        payload,
        Some(&u.1),
        None,
    )
}
fn setup() -> (Box<Chain>, Vec<User>) {
    let (mut c, _) = boot_headless_test_chain();
    let users = (600..607)
        .map(|i| User::fund(&mut c, i))
        .collect::<Vec<_>>();
    c.clear_genesis_system_ops();
    c.beacon_window_blocks = 0;
    c.beacon_window_slots = 0;
    c.genesis_unix_ms = 1_750_000_000_000;
    c.last_block_timestamp_ms = c.genesis_unix_ms;
    let mut s = c.export_ledger_snapshot();
    s.schedule_records(1).unwrap();
    s.schedule_records_q1(1).unwrap();
    s.schedule_records_q2(1, false).unwrap();
    let ids = std::array::from_fn(|i| users[i].0);
    assert!(s
        .schedule_records_q4(1, ids[0], ids, "http://id.example.test")
        .is_err());
    assert!(s.schedule_records_q4(1, ids[0], [ids[1]; 5], ORIGIN).is_err());
    s.schedule_records_q4(1, ids[0], ids, ORIGIN).unwrap();
    c.restore_ledger_snapshot(s).unwrap();
    (c, users)
}
fn replica(c: &Chain) -> Box<Chain> {
    let mut r = boot_headless_replica_from(c);
    let bytes = to_canonical_compact_vec(&c.export_ledger_snapshot()).unwrap();
    r.restore_ledger_snapshot(from_compact_slice(&bytes).unwrap())
        .unwrap();
    assert_eq!(c.v8_state_root(), r.v8_state_root());
    r
}
fn at(
    c: &mut Chain,
    now: u64,
    txs: Vec<SignedPasskeyTx>,
) -> Result<crate::block::FinalizedPublicBlock, String> {
    let h = c.height + 1;
    let randao = c
        .accounts
        .get(&PROPOSER)
        .map(|_| headless_gateway_randao(c));
    c.execute_simplex_block_with_randao(PROPOSER, h, now, h, [0x55; 32], randao, vec![], txs)
}
fn set_guard(g: Option<AccountId>, r: Option<GuardianPolicyRef>) -> P {
    P::SetGuardianRecovery {
        guardian_account: g,
        guardian_policy_ref: r,
    }
}
fn stage(c: &Chain, t: AccountId, guardian: &User, d: &Device) -> SignedPasskeyTx {
    let a = &c.accounts[&t];
    let mut request = tx(
        c,
        guardian,
        P::StageAccountRecovery {
            recovery: Box::new(RecoveryRequest {
                target: t,
                target_key_epoch: a.key_epoch,
                guardian_account: a.guardian_account(),
                policy_ref: a.guardian_policy_ref(),
                proposed_credentials: vec![d.cred.clone()],
                enable_pq_lock: true,
                projection: Default::default(),
            }),
        },
    );
    request.record_witness = Some(RecordAuthWitnessBundle {
        recovery_pops: vec![d.sign(POP_CONTEXT, &request.signing_digest())],
        ..Default::default()
    });
    request
}
fn pq_signature(u: &User, tx: &SignedPasskeyTx) -> ByteBuf {
    u.1.try_sign_with_seed(&[7; 32], &tx.signing_digest(), ACCOUNT_SIGNATURE_CONTEXT)
        .unwrap()
        .to_vec()
        .into()
}

#[test]
fn records_q4_hybrid_registration_addition_and_webauthn() {
    let (mut c, u) = setup();
    let d = Device::new(7);
    let alg = d.cred.alg;
    let account = derive_account_id(alg, &d.cred.public_key_bytes, 0);
    let digest = account_registration_pop_digest(&c.chain_id, account, 0, "k", true);
    let pop = d.sign(REGISTER_CONTEXT, &digest);
    let register = |initial_pop| {
        tx(
            &c,
            &u[0],
            P::RegisterAccount {
                new_account_id: account,
                initial_cred: d.cred.clone(),
                derivation_nonce: 0,
                initial_pop,
                pq_lock: true,
                initial_bond_urta: 0,
                initial_liquid_urta: 0,
            },
        )
    };
    let admission = ChainAuthSnapshot::from_chain(&c);
    let good = register(pop.clone());
    admission.verify_mempool_tx_admission(&good).unwrap();
    let mut missing = d.proof(REGISTER_CONTEXT, &digest, ORIGIN, 5, "");
    missing.pq_signature = None;
    let mut other = missing.clone();
    other.pq_signature = Some(vec![0; 3309].into());
    let mut invalid = d.proof(REGISTER_CONTEXT, &digest, ORIGIN, 5, "");
    invalid.signature_der[0] ^= 1;
    let mut wrong_rp = d.proof(REGISTER_CONTEXT, &digest, ORIGIN, 5, "");
    wrong_rp.authenticator_data[0] ^= 1;
    for a in [
        missing,
        other,
        invalid,
        wrong_rp,
        d.proof(
            REGISTER_CONTEXT,
            &digest,
            "https://other.example.test",
            5,
            "",
        ),
        d.proof(REGISTER_CONTEXT, &digest, ORIGIN, 1, ""),
        d.proof(REGISTER_CONTEXT, &digest, ORIGIN, 4, ""),
        d.proof(
            REGISTER_CONTEXT,
            &digest,
            ORIGIN,
            5,
            r#","origin":"https://id.example.test""#,
        ),
        d.proof(
            REGISTER_CONTEXT,
            &digest,
            ORIGIN,
            5,
            r#","crossOrigin":true"#,
        ),
        d.proof(PRIMARY_CONTEXT, &digest, ORIGIN, 5, ""),
    ] {
        assert!(admission
            .verify_mempool_tx_admission(&register(wire(&a)))
            .is_err());
    }
    let mut r = replica(&c);
    replay(&mut c, &mut r, vec![good]);
    let a = &c.accounts[&account];
    let repr = crate::stable_codec::AccountStateRepr::for_store(a);
    assert_eq!(repr.credentials["k"].alg, -65570);
    assert_eq!(a.total_gas(), 0);
    assert!(d.cred.to_cose_key_cbor().is_err());
    let mut bad = d.cred.clone();
    bad.webauthn_rp_id_sha256 = Some([1; 32].into());
    assert!(validate_passkey_credential(&bad).is_err());
    for range in [0..33, 33..1985] {
        let mut second = Device::new(13).cred;
        second.cred_id = "new".into();
        second.public_key_bytes[range.clone()].copy_from_slice(&d.cred.public_key_bytes[range]);
        assert!(validate_credential_addition(a, &second, false).is_err());
    }
    let mut cred = d.cred.clone();
    cred.cred_id = "extra".into();
    let mut extra = Device::new(7);
    extra.cred = cred.clone();
    let mut add = tx(
        &c,
        &u[6],
        P::RotateOrAddPasskey {
            new_cred: cred,
            enable_pq_lock: true,
        },
    );
    assert!(step(&mut c, vec![add.clone()]).is_err());
    add.record_witness = Some(RecordAuthWitnessBundle {
        recovery_pops: vec![extra.sign(POP_CONTEXT, &add.signing_digest())],
        ..Default::default()
    });
    let revoke = sign_passkey_tx_for_chain(
        &c.chain_id,
        u[6].0,
        "k",
        2,
        P::RevokePasskey {
            cred_id: "k".into(),
        },
        Some(&u[6].1),
        None,
    );
    replay(&mut c, &mut r, vec![add, revoke]);
    assert_eq!(c.accounts[&u[6].0].credentials.len(), 1);
    replica(&c);
}

#[test]
fn records_q4_all_devices_lost_veto_freeze_execute_and_pruned_replay() {
    let (mut c, u) = setup();
    let (owner, guardian, payer) = (&u[6], &u[5], &u[4]);
    let d = Device::new(13);
    let bind = tx(&c, owner, set_guard(Some(guardian.0), None));
    step(&mut c, vec![bind]).unwrap();
    let first = stage(&c, owner.0, guardian, &d);
    let veto = P::VetoAccountRecovery {
        recovery_id: first.signing_digest().into(),
    };
    let mut missing = first.clone();
    missing.record_witness = None;
    assert!(step(&mut c, vec![missing]).is_err());
    let wrong = stage(&c, owner.0, payer, &d);
    assert!(step(&mut c, vec![wrong]).is_err());
    let mut r = replica(&c);
    replay(&mut c, &mut r, vec![first]);
    let gas = c.accounts[&owner.0].total_gas();
    let veto = tx(&c, owner, veto);
    replay(&mut c, &mut r, vec![veto]);
    assert_eq!(c.accounts[&owner.0].total_gas(), gas);
    let freeze = c.accounts[&owner.0].recovery_frozen_until_unix_ms();
    assert_eq!(freeze, c.last_block_timestamp_ms + RECOVERY_FREEZE_MS);
    let second = stage(&c, owner.0, guardian, &d);
    let (canonical, w) = second.split_witness();
    assert_eq!(canonical.reattach_witness(&w).unwrap(), second);
    let id: ByteArray<32> = second.signing_digest().into();
    assert!(at(&mut c, freeze - 1, vec![second.clone()]).is_err());
    at(&mut c, freeze, vec![second]).unwrap();
    let after = c.accounts[&owner.0]
        .pending_recovery()
        .unwrap()
        .executable_after_unix_ms;
    assert_eq!(after, freeze + RECOVERY_DELAY_MS);
    let mut c = replica(&c);
    let duplicate = stage(&c, owner.0, guardian, &d);
    assert!(step(&mut c, vec![duplicate]).is_err());
    let execute = tx(
        &c,
        payer,
        P::ExecuteAccountRecovery {
            recovery_target: owner.0,
            recovery_id: id,
        },
    );
    assert!(at(&mut c, after - 1, vec![execute.clone()]).is_err());
    let late = tx(&c, owner, P::VetoAccountRecovery { recovery_id: id });
    assert!(at(&mut c, after, vec![late]).is_err());
    at(&mut c, after - 2000, vec![]).unwrap();
    let mut r = replica(&c);
    // The parallel preverification path starts at four inputs. Verify that
    // the prior valid signature cannot survive a preceding recovery.
    let first = tx(&c, &u[1], set_guard(None, None));
    let last = tx(&c, &u[2], set_guard(None, None));
    let old = tx(&c, owner, set_guard(None, None));
    ChainAuthSnapshot::from_chain(&c)
        .verify_mempool_tx_admission(&old)
        .unwrap();
    let root = c.v8_state_root();
    assert!(step(
        &mut c,
        vec![first.clone(), execute.clone(), old.clone(), last.clone()]
    )
    .is_err());
    assert_eq!(root, c.v8_state_root());
    let mut req = guardian.request("after", 0, create(0));
    req.projection.co_signers.push(AccountCoSignerClaim {
        account: owner.0,
        cred_id: "k".into(),
    });
    let mut co = guardian.sign(&c, c.accounts[&guardian.0].tx_nonce + 1, req);
    co.record_witness = Some(RecordAuthWitnessBundle {
        co_signatures: vec![pq_signature(owner, &co)],
        ..Default::default()
    });
    ChainAuthSnapshot::from_chain(&c)
        .verify_mempool_tx_admission(&co)
        .unwrap();
    assert!(step(
        &mut c,
        vec![first.clone(), execute.clone(), co.clone(), last]
    )
    .is_err());
    let digest = co.signing_digest();
    co.record_witness.as_mut().unwrap().co_signatures[0] = d.sign(ACCOUNT_SIGNATURE_CONTEXT, &digest);
    let mut new = old;
    new.signature = d.sign(PRIMARY_CONTEXT, &new.signing_digest());
    let epoch = c.accounts[&owner.0].key_epoch;
    replay(&mut c, &mut r, vec![first, execute, new, co]);
    let a = &c.accounts[&owner.0];
    assert_eq!(a.key_epoch, epoch + 2);
    assert!(a.pq_lock && a.pending_recovery().is_none());
    assert_eq!(a.credentials["k"], d.cred);
    assert_eq!(
        c.accounts[&guardian.0].total_gas(),
        500 - 4 - 5 - c.accounts[&guardian.0].locked_storage_gas
    );
    replica(&c);
}
#[test]
fn records_q4_pinned_guardian_policy_stale_version_never_executes() {
    let (mut c, u) = setup();
    let (a, g) = (&u[6], &u[5]);
    let create = a.sign(&c, 1, a.request("guard", 0, create(0)));
    let policy = |seq, who| {
        let mut r = a.request(
            "guard",
            2,
            RecordAction::UpdateAppPolicy {
                policy: CollectionPolicy {
                    write: VerifyGuard::owner(who),
                    veto: None,
                    tkd_read_guard: None,
                    revoke_or_delete: None,
                },
            },
        );
        r.target.expected_policy_seq = seq;
        r
    };
    let r = policy(1, g.0);
    let binding = GuardianPolicyRef {
        collection_key: r.target.key().unwrap().into(),
        expected_instance_id: 2,
        expected_policy_seq: 2,
    };
    let update = a.sign(&c, 2, r);
    step(&mut c, vec![create, update]).unwrap();
    let both = tx(&c, a, set_guard(Some(g.0), Some(binding)));
    assert!(step(&mut c, vec![both]).is_err());
    let bind = tx(&c, a, set_guard(None, Some(binding)));
    step(&mut c, vec![bind]).unwrap();
    let device = Device::new(11);
    let unauthorized = stage(&c, a.0, &u[4], &device);
    assert!(step(&mut c, vec![unauthorized]).is_err());
    let request = stage(&c, a.0, g, &device);
    let id = request.signing_digest().into();
    let next = a.sign(&c, 4, policy(2, u[4].0));
    step(&mut c, vec![request, next]).unwrap();
    let execute = tx(
        &c,
        g,
        P::ExecuteAccountRecovery {
            recovery_id: id,
            recovery_target: a.0,
        },
    );
    let now = c.last_block_timestamp_ms + RECOVERY_DELAY_MS;
    assert!(at(&mut c, now, vec![execute])
        .unwrap_err()
        .contains("binding"));
    let clear = tx(&c, a, set_guard(None, None));
    step(&mut c, vec![clear]).unwrap();
    assert!(c.accounts[&a.0].pending_recovery().is_none());
}

#[test]
fn records_q4_portal_release_quorum_veto_activation_and_quote() {
    let (mut c, u) = setup();
    let schedule = c.records_economics().unwrap().q4.unwrap();
    let target = schedule.releases();
    let key = ByteBuf::from(b"current".to_vec());
    let formal = target.record_key(FORMAL_SLOT, &key).unwrap();
    let candidate = target.record_key(STAGED_SLOT, &key).unwrap();
    let query = AppQuery::parse("record/sys:auth-portal/releases/63757272656e74/proof").unwrap();
    assert_eq!(
        query.state_keys().unwrap(),
        vec![target.key().unwrap(), formal, candidate]
    );
    assert!(AppQuery::parse("record/sys:auth-portal/releases/00/proof").is_err());
    let action = |a| {
        let mut r = u[0].request("releases", 1, a);
        r.target = target.clone();
        r
    };
    let publish = |c: &Chain, n: usize| {
        let value = PortalRelease {
            sequence: 1,
            assets: vec![PortalAsset {
                path: "/app.js".into(),
                sha256: <[u8; 32]>::from(Sha256::digest(b"bundle")).into(),
            }],
        }
        .record(0)
        .unwrap();
        let mut r = action(RecordAction::StageAppRecord { value });
        let mut co = u[1..n].iter().collect::<Vec<_>>();
        co.sort_by_key(|u| u.0);
        r.projection.co_signers = co
            .iter()
            .map(|u| AccountCoSignerClaim {
                account: u.0,
                cred_id: "k".into(),
            })
            .collect();
        let mut signed = u[0].sign(c, c.accounts[&u[0].0].tx_nonce + 1, r);
        signed.record_witness = Some(RecordAuthWitnessBundle {
            co_signatures: co.iter().map(|u| pq_signature(u, &signed)).collect(),
            ..Default::default()
        });
        signed
    };
    let bad = publish(&c, 2);
    assert!(step(&mut c, vec![bad]).is_err());
    let first = publish(&c, 3);
    let mut r = replica(&c);
    replay(&mut c, &mut r, vec![first]);
    assert!(c.app_row(&formal).is_none());
    let Some(AppValue::Staged(staged)) = c.app_row(&candidate) else {
        panic!()
    };
    let veto = action(RecordAction::VetoStagedAppRecord {
        record_key: key.clone(),
        candidate_id: staged.candidate.candidate_id,
    });
    let bad = u[5].sign(&c, 1, veto.clone());
    assert!(step(&mut c, vec![bad]).is_err());
    let good = u[4].sign(&c, 1, veto);
    replay(&mut c, &mut r, vec![good]);
    assert!(c.app_row(&candidate).is_none());
    let second = publish(&c, 3);
    replay(&mut c, &mut r, vec![second]);
    let Some(AppValue::Staged(staged)) = c.app_row(&candidate) else {
        panic!()
    };
    let after = staged.candidate.executable_after_unix_ms;
    assert_eq!(after, c.last_block_timestamp_ms + PORTAL_DELAY_MS);
    let activate = u[5].sign(
        &c,
        1,
        action(RecordAction::ActivateStagedAppRecord {
            record_key: key,
            candidate_id: staged.candidate.candidate_id,
        }),
    );
    assert!(at(&mut c, after - 1, vec![activate.clone()]).is_err());
    at(&mut c, after, vec![activate]).unwrap();
    assert!(c.app_row(&formal).is_some() && c.app_row(&candidate).is_none());
    // Use the same standalone anchor and three canonical proof paths as HTTP.
    let mut proof_chain = replica(&c);
    proof_chain.clock = crate::clock::ChainClock::Manual;
    proof_chain
        .produce_and_finalize_block(PROPOSER, vec![])
        .unwrap();
    let blk = proof_chain.finalized_chain.last().unwrap();
    let anchor = AppAnchor::Standalone {
        finality: Box::new(crate::light_client::StandaloneFinalityAnchor::from_chain_block(
            blk,
            &proof_chain.fast_consensus.pk,
        )),
    };
    let paths = query
        .state_keys()
        .unwrap()
        .iter()
        .map(|key| crate::records::AppProofPath::V8(proof_chain.v8_state_proof(key).unwrap()))
        .collect();
    let mut proof = AppProof { anchor, paths };
    let pin = proof_chain.fast_consensus.pk.digest();
    let trust = crate::light_client::SimplexVerifierTrust {
        pinned_validator_set_digest: Some(&pin),
        ..Default::default()
    };
    let mut assets = std::collections::BTreeMap::from([("/app.js".into(), b"bundle".to_vec())]);
    let verify = |p: &AppProof, assets: &std::collections::BTreeMap<String, Vec<u8>>, seq| {
        schedule.verify_release(p, &c.chain_id, &trust, proof_chain.height, seq, assets)
    };
    verify(&proof, &assets, 1).unwrap();
    assert!(verify(&proof, &assets, 2).is_err());
    assets.get_mut("/app.js").unwrap().push(0);
    assert!(verify(&proof, &assets, 1).is_err());
    assets.get_mut("/app.js").unwrap().pop();
    proof.paths.pop();
    assert!(verify(&proof, &assets, 1).is_err());
    let payer = &u[6];
    let requests = [
        payer.request("pq-auth-vault", 0, create(0)),
        payer.request(
            "pq-auth-vault",
            2,
            RecordAction::PutAppRecord {
                value: input(0, 400),
            },
        ),
    ];
    let q = quote_owner_inserts(
        payer.0,
        2,
        c.height + 1,
        c.last_block_timestamp_ms + 2000,
        &requests,
    )
    .unwrap();
    let txs = requests
        .into_iter()
        .enumerate()
        .map(|(i, r)| payer.sign(&c, 1 + i as u64, r))
        .collect();
    step(&mut c, txs).unwrap();
    assert_eq!(q.execution_gas, 8);
    let a = &c.accounts[&payer.0];
    assert_eq!(a.total_gas(), 500 - q.execution_gas - q.locked_gas);
    assert_eq!(a.locked_storage_gas, q.locked_gas);
    replica(&c);
}
#[test]
fn records_q4_bound_es256_raw_guard_and_inactive_rp() {
    let (mut c, u) = setup();
    let a = &u[5];
    let mut d = Device::new(17);
    d.cred.alg = CosePasskeyAlg::Es256Classical;
    d.cred.public_key_bytes.truncate(33);
    d.cred.cred_id = "raw".into();
    assert!(validate_credential_addition(&c.accounts[&a.0], &d.cred, false).is_err());
    let mut legacy = d.cred.clone();
    legacy.webauthn_rp_id_sha256 = None;
    assert!(legacy.to_cose_key_cbor().is_ok());
    // The wider integer type must not change any of the legacy map bytes.
    let mut acct = c.accounts[&a.0].clone();
    for (credential, prefix) in [
        (
            acct.credentials["k"].clone(),
            vec![0xa2, 2, 0x38, 0x30, 3, 0x59, 0x07, 0xa0],
        ),
        (legacy.clone(), vec![0xa2, 2, 0x26, 3, 0x58, 0x21]),
    ] {
        let id = credential.cred_id.clone();
        acct.credentials = std::collections::BTreeMap::from([(id.clone(), credential.clone())]);
        acct.pq_lock = credential.alg.is_pq();
        let repr = crate::stable_codec::AccountStateRepr::for_store(&acct);
        let expected = [prefix.as_slice(), credential.public_key_bytes.as_ref()].concat();
        assert_eq!(wire(&repr.credentials[&id]).as_ref(), expected);
        let restored = repr.into_account(a.0).unwrap();
        assert_eq!(restored.credentials, acct.credentials);
    }
    assert!(d.cred.to_cose_key_cbor().is_err());
    let pk = ByteArray::new(<[u8; 32]>::from(Sha256::digest(&d.cred.public_key_bytes)));
    let policy = |rp: &str| RecordAction::UpdateAppPolicy {
        policy: CollectionPolicy {
            write: VerifyGuard::new(vec![GuardNode::RawKeySigned {
                alg: d.cred.alg,
                key_source: RawKeySource::PinnedDigest { pubkey_sha256: pk },
                require_webauthn_rp_id: Some(rp.into()),
            }]),
            revoke_or_delete: None,
            veto: None,
            tkd_read_guard: None,
        },
    };
    let create = a.sign(&c, 1, a.request("rp", 0, create(0)));
    let bad = a.sign(&c, 2, a.request("rp", 2, policy("other.test")));
    assert!(step(&mut c, vec![create.clone(), bad]).is_err());
    let update = a.sign(&c, 2, a.request("rp", 2, policy("id.example.test")));
    let mut r = replica(&c);
    replay(&mut c, &mut r, vec![create, update]);
    let mut request = a.request("rp", 2, RecordAction::PutAppRecord { value: input(0, 1) });
    request.target.expected_policy_seq = 2;
    request.projection.raw_signers.push(RawKeySignerClaim {
        alg: d.cred.alg,
        pubkey_sha256: pk,
        rp_id_sha256: d.cred.webauthn_rp_id_sha256,
    });
    let mut put = a.sign(&c, 3, request);
    let sig = d.sign(RAW_SIGNATURE_CONTEXT, &put.signing_digest());
    assert!(d
        .cred
        .verify_assertion(None, RAW_SIGNATURE_CONTEXT, &put.signing_digest(), 0, &sig)
        .is_err());
    put.record_witness = Some(RecordAuthWitnessBundle {
        raw_witnesses: vec![RawKeyWitness {
            public_key: d.cred.public_key_bytes,
            signature: sig,
        }],
        ..Default::default()
    });
    replay(&mut c, &mut r, vec![put]);
    replica(&c);
}

#[test]
fn records_sender_credential_deduplicates_cosigner_and_raw_subkeys() {
    let (mut c, u) = setup();
    let a = &u[0];
    let b = &u[1];
    let a_pk = c.accounts[&a.0].credentials["k"].public_key_bytes.clone();
    let a_pk_hash = ByteArray::new(<[u8; 32]>::from(Sha256::digest(&a_pk)));
    // Bind A's physical key onto B as a second credential, and also add a hybrid
    // device onto A so we can test hybrid-sender vs standalone-ML-DSA raw subkey.
    let hybrid = Device::new(23);
    let hybrid_pq: Vec<u8> = hybrid.cred.public_key_bytes[33..1985].to_vec();
    let hybrid_pq_hash = ByteArray::new(<[u8; 32]>::from(Sha256::digest(&hybrid_pq)));
    let mut add_hybrid = tx(
        &c,
        a,
        P::RotateOrAddPasskey {
            new_cred: PasskeyCredential {
                cred_id: "hyb".into(),
                ..hybrid.cred.clone()
            },
            enable_pq_lock: true,
        },
    );
    let mut hybrid_named = Device::new(23);
    hybrid_named.cred.cred_id = "hyb".into();
    add_hybrid.record_witness = Some(RecordAuthWitnessBundle {
        recovery_pops: vec![hybrid_named.sign(POP_CONTEXT, &add_hybrid.signing_digest())],
        ..Default::default()
    });
    let add_dup = tx(
        &c,
        b,
        P::RotateOrAddPasskey {
            new_cred: PasskeyCredential {
                cred_id: "dup".into(),
                alg: CosePasskeyAlg::MlDsa65PostQuantum,
                public_key_bytes: a_pk.clone(),
                webauthn_rp_id_sha256: None,
            },
            enable_pq_lock: true,
        },
    );
    let create_kofn = a.sign(&c, c.accounts[&a.0].tx_nonce + 2, a.request("kofn", 0, create(0)));
    let create_raw = a.sign(&c, c.accounts[&a.0].tx_nonce + 3, a.request("raw", 0, create(0)));
    let create_hyb = a.sign(&c, c.accounts[&a.0].tx_nonce + 4, a.request("hyb", 0, create(0)));
    step(&mut c, vec![add_hybrid, add_dup, create_kofn, create_raw, create_hyb]).unwrap();
    let policy_kofn = a.sign(
        &c,
        c.accounts[&a.0].tx_nonce + 1,
        a.request(
            "kofn",
            2,
            RecordAction::UpdateAppPolicy {
                policy: CollectionPolicy {
                    write: VerifyGuard::new(vec![
                        GuardNode::AccountSigned {
                            subject: SubjectRef::PinnedAccount { account: a.0 },
                            require_pq: true,
                        },
                        GuardNode::AccountSigned {
                            subject: SubjectRef::PinnedAccount { account: b.0 },
                            require_pq: true,
                        },
                        GuardNode::ThresholdKOfN {
                            k: 2,
                            children: vec![0, 1],
                        },
                    ]),
                    revoke_or_delete: None,
                    veto: None,
                    tkd_read_guard: None,
                },
            },
        ),
    );
    let policy_raw = a.sign(
        &c,
        c.accounts[&a.0].tx_nonce + 2,
        a.request(
            "raw",
            3,
            RecordAction::UpdateAppPolicy {
                policy: CollectionPolicy {
                    write: VerifyGuard::new(vec![
                        GuardNode::AccountSigned {
                            subject: SubjectRef::PinnedAccount { account: a.0 },
                            require_pq: true,
                        },
                        GuardNode::RawKeySigned {
                            alg: CosePasskeyAlg::MlDsa65PostQuantum,
                            key_source: RawKeySource::PinnedDigest {
                                pubkey_sha256: a_pk_hash,
                            },
                            require_webauthn_rp_id: None,
                        },
                        GuardNode::AllOf {
                            children: vec![0, 1],
                        },
                    ]),
                    revoke_or_delete: None,
                    veto: None,
                    tkd_read_guard: None,
                },
            },
        ),
    );
    let policy_hyb = a.sign(
        &c,
        c.accounts[&a.0].tx_nonce + 3,
        a.request(
            "hyb",
            4,
            RecordAction::UpdateAppPolicy {
                policy: CollectionPolicy {
                    write: VerifyGuard::new(vec![
                        GuardNode::AccountSigned {
                            subject: SubjectRef::PinnedAccount { account: a.0 },
                            require_pq: true,
                        },
                        GuardNode::RawKeySigned {
                            alg: CosePasskeyAlg::MlDsa65PostQuantum,
                            key_source: RawKeySource::PinnedDigest {
                                pubkey_sha256: hybrid_pq_hash,
                            },
                            require_webauthn_rp_id: None,
                        },
                        GuardNode::AllOf {
                            children: vec![0, 1],
                        },
                    ]),
                    revoke_or_delete: None,
                    veto: None,
                    tkd_read_guard: None,
                },
            },
        ),
    );
    step(&mut c, vec![policy_kofn, policy_raw, policy_hyb]).unwrap();

    // 1. A (sender) + B co-signing with A's key ("dup") must be rejected.
    let mut req = a.request("kofn", 2, RecordAction::PutAppRecord { value: input(0, 1) });
    req.target.expected_policy_seq = 2;
    req.projection.co_signers.push(AccountCoSignerClaim {
        account: b.0,
        cred_id: "dup".into(),
    });
    let mut dup_co = a.sign(&c, c.accounts[&a.0].tx_nonce + 1, req);
    let sig = a
        .1
        .try_sign_with_seed(&[1; 32], &dup_co.signing_digest(), ACCOUNT_SIGNATURE_CONTEXT)
        .unwrap()
        .to_vec();
    dup_co.record_witness = Some(RecordAuthWitnessBundle {
        co_signatures: vec![sig.into()],
        ..Default::default()
    });
    assert!(step(&mut c, vec![dup_co]).is_err());

    // 2. A (sender) + B co-signing with B's distinct key ("k") succeeds.
    let mut req = a.request("kofn", 2, RecordAction::PutAppRecord { value: input(0, 1) });
    req.target.expected_policy_seq = 2;
    req.projection.co_signers.push(AccountCoSignerClaim {
        account: b.0,
        cred_id: "k".into(),
    });
    let mut ok_co = a.sign(&c, c.accounts[&a.0].tx_nonce + 1, req);
    let sig = b
        .1
        .try_sign_with_seed(&[2; 32], &ok_co.signing_digest(), ACCOUNT_SIGNATURE_CONTEXT)
        .unwrap()
        .to_vec();
    ok_co.record_witness = Some(RecordAuthWitnessBundle {
        co_signatures: vec![sig.into()],
        ..Default::default()
    });
    let mut r = replica(&c);
    replay(&mut c, &mut r, vec![ok_co]);

    // 3. A (sender) reusing its own key in raw_signers must be rejected.
    let mut req = a.request("raw", 3, RecordAction::PutAppRecord { value: input(0, 2) });
    req.target.expected_policy_seq = 2;
    req.projection.raw_signers.push(RawKeySignerClaim {
        alg: CosePasskeyAlg::MlDsa65PostQuantum,
        pubkey_sha256: a_pk_hash,
        rp_id_sha256: None,
    });
    let mut dup_raw = a.sign(&c, c.accounts[&a.0].tx_nonce + 1, req);
    let sig = a
        .1
        .try_sign_with_seed(&[3; 32], &dup_raw.signing_digest(), RAW_SIGNATURE_CONTEXT)
        .unwrap()
        .to_vec();
    dup_raw.record_witness = Some(RecordAuthWitnessBundle {
        raw_witnesses: vec![RawKeyWitness {
            public_key: a_pk,
            signature: sig.into(),
        }],
        ..Default::default()
    });
    assert!(step(&mut c, vec![dup_raw]).is_err());

    // 4. Hybrid sender ("hyb") reusing its embedded ML-DSA-65 subkey in raw_signers must be rejected.
    let mut req = a.request("hyb", 4, RecordAction::PutAppRecord { value: input(0, 3) });
    req.target.expected_policy_seq = 2;
    req.projection.raw_signers.push(RawKeySignerClaim {
        alg: CosePasskeyAlg::MlDsa65PostQuantum,
        pubkey_sha256: hybrid_pq_hash,
        rp_id_sha256: None,
    });
    let mut dup_sub = SignedPasskeyTx {
        chain_id: c.chain_id.clone(),
        sender: a.0,
        cred_id: "hyb".into(),
        nonce: c.accounts[&a.0].tx_nonce + 1,
        payload: P::Records {
            request: Box::new(req),
        },
        signature: ByteBuf::new(),
        record_witness: None,
    };
    let digest = dup_sub.signing_digest();
    dup_sub.signature = hybrid_named.sign(PRIMARY_CONTEXT, &digest);
    let raw_sig = hybrid_named
        .pq
        .try_sign_with_seed(&[4; 32], &digest, RAW_SIGNATURE_CONTEXT)
        .unwrap()
        .to_vec();
    dup_sub.record_witness = Some(RecordAuthWitnessBundle {
        raw_witnesses: vec![RawKeyWitness {
            public_key: hybrid_pq.into(),
            signature: raw_sig.into(),
        }],
        ..Default::default()
    });
    assert!(step(&mut c, vec![dup_sub]).is_err());
}

#[test]
fn records_phase3_parallel_witness_preverify_and_same_block_rotation_fallback() {
    let (mut c, u) = setup();
    let (a, b) = (&u[0], &u[1]);
    let (raw_pk, raw_sk) = ml_dsa_65::KG::keygen_from_seed(&[88; 32]);
    let raw_pk_bytes: ByteBuf = raw_pk.into_bytes().to_vec().into();
    let raw_pk_hash: ByteArray<32> = <[u8; 32]>::from(Sha256::digest(&raw_pk_bytes)).into();

    // Give co-signer B a second PQ credential "k2" so B can revoke "k2" mid-block.
    let (b2_pk, b2_sk) = ml_dsa_65::KG::keygen_from_seed(&[89; 32]);
    let add_b2 = tx(
        &c,
        b,
        P::RotateOrAddPasskey {
            new_cred: PasskeyCredential {
                cred_id: "k2".into(),
                alg: CosePasskeyAlg::MlDsa65PostQuantum,
                public_key_bytes: b2_pk.into_bytes().to_vec().into(),
                webauthn_rp_id_sha256: None,
            },
            enable_pq_lock: true,
        },
    );
    let create_col = a.sign(
        &c,
        c.accounts[&a.0].tx_nonce + 1,
        a.request("pv-col", 0, create(0)),
    );
    step(&mut c, vec![add_b2, create_col]).unwrap();
    let col_inst = 2u64;

    let policy_tx = a.sign(
        &c,
        c.accounts[&a.0].tx_nonce + 1,
        a.request(
            "pv-col",
            col_inst,
            RecordAction::UpdateAppPolicy {
                policy: CollectionPolicy {
                    write: VerifyGuard::new(vec![
                        GuardNode::AccountSigned {
                            subject: SubjectRef::PinnedAccount { account: a.0 },
                            require_pq: true,
                        },
                        GuardNode::AccountSigned {
                            subject: SubjectRef::PinnedAccount { account: b.0 },
                            require_pq: true,
                        },
                        GuardNode::RawKeySigned {
                            alg: CosePasskeyAlg::MlDsa65PostQuantum,
                            key_source: RawKeySource::PinnedDigest {
                                pubkey_sha256: raw_pk_hash,
                            },
                            require_webauthn_rp_id: None,
                        },
                        GuardNode::AllOf {
                            children: vec![0, 1, 2],
                        },
                    ]),
                    revoke_or_delete: None,
                    veto: None,
                    tkd_read_guard: None,
                },
            },
        ),
    );
    step(&mut c, vec![policy_tx]).unwrap();

    // 1. Pre-verify a multi-cosigner + raw-witness tx via ChainAuthSnapshot and execute with hints.
    let make_put =
        |chain: &Chain, b_cred: &str, b_signer: &ml_dsa_65::PrivateKey, rec_idx: usize| {
            let mut req = a.request(
                "pv-col",
                col_inst,
                RecordAction::PutAppRecord {
                    value: input(0, rec_idx),
                },
            );
            req.target.expected_policy_seq = 2;
            req.projection.co_signers.push(AccountCoSignerClaim {
                account: b.0,
                cred_id: b_cred.into(),
            });
            req.projection.raw_signers.push(RawKeySignerClaim {
                alg: CosePasskeyAlg::MlDsa65PostQuantum,
                pubkey_sha256: raw_pk_hash,
                rp_id_sha256: None,
            });
            let mut signed = a.sign(chain, chain.accounts[&a.0].tx_nonce + 1, req);
            let digest = signed.signing_digest();
            let co_sig = b_signer
                .try_sign_with_seed(&[9; 32], &digest, ACCOUNT_SIGNATURE_CONTEXT)
                .unwrap()
                .to_vec();
            let raw_sig = raw_sk
                .try_sign_with_seed(&[10; 32], &digest, RAW_SIGNATURE_CONTEXT)
                .unwrap()
                .to_vec();
            signed.record_witness = Some(RecordAuthWitnessBundle {
                co_signatures: vec![co_sig.into()],
                raw_witnesses: vec![RawKeyWitness {
                    public_key: raw_pk_bytes.clone(),
                    signature: raw_sig.into(),
                }],
                recovery_pops: Vec::new(),
            });
            signed
        };

    let put_ok = make_put(&c, "k2", &b2_sk, 1);
    let snap = ChainAuthSnapshot::from_chain(&c);
    let tok_ok = snap.verify_mempool_tx_admission_with_token(&put_ok).unwrap();

    // Tampering with the witness bundle after pre-verification must invalidate witness_digest!
    let mut put_tampered = put_ok.clone();
    put_tampered.record_witness.as_mut().unwrap().co_signatures[0][0] ^= 0xFF;
    let h_tamper = c.height + 1;
    let ts_tamper = c.last_block_timestamp_ms + 2_000;
    let randao_tamper = c
        .accounts
        .get(&PROPOSER)
        .map(|_| headless_gateway_randao(&c));
    let out_tamper = c
        .prepare_simplex_block_filtered_with_randao_and_hints(
            PROPOSER,
            h_tamper,
            ts_tamper,
            h_tamper,
            [0x54; 32],
            randao_tamper,
            vec![],
            vec![],
            vec![],
            vec![put_tampered],
            Some(&[Some(tok_ok.clone())]),
            false,
        )
        .unwrap();
    assert!(out_tamper.accepted_txs.is_empty());
    assert_eq!(out_tamper.rejected_txs.len(), 1);

    let h1 = c.height + 1;
    let ts1 = c.last_block_timestamp_ms + 2_000;
    let randao1 = c
        .accounts
        .get(&PROPOSER)
        .map(|_| headless_gateway_randao(&c));
    let out1 = c
        .prepare_simplex_block_filtered_with_randao_and_hints(
            PROPOSER,
            h1,
            ts1,
            h1,
            [0x55; 32],
            randao1,
            vec![],
            vec![],
            vec![],
            vec![put_ok],
            Some(&[Some(tok_ok)]),
            false,
        )
        .unwrap();
    assert!(out1.rejected_txs.is_empty());
    assert_eq!(out1.accepted_txs.len(), 1);
    step(&mut c, out1.accepted_txs).unwrap();

    // 2. Same-block co-signer credential revocation invalidates the pre-verified witness token!
    let revoke_b2 = tx(
        &c,
        b,
        P::RevokePasskey {
            cred_id: "k2".into(),
        },
    );
    let put_stale = make_put(&c, "k2", &b2_sk, 2);
    let snap2 = ChainAuthSnapshot::from_chain(&c);
    let tok_revoke = snap2
        .verify_mempool_tx_admission_with_token(&revoke_b2)
        .unwrap();
    let tok_stale = snap2
        .verify_mempool_tx_admission_with_token(&put_stale)
        .unwrap();

    let h2 = c.height + 1;
    let ts2 = c.last_block_timestamp_ms + 2_000;
    let randao2 = c
        .accounts
        .get(&PROPOSER)
        .map(|_| headless_gateway_randao(&c));
    let out2 = c
        .prepare_simplex_block_filtered_with_randao_and_hints(
            PROPOSER,
            h2,
            ts2,
            h2,
            [0x56; 32],
            randao2,
            vec![],
            vec![],
            vec![],
            vec![revoke_b2, put_stale],
            Some(&[Some(tok_revoke), Some(tok_stale)]),
            false,
        )
        .unwrap();
    assert_eq!(out2.accepted_txs.len(), 1, "only revoke_b2 must commit");
    assert_eq!(out2.rejected_txs.len(), 1);
    assert!(
        out2.rejected_txs[0].4.contains("co-signer credential"),
        "expected unbound co-signer credential rejection, got: {}",
        out2.rejected_txs[0].4
    );
}

#[test]
fn rfc005_wave_s2_federated_related_origins_mobile_passkeys_and_dual_bucket_isolation() {
    use crate::chain_kernel::{MAX_BLOCK_GAS, MAX_BLOCK_TKD_ADMISSIONS_PER_SHARD};
    use crate::pq_tkd::{generate_transport_keypair, TkdIdentityScope, ENVELOPE_FORMAT, EXACT_SUITE};

    assert_eq!(MAX_BLOCK_GAS, 32_000);
    assert_eq!(MAX_BLOCK_TKD_ADMISSIONS_PER_SHARD, 16);

    // 1. Federated WebAuthn Related Origins (ROR) + Android `apk-key-hash` + iOS `bundle-id`:
    let (mut c, users) = boot_headless_test_chain();
    let _ = users;
    let roster: Vec<User> = (700..735).map(|i| User::fund(&mut c, i)).collect();
    c.clear_genesis_system_ops();
    c.beacon_window_blocks = 0;
    c.beacon_window_slots = 0;
    c.genesis_unix_ms = 1_750_000_000_000;
    c.last_block_timestamp_ms = c.genesis_unix_ms;
    let mut s = c.export_ledger_snapshot();
    s.set_target_gas_per_window(100_000).unwrap();
    s.schedule_records(1).unwrap();
    s.schedule_records_q1(1).unwrap();
    s.schedule_records_q2(1, true).unwrap();
    let publishers: [AccountId; 5] = std::array::from_fn(|i| roster[i].0);
    let apk_hash_b64 = URL_SAFE_NO_PAD.encode((1u8..=32).collect::<Vec<u8>>());
    let android_origin = format!("android:apk-key-hash:{apk_hash_b64}");
    let ios_origin = "ios:bundle-id:org.rootance.pqauth";
    let related_web_origin = "https://auth-backup.rootance.test";
    s.schedule_records_q4_federated(
        1,
        publishers[0],
        publishers,
        ORIGIN,
        &[related_web_origin, &android_origin, ios_origin],
    )
    .unwrap();
    c.restore_ledger_snapshot(s).unwrap();

    let dev = Device::new(41);
    let acct = derive_account_id(dev.cred.alg, &dev.cred.public_key_bytes, 0);
    let reg_digest = account_registration_pop_digest(&c.chain_id, acct, 0, "k", true);
    // Register using Android native Passkey origin assertion (`authenticator_data[..32] == Sha256("id.example.test")`):
    let android_pop = wire(&dev.proof(REGISTER_CONTEXT, &reg_digest, &android_origin, 5, ""));
    let reg_tx = tx(
        &c,
        &roster[0],
        P::RegisterAccount {
            new_account_id: acct,
            initial_cred: dev.cred.clone(),
            derivation_nonce: 0,
            initial_pop: android_pop,
            pq_lock: true,
            initial_bond_urta: 0,
            initial_liquid_urta: 0,
        },
    );
    let feed_tx = tx(
        &c,
        &roster[1],
        P::TransferGas {
            to: acct,
            amount: 10,
        },
    );
    let mut rep = replica(&c);
    replay(&mut c, &mut rep, vec![reg_tx, feed_tx]);

    // Exercise assertions from W3C Related Origin (`https://auth-backup.rootance.test`),
    // iOS native origin (`ios:bundle-id:org.rootance.pqauth`), and primary `ORIGIN`, while
    // rejecting unlisted web origins and cross-RP `authenticator_data[..32]` spoofing!
    let sign_from_origin = |chain: &Chain, nonce: u64, gen: u64, origin: &str, tamper_rp: bool| {
        let mut unsigned = SignedPasskeyTx {
            chain_id: chain.chain_id.clone(),
            sender: acct,
            cred_id: "k".into(),
            nonce,
            payload: P::SetInlinePqAuthAnchor {
                inline_anchor: InlinePqAuthAnchor::new(
                    gen,
                    [0x30 + gen as u8; 32],
                    [0x44; 32],
                    ENVELOPE_FORMAT,
                    EXACT_SUITE,
                    vec![],
                )
                .unwrap(),
            },
            record_witness: None,
            signature: ByteBuf::new(),
        };
        let d = unsigned.signing_digest();
        let mut assertion = dev.proof(PRIMARY_CONTEXT, &d, origin, 5, "");
        if tamper_rp {
            let wrong_rp: [u8; 32] = Sha256::digest(b"auth-backup.rootance.test").into();
            assertion.authenticator_data[..32].copy_from_slice(&wrong_rp);
        }
        unsigned.signature = wire(&assertion);
        unsigned
    };

    let adm = ChainAuthSnapshot::from_chain(&c);
    let bad_unlisted = sign_from_origin(&c, 1, 1, "https://unlisted.rootance.test", false);
    assert!(adm.verify_mempool_tx_admission(&bad_unlisted).is_err());
    let bad_cross_rp = sign_from_origin(&c, 1, 1, related_web_origin, true);
    assert!(adm.verify_mempool_tx_admission(&bad_cross_rp).is_err());

    let ok_ror = sign_from_origin(&c, 1, 1, related_web_origin, false);
    let ok_ios = sign_from_origin(&c, 2, 2, ios_origin, false);
    let ok_primary = sign_from_origin(&c, 3, 3, ORIGIN, false);
    adm.verify_mempool_tx_admission(&ok_ror).unwrap();
    replay(&mut c, &mut rep, vec![ok_ror, ok_ios, ok_primary]);
    assert_eq!(
        c.accounts[&acct].inline_pq_auth_anchor.as_ref().unwrap().active_gen,
        3
    );

    // 2. Dual-Bucket Block Resource Isolation (`RFC-005` §7.1):
    //    Submit 20 `DeriveTkdIdentityKey` orders (50 Gas each = 1,000 Gas << 32,000 L1 State Gas!)
    //    PLUS 10 lightweight `1-Gas` `SetInlinePqAuthAnchor` transactions in the same proposal.
    //    Bucket 2 caps per-shard TKD admissions at `16`, deferring 4 TKD orders with
    //    `BLOCK_THRESHOLD_BUCKET_EXCEEDED` while ALL 10 lightweight L1 transactions still commit!
    let (tpk, _) = generate_transport_keypair(&mut ChaCha20Rng::seed_from_u64(2026));
    let mut candidates = Vec::with_capacity(30);
    for u in &roster[5..25] {
        candidates.push(tx(
            &c,
            u,
            P::DeriveTkdIdentityKey {
                app_read_deps: vec![],
                scope: TkdIdentityScope::AccountPrivate { owner: u.0 },
                sub_identity: "pq-auth/vault-v1/g1".into(),
                tpk: tpk.clone(),
                dacme_attestations: vec![],
            },
        ));
    }
    for (j, u) in roster[25..35].iter().enumerate() {
        candidates.push(tx(
            &c,
            u,
            P::SetInlinePqAuthAnchor {
                inline_anchor: InlinePqAuthAnchor::new(
                    1,
                    [0x60 + j as u8; 32],
                    [0x77; 32],
                    ENVELOPE_FORMAT,
                    EXACT_SUITE,
                    vec![],
                )
                .unwrap(),
            },
        ));
    }
    let h = c.height + 1;
    let ts = c.last_block_timestamp_ms + 2_000;
    let randao = c
        .accounts
        .get(&PROPOSER)
        .map(|_| headless_gateway_randao(&c));
    let filtered = c
        .prepare_simplex_block_filtered_with_randao(
            PROPOSER,
            h,
            ts,
            h,
            [0x88; 32],
            randao,
            vec![],
            vec![],
            vec![],
            candidates,
            false,
        )
        .unwrap();
    assert_eq!(filtered.accepted_txs.len(), 16 + 10);
    assert_eq!(filtered.rejected_txs.len(), 4);
    for (_, _, _, _, reason) in &filtered.rejected_txs {
        assert!(
            reason.contains("BLOCK_THRESHOLD_BUCKET_EXCEEDED"),
            "expected Bucket-2 threshold deferral, got: {reason}"
        );
    }
    replay(&mut c, &mut rep, filtered.accepted_txs);
}

#[test]
fn rfc005_wave_s3_onchain_4shard_tkd_masters_cross_shard_rejection_and_bucket_parallelism() {
    use crate::committee::{CommitteeEpochState, L2SignerRegistration, ThresholdKeySlot};
    use crate::pq_tkd::lifecycle::{
        tkd_shard_for_account, MasterBudget, MasterLifecycleStatus, Purpose,
    };
    use crate::pq_tkd::{
        generate_transport_keypair, protocol::epoch_pair_commitment, run_pq_tkd_dkg_with_rho,
        TkdIdentityScope, TransportKeyRef,
    };
    use crate::shamir::setup_pairwise_prf_network;
    use crate::state_delta::TkdMasterRecord;
    use crate::system_ops::SystemOp;
    use fips204::traits::{SerDes as _, Signer as _};
    use rand::RngExt;
    use std::collections::BTreeMap;

    let (mut c, _) = boot_headless_test_chain();
    let roster: Vec<User> = (900..945).map(|i| User::fund(&mut c, i)).collect();
    c.clear_genesis_system_ops();
    c.beacon_window_blocks = 0;
    c.beacon_window_slots = 0;
    c.genesis_unix_ms = 1_760_000_000_000;
    c.last_block_timestamp_ms = c.genesis_unix_ms;

    // Seed a 3-of-4 active `ThresholdKeySlot::Tkd` committee (`f = 1`, `n = 4 >= 3`) on `c`:
    let mut rng = ChaCha20Rng::seed_from_u64(0x5303_9999);
    let mpk_cbor = cbor2::to_canonical_vec(&c.tkd_mpk).unwrap();
    let mut l2_sks = BTreeMap::new();
    let mut members = BTreeMap::new();
    let mut share_commitments = BTreeMap::new();
    for nid in [1u32, 2, 3, 4] {
        let mut seed = [0u8; 32];
        rng.fill(&mut seed);
        let (auth_pk, auth_sk) = ml_dsa_65::KG::keygen_from_seed(&seed);
        let pk_bytes = auth_pk.into_bytes();
        let acct = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, &pk_bytes, 0);
        c.apply_system_op(SystemOp::RegisterAccount {
            account: acct,
            add_bond_urta: 5_000 * MICRO_RTA,
            add_liquid_urta: 0,
            credential: PasskeyCredential {
                webauthn_rp_id_sha256: None,
                cred_id: format!("l2-s3-{nid}"),
                alg: CosePasskeyAlg::MlDsa65PostQuantum,
                public_key_bytes: ByteBuf::from(pk_bytes.to_vec()),
            },
            derivation_nonce: 0,
            pq_lock: true,
        })
        .unwrap();
        c.move_genesis_l1_bond_to_l2_signer(acct, 5_000 * MICRO_RTA)
            .unwrap();
        let ek =
            rta_zk::kem_delivery::ml_kem_768_keygen_from_seed([nid as u8; 32], [nid as u8; 32]).0;
        c.l2_signers.insert(
            acct,
            L2SignerRegistration {
                account: acct,
                auth_pk: ByteArray::new(pk_bytes),
                kem_ek: ByteBuf::from(ek.to_vec()),
                endpoint_hint: format!("127.0.0.1:{}", 19100 + nid),
                registered_height: 0,
                active: true,
                key_lock_until_height: 0,
            },
        );
        members.insert(nid, acct);
        share_commitments.insert(nid, ByteArray::new([nid as u8; 32]));
        l2_sks.insert(nid, auth_sk);
    }
    c.bootstrap_committee_epoch(CommitteeEpochState {
        key_slot: ThresholdKeySlot::Tkd,
        epoch: 1,
        threshold: 3,
        public_key_bytes: ByteBuf::from(mpk_cbor),
        members,
        share_commitments,
        pending_reshare: None,
        transport_keys: BTreeMap::new(),
        pair_versions: BTreeMap::new(),
        pairwise_seed_commitments: BTreeMap::new(),
        active_signing_disputes: BTreeMap::new(),
    })
    .unwrap();
    c.clear_genesis_system_ops();
    let mut s = c.export_ledger_snapshot();
    s.schedule_records(1).unwrap();
    s.schedule_records_q1(1).unwrap();
    s.schedule_records_q2(1, true).unwrap();
    c.restore_ledger_snapshot(s).unwrap();

    let rho = *c.tkd_mpk.rho_a;
    let prf = setup_pairwise_prf_network(4, &mut rng);
    let next_h = c.height + 1;
    let mut shard_keys = [ByteArray::new([0u8; 32]); 4];

    for sid in 0..4u16 {
        let purpose = Purpose::IdentitySharded {
            shard_prefix_bits: 2,
            shard_id: sid,
        };
        let (mpk, shares) =
            run_pq_tkd_dkg_with_rho(1, 3, &[1, 2, 3, 4], 32, &prf, rho, &mut rng).unwrap();
        let kid = mpk.master_key_id().unwrap();
        let anchors: BTreeMap<u32, ByteArray<32>> = shares
            .iter()
            .map(|(&nid, sh)| {
                (
                    nid,
                    ByteArray::new(sh.public_anchor.anchor_commitment(1, nid).unwrap()),
                )
            })
            .collect();
        let pair_roots: BTreeMap<_, _> = [(1, 2), (1, 3), (2, 3), (1, 4), (2, 4), (3, 4)]
            .into_iter()
            .map(|(i, j)| {
                (
                    (i, j),
                    epoch_pair_commitment(
                        &c.chain_id,
                        &kid,
                        1,
                        (i, j),
                        1,
                        prf[&i].peer_seed(j).unwrap(),
                    )
                    .unwrap()
                    .into(),
                )
            })
            .collect();
        let rec = TkdMasterRecord {
            master_key_id: ByteArray::new(kid),
            generation: 1,
            purpose,
            status: MasterLifecycleStatus::Active,
            mpk,
            budget: MasterBudget::prepare(kid.into(), purpose).unwrap(),
            activated_epoch: 1,
            activated_height: next_h,
            anchor_commitments: anchors,
            epoch_slots_used: BTreeMap::new(),
            epoch_pool_capacity: [(1, 32)].into(),
            pair_commitments: pair_roots,
            prior_anchor_generations: BTreeMap::new(),
            retired_effective_height: None,
            authority: None,
            plan_id: ByteArray::new([(sid + 1) as u8; 32]),
        };
        let digest = Chain::tkd_master_readiness_digest(&c.chain_id, &rec).unwrap();
        let sigs: BTreeMap<u32, ByteBuf> = l2_sks
            .iter()
            .map(|(&nid, sk)| {
                (
                    nid,
                    ByteBuf::from(
                        sk.try_sign(&digest, b"RTA-TKD-MASTER-READY-SIG-V1")
                            .unwrap()
                            .to_vec(),
                    ),
                )
            })
            .collect();
        let op = SystemOp::RegisterTkdMaster {
            master_record: rec,
            readiness_signatures: sigs,
        };
        c.capture_beacon_op_preflight(&op)
            .unwrap()
            .verify(&op)
            .unwrap();
        c.apply_system_op(op).unwrap();
        shard_keys[sid as usize] = ByteArray::new(kid);
    }
    c.clear_genesis_system_ops();
    let mut rep = replica(&c);

    let dir = c.tkd_directory.as_ref().unwrap();
    assert_eq!(dir.active_sharded_identity_keys.len(), 4);
    for sid in 0..4u16 {
        assert_eq!(
            dir.active_sharded_identity_keys.get(&(2, sid)),
            Some(&shard_keys[sid as usize])
        );
    }

    // Group 20 users (`5` per shard across `4` shards = `20 > 16` single-shard Bucket-2 cap!):
    let mut per_shard_users: [Vec<&User>; 4] = Default::default();
    for u in &roster[5..] {
        let sid = tkd_shard_for_account(&u.0, 2).unwrap() as usize;
        if per_shard_users[sid].len() < 5 {
            per_shard_users[sid].push(u);
        }
    }
    assert!(
        per_shard_users.iter().all(|v| v.len() == 5),
        "40 deterministic users must yield >= 5 users in each of the 4 shards"
    );

    // 1. Cross-shard `DeriveTkdByKey` MUST be rejected with `TKD_SHARD_ROUTE_MISMATCH`!
    let (tpk, _) = generate_transport_keypair(&mut rng);
    let u_s0 = per_shard_users[0][0];
    assert_eq!(
        c.select_tkd_master_for_scope(&TkdIdentityScope::AccountPrivate { owner: u_s0.0 })
            .unwrap()
            .master_key_id,
        shard_keys[0]
    );
    let wrong_shard_tx = tx(
        &c,
        u_s0,
        P::DeriveTkdByKey {
            master_key_id: shard_keys[1],
            scope: TkdIdentityScope::AccountPrivate { owner: u_s0.0 },
            sub_identity: "pq-auth/vault-v1/g1".into(),
            transport: TransportKeyRef::Inline { tpk: tpk.clone() },
            app_read_deps: vec![],
        },
    );
    let h2 = c.height + 1;
    let ts2 = c.last_block_timestamp_ms + 2_000;
    let randao2 = c
        .accounts
        .get(&PROPOSER)
        .map(|_| headless_gateway_randao(&c));
    let bad_out = c
        .prepare_simplex_block_filtered_with_randao(
            PROPOSER,
            h2,
            ts2,
            h2,
            [0x91; 32],
            randao2,
            vec![],
            vec![],
            vec![],
            vec![wrong_shard_tx],
            false,
        )
        .unwrap();
    assert_eq!(bad_out.accepted_txs.len(), 0);
    assert_eq!(bad_out.rejected_txs.len(), 1);
    assert!(
        bad_out.rejected_txs[0]
            .4
            .contains("TKD_SHARD_ROUTE_MISMATCH"),
        "expected TKD_SHARD_ROUTE_MISMATCH, got: {}",
        bad_out.rejected_txs[0].4
    );

    // 2. Submit all 20 valid shard-routed `DeriveTkdByKey` orders (`5` per shard * `4` shards = `20 > 16`):
    //    ALL 20 MUST commit in the same block because Bucket-2 enforces `16` per shard (`20 <= 256`)!
    let mut parallel_orders = Vec::with_capacity(20);
    for (sid, users_in_shard) in per_shard_users.iter().enumerate() {
        for u in users_in_shard {
            parallel_orders.push(tx(
                &c,
                u,
                P::DeriveTkdByKey {
                    master_key_id: shard_keys[sid],
                    scope: TkdIdentityScope::AccountPrivate { owner: u.0 },
                    sub_identity: "pq-auth/vault-v1/g1".into(),
                    transport: TransportKeyRef::Inline { tpk: tpk.clone() },
                    app_read_deps: vec![],
                },
            ));
        }
    }
    let randao2 = c
        .accounts
        .get(&PROPOSER)
        .map(|_| headless_gateway_randao(&c));
    let good_out = c
        .prepare_simplex_block_filtered_with_randao(
            PROPOSER,
            h2,
            ts2,
            h2,
            [0x92; 32],
            randao2,
            vec![],
            vec![],
            vec![],
            parallel_orders,
            false,
        )
        .unwrap();
    assert_eq!(
        good_out.accepted_txs.len(),
        20,
        "all 20 sharded DeriveTkdByKey orders (5/shard x 4 shards) must commit in parallel in 1 block"
    );
    assert!(good_out.rejected_txs.is_empty());
    replay(&mut c, &mut rep, good_out.accepted_txs);

    // 3. Verify `GasRateState` 1h mint window scales with the 4 active horizontal TKD shards
    //    (minting > 2 * DEFAULT_TARGET_GAS_PER_WINDOW succeeds once 4 shards are active!):
    assert_eq!(c.active_tkd_shard_count(), 4);
    let big_mint = c.gas_rate.max_mint_per_window() + 5_000;
    let faucet_op = SystemOp::FaucetCredit {
        account: roster[0].0,
        opening: None,
        add_bond_urta: 0,
        add_liquid_urta: 500 * MICRO_RTA,
        add_gas: 0,
    };
    c.apply_system_op(faucet_op.clone()).unwrap();
    rep.apply_system_op(faucet_op).unwrap();
    c.clear_genesis_system_ops();
    rep.clear_genesis_system_ops();
    let burn_tx = tx(
        &c,
        &roster[0],
        P::BurnRtaForGas {
            recipient: roster[0].0,
            gas_amount: big_mint,
            max_burn_urta: u64::MAX,
        },
    );
    replay(&mut c, &mut rep, vec![burn_tx]);
    assert!(c.gas_rate.window_gas_minted >= big_mint);
    c.mint_gas_by_burning_rta(roster[0].0, roster[0].0, 1, u64::MAX)
        .expect("gateway burn shares the transaction window");
    let slot = crate::chain_kernel::GAS_RATE_WINDOW_BLOCKS;
    let mut projected = c.gas_rate;
    projected.advance_to_slot_at_height_with_reserve_for_shards(
        slot,
        c.height + 1,
        c.liquid_gas_supply(),
        c.current_reserve_vote_median_urta(),
        4,
    );
    assert_eq!(
        c.gas_mint_rate_at_timestamp_ms(c.genesis_unix_ms + slot * 2_000),
        projected.mint_rate_urta
    );
}

#[test]
fn rfc005_review_guards_inline_anchor_last_pq_revoke_and_recovery_prefetch() {
    use crate::chain_kernel::paged_cache::{
        collect_block_prefetch_round1, collect_recovery_execution_round2_keys,
    };
    use crate::records::{
        AccountCoSignerClaim, GuardianPolicyRef, InlinePqAuthAnchor, PendingAccountRecovery,
        RecordTxProjection, RecoveryRequest,
    };
    use crate::pq_tkd::{ENVELOPE_FORMAT, EXACT_SUITE};
    use p256::ecdsa::SigningKey as P256SigningKey;
    use std::collections::BTreeSet;

    let (mut c, _) = boot_headless_test_chain();
    let owner_u = User::fund(&mut c, 960);
    c.accounts.get_mut(&owner_u.0).unwrap().pq_lock = false;
    let guardian_u = User::fund(&mut c, 961);
    let cosigner_u = User::fund(&mut c, 962);
    c.clear_genesis_system_ops();

    // Add a classical ES256 credential on an unlocked account (`pq_lock = false`), attach an
    // `inline_pq_auth_anchor`, then verify `RevokePasskey` refuses revoking the last PQ credential
    // so snapshot invariants (`restore_ledger_snapshot`) can never be violated!
    let p256_sk = P256SigningKey::from_slice(&[0x55; 32]).unwrap();
    let p256_pk = p256_sk.verifying_key().to_sec1_point(true).as_bytes().to_vec();
    let es_cred = PasskeyCredential {
        webauthn_rp_id_sha256: None,
        cred_id: "es-backup".into(),
        alg: CosePasskeyAlg::Es256Classical,
        public_key_bytes: ByteBuf::from(p256_pk),
    };
    let mut rep = replica(&c);
    let add_es = tx(
        &c,
        &owner_u,
        P::RotateOrAddPasskey {
            new_cred: es_cred,
            enable_pq_lock: false,
        },
    );
    replay(&mut c, &mut rep, vec![add_es]);
    assert!(!c.accounts[&owner_u.0].pq_lock);

    let set_anchor = tx(
        &c,
        &owner_u,
        P::SetInlinePqAuthAnchor {
            inline_anchor: InlinePqAuthAnchor::new(
                1,
                [0x12; 32],
                [0x34; 32],
                ENVELOPE_FORMAT,
                EXACT_SUITE,
                vec![],
            )
            .unwrap(),
        },
    );
    replay(&mut c, &mut rep, vec![set_anchor]);

    let pq_cred_id = c.accounts[&owner_u.0]
        .credentials
        .values()
        .find(|cr| cr.alg.is_pq())
        .unwrap()
        .cred_id
        .clone();
    let before = c.accounts[&owner_u.0].clone();
    let mut without_anchor = before.clone();
    without_anchor.inline_pq_auth_anchor = None;
    assert_ne!(before.canonical_hash(), without_anchor.canonical_hash());
    assert!(c
        .rotate_credential_from_gateway(
            owner_u.0,
            CosePasskeyAlg::Es256Classical,
            before.credentials["es-backup"].public_key_bytes.to_vec(),
            false,
            Some(&pq_cred_id),
        )
        .is_err());
    assert_eq!(c.accounts[&owner_u.0], before);
    let bad_revoke = tx(&c, &owner_u, P::RevokePasskey { cred_id: pq_cred_id });
    let h = c.height + 1;
    let ts = c.last_block_timestamp_ms + 2_000;
    let out = c
        .prepare_simplex_block_filtered_with_randao(
            PROPOSER,
            h,
            ts,
            h,
            [0x44; 32],
            None,
            vec![],
            vec![],
            vec![],
            vec![bad_revoke],
            false,
        )
        .unwrap();
    assert_eq!(out.accepted_txs.len(), 0);
    assert!(out.rejected_txs[0].4.contains("LOCKOUT_GUARD"));
    let mut snap_check = replica(&c);
    snap_check.restore_ledger_snapshot(c.export_ledger_snapshot()).unwrap();

    // Verify Round-1 prefetch includes `StageAccountRecovery` co-signers and Round-2 discovers
    // `ExecuteAccountRecovery`'s `guardian_account` + `policy_ref.collection_key`:
    let policy_col_key = [0xAA; 32];
    let stage_tx = tx(
        &c,
        &guardian_u,
        P::StageAccountRecovery {
            recovery: Box::new(RecoveryRequest {
                target: owner_u.0,
                target_key_epoch: 1,
                guardian_account: None,
                policy_ref: Some(GuardianPolicyRef {
                    collection_key: ByteArray::new(policy_col_key),
                    expected_instance_id: 1,
                    expected_policy_seq: 1,
                }),
                proposed_credentials: vec![],
                enable_pq_lock: true,
                projection: RecordTxProjection {
                    co_signers: vec![AccountCoSignerClaim {
                        account: cosigner_u.0,
                        cred_id: "co".into(),
                    }],
                    ..Default::default()
                },
            }),
        },
    );
    let r1 = collect_block_prefetch_round1(PROPOSER, ts, None, None, None, &[stage_tx], &[]);
    assert!(r1.account_ids.contains(&cosigner_u.0));
    assert!(r1.app_keys.contains(&policy_col_key));

    let mut target_acct = c.accounts[&owner_u.0].clone();
    target_acct.set_pending_recovery(Box::new(PendingAccountRecovery {
        proposer: guardian_u.0,
        proposed_credentials: vec![],
        staged_at_unix_ms: ts,
        executable_after_unix_ms: ts + 1,
        target_key_epoch: 1,
        policy_ref: Some(GuardianPolicyRef {
            collection_key: ByteArray::new(policy_col_key),
            expected_instance_id: 1,
            expected_policy_seq: 1,
        }),
        guardian_account: Some(guardian_u.0),
        enable_pq_lock: true,
        recovery_id: ByteArray::new([0x77; 32]),
    }));
    let exec_tx = tx(
        &c,
        &owner_u,
        P::ExecuteAccountRecovery {
            recovery_target: owner_u.0,
            recovery_id: ByteArray::new([0x77; 32]),
        },
    );
    let (r2_apps, r2_accts) = collect_recovery_execution_round2_keys(
        std::iter::once((&owner_u.0, &target_acct)),
        &[exec_tx],
        &BTreeSet::new(),
        &BTreeSet::from([owner_u.0]),
    );
    assert!(r2_apps.contains(&policy_col_key));
    assert!(r2_accts.contains(&guardian_u.0));
}

#[test]
fn rfc005_wave_s4_parallel_sample_g_perturbation_pool_and_wan_shard_affinity() {
    use crate::pq_tkd::lifecycle::TkdShardAffinityPolicy;
    use crate::pq_tkd::{
        compute_schur_factor_lr_q20_for_draws, generate_masked_perturbation_pool_parallel,
        run_pq_tkd_dkg_with_ids, sample_g_syndrome, sample_g_syndrome_batch_parallel,
        sample_schur_perturbation_batch_parallel, sample_schur_perturbation_signed_for_draws,
        PolyMp12, MP12_N, Q_MP12, TKD_GADGET_BASE, TKD_GADGET_DIGITS, TKD_K_MP12, TKD_M0_MP12,
        TKD_M1_MP12, TKD_MP12_PERTURB_POLYS,
    };
    use rand::{RngExt, SeedableRng};
    use std::collections::BTreeSet;

    let mut rng = ChaCha20Rng::seed_from_u64(20261229);

    // 1. Multi-core `sample_g_syndrome_batch_parallel` bit-for-bit equality & `G * z ≡ w (mod Q)`
    let mut g_batch = Vec::with_capacity(16);
    for _ in 0..16 {
        let w: [PolyMp12; TKD_K_MP12] = std::array::from_fn(|_| {
            PolyMp12(std::array::from_fn(|_| rng.random_range(0..Q_MP12)))
        });
        let mut seed_g = [0u8; 32];
        rng.fill(&mut seed_g);
        g_batch.push((w, seed_g));
    }
    let par_g = sample_g_syndrome_batch_parallel(&g_batch);
    assert_eq!(par_g.len(), 16);
    for (idx, (w_syn, seed_g)) in g_batch.iter().enumerate() {
        let (seq_signed, seq_modq) = sample_g_syndrome(w_syn, seed_g);
        assert_eq!(par_g[idx].0, seq_signed);
        assert_eq!(par_g[idx].1, seq_modq);
        for row in 0..TKD_K_MP12 {
            for m in 0..MP12_N {
                let mut acc = 0u64;
                let mut base_pow = 1u64;
                for d in 0..TKD_GADGET_DIGITS {
                    let z_c = par_g[idx].1[row * TKD_GADGET_DIGITS + d][m] as u64;
                    acc = (acc + (base_pow * z_c) % (Q_MP12 as u64)) % (Q_MP12 as u64);
                    base_pow = (base_pow * (TKD_GADGET_BASE as u64)) % (Q_MP12 as u64);
                }
                assert_eq!(acc as u32, w_syn[row].0[m]);
            }
        }
    }

    // 2. Multi-core `sample_schur_perturbation_batch_parallel` & `generate_masked_perturbation_pool_parallel`
    let r_signed: Box<[[[i32; MP12_N]; TKD_M1_MP12]; TKD_M0_MP12]> = crate::pq_tkd::box_array_from_fn(|_| {
        std::array::from_fn(|_| std::array::from_fn(|_| rng.random_range(-2..=2)))
    });
    let lr_q20 = compute_schur_factor_lr_q20_for_draws(&r_signed, 1);
    let seeds: Vec<[u8; 32]> = (0..6u8).map(|i| [0x40 + i; 32]).collect();
    let par_perturb = sample_schur_perturbation_batch_parallel(&r_signed, &lr_q20, &seeds, 1);
    assert_eq!(par_perturb.len(), 6);
    for (idx, seed_p) in seeds.iter().enumerate() {
        let seq_p = sample_schur_perturbation_signed_for_draws(&r_signed, &lr_q20, seed_p, 1);
        assert_eq!(par_perturb[idx].0, seq_p.0);
        assert_eq!(par_perturb[idx].1, seq_p.1);
    }

    let members = [1u32, 2, 3, 4];
    let prf = crate::shamir::setup_pairwise_prf_network(4, &mut rng);
    let (mpk, _) = run_pq_tkd_dkg_with_ids(1, 3, &members, 1, &prf, &mut rng).unwrap();
    let pool_a = generate_masked_perturbation_pool_parallel(
        1,
        100,
        4,
        3,
        &members,
        &mpk,
        &r_signed,
        &lr_q20,
        [0x77; 32],
    )
    .unwrap();
    let pool_b = generate_masked_perturbation_pool_parallel(
        1,
        100,
        4,
        3,
        &members,
        &mpk,
        &r_signed,
        &lr_q20,
        [0x77; 32],
    )
    .unwrap();
    for id in members {
        assert_eq!(pool_a[&id].len(), 4);
        for slot_id in 100..104u64 {
            let sa = &pool_a[&id][&slot_id];
            let sb = &pool_b[&id][&slot_id];
            assert_eq!(sa.perturbation_commitment, sb.perturbation_commitment);
            assert_eq!(sa.v_off_packed, sb.v_off_packed);
            assert_eq!(sa.v_off_share_packed, sb.v_off_share_packed);
            let mut flat = Vec::with_capacity(TKD_MP12_PERTURB_POLYS * MP12_N);
            for poly in sa.perturb_polys.iter() {
                flat.extend_from_slice(poly);
            }
            let recomputed = rta_zk::compute_mp12_perturbation_commitment(
                1,
                slot_id,
                id,
                &flat,
                &sa.salt_perturb,
            )
            .unwrap();
            assert_eq!(recomputed, sa.perturbation_commitment);
        }
    }

    // 3. Consensus-neutral WAN geo-affinity quorum selector (`TkdShardAffinityPolicy`)
    let mut affinity = TkdShardAffinityPolicy::new("ap-northeast-1");
    affinity.record_replica(1, "eu-central-1", 165);
    affinity.record_replica(2, "ap-northeast-1", 14);
    affinity.record_replica(3, "us-west-2", 110);
    affinity.record_replica(4, "ap-northeast-1", 8);
    affinity.record_replica(5, "ap-northeast-1", 22);

    let q_local = affinity
        .select_affinity_quorum(3, &[1, 2, 3, 4, 5], &BTreeSet::new())
        .unwrap();
    assert_eq!(q_local, vec![2, 4, 5]);

    let q_fallback = affinity
        .select_affinity_quorum(3, &[1, 2, 3, 4, 5], &BTreeSet::from([5]))
        .unwrap();
    assert_eq!(q_fallback, vec![2, 3, 4]);
}

#[test]
fn rfc005_asymmetric_and_interleaved_tkd_shard_split_transitions_covered_parents() {
    use crate::committee::{CommitteeEpochState, L2SignerRegistration, ThresholdKeySlot};
    use crate::pq_tkd::lifecycle::{MasterBudget, MasterLifecycleStatus, Purpose, IDENTITY_CAP};
    use crate::pq_tkd::{protocol::epoch_pair_commitment, run_pq_tkd_dkg_with_rho};
    use crate::shamir::setup_pairwise_prf_network;
    use crate::state_delta::TkdMasterRecord;
    use crate::system_ops::SystemOp;
    use fips204::ml_dsa_65;
    use fips204::traits::{KeyGen as _, SerDes as _, Signer as _};
    use rand::RngExt;
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;
    use std::collections::BTreeMap;

    let (mut c, _) = boot_headless_test_chain();
    c.clear_genesis_system_ops();

    let mut rng = ChaCha20Rng::seed_from_u64(0x55AA_7788);
    let mpk_cbor = cbor2::to_canonical_vec(&c.tkd_mpk).unwrap();
    let mut l2_sks = BTreeMap::new();
    let mut members = BTreeMap::new();
    let mut share_commitments = BTreeMap::new();
    for nid in [1u32, 2, 3, 4] {
        let mut seed = [0u8; 32];
        rng.fill(&mut seed);
        let (auth_pk, auth_sk) = ml_dsa_65::KG::keygen_from_seed(&seed);
        let pk_bytes = auth_pk.into_bytes();
        let acct = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, &pk_bytes, 0);
        c.apply_system_op(SystemOp::RegisterAccount {
            account: acct,
            add_bond_urta: 5_000 * MICRO_RTA,
            add_liquid_urta: 0,
            credential: PasskeyCredential {
                webauthn_rp_id_sha256: None,
                cred_id: format!("l2-asym-{nid}"),
                alg: CosePasskeyAlg::MlDsa65PostQuantum,
                public_key_bytes: ByteBuf::from(pk_bytes.to_vec()),
            },
            derivation_nonce: 0,
            pq_lock: true,
        })
        .unwrap();
        c.move_genesis_l1_bond_to_l2_signer(acct, 5_000 * MICRO_RTA)
            .unwrap();
        let ek =
            rta_zk::kem_delivery::ml_kem_768_keygen_from_seed([nid as u8; 32], [nid as u8; 32]).0;
        c.l2_signers.insert(
            acct,
            L2SignerRegistration {
                account: acct,
                auth_pk: ByteArray::new(pk_bytes),
                kem_ek: ByteBuf::from(ek.to_vec()),
                endpoint_hint: format!("127.0.0.1:{}", 19200 + nid),
                registered_height: 0,
                active: true,
                key_lock_until_height: 0,
            },
        );
        members.insert(nid, acct);
        share_commitments.insert(nid, ByteArray::new([nid as u8; 32]));
        l2_sks.insert(nid, auth_sk);
    }
    c.bootstrap_committee_epoch(CommitteeEpochState {
        key_slot: ThresholdKeySlot::Tkd,
        epoch: 1,
        threshold: 3,
        public_key_bytes: ByteBuf::from(mpk_cbor),
        members,
        share_commitments,
        pending_reshare: None,
        transport_keys: BTreeMap::new(),
        pair_versions: BTreeMap::new(),
        pairwise_seed_commitments: BTreeMap::new(),
        active_signing_disputes: BTreeMap::new(),
    })
    .unwrap();
    c.clear_genesis_system_ops();

    let rho = *c.tkd_mpk.rho_a;
    let prf = setup_pairwise_prf_network(4, &mut rng);
    let mut register_master =
        |c: &mut Chain, generation: u64, purpose: Purpose, tag: u8| -> [u8; 32] {
            let (mpk, shares) =
                run_pq_tkd_dkg_with_rho(1, 3, &[1, 2, 3, 4], 32, &prf, rho, &mut rng).unwrap();
            let kid = mpk.master_key_id().unwrap();
            let anchors: BTreeMap<u32, ByteArray<32>> = shares
                .iter()
                .map(|(&nid, sh)| {
                    (
                        nid,
                        ByteArray::new(sh.public_anchor.anchor_commitment(1, nid).unwrap()),
                    )
                })
                .collect();
            let pair_roots: BTreeMap<_, _> = [(1, 2), (1, 3), (2, 3), (1, 4), (2, 4), (3, 4)]
                .into_iter()
                .map(|(i, j)| {
                    (
                        (i, j),
                        epoch_pair_commitment(
                            &c.chain_id,
                            &kid,
                            1,
                            (i, j),
                            1,
                            prf[&i].peer_seed(j).unwrap(),
                        )
                        .unwrap()
                        .into(),
                    )
                })
                .collect();
            let rec = TkdMasterRecord {
                master_key_id: ByteArray::new(kid),
                generation,
                purpose,
                status: MasterLifecycleStatus::Active,
                mpk,
                budget: MasterBudget::prepare(kid.into(), purpose).unwrap(),
                activated_epoch: 1,
                activated_height: c.height + 1,
                anchor_commitments: anchors,
                epoch_slots_used: BTreeMap::new(),
                epoch_pool_capacity: [(1, 32)].into(),
                pair_commitments: pair_roots,
                prior_anchor_generations: BTreeMap::new(),
                retired_effective_height: None,
                authority: None,
                plan_id: ByteArray::new([tag; 32]),
            };
            let digest = Chain::tkd_master_readiness_digest(&c.chain_id, &rec).unwrap();
            let sigs: BTreeMap<u32, ByteBuf> = l2_sks
                .iter()
                .map(|(&nid, sk)| {
                    (
                        nid,
                        ByteBuf::from(
                            sk.try_sign(&digest, b"RTA-TKD-MASTER-READY-SIG-V1")
                                .unwrap()
                                .to_vec(),
                        ),
                    )
                })
                .collect();
            let op = SystemOp::RegisterTkdMaster {
                master_record: rec,
                readiness_signatures: sigs,
            };
            c.capture_beacon_op_preflight(&op)
                .unwrap()
                .verify(&op)
                .unwrap();
            c.apply_system_op(op).unwrap();
            c.clear_genesis_system_ops();
            kid
        };

    // 1. Register global `Purpose::Identity` (gen 1) and drive its budget to the switch threshold:
    let k_global = register_master(&mut c, 1, Purpose::Identity, 1);
    {
        let m = c.tkd_masters.get_mut(&k_global).unwrap();
        m.budget.used_new = IDENTITY_CAP;
        m.budget.used = IDENTITY_CAP;
    }

    // 2. Register left half `(1, 0)` (gen 2): global `Identity` still covers `[128..256)` -> stays Active!
    let k_1_0 = register_master(
        &mut c,
        2,
        Purpose::IdentitySharded {
            shard_prefix_bits: 1,
            shard_id: 0,
        },
        2,
    );
    assert_eq!(c.tkd_masters[&k_global].status, MasterLifecycleStatus::Active);
    assert_eq!(c.active_tkd_shard_count(), 1);

    // 3. Before the right half is registered, `(1, 0)` hits its switch threshold and splits into
    //    `(2, 0)` and `(2, 1)` (gen 3):
    {
        let m = c.tkd_masters.get_mut(&k_1_0).unwrap();
        m.budget.used_new = IDENTITY_CAP;
        m.budget.used = IDENTITY_CAP;
    }
    let _k_2_0 = register_master(
        &mut c,
        3,
        Purpose::IdentitySharded {
            shard_prefix_bits: 2,
            shard_id: 0,
        },
        3,
    );
    assert_eq!(c.tkd_masters[&k_1_0].status, MasterLifecycleStatus::Active);
    let _k_2_1 = register_master(
        &mut c,
        3,
        Purpose::IdentitySharded {
            shard_prefix_bits: 2,
            shard_id: 1,
        },
        4,
    );
    // `(1, 0)` is now 100% covered by `(2, 0) + (2, 1)` and transitions to `ExtractOnly`, while
    // global `Identity` still serves `[128..256)` (`Active`)!
    assert!(matches!(
        c.tkd_masters[&k_1_0].status,
        MasterLifecycleStatus::ExtractOnly { .. }
    ));
    assert!(
        !c.tkd_directory
            .as_ref()
            .unwrap()
            .active_sharded_identity_keys
            .contains_key(&(1, 0))
    );
    assert_eq!(c.tkd_masters[&k_global].status, MasterLifecycleStatus::Active);
    assert_eq!(c.active_tkd_shard_count(), 2);

    // 4. Cover the right half `[128..256)` asymmetrically via `(2, 2)` (`[128..192)`),
    //    `(3, 6)` (`[192..224)`), and `(3, 7)` (`[224..256)`):
    let _k_2_2 = register_master(
        &mut c,
        3,
        Purpose::IdentitySharded {
            shard_prefix_bits: 2,
            shard_id: 2,
        },
        5,
    );
    let _k_3_6 = register_master(
        &mut c,
        4,
        Purpose::IdentitySharded {
            shard_prefix_bits: 3,
            shard_id: 6,
        },
        6,
    );
    assert_eq!(c.tkd_masters[&k_global].status, MasterLifecycleStatus::Active);
    let _k_3_7 = register_master(
        &mut c,
        4,
        Purpose::IdentitySharded {
            shard_prefix_bits: 3,
            shard_id: 7,
        },
        7,
    );
    // All 256 8-bit prefix buckets are now covered across depths {2, 3}; `k_global` transitions
    // cleanly to `ExtractOnly` with zero stale active parent shards!
    assert!(matches!(
        c.tkd_masters[&k_global].status,
        MasterLifecycleStatus::ExtractOnly { .. }
    ));
    let dir = c.tkd_directory.as_ref().unwrap();
    assert_eq!(dir.active_identity_key, None);
    assert_eq!(dir.planned_identity_generation, None);
    assert_eq!(c.active_tkd_shard_count(), 5);
}
