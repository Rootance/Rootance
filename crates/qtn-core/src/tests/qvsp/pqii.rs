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
fn tx(c: &QuantumTrustChain, u: &User, payload: P) -> SignedPasskeyTx {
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
fn setup() -> (Box<QuantumTrustChain>, Vec<User>) {
    let (mut c, _) = boot_headless_test_chain();
    let users = (600..607)
        .map(|i| User::fund(&mut c, i))
        .collect::<Vec<_>>();
    c.pending_system_ops.clear();
    c.beacon_window_blocks = 0;
    c.beacon_window_slots = 0;
    c.genesis_unix_ms = 1_750_000_000_000;
    c.last_block_timestamp_ms = c.genesis_unix_ms;
    let mut s = c.export_ledger_snapshot();
    s.schedule_qvsp(1).unwrap();
    s.schedule_qvsp_q1(1).unwrap();
    s.schedule_qvsp_q2(1, false).unwrap();
    let ids = std::array::from_fn(|i| users[i].0);
    assert!(s
        .schedule_qvsp_q4(1, ids[0], ids, "http://id.example.test")
        .is_err());
    assert!(s.schedule_qvsp_q4(1, ids[0], [ids[1]; 5], ORIGIN).is_err());
    s.schedule_qvsp_q4(1, ids[0], ids, ORIGIN).unwrap();
    c.restore_ledger_snapshot(s).unwrap();
    (c, users)
}
fn replica(c: &QuantumTrustChain) -> Box<QuantumTrustChain> {
    let mut r = boot_headless_replica_from(c);
    let bytes = to_canonical_compact_vec(&c.export_ledger_snapshot()).unwrap();
    r.restore_ledger_snapshot(from_compact_slice(&bytes).unwrap())
        .unwrap();
    assert_eq!(c.v8_state_root(), r.v8_state_root());
    r
}
fn at(
    c: &mut QuantumTrustChain,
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
fn stage(c: &QuantumTrustChain, t: AccountId, guardian: &User, d: &Device) -> SignedPasskeyTx {
    let a = &c.accounts[&t];
    let mut request = tx(
        c,
        guardian,
        P::StageAccountRecovery {
            recovery: Box::new(RecoveryRequest {
                target: t,
                target_key_epoch: a.key_epoch,
                guardian_account: a.guardian_account,
                policy_ref: a.guardian_policy_ref,
                proposed_credentials: vec![d.cred.clone()],
                enable_pq_lock: true,
                projection: Default::default(),
            }),
        },
    );
    request.qvsp_witness = Some(QvspAuthWitnessBundle {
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
fn qvsp_q4_hybrid_registration_addition_and_webauthn() {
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
                initial_bond_uqtn: 0,
                initial_liquid_uqtn: 0,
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
    add.qvsp_witness = Some(QvspAuthWitnessBundle {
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
fn qvsp_q4_all_devices_lost_veto_freeze_execute_and_pruned_replay() {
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
    missing.qvsp_witness = None;
    assert!(step(&mut c, vec![missing]).is_err());
    let wrong = stage(&c, owner.0, payer, &d);
    assert!(step(&mut c, vec![wrong]).is_err());
    let mut r = replica(&c);
    replay(&mut c, &mut r, vec![first]);
    let gas = c.accounts[&owner.0].total_gas();
    let veto = tx(&c, owner, veto);
    replay(&mut c, &mut r, vec![veto]);
    assert_eq!(c.accounts[&owner.0].total_gas(), gas);
    let freeze = c.accounts[&owner.0].recovery_frozen_until_unix_ms;
    assert_eq!(freeze, c.last_block_timestamp_ms + RECOVERY_FREEZE_MS);
    let second = stage(&c, owner.0, guardian, &d);
    let (canonical, w) = second.split_witness();
    assert_eq!(canonical.reattach_witness(&w).unwrap(), second);
    let id: ByteArray<32> = second.signing_digest().into();
    assert!(at(&mut c, freeze - 1, vec![second.clone()]).is_err());
    at(&mut c, freeze, vec![second]).unwrap();
    let after = c.accounts[&owner.0]
        .pending_recovery
        .as_ref()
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
    co.qvsp_witness = Some(QvspAuthWitnessBundle {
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
    co.qvsp_witness.as_mut().unwrap().co_signatures[0] = d.sign(ACCOUNT_SIGNATURE_CONTEXT, &digest);
    let mut new = old;
    new.signature = d.sign(PRIMARY_CONTEXT, &new.signing_digest());
    let epoch = c.accounts[&owner.0].key_epoch;
    replay(&mut c, &mut r, vec![first, execute, new, co]);
    let a = &c.accounts[&owner.0];
    assert_eq!(a.key_epoch, epoch + 2);
    assert!(a.pq_lock && a.pending_recovery.is_none());
    assert_eq!(a.credentials["k"], d.cred);
    assert_eq!(
        c.accounts[&guardian.0].total_gas(),
        500 - 4 - 5 - c.accounts[&guardian.0].locked_storage_gas
    );
    replica(&c);
}
#[test]
fn qvsp_q4_pinned_guardian_policy_stale_version_never_executes() {
    let (mut c, u) = setup();
    let (a, g) = (&u[6], &u[5]);
    let create = a.sign(&c, 1, a.request("guard", 0, create(0)));
    let policy = |seq, who| {
        let mut r = a.request(
            "guard",
            2,
            QvspAction::UpdateAppPolicy {
                policy: CollectionPolicy {
                    write: VerifyGuard::owner(who),
                    veto: None,
                    vetkd_read_guard: None,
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
    assert!(c.accounts[&a.0].pending_recovery.is_none());
}

#[test]
fn qvsp_q4_portal_release_quorum_veto_activation_and_quote() {
    let (mut c, u) = setup();
    let schedule = c.qvsp_economics().unwrap().q4.unwrap();
    let target = schedule.releases();
    let key = ByteBuf::from(b"current".to_vec());
    let formal = target.record_key(FORMAL_SLOT, &key).unwrap();
    let candidate = target.record_key(STAGED_SLOT, &key).unwrap();
    let query = AppQuery::parse("record/sys:ii-portal/releases/63757272656e74/proof").unwrap();
    assert_eq!(
        query.state_keys().unwrap(),
        vec![target.key().unwrap(), formal, candidate]
    );
    assert!(AppQuery::parse("record/sys:ii-portal/releases/00/proof").is_err());
    let action = |a| {
        let mut r = u[0].request("releases", 1, a);
        r.target = target.clone();
        r
    };
    let publish = |c: &QuantumTrustChain, n: usize| {
        let value = PortalRelease {
            sequence: 1,
            assets: vec![PortalAsset {
                path: "/app.js".into(),
                sha256: <[u8; 32]>::from(Sha256::digest(b"bundle")).into(),
            }],
        }
        .record(0)
        .unwrap();
        let mut r = action(QvspAction::StageAppRecord { value });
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
        signed.qvsp_witness = Some(QvspAuthWitnessBundle {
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
    let veto = action(QvspAction::VetoStagedAppRecord {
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
        action(QvspAction::ActivateStagedAppRecord {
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
    let response = crate::acme_server::account_proof_json(&proof_chain, &u[0].0).unwrap();
    let decode = |name: &str| ByteBuf::from(hex::decode(response[name].as_str().unwrap()).unwrap());
    let anchor = AppAnchor::Standalone {
        block_json: serde_json::to_vec(&response["block"]).unwrap().into(),
        public_key: decode("consensusPublicKeyCborHex"),
        signature: decode("finalitySignatureCborHex"),
    };
    let paths = query
        .state_keys()
        .unwrap()
        .iter()
        .map(|key| wire(&proof_chain.v8_state_proof(key).unwrap()))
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
        payer.request("pq-ii-vault", 0, create(0)),
        payer.request(
            "pq-ii-vault",
            2,
            QvspAction::PutAppRecord {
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
fn qvsp_q4_bound_es256_raw_guard_and_inactive_rp() {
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
    let policy = |rp: &str| QvspAction::UpdateAppPolicy {
        policy: CollectionPolicy {
            write: VerifyGuard {
                nodes: vec![GuardNode::RawKeySigned {
                    alg: d.cred.alg,
                    key_source: RawKeySource::PinnedDigest { pubkey_sha256: pk },
                    require_webauthn_rp_id: Some(rp.into()),
                }],
            },
            revoke_or_delete: None,
            veto: None,
            vetkd_read_guard: None,
        },
    };
    let create = a.sign(&c, 1, a.request("rp", 0, create(0)));
    let bad = a.sign(&c, 2, a.request("rp", 2, policy("other.test")));
    assert!(step(&mut c, vec![create.clone(), bad]).is_err());
    let update = a.sign(&c, 2, a.request("rp", 2, policy("id.example.test")));
    let mut r = replica(&c);
    replay(&mut c, &mut r, vec![create, update]);
    let mut request = a.request("rp", 2, QvspAction::PutAppRecord { value: input(0, 1) });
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
    put.qvsp_witness = Some(QvspAuthWitnessBundle {
        raw_witnesses: vec![RawKeyWitness {
            public_key: d.cred.public_key_bytes,
            signature: sig,
        }],
        ..Default::default()
    });
    replay(&mut c, &mut r, vec![put]);
    replica(&c);
}
