//! Run with RTA_E2E_BIN_DIR pointing to the ci builds of rta-cli and rta-signer.
use super::*;
use crate::gateway_edge::{spawn_gateway_edge_server, GatewayEdgeConfig};
use crate::genesis::PublicGenesis;
use crate::validator_rpc::spawn_validator_rpc_server;
use rta_core::{
    chain_kernel::{
        MainnetGenesisAllocation, MAINNET_MIN_L1_VALIDATOR_BOND_URTA,
        MAINNET_MIN_L2_SIGNER_BOND_URTA,
    },
    stable_codec::to_canonical_compact_vec,
    stake::{VestingSchedule, DAY_MS},
};
use std::{fs, path::PathBuf, process::Command};

struct WorkDir(PathBuf);
impl Drop for WorkDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
#[ignore = "requires ci builds of rta-cli and rta-signer"]
fn operator_commands_pin_genesis_and_finalize_on_live_rpc() {
    let bin = PathBuf::from(std::env::var_os("RTA_E2E_BIN_DIR").expect("set RTA_E2E_BIN_DIR"))
        .canonicalize()
        .unwrap();
    let dir = std::env::temp_dir().join(format!("rta-operators-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let _cleanup = WorkDir(dir.clone());
    let command = |name: &str, args: &[&str]| {
        Command::new(bin.join(name))
            .current_dir(&dir)
            .args(args)
            .env("TOKIO_WORKER_THREADS", "2")
            .env("RAYON_NUM_THREADS", "1")
            .env("RTA_SIGNER_PASSPHRASE", "test-only-vault-password")
            .env_remove("RTA_FORMAT")
            .output()
            .unwrap()
    };
    let run = |name: &str, args: &[&str]| {
        let out = command(name, args);
        assert!(
            out.status.success(),
            "{name} {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        out.stdout
    };
    let cli = |args: &[&str]| -> serde_json::Value {
        serde_json::from_slice(&run("rta-cli", args)).unwrap()
    };
    cli(&["keygen", "--cred-id", "pq", "--out", "operator.json"]);
    #[derive(serde::Deserialize)]
    struct Operator {
        public_key: String,
    }
    let raw = Zeroizing::new(fs::read(dir.join("operator.json")).unwrap());
    let op: Operator = serde_json::from_slice(&raw).unwrap();
    let (mut template, schemes) = four_validator_setup(0x38);
    let mut chain = template
        .instantiate_chain(&template.genesis_snapshot)
        .unwrap();
    let mut ids = Vec::new();
    let t = chain.genesis_unix_ms;
    let year = 365 * DAY_MS;
    let half_year = year / 2;
    for (i, millions) in [21u64, 1, 18, 15, 10, 0, 0].into_iter().enumerate() {
        let pk = if i == 4 {
            hex::decode(&op.public_key).unwrap()
        } else {
            MlDsa65PrivateKey::from_seed_bytes([0x38 + i as u8; 32])
                .raw_pk_bytes()
                .to_vec()
        };
        let alg = CosePasskeyAlg::MlDsa65PostQuantum;
        let account = derive_account_id(alg, &pk, 0);
        ids.push(account);
        let amount = millions * 1_000_000 * MICRO_RTA;
        let bond = if i < 4 {
            MAINNET_MIN_L1_VALIDATOR_BOND_URTA
        } else {
            0
        };
        chain
            .apply_system_op(SystemOp::RegisterAccount {
                account,
                add_bond_urta: bond,
                add_liquid_urta: amount - bond,
                credential: PasskeyCredential {
                    cred_id: "pq".into(),
                    alg,
                    public_key_bytes: pk.into(),
                    webauthn_rp_id_sha256: None,
                },
                derivation_nonce: 0,
                pq_lock: true,
            })
            .unwrap();
        if i <= 1 {
            chain.accounts.get_mut(&account).unwrap().vesting = Some(Box::new(VestingSchedule {
                initial_locked_urta: amount,
                start_unix_ms: t,
                cliff_unix_ms: t + half_year,
                end_unix_ms: t + 4 * year,
            }));
        } else if i == 2 || i == 3 {
            chain.accounts.get_mut(&account).unwrap().vesting = Some(Box::new(VestingSchedule {
                initial_locked_urta: amount,
                start_unix_ms: t,
                cliff_unix_ms: t + year,
                end_unix_ms: t + if i == 2 { 5 * year } else { 4 * year },
            }));
        }
    }
    let user = ids[4];
    let tre_seed = 30_000_000 * MICRO_RTA;
    let seed = 5_000_000 * MICRO_RTA;
    chain
        .accounts
        .get_mut(&AccountId::TREASURY_POOL)
        .unwrap()
        .liquid_urta = tre_seed;
    chain
        .accounts
        .get_mut(&AccountId::INSURANCE_POOL)
        .unwrap()
        .liquid_urta = seed;
    chain.total_liquid_and_locked_supply_urta += tre_seed + seed;
    chain.clear_genesis_system_ops();
    let alloc = MainnetGenesisAllocation {
        ecosystem: vec![ids[0], ids[1], ids[5], ids[6]],
        team: vec![ids[2]],
        supporters: vec![ids[3]],
        liquidity: vec![user],
    };
    fs::write(
        dir.join("alloc.json"),
        rta_core::wire_codec::to_json_vec(&alloc).unwrap(),
    )
    .unwrap();
    let mut snap = chain.export_ledger_snapshot();
    snap.threshold_accounting.signed_genesis = true;
    snap.schedule_records(1).unwrap();
    snap.schedule_records_q1(1).unwrap();
    snap.schedule_records_q2(1, false).unwrap();
    snap.schedule_records_g1(1).unwrap();
    let sponsor = |s: &mut ChainLedgerSnapshot, gas| {
        s.accounts
            .iter_mut()
            .find(|a| a.account_id == ids[5])
            .unwrap()
            .minted_gas = gas;
        s.total_gas_supply = gas;
    };
    sponsor(&mut snap, 10000);
    snap.schedule_records_g2(1, ids[5], ids[6], std::array::from_fn(|i| ids[i]), 2000)
        .unwrap();
    let locked = snap.records.unwrap().locked_storage_gas_supply;
    sponsor(&mut snap, 0);
    snap.total_gas_supply = locked;
    fs::write(
        dir.join("before.cbor"),
        to_canonical_compact_vec(&snap).unwrap(),
    )
    .unwrap();
    let report = cli(&[
        "genesis",
        "set-min-bonds",
        "--snapshot",
        "before.cbor",
        "--out",
        "pinned.cbor",
        "--min-l1-bond",
        "10000",
        "--min-l2-bond",
        "100000",
    ]);
    assert_eq!(
        report["minL2SignerBondUrta"],
        MAINNET_MIN_L2_SIGNER_BOND_URTA
    );
    let g4 = PublicGenesis {
        version: rta_zk::threshold::VERSION,
        schema: rta_core::storage::STORAGE_SCHEMA_VERSION,
        anchor: chain.export_genesis_static_anchor(),
        snapshot: fs::read(dir.join("pinned.cbor")).unwrap().into(),
        validators: template
            .validator_accounts
            .keys()
            .map(|p| (*p.as_array()).into())
            .collect(),
        attestors: Default::default(),
        dkg_transcripts: Default::default(),
        member_votes: Default::default(),
        validator_votes: Default::default(),
        landmark_wots: None,
        epoch_start: None,
    };
    fs::write(
        dir.join("genesis4.cbor"),
        cbor2::to_canonical_vec(&g4).unwrap(),
    )
    .unwrap();
    // Pre-DKG `--snapshot` check passes on its own, while `--genesis` rejects < 64 validators!
    assert_eq!(
        cli(&[
            "genesis",
            "validate-mainnet",
            "--allocations",
            "alloc.json",
            "--snapshot",
            "pinned.cbor",
        ])["valid"],
        true
    );
    let under_sized = command(
        "rta-cli",
        &[
            "genesis",
            "validate-mainnet",
            "--allocations",
            "alloc.json",
            "--snapshot",
            "pinned.cbor",
            "--genesis",
            "genesis4.cbor",
        ],
    );
    assert!(
        !under_sized.status.success()
            && String::from_utf8_lossy(&under_sized.stderr)
                .contains("MAINNET_GENESIS_VALIDATOR_COUNT"),
        "{}",
        String::from_utf8_lossy(&under_sized.stderr)
    );

    // Full 64-validator + 3-committee (`Root` 11/16, `Ica` 9/13, `Tkd` 9/13) mainnet `PublicGenesis`:
    {
        use rta_core::{
            committee::{CommitteeEpochState, L2SignerRegistration, ThresholdKeySlot as Slot},
            threshold::{Accounting, Id},
        };
        use serde_bytes::{ByteArray, ByteBuf};

        let (m_tpl, _) = validator_setup(0x41, 64);
        let mut m_chain = m_tpl.instantiate_chain(&m_tpl.genesis_snapshot).unwrap();
        m_chain.tkd_mpk.threshold = 9;
        m_chain.tkd_mpk.num_parties = 13;
        m_chain.threshold_accounting =
            Accounting::genesis(m_chain.tkd_mpk.master_key_id().unwrap());
        m_chain.threshold_accounting.signed_genesis = true;
        let alg = CosePasskeyAlg::MlDsa65PostQuantum;
        let reg_pk = |c: &mut Chain, pk: &[u8], l1_bond: u64, liq: u64| -> AccountId {
            let acct = derive_account_id(alg, pk, 0);
            c.apply_system_op(SystemOp::RegisterAccount {
                account: acct,
                add_bond_urta: l1_bond,
                add_liquid_urta: liq,
                credential: PasskeyCredential {
                    cred_id: "pq".into(),
                    alg,
                    public_key_bytes: pk.to_vec().into(),
                    webauthn_rp_id_sha256: None,
                },
                derivation_nonce: 0,
                pq_lock: true,
            })
            .unwrap();
            acct
        };
        let mut val_accts = Vec::new();
        for i in 0..64u8 {
            let sk = MlDsa65PrivateKey::from_seed_bytes([0x41u8.wrapping_add(i); 32]);
            let pk = sk.public_key();
            let acct = reg_pk(
                &mut m_chain,
                pk.as_array(),
                MAINNET_MIN_L1_VALIDATOR_BOND_URTA,
                0,
            );
            m_chain.accounts.get_mut(&acct).unwrap().vesting = Some(Box::new(VestingSchedule {
                initial_locked_urta: MAINNET_MIN_L1_VALIDATOR_BOND_URTA,
                start_unix_ms: t,
                cliff_unix_ms: t + half_year,
                end_unix_ms: t + 4 * year,
            }));
            m_chain
                .accounts
                .get_mut(&acct)
                .unwrap()
                .set_randao_commit(crate::genesis::initial_validator_randao_commit(
                    &m_chain.chain_id,
                    acct,
                    &sk,
                ));
            val_accts.push(acct);
        }
        m_chain.set_beacon_l1_validators(val_accts.iter().copied());

        let mut eco_accts = val_accts.clone();
        let mut transcripts = BTreeMap::new();
        let mut seed_byte = 0x90u8;
        for slot in [Slot::Root, Slot::Ica, Slot::Tkd] {
            let count = if slot == Slot::Root { 16u32 } else { 13u32 };
            let mut members = BTreeMap::new();
            let mut shares = BTreeMap::new();
            let mut pairs = BTreeMap::new();
            for node in 1..=count {
                seed_byte = seed_byte.wrapping_add(1);
                let sk = MlDsa65PrivateKey::from_seed_bytes([seed_byte; 32]);
                let extra = if slot == Slot::Root && node == 1 {
                    22_000_000 * MICRO_RTA
                        - 64 * MAINNET_MIN_L1_VALIDATOR_BOND_URTA
                        - 42 * MAINNET_MIN_L2_SIGNER_BOND_URTA
                } else {
                    0
                };
                let acct = reg_pk(&mut m_chain, sk.raw_pk_bytes(), 0, extra);
                m_chain
                    .seed_genesis_l2_signer_bond(acct, MAINNET_MIN_L2_SIGNER_BOND_URTA)
                    .unwrap();
                m_chain.accounts.get_mut(&acct).unwrap().vesting =
                    Some(Box::new(VestingSchedule {
                        initial_locked_urta: MAINNET_MIN_L2_SIGNER_BOND_URTA + extra,
                        start_unix_ms: t,
                        cliff_unix_ms: t + half_year,
                        end_unix_ms: t + 4 * year,
                    }));
                let (ek, _) =
                    rta_zk::kem_delivery::ml_kem_768_keygen_from_seed([seed_byte; 32], [seed_byte ^ 0x5a; 32]);
                m_chain.l2_signers.insert(
                    acct,
                    L2SignerRegistration {
                        account: acct,
                        auth_pk: ByteArray::new(*sk.raw_pk_bytes()),
                        kem_ek: ByteBuf::from(ek.to_vec()),
                        endpoint_hint: format!("127.0.0.1:{}", 19_000 + u16::from(seed_byte)),
                        registered_height: 0,
                        active: true,
                        key_lock_until_height: 0,
                    },
                );
                eco_accts.push(acct);
                members.insert(node, acct);
                shares.insert(node, Id::new([slot.tag_byte(); 32]));
                if slot == Slot::Tkd {
                    for prev in 1..node {
                        pairs.insert((prev, node), Id::new([1u8; 32]));
                    }
                }
            }
            let pk_bytes = match slot {
                Slot::Ica => m_chain.ica_transcript.pk_bytes.to_vec(),
                Slot::Root => MlDsa65PrivateKey::from_seed_bytes([0xEE; 32])
                    .raw_pk_bytes()
                    .to_vec(),
                Slot::Tkd => cbor2::to_canonical_vec(&m_chain.tkd_mpk).unwrap(),
            };
            transcripts.insert(slot, Id::new([slot.tag_byte(); 32]));
            m_chain
                .bootstrap_committee_epoch(CommitteeEpochState {
                    key_slot: slot,
                    epoch: 1,
                    threshold: if count == 16 { 11 } else { 9 },
                    public_key_bytes: pk_bytes.into(),
                    members,
                    share_commitments: shares,
                    transport_keys: BTreeMap::new(),
                    pending_reshare: None,
                    pairwise_seed_commitments: pairs.clone(),
                    pair_versions: pairs.keys().map(|&k| (k, 1)).collect(),
                    active_signing_disputes: BTreeMap::new(),
                })
                .unwrap();
        }
        let mk_role = |c: &mut Chain, s: u8, millions: u64, linear_years: Option<u64>| {
            let sk = MlDsa65PrivateKey::from_seed_bytes([s; 32]);
            let amt = millions * 1_000_000 * MICRO_RTA;
            let acct = reg_pk(c, sk.raw_pk_bytes(), 0, amt);
            if let Some(yrs) = linear_years {
                let year = 365 * DAY_MS;
                c.accounts.get_mut(&acct).unwrap().vesting = Some(Box::new(VestingSchedule {
                    initial_locked_urta: amt,
                    start_unix_ms: t,
                    cliff_unix_ms: t + year,
                    end_unix_ms: t + (1 + yrs) * year,
                }));
            }
            acct
        };
        let m_team = mk_role(&mut m_chain, 0xE1, 18, Some(4));
        let m_sup = mk_role(&mut m_chain, 0xE2, 15, Some(3));
        let m_liq = mk_role(&mut m_chain, 0xE3, 10, None);
        let m_sponsor = mk_role(&mut m_chain, 0xE4, 0, None);
        let m_reviewer = mk_role(&mut m_chain, 0xE5, 0, None);
        eco_accts.extend([m_sponsor, m_reviewer]);
        m_chain
            .accounts
            .get_mut(&AccountId::TREASURY_POOL)
            .unwrap()
            .liquid_urta = tre_seed;
        m_chain
            .accounts
            .get_mut(&AccountId::INSURANCE_POOL)
            .unwrap()
            .liquid_urta = seed;
        m_chain.total_liquid_and_locked_supply_urta += tre_seed + seed;
        m_chain.clear_genesis_system_ops();

        let m_alloc = MainnetGenesisAllocation {
            ecosystem: eco_accts,
            team: vec![m_team],
            supporters: vec![m_sup],
            liquidity: vec![m_liq],
        };
        fs::write(
            dir.join("alloc_full.json"),
            rta_core::wire_codec::to_json_vec(&m_alloc).unwrap(),
        )
        .unwrap();
        let mut m_snap = m_chain.export_ledger_snapshot();
        m_snap.schedule_records(1).unwrap();
        m_snap.schedule_records_q1(1).unwrap();
        m_snap.schedule_records_q2(1, false).unwrap();
        m_snap.schedule_records_g1(1).unwrap();
        let set_sp_gas = |s: &mut ChainLedgerSnapshot, gas| {
            s.accounts
                .iter_mut()
                .find(|a| a.account_id == m_sponsor)
                .unwrap()
                .minted_gas = gas;
            s.total_gas_supply = gas;
        };
        set_sp_gas(&mut m_snap, 10_000);
        m_snap
            .schedule_records_g2(
                1,
                m_sponsor,
                m_reviewer,
                std::array::from_fn(|i| val_accts[i]),
                2_000,
            )
            .unwrap();
        let m_locked = m_snap.records.unwrap().locked_storage_gas_supply;
        set_sp_gas(&mut m_snap, 0);
        m_snap.total_gas_supply = m_locked;
        fs::write(
            dir.join("m_before.cbor"),
            to_canonical_compact_vec(&m_snap).unwrap(),
        )
        .unwrap();
        cli(&[
            "genesis",
            "set-min-bonds",
            "--snapshot",
            "m_before.cbor",
            "--out",
            "m_pinned.cbor",
            "--min-l1-bond",
            "10000",
            "--min-l2-bond",
            "100000",
        ]);
        let g = PublicGenesis {
            version: rta_zk::threshold::VERSION,
            schema: rta_core::storage::STORAGE_SCHEMA_VERSION,
            anchor: m_chain.export_genesis_static_anchor(),
            snapshot: fs::read(dir.join("m_pinned.cbor")).unwrap().into(),
            validators: m_tpl
                .validator_accounts
                .keys()
                .map(|p| (*p.as_array()).into())
                .collect(),
            attestors: Default::default(),
            dkg_transcripts: transcripts,
            member_votes: Default::default(),
            validator_votes: Default::default(),
            landmark_wots: None,
            epoch_start: None,
        };
        fs::write(
            dir.join("genesis.cbor"),
            cbor2::to_canonical_vec(&g).unwrap(),
        )
        .unwrap();
        let validate = |snapshot: &'static str| {
            [
                "genesis",
                "validate-mainnet",
                "--allocations",
                "alloc_full.json",
                "--snapshot",
                snapshot,
                "--genesis",
                "genesis.cbor",
            ]
        };
        let report = cli(&validate("m_pinned.cbor"));
        assert_eq!(report["valid"], true);
        assert_eq!(report["l1Validators"], 64);
        assert_eq!(report["genesisDigestHex"], hex::encode(g.digest().unwrap()));
        assert_eq!(report["votesVerified"], false);
        let mismatch = command("rta-cli", &validate("m_before.cbor"));
        assert!(
            !mismatch.status.success()
                && String::from_utf8_lossy(&mismatch.stderr).contains("GENESIS_SNAPSHOT_MISMATCH")
        );
    }

    // The live RPC uses an isolated development chain, with nonzero, distinct commission rates.
    chain
        .seed_genesis_l2_signer_bond(user, 100 * MICRO_RTA)
        .unwrap();
    for (id, bps) in [(ids[0], 317), (ids[1], 621)] {
        chain
            .accounts
            .get_mut(&id)
            .unwrap()
            .stake
            .as_mut()
            .unwrap()
            .commission_bps = bps;
    }
    chain
        .apply_system_op(SystemOp::FaucetCredit {
            account: user,
            opening: None,
            add_bond_urta: 0,
            add_liquid_urta: 0,
            add_gas: 10,
        })
        .unwrap();
    template.set_genesis_state_from_chain(&mut chain);
    let leader = schemes[0].signing_key().unwrap().public_key();
    let state = Arc::new(Mutex::new(ConsensusState::new(
        template,
        schemes[0].clone(),
    )));
    let bind = "127.0.0.1:0".parse().unwrap();
    let rpc = spawn_validator_rpc_server(bind, state.clone(), leader.clone(), None).unwrap();
    let addr = rpc.local_addr.to_string();
    let gateway = spawn_gateway_edge_server(GatewayEdgeConfig {
        bind_addr: bind,
        public_base_url: String::new(),
        upstream_validators: vec![addr.clone()],
        acme_upstream: None,
        upstream_timeout: Duration::from_secs(10),
    })
    .unwrap();
    let url = format!("http://{}", gateway.local_addr);
    let submit = |args: &[&str], view: u64| {
        let mut flags = vec!["tx"];
        flags.extend_from_slice(args);
        flags.extend(["--key", "operator.json", "--url", &url]);
        assert_eq!(cli(&flags)["accepted"], true);
        let mut st = state.lock().unwrap();
        let ctx = SimplexContext {
            round: Round::new(Epoch::new(0), View::new(view)),
            leader: leader.clone(),
            parent: (View::new(view - 1), st.tip_digest),
        };
        let (digest, block) = st.build_proposal(&ctx).unwrap();
        let cert = finalization_certificate(&schemes, &block, digest);
        let tx = block
            .reconstruct_txs()
            .unwrap()
            .pop()
            .expect("user transaction included");
        st.try_commit_finalization(0, view, digest, cert).unwrap();
        assert_eq!(st.account_state(user).unwrap().tx_nonce, view);
        tx.payload
    };
    let from = ids[0].to_string();
    let to = ids[1].to_string();
    assert!(matches!(
        submit(&["delegate", "--validator", &from, "--amount", "1"], 1),
        SystemPrimitivePayload::DelegateStake {
            max_commission_bps: 317,
            ..
        }
    ));
    assert!(matches!(
        submit(
            &[
                "redelegate",
                "--validator",
                &from,
                "--to-validator",
                &to,
                "--amount",
                "1",
                "--cbor"
            ],
            2
        ),
        SystemPrimitivePayload::RedelegateStake {
            max_commission_bps: 621,
            ..
        }
    ));
    run("rta-signer", &["--init-vault", "--vault-dir", "vault"]);
    let id = user.to_string();
    let register = [
        "--register-l2",
        &id,
        "--endpoint",
        "127.0.0.1:9010",
        "--chain-id",
        &chain.chain_id,
        "--validator-rpc",
        &addr,
        "--vault-dir",
        "vault",
    ];
    let guard = fs::OpenOptions::new()
        .write(true)
        .open(dir.join("vault/.rta-signer.lock"))
        .unwrap();
    guard.try_lock().unwrap();
    let busy = command("rta-signer", &register);
    assert!(
        !busy.status.success()
            && String::from_utf8_lossy(&busy.stderr).contains("SIGNER_VAULT_BUSY")
    );
    drop(guard);
    fs::write(dir.join("registration.cbor"), run("rta-signer", &register)).unwrap();
    let payload = submit(&["register-l2-signer", "--file", "registration.cbor"], 3);
    let SystemPrimitivePayload::RegisterL2Signer {
        auth_pk,
        kem_ek,
        liveness_sig: Some(_),
        ..
    } = payload
    else {
        panic!()
    };
    let st = state.lock().unwrap();
    let reg = &st.canonical_chain.l2_signers[&user];
    assert_eq!(reg.auth_pk, auth_pk);
    assert_eq!(reg.kem_ek, kem_ek);
    assert!(reg.active);
}
