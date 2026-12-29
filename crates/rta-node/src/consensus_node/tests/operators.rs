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
    for (i, millions) in [35u64, 20, 18, 15, 7, 0, 0].into_iter().enumerate() {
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
        if i == 2 || i == 3 {
            let year = 365 * DAY_MS;
            chain.accounts.get_mut(&account).unwrap().vesting = Some(Box::new(VestingSchedule {
                initial_locked_urta: amount,
                start_unix_ms: t,
                cliff_unix_ms: t + year,
                end_unix_ms: t + if i == 2 { 5 * year } else { 4 * year },
            }));
        }
    }
    let user = ids[4];
    let seed = 5_000_000 * MICRO_RTA;
    chain
        .accounts
        .get_mut(&AccountId::INSURANCE_POOL)
        .unwrap()
        .liquid_urta = seed;
    chain.total_liquid_and_locked_supply_urta += seed;
    chain.clear_genesis_system_ops();
    let alloc = MainnetGenesisAllocation {
        ecosystem: vec![ids[0]],
        foundation: vec![ids[1], ids[5], ids[6]],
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
    let g = PublicGenesis {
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
        dir.join("genesis.cbor"),
        cbor2::to_canonical_vec(&g).unwrap(),
    )
    .unwrap();
    let validate = |snapshot: &'static str| {
        [
            "genesis",
            "validate-mainnet",
            "--allocations",
            "alloc.json",
            "--snapshot",
            snapshot,
            "--genesis",
            "genesis.cbor",
        ]
    };
    assert_eq!(cli(&validate("pinned.cbor")[..6])["valid"], true);
    let report = cli(&validate("pinned.cbor"));
    assert_eq!(report["genesisDigestHex"], hex::encode(g.digest().unwrap()));
    assert_eq!(report["votesVerified"], false);
    let mismatch = command("rta-cli", &validate("before.cbor"));
    assert!(
        !mismatch.status.success()
            && String::from_utf8_lossy(&mismatch.stderr).contains("GENESIS_SNAPSHOT_MISMATCH")
    );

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
