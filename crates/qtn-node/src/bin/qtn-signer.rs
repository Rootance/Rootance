//! `qtn-signer` — Isolated L2 Threshold CA & `PQ-vetKD` Signer Binary
//! (`RFC-001` §4.2 & `RFC-002` §6).
//!
//! Security & process isolation boundary:
//! - Holds ONLY THIS replica's encrypted vault inside Commonware ping-pong [`Metadata`](commonware_storage::metadata::Metadata)
//!   (`ChaCha20-Poly1305` + Argon2id + `CRC32`) and its fixed-frame `CRC32`-verified
//!   append-only Nonce WAL (`journal::contiguous::fixed::Journal<E, ConsumedNonceFrame>`, `128 B`).
//! - Refuses `devnet_keys.cbor`. The status daemon has no signing RPC.
//! - The reported upstream height is diagnostic only. The worker library
//!   requires separate authenticated finality and state proofs for each action.

use commonware_cryptography::Signer as _;
use commonware_runtime::{tokio as cw_tokio, Runner as _, Supervisor as _};
use qtn_core::{
    chain_kernel::{derive_account_id, CosePasskeyAlg},
    committee::ThresholdKeySlot,
};
use qtn_node::{
    gateway_edge::forward_http_once,
    mldsa_scheme::MlDsa65PrivateKey,
    signer_vault::{IsolatedSignerVault, SignerVaultData},
};

use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::net::{SocketAddr, TcpListener};
use std::path::PathBuf;
use std::time::Duration;
use zeroize::Zeroizing;

const SIGNER_PARTITION_PREFIX: &str = "qtn-signer";

const USAGE: &str = "\
qtn-signer — QuantumTrust Network Isolated L2 Threshold & PQ-vetKD Signer

USAGE:
  qtn-signer --init-vault --vault-dir <DIR> --node-id <U32> [--slot root|ica|vetkd] [--epoch <U64>]
  qtn-signer --inspect-vault --vault-dir <DIR>
  qtn-signer --mpc-self-test
  qtn-signer --ceremony <PLAN.cbor> --vault-dir <DIR>
  qtn-signer --endorse-genesis <FILE> --expect-digest <HEX> --vault-dir <DIR>
  qtn-signer --worker --genesis <FILE> --chain-id <ID> --validators <PK@IP:PORT,...> --vault-dir <DIR> [--dev]
  qtn-signer --driver --validator-rpc <HOST:PORT> --worker-specs <JSON> [--gateway <HOST:PORT>] [--poll-ms <U64>]
  qtn-signer --vault-dir <DIR> --validator-rpc <HOST:PORT> [--bind <IP:PORT>]

OPTIONS:
  --vault-dir <DIR>            Directory holding Commonware Metadata vault & fixed::Journal Nonce WAL (default: ./qtn-signer-vault)
  --passphrase-file <PATH>     Read vault passphrase from a 0600/0400 file, FIFO, or systemd credential path (recommended)
  --passphrase-stdin           Read single-line vault passphrase from stdin (not compatible with --worker)
  --passphrase-env <ENV>       [Deprecated] Environment variable containing vault passphrase (default fallback: QTN_SIGNER_PASSPHRASE)
  --init-vault                 Generate fresh isolated ML-DSA-65 + ML-KEM-768 keys in encrypted Commonware Metadata vault
  --inspect-vault              Decrypt vault and print public identity metadata (zero secrets), then exit
  --mpc-self-test              Run the 3-of-5 self-test (requires --features simulation)
  --node-id <U32>              1-based replica NodeId for --init-vault (default: 1)
  --slot <root|ica|vetkd>      Threshold key slot for --init-vault (default: ica)
  --epoch <U64>                Initial committee epoch for --init-vault (default: 1)
  --endorse-genesis <FILE>     Verify this holder's DKG and output its GenesisMember vote
  --expect-digest <HEX>        Independently pinned 32-byte PublicGenesis digest
  --ceremony <PLAN.cbor>       Run one locally pinned DKG or nonce ceremony, output public CBOR
  --successor-peers <FILE>     Locally pinned candidate peer roster for the worker
  --worker                     Serve bounded CBOR jobs on a private stdin/stdout pipe
  --driver                     Drive vetKD and StrongBeacon orders by default
  --issuer-jobs <DIR>          Drive leaf and CRL orders for --slot ica|root using local IssuerJob inputs
  --replenish-vetkd <CAPACITY> Run with --worker and --mpc-peers on every holder, output CBOR tx payload
  --worker-specs <JSON>        JSON array of {node_id, vault_dir, passphrase_file, genesis, chain_id, validators, dev?} for --driver
  --gateway <HOST:PORT>        Target gateway/validator RPC for submitting /chain/threshold commands (default: --validator-rpc)
  --poll-ms <U64>              Polling interval in ms for --driver (default: 1000)
  --genesis <FILE>             Signed public genesis for the worker
  --chain-id <ID>              Independently pinned chain ID
  --validators <LIST>          Pinned validator public keys and RPC addresses
  --mpc-peers <FILE>           Local canonical CBOR NodeId -> Peer map for signing MPC
  --dev                        Worker only, allow 4..63 pinned loopback test validators
  --validator-rpc <HOST:PORT>  Upstream qtn-validator RPC endpoint to follow finalized L1 blocks
  --bind <IP:PORT>             Local status / signer health bind address (default: 127.0.0.1:27656)
  -V, --version                Print version
  -h, --help                   Show this help message
";

#[derive(Clone, Debug)]
enum PassphraseSource {
    File(PathBuf),
    Stdin,
    Env(String),
}

fn trim_single_trailing_newline(buf: &mut Vec<u8>) {
    if buf.last() == Some(&b'\n') {
        buf.pop();
        if buf.last() == Some(&b'\r') {
            buf.pop();
        }
    }
}

fn read_passphrase_from_file(path: &std::path::Path) -> Result<Zeroizing<Vec<u8>>, String> {
    let meta = std::fs::metadata(path)
        .map_err(|e| format!("cannot stat --passphrase-file {}: {e}", path.display()))?;
    #[cfg(unix)]
    if meta.is_file() {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o777;
        if (mode & 0o077) != 0 {
            return Err(format!(
                "SECURITY_BOUNDARY: --passphrase-file {} has insecure permissions {:04o}; chmod 0600 or 0400 required",
                path.display(),
                mode
            ));
        }
    }
    let mut raw = Zeroizing::new(
        std::fs::read(path)
            .map_err(|e| format!("failed to read --passphrase-file {}: {e}", path.display()))?,
    );
    trim_single_trailing_newline(&mut raw);
    if raw.is_empty() {
        return Err(format!("--passphrase-file {} is empty", path.display()));
    }
    Ok(raw)
}

fn read_passphrase(src: &PassphraseSource) -> Zeroizing<Vec<u8>> {
    match src {
        PassphraseSource::File(path) => read_passphrase_from_file(path).unwrap_or_else(|e| {
            eprintln!("error: {e}");
            std::process::exit(2);
        }),
        PassphraseSource::Stdin => {
            use std::io::BufRead;
            let mut line = Zeroizing::new(String::new());
            if let Err(e) = std::io::stdin().lock().read_line(&mut line) {
                eprintln!("error: failed to read vault passphrase from stdin: {e}");
                std::process::exit(2);
            }
            let mut raw = Zeroizing::new(core::mem::take(&mut *line).into_bytes());
            trim_single_trailing_newline(&mut raw);
            if raw.is_empty() {
                eprintln!("error: vault passphrase read from --passphrase-stdin is empty");
                std::process::exit(2);
            }
            raw
        }
        PassphraseSource::Env(env_var) => match std::env::var(env_var) {
            Ok(val) if !val.is_empty() => {
                eprintln!(
                    "warning: [X-03] reading vault passphrase from environment variable '{env_var}' \
                     is deprecated (visible via process environ / child inheritance); prefer \
                     --passphrase-file <0600-PATH> or --passphrase-stdin"
                );
                Zeroizing::new(val.into_bytes())
            }
            _ => {
                eprintln!(
                    "error: pass --passphrase-file <0600-PATH> or --passphrase-stdin \
                     (or deprecated '{env_var}' env var)"
                );
                std::process::exit(2);
            }
        },
    }
}

fn ensure_secure_vault_dir(dir: &std::path::Path, create_if_missing: bool) -> Result<(), String> {
    if create_if_missing {
        if dir.exists()
            && std::fs::read_dir(dir)
                .map_err(|e| e.to_string())?
                .next()
                .is_some()
        {
            return Err("new signer vault requires an empty directory".into());
        }
        std::fs::create_dir_all(dir)
            .map_err(|e| format!("create_dir_all({}): {e}", dir.display()))?;
    }
    #[cfg(unix)]
    if dir.exists() {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("chmod 0700 ({}): {e}", dir.display()))?;
    }
    Ok(())
}

fn parse_slot(raw: &str) -> Result<ThresholdKeySlot, String> {
    match raw.to_ascii_lowercase().as_str() {
        "root" => Ok(ThresholdKeySlot::Root),
        "ica" => Ok(ThresholdKeySlot::Ica),
        "vetkd" => Ok(ThresholdKeySlot::VetKd),
        other => Err(format!(
            "invalid --slot '{other}'; expected one of: root, ica, vetkd"
        )),
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut vault_dir = PathBuf::from("./qtn-signer-vault");
    let mut passphrase_src: Option<PassphraseSource> = None;
    let mut ceremony = None;
    let mut worker = false;
    let mut replenish = None;
    let mut driver = false;
    let mut worker_specs_path: Option<PathBuf> = None;
    let mut issuer_jobs = None;
    let mut gateway_rpc: Option<String> = None;
    let mut poll_ms: u64 = 1_000;
    let mut endorse = None;
    let mut expected = None;
    let mut dev = false;
    let mut genesis = None;
    let mut validators = None;
    let mut mpc_peers = None;
    let mut successor_peers = None;
    let mut chain_id = None;
    let mut init_vault = false;
    let mut inspect_vault = false;
    let mut mpc_self_test = false;
    let mut node_id: u32 = 1;
    let mut key_slot = ThresholdKeySlot::Ica;
    let mut epoch: u64 = 1;
    let mut validator_rpc: Option<String> = None;
    let mut bind_addr: SocketAddr = "127.0.0.1:27656".parse().unwrap();

    let mut idx = 0;
    while idx < args.len() {
        match args[idx].as_str() {
            "-h" | "--help" => {
                print!("{USAGE}");
                return;
            }
            "-V" | "--version" => {
                println!("qtn-signer {}", env!("CARGO_PKG_VERSION"));
                return;
            }
            "--ceremony" => {
                ceremony = Some(args.get(idx + 1).map(PathBuf::from).unwrap_or_else(|| {
                    eprintln!("--ceremony requires a file");
                    std::process::exit(2)
                }));
                idx += 2;
            }
            "--endorse-genesis" | "--expect-digest" => {
                let Some(arg) = args.get(idx + 1) else {
                    eprintln!("missing argument");
                    std::process::exit(2)
                };
                if args[idx] == "--endorse-genesis" {
                    endorse = Some(arg.clone());
                } else {
                    expected = Some(arg.clone());
                }
                idx += 2;
            }
            "--replenish-vetkd" => {
                replenish = Some(
                    args.get(idx + 1)
                        .and_then(|s| s.parse::<u64>().ok())
                        .unwrap_or_else(|| {
                            eprintln!("--replenish-vetkd requires a new total capacity");
                            std::process::exit(2);
                        }),
                );
                idx += 2;
            }
            "--worker" => {
                worker = true;
                idx += 1;
            }
            "--driver" => {
                driver = true;
                idx += 1;
            }
            "--issuer-jobs" => {
                issuer_jobs = Some(args.get(idx + 1).map(PathBuf::from).unwrap_or_else(|| {
                    eprintln!("--issuer-jobs requires an input directory");
                    std::process::exit(2)
                }));
                idx += 2;
            }
            "--worker-specs" => {
                worker_specs_path = Some(args.get(idx + 1).map(PathBuf::from).unwrap_or_else(|| {
                    eprintln!("--worker-specs requires a JSON file path");
                    std::process::exit(2)
                }));
                idx += 2;
            }
            "--gateway" => {
                gateway_rpc = Some(args.get(idx + 1).cloned().unwrap_or_else(|| {
                    eprintln!("--gateway requires <HOST:PORT>");
                    std::process::exit(2)
                }));
                idx += 2;
            }
            "--poll-ms" => {
                poll_ms = args
                    .get(idx + 1)
                    .and_then(|s| s.parse::<u64>().ok())
                    .filter(|ms| *ms >= 100)
                    .unwrap_or_else(|| {
                        eprintln!("--poll-ms requires an integer >= 100");
                        std::process::exit(2)
                    });
                idx += 2;
            }
            "--dev" => {
                dev = true;
                idx += 1;
            }
            "--validators" | "--chain-id" | "--genesis" | "--mpc-peers" | "--successor-peers" => {
                let Some(arg) = args.get(idx + 1) else {
                    eprintln!("missing value for {}", args[idx]);
                    std::process::exit(2)
                };
                let dest = match args[idx].as_str() {
                    "--validators" => &mut validators,
                    "--chain-id" => &mut chain_id,
                    "--mpc-peers" => &mut mpc_peers,
                    "--successor-peers" => &mut successor_peers,
                    _ => &mut genesis,
                };
                *dest = Some(arg.clone());
                idx += 2;
            }
            "--init-vault" => {
                init_vault = true;
                idx += 1;
            }
            "--inspect-vault" => {
                inspect_vault = true;
                idx += 1;
            }
            "--mpc-self-test" => {
                mpc_self_test = true;
                idx += 1;
            }
            "--vault-dir" => {
                idx += 1;
                vault_dir = PathBuf::from(args.get(idx).unwrap_or_else(|| {
                    eprintln!("error: --vault-dir requires a path");
                    std::process::exit(2);
                }));
                idx += 1;
            }
            "--passphrase-file" => {
                idx += 1;
                let p = args.get(idx).map(PathBuf::from).unwrap_or_else(|| {
                    eprintln!("error: --passphrase-file requires a path");
                    std::process::exit(2);
                });
                if passphrase_src.replace(PassphraseSource::File(p)).is_some() {
                    eprintln!("error: specify at most one of --passphrase-file, --passphrase-stdin, --passphrase-env");
                    std::process::exit(2);
                }
                idx += 1;
            }
            "--passphrase-stdin" => {
                if passphrase_src.replace(PassphraseSource::Stdin).is_some() {
                    eprintln!("error: specify at most one of --passphrase-file, --passphrase-stdin, --passphrase-env");
                    std::process::exit(2);
                }
                idx += 1;
            }
            "--passphrase-env" => {
                idx += 1;
                let env_name = args.get(idx).cloned().unwrap_or_else(|| {
                    eprintln!("error: --passphrase-env requires an env var name");
                    std::process::exit(2);
                });
                if passphrase_src
                    .replace(PassphraseSource::Env(env_name))
                    .is_some()
                {
                    eprintln!("error: specify at most one of --passphrase-file, --passphrase-stdin, --passphrase-env");
                    std::process::exit(2);
                }
                idx += 1;
            }
            "--node-id" => {
                idx += 1;
                let v = args.get(idx).unwrap_or_else(|| {
                    eprintln!("error: --node-id requires a u32");
                    std::process::exit(2);
                });
                node_id = v.parse().unwrap_or_else(|e| {
                    eprintln!("error: invalid --node-id '{v}': {e}");
                    std::process::exit(2);
                });
                idx += 1;
            }
            "--slot" => {
                idx += 1;
                let v = args.get(idx).unwrap_or_else(|| {
                    eprintln!("error: --slot requires root|ica|vetkd");
                    std::process::exit(2);
                });
                key_slot = parse_slot(v).unwrap_or_else(|e| {
                    eprintln!("error: {e}");
                    std::process::exit(2);
                });
                idx += 1;
            }
            "--epoch" => {
                idx += 1;
                let v = args.get(idx).unwrap_or_else(|| {
                    eprintln!("error: --epoch requires a u64");
                    std::process::exit(2);
                });
                epoch = v.parse().unwrap_or_else(|e| {
                    eprintln!("error: invalid --epoch '{v}': {e}");
                    std::process::exit(2);
                });
                idx += 1;
            }
            "--validator-rpc" => {
                idx += 1;
                validator_rpc = Some(args.get(idx).cloned().unwrap_or_else(|| {
                    eprintln!("error: --validator-rpc requires <HOST:PORT>");
                    std::process::exit(2);
                }));
                idx += 1;
            }
            "--bind" => {
                idx += 1;
                let v = args.get(idx).unwrap_or_else(|| {
                    eprintln!("error: --bind requires <IP:PORT>");
                    std::process::exit(2);
                });
                bind_addr = v.parse().unwrap_or_else(|e| {
                    eprintln!("error: invalid --bind '{v}': {e}");
                    std::process::exit(2);
                });
                idx += 1;
            }
            other => {
                eprintln!("error: unknown option '{other}'\n\n{USAGE}");
                std::process::exit(2);
            }
        }
    }

    if issuer_jobs.is_some() && (!driver || key_slot == ThresholdKeySlot::VetKd)
        || (replenish.is_some() && !worker)
        || endorse.is_some() != expected.is_some()
        || [
            endorse.is_some(),
            ceremony.is_some(),
            worker,
            driver,
            init_vault,
            inspect_vault,
            mpc_self_test,
        ]
        .iter()
        .filter(|&&x| x)
        .count()
            > 1
        || (endorse.is_some() || worker || ceremony.is_some()) && validator_rpc.is_some()
        || !worker
            && (dev
                || mpc_peers.is_some()
                || successor_peers.is_some()
                || genesis.is_some()
                || chain_id.is_some()
                || validators.is_some())
    {
        eprintln!("conflicting signer modes or worker-only options");
        std::process::exit(2);
    }
    if driver {
        let upstream = validator_rpc.unwrap_or_else(|| {
            eprintln!("error: --driver requires --validator-rpc <HOST:PORT>");
            std::process::exit(2);
        });
        let specs_file = worker_specs_path.unwrap_or_else(|| {
            eprintln!("error: --driver requires --worker-specs <JSON>");
            std::process::exit(2);
        });
        let submit_target = gateway_rpc.unwrap_or_else(|| upstream.clone());
        if let Err(e) = run_autonomous_order_driver(
            &upstream,
            &submit_target,
            &specs_file,
            poll_ms,
            issuer_jobs.map(|p| (key_slot, p)),
        ) {
            eprintln!("qtn-signer --driver stopped: {e}");
            std::process::exit(1);
        }
        return;
    }
    #[cfg(not(feature = "simulation"))]
    if mpc_self_test {
        eprintln!("--mpc-self-test requires a build with --features simulation");
        std::process::exit(2);
    }
    #[cfg(feature = "simulation")]
    if mpc_self_test {
        match run_mpc_self_test() {
            Ok(report_json) => {
                println!("{}", serde_json::to_string_pretty(&report_json).unwrap());
                return;
            }
            Err(e) => {
                eprintln!("error: {e}");
                std::process::exit(1);
            }
        }
    }

    // Security invariant: refuse if the user pointed --vault-dir directly at a legacy devnet_keys.cbor.
    if vault_dir
        .file_name()
        .and_then(|s| s.to_str())
        .is_some_and(|n| n == "devnet_keys.cbor")
        || vault_dir.join("devnet_keys.cbor").exists()
    {
        eprintln!(
            "error: SECURITY_BOUNDARY: qtn-signer refuses legacy devnet_keys.cbor; use an isolated --vault-dir"
        );
        std::process::exit(2);
    }

    if let Err(e) = ensure_secure_vault_dir(&vault_dir, init_vault) {
        eprintln!(
            "error: failed to enforce 0700 permissions on --vault-dir {}: {e}",
            vault_dir.display()
        );
        std::process::exit(1);
    }

    if worker && matches!(passphrase_src, Some(PassphraseSource::Stdin)) {
        eprintln!("error: --passphrase-stdin cannot be combined with --worker (stdin carries CBOR jobs); use --passphrase-file");
        std::process::exit(2);
    }
    let resolved_passphrase_src =
        passphrase_src.unwrap_or_else(|| PassphraseSource::Env("QTN_SIGNER_PASSPHRASE".to_string()));
    let passphrase = read_passphrase(&resolved_passphrase_src);
    let vault_dir_display = vault_dir.display().to_string();
    let rt_cfg = cw_tokio::Config::default().with_storage_directory(vault_dir);
    let runner = cw_tokio::Runner::new(rt_cfg);

    if init_vault {
        let max_id = if key_slot == ThresholdKeySlot::Root {
            16
        } else {
            13
        };
        if epoch == 0 || !(1..=max_id).contains(&node_id) {
            eprintln!("error: --epoch must be positive and --node-id in 1..={max_id}");
            std::process::exit(2);
        }
        runner.start(|context| async move {
            let data = SignerVaultData::generate_fresh(
                node_id,
                key_slot,
                epoch,
                Vec::new(),
                Vec::new(),
                BTreeMap::new(),
            );
            let vault = IsolatedSignerVault::create(
                context.child("vault"),
                SIGNER_PARTITION_PREFIX,
                data,
                &passphrase,
            )
            .await
            .unwrap_or_else(|e| {
                eprintln!("error: failed to initialize signer vault in {vault_dir_display}: {e}");
                std::process::exit(1);
            });
            let auth_pk = MlDsa65PrivateKey::from_seed_bytes(*vault.data.auth_sk_seed).public_key();
            let acct = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, auth_pk.as_array(), 0);
            println!("initialized isolated Commonware signer vault at {vault_dir_display}");
            println!("node_id={}", vault.data.node_id);
            println!("key_slot={:?}", vault.data.key_slot);
            println!("epoch={}", vault.data.epoch);
            println!("signer_account_id={acct}");
            println!("auth_ml_dsa_65_pk_hex={}", hex::encode(auth_pk.as_array()));
            println!("kem_ml_kem_768_ek_hex={}", hex::encode(&vault.data.kem_ek));
        });
        return;
    }

    if inspect_vault {
        runner.start(|context| async move {
            let vault = IsolatedSignerVault::open(
                context.child("vault"),
                SIGNER_PARTITION_PREFIX,
                &passphrase,
            )
            .await
            .unwrap_or_else(|e| {
                eprintln!("error: failed to open signer vault in {vault_dir_display}: {e}");
                std::process::exit(1);
            });
            let auth_pk = MlDsa65PrivateKey::from_seed_bytes(*vault.data.auth_sk_seed).public_key();
            let acct = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, auth_pk.as_array(), 0);
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "role": "qtn-signer",
                    "version": env!("CARGO_PKG_VERSION"),
                    "node_id": vault.data.node_id,
                    "key_slot": format!("{:?}", vault.data.key_slot),
                    "epoch": vault.data.epoch,
                    "signer_account_id": acct.to_string(),
                    "auth_ml_dsa_65_pk_hex": hex::encode(auth_pk.as_array()),
                    "kem_ml_kem_768_ek_hex": hex::encode(&vault.data.kem_ek),
                    "has_active_share": vault.data.has_active_share(),
                    "pairwise_peers": vault.data.pairwise_seeds.len(),
                    "wal_backend": "commonware::journal::contiguous::fixed::Journal<ConsumedNonceFrame>",
                    "wal_frame_bytes": 128,
                    "wal_frames_total": vault.wal_frame_count(),
                    "wal_consumed_bundles": vault.consumed_bundle_count(),
                    "wal_consumed_vetkd_sessions": vault.consumed_vetkd_count(),
                    "blind_signing_allowed": false,
                    "protocol_version": 21, "signing_ready": vault.data.has_active_share(), "mpc_profile": "profile-p2-v3",
                    "dealerless_nonce_mpc": true,
                    "private_rejection_mpc": true,
                    "vetkd_extract_share_air": "plonky3-koalabear-mp12-112x4096",
                }))
                .unwrap()
            );
        });
        return;
    }

    if let Some(path) = endorse {
        let result: Result<(), String> = runner.start(|context| async move {
            let bytes = std::fs::read(path).map_err(|e| e.to_string())?;
            let digest = hex::decode(expected.ok_or("missing approved digest")?)
                .map_err(|_| "invalid digest")?
                .try_into()
                .map_err(|_| "expected a 32-byte digest")?;
            let mut vault = IsolatedSignerVault::open(
                context.child("vault"),
                SIGNER_PARTITION_PREFIX,
                &passphrase,
            )
            .await?;
            let vote = vault.endorse_genesis(&bytes, digest).await?;
            std::io::stdout()
                .write_all(&vote)
                .map_err(|e| e.to_string())
        });
        if let Err(e) = result {
            eprintln!("genesis endorsement refused: {e}");
            std::process::exit(1);
        }
        return;
    }
    if let Some(path) = ceremony {
        let result: Result<(), String> = runner.start(|context| async move {
            let bytes = std::fs::read(path).map_err(|e| e.to_string())?;
            let plan: qtn_node::ceremony_net::Network =
                qtn_zk::threshold::decode(&bytes, 256 * 1024)?;
            let mut vault = IsolatedSignerVault::open(
                context.child("vault"),
                SIGNER_PARTITION_PREFIX,
                &passphrase,
            )
            .await?;
            let output = plan.execute(&mut vault, &passphrase).await?;
            let public = cbor2::to_canonical_vec(&output).map_err(|e| e.to_string())?;
            std::io::stdout()
                .write_all(&public)
                .map_err(|e| e.to_string())
        });
        if let Err(e) = result {
            eprintln!("ceremony aborted: {e}");
            std::process::exit(1);
        }
        return;
    }
    if worker {
        let (Some(genesis), Some(chain), Some(pins)) = (genesis, chain_id, validators) else {
            eprintln!("--worker requires --genesis, --chain-id and --validators");
            std::process::exit(2)
        };
        let config = std::fs::read(genesis)
            .map_err(|e| e.to_string())
            .and_then(|raw| {
                qtn_node::worker_rpc::WorkerNetwork::load(&chain, &raw, &pins, dev).and_then(|w| {
                    let w = w.with_beacon_dir(PathBuf::from(&vault_dir_display).join("beacon"));
                    let w = if let Some(path) = successor_peers {
                        w.with_successor_peers(&std::fs::read(path).map_err(|e| e.to_string())?)?
                    } else {
                        w
                    };
                    match mpc_peers {
                        Some(path) => {
                            w.with_peers(&std::fs::read(path).map_err(|e| e.to_string())?)
                        }
                        None => Ok(w),
                    }
                })
            })
            .unwrap_or_else(|e| {
                eprintln!("invalid worker network: {e}");
                std::process::exit(2)
            });
        let result: Result<(), String> = runner.start(|context| async move {
            let mut vault = IsolatedSignerVault::open(
                context.child("vault"),
                SIGNER_PARTITION_PREFIX,
                &passphrase,
            )
            .await?;
            if let Err(e) = config.reconcile_rotation(&mut vault, &passphrase).await {
                if vault.is_poisoned() || replenish.is_some() || vault.data.key_slot != ThresholdKeySlot::VetKd
                    || vault.data.offline.is_some() || vault.data.vetkd_mp12_payload.is_some() {
                    return Err(e);
                }
                // A scoped worker can still serve installed keys and respond to
                // Sweep. Every private operation checks its own fresh L1 proof.
                eprintln!("[worker] startup reconciliation deferred: {e}");
            }
            if let Err(e) = config.reconcile_pool(&mut vault, &passphrase).await {
                if vault.is_poisoned()
                    || replenish.is_some()
                    || vault.data.key_slot != ThresholdKeySlot::VetKd
                    || vault.data.offline.is_some()
                    || vault.data.vetkd_mp12_payload.is_some()
                {
                    return Err(e);
                }
                eprintln!("[worker] startup pool reconciliation deferred: {e}");
            }
            if let Some(capacity) = replenish {
                let op = config
                    .replenish_pool(&mut vault, &passphrase, capacity)
                    .await?;
                let raw = cbor2::to_canonical_vec(&op).map_err(|e| e.to_string())?;
                return std::io::stdout().write_all(&raw).map_err(|e| e.to_string());
            }
            config
                .serve(&mut vault, &passphrase, std::io::stdin(), std::io::stdout())
                .await
        });
        if let Err(e) = result {
            eprintln!("signer worker stopped: {e}");
            std::process::exit(1);
        }
        return;
    }

    let upstream_rpc = validator_rpc.unwrap_or_else(|| {
        eprintln!("error: --validator-rpc <HOST:PORT> is required in daemon mode");
        std::process::exit(2);
    });
    let upstream_clean = upstream_rpc
        .trim()
        .strip_prefix("http://")
        .or_else(|| upstream_rpc.trim().strip_prefix("https://"))
        .unwrap_or(upstream_rpc.trim())
        .trim_end_matches('/')
        .to_string();

    runner.start(|context| async move {
        let vault = IsolatedSignerVault::open(
            context.child("vault"),
            SIGNER_PARTITION_PREFIX,
            &passphrase,
        )
        .await
        .unwrap_or_else(|e| {
            eprintln!("error: failed to open signer vault in {vault_dir_display}: {e}");
            std::process::exit(1);
        });
        let auth_pk = MlDsa65PrivateKey::from_seed_bytes(*vault.data.auth_sk_seed).public_key();
        let acct = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, auth_pk.as_array(), 0);
        let node_id = vault.data.node_id;
        let epoch = vault.data.epoch;
        let consumed_bundles = vault.consumed_bundle_count();
        let consumed_vetkd = vault.consumed_vetkd_count();
        let wal_frames = vault.wal_frame_count();
        let has_active_share = vault.data.has_active_share();

        let listener = TcpListener::bind(bind_addr).unwrap_or_else(|e| {
            eprintln!("error: bind qtn-signer status listener {bind_addr}: {e}");
            std::process::exit(1);
        });
        println!(
            "qtn-signer {} running | node_id={} | epoch={} | account={} | bind={} | validator_rpc={} | wal_frames={} | no_blind_signing=true",
            env!("CARGO_PKG_VERSION"),
            node_id,
            epoch,
            acct,
            listener.local_addr().unwrap(),
            upstream_clean,
            wal_frames,
        );

        let (done_tx, done_rx) = futures::channel::oneshot::channel::<()>();
        std::thread::spawn(move || {
            qtn_node::validator_rpc::serve_http(listener,&std::sync::atomic::AtomicBool::new(false),0,|stream,req|{
                if !qtn_node::validator_rpc::read_signer_status_request(stream,&req){return;}
                let validator_height = match forward_http_once(
                    &upstream_clean,
                    "GET",
                    "/rpc/status",
                    "",
                    &[],
                    Duration::from_secs(2),
                ) {
                    Ok((200, _, _, body)) => serde_json::from_slice::<serde_json::Value>(&body)
                        .ok()
                        .and_then(|v| v.get("height").and_then(|h| h.as_u64())),
                    _ => None,
                };
                let payload = serde_json::to_vec(&json!({
                    "status": "ok",
                    "role": "qtn-signer",
                    "version": env!("CARGO_PKG_VERSION"),
                    "node_id": node_id,
                    "epoch": epoch,
                    "signer_account_id": acct.to_string(),
                    "blind_signing_allowed": false,
                    "has_active_share": has_active_share,
                    "protocol_version": 21, "signing_ready": has_active_share, "mpc_profile": "profile-p2-v3",
                    "dealerless_nonce_mpc": true,
                    "private_rejection_mpc": true,
                    "vetkd_extract_share_air": "plonky3-koalabear-mp12-112x4096",
                    "wal_backend": "commonware::journal::contiguous::fixed::Journal<ConsumedNonceFrame>",
                    "wal_frame_bytes": 128,
                    "wal_frames_total": wal_frames,
                    "wal_consumed_bundles": consumed_bundles,
                    "wal_consumed_vetkd_sessions": consumed_vetkd,
                    "validator_height": validator_height,
                }))
                .unwrap_or_else(|_| b"{}".to_vec());
                qtn_node::validator_rpc::write_http_response(stream,200,"OK","application/json",&payload);
            });
            let _ = done_tx.send(());
        });
        let _ = done_rx.await;
    });
}

#[derive(serde::Deserialize)]
struct DriverWorkerSpec {
    node_id: u32,
    vault_dir: String,
    passphrase_file: String,
    genesis: String,
    chain_id: String,
    validators: String,
    #[serde(default)]
    mpc_peers: Option<String>,
    #[serde(default)]
    dev: bool,
}

fn strip_http_prefix(raw: &str) -> String {
    raw.trim()
        .strip_prefix("http://")
        .or_else(|| raw.trim().strip_prefix("https://"))
        .unwrap_or(raw.trim())
        .trim_end_matches('/')
        .to_string()
}

use qtn_core::threshold::{Action, Command as ThresholdCommand, Id, VetKdAggregatedReceipt};
use qtn_node::worker_rpc::{self, Job, Reply};
use std::{
    process::{Child, Command, Stdio},
    sync::{mpsc, Arc},
    time::Instant,
};

// One bounded mailbox per worker. The supervisor can kill a wedged child
// even while the pipe thread is blocked in read_exact or write_all.
struct DriverWorker {
    child: Child,
    auth: Option<serde_bytes::ByteArray<{ qtn_core::ring::PK_BYTES }>>,
    requests: mpsc::SyncSender<Arc<Vec<u8>>>,
    replies: mpsc::Receiver<Result<Reply, String>>,
    /// A quorum completed while this worker still owed a reply.
    discard_next_reply: bool,
}
impl Drop for DriverWorker {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
impl DriverWorker {
    #[cfg(test)]
    fn mock<F>(mut handler: F) -> Self
    where
        F: FnMut(Job) -> Result<Reply, String> + Send + 'static,
    {
        let (requests, rx) = mpsc::sync_channel::<Arc<Vec<u8>>>(1);
        let (tx, replies) = mpsc::sync_channel(1);
        std::thread::spawn(move || {
            while let Ok(frame) = rx.recv() {
                let res = (|| {
                    let mut cur = std::io::Cursor::new(frame.as_slice());
                    let bytes = worker_rpc::read_frame(&mut cur)?.ok_or("empty mock frame")?;
                    let job: Job = qtn_zk::threshold::decode(&bytes, worker_rpc::MAX_JOB)?;
                    handler(job)
                })();
                if tx.send(res).is_err() {
                    break;
                }
            }
        });
        let child = Command::new("true")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn dummy mock child");
        Self {
            child,
            auth: None,
            requests,
            replies,
            discard_next_reply: false,
        }
    }
    /// Each pipe has at most one dispatched request. Its next user drains an outstanding
    /// reply before sending, and retains ownership of a frame while the mailbox is full.
    fn poll_frame(&mut self, unsent: &mut Option<Arc<Vec<u8>>>) -> Result<Option<Reply>, ()> {
        if self.discard_next_reply {
            match self.replies.try_recv() {
                Ok(Ok(_)) => self.discard_next_reply = false,
                Err(mpsc::TryRecvError::Empty) => return Ok(None),
                _ => return Err(()),
            }
        }
        if let Some(frame) = unsent.take() {
            match self.requests.try_send(frame) {
                Ok(()) => {}
                Err(mpsc::TrySendError::Full(frame)) => {
                    *unsent = Some(frame);
                    return Ok(None);
                }
                Err(mpsc::TrySendError::Disconnected(_)) => return Err(()),
            }
        }
        match self.replies.try_recv() {
            Ok(Ok(reply)) => Ok(Some(reply)),
            Err(mpsc::TryRecvError::Empty) => Ok(None),
            _ => Err(()),
        }
    }
    fn start(sp: &DriverWorkerSpec) -> Result<Self, String> {
        let auth = if let Some(path) = &sp.mpc_peers {
            let peers: BTreeMap<u32, qtn_node::ceremony_net::Peer> = qtn_zk::threshold::decode(
                &std::fs::read(path).map_err(|e| e.to_string())?,
                128 * 1024,
            )?;
            Some(peers.get(&sp.node_id).ok_or("missing worker pin")?.auth)
        } else {
            None
        };
        let mut cmd = Command::new(std::env::current_exe().map_err(|e| e.to_string())?);
        cmd.arg("--worker")
            .arg("--vault-dir")
            .arg(&sp.vault_dir)
            .arg("--passphrase-file")
            .arg(&sp.passphrase_file)
            .arg("--genesis")
            .arg(&sp.genesis)
            .arg("--chain-id")
            .arg(&sp.chain_id)
            .arg("--validators")
            .arg(&sp.validators);
        if let Some(ref mp) = sp.mpc_peers {
            cmd.arg("--mpc-peers").arg(mp);
        }
        if sp.dev {
            cmd.arg("--dev");
        }
        let mut child = cmd
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .map_err(|e| format!("worker {}: {e}", sp.node_id))?;
        let mut input = child.stdin.take().ok_or("no worker stdin")?;
        let mut output = child.stdout.take().ok_or("no worker stdout")?;
        let (requests, rx) = mpsc::sync_channel::<Arc<Vec<u8>>>(1);
        let (tx, replies) = mpsc::sync_channel(1);
        std::thread::spawn(move || {
            while let Ok(frame) = rx.recv() {
                let reply = (|| {
                    input
                        .write_all(&frame)
                        .and_then(|_| input.flush())
                        .map_err(|e| e.to_string())?;
                    let bytes = worker_rpc::read_frame(&mut output)?.ok_or("worker exited")?;
                    qtn_zk::threshold::decode(&bytes, worker_rpc::MAX_JOB)
                })();
                let failed = reply.is_err();
                if tx.send(reply).is_err() || failed {
                    break;
                }
            }
        });
        Ok(Self {
            child,
            auth,
            requests,
            replies,
            discard_next_reply: false,
        })
    }
}

fn restart_worker(workers: &mut Workers, specs: &[DriverWorkerSpec], id: u32) -> bool {
    let Some(sp) = specs.iter().find(|s| s.node_id == id) else {
        return false;
    };
    match DriverWorker::start(sp) {
        Ok(w) => {
            workers.insert(id, w);
            true
        }
        Err(e) => {
            eprintln!("[driver] worker {id} reconnect failed: {e}");
            false
        }
    }
}

type Workers = BTreeMap<u32, DriverWorker>;
fn exchange(workers: &mut Workers, ids: &[u32], job: &Job) -> Result<Vec<(u32, Reply)>, String> {
    let frame = job_frame(job)?;
    let mut replies = Vec::with_capacity(ids.len());
    let mut failure = None;
    // Mesh phases require every participant to connect before any peer can finish.
    let mesh = matches!(
        job,
        Job::Prepare { .. }
            | Job::CloseVetKd { .. }
            | Job::PrepareSampleG { .. }
            | Job::Refill { .. }
            | Job::RunVetKdSampleG { .. }
            | Job::ApproveDerivation { .. }
            | Job::WitnessBegin { .. }
            | Job::WitnessPart { .. }
            | Job::WitnessFinish { .. }
            | Job::Signing {
                step: worker_rpc::SigningStep::Evaluate | worker_rpc::SigningStep::Release { .. },
                ..
            }
    );
    let recovery = matches!(
        job,
        Job::Discard
            | Job::Status
            | Job::Signing {
                step: worker_rpc::SigningStep::Close,
                ..
            }
    );
    let non_proving_signing = matches!(
        job,
        Job::Signing {
            step: worker_rpc::SigningStep::Allocate { .. }
                | worker_rpc::SigningStep::Send { .. }
                | worker_rpc::SigningStep::Receive { .. }
                | worker_rpc::SigningStep::ApproveLock { .. },
            ..
        }
    );
    let fanout = if mesh || recovery || non_proving_signing {
        ids.len().max(1)
    } else {
        4
    };
    for group in ids.chunks(fanout) {
        let until = Instant::now()
            + Duration::from_secs(match job {
                Job::Status | Job::Discard => 3,
                Job::RunVetKdSampleG { .. } => 75,
                Job::Signing {
                    step: worker_rpc::SigningStep::Close,
                    ..
                } => 12,
                Job::Signing { .. } | Job::Prepare { .. } => 35,
                Job::BeaconDeal { .. } => 90,
                _ => 30,
            });
        let frames = group.iter().map(|&id| (id, Arc::clone(&frame))).collect();
        let flight = exchange_frames(workers, frames, until, |_, _| AfterReply::Done);
        if let Some(id) = flight.failed.first() {
            failure = Some(format!("worker {id} exited or timed out"));
        }
        replies.extend(flight.replies);
    }
    if !matches!(job, Job::Status) {
        replies.sort_by_key(|(id, _)| *id);
    }
    // A failed transport may be replaced before authorization. A close
    // only needs a quorum. Every MPC barrier still requires all replies.
    if let Some(e) = failure {
        if !recovery
            && !matches!(
                job,
                Job::ApproveDerivation { .. }
                    | Job::PrepareSampleG { .. }
                    | Job::RunVetKdSampleG { .. }
                    | Job::CloseVetKd { .. }
                    | Job::Signing {
                        step: worker_rpc::SigningStep::Evaluate,
                        ..
                    }
            )
        {
            return Err(e);
        }
    }
    Ok(replies)
}

/// A missing pipe prevents a lock but does not erase another worker's complaint.
struct DirectedReplies {
    replies: Vec<(u32, Reply)>,
    failed: BTreeSet<u32>,
}

/// Encode the whole flight before sending. Once dispatched, drain and preserve
/// every completed reply, retiring failed pipes so no late reply can be reused.
fn exchange_each(
    workers: &mut Workers,
    requests: &[(u32, Job)],
    until: Instant,
) -> Result<DirectedReplies, String> {
    if requests.is_empty() || requests.windows(2).any(|p| p[0].0 >= p[1].0) {
        return Err("invalid directed worker order".into());
    }
    let frames = requests
        .iter()
        .map(|(id, job)| Ok((*id, job_frame(job)?)))
        .collect::<Result<_, String>>()?;
    if Instant::now() >= until {
        return Err("directed worker deadline expired before dispatch".into());
    }
    let mut flight = exchange_frames(workers, frames, until, |_, _| AfterReply::Done);
    flight.replies.sort_by_key(|(id, _)| *id);
    Ok(flight)
}

fn job_frame(job: &Job) -> Result<Arc<Vec<u8>>, String> {
    let mut frame = Vec::new();
    worker_rpc::write_frame(&mut frame, job)?;
    Ok(Arc::new(frame))
}

enum AfterReply {
    Done,
    Next(Arc<Vec<u8>>),
    Quorum,
}

/// Poll all pipes against one deadline. A queued frame is still ours until try_send
/// succeeds. Only a dispatched request can leave a late reply after a quorum exit.
fn exchange_frames(
    workers: &mut Workers,
    frames: Vec<(u32, Arc<Vec<u8>>)>,
    until: Instant,
    mut on_reply: impl FnMut(u32, &Reply) -> AfterReply,
) -> DirectedReplies {
    let mut flight = DirectedReplies {
        replies: Vec::new(),
        failed: BTreeSet::new(),
    };
    let mut pending: Vec<_> = frames
        .into_iter()
        .map(|(id, frame)| (id, Some(frame)))
        .collect();
    let mut quorum = false;
    while !pending.is_empty() && !quorum {
        pending.retain_mut(|(id, unsent)| {
            if quorum || (unsent.is_some() && Instant::now() >= until) {
                return true;
            }
            let polled = workers
                .get_mut(id)
                .ok_or(())
                .and_then(|worker| worker.poll_frame(unsent));
            match polled {
                Ok(Some(reply)) => {
                    match on_reply(*id, &reply) {
                        AfterReply::Next(frame) => {
                            *unsent = Some(frame);
                            return true;
                        }
                        AfterReply::Quorum => quorum = true,
                        AfterReply::Done => {}
                    }
                    flight.replies.push((*id, reply));
                    false
                }
                Ok(None) => true,
                Err(()) => {
                    flight.failed.insert(*id);
                    false
                }
            }
        });
        if quorum {
            for (id, unsent) in &pending {
                if unsent.is_none() {
                    workers.get_mut(id).unwrap().discard_next_reply = true;
                }
            }
        } else if Instant::now() >= until {
            flight.failed.extend(pending.iter().map(|(id, _)| *id));
            break;
        } else if !pending.is_empty() {
            std::thread::sleep(Duration::from_millis(1));
        }
    }
    for id in &flight.failed {
        workers.remove(id);
    }
    flight
}

#[derive(Default)]
struct VetKdHealth {
    excluded: BTreeMap<u32, Instant>,
    preparing: Vec<(u32, u32)>,
    prepared: Option<Id>,
    next_prepare: Option<Instant>,
}

impl VetKdHealth {
    fn cancel_preparation(&mut self, workers: &mut Workers) {
        self.prepared = None;
        let old: Vec<_> = self
            .preparing
            .drain(..)
            .filter_map(|(id, pid)| workers.get(&id).filter(|w| w.child.id() == pid).map(|_| id))
            .collect();
        if !old.is_empty() {
            let _ = exchange(workers, &old, &Job::PrepareSampleG { signers: vec![] });
        }
    }

    fn poll_preparation(
        &mut self,
        workers: &mut Workers,
        ids: &[u32],
    ) -> Result<Option<Id>, String> {
        let replies = exchange(
            workers,
            ids,
            &Job::PrepareSampleG {
                signers: ids.to_vec(),
            },
        )?;
        self.observe(ids, &replies);
        if !replies.iter().map(|r| r.0).eq(ids.iter().copied()) {
            return Err("missing preparation worker".into());
        }
        let mut agreed = None;
        let mut complete = true;
        for (_, reply) in replies {
            match reply {
                Reply::SampleGPreparation { prepared: Some(d) } => {
                    if *agreed.get_or_insert(d) != d {
                        return Err("preparation transcript mismatch".into());
                    }
                }
                Reply::SampleGPreparation { prepared: None } => complete = false,
                Reply::Discarded => {
                    // A scoped-only worker needs an authorized master before preparing.
                    self.cancel_preparation(workers);
                    self.next_prepare = Some(Instant::now() + Duration::from_secs(60));
                    return Ok(None);
                }
                Reply::Refused { reason } => return Err(reason),
                _ => return Err("unexpected SampleG preparation status".into()),
            }
        }
        Ok(agreed.filter(|_| complete))
    }

    fn preparation_failed(&mut self, workers: &mut Workers, threshold: usize, error: String) {
        self.cancel_preparation(workers);
        let now = Instant::now();
        let healthy = workers
            .keys()
            .filter(|id| self.excluded.get(*id).is_none_or(|until| *until <= now))
            .count();
        let delay = if healthy >= threshold { 2 } else { 30 };
        self.next_prepare = Some(now + Duration::from_secs(delay));
        eprintln!("[driver] SampleG preparation failed, retry in {delay}s: {error}");
    }

    fn precompute(&mut self, workers: &mut Workers, threshold: usize) {
        if threshold < 3
            || workers.len() < threshold
            || self.next_prepare.is_some_and(|t| Instant::now() < t)
        {
            return;
        }
        let mut ids = self.candidates(workers.keys().copied(), threshold, 0);
        ids.truncate(threshold);
        ids.sort_unstable();
        let group: Vec<_> = ids
            .iter()
            .map(|&id| (id, workers[&id].child.id()))
            .collect();
        if group != self.preparing {
            self.cancel_preparation(workers);
            self.preparing = group;
        }
        if self.prepared.is_some() {
            return;
        }
        self.next_prepare = Some(Instant::now() + Duration::from_secs(1));
        match self.poll_preparation(workers, &ids) {
            Ok(ready) => self.prepared = ready,
            Err(e) => self.preparation_failed(workers, threshold, e),
        }
    }

    /// An order can arrive between the worker completing preparation and the
    /// next idle poll. Query the original processes once, without waiting for
    /// unfinished sampling. Never transfer material across a process restart.
    fn take_preparation(&mut self, workers: &mut Workers, signers: &[u32]) -> Option<Id> {
        if self.preparing.len() != signers.len()
            || self
                .preparing
                .iter()
                .zip(signers)
                .any(|(&(id, pid), &selected)| {
                    id != selected || workers.get(&id).is_none_or(|w| w.child.id() != pid)
                })
        {
            self.cancel_preparation(workers);
            return None;
        }
        let ready = match self.prepared.take() {
            Some(d) => Some(d),
            None => match self.poll_preparation(workers, signers) {
                Ok(d) => d,
                Err(e) => {
                    self.preparation_failed(workers, signers.len(), e);
                    return None;
                }
            },
        };
        if ready.is_some() {
            self.preparing.clear();
        } else {
            self.cancel_preparation(workers);
        }
        ready
    }

    fn exclude(&mut self, id: u32) {
        self.excluded
            .insert(id, Instant::now() + Duration::from_secs(20));
    }

    fn candidates(
        &mut self,
        ids: impl Iterator<Item = u32>,
        threshold: usize,
        attempt: usize,
    ) -> Vec<u32> {
        self.excluded.retain(|_, until| *until > Instant::now());
        let (mut live, mut cooling): (Vec<_>, Vec<_>) =
            ids.partition(|id| !self.excluded.contains_key(id));
        cooling.sort_by_key(|id| self.excluded[id]);
        live.extend(cooling.drain(..threshold.saturating_sub(live.len()).min(cooling.len())));
        if !live.is_empty() {
            let n = live.len();
            let start = (attempt % n) * n.saturating_sub(threshold).max(1) % n;
            live.rotate_left(start);
        }
        live.extend(cooling);
        live
    }

    fn observe(&mut self, ids: &[u32], replies: &[(u32, Reply)]) {
        // A disconnected peer often causes every other participant to abort.
        // Keep peer reports local. A single reporter cannot eject a healthy peer.
        let mut reports = BTreeMap::<u32, BTreeSet<u32>>::new();
        for &id in ids {
            let Some((_, reply)) = replies.iter().find(|r| r.0 == id) else {
                self.exclude(id);
                continue;
            };
            let Reply::Refused { reason } = reply else {
                continue;
            };
            let Some(report) = reason.strip_prefix("mpc peer ") else {
                self.exclude(id);
                continue;
            };
            let Some((peers, _)) = report.split_once(':') else {
                continue;
            };
            let peers = peers
                .strip_prefix('[')
                .and_then(|s| s.strip_suffix(']'))
                .unwrap_or(peers);
            for peer in peers
                .split(',')
                .filter_map(|s| s.trim().parse::<u32>().ok())
            {
                if peer != id && ids.contains(&peer) {
                    reports.entry(peer).or_default().insert(id);
                }
            }
        }
        let f = ids.len().saturating_sub(1) / 2;
        for (peer, reporters) in reports {
            if reporters.len() > f {
                self.exclude(peer);
            }
        }
    }
}

fn approve_derivation(
    workers: &mut Workers,
    health: &mut VetKdHealth,
    call_id: u64,
    threshold: usize,
    offset: usize,
    eligible: impl Fn(u32) -> bool,
) -> Result<Action, String> {
    let mut candidates = health.candidates(
        workers.keys().copied().filter(|&id| eligible(id)),
        threshold,
        offset,
    );
    while candidates.len() >= threshold {
        let mut signers = candidates[..threshold].to_vec();
        signers.sort_unstable();
        let job = Job::ApproveDerivation {
            call_id,
            signers: signers.clone(),
        };
        let mut by_digest = BTreeMap::<Id, BTreeMap<_, _>>::new();
        for (id, reply) in exchange(workers, &signers, &job)? {
            if let Reply::Vote {
                node,
                digest,
                signature,
            } = reply
            {
                if node == id
                    && workers[&id].auth.as_ref().is_none_or(|pk| {
                        qtn_core::p2p_node::verify_threshold_vote(
                            id,
                            "AuthorizeVetKdAttempt",
                            &digest,
                            &signature,
                            pk,
                        )
                        .is_ok()
                    })
                {
                    by_digest.entry(digest).or_default().insert(id, signature);
                }
            }
        }
        let votes = by_digest
            .into_values()
            .max_by_key(|g| g.len())
            .unwrap_or_default();
        for &id in &signers {
            if !votes.contains_key(&id) {
                health.exclude(id);
            }
        }
        if votes.len() == threshold {
            return Ok(Action::AuthorizeVetKdAttempt { signers, votes });
        }
        // No session has been consumed yet. Replace unavailable holders
        // and ask everyone to approve the new, exact signer set.
        candidates.retain(|i| !signers.contains(i) || votes.contains_key(i));
    }
    Err("insufficient holders with the next perturbation slot".into())
}

fn derive_receipt(
    workers: &mut Workers,
    health: &mut VetKdHealth,
    signers: &[u32],
    call_id: u64,
    decision: Id,
) -> Result<Action, String> {
    let start = Instant::now();
    let direct = signers.iter().all(|id| workers[id].auth.is_some()) && signers.len() >= 3;
    let shares = if direct {
        let prepared = health.take_preparation(workers, signers);
        let replies = exchange(
            workers,
            signers,
            &Job::RunVetKdSampleG {
                call_id,
                decision,
                prepared,
            },
        )?;
        health.observe(signers, &replies);
        if !replies.iter().map(|r| r.0).eq(signers.iter().copied()) {
            return Err("missing SampleG worker".into());
        }
        replies
            .into_iter()
            .map(|(id, r)| match r {
                Reply::Share { contribution } if contribution.node == id => Ok(contribution),
                Reply::Refused { reason } => Err(format!("worker {id}: {reason}")),
                _ => Err("invalid mesh contribution".into()),
            })
            .collect::<Result<Vec<_>, String>>()?
    } else {
        health.cancel_preparation(workers);
        // Standalone pipe fixtures do not have a pinned mesh roster.
        worker_rpc::drive_vetkd_rounds(call_id, decision, |job| {
            let replies = exchange(workers, signers, job)?;
            health.observe(signers, &replies);
            Ok(replies)
        })?
        .0
    };
    let mut combined: Option<VetKdAggregatedReceipt> = None;
    for (id, reply) in worker_rpc::stream_witness(call_id, decision, &shares, |job| {
        let replies = exchange(workers, signers, job)?;
        health.observe(signers, &replies);
        Ok(replies)
    })? {
        let Reply::Witness { receipt } = reply else {
            return Err(format!("witness {id} refused"));
        };
        if receipt.witnesses.len() != 1 || !receipt.witnesses.contains_key(&id) {
            return Err("wrong witness".into());
        }
        if let Some(c) = combined.as_mut() {
            if c.contributions_root != receipt.contributions_root
                || c.output_digests != receipt.output_digests
                || c.aggregate != receipt.aggregate
            {
                return Err("witness aggregate mismatch".into());
            }
            c.witnesses.extend(receipt.witnesses);
        } else {
            combined = Some(receipt);
        }
    }
    eprintln!(
        "[driver] call={call_id} direct_mesh={direct} workers={} derive_and_witness_ms={}",
        signers.len(),
        start.elapsed().as_millis()
    );
    Ok(Action::DeliverVetKdReceipt {
        derivation: combined.ok_or("no witnesses")?,
    })
}

fn close_attempt(
    workers: &mut Workers,
    call_id: u64,
    decision: Id,
    threshold: usize,
) -> Result<Action, String> {
    let ids: Vec<_> = workers.keys().copied().collect();
    let replies = exchange(workers, &ids, &Job::CloseVetKd { call_id, decision })?;
    let votes = issuer::close_quorum(replies, threshold, |node, digest, sig| {
        workers.get(&node).is_some_and(|w| {
            w.auth.as_ref().is_none_or(|key| {
                qtn_core::p2p_node::verify_threshold_vote(
                    node,
                    "CloseThresholdAttempt",
                    digest,
                    sig,
                    key,
                )
                .is_ok()
            })
        })
    })?;
    Ok(Action::CloseThresholdAttempt { votes })
}

fn save_driver_command(path: &std::path::Path, bytes: &[u8]) -> Result<(), String> {
    let temp = path.with_extension(format!(
        "{}.{}.tmp",
        std::process::id(),
        rand::random::<u64>()
    ));
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&temp).map_err(|e| e.to_string())?;
    file.write_all(bytes)
        .and_then(|_| file.sync_all())
        .and_then(|_| std::fs::rename(&temp, path))
        .and_then(|_| std::fs::File::open(path.parent().unwrap()).and_then(|dir| dir.sync_all()))
        .map_err(|e| format!("persist driver command: {e}"))
}

fn pending_command(
    workers: &mut Workers,
    health: &mut VetKdHealth,
    path: &std::path::Path,
    call_id: u64,
    threshold: usize,
    attempt: u64,
    decision: Option<Id>,
    order: &serde_json::Value,
    rotation: &RotationTracker,
) -> Result<Vec<u8>, String> {
    let saved = match std::fs::read(path) {
        Ok(bytes) => Some(bytes),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(e.to_string()),
    };
    if let Some(bytes) = saved.as_ref().filter(|b| !b.is_empty()) {
        let cmd: ThresholdCommand = qtn_zk::threshold::decode(bytes, 1024 * 1024)?;
        if cmd.call_id != call_id {
            return Err("wrong persisted call".into());
        }
        return Ok(bytes.clone());
    }
    let action = if let Some(decision) = decision {
        if saved.is_some() {
            // Crash or failed round after Begin. Only a fresh attempt may
            // consume more material. Never rerun the old derivation.
            close_attempt(workers, call_id, decision, threshold)?
        } else {
            let signers: Vec<u32> = serde_json::from_value(order["active_signers"].clone())
                .map_err(|e| e.to_string())?;
            if signers.len() != threshold || signers.windows(2).any(|x| x[0] >= x[1]) {
                return Err("missing assigned workers".into());
            }
            if rotation.order_waits(order, threshold, None) {
                return Err("assigned worker is reconciling".into());
            }
            save_driver_command(path, &[])?;
            let missing: Vec<_> = signers
                .iter()
                .copied()
                .filter(|i| !workers.contains_key(i))
                .collect();
            if !missing.is_empty() {
                for id in missing {
                    health.exclude(id);
                }
                close_attempt(workers, call_id, decision, threshold)?
            } else {
                derive_receipt(workers, health, &signers, call_id, decision)?
            }
        }
    } else {
        let key = RotationTracker::order_key(order);
        approve_derivation(
            workers,
            health,
            call_id,
            threshold,
            attempt as usize,
            |id| {
                rotation.confirmed.contains_key(&id)
                    && key.as_ref().is_none_or(|k| !rotation.missing(id, k))
            },
        )?
    };
    let bytes = cbor2::to_canonical_vec(&ThresholdCommand { call_id, action })
        .map_err(|e| e.to_string())?;
    save_driver_command(path, &bytes)?;
    Ok(bytes)
}

#[path = "signer/issuer.rs"]
mod issuer;
#[path = "signer/beacon.rs"]
mod beacon;

/// Produce a quorum-signed payload for the operator (legacy `K_0`) or submit a quorum-signed
/// [`qtn_core::system_ops::SystemOp::ReplenishVetKdMasterPool`] directly to `/rpc/beacon/op`
/// (registered multi-master `NS_VETKD_KEY`). No account key or tx nonce is held by workers.
#[derive(Default)]
struct PoolScheduler {
    in_flight: Option<(Option<Id>, u64)>,
    /// True when the active in-flight refill targets a master whose slot pool is completely
    /// exhausted (`remaining == 0`), so unrelated healthy-master deliveries with deadline slack
    /// defer instead of repeatedly aborting the 32-round STARK refill from slot 0.
    urgent: bool,
    backoff: BTreeMap<Option<Id>, (u32, Instant)>,
}

fn master_pool_outbox_path(dir: &std::path::Path, master: Option<Id>, epoch: u64, target: u64) -> PathBuf {
    match master {
        Some(kid) => {
            let hex_id = hex::encode(*kid);
            dir.join(format!("pool-master-{}-{epoch}-{target}.cbor", &hex_id[..16]))
        }
        None => dir.join(format!("pool-{epoch}-{target}.cbor")),
    }
}

fn order_proposal_cache_tag(
    ord: &serde_json::Value,
    attempt: u64,
    fallback_epoch: u64,
    fallback_capacity: u64,
    decision: Option<Id>,
) -> String {
    decision.map_or_else(
        || {
            if let (Some(kid), Some(mcap)) = (ord["key_id"].as_str(), ord["pool_capacity"].as_u64())
            {
                let prefix = &kid[..kid.len().min(16)];
                format!("a{attempt}-{fallback_epoch}-{prefix}-{mcap}")
            } else {
                format!("a{attempt}-{fallback_epoch}-{fallback_capacity}")
            }
        },
        |d| hex::encode(*d),
    )
}

fn collect_active_challenge_disputes(
    dir: &std::path::Path,
    height: u64,
    challenges: &[serde_json::Value],
    configured_nodes: &std::collections::BTreeSet<u32>,
    active: &mut std::collections::BTreeSet<PathBuf>,
) -> Vec<(Id, String, u32, PathBuf)> {
    let mut work = Vec::new();
    for ch in challenges {
        let Some(anchor_hex) = ch["delivery_anchor_hex"].as_str() else {
            continue;
        };
        let mut anchor_bytes = [0u8; 32];
        if hex::decode_to_slice(anchor_hex, &mut anchor_bytes).is_err() {
            continue;
        }
        let deadline = ch["response_deadline_height"].as_u64().unwrap_or(0);
        if deadline > 0 && height >= deadline {
            continue;
        }
        let proven: std::collections::BTreeSet<u32> = ch["proven_signers"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|v| v.as_u64().and_then(|n| u32::try_from(n).ok()))
            .collect();
        let signers: Vec<u32> = ch["signers"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|v| v.as_u64().and_then(|n| u32::try_from(n).ok()))
            .collect();
        let delivery_anchor = Id::new(anchor_bytes);
        for node_id in signers {
            if proven.contains(&node_id) || !configured_nodes.contains(&node_id) {
                continue;
            }
            let path = dir.join(format!("dispute-{anchor_hex}-{node_id}.cbor"));
            // Mark staged dispute artifacts active BEFORE checking live `workers`, so a temporary
            // worker restart never garbage-collects an already-staged dispute proof (`P2-6`)!
            active.insert(path.clone());
            work.push((delivery_anchor, anchor_hex.to_string(), node_id, path));
        }
    }
    work
}

impl PoolScheduler {
    fn is_in_flight(&self) -> bool {
        self.in_flight.is_some()
    }

    fn is_urgent(&self) -> bool {
        self.in_flight.is_some() && self.urgent
    }

    fn cancel(&mut self, workers: &mut Workers) {
        self.urgent = false;
        if self.in_flight.take().is_some() {
            let all: Vec<_> = workers.keys().copied().collect();
            let _ = exchange(
                workers,
                &all,
                &Job::Refill {
                    capacity: 0,
                    finish: false,
                    master_key_id: None,
                },
            );
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn poll(
        &mut self,
        workers: &mut Workers,
        health: &mut VetKdHealth,
        roster: &BTreeSet<u32>,
        dir: &std::path::Path,
        epoch: u64,
        k0_capacity: u64,
        k0_remaining: u64,
        vetkd_masters: Option<&Vec<serde_json::Value>>,
        submit: &str,
        beacon_submit_path: &str,
    ) {
        let now = Instant::now();
        let mut candidates: Vec<(Option<Id>, u64, u64)> = Vec::new();
        let mut live_master_caps: BTreeMap<String, u64> = BTreeMap::new();
        if let Some(masters) = vetkd_masters {
            for m in masters {
                if m["retired"].as_bool().unwrap_or(false)
                    || m["activated_epoch"].as_u64() != Some(epoch)
                {
                    continue;
                }
                let (Some(hex_str), Some(cap), Some(rem)) = (
                    m["key_id"].as_str(),
                    m["pool_capacity"].as_u64(),
                    m["remaining_slots"].as_u64(),
                ) else {
                    continue;
                };
                let mut kid = [0u8; 32];
                if hex::decode_to_slice(hex_str, &mut kid).is_err() {
                    continue;
                }
                live_master_caps.insert(hex_str[..16].to_string(), cap);
                if rem <= worker_rpc::VETKD_LOW_WATER && cap < qtn_core::threshold::MASTER_LIMIT {
                    candidates.push((Some(Id::new(kid)), cap, rem));
                }
            }
        }
        // Clean up superseded `pool-master-*` files once finalized capacity reaches target.
        if let Ok(entries) = std::fs::read_dir(dir) {
            for entry in entries.flatten() {
                if let Some(name) = entry.file_name().to_str() {
                    if let Some(rest) = name
                        .strip_prefix("pool-master-")
                        .and_then(|s| s.strip_suffix(".cbor"))
                    {
                        let parts: Vec<&str> = rest.split('-').collect();
                        if parts.len() == 3 {
                            let prefix = parts[0];
                            let ep_ok = parts[1].parse::<u64>().ok();
                            let tgt_ok = parts[2].parse::<u64>().ok();
                            if ep_ok.is_some_and(|ep| ep < epoch)
                                || (ep_ok == Some(epoch)
                                    && tgt_ok.is_some_and(|tgt| {
                                        live_master_caps.get(prefix).is_some_and(|&c| c >= tgt)
                                    }))
                            {
                                let _ = std::fs::remove_file(entry.path());
                            }
                        }
                    }
                }
            }
        }
        if k0_remaining <= worker_rpc::VETKD_LOW_WATER
            && k0_capacity < qtn_core::threshold::MASTER_LIMIT
        {
            candidates.push((None, k0_capacity, k0_remaining));
        }

        let selected = if let Some((active_key, active_target)) = self.in_flight {
            if let Some(&(_, cap, rem)) = candidates.iter().find(|&&(k, _, _)| k == active_key) {
                let expected_target = cap
                    .saturating_add(worker_rpc::VETKD_LOW_WATER)
                    .min(qtn_core::threshold::MASTER_LIMIT);
                if expected_target == active_target {
                    Some((active_key, cap, rem, active_target))
                } else {
                    self.cancel(workers);
                    None
                }
            } else {
                self.cancel(workers);
                None
            }
        } else {
            None
        }
        .or_else(|| {
            candidates.into_iter().find_map(|(key, cap, rem)| {
                if self.backoff.get(&key).is_some_and(|&(_, t)| now < t) {
                    return None;
                }
                let target = cap
                    .saturating_add(worker_rpc::VETKD_LOW_WATER)
                    .min(qtn_core::threshold::MASTER_LIMIT);
                let path = master_pool_outbox_path(dir, key, epoch, target);
                if key.is_none() && path.is_file() {
                    return None;
                }
                Some((key, cap, rem, target))
            })
        });

        let Some((master_key_id, _capacity, remaining, target)) = selected else {
            return;
        };
        let path = master_pool_outbox_path(dir, master_key_id, epoch, target);
        if master_key_id.is_some() && path.is_file() {
            self.cancel(workers);
            if let Ok(raw) = std::fs::read(&path) {
                let ok = forward_http_once(
                    submit,
                    "POST",
                    beacon_submit_path,
                    "application/cbor",
                    &raw,
                    Duration::from_secs(5),
                )
                .is_ok_and(|(code, _, _, _)| (200..300).contains(&code));
                if !ok {
                    eprintln!(
                        "[driver] master vetKD pool replenishment submission unconfirmed: {}",
                        path.display()
                    );
                }
            }
            self.backoff
                .insert(master_key_id, (0, now + Duration::from_secs(2)));
            return;
        }
        let ids: Vec<_> = roster.iter().copied().collect();
        if ids.iter().any(|id| !workers.contains_key(id)) {
            self.cancel(workers);
            let fails = self
                .backoff
                .get(&master_key_id)
                .map_or(1, |&(f, _)| (f + 1).min(5));
            let delay = 5 << fails;
            self.backoff
                .insert(master_key_id, (fails, Instant::now() + Duration::from_secs(delay)));
            eprintln!(
                "[driver] vetKD pool refill failed ({remaining} slots remaining), retry in {delay}s: missing holder"
            );
            return;
        }
        health.cancel_preparation(workers);
        self.in_flight = Some((master_key_id, target));
        self.urgent = remaining == 0;
        let mut run = || -> Result<bool, String> {
            let replies = exchange(
                workers,
                &ids,
                &Job::Refill {
                    capacity: target,
                    finish: false,
                    master_key_id,
                },
            )?;
            let mut ready = true;
            for (_, r) in replies {
                match r {
                    Reply::Refilling { pool_ready: done } => ready &= done,
                    Reply::Refused { reason } => return Err(reason),
                    _ => return Err("unexpected refill reply".into()),
                }
            }
            if !ready {
                return Ok(false);
            }
            let mut proposal: Option<(serde_bytes::ByteBuf, bool)> = None;
            for (_, r) in exchange(
                workers,
                &ids,
                &Job::Refill {
                    capacity: target,
                    finish: true,
                    master_key_id,
                },
            )? {
                match r {
                    Reply::Refilled {
                        payload,
                        is_beacon_system_op,
                    } => {
                        if proposal
                            .as_ref()
                            .is_some_and(|(old, old_sys)| old != &payload || *old_sys != is_beacon_system_op)
                        {
                            return Err("pool payload disagreement".into());
                        }
                        proposal = Some((payload, is_beacon_system_op));
                    }
                    Reply::Refused { reason } => return Err(reason),
                    _ => return Err("unexpected pool completion".into()),
                }
            }
            let (raw, is_beacon_system_op) = proposal.ok_or("no pool votes")?;
            if let Some(kid) = master_key_id {
                if !is_beacon_system_op {
                    return Err("expected SystemOp::ReplenishVetKdMasterPool from worker".into());
                }
                let op: qtn_core::system_ops::SystemOp =
                    qtn_zk::threshold::decode(&raw, worker_rpc::MAX_JOB)?;
                if !matches!(
                    op,
                    qtn_core::system_ops::SystemOp::ReplenishVetKdMasterPool {
                        target_master_key_id,
                        target_epoch: e,
                        new_pool_slots: c,
                        ref readiness_signatures,
                        ..
                    } if *target_master_key_id == *kid
                        && e == epoch
                        && c == target
                        && readiness_signatures.keys().eq(ids.iter())
                ) {
                    return Err("wrong master, epoch, capacity or incomplete readiness signatures".into());
                }
                save_driver_command(&path, &raw)?;
                let submitted = forward_http_once(
                    submit,
                    "POST",
                    beacon_submit_path,
                    "application/cbor",
                    &raw,
                    Duration::from_secs(5),
                )
                .is_ok_and(|(code, _, _, _)| (200..300).contains(&code));
                if submitted {
                    eprintln!(
                        "[driver] master vetKD pool replenishment submitted (`target={target}`): {}",
                        path.display()
                    );
                } else {
                    eprintln!(
                        "[driver] master vetKD pool replenishment staged for retry: {}",
                        path.display()
                    );
                }
            } else {
                let payload: qtn_core::chain_kernel::SystemPrimitivePayload =
                    qtn_zk::threshold::decode(&raw, worker_rpc::MAX_JOB)?;
                if !matches!(payload,qtn_core::chain_kernel::SystemPrimitivePayload::ReplenishVetKdPerturbationPool {
                    epoch:e,new_capacity:c,ref votes,..} if epoch==e && target==c && votes.keys().eq(ids.iter()))
                {
                    return Err("wrong epoch, capacity or incomplete pool votes".into());
                }
                save_driver_command(&path, &raw)?;
                eprintln!(
                    "[driver] vetKD pool ready for operator signing: {}",
                    path.display()
                );
            }
            Ok(true)
        };

        match run() {
            Ok(finished) => {
                if finished {
                    self.in_flight = None;
                    self.urgent = false;
                    self.backoff
                        .insert(master_key_id, (0, Instant::now() + Duration::from_secs(1)));
                } else {
                    self.backoff
                        .insert(master_key_id, (0, Instant::now() + Duration::from_secs(1)));
                }
            }
            Err(e) => {
                self.cancel(workers);
                let fails = self
                    .backoff
                    .get(&master_key_id)
                    .map_or(1, |&(f, _)| (f + 1).min(5));
                let delay = 5 << fails;
                self.backoff
                    .insert(master_key_id, (fails, Instant::now() + Duration::from_secs(delay)));
                eprintln!("[driver] vetKD pool refill failed ({remaining} slots remaining), retry in {delay}s: {e}");
            }
        }
    }
}

/// Reconciliation owns each pipe until that worker replies. Other pipes remain
/// available for threshold work, including while a retiring worker erases its keys.
struct RotationRequest {
    worker: DriverWorker,
    frame: Option<Arc<Vec<u8>>>,
    warn_after: Instant,
    superseded: bool,
}

#[derive(Default)]
struct RotationTracker {
    pending: BTreeMap<u32, RotationRequest>,
    confirmed: BTreeMap<u32, u32>, // Node ID -> child process ID
    epoch: Option<u64>,
    maintenance: BTreeMap<u32, (Instant, BTreeSet<Id>)>,
    /// Cluster-wide cooldown set after a maintenance worker returns to `confirmed`,
    /// guaranteeing at least one `all_reconciled == true` scheduling window for
    /// `StrongBeacon` keygen and `PoolScheduler` before dispatching the next worker.
    next_maintenance: Option<Instant>,
    backoff: BTreeMap<u32, (u8, Instant)>,
}

impl RotationTracker {
    fn invalidate(&mut self) {
        self.confirmed.clear();
        self.maintenance.clear();
        self.next_maintenance = None;
        self.backoff.clear();
        for request in self.pending.values_mut() {
            request.superseded = true;
        }
    }

    fn schedule_maintenance(&mut self) {
        // Revisit withheld files and retired headers one pipe at a time,
        // respecting the cluster-level cooldown so maintenance never starves `all_reconciled`.
        let now = Instant::now();
        if self.next_maintenance.is_some_and(|t| now < t) {
            return;
        }
        if !self.pending.keys().any(|id| self.maintenance.contains_key(id)) {
            if let Some((&id, _)) = self
                .maintenance
                .iter()
                .filter(|(id, (due, _))| *due <= now && self.confirmed.contains_key(*id))
                .min_by_key(|(_, (due, _))| *due)
            {
                self.confirmed.remove(&id);
            }
        }
    }

    fn missing(&self, node: u32, key: &Id) -> bool {
        self.maintenance
            .get(&node)
            .is_some_and(|(_, ids)| ids.contains(key))
    }

    fn order_key(order: &serde_json::Value) -> Option<Id> {
        let mut raw = [0; 32];
        hex::decode_to_slice(order["key_id"].as_str()?, &mut raw).ok()?;
        Some(Id::new(raw))
    }

    fn order_waits(
        &self,
        order: &serde_json::Value,
        threshold: usize,
        roster: Option<&BTreeSet<u32>>,
    ) -> bool {
        let key = Self::order_key(order);
        let waiting = |id| self.pending.contains_key(&id)
            || key.as_ref().is_some_and(|k| self.missing(id, k));
        if let Some(signers) = order["active_signers"].as_array().filter(|s| !s.is_empty()) {
            return signers
                .iter()
                .filter_map(|s| u32::try_from(s.as_u64()?).ok())
                .any(waiting);
        }
        self.confirmed
            .keys()
            .filter(|&&id| roster.is_none_or(|r| r.contains(&id)) && !waiting(id))
            .count()
            < threshold
    }

    fn poll(&mut self, workers: &mut Workers, dispatch: bool) -> Result<(), String> {
        let now = Instant::now();
        self.confirmed
            .retain(|id, pid| workers.get(id).is_some_and(|w| w.child.id() == *pid));
        if dispatch {
            let due: Vec<_> = workers
                .keys()
                .copied()
                .filter(|id| {
                    !self.confirmed.contains_key(id)
                        && self.backoff.get(id).is_none_or(|&(_, t)| now >= t)
                })
                .collect();
            if !due.is_empty() {
                let frame = job_frame(&Job::ReconcileRotation)?;
                for id in due {
                    self.pending.insert(
                        id,
                        RotationRequest {
                            worker: workers.remove(&id).unwrap(),
                            frame: Some(Arc::clone(&frame)),
                            warn_after: now + Duration::from_secs(60),
                            superseded: false,
                        },
                    );
                }
            }
        }
        let pending = std::mem::take(&mut self.pending);
        for (id, mut request) in pending {
            let result = request.worker.poll_frame(&mut request.frame);
            if matches!(result, Ok(None)) {
                // Durable proof generation is CPU-bound and may span many minutes.
                // A disconnected pipe reports Err. Never interrupt a live commit.
                if now >= request.warn_after {
                    eprintln!("[driver] worker {id} reconciliation still in progress");
                    request.warn_after = now + Duration::from_secs(300);
                }
                self.pending.insert(id, request);
                continue;
            }
            if !request.superseded {
                let was_maintenance = self.maintenance.contains_key(&id);
                let interval = Duration::from_secs(
                    30u64.max((self.confirmed.len() as u64).saturating_add(1).saturating_mul(3)),
                );
                let ready = match &result {
                    Ok(Some(Reply::Status { node, .. })) if *node == id => {
                        self.maintenance.remove(&id);
                        true
                    }
                    Ok(Some(Reply::ScopedMaintenance {
                        node,
                        epoch,
                        missing_masters,
                    })) if *node == id && self.epoch == Some(*epoch) => {
                        self.maintenance
                            .insert(id, (now + interval, missing_masters.clone()));
                        true
                    }
                    _ => false,
                };
                if ready {
                    self.confirmed.insert(id, request.worker.child.id());
                    self.backoff.remove(&id);
                    if was_maintenance {
                        self.next_maintenance = Some(now + Duration::from_secs(2));
                    }
                } else {
                    let n = self.backoff.get(&id).map_or(1, |(n, _)| (n + 1).min(5));
                    self.backoff
                        .insert(id, (n, now + Duration::from_secs(1 << n)));
                    if let Ok(Some(Reply::Refused { reason })) = &result {
                        eprintln!("[driver] worker {id} reconciliation deferred: {reason}");
                    }
                }
            }
            // A disconnected pipe will be replaced on the next tick.
            if matches!(result, Ok(Some(_))) {
                workers.insert(id, request.worker);
            }
        }
        Ok(())
    }
}

fn run_autonomous_order_driver(
    validator_rpc: &str,
    submit_target: &str,
    specs_path: &std::path::Path,
    poll_ms: u64,
    issuer_jobs: Option<(ThresholdKeySlot, PathBuf)>,
) -> Result<(), String> {
    let specs: Vec<DriverWorkerSpec> =
        serde_json::from_slice(&std::fs::read(specs_path).map_err(|e| e.to_string())?)
            .map_err(|e| format!("worker specs: {e}"))?;
    let chain = &specs.first().ok_or("no worker specs")?.chain_id;
    let mut ids = std::collections::BTreeSet::new();
    if specs
        .iter()
        .any(|s| &s.chain_id != chain || !ids.insert(s.node_id))
    {
        return Err("worker specs require one chain and distinct IDs".into());
    }
    let upstream = strip_http_prefix(validator_rpc);
    let submit = strip_http_prefix(submit_target);
    let (submit_path, beacon_submit_path) = if submit == upstream {
        ("/rpc/threshold", "/rpc/beacon/op")
    } else {
        ("/chain/threshold", "/chain/beacon/op")
    };
    let dir = specs_path.with_extension("driver");
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder
        .create(&dir)
        .map_err(|e| format!("driver outbox: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("protect driver outbox: {e}"))?;
    }
    let mut workers = Workers::new();
    let mut retry = BTreeMap::<PathBuf, Instant>::new();
    let mut last_capacity = None;
    let mut rotation = RotationTracker::default();
    let mut governance_after = Instant::now();
    if let Some((slot, input)) = &issuer_jobs {
        if !input.is_dir() {
            return Err("missing issuer input directory".into());
        }
        eprintln!(
            "[driver] {slot:?} issuer coordinator, inputs {}",
            input.display()
        );
    } else {
        eprintln!("[driver] vetKD and StrongBeacon enabled. Use a separate --issuer-jobs driver for each issuer.");
    }
    let mut issuer = issuer::Scheduler::default();
    let mut beacon = beacon::Scheduler::default();
    let mut health = VetKdHealth::default();
    let mut refill = PoolScheduler::default();
    loop {
        workers.retain(|_, w| matches!(w.child.try_wait(), Ok(None)));
        for sp in &specs {
            if rotation.pending.contains_key(&sp.node_id) {
                continue;
            }
            if let std::collections::btree_map::Entry::Vacant(entry) = workers.entry(sp.node_id) {
                match DriverWorker::start(sp) {
                    Ok(w) => {
                        entry.insert(w);
                    }
                    Err(e) => eprintln!("[driver] {e}"),
                }
            }
        }
        if let Ok((200, _, _, body)) = forward_http_once(
            &upstream,
            "GET",
            "/rpc/threshold/pending",
            "",
            &[],
            Duration::from_secs(5),
        ) {
            if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&body) {
                let threshold = v["vetkd_threshold"].as_u64().unwrap_or(0) as usize;
                if let (Some(orders), Some(height), Some(remaining)) = (
                    v["pending_orders"].as_array(),
                    v["height"].as_u64(),
                    v["vetkd_epoch_remaining_slots"].as_u64(),
                ) {
                    if v["chain_id"].as_str() != Some(chain.as_str())
                        || !(2..=qtn_core::pq_vetkd::MAX_VETKD_THRESHOLD).contains(&threshold)
                    {
                        return Err("unexpected chain or invalid threshold".into());
                    }
                    if let Some((slot, input)) = &issuer_jobs {
                        let mut idle = Duration::from_millis(poll_ms.max(100));
                        match issuer.poll(&mut workers, orders, *slot, height, input, &dir) {
                            Ok(Some(bytes)) => {
                                if !forward_http_once(
                                    &submit,
                                    "POST",
                                    submit_path,
                                    "application/cbor",
                                    &bytes,
                                    Duration::from_secs(5),
                                )
                                .is_ok_and(|(code, _, _, _)| (200..300).contains(&code))
                                {
                                    eprintln!("[driver] issuer submission unconfirmed");
                                } else {
                                    let start = Instant::now();
                                    issuer.after_admission(&mut workers);
                                    idle = idle.saturating_sub(start.elapsed());
                                }
                            }
                            Ok(None) => {}
                            Err(e) => eprintln!("[driver] issuer: {e}"),
                        }
                        std::thread::sleep(idle);
                        continue;
                    }
                    if Instant::now() >= governance_after {
                        governance_after = Instant::now() + Duration::from_secs(10);
                        if let Err(e) =
                            beacon::relay_master_ops(&dir, &submit, beacon_submit_path, &v)
                        {
                            eprintln!("[driver] master lifecycle deferred: {e}");
                        }
                    }
                    let master_caps: Vec<(String, Option<u64>, Option<u64>)> = v["vetkd_masters"]
                        .as_array()
                        .map(|arr| {
                            arr.iter()
                                .filter(|m| !m["retired"].as_bool().unwrap_or(false))
                                .map(|m| {
                                    (
                                        m["key_id"].as_str().unwrap_or_default().to_string(),
                                        m["activated_epoch"].as_u64(),
                                        m["pool_capacity"].as_u64(),
                                    )
                                })
                                .collect()
                        })
                        .unwrap_or_default();
                    let current = (
                        v["vetkd_epoch"].as_u64(),
                        v["vetkd_capacity"].as_u64(),
                        v["vetkd_master_retired"].as_bool(),
                        master_caps,
                    );
                    // `P2-6`: Fetch `/rpc/beacon/status` at most once per driver tick and reuse it
                    // across pre-rotation outgoing round protection (`P1-3`/`P1-4`) and normal polling.
                    let beacon_status = beacon.fetch_status(&upstream, chain);
                    let changed = last_capacity.as_ref() != Some(&current);
                    if changed {
                        refill.cancel(&mut workers);
                        health.cancel_preparation(&mut workers);
                        rotation.invalidate();
                        last_capacity = Some(current.clone());
                        refill = PoolScheduler::default();
                    }
                    let roster: BTreeSet<u32> = v["vetkd_members"]
                        .as_array()
                        .map(|members| {
                            members
                                .iter()
                                .filter_map(|m| u32::try_from(m.as_u64()?).ok())
                                .collect()
                        })
                        .unwrap_or_else(|| ids.clone());
                    rotation.epoch = current.0;
                    rotation.poll(&mut workers, false)?;
                    let defer_rotation = beacon_status.as_ref().is_some_and(|st| {
                        beacon.poll_outgoing_before_rotation(
                            &mut workers,
                            &submit,
                            beacon_submit_path,
                            &dir,
                            chain,
                            st,
                        )
                    });
                    // Cancel any in-flight `n`-of-`n` refill immediately when rotation is deferred
                    // or any roster member is no longer confirmed/present so stale `in_flight`
                    // never blocks `schedule_maintenance` on the remaining healthy workers.
                    if refill.is_in_flight()
                        && (defer_rotation
                            || roster
                                .iter()
                                .any(|id| !rotation.confirmed.contains_key(id)))
                    {
                        refill.cancel(&mut workers);
                    }
                    if !defer_rotation {
                        if !refill.is_in_flight() {
                            rotation.schedule_maintenance();
                        }
                        rotation.poll(&mut workers, true)?;
                    }
                    let confirmed = roster
                        .iter()
                        .filter(|id| rotation.confirmed.contains_key(id))
                        .count();
                    let all_reconciled = confirmed >= threshold && confirmed == roster.len();
                    if !defer_rotation && confirmed >= threshold {
                        if let Some(st) = beacon_status
                            .as_ref()
                            .filter(|st| st["vetkd_epoch"] == v["vetkd_epoch"])
                        {
                            beacon.poll_with_status(
                                all_reconciled,
                                &mut workers,
                                &submit,
                                beacon_submit_path,
                                &dir,
                                chain,
                                st,
                                &mut |w, id| restart_worker(w, &specs, id),
                            );
                        }
                    }
                    let mut active = std::collections::BTreeSet::new();
                    for ord in orders {
                        if ord["kind"] != "vetkd_derive" {
                            continue;
                        }
                        let Some(call_id) = ord["call_id"].as_u64() else {
                            continue;
                        };
                        let attempt = ord["next_attempt"].as_u64().unwrap_or_default();
                        let decision = if ord["active_authorization_id_hex"].is_string() {
                            let Some(raw) = ord["active_decision_hex"].as_str() else {
                                continue;
                            };
                            let mut digest = [0; 32];
                            if hex::decode_to_slice(raw, &mut digest).is_err() {
                                continue;
                            }
                            Some(Id::new(digest))
                        } else {
                            None
                        };
                        // Replenishment changes roster commitments even without
                        // changing the attempt number. Rebuild only that master's proposal.
                        let tag = order_proposal_cache_tag(
                            ord,
                            attempt,
                            current.0.unwrap_or_default(),
                            current.1.unwrap_or_default(),
                            decision,
                        );
                        let path = dir.join(format!("call-{call_id}-{tag}.cbor"));
                        active.insert(path.clone());
                        if height >= ord["expires_at_height"].as_u64().unwrap_or(0)
                            || decision.is_some()
                                && height >= ord["attempt_deadline"].as_u64().unwrap_or(0)
                            || decision.is_none()
                                && ord["remaining_slots"].as_u64().unwrap_or(remaining) == 0
                            || retry.get(&path).is_some_and(|t| *t > Instant::now())
                        {
                            continue;
                        }
                        // A temporarily owned pipe is not an absent signer. Do not
                        // consume an attempt, write a tombstone or change health.
                        if !path.exists() && rotation.order_waits(ord, threshold, Some(&roster)) {
                            continue;
                        }
                        // When an exhausted master (`remaining == 0`) is urgently refilling,
                        // let unrelated deliveries with comfortable `attempt_deadline` slack wait
                        // instead of repeatedly aborting the 32-round STARK refill from slot 0.
                        if decision.is_some() && !path.exists() {
                            let deadline = ord["attempt_deadline"].as_u64().unwrap_or(0);
                            if refill.is_urgent() && height.saturating_add(30) < deadline {
                                continue;
                            }
                            // A refill is an all-holder exchange. Cancel it on the
                            // whole roster before a subset rebinds for an order.
                            refill.cancel(&mut workers);
                        }
                        retry.insert(path.clone(), Instant::now() + Duration::from_secs(5));
                        match pending_command(
                            &mut workers,
                            &mut health,
                            &path,
                            call_id,
                            threshold,
                            attempt,
                            decision,
                            ord,
                            &rotation,
                        ) {
                            Ok(bytes) => {
                                let result = forward_http_once(
                                    &submit,
                                    "POST",
                                    submit_path,
                                    "application/cbor",
                                    &bytes,
                                    Duration::from_secs(5),
                                );
                                if !result.is_ok_and(|(code, _, _, _)| (200..300).contains(&code)) {
                                    eprintln!("[driver] call={call_id} submission unconfirmed");
                                }
                            }
                            Err(e) => eprintln!("[driver] call={call_id} {e}"),
                        }
                    }
                    if let Some(challenges) = v["open_vetkd_challenges"].as_array() {
                        let configured_nodes: std::collections::BTreeSet<u32> =
                            specs.iter().map(|s| s.node_id).collect();
                        let dispute_work = collect_active_challenge_disputes(
                            &dir,
                            height,
                            challenges,
                            &configured_nodes,
                            &mut active,
                        );
                        for (delivery_anchor, anchor_hex, node_id, path) in dispute_work {
                            if !workers.contains_key(&node_id)
                                || path.is_file()
                                || retry.get(&path).is_some_and(|t| *t > Instant::now())
                            {
                                continue;
                            }
                            retry.insert(path.clone(), Instant::now() + Duration::from_secs(10));
                            match exchange(
                                &mut workers,
                                &[node_id],
                                &Job::ProveRetainedDeliveryAuto { delivery_anchor },
                            ) {
                                Ok(mut replies) => match replies.pop() {
                                    Some((_, Reply::RetainedDisputePayload { dispute_payload })) => {
                                        if let Err(e) = save_driver_command(&path, &dispute_payload) {
                                            eprintln!(
                                                "[driver] dispute={anchor_hex} node={node_id} save failed: {e}"
                                            );
                                        } else {
                                            eprintln!(
                                                "[driver] vetKD dispute proof staged for operator signing: {}",
                                                path.display()
                                            );
                                        }
                                    }
                                    Some((_, Reply::Refused { reason })) => {
                                        eprintln!(
                                            "[driver] dispute={anchor_hex} node={node_id} refused: {reason}"
                                        );
                                    }
                                    _ => {
                                        eprintln!(
                                            "[driver] dispute={anchor_hex} node={node_id} unexpected reply"
                                        );
                                    }
                                },
                                Err(e) => {
                                    eprintln!(
                                        "[driver] dispute={anchor_hex} node={node_id} {e}"
                                    );
                                }
                            }
                        }
                    }
                    if !defer_rotation
                        && all_reconciled
                        && specs
                            .iter()
                            .filter(|sp| roster.contains(&sp.node_id))
                            .all(|sp| sp.mpc_peers.is_some())
                    {
                        if let (Some(epoch), Some(capacity), _, _) = &current {
                            let (epoch, capacity) = (*epoch, *capacity);
                            let available: Option<Vec<_>> = v["vetkd_masters"].as_array().map(|ms| {
                                ms.iter().filter(|m| {
                                    let mut id = [0; 32];
                                    m["key_id"].as_str().is_some_and(|s| hex::decode_to_slice(s, &mut id).is_ok())
                                        && roster.iter().all(|&n| !rotation.missing(n, &Id::new(id)))
                                }).cloned().collect()
                            });
                            let masters_arr = available.as_ref();
                            let any_master_exhausted = masters_arr.is_some_and(|arr| {
                                arr.iter().any(|m| {
                                    !m["retired"].as_bool().unwrap_or(false)
                                        && m["activated_epoch"].as_u64() == Some(epoch)
                                        && m["remaining_slots"].as_u64() == Some(0)
                                })
                            });
                            // Preserve a warm group between approval and delivery.
                            // Otherwise keep replenishing even under sustained load.
                            if health.preparing.is_empty()
                                || active.is_empty()
                                || remaining == 0
                                || any_master_exhausted
                            {
                                refill.poll(
                                    &mut workers,
                                    &mut health,
                                    &roster,
                                    &dir,
                                    epoch,
                                    capacity,
                                    remaining,
                                    masters_arr,
                                    &submit,
                                    beacon_submit_path,
                                );
                            }
                            if !refill.is_in_flight()
                                && (remaining > 0 || !any_master_exhausted)
                                && active.is_empty()
                            {
                                health.precompute(&mut workers, threshold);
                            }
                        }
                    }
                    // Only a change in finalized state retires an admitted command.
                    retry.retain(|p, _| active.contains(p));
                    for entry in std::fs::read_dir(&dir)
                        .map_err(|e| e.to_string())?
                        .flatten()
                    {
                        let path = entry.path();
                        if entry
                            .file_name()
                            .to_str()
                            .is_some_and(|s| {
                                (s.starts_with("call-") || s.starts_with("dispute-"))
                                    && s.ends_with(".cbor")
                            })
                            && !active.contains(&path)
                        {
                            std::fs::remove_file(path).map_err(|e| e.to_string())?;
                        }
                    }
                }
            }
        }
        std::thread::sleep(Duration::from_millis(poll_ms.max(100)));
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn mesh_timeouts_rotate_only_the_missing_holder() {
        let mut health = VetKdHealth::default();
        let ids: Vec<_> = (1..=9).collect();
        let errors = ids
            .iter()
            .filter(|&&id| id != 5)
            .map(|&id| {
                (
                    id,
                    Reply::Refused {
                        reason: if id < 5 {
                            "mpc peer [5]: inbound connection timeout"
                        } else {
                            "mpc peer 5: connection timeout"
                        }
                        .into(),
                    },
                )
            })
            .collect::<Vec<_>>();
        health.observe(&ids, &errors);
        assert_eq!(health.excluded.keys().copied().collect::<Vec<_>>(), vec![5]);
        assert!(!health.candidates(1..=13, 9, 1)[..9].contains(&5));
    }

    #[test]
    fn rotation_defers_assigned_workers_and_isolates_missing_master() {
        let mut rotation = RotationTracker {
            epoch: Some(3),
            ..Default::default()
        };
        let key = Id::new([7; 32]);
        let mut workers = Workers::new();
        let (send, recv) = mpsc::channel();
        workers.insert(
            1,
            DriverWorker::mock(move |_| {
                recv.recv_timeout(Duration::from_secs(3)).unwrap();
                Ok(Reply::ScopedMaintenance {
                    node: 1,
                    epoch: 3,
                    missing_masters: [key].into(),
                })
            }),
        );
        rotation.poll(&mut workers, true).unwrap();
        let roster = BTreeSet::from([1u32]);
        let mut order = serde_json::json!({"active_signers": [1], "key_id": hex::encode([8; 32])});
        assert!(rotation.order_waits(&order, 1, Some(&roster)));
        let path = std::env::temp_dir().join(format!("qtn-wait-{}.cbor", std::process::id()));
        let mut health = VetKdHealth::default();
        assert!(pending_command(
            &mut workers,
            &mut health,
            &path,
            10,
            1,
            0,
            Some(Id::new([1; 32])),
            &order,
            &rotation
        )
        .unwrap_err()
        .contains("reconciling"));
        assert!(!path.exists() && health.excluded.is_empty());
        rotation.pending.get_mut(&1).unwrap().warn_after = Instant::now();
        rotation.poll(&mut workers, false).unwrap();
        assert!(rotation.pending.contains_key(&1));
        send.send(()).unwrap();
        let deadline = Instant::now() + Duration::from_secs(3);
        while !rotation.pending.is_empty() {
            rotation.poll(&mut workers, false).unwrap();
            assert!(Instant::now() < deadline);
            std::thread::yield_now();
        }
        assert!(rotation.confirmed.contains_key(&1));
        assert!(!rotation.order_waits(&order, 1, Some(&roster)));
        // Erased ex-roster workers in `confirmed` must not count toward `threshold`.
        rotation.confirmed.insert(99, 999);
        let unassigned = serde_json::json!({"key_id": hex::encode([8; 32])});
        assert!(rotation.order_waits(&unassigned, 2, Some(&roster)));
        rotation.confirmed.remove(&99);
        order["key_id"] = hex::encode(*key).into();
        assert!(rotation.order_waits(&order, 1, Some(&roster)));
        rotation.maintenance.get_mut(&1).unwrap().0 = Instant::now();
        rotation.schedule_maintenance();
        assert!(!rotation.confirmed.contains_key(&1));
        // After a maintenance worker completes, `next_maintenance` enforces a cluster cooldown
        // so `all_reconciled` is guaranteed at least one scheduling window before the next pass.
        rotation.confirmed.insert(2, 2);
        rotation.maintenance.insert(2, (Instant::now(), BTreeSet::new()));
        rotation.next_maintenance = Some(Instant::now() + Duration::from_secs(2));
        rotation.schedule_maintenance();
        assert!(rotation.confirmed.contains_key(&2));
    }

    #[test]
    fn rotation_tracks_late_members_and_retries_only_refusals() {
        let mut rotation = RotationTracker::default();
        let mut workers = Workers::new();
        for node in 1..=4 {
            let mut calls = 0;
            workers.insert(
                node,
                DriverWorker::mock(move |job| {
                    assert!(matches!(job, Job::ReconcileRotation));
                    calls += 1;
                    if node == 4 && calls == 1 {
                        return Ok(Reply::Refused {
                            reason: "busy".into(),
                        });
                    }
                    if node == 3 {
                        std::thread::sleep(Duration::from_millis(20));
                    }
                    assert!(calls <= if node == 4 { 2 } else { 1 });
                    Ok(Reply::Status {
                        node,
                        height: 1,
                        consumed: 0,
                    })
                }),
            );
        }
        let deadline = Instant::now() + Duration::from_secs(2);
        for expected in [3, 4] {
            loop {
                rotation.poll(&mut workers, true).unwrap();
                if rotation.pending.is_empty() && rotation.confirmed.len() == expected {
                    break;
                }
                assert!(Instant::now() < deadline);
                std::thread::sleep(Duration::from_millis(1));
            }
            assert_eq!(workers.len(), 4);
            rotation.backoff.clear();
        }
    }

    #[test]
    fn multi_peer_reports_count_each_selected_reporter_once() {
        let ids: Vec<_> = (1..=9).collect();
        let refused = |node, reason: &str| {
            (
                node,
                Reply::Refused {
                    reason: reason.into(),
                },
            )
        };
        let mut health = VetKdHealth::default();
        let mut replies: Vec<_> = (1..=4)
            .map(|id| refused(id, "mpc peer [5, 8, 8, 42]: inbound connection timeout"))
            .collect();
        replies.extend([6, 7, 9].map(|id| refused(id, "mpc peer 5: connection timeout")));
        // A peer error from 5 or 8 does not by itself identify the failed node.
        replies.push(refused(5, "mpc peer 5: connection timeout"));
        replies.push(refused(8, "mpc peer 8: connection timeout"));
        health.observe(&ids, &replies);
        assert_eq!(health.excluded.keys().copied().collect::<Vec<_>>(), vec![5]);
        let next = [1, 2, 3, 4, 6, 7, 8, 9, 10];
        let replies = next.map(|id| refused(id, "mpc peer [8]: inbound connection timeout"));
        health.observe(&next, &replies);
        assert_eq!(
            health.excluded.keys().copied().collect::<Vec<_>>(),
            vec![5, 8]
        );

        let mut health = VetKdHealth::default();
        let replies: Vec<_> = (1..=7)
            .map(|id| refused(id, "mpc peer [8, 9]: inbound connection timeout"))
            // Neither target has a local failure. Only the independent lists
            // above can cause both cooldowns in this round.
            .chain([8, 9].map(|id| refused(id, "mpc peer []: connection timeout")))
            .collect();
        health.observe(&ids, &replies);
        assert_eq!(
            health.excluded.keys().copied().collect::<Vec<_>>(),
            vec![8, 9]
        );
        let retry = health.candidates(1..=13, 9, 1);
        assert!(retry[..9].iter().all(|id| !matches!(id, 8 | 9)));
        assert!(retry[..9].iter().filter(|&&id| id >= 10).count() >= 2);

        // Missing replies and local failures are actionable even when many
        // peers were affected, without cooling down the reporting holders.
        let mut health = VetKdHealth::default();
        let replies: Vec<_> = (1..=4)
            .map(|id| refused(id, "mpc peer [5, 8]: inbound connection timeout"))
            .chain([6, 7, 9].map(|id| refused(id, "mpc peer 5: connection timeout")))
            .chain([refused(8, "no available slot")])
            .collect();
        health.observe(&ids, &replies);
        assert_eq!(
            health.excluded.keys().copied().collect::<Vec<_>>(),
            vec![5, 8]
        );
    }

    #[test]
    fn orders_harvest_preparation_once_and_cancel_unfinished_or_changed_groups() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let calls = Arc::new(AtomicUsize::new(0));
        let cancelled = Arc::new(AtomicUsize::new(0));
        let mode = Arc::new(AtomicUsize::new(0));
        let mut workers = Workers::new();
        let digest = Id::new([42; 32]);
        for node in 1..=4 {
            let child = Command::new(std::env::current_exe().unwrap())
                .arg("--list")
                .stdout(Stdio::null())
                .spawn()
                .unwrap();
            let (requests, rx) = mpsc::sync_channel::<Arc<Vec<u8>>>(1);
            let (tx, replies) = mpsc::sync_channel(1);
            let (calls, cancelled, mode) = (calls.clone(), cancelled.clone(), mode.clone());
            std::thread::spawn(move || {
                while let Ok(frame) = rx.recv() {
                    let raw = worker_rpc::read_frame(&mut frame.as_slice())
                        .unwrap()
                        .unwrap();
                    let job = qtn_zk::threshold::decode(&raw, worker_rpc::MAX_JOB).unwrap();
                    let reply = match job {
                        Job::PrepareSampleG { signers } if signers.is_empty() => {
                            cancelled.fetch_add(1, Ordering::SeqCst);
                            Reply::Discarded
                        }
                        Job::PrepareSampleG { signers } => {
                            assert!(signers.contains(&node));
                            calls.fetch_add(1, Ordering::SeqCst);
                            match mode.load(Ordering::SeqCst) {
                                0 => Reply::SampleGPreparation { prepared: None },
                                2 if node == 2 => Reply::Refused {
                                    reason: "unavailable".into(),
                                },
                                _ => Reply::SampleGPreparation {
                                    prepared: Some(digest),
                                },
                            }
                        }
                        Job::Refill { capacity: 0, .. } => Reply::Discarded,
                        Job::Refill { finish: false, .. } => Reply::Refilling { pool_ready: false },
                        _ => panic!("unexpected job during preparation"),
                    };
                    if tx.send(Ok(reply)).is_err() {
                        break;
                    }
                }
            });
            workers.insert(
                node,
                DriverWorker {
                    child,
                    auth: None,
                    requests,
                    replies,
                    discard_next_reply: false,
                },
            );
        }
        let mut health = VetKdHealth::default();
        health.precompute(&mut workers, 3);
        assert!(health.prepared.is_none());
        mode.store(1, Ordering::SeqCst);
        assert_eq!(
            health.take_preparation(&mut workers, &[1, 2, 3]),
            Some(digest)
        );
        assert_eq!(health.take_preparation(&mut workers, &[1, 2, 3]), None);
        assert_eq!(calls.load(Ordering::SeqCst), 6);
        assert_eq!(cancelled.load(Ordering::SeqCst), 0);

        health.next_prepare = None;
        health.precompute(&mut workers, 4);
        assert_eq!(
            health.take_preparation(&mut workers, &[1, 2, 3, 4]),
            Some(digest)
        );
        assert_eq!(calls.load(Ordering::SeqCst), 10);
        mode.store(0, Ordering::SeqCst);
        for ids in [[1, 2, 3], [1, 2, 4]] {
            health.next_prepare = None;
            health.precompute(&mut workers, 3);
            assert_eq!(health.take_preparation(&mut workers, &ids), None);
            assert!(health.preparing.is_empty());
        }
        assert_eq!(cancelled.load(Ordering::SeqCst), 6);
        assert_eq!(calls.load(Ordering::SeqCst), 19);

        // A failed preflight rotates to a healthy spare after a short delay.
        mode.store(2, Ordering::SeqCst);
        health.next_prepare = None;
        health.precompute(&mut workers, 3);
        assert_eq!(health.excluded.keys().copied().collect::<Vec<_>>(), vec![2]);
        assert!(health.next_prepare.unwrap() <= Instant::now() + Duration::from_secs(2));
        health.next_prepare = None;
        health.precompute(&mut workers, 3);
        assert_eq!(health.prepared, Some(digest));

        let mut pool = PoolScheduler::default();
        let dir = std::env::temp_dir().join(format!("qtn-refill-test-{}", std::process::id()));
        // A missing holder must not cancel a warm preparation before any refill can start.
        pool.poll(
            &mut workers,
            &mut health,
            &(1..=5).collect(),
            &dir,
            1,
            64,
            32,
            None,
            "127.0.0.1:9",
            "/rpc/beacon/op",
        );
        assert!(!pool.is_in_flight() && health.prepared == Some(digest));
        pool.backoff.clear();
        pool.poll(
            &mut workers,
            &mut health,
            &(1..=4).collect(),
            &dir,
            1,
            64,
            32,
            None,
            "127.0.0.1:9",
            "/rpc/beacon/op",
        );
        assert!(pool.is_in_flight() && health.preparing.is_empty() && health.prepared.is_none());
        pool.poll(
            &mut workers,
            &mut health,
            &(1..=4).collect(),
            &dir,
            1,
            64,
            32,
            None,
            "127.0.0.1:9",
            "/rpc/beacon/op",
        );
        assert!(pool.is_in_flight());
        pool.cancel(&mut workers);
        assert!(!pool.is_in_flight());
    }

    #[test]
    fn vetkd_cooldown_avoids_failed_middle_holder() {
        let mut h = VetKdHealth::default();
        assert_eq!(
            &h.candidates(1..=13, 9, 1)[..9],
            &[5, 6, 7, 8, 9, 10, 11, 12, 13]
        );
        h.exclude(5);
        for attempt in 1..5 {
            assert!(!h.candidates(1..=13, 9, attempt)[..9].contains(&5));
        }
        assert!(h.candidates(1..=9, 9, 1)[..9].contains(&5));
    }

    #[test]
    fn driver_reselects_before_authorization_on_exit_and_empty_inventory() {
        // Exercise the same framed job queue as a real worker. One channel
        // closes, one holder refuses, and the others approve the final set.
        let mut workers = Workers::new();
        for node in 1..=5 {
            let child = Command::new(std::env::current_exe().unwrap())
                .arg("--list")
                .stdout(Stdio::null())
                .spawn()
                .unwrap();
            let (requests, rx) = mpsc::sync_channel::<Arc<Vec<u8>>>(1);
            let (tx, replies) = mpsc::sync_channel(1);
            if node == 1 {
                drop(rx);
            } else {
                std::thread::spawn(move || {
                    while let Ok(bytes) = rx.recv() {
                        let raw = worker_rpc::read_frame(&mut bytes.as_slice())
                            .unwrap()
                            .unwrap();
                        let Job::ApproveDerivation { call_id, signers } =
                            qtn_zk::threshold::decode(&raw, worker_rpc::MAX_JOB).unwrap()
                        else {
                            panic!("cannot consume a session during selection")
                        };
                        assert_eq!(call_id, 8);
                        let reply = if node == 2 {
                            Reply::Refused {
                                reason: "no available slot".into(),
                            }
                        } else {
                            Reply::Vote {
                                node,
                                digest: Id::new([signers[0] as u8; 32]),
                                signature: vec![signers[0] as u8].into(),
                            }
                        };
                        if tx.send(Ok(reply)).is_err() {
                            break;
                        }
                    }
                });
            }
            workers.insert(
                node,
                DriverWorker {
                    auth: None,
                    child,
                    requests,
                    replies,
                    discard_next_reply: false,
                },
            );
        }
        let Action::AuthorizeVetKdAttempt { signers, votes } =
            approve_derivation(&mut workers, &mut VetKdHealth::default(), 8, 3, 0, |_| true)
                .unwrap()
        else {
            panic!("missing proposal")
        };
        assert_eq!(signers, [3, 4, 5]);
        assert!(votes.values().all(|v| v.as_slice() == [3]));
    }

    #[test]
    fn outbox_replays_exact_bytes_without_new_worker_calls() {
        let dir = std::env::temp_dir().join(format!(
            "qtn-driver-{}-{}",
            std::process::id(),
            qtn_core::clock::unix_now_ms()
        ));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("call-42-a1.cbor");
        let cmd = ThresholdCommand {
            call_id: 42,
            action: Action::AuthorizeVetKdAttempt {
                signers: vec![1, 2, 3],
                votes: BTreeMap::new(),
            },
        };
        let bytes = cbor2::to_canonical_vec(&cmd).unwrap();
        save_driver_command(&path, &bytes).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        let mut workers = Workers::new();
        for _ in 0..2 {
            assert_eq!(
                pending_command(
                    &mut workers,
                    &mut VetKdHealth::default(),
                    &path,
                    42,
                    3,
                    1,
                    None,
                    &json!({}),
                    &RotationTracker::default(),
                )
                .unwrap(),
                bytes
            );
        }
        save_driver_command(&path, &[]).unwrap();
        assert!(pending_command(
            &mut workers,
            &mut VetKdHealth::default(),
            &path,
            42,
            3,
            1,
            Some(Id::new([5; 32])),
            &json!({}),
            &RotationTracker::default(),
        )
        .unwrap_err()
        .contains("close quorum"));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn passphrase_file_enforces_0600_and_trims_trailing_newline() {
        let path = std::env::temp_dir().join(format!(
            "qtn-signer-pwd-test-{}-{}",
            std::process::id(),
            qtn_core::clock::unix_now_ms()
        ));
        std::fs::write(&path, b"battery-staple-secret\r\n").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let err = read_passphrase_from_file(&path).unwrap_err();
        assert!(
            err.contains("SECURITY_BOUNDARY"),
            "world-readable passphrase file must be rejected: {err}"
        );

        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let ok = read_passphrase_from_file(&path).unwrap();
        assert_eq!(ok.as_slice(), b"battery-staple-secret");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn disconnected_worker_preserves_staged_dispute_and_per_master_proposal_tags() {
        let dir = std::env::temp_dir().join(format!(
            "qtn-signer-dispute-gc-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        // `[P2-6]`: Even if worker 2 is temporarily disconnected (`workers` empty), an already-staged
        // `dispute-<anchor>-2.cbor` for an open challenge MUST stay in `active` (not GC'd), whereas
        // already-proven worker 1's file is NOT in `active` and gets cleaned up!
        let anchor_hex = hex::encode([0xAB; 32]);
        let staged_n1 = dir.join(format!("dispute-{anchor_hex}-1.cbor"));
        let staged_n2 = dir.join(format!("dispute-{anchor_hex}-2.cbor"));
        save_driver_command(&staged_n1, b"proven-node-1").unwrap();
        save_driver_command(&staged_n2, b"pending-operator-submit-node-2").unwrap();

        let configured: std::collections::BTreeSet<u32> = [1, 2, 3].into_iter().collect();
        let challenges = vec![json!({
            "delivery_anchor_hex": anchor_hex,
            "response_deadline_height": 500,
            "signers": [1, 2],
            "proven_signers": [1],
        })];
        let mut active = std::collections::BTreeSet::new();
        let work = collect_active_challenge_disputes(&dir, 200, &challenges, &configured, &mut active);
        assert_eq!(work.len(), 1);
        assert_eq!(work[0].2, 2);
        assert!(
            active.contains(&staged_n2),
            "staged dispute file for temporarily disconnected worker 2 must remain protected from GC"
        );
        assert!(
            !active.contains(&staged_n1),
            "already-proven worker 1 dispute file should be eligible for GC"
        );

        // `[P1-5]`: Per-master `pool_capacity` invalidates stale proposals for replenished `K_1`
        // without invalidating `K_2` or legacy `K_0`.
        let k1_hex = hex::encode([0x11; 32]);
        let k2_hex = hex::encode([0x22; 32]);
        let ord_k1_pre = json!({ "key_id": k1_hex, "pool_capacity": 64 });
        let ord_k1_post = json!({ "key_id": k1_hex, "pool_capacity": 96 });
        let ord_k2 = json!({ "key_id": k2_hex, "pool_capacity": 64 });
        let tag_k1_pre = order_proposal_cache_tag(&ord_k1_pre, 0, 2, 64, None);
        let tag_k1_post = order_proposal_cache_tag(&ord_k1_post, 0, 2, 64, None);
        let tag_k2 = order_proposal_cache_tag(&ord_k2, 0, 2, 64, None);
        assert_ne!(tag_k1_pre, tag_k1_post);
        assert_ne!(tag_k1_pre, tag_k2);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(feature = "simulation")]
    #[test]
    fn mpc_self_test_profile_p2_3_of_5_passes() {
        let report = run_mpc_self_test().expect("Profile P2 3-of-5 self-test must pass");
        assert_eq!(report["status"], "ok");
        assert_eq!(report["protocol_version"], 21);
        assert_eq!(report["committee"], "3-of-5");
        assert_eq!(report["opened_z_slots"], 1);
        assert_eq!(report["fips204_release_gate_verified"], true);
    }
}

#[cfg(feature = "simulation")]
fn run_mpc_self_test() -> Result<serde_json::Value, String> {
    use qtn_node::mpc_offline::ProfileP2CommitteeRuntime;
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;
    let mut rng = ChaCha20Rng::seed_from_u64(0x5174_6E50);
    let mut keys = BTreeMap::new();
    for id in 1..=5u32 {
        let mut seed = [0u8; 32];
        seed[0..4].copy_from_slice(&id.to_be_bytes());
        seed[4] = 0xA4;
        keys.insert(id, MlDsa65PrivateKey::from_seed_bytes(seed));
    }
    let mut rt = ProfileP2CommitteeRuntime::bootstrap_dealerless(
        "qtn-mpc-selftest",
        "selftest-ica",
        2,
        3,
        5,
        keys,
        &mut rng,
    )
    .map_err(|e| format!("Profile P2 dealerless DKG failed: {e}"))?;
    let (bundle, _) = rt
        .preprocess_offline_bundle(16, &mut rng)
        .map_err(|e| format!("Profile P2 offline Nonce MPC failed: {e}"))?;
    let tbs = b"qtn-signer Profile P2 self-test TBS";
    let (sig, report, _) = rt
        .sign_private(&bundle, &[1, 3, 5], tbs, b"", &mut rng)
        .map_err(|e| format!("Profile P2 private rejection signing failed: {e:?}"))?;
    Ok(json!({
        "status": "ok",
        "protocol_version": 21,
        "signing_ready": false,
        "mpc_profile": "profile-p2-in-process-simulation",
        "committee": "3-of-5",
        "simulation": true,
        "in_process_self_test": true,
        "private_rejection_mpc": true,
        "winning_slot": sig.winning_slot,
        "rejected_slots_zeroized": report.rejected_slots_zeroized,
        "opened_z_slots": report.opened_z_slots,
        "fips204_release_gate_verified": true,
    }))
}
