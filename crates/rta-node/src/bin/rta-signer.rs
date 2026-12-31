//! `rta-signer` — Isolated L2 Threshold CA & `PQ-TKD` Signer Binary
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
use rta_core::{
    chain_kernel::{derive_account_id, AccountId, CosePasskeyAlg},
    committee::ThresholdKeySlot,
    wire_codec::{ValidatorStatusResponse, WireFormat},
};
use rta_node::{
    gateway_edge::forward_http_once,
    mldsa_scheme::MlDsa65PrivateKey,
    signer_vault::{IsolatedSignerVault, SignerVaultData, SIGNER_PARTITION_PREFIX},
};

use serde_json::json;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io::Write;
use std::net::{SocketAddr, TcpListener};
use std::path::PathBuf;
use std::time::Duration;
use zeroize::Zeroizing;

const USAGE: &str = "\
rta-signer — Rootance Isolated L2 Threshold & PQ-TKD Signer

USAGE:
  rta-signer --init-vault --vault-dir <DIR> --node-id <U32> [--slot root|ica|tkd] [--epoch <U64>]
  rta-signer --inspect-vault --vault-dir <DIR>
  rta-signer --fence-high-water [--bundle-floor <U64>] [--tkd-floor <U64>] --vault-dir <DIR>
  rta-signer --register-l2 <ACCOUNT_ID> --endpoint <HOST:PORT> --chain-id <ID> --validator-rpc <HOST:PORT> --vault-dir <DIR>
  rta-signer --mpc-self-test
  rta-signer --ceremony <PLAN.cbor> --vault-dir <DIR>
  rta-signer --endorse-genesis <FILE> --expect-digest <HEX> --vault-dir <DIR>
  rta-signer --worker --genesis <FILE> --chain-id <ID> --validators <PK@IP:PORT,...> --vault-dir <DIR> [--dev]
  rta-signer --driver --validator-rpc <HOST:PORT> --worker-specs <JSON> [--gateway <HOST:PORT>] [--poll-ms <U64>]
  rta-signer --vault-dir <DIR> --validator-rpc <HOST:PORT> [--bind <IP:PORT>]

OPTIONS:
  --vault-dir <DIR>            Directory holding Commonware Metadata vault & fixed::Journal Nonce WAL (default: ./rta-signer-vault)
  --passphrase-file <PATH>     Read vault passphrase from a 0600/0400 file, FIFO, or systemd credential path (recommended)
  --passphrase-stdin           Read single-line vault passphrase from stdin (not compatible with --worker)
  --passphrase-env <ENV>       [Deprecated] Environment variable containing vault passphrase (default fallback: RTA_SIGNER_PASSPHRASE)
  --init-vault                 Generate fresh isolated ML-DSA-65 + ML-KEM-768 keys in encrypted Commonware Metadata vault
  --inspect-vault              Decrypt vault and print public identity metadata (zero secrets), then exit
  --fence-high-water           Durably advance monotonic VM-snapshot rollback fences (--bundle-floor / --tkd-floor) and exit
  --bundle-floor <U64>         Inclusive ML-DSA-65 pre-signature bundle_id floor for --fence-high-water
  --tkd-floor <U64>            Inclusive PQ-TKD session_id floor for --fence-high-water
  --register-l2 <ACCOUNT_ID>   Sign this seat's RegisterL2Signer payload for its operator account and output it as CBOR.
                               Restores reward counting after missed duties. Stop the worker on this vault first, then
                               submit within a minute using `rta-cli tx register-l2-signer --file <payload.cbor>`
  --endpoint <HOST:PORT>       Endpoint hint to publish with --register-l2
  --mpc-self-test              Run the 3-of-5 dealerless AEAD + hardware CT/SPDZ self-test
  --node-id <U32>              1-based replica NodeId for --init-vault (default: 1)
  --slot <root|ica|tkd>      Threshold key slot for --init-vault (default: ica)
  --epoch <U64>                Initial committee epoch for --init-vault (default: 1)
  --endorse-genesis <FILE>     Verify this holder's DKG and output its GenesisMember vote
  --expect-digest <HEX>        Independently pinned 32-byte PublicGenesis digest
  --ceremony <PLAN.cbor>       Run one locally pinned DKG or nonce ceremony, output public CBOR
  --successor-peers <FILE>     Locally pinned candidate peer roster for the worker
  --worker                     Serve bounded CBOR jobs on a private stdin/stdout pipe
  --driver                     Drive TKD and StrongBeacon orders by default
  --issuer-jobs <DIR>          Drive leaf and CRL orders for --slot ica|root using local IssuerJob inputs
  --replenish-tkd <CAPACITY> Run with --worker and --mpc-peers on every holder, output CBOR tx payload
  --worker-specs <JSON>        JSON array of {node_id, vault_dir, passphrase_file, genesis, chain_id, validators, dev?} for --driver
  --gateway <HOST:PORT>        Target gateway/validator RPC for submitting /chain/threshold commands (default: --validator-rpc)
  --poll-ms <U64>              Polling interval in ms for --driver (default: 1000)
  --genesis <FILE>             Signed public genesis for the worker
  --chain-id <ID>              Independently pinned chain ID
  --validators <LIST>          Pinned validator public keys and RPC addresses
  --mpc-peers <FILE>           Local canonical CBOR NodeId -> Peer map for signing MPC
  --dev                        Worker only, allow 4..63 pinned loopback test validators
  --validator-rpc <HOST:PORT>  Upstream rta-validator RPC endpoint to follow finalized L1 blocks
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

const VAULT_LOCK: &str = ".rta-signer.lock";

fn check_new_vault_dir(dir: &std::path::Path) -> Result<(), String> {
    for entry in std::fs::read_dir(dir).map_err(|e| e.to_string())? {
        if entry.map_err(|e| e.to_string())?.file_name() != VAULT_LOCK {
            return Err("new signer vault requires an empty directory".into());
        }
    }
    Ok(())
}

fn ensure_secure_vault_dir(dir: &std::path::Path, create_if_missing: bool) -> Result<(), String> {
    if create_if_missing {
        // Reject unrelated directories before changing their permissions.
        if dir.exists() {
            check_new_vault_dir(dir)?;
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

// The OS releases the advisory lock even when the signer is killed. Keep the
// same lock file between runs so contenders always lock the same inode.
fn lock_vault(dir: &std::path::Path, initializing: bool) -> Result<std::fs::File, String> {
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(dir.join(VAULT_LOCK))
        .map_err(|e| format!("open signer vault lock: {e}"))?;
    file.try_lock().map_err(|e| match e {
        std::fs::TryLockError::WouldBlock => format!("SIGNER_VAULT_BUSY: {} is in use", dir.display()),
        std::fs::TryLockError::Error(e) => format!("lock signer vault: {e}"),
    })?;
    if initializing {
        check_new_vault_dir(dir)?;
    }
    Ok(file)
}

fn parse_slot(raw: &str) -> Result<ThresholdKeySlot, String> {
    match raw.to_ascii_lowercase().as_str() {
        "root" => Ok(ThresholdKeySlot::Root),
        "ica" => Ok(ThresholdKeySlot::Ica),
        "tkd" => Ok(ThresholdKeySlot::Tkd),
        other => Err(format!(
            "invalid --slot '{other}'; expected one of: root, ica, tkd"
        )),
    }
}

/// Latest `StrongBeacon` `(round, output)` from a validator on the locally pinned chain.
fn latest_strong_beacon(rpc: &str, chain: &str) -> Result<(u64, [u8; 32]), String> {
    let host = rpc.trim().trim_start_matches("http://").trim_end_matches('/');
    let (code, _, _, body) =
        forward_http_once(host, "GET", "/rpc/status", "", &[], Duration::from_secs(5))?;
    if code != 200 {
        return Err(format!("validator status returned HTTP {code}"));
    }
    let st: ValidatorStatusResponse = WireFormat::Json.decode(&body)?;
    if st.chain_id != chain {
        return Err(format!("validator serves chain {}, expected {chain}", st.chain_id));
    }
    Ok((st.latest_strong_beacon_round, *st.latest_strong_beacon))
}

fn main() {
    let hardening = rta_ct::hw::init_process_security_modes(true);
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut vault_dir = PathBuf::from("./rta-signer-vault");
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
    let mut fence_high_water = false;
    let mut fence_bundle_floor: Option<u64> = None;
    let mut fence_tkd_floor: Option<u64> = None;
    let mut register_l2: Option<AccountId> = None;
    let mut endpoint: Option<String> = None;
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
                println!("rta-signer {}", env!("CARGO_PKG_VERSION"));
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
            "--replenish-tkd" => {
                replenish = Some(
                    args.get(idx + 1)
                        .and_then(|s| s.parse::<u64>().ok())
                        .unwrap_or_else(|| {
                            eprintln!("--replenish-tkd requires a new total capacity");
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
            "--fence-high-water" => {
                fence_high_water = true;
                idx += 1;
            }
            "--bundle-floor" => {
                idx += 1;
                let v = args.get(idx).unwrap_or_else(|| {
                    eprintln!("error: --bundle-floor requires a u64");
                    std::process::exit(2);
                });
                fence_bundle_floor = Some(v.parse().unwrap_or_else(|e| {
                    eprintln!("error: invalid --bundle-floor '{v}': {e}");
                    std::process::exit(2);
                }));
                idx += 1;
            }
            "--tkd-floor" => {
                idx += 1;
                let v = args.get(idx).unwrap_or_else(|| {
                    eprintln!("error: --tkd-floor requires a u64");
                    std::process::exit(2);
                });
                fence_tkd_floor = Some(v.parse().unwrap_or_else(|e| {
                    eprintln!("error: invalid --tkd-floor '{v}': {e}");
                    std::process::exit(2);
                }));
                idx += 1;
            }
            "--register-l2" => {
                let id = args.get(idx + 1).map(|s| AccountId::from_base64url(s));
                register_l2 = Some(id.and_then(Result::ok).unwrap_or_else(|| {
                    eprintln!("error: --register-l2 requires the operator's 22-character AccountId");
                    std::process::exit(2);
                }));
                idx += 2;
            }
            "--endpoint" => {
                endpoint = Some(args.get(idx + 1).cloned().unwrap_or_else(|| {
                    eprintln!("error: --endpoint requires <HOST:PORT>");
                    std::process::exit(2);
                }));
                idx += 2;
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
                    eprintln!("error: --slot requires root|ica|tkd");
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

    let _ = ::rayon::ThreadPoolBuilder::new()
        .start_handler(|_| {
            rta_ct::hw::enter_permanent_thread_ct_mode();
        })
        .build_global();
    hardening.emit_stderr_warnings("rta-signer", true, true);

    if issuer_jobs.is_some() && (!driver || key_slot == ThresholdKeySlot::Tkd)
        || (replenish.is_some() && !worker)
        || endorse.is_some() != expected.is_some()
        || [
            endorse.is_some(),
            ceremony.is_some(),
            worker,
            driver,
            init_vault,
            inspect_vault,
            fence_high_water,
            register_l2.is_some(),
            mpc_self_test,
        ]
        .iter()
        .filter(|&&x| x)
        .count()
            > 1
        || (!fence_high_water && (fence_bundle_floor.is_some() || fence_tkd_floor.is_some()))
        || (fence_high_water && fence_bundle_floor.is_none() && fence_tkd_floor.is_none())
        || (endorse.is_some() || worker || ceremony.is_some()) && validator_rpc.is_some()
        || register_l2.is_some() != endpoint.is_some()
        || (!worker && register_l2.is_none() && chain_id.is_some())
        || !worker
            && (dev
                || mpc_peers.is_some()
                || successor_peers.is_some()
                || genesis.is_some()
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
            eprintln!("rta-signer --driver stopped: {e}");
            std::process::exit(1);
        }
        return;
    }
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
            "error: SECURITY_BOUNDARY: rta-signer refuses legacy devnet_keys.cbor; use an isolated --vault-dir"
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
    // Hold the guard for the entire runtime, including worker and registration modes.
    let _vault_lock = lock_vault(&vault_dir, init_vault).unwrap_or_else(|e| {
        eprintln!("error: {e}");
        std::process::exit(1);
    });
    let resolved_passphrase_src =
        passphrase_src.unwrap_or_else(|| PassphraseSource::Env("RTA_SIGNER_PASSPHRASE".to_string()));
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
                    "role": "rta-signer",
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
                    "wal_consumed_tkd_sessions": vault.consumed_tkd_count(),
                    "fenced_bundle_floor": vault.fenced_high_water_bounds().0,
                    "fenced_tkd_floor": vault.fenced_high_water_bounds().1,
                    "blind_signing_allowed": false,
                    "protocol_version": 21, "signing_ready": vault.data.has_active_share(), "mpc_profile": "profile-p2-v3",
                    "dealerless_nonce_mpc": true,
                    "private_rejection_mpc": true,
                    "tkd_extract_share_air": "plonky3-koalabear-mp12-112x4096",
                }))
                .unwrap()
            );
        });
        return;
    }

    if fence_high_water {
        runner.start(|context| async move {
            let mut vault = IsolatedSignerVault::open(
                context.child("vault"),
                SIGNER_PARTITION_PREFIX,
                &passphrase,
            )
            .await
            .unwrap_or_else(|e| {
                eprintln!("error: failed to open signer vault in {vault_dir_display}: {e}");
                std::process::exit(1);
            });
            let (bf, tf) = vault
                .fence_attested_high_water_exact(fence_bundle_floor, fence_tkd_floor)
                .await
                .unwrap_or_else(|e| {
                    eprintln!("error: failed to persist high-water rollback fence: {e}");
                    std::process::exit(1);
                });
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "status": "ok",
                    "vault_dir": vault_dir_display,
                    "node_id": vault.data.node_id,
                    "key_slot": format!("{:?}", vault.data.key_slot),
                    "epoch": vault.data.epoch,
                    "fenced_bundle_floor": bf,
                    "fenced_tkd_floor": tf,
                }))
                .unwrap()
            );
        });
        return;
    }

    if let Some(account) = register_l2 {
        let (Some(chain), Some(rpc), Some(endpoint)) = (chain_id, validator_rpc, endpoint) else {
            eprintln!("--register-l2 requires --chain-id, --validator-rpc and --endpoint");
            std::process::exit(2)
        };
        let result: Result<(), String> = runner.start(|context| async move {
            let vault = IsolatedSignerVault::open(
                context.child("vault"),
                SIGNER_PARTITION_PREFIX,
                &passphrase,
            )
            .await?;
            // Read the beacon last: the heartbeat expires with its round.
            let (round, output) = latest_strong_beacon(&rpc, &chain)?;
            let payload = vault
                .data
                .l2_registration(&chain, account, (round, &output), &endpoint)?;
            let raw = cbor2::to_canonical_vec(&payload).map_err(|e| e.to_string())?;
            std::io::stdout().write_all(&raw).map_err(|e| e.to_string())
        });
        if let Err(e) = result {
            eprintln!("signer registration not produced: {e}");
            std::process::exit(1);
        }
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
            let plan: rta_node::ceremony_net::Network =
                rta_zk::threshold::decode(&bytes, 256 * 1024)?;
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
                rta_node::worker_rpc::WorkerNetwork::load(&chain, &raw, &pins, dev).and_then(|w| {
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
                if vault.is_poisoned() || replenish.is_some() || vault.data.key_slot != ThresholdKeySlot::Tkd
                    || vault.data.offline.is_some() || vault.data.tkd_mp12_payload.is_some() {
                    return Err(e);
                }
                // A scoped worker can still serve installed keys and respond to
                // Sweep. Every private operation checks its own fresh L1 proof.
                eprintln!("[worker] startup reconciliation deferred: {e}");
            }
            if let Err(e) = config.reconcile_pool(&mut vault, &passphrase).await {
                if vault.is_poisoned()
                    || replenish.is_some()
                    || vault.data.key_slot != ThresholdKeySlot::Tkd
                    || vault.data.offline.is_some()
                    || vault.data.tkd_mp12_payload.is_some()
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
        let consumed_tkd = vault.consumed_tkd_count();
        let wal_frames = vault.wal_frame_count();
        let has_active_share = vault.data.has_active_share();

        let listener = TcpListener::bind(bind_addr).unwrap_or_else(|e| {
            eprintln!("error: bind rta-signer status listener {bind_addr}: {e}");
            std::process::exit(1);
        });
        println!(
            "rta-signer {} running | node_id={} | epoch={} | account={} | bind={} | validator_rpc={} | wal_frames={} | no_blind_signing=true",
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
            rta_node::validator_rpc::serve_http(listener,&std::sync::atomic::AtomicBool::new(false),0,|stream,req|{
                if !rta_node::validator_rpc::read_signer_status_request(stream,&req){return;}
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
                    "role": "rta-signer",
                    "version": env!("CARGO_PKG_VERSION"),
                    "node_id": node_id,
                    "epoch": epoch,
                    "signer_account_id": acct.to_string(),
                    "blind_signing_allowed": false,
                    "has_active_share": has_active_share,
                    "protocol_version": 21, "signing_ready": has_active_share, "mpc_profile": "profile-p2-v3",
                    "dealerless_nonce_mpc": true,
                    "private_rejection_mpc": true,
                    "tkd_extract_share_air": "plonky3-koalabear-mp12-112x4096",
                    "wal_backend": "commonware::journal::contiguous::fixed::Journal<ConsumedNonceFrame>",
                    "wal_frame_bytes": 128,
                    "wal_frames_total": wal_frames,
                    "wal_consumed_bundles": consumed_bundles,
                    "wal_consumed_tkd_sessions": consumed_tkd,
                    "validator_height": validator_height,
                }))
                .unwrap_or_else(|_| b"{}".to_vec());
                rta_node::validator_rpc::write_http_response(stream,200,"OK","application/json",&payload);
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

use rta_core::threshold::{Action, Command as ThresholdCommand, Id, TkdAggregatedReceipt};
use rta_node::worker_rpc::{self, Job, Reply};
use std::{
    process::{Child, Command, Stdio},
    sync::{mpsc, Arc},
    time::Instant,
};

// One bounded mailbox per worker. The supervisor can kill a wedged child
// even while the pipe thread is blocked in read_exact or write_all.
struct DriverWorker {
    child: Child,
    auth: Option<serde_bytes::ByteArray<{ rta_core::ring::PK_BYTES }>>,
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
                    let job: Job = rta_zk::threshold::decode(&bytes, worker_rpc::MAX_JOB)?;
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
            let peers: BTreeMap<u32, rta_node::ceremony_net::Peer> = rta_zk::threshold::decode(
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
                    rta_zk::threshold::decode(&bytes, worker_rpc::MAX_JOB)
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
    exchange_with_bundle(workers, ids, job, None)
}

fn exchange_with_bundle(
    workers: &mut Workers,
    ids: &[u32],
    job: &Job,
    proof_bundle: Option<&[u8]>,
) -> Result<Vec<(u32, Reply)>, String> {
    let frame = match proof_bundle {
        Some(raw) if !raw.is_empty() && raw.len() <= worker_rpc::MAX_BUNDLE => {
            let inner = cbor2::to_canonical_vec(job).map_err(|e| e.to_string())?;
            job_frame(&Job::WithProofBundle {
                proof_bundle: serde_bytes::ByteBuf::from(raw.to_vec()),
                request: serde_bytes::ByteBuf::from(inner),
            })?
        }
        _ => job_frame(job)?,
    };
    let mut replies = Vec::with_capacity(ids.len());
    let mut failure = None;
    // Mesh phases require every participant to connect before any peer can finish.
    let mesh = matches!(
        job,
        Job::Prepare { .. }
            | Job::CloseTkd { .. }
            | Job::PrepareSampleG { .. }
            | Job::Refill { .. }
            | Job::RunTkdSampleG { .. }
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
                Job::RunTkdSampleG { .. } => 75,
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
                    | Job::RunTkdSampleG { .. }
                    | Job::CloseTkd { .. }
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

const MAX_WARM_SAMPLE_G_SLOTS: usize = 32;

#[derive(Clone, Debug, PartialEq, Eq)]
struct WarmSampleGSlot {
    group: Vec<(u32, u32)>,
    seq: u64,
    batch: u32,
    digest: Option<Id>,
}

#[derive(Default)]
struct TkdHealth {
    upstream: Option<String>,
    excluded: BTreeMap<u32, Instant>,
    /// Per-master `(master_key_id, node_id) -> slot_id` record for holders that missed an
    /// `m-of-n` background pool refill. Later slots and other masters remain eligible.
    missing_pool_slots: BTreeMap<(Option<Id>, u32), u64>,
    /// Live child PIDs temporarily checked out of `workers` into `RotationTracker::pending`
    /// while running `Job::ReconcileRotation`.
    checked_out_pids: BTreeMap<u32, u32>,
    warm: VecDeque<WarmSampleGSlot>,
    /// Dropped slots that the surviving members still hold until they are cancelled.
    orphaned: Vec<WarmSampleGSlot>,
    next_seq: u64,
    subset_cursor: usize,
    next_prepare: Option<Instant>,
}

impl TkdHealth {
    fn fetch_proof_bundle(&self, call_id: u64) -> Option<Vec<u8>> {
        let upstream = self.upstream.as_deref()?;
        let path = format!("/rpc/threshold/proofs/{}/{call_id}", ThresholdKeySlot::Tkd.tag_byte());
        let (code, ty, _, body) = forward_http_once(
            upstream,
            "GET",
            &path,
            "application/cbor",
            &[],
            Duration::from_millis(1500),
        )
        .ok()?;
        (code == 200
            && ty.eq_ignore_ascii_case("application/cbor")
            && !body.is_empty()
            && body.len() <= worker_rpc::MAX_BUNDLE)
            .then_some(body)
    }
    fn set_checked_out_pids(&mut self, pids: BTreeMap<u32, u32>) {
        self.checked_out_pids = pids;
    }

    fn is_process_alive(&self, workers: &Workers, id: u32, pid: u32) -> bool {
        if let Some(w) = workers.get(&id) {
            w.child.id() == pid
        } else {
            self.checked_out_pids.get(&id) == Some(&pid)
        }
    }

    fn push_orphan_unique(orphaned: &mut Vec<WarmSampleGSlot>, slot: &WarmSampleGSlot) {
        if let Some(existing) = orphaned.iter_mut().find(|o| o.seq == slot.seq) {
            for &member in &slot.group {
                if !existing.group.contains(&member) {
                    existing.group.push(member);
                }
            }
            existing.batch = existing.batch.max(slot.batch);
        } else {
            orphaned.push(slot.clone());
        }
    }

    fn prune_stale_workers(&mut self, workers: &Workers, min_alive: usize) {
        let min_alive = min_alive.max(3);
        let mut newly_orphaned = Vec::new();
        for slot in &self.warm {
            let alive = slot
                .group
                .iter()
                .filter(|&&(id, pid)| self.is_process_alive(workers, id, pid))
                .count();
            // An in-flight ceremony requires all its participants; an already-finished
            // `(m, f)` slot remains usable by any surviving `t`-subset (`alive >= min_alive`).
            let keep = if slot.digest.is_none() {
                alive == slot.group.len()
            } else {
                alive >= min_alive
            };
            if !keep {
                Self::push_orphan_unique(&mut newly_orphaned, slot);
            }
        }
        if !newly_orphaned.is_empty() {
            let drop_seqs: BTreeSet<u64> = newly_orphaned.iter().map(|s| s.seq).collect();
            self.warm.retain(|s| !drop_seqs.contains(&s.seq));
            for slot in newly_orphaned {
                Self::push_orphan_unique(&mut self.orphaned, &slot);
            }
        }
    }

    /// Conservative upper bound on warm `SampleG` slots currently held on worker `id`.
    /// Workers can retain an unconsumed slot after a subset extraction or a failed order,
    /// and a worker checked out in `RotationTracker::pending` holds orphaned slots until
    /// `flush_orphaned` delivers the cancellation upon its return to `workers`.
    fn worker_held_warm_slots(&self, id: u32) -> usize {
        let mut by_seq = BTreeMap::new();
        for slot in self.warm.iter().chain(self.orphaned.iter()) {
            if !slot.group.iter().any(|&(gid, _)| gid == id) {
                continue;
            }
            by_seq.entry(slot.seq).or_insert_with(|| {
                (slot.batch.max(1) as usize).min(rta_core::mp12_mpc::DEFAULT_SAMPLE_G_BATCH_SIZE)
            });
        }
        by_seq.values().sum()
    }

    /// Deliver `PrepareSampleG { signers: [], seq }` to every member of each orphaned batch
    /// currently present in `workers`, retaining members temporarily checked out in
    /// `RotationTracker::pending` until their pipes return to `workers`.
    fn flush_orphaned(&mut self, workers: &mut Workers) {
        let checked_out = &self.checked_out_pids;
        self.orphaned.retain_mut(|slot| {
            let mut ready_now = Vec::new();
            let mut still_checked_out = Vec::new();
            for &(id, pid) in &slot.group {
                if let Some(w) = workers.get(&id) {
                    if w.child.id() == pid {
                        ready_now.push(id);
                    }
                } else if checked_out.get(&id) == Some(&pid) {
                    still_checked_out.push((id, pid));
                }
            }
            if !ready_now.is_empty() {
                let _ = exchange(
                    workers,
                    &ready_now,
                    &Job::PrepareSampleG {
                        signers: vec![],
                        seq: slot.seq,
                        batch: 0,
                    },
                );
            }
            slot.group = still_checked_out;
            !slot.group.is_empty()
        });
    }

    fn cancel_preparation(&mut self, workers: &mut Workers) {
        for slot in self.warm.drain(..) {
            Self::push_orphan_unique(&mut self.orphaned, &slot);
        }
        self.flush_orphaned(workers);
    }

    fn cancel_unfinished(&mut self, workers: &mut Workers) {
        let mut retained = VecDeque::with_capacity(self.warm.len());
        for slot in self.warm.drain(..) {
            if slot.digest.is_some() {
                retained.push_back(slot);
            } else {
                Self::push_orphan_unique(&mut self.orphaned, &slot);
            }
        }
        self.warm = retained;
        self.flush_orphaned(workers);
    }

    #[cfg(all(test, unix))]
    fn latest_prepared(&self) -> Option<Id> {
        self.warm.iter().rev().find_map(|s| s.digest)
    }

    #[cfg(all(test, unix))]
    fn has_inflight_preparation(&self) -> bool {
        self.warm.iter().any(|s| s.digest.is_none())
    }

    fn preferred_warm_signers(
        &mut self,
        workers: &Workers,
        threshold: usize,
        eligible: &impl Fn(u32) -> bool,
    ) -> Option<Vec<u32>> {
        self.excluded.retain(|_, until| *until > Instant::now());
        self.prune_stale_workers(workers, threshold);
        self.warm.iter().find_map(|slot| {
            if slot.digest.is_none() || slot.group.len() < threshold {
                return None;
            }
            let mut usable: Vec<u32> = slot
                .group
                .iter()
                .filter_map(|&(id, pid)| {
                    (workers.get(&id).is_some_and(|w| w.child.id() == pid)
                        && !self.excluded.contains_key(&id)
                        && eligible(id))
                    .then_some(id)
                })
                .collect();
            if usable.len() < threshold {
                return None;
            }
            let start = self.subset_cursor % usable.len();
            usable.rotate_left(start);
            usable.truncate(threshold);
            usable.sort_unstable();
            Some(usable)
        })
    }

    fn expand_completed_batch(
        &mut self,
        group: Vec<(u32, u32)>,
        seq: u64,
        batch: u32,
        batch_digest: Id,
    ) {
        let count = (batch.max(1) as usize).min(rta_core::mp12_mpc::DEFAULT_SAMPLE_G_BATCH_SIZE);
        self.warm.retain(|s| s.seq != seq || s.digest.is_some());
        for k in 0..count {
            if self.warm.len() >= MAX_WARM_SAMPLE_G_SLOTS {
                break;
            }
            let slot_d = Id::new(rta_core::mp12_mpc::sample_g_batch_slot_digest(*batch_digest, k));
            self.warm.push_back(WarmSampleGSlot {
                group: group.clone(),
                seq,
                batch,
                digest: Some(slot_d),
            });
        }
        self.subset_cursor = self.subset_cursor.wrapping_add(1);
    }

    fn poll_preparation(
        &mut self,
        workers: &mut Workers,
        ids: &[u32],
        seq: u64,
        batch: u32,
        fetch_hint: bool,
    ) -> Result<Option<Id>, String> {
        let hint = fetch_hint.then(|| self.fetch_proof_bundle(0)).flatten();
        let replies = exchange_with_bundle(
            workers,
            ids,
            &Job::PrepareSampleG {
                signers: ids.to_vec(),
                seq,
                batch,
            },
            hint.as_deref(),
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
                    self.cancel_unfinished(workers);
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
        self.cancel_unfinished(workers);
        let now = Instant::now();
        self.prune_stale_workers(workers, threshold);
        self.warm.retain(|slot| {
            let usable = if slot.digest.is_none() {
                slot.group
                    .iter()
                    .all(|&(id, _)| self.excluded.get(&id).is_none_or(|until| *until <= now))
            } else {
                slot.group
                    .iter()
                    .filter(|&&(id, _)| self.excluded.get(&id).is_none_or(|until| *until <= now))
                    .count()
                    >= threshold
            };
            if !usable {
                Self::push_orphan_unique(&mut self.orphaned, slot);
            }
            usable
        });
        let healthy = workers
            .keys()
            .filter(|id| self.excluded.get(*id).is_none_or(|until| *until <= now))
            .count();
        let delay = if healthy >= threshold { 2 } else { 30 };
        self.next_prepare = Some(now + Duration::from_secs(delay));
        eprintln!("[driver] SampleG preparation failed, retry in {delay}s: {error}");
    }

    fn precompute(
        &mut self,
        workers: &mut Workers,
        threshold: usize,
        roster: Option<&BTreeSet<u32>>,
    ) {
        self.prune_stale_workers(workers, threshold);
        // Free the workers' bounded queue before preparing anything new.
        self.flush_orphaned(workers);
        let eligible: Vec<u32> = workers
            .keys()
            .copied()
            .filter(|id| roster.is_none_or(|r| r.contains(id)))
            .collect();
        if threshold < 3
            || eligible.len() < threshold
            || self.next_prepare.is_some_and(|t| Instant::now() < t)
        {
            return;
        }
        if let Some(idx) = self.warm.iter().position(|s| s.digest.is_none()) {
            let all_pipes_present = self.warm[idx]
                .group
                .iter()
                .all(|&(id, pid)| workers.get(&id).is_some_and(|w| w.child.id() == pid));
            if !all_pipes_present {
                // One participant is temporarily checked out in `RotationTracker::pending`;
                // wait for its pipe to return before polling the whole group.
                return;
            }
            let group = self.warm[idx].group.clone();
            let ids: Vec<u32> = group.iter().map(|&(id, _)| id).collect();
            let seq = self.warm[idx].seq;
            let batch = self.warm[idx].batch;
            self.next_prepare = Some(Instant::now() + Duration::from_millis(150));
            match self.poll_preparation(workers, &ids, seq, batch, false) {
                Ok(Some(d)) => self.expand_completed_batch(group, seq, batch, d),
                Ok(None) => {}
                Err(e) => self.preparation_failed(workers, threshold, e),
            }
            return;
        }
        let batch: u32 = if self.upstream.is_some() {
            rta_core::mp12_mpc::DEFAULT_SAMPLE_G_BATCH_SIZE as u32
        } else {
            0
        };
        let effective_width = batch.max(1) as usize;
        if self.warm.len() + effective_width > MAX_WARM_SAMPLE_G_SLOTS {
            return;
        }
        let ids = if self.upstream.is_some() {
            // Committee-wide `(m, f)` subset-independent batch preparation across ALL healthy live
            // roster workers (`threshold <= m <= n`), serving all `C(m, threshold)` online subsets.
            self.excluded.retain(|_, until| *until > Instant::now());
            let mut healthy: Vec<u32> = eligible
                .iter()
                .copied()
                .filter(|id| !self.excluded.contains_key(id))
                .collect();
            if healthy.len() < threshold {
                let mut all = self.candidates(eligible.iter().copied(), threshold, self.subset_cursor);
                all.truncate(threshold);
                all.sort_unstable();
                healthy = all;
            } else {
                healthy.sort_unstable();
            }
            healthy
        } else {
            let span = eligible.len().max(1);
            let mut chosen_ids = None;
            for step in 0..span {
                let attempt = self.subset_cursor.wrapping_add(step);
                let mut ids = self.candidates(eligible.iter().copied(), threshold, attempt);
                ids.truncate(threshold);
                ids.sort_unstable();
                let already_warm = self.warm.iter().any(|s| {
                    s.group.len() == ids.len()
                        && s.group.iter().map(|&(id, _)| id).eq(ids.iter().copied())
                });
                if !already_warm {
                    self.subset_cursor = attempt;
                    chosen_ids = Some(ids);
                    break;
                }
                if step + 1 == span {
                    chosen_ids = Some(ids);
                }
            }
            let Some(ids) = chosen_ids else {
                return;
            };
            ids
        };
        if ids.iter().any(|&id| {
            self.worker_held_warm_slots(id) + effective_width > MAX_WARM_SAMPLE_G_SLOTS
        }) {
            return;
        }
        let group: Vec<_> = ids
            .iter()
            .map(|&id| (id, workers[&id].child.id()))
            .collect();
        self.next_seq = self.next_seq.saturating_add(1);
        let seq = self.next_seq;
        self.warm.push_back(WarmSampleGSlot {
            group: group.clone(),
            seq,
            batch,
            digest: None,
        });
        self.next_prepare = Some(Instant::now() + Duration::from_millis(150));
        match self.poll_preparation(workers, &ids, seq, batch, true) {
            Ok(Some(d)) => self.expand_completed_batch(group, seq, batch, d),
            Ok(None) => {}
            Err(e) => self.preparation_failed(workers, threshold, e),
        }
    }

    fn take_warm_slot_at(&mut self, idx: usize) -> Option<Id> {
        let slot = self.warm.remove(idx)?;
        if !self.warm.iter().any(|s| s.seq == slot.seq) {
            Self::push_orphan_unique(&mut self.orphaned, &slot);
        }
        slot.digest
    }

    /// Consume an already-ready warm slot whose `group` is a superset of `signers` (`S ⊆ group`),
    /// or query a matching in-flight slot once without waiting for unfinished sampling.
    fn take_preparation(&mut self, workers: &mut Workers, signers: &[u32]) -> Option<Id> {
        self.prune_stale_workers(workers, signers.len());
        let covers = |group: &[(u32, u32)]| {
            group.len() >= signers.len()
                && signers.iter().all(|&id| {
                    group.iter().any(|&(gid, pid)| {
                        gid == id && workers.get(&id).is_some_and(|w| w.child.id() == pid)
                    })
                })
        };
        if let Some(idx) = self
            .warm
            .iter()
            .position(|s| s.digest.is_some() && covers(&s.group))
        {
            return self.take_warm_slot_at(idx);
        }
        if let Some(idx) = self.warm.iter().position(|s| s.digest.is_none()) {
            let matches_signers = covers(&self.warm[idx].group);
            if !matches_signers {
                let slot = self.warm.remove(idx).unwrap();
                Self::push_orphan_unique(&mut self.orphaned, &slot);
                self.flush_orphaned(workers);
                return None;
            }
            let all_pipes_present = self.warm[idx]
                .group
                .iter()
                .all(|&(id, pid)| workers.get(&id).is_some_and(|w| w.child.id() == pid));
            if !all_pipes_present {
                // A non-participating member of the committee-wide batch is checked out in
                // `RotationTracker::pending`; let the background batch finish undisturbed.
                return None;
            }
            let slot = self.warm.remove(idx).unwrap();
            let poll_ids: Vec<u32> = slot.group.iter().map(|&(id, _)| id).collect();
            match self.poll_preparation(workers, &poll_ids, slot.seq, slot.batch, false) {
                Ok(Some(d)) => {
                    let completed_seq = slot.seq;
                    self.expand_completed_batch(slot.group, completed_seq, slot.batch, d);
                    if let Some(pos) = self
                        .warm
                        .iter()
                        .position(|s| s.seq == completed_seq && s.digest.is_some())
                    {
                        return self.take_warm_slot_at(pos);
                    }
                    return None;
                }
                Ok(None) => {
                    Self::push_orphan_unique(&mut self.orphaned, &slot);
                    self.flush_orphaned(workers);
                    return None;
                }
                Err(e) => {
                    Self::push_orphan_unique(&mut self.orphaned, &slot);
                    self.flush_orphaned(workers);
                    self.preparation_failed(workers, signers.len(), e);
                    return None;
                }
            }
        }
        None
    }

    fn exclude(&mut self, id: u32) {
        self.excluded
            .insert(id, Instant::now() + Duration::from_secs(20));
    }

    fn is_missing_pool_slot(&self, master: Option<Id>, node: u32, slot_id: u64) -> bool {
        self.missing_pool_slots
            .get(&(master, node))
            .is_some_and(|&missing| missing == slot_id)
    }

    fn mark_missing_pool_slot(&mut self, master: Option<Id>, node: u32, slot_id: u64) {
        self.missing_pool_slots.insert((master, node), slot_id);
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
    health: &mut TkdHealth,
    call_id: u64,
    threshold: usize,
    offset: usize,
    master_slot: Option<(Option<Id>, u64)>,
    eligible: impl Fn(u32) -> bool,
) -> Result<Action, String> {
    let filtered: Vec<u32> = workers
        .keys()
        .copied()
        .filter(|&id| {
            eligible(id)
                && master_slot.is_none_or(|(master, slot)| !health.is_missing_pool_slot(master, id, slot))
        })
        .collect();
    let mut candidates = health.candidates(filtered.into_iter(), threshold, offset);
    if offset == 0 {
        let missing_snapshot = health.missing_pool_slots.clone();
        let warm_eligible = |id: u32| {
            eligible(id)
                && master_slot.is_none_or(|(master, slot)| {
                    missing_snapshot.get(&(master, id)).copied() != Some(slot)
                })
        };
        if let Some(warm_ids) = health.preferred_warm_signers(workers, threshold, &warm_eligible) {
            let mut prioritized = warm_ids.clone();
            for id in candidates {
                if !warm_ids.contains(&id) {
                    prioritized.push(id);
                }
            }
            candidates = prioritized;
        }
    }
    let hint = health.fetch_proof_bundle(call_id);
    while candidates.len() >= threshold {
        let mut signers = candidates[..threshold].to_vec();
        signers.sort_unstable();
        let job = Job::ApproveDerivation {
            call_id,
            signers: signers.clone(),
        };
        let mut by_digest = BTreeMap::<Id, BTreeMap<_, _>>::new();
        let mut missing_slot_holders = BTreeSet::<u32>::new();
        for (id, reply) in exchange_with_bundle(workers, &signers, &job, hint.as_deref())? {
            match reply {
                Reply::Vote {
                    node,
                    digest,
                    signature,
                } => {
                    if node == id
                        && workers[&id].auth.as_ref().is_none_or(|pk| {
                            rta_core::p2p_node::verify_threshold_vote(
                                id,
                                "AuthorizeTkdAttempt",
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
                Reply::Refused { reason }
                    if reason.contains("TKD_PERTURBATION_POOL_EXHAUSTED") =>
                {
                    missing_slot_holders.insert(id);
                }
                _ => {}
            }
        }
        let votes = by_digest
            .into_values()
            .max_by_key(|g| g.len())
            .unwrap_or_default();
        for &id in &signers {
            if !votes.contains_key(&id) {
                if missing_slot_holders.contains(&id) {
                    if let Some((master, slot)) = master_slot {
                        health.mark_missing_pool_slot(master, id, slot);
                    }
                } else {
                    health.exclude(id);
                }
            }
        }
        if votes.len() == threshold {
            return Ok(Action::AuthorizeTkdAttempt { signers, votes });
        }
        // No session has been consumed yet. Replace unavailable holders
        // and ask everyone to approve the new, exact signer set.
        candidates.retain(|i| !signers.contains(i) || votes.contains_key(i));
    }
    Err("insufficient holders with the next perturbation slot".into())
}

fn derive_receipt(
    workers: &mut Workers,
    health: &mut TkdHealth,
    signers: &[u32],
    call_id: u64,
    decision: Id,
) -> Result<Action, String> {
    let start = Instant::now();
    let hint = health.fetch_proof_bundle(call_id);
    let direct = signers.iter().all(|id| workers[id].auth.is_some()) && signers.len() >= 3;
    let shares = if direct {
        let prepared = health.take_preparation(workers, signers);
        let replies = exchange_with_bundle(
            workers,
            signers,
            &Job::RunTkdSampleG {
                call_id,
                decision,
                prepared,
            },
            hint.as_deref(),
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
        worker_rpc::drive_tkd_rounds(call_id, decision, |job| {
            let replies = exchange(workers, signers, job)?;
            health.observe(signers, &replies);
            Ok(replies)
        })?
        .0
    };
    let mut combined: Option<TkdAggregatedReceipt> = None;
    for (id, reply) in worker_rpc::stream_witness(call_id, decision, &shares, |job| {
        let b = matches!(job, Job::WitnessFinish { .. })
            .then_some(hint.as_deref())
            .flatten();
        let replies = exchange_with_bundle(workers, signers, job, b)?;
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
    Ok(Action::DeliverTkdReceipt {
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
    let replies = exchange(workers, &ids, &Job::CloseTkd { call_id, decision })?;
    let votes = issuer::close_quorum(replies, threshold, |node, digest, sig| {
        workers.get(&node).is_some_and(|w| {
            w.auth.as_ref().is_none_or(|key| {
                rta_core::p2p_node::verify_threshold_vote(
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

#[allow(clippy::too_many_arguments)]
fn pending_command(
    workers: &mut Workers,
    health: &mut TkdHealth,
    path: &std::path::Path,
    call_id: u64,
    threshold: usize,
    attempt: u64,
    decision: Option<Id>,
    order: &serde_json::Value,
    rotation: &RotationTracker,
    fallback_capacity: Option<u64>,
) -> Result<Vec<u8>, String> {
    let saved = match std::fs::read(path) {
        Ok(bytes) => Some(bytes),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(e.to_string()),
    };
    if let Some(bytes) = saved.as_ref().filter(|b| !b.is_empty()) {
        let cmd: ThresholdCommand = rta_zk::threshold::decode(bytes, 1024 * 1024)?;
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
        let master_cap = match key {
            Some(_) => order["pool_capacity"].as_u64(),
            None => order["pool_capacity"].as_u64().or(fallback_capacity),
        };
        let next_slot = master_cap
            .zip(order["remaining_slots"].as_u64())
            .and_then(|(capacity, remaining)| capacity.checked_sub(remaining));
        approve_derivation(
            workers,
            health,
            call_id,
            threshold,
            attempt as usize,
            next_slot.map(|slot| (key, slot)),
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

/// Submit quorum-signed [`rta_core::system_ops::SystemOp::ReplenishLegacyTkdPool`] (legacy `K_0`)
/// or [`rta_core::system_ops::SystemOp::ReplenishTkdMasterPool`] (registered multi-master
/// `NS_TKD_KEY`) directly to `/rpc/beacon/op`, supporting fault-tolerant `m-of-n`
/// (`threshold <= m <= n`) holder subsets. No account key or tx nonce is held by workers.
#[derive(Default)]
struct PoolScheduler {
    in_flight: Option<(Option<Id>, u64, Vec<u32>)>,
    /// True when the active in-flight refill targets a master whose slot pool is completely
    /// exhausted (`remaining == 0`), so unrelated healthy-master deliveries with deadline slack
    /// defer instead of starving CPU during an urgent 32-round STARK refill.
    urgent: bool,
    backoff: BTreeMap<Option<Id>, (u32, Instant)>,
}

fn encode_dispute_beacon_op(raw: &[u8]) -> Result<Vec<u8>, String> {
    if let Ok(op) = rta_zk::threshold::decode::<rta_core::system_ops::SystemOp>(
        raw,
        worker_rpc::MAX_JOB,
    ) {
        if matches!(
            op,
            rta_core::system_ops::SystemOp::SubmitTkdDisputeProof { .. }
        ) {
            return Ok(raw.to_vec());
        }
    }
    let payload: rta_core::chain_kernel::SystemPrimitivePayload =
        rta_zk::threshold::decode(raw, worker_rpc::MAX_JOB)?;
    let rta_core::chain_kernel::SystemPrimitivePayload::SubmitTkdDisputeProof {
        delivery_anchor,
        share_input,
        contribution,
    } = payload
    else {
        return Err("expected SubmitTkdDisputeProof payload".into());
    };
    let op = rta_core::system_ops::SystemOp::SubmitTkdDisputeProof {
        delivery_anchor,
        share_input,
        contribution,
    };
    cbor2::to_canonical_vec(&op).map_err(|e| e.to_string())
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
        let deadline_ms = ch["response_deadline_unix_ms"].as_u64().unwrap_or(0);
        if deadline_ms == 0 && deadline > 0 && height >= deadline {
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

    fn active_participants(&self) -> Option<&[u32]> {
        self.in_flight.as_ref().map(|(_, _, p)| p.as_slice())
    }

    fn cancel(&mut self, workers: &mut Workers) {
        self.urgent = false;
        if let Some((_, _, participants)) = self.in_flight.take() {
            let live: Vec<_> = participants
                .into_iter()
                .filter(|id| workers.contains_key(id))
                .collect();
            if !live.is_empty() {
                let _ = exchange(
                    workers,
                    &live,
                    &Job::Refill {
                        capacity: 0,
                        finish: false,
                        master_key_id: None,
                        participants: vec![],
                    },
                );
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn poll(
        &mut self,
        workers: &mut Workers,
        _health: &mut TkdHealth,
        roster: &BTreeSet<u32>,
        threshold: usize,
        dir: &std::path::Path,
        epoch: u64,
        k0_capacity: u64,
        k0_remaining: u64,
        tkd_masters: Option<&Vec<serde_json::Value>>,
        submit: &str,
        beacon_submit_path: &str,
    ) {
        let now = Instant::now();
        let mut candidates: Vec<(Option<Id>, u64, u64)> = Vec::new();
        let mut live_master_caps: BTreeMap<String, u64> = BTreeMap::new();
        if let Some(masters) = tkd_masters {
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
                if rem <= worker_rpc::TKD_LOW_WATER && cap < rta_core::threshold::MASTER_LIMIT {
                    candidates.push((Some(Id::new(kid)), cap, rem));
                }
            }
        }
        // Clean up superseded `pool-master-*` and `pool-*` files once finalized capacity reaches target.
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
                    } else if let Some(rest) =
                        name.strip_prefix("pool-").and_then(|s| s.strip_suffix(".cbor"))
                    {
                        let parts: Vec<&str> = rest.split('-').collect();
                        if parts.len() == 2 {
                            let ep_ok = parts[0].parse::<u64>().ok();
                            let tgt_ok = parts[1].parse::<u64>().ok();
                            if ep_ok.is_some_and(|ep| ep < epoch)
                                || (ep_ok == Some(epoch)
                                    && tgt_ok.is_some_and(|tgt| k0_capacity >= tgt))
                            {
                                let _ = std::fs::remove_file(entry.path());
                            }
                        }
                    }
                }
            }
        }
        if k0_remaining <= worker_rpc::TKD_LOW_WATER
            && k0_capacity < rta_core::threshold::MASTER_LIMIT
        {
            candidates.push((None, k0_capacity, k0_remaining));
        }

        let selected = if let Some((active_key, active_target, ref active_ids)) = self.in_flight {
            let active_ids = active_ids.clone();
            if active_ids
                .iter()
                .all(|id| roster.contains(id) && workers.contains_key(id))
            {
                if let Some(&(_, cap, rem)) =
                    candidates.iter().find(|&&(k, _, _)| k == active_key)
                {
                    let expected_target = cap
                        .saturating_add(worker_rpc::TKD_LOW_WATER)
                        .min(rta_core::threshold::MASTER_LIMIT);
                    if expected_target == active_target {
                        Some((active_key, cap, rem, active_target, Some(active_ids)))
                    } else {
                        self.cancel(workers);
                        None
                    }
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
                    .saturating_add(worker_rpc::TKD_LOW_WATER)
                    .min(rta_core::threshold::MASTER_LIMIT);
                Some((key, cap, rem, target, None))
            })
        });

        let Some((master_key_id, _capacity, remaining, target, existing_ids)) = selected else {
            return;
        };
        let path = master_pool_outbox_path(dir, master_key_id, epoch, target);
        if path.is_file() {
            self.cancel(workers);
            if let Ok(raw) = std::fs::read(&path) {
                let is_sys_op = rta_zk::threshold::decode::<rta_core::system_ops::SystemOp>(
                    &raw,
                    worker_rpc::MAX_JOB,
                )
                .is_ok_and(|op| {
                    matches!(
                        op,
                        rta_core::system_ops::SystemOp::ReplenishTkdMasterPool { .. }
                            | rta_core::system_ops::SystemOp::ReplenishLegacyTkdPool { .. }
                    )
                });
                if is_sys_op {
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
                            "[driver] TKD pool replenishment submission unconfirmed: {}",
                            path.display()
                        );
                    }
                }
            }
            self.backoff
                .insert(master_key_id, (0, now + Duration::from_secs(2)));
            return;
        }
        let min_holders = threshold.max(3).min(roster.len());
        let ids: Vec<u32> = match existing_ids {
            Some(ids) => ids,
            None => roster
                .iter()
                .copied()
                .filter(|id| workers.contains_key(id))
                .collect(),
        };
        if ids.len() < min_holders || ids.iter().any(|id| !workers.contains_key(id)) {
            self.cancel(workers);
            let fails = self
                .backoff
                .get(&master_key_id)
                .map_or(1, |&(f, _)| (f + 1).min(5));
            let delay = 5 << fails;
            self.backoff.insert(
                master_key_id,
                (fails, Instant::now() + Duration::from_secs(delay)),
            );
            eprintln!(
                "[driver] TKD pool refill failed ({remaining} slots remaining, live={}/{min_holders}), retry in {delay}s: missing holder",
                ids.len()
            );
            return;
        }
        self.in_flight = Some((master_key_id, target, ids.clone()));
        self.urgent = remaining == 0;
        let mut run = || -> Result<bool, String> {
            let replies = exchange(
                workers,
                &ids,
                &Job::Refill {
                    capacity: target,
                    finish: false,
                    master_key_id,
                    participants: ids.clone(),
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
                    participants: ids.clone(),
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
                    return Err("expected SystemOp::ReplenishTkdMasterPool from worker".into());
                }
                let op: rta_core::system_ops::SystemOp =
                    rta_zk::threshold::decode(&raw, worker_rpc::MAX_JOB)?;
                if !matches!(
                    op,
                    rta_core::system_ops::SystemOp::ReplenishTkdMasterPool {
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
                        "[driver] master TKD pool replenishment submitted (`target={target}`, `m={}`): {}",
                        ids.len(),
                        path.display()
                    );
                } else {
                    eprintln!(
                        "[driver] master TKD pool replenishment staged for retry: {}",
                        path.display()
                    );
                }
            } else if is_beacon_system_op {
                let op: rta_core::system_ops::SystemOp =
                    rta_zk::threshold::decode(&raw, worker_rpc::MAX_JOB)?;
                if !matches!(
                    op,
                    rta_core::system_ops::SystemOp::ReplenishLegacyTkdPool {
                        target_epoch: e,
                        new_pool_slots: c,
                        ref readiness_signatures,
                        ..
                    } if e == epoch && c == target && readiness_signatures.keys().eq(ids.iter())
                ) {
                    return Err("wrong epoch, capacity or incomplete legacy pool votes".into());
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
                        "[driver] legacy TKD pool replenishment submitted (`target={target}`, `m={}`): {}",
                        ids.len(),
                        path.display()
                    );
                } else {
                    eprintln!(
                        "[driver] legacy TKD pool replenishment staged for retry: {}",
                        path.display()
                    );
                }
            } else {
                let payload: rta_core::chain_kernel::SystemPrimitivePayload =
                    rta_zk::threshold::decode(&raw, worker_rpc::MAX_JOB)?;
                if !matches!(payload,rta_core::chain_kernel::SystemPrimitivePayload::ReplenishTkdPerturbationPool {
                    epoch:e,new_capacity:c,ref votes,..} if epoch==e && target==c && votes.keys().eq(ids.iter()))
                {
                    return Err("wrong epoch, capacity or incomplete pool votes".into());
                }
                save_driver_command(&path, &raw)?;
                eprintln!(
                    "[driver] TKD pool ready for operator signing: {}",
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
                eprintln!("[driver] TKD pool refill failed ({remaining} slots remaining), retry in {delay}s: {e}");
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

    fn pending_pids(&self) -> BTreeMap<u32, u32> {
        self.pending
            .iter()
            .map(|(&id, req)| (id, req.worker.child.id()))
            .collect()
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
        eprintln!("[driver] TKD and StrongBeacon enabled. Use a separate --issuer-jobs driver for each issuer.");
    }
    let mut issuer = issuer::Scheduler::default();
    let mut beacon = beacon::Scheduler::default();
    let mut health = TkdHealth {
        upstream: Some(upstream.clone()),
        ..Default::default()
    };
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
                let threshold = v["tkd_threshold"].as_u64().unwrap_or(0) as usize;
                if let (Some(orders), Some(height), Some(remaining)) = (
                    v["pending_orders"].as_array(),
                    v["height"].as_u64(),
                    v["tkd_epoch_remaining_slots"].as_u64(),
                ) {
                    if v["chain_id"].as_str() != Some(chain.as_str())
                        || !(2..=rta_core::pq_tkd::MAX_TKD_THRESHOLD).contains(&threshold)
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
                    let master_caps: Vec<(String, Option<u64>, Option<u64>)> = v["tkd_masters"]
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
                        v["tkd_epoch"].as_u64(),
                        v["tkd_capacity"].as_u64(),
                        v["tkd_master_retired"].as_bool(),
                        master_caps,
                    );
                    // `P2-6`: Fetch `/rpc/beacon/status` at most once per driver tick and reuse it
                    // across pre-rotation outgoing round protection (`P1-3`/`P1-4`) and normal polling.
                    let beacon_status = beacon.fetch_status(&upstream, chain);
                    let changed = last_capacity.as_ref() != Some(&current);
                    health.set_checked_out_pids(rotation.pending_pids());
                    if changed {
                        refill.cancel(&mut workers);
                        health.cancel_preparation(&mut workers);
                        health.missing_pool_slots.clear();
                        rotation.invalidate();
                        last_capacity = Some(current.clone());
                        refill = PoolScheduler::default();
                    }
                    let roster: BTreeSet<u32> = v["tkd_members"]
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
                    health.set_checked_out_pids(rotation.pending_pids());
                    health.flush_orphaned(&mut workers);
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
                    // Cancel an in-flight refill only when rotation is deferred or one of its
                    // active `m-of-n` participants is no longer confirmed/present.
                    if refill.is_in_flight()
                        && (defer_rotation
                            || refill
                                .active_participants()
                                .is_some_and(|pids| pids.iter().any(|id| !rotation.confirmed.contains_key(id))))
                    {
                        refill.cancel(&mut workers);
                    }
                    if !defer_rotation {
                        if !refill.is_in_flight() {
                            rotation.schedule_maintenance();
                        }
                        rotation.poll(&mut workers, true)?;
                        health.set_checked_out_pids(rotation.pending_pids());
                        health.flush_orphaned(&mut workers);
                    }
                    let confirmed = roster
                        .iter()
                        .filter(|id| rotation.confirmed.contains_key(id))
                        .count();
                    let all_reconciled = confirmed >= threshold && confirmed == roster.len();
                    if !defer_rotation && confirmed >= threshold {
                        if let Some(st) = beacon_status
                            .as_ref()
                            .filter(|st| st["tkd_epoch"] == v["tkd_epoch"])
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
                        if ord["kind"] != "tkd_derive" {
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
                        // let unrelated deliveries with comfortable `attempt_deadline` slack wait.
                        // Session-multiplexed MPC ports allow normal orders and background refills
                        // to coexist without canceling in-flight refills.
                        if decision.is_some() && !path.exists() {
                            let deadline = ord["attempt_deadline"].as_u64().unwrap_or(0);
                            if refill.is_urgent() && height.saturating_add(30) < deadline {
                                continue;
                            }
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
                            current.1,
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
                    if let Some(challenges) = v["open_tkd_challenges"].as_array() {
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
                            if retry.get(&path).is_some_and(|t| *t > Instant::now()) {
                                continue;
                            }
                            if path.is_file() {
                                retry.insert(path.clone(), Instant::now() + Duration::from_secs(4));
                                if let Ok(existing) = std::fs::read(&path) {
                                    if let Ok(sys_raw) = encode_dispute_beacon_op(&existing) {
                                        let submitted = forward_http_once(
                                            &submit,
                                            "POST",
                                            beacon_submit_path,
                                            "application/cbor",
                                            &sys_raw,
                                            Duration::from_secs(5),
                                        )
                                        .is_ok_and(|(code, _, _, _)| (200..300).contains(&code));
                                        if !submitted {
                                            eprintln!(
                                                "[driver] dispute={anchor_hex} node={node_id} beacon submission retry pending"
                                            );
                                        }
                                    }
                                }
                                continue;
                            }
                            if !workers.contains_key(&node_id) {
                                continue;
                            }
                            retry.insert(path.clone(), Instant::now() + Duration::from_secs(6));
                            match exchange(
                                &mut workers,
                                &[node_id],
                                &Job::ProveRetainedDeliveryAuto { delivery_anchor },
                            ) {
                                Ok(mut replies) => match replies.pop() {
                                    Some((_, Reply::RetainedDisputePayload { dispute_payload })) => {
                                        let to_persist = encode_dispute_beacon_op(&dispute_payload)
                                            .unwrap_or_else(|_| dispute_payload.to_vec());
                                        if let Err(e) = save_driver_command(&path, &to_persist) {
                                            eprintln!(
                                                "[driver] dispute={anchor_hex} node={node_id} save failed: {e}"
                                            );
                                        } else {
                                            let submitted = forward_http_once(
                                                &submit,
                                                "POST",
                                                beacon_submit_path,
                                                "application/cbor",
                                                &to_persist,
                                                Duration::from_secs(5),
                                            )
                                            .is_ok_and(|(code, _, _, _)| (200..300).contains(&code));
                                            if submitted {
                                                eprintln!(
                                                    "[driver] TKD dispute proof submitted (`node={node_id}`): {}",
                                                    path.display()
                                                );
                                            } else {
                                                eprintln!(
                                                    "[driver] TKD dispute proof staged for retry (`node={node_id}`): {}",
                                                    path.display()
                                                );
                                            }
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
                        && confirmed >= threshold
                        && specs
                            .iter()
                            .filter(|sp| roster.contains(&sp.node_id))
                            .all(|sp| sp.mpc_peers.is_some())
                    {
                        if let (Some(epoch), Some(capacity), _, _) = &current {
                            let (epoch, capacity) = (*epoch, *capacity);
                            let confirmed_roster: BTreeSet<u32> = roster
                                .iter()
                                .copied()
                                .filter(|id| rotation.confirmed.contains_key(id))
                                .collect();
                            let available: Option<Vec<_>> = v["tkd_masters"].as_array().map(|ms| {
                                ms.iter().filter(|m| {
                                    let mut id = [0; 32];
                                    m["key_id"].as_str().is_some_and(|s| hex::decode_to_slice(s, &mut id).is_ok())
                                        && confirmed_roster
                                            .iter()
                                            .filter(|&&n| !rotation.missing(n, &Id::new(id)))
                                            .count()
                                            >= threshold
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
                            refill.poll(
                                &mut workers,
                                &mut health,
                                &confirmed_roster,
                                threshold,
                                &dir,
                                epoch,
                                capacity,
                                remaining,
                                masters_arr,
                                &submit,
                                beacon_submit_path,
                            );
                            if remaining > 0 || !any_master_exhausted {
                                health.precompute(&mut workers, threshold, Some(&confirmed_roster));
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
#[path = "signer/tests.rs"]
mod tests;

fn run_mpc_self_test() -> Result<serde_json::Value, String> {
    use fips204::ml_dsa_65;
    use fips204::traits::{SerDes, Verifier};
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;
    use rta_mpc::{
        run_aead_online_sign_attempt, run_aead_presig_bundle_ceremony, OnlineFaultInjection,
        SignAttemptOutcome,
    };

    let _hw = rta_ct::hw::HardwareCtGuard::enter();
    let caps = rta_ct::hw::cpu_ct_capabilities();
    let mut rng = ChaCha20Rng::seed_from_u64(0x5174_6E50);
    let (mut tr, replicas) = rta_core::dkg::run_distributed_keygen("selftest-ica", 3, 5, &mut rng);
    tr.key_slot_tag = 2;
    let pk = ml_dsa_65::PublicKey::try_from_bytes(tr.pk_bytes)
        .map_err(|e| format!("invalid self-test ML-DSA-65 public key: {e}"))?;
    let roster = [1u32, 2, 3, 4, 5];
    let tbs = b"rta-signer AEAD Profile P2 self-test TBS";

    for bid in 1..=6u64 {
        let outs = run_aead_presig_bundle_ceremony(
            "rta-mpc-selftest",
            1,
            bid,
            &tr,
            &roster,
            std::time::Duration::ZERO,
        )
        .map_err(|e| format!("AEAD 16-slot offline Nonce MPC failed: {e}"))?;
        let pub_bundle = outs[0].public_bundle.clone();
        let shares: BTreeMap<_, _> = outs
            .into_iter()
            .map(|o| (o.node_id, o.local_share))
            .collect();
        let (outcome, _) = run_aead_online_sign_attempt(
            "rta-mpc-selftest",
            1,
            0,
            &tr,
            &replicas,
            &pub_bundle,
            &shares,
            &[1, 3, 5],
            tbs,
            b"",
            &OnlineFaultInjection::default(),
            std::time::Duration::from_secs(2),
            std::time::Duration::ZERO,
        )
        .map_err(|e| format!("AEAD private rejection signing failed: {e}"))?;
        match outcome {
            SignAttemptOutcome::Signed(sig, report) => {
                if !pk.verify(tbs, &sig.signature, b"") {
                    return Err("FIPS 204 ML-DSA-65 release verification failed".into());
                }
                return Ok(json!({
                    "status": "ok",
                    "protocol_version": 21,
                    "signing_ready": false,
                    "mpc_profile": "aead-bitsliced-spdz-mac",
                    "committee": "3-of-5",
                    "in_process_self_test": true,
                    "private_rejection_mpc": true,
                    "aarch64_dit": caps.aarch64_dit,
                    "winning_slot": sig.winning_slot,
                    "rejected_slots_zeroized": report.rejected_slots_zeroized,
                    "opened_z_slots": report.opened_z_slots,
                    "fips204_release_gate_verified": true,
                }));
            }
            SignAttemptOutcome::AllSlotsRejected { .. } => continue,
            other => return Err(format!("unexpected self-test outcome: {other:?}")),
        }
    }
    Err("AEAD 16-slot self-test exhausted 6 bundle retries".into())
}
