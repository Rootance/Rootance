//! `rta-validator` — Multi-Host Commonware `simplex` L1 BFT Validator Binary
//! (`RFC-001` §4.2 & `RFC-002` §7–§8).
//!
//! Security & process isolation boundary:
//! - Holds ONLY this validator's L1 FIPS 204 `ML-DSA-65` consensus key (zero L2 CA signing shares,
//!   zero signing nonce pools, zero `devnet_keys.cbor`).
//! - Speaks Commonware `authenticated::lookup` P2P over [`clockless_pq_iso_upgrader`] (`X25519 +
//!   FIPS 203 ML-KEM-768 + FIPS 204 ML-DSA-65` clockless 3-message ISO mutual authentication +
//!   CUPS v1 `ChaCha20-Poly1305`).
//! - Persists canonical ledger state (`StateDb` `current::ordered::variable::partitioned::p256`),
//!   dual-indexed compressed `BlockArchive`, and `BackwardFold` `BlockMmb` + `CtMmb` via the
//!   four-pillar [`StorageEngine`] parameterized over [`commonware_parallel::Rayon`].
//! - Serves read-only state/block/finality queries, `KeyValueProof` / `ExclusionProof` / `MMB`
//!   verifiable proof endpoints, and Passkey-authenticated `POST /rpc/tx` over `--rpc-bind`.

use commonware_cryptography::{sha256::Digest as Sha256Digest, Signer as _};
use commonware_p2p::{
    authenticated::lookup::{Config as LookupConfig, Network as LookupNetwork},
    Address, AddressableManager as _,
};
use commonware_parallel::{rayon::ThreadPoolBuilder, Rayon};
use commonware_runtime::{
    buffer::paged::CacheRef, tokio as cw_tokio, Clock, Metrics, Network, Quota, Resolver,
    Runner as _, Spawner, Storage, Supervisor,
};
use commonware_utils::{
    net::IpAddrExt,
    ordered::{Map, Set},
    NZUsize, TryCollect, NZU32,
};
use rand::CryptoRng;
use rta_node::genesis::LoadPublicGenesis as _;
use rta_core::{
    account_id::AccountId,
    chain_kernel::{
        derive_account_id, CosePasskeyAlg, PasskeyCredential, DEFAULT_CHAIN_ID, MICRO_RTA,
    },
    system_ops::SystemOp,
};
use rta_node::{
    consensus_node::{
        first_to_stop, spawn_backfill_actor, spawn_landmark_wots_actor, spawn_micro_batch_actor,
        spawn_qmdb_committer_with_rollback_guard, start_simplex_engine_with_strategy,
        ConsensusState, GenesisTemplate, LandmarkWotsNodeConfig, SimplexAutomaton,
        SimplexTimingConfig,
    },
    mldsa_scheme::{MlDsa65PrivateKey, MlDsa65PublicKey, MlDsa65SimplexScheme},
    pq_transport::{
        clockless_pq_iso_upgrader, CH_BACKFILL, CH_CONSENSUS_CERTS, CH_CONSENSUS_RESOLVER,
        CH_CONSENSUS_VOTES, CH_DACME, CH_LANDMARK_WOTS, CH_MEMPOOL_BATCH, CH_MPC_OFFLINE,
        CH_RESHARE, CH_SIGNING, CH_TKD,
    },
    storage_engine::{
        StateIndexScale, StorageEngine, StorageProfile, DEFAULT_PRODUCTION_APP_CACHE_MB,
        DEFAULT_PRODUCTION_PAGE_CACHE_MB,
    },
    validator_rpc::spawn_validator_rpc_server,
};
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use zeroize::Zeroizing;

const USAGE: &str = "\
rta-validator — Rootance L1 BFT Validator (Commonware Simplex ML-DSA-65 + Four-Pillar StorageEngine)

USAGE:
  rta-validator [OPTIONS]

OPTIONS:
  --key-seed <64-HEX>              Dev only. Use RTA_VALIDATOR_SEED for deployed validators.
  --p2p-bind <IP:PORT>             Authenticated PQ-hybrid P2P listen address (default: 127.0.0.1:26656)
  --rpc-bind <IP:PORT>             Validator HTTP RPC listen address (default: 127.0.0.1:26657)
  --peers <PK_HEX@IP:PORT,...>     Comma-separated validator committee peers (including self)
  --allow-private-ips              Allow private/VPC peer source & target IPs under production P2P limits
  --data-dir <DIR>                 StorageEngine + Simplex journal directory (default: ./rta-validator-data)
                                   Point RTA_VOTE_KEYSTORE_DIR at another volume to detect that this one was
                                   restored from a snapshot or wiped
  --mtc-trust <FILE>               Pin a local JSON CA and mirror roster (repeat for each track)
  --genesis <FILE>                  Quorum-signed public protocol 21 genesis (canonical CBOR)
  --dev                             Loopback only. With --genesis allow 4..63 signed test validators
  --chain-id <ID>                  Ledger chain_id (default: rta-sovereign-devnet-5)
  --epoch <U64>                    Simplex consensus epoch (default: 0). Later epochs need a --genesis
                                   file whose validator votes cover the epoch start block
  --page-cache-mb <MB>             Shared 16 KiB SLRU page cache budget in MiB (default: 256)
  --app-cache-mb <MB>              Bounded verifiable-records/stake hot row cache in MiB (default: 128; 0 = unpaged full-RAM)
  --index-scale <billion|standard> StateDb partition table scale: billion (P=3, 16.7M partitions) or standard (P=2, 65k partitions, saves 400 MiB RAM)
  --enable-collection-index        Enable in-RAM SecondaryCollectionIndex for GET /rpc/app-list/* (disabled by default on pure consensus validators)
  --stateless-validator            Enable lightweight stateless-oriented validator profile (forces standard P=2 minimal index + 64 MiB page/app caches)
  --verify-stateless-bundle        Check witnesses and replay a CBOR envelope on stdin against a previously authenticated header.
                                   For signed networks supply --genesis, --chain-id and --peers (all validators).
  --scrub-storage                  Run offline cryptographic integrity scrub across StateDb, ExternalValueStore, ColdCanonicalArchive, L1HeaderTiledLog & MtcTiledLogStore and exit
  --runtime <tokio|iouring>        Commonware async/storage runtime backend (default: tokio; iouring requires Linux)
  --target-gas-per-window <GAS>    Initial 1-hour window Gas target (--dev without --genesis only)
  --archive-mode                   Retain full genesis-to-tip immutable BlockArchive (disables 28-day validator pruning)
  --threads <N>                    Rayon parallel worker threads for StateDb/MMB merkleization & ML-DSA-65 batch verify
  --verify-threshold-status        Verify a local CLI status proof on stdin and exit
  --print-pubkey                   Derive and print this validator's ML-DSA-65 public key hex & AccountId, then exit
                                   With --peers and RTA_LANDMARK_WOTS_SEED, also print the --epoch WOTS root
  -V, --version                    Print version
  -h, --help                       Show this help message
";

fn load_mtc_trust(
    path: &str,
) -> Result<
    (
        rta_core::mtc_plants::MtcVerifierContext,
        rta_node::storage_engine::MtcValidatorLandmarkPolicy,
    ),
    String,
> {
    use rta_core::mtc_plants::{
        MtcCaTrack, MtcCosignerPolicy, MtcVerifierContext, TrustedCosignerKey,
    };
    let raw = std::fs::read(path).map_err(|e| e.to_string())?;
    let doc: serde_json::Value = serde_json::from_slice(&raw).map_err(|e| e.to_string())?;
    let (track, policy) = match doc["track"].as_str() {
        Some("track-a") => (
            MtcCaTrack::TrackAPublicWebPki,
            MtcCosignerPolicy::track_a_cqrp(),
        ),
        Some("track-b") => (
            MtcCaTrack::TrackBSovereignAgent,
            MtcCosignerPolicy::track_b_default(),
        ),
        _ => return Err("expected track-a or track-b".into()),
    };
    let der = hex::decode(doc["caDerHex"].as_str().ok_or("missing caDerHex")?)
        .map_err(|e| e.to_string())?;
    let mirrors = TrustedCosignerKey::mirrors_from_json(&doc)?;
    let operator_token = doc["operatorToken"]
        .as_str()
        .map(str::to_string)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            std::env::var("RTA_MTC_OPERATOR_TOKEN")
                .ok()
                .or_else(|| std::env::var("RTA_OPERATOR_TOKEN").ok())
                .filter(|s| !s.is_empty())
        });
    let min_landmark_interval_secs = doc["minLandmarkIntervalSecs"].as_u64().unwrap_or(0);
    let ctx = MtcVerifierContext::from_ca_certificate_der(
        &der,
        track,
        policy,
        track.default_max_lifetime_secs(),
        mirrors,
        vec![],
        vec![],
    )?;
    Ok((
        ctx,
        rta_node::storage_engine::MtcValidatorLandmarkPolicy {
            operator_token,
            min_landmark_interval_secs,
        },
    ))
}

fn parse_seed_hex(hex_str: &str) -> Result<Zeroizing<[u8; 32]>, String> {
    let mut seed = Zeroizing::new([0u8; 32]);
    hex::decode_to_slice(hex_str.trim(), seed.as_mut_slice())
        .map_err(|_| "validator seed must be exactly 32 bytes (64 hex chars)".to_string())?;
    Ok(seed)
}

fn parse_peers(spec: &str) -> Result<Vec<(MlDsa65PublicKey, SocketAddr)>, String> {
    let mut out = Vec::new();
    for item in spec.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let (pk_hex, addr_str) = item
            .split_once('@')
            .ok_or_else(|| format!("peer '{item}' must have format <pk_hex>@<ip:port>"))?;
        let pk_bytes = hex::decode(pk_hex).map_err(|e| format!("peer pk hex: {e}"))?;
        let pk_arr: [u8; rta_core::ring::PK_BYTES] = pk_bytes.try_into().map_err(|_| {
            format!(
                "peer ML-DSA-65 pk must be {} bytes",
                rta_core::ring::PK_BYTES
            )
        })?;
        let pk = MlDsa65PublicKey::from_bytes(pk_arr)
            .map_err(|e| format!("invalid peer ML-DSA-65 pk: {e}"))?;
        let addr: SocketAddr = addr_str
            .parse()
            .map_err(|e| format!("invalid peer socket address '{addr_str}': {e}"))?;
        out.push((pk, addr));
    }
    Ok(out)
}

fn load_signed_template(
    path: &std::path::Path,
    chain_id: &str,
    validators: BTreeMap<MlDsa65PublicKey, AccountId>,
    dev: bool,
) -> Result<GenesisTemplate, String> {
    let bytes = std::fs::read(path).map_err(|e| e.to_string())?;
    if dev {
        rta_node::genesis::PublicGenesis::load_local_testnet(&bytes, chain_id, validators)
    } else {
        rta_node::genesis::PublicGenesis::load(&bytes, chain_id, validators)
    }
}

fn stop_for_upgrade(id: u64) {
    eprintln!("Finalized protocol upgrade {id} requires a new validator binary. Verify its digest before restarting.");
    std::process::exit(75)
}

fn main() {
    let hardening = rta_ct::hw::init_process_security_modes(false);
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args == ["--verify-threshold-status"] {
        use std::io::Read;
        let result = (|| -> Result<_, String> {
            let mut bytes = Vec::new();
            std::io::stdin()
                .lock()
                .take(40 * 1024 * 1024 + 1)
                .read_to_end(&mut bytes)
                .map_err(|e| e.to_string())?;
            if bytes.len() > 40 * 1024 * 1024 {
                return Err("oversized proof".into());
            }
            let data = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
            rta_node::finality_wire::verify_status_bundle(&data)
        })();
        match result {
            Ok(v) => println!("{v}"),
            Err(e) => {
                eprintln!("{e}");
                std::process::exit(1)
            }
        }
        return;
    }
    let mut seed_argument = false;
    let mut key_seed_hex: Option<String> = std::env::var("RTA_VALIDATOR_SEED").ok();
    let mut p2p_bind: SocketAddr = "127.0.0.1:26656".parse().unwrap();
    let mut rpc_bind: SocketAddr = "127.0.0.1:26657".parse().unwrap();
    let mut peers_spec = String::new();
    let mut data_dir = PathBuf::from("./rta-validator-data");
    let mut chain_id = DEFAULT_CHAIN_ID.to_string();
    let mut epoch: u64 = 0;
    let mut page_cache_mb: usize = DEFAULT_PRODUCTION_PAGE_CACHE_MB;
    let mut app_cache_mb: usize = DEFAULT_PRODUCTION_APP_CACHE_MB;
    let mut index_scale = StateIndexScale::TenBillionP16m;
    let mut enable_collection_index = false;
    let mut stateless_validator = false;
    let mut verify_stateless = false;
    let mut scrub_storage = false;
    let mut use_iouring_runtime = cfg!(all(target_os = "linux", feature = "iouring"));
    let mut target_gas_per_window: Option<u64> = None;
    let mut archive_mode = false;
    let mut threads: usize = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4);
    let mut print_pubkey = false;
    let mut genesis_file = None;
    let mut mtc_trust = BTreeMap::new();
    let mut dev = false;
    let mut allow_private_ips_flag = false;

    let mut idx = 0;
    while idx < args.len() {
        match args[idx].as_str() {
            "-h" | "--help" => {
                print!("{USAGE}");
                return;
            }
            "-V" | "--version" => {
                println!("rta-validator {}", env!("CARGO_PKG_VERSION"));
                return;
            }
            "--mtc-trust" => {
                let (ctx, lm_policy) = args
                    .get(idx + 1)
                    .ok_or_else(|| "missing file".to_string())
                    .and_then(|p| load_mtc_trust(p))
                    .unwrap_or_else(|e| {
                        eprintln!("invalid --mtc-trust file: {e}");
                        std::process::exit(2)
                    });
                if mtc_trust.insert(ctx.track, (ctx, lm_policy)).is_some() {
                    eprintln!("duplicate --mtc-trust track");
                    std::process::exit(2)
                }
                idx += 2;
            }
            "--genesis" => {
                genesis_file = Some(PathBuf::from(args.get(idx + 1).unwrap_or_else(|| {
                    eprintln!("missing --genesis file");
                    std::process::exit(2)
                })));
                idx += 2;
            }
            "--dev" => {
                dev = true;
                idx += 1;
            }
            "--allow-private-ips" => {
                allow_private_ips_flag = true;
                idx += 1;
            }
            "--print-pubkey" => {
                print_pubkey = true;
                idx += 1;
            }
            "--archive-mode" => {
                archive_mode = true;
                idx += 1;
            }
            "--enable-collection-index" => {
                enable_collection_index = true;
                idx += 1;
            }
            "--verify-stateless-bundle" => {
                verify_stateless = true;
                idx += 1;
            }
            "--scrub-storage" => {
                scrub_storage = true;
                idx += 1;
            }
            "--stateless-validator" => {
                stateless_validator = true;
                idx += 1;
            }
            "--index-scale" => {
                idx += 1;
                let v = args.get(idx).unwrap_or_else(|| {
                    eprintln!("error: --index-scale requires 'billion' or 'standard'");
                    std::process::exit(2);
                });
                index_scale = match v.as_str() {
                    "billion" | "p16m" => StateIndexScale::TenBillionP16m,
                    "standard" | "p64k" => StateIndexScale::StandardP64k,
                    _ => {
                        eprintln!("error: invalid --index-scale '{v}' (expected 'billion' or 'standard')");
                        std::process::exit(2);
                    }
                };
                idx += 1;
            }
            "--runtime" => {
                idx += 1;
                let v = args.get(idx).unwrap_or_else(|| {
                    eprintln!("error: --runtime requires 'tokio' or 'iouring'");
                    std::process::exit(2);
                });
                match v.as_str() {
                    "tokio" => use_iouring_runtime = false,
                    "iouring" => {
                        if !cfg!(target_os = "linux") {
                            eprintln!("error: --runtime iouring is only supported on Linux");
                            std::process::exit(2);
                        }
                        use_iouring_runtime = true;
                    }
                    _ => {
                        eprintln!("error: invalid --runtime '{v}' (expected 'tokio' or 'iouring')");
                        std::process::exit(2);
                    }
                }
                idx += 1;
            }
            "--key-seed" => {
                seed_argument = true;
                idx += 1;
                key_seed_hex = Some(args.get(idx).cloned().unwrap_or_else(|| {
                    eprintln!("error: --key-seed requires a 64-char hex value");
                    std::process::exit(2);
                }));
                idx += 1;
            }
            "--p2p-bind" => {
                idx += 1;
                let v = args.get(idx).unwrap_or_else(|| {
                    eprintln!("error: --p2p-bind requires <IP:PORT>");
                    std::process::exit(2);
                });
                p2p_bind = v.parse().unwrap_or_else(|e| {
                    eprintln!("error: invalid --p2p-bind '{v}': {e}");
                    std::process::exit(2);
                });
                idx += 1;
            }
            "--rpc-bind" => {
                idx += 1;
                let v = args.get(idx).unwrap_or_else(|| {
                    eprintln!("error: --rpc-bind requires <IP:PORT>");
                    std::process::exit(2);
                });
                rpc_bind = v.parse().unwrap_or_else(|e| {
                    eprintln!("error: invalid --rpc-bind '{v}': {e}");
                    std::process::exit(2);
                });
                idx += 1;
            }
            "--peers" => {
                idx += 1;
                peers_spec = args.get(idx).cloned().unwrap_or_else(|| {
                    eprintln!("error: --peers requires <PK_HEX@IP:PORT,...>");
                    std::process::exit(2);
                });
                idx += 1;
            }
            "--data-dir" => {
                idx += 1;
                data_dir = PathBuf::from(args.get(idx).unwrap_or_else(|| {
                    eprintln!("error: --data-dir requires a path");
                    std::process::exit(2);
                }));
                idx += 1;
            }
            "--chain-id" => {
                idx += 1;
                chain_id = args.get(idx).cloned().unwrap_or_else(|| {
                    eprintln!("error: --chain-id requires a value");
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
            "--page-cache-mb" => {
                idx += 1;
                let v = args.get(idx).unwrap_or_else(|| {
                    eprintln!("error: --page-cache-mb requires a MiB value");
                    std::process::exit(2);
                });
                page_cache_mb = v.parse::<usize>().unwrap_or_else(|e| {
                    eprintln!("error: invalid --page-cache-mb '{v}': {e}");
                    std::process::exit(2);
                });
                if page_cache_mb == 0 {
                    eprintln!("error: --page-cache-mb must be >= 1");
                    std::process::exit(2);
                }
                idx += 1;
            }
            "--app-cache-mb" => {
                idx += 1;
                let v = args.get(idx).unwrap_or_else(|| {
                    eprintln!("error: --app-cache-mb requires a MiB value (0 = full-RAM)");
                    std::process::exit(2);
                });
                app_cache_mb = v.parse::<usize>().unwrap_or_else(|e| {
                    eprintln!("error: invalid --app-cache-mb '{v}': {e}");
                    std::process::exit(2);
                });
                idx += 1;
            }
            "--target-gas-per-window" => {
                idx += 1;
                let v = args.get(idx).unwrap_or_else(|| {
                    eprintln!("error: --target-gas-per-window requires a positive u64");
                    std::process::exit(2);
                });
                let parsed = v.parse::<u64>().unwrap_or_else(|e| {
                    eprintln!("error: invalid --target-gas-per-window '{v}': {e}");
                    std::process::exit(2);
                });
                target_gas_per_window = Some(parsed);
                idx += 1;
            }
            "--threads" => {
                idx += 1;
                let v = args.get(idx).unwrap_or_else(|| {
                    eprintln!("error: --threads requires a positive integer");
                    std::process::exit(2);
                });
                threads = v.parse::<usize>().unwrap_or_else(|e| {
                    eprintln!("error: invalid --threads '{v}': {e}");
                    std::process::exit(2);
                });
                if threads == 0 {
                    eprintln!("error: --threads must be >= 1");
                    std::process::exit(2);
                }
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

    if verify_stateless {
        if scrub_storage || print_pubkey {
            eprintln!("error: select only one offline validator command");
            std::process::exit(2);
        }
        use commonware_runtime::deterministic;
        use std::io::Read;
        let result = (|| -> Result<String, String> {
            let mut bytes = Vec::new();
            std::io::stdin()
                .lock()
                .take(40 * 1024 * 1024 + 1)
                .read_to_end(&mut bytes)
                .map_err(|e| e.to_string())?;
            if bytes.len() > 40 * 1024 * 1024 {
                return Err("oversized stateless verification bundle".into());
            }
            let env: rta_node::stateless_witness::StatelessVerificationEnvelope =
                cbor2::from_slice(&bytes)
                    .map_err(|e| format!("decode StatelessVerificationEnvelope: {e}"))?;
            let tmpl = if let Some(path) = genesis_file {
                let mut validators = BTreeMap::new();
                for (key, addr) in parse_peers(&peers_spec)? {
                    let account =
                        derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, key.as_array(), 0);
                    if (dev && !addr.ip().is_loopback())
                        || validators.insert(key, account).is_some()
                    {
                        return Err("duplicate validator or invalid dev address".into());
                    }
                }
                load_signed_template(&path, &chain_id, validators, dev)?
            } else {
                if env.checkpoint_snapshot.threshold_accounting.signed_genesis
                    || !peers_spec.is_empty()
                {
                    return Err("signed replay requires --genesis, --chain-id and --peers".into());
                }
                GenesisTemplate::deterministic(
                    &env.checkpoint_snapshot.chain_id,
                    0x51AB_0050,
                    env.checkpoint_snapshot.genesis_unix_ms,
                    BTreeMap::new(),
                )
            };
            deterministic::Runner::default().start(|ctx| async move {
                let boot = tmpl.instantiate_chain(&env.checkpoint_snapshot)?;
                let mut validator =
                    rta_node::stateless_witness::StatelessWitnessValidator::open_simulation(
                        ctx.child("cli_stateless"),
                        "cli-stateless",
                        boot,
                        *env.initial_state_root,
                    )
                    .await?;
                let (_, rec) = validator
                    .verify_and_apply_canonical_with_detached_bundle(
                        &env.canonical_block,
                        &env.detached_witnesses,
                    )
                    .await?;
                Ok(serde_json::json!({
                    "verified": true,
                    "finalityVerified": false,
                    "height": rec.height,
                    "parentStateRootHex": hex::encode(*rec.parent_state_root),
                    "postStateRootHex": hex::encode(*rec.post_state_root),
                    "headerHashHex": hex::encode(*rec.header_hash),
                })
                .to_string())
            })
        })();
        match result {
            Ok(v) => println!("{v}"),
            Err(e) => {
                eprintln!("{e}");
                std::process::exit(1)
            }
        }
        return;
    }
    if stateless_validator {
        // After parsing, so that the order of the flags does not matter.
        index_scale = StateIndexScale::StandardP64k;
        page_cache_mb = page_cache_mb.min(64);
        app_cache_mb = app_cache_mb.clamp(16, 64);
    }
    if stateless_validator && archive_mode {
        eprintln!("error: --stateless-validator cannot be combined with --archive-mode");
        std::process::exit(2);
    }
    if stateless_validator && enable_collection_index {
        eprintln!("error: --stateless-validator cannot be combined with --enable-collection-index");
        std::process::exit(2);
    }
    if scrub_storage {
        let thread_count = std::num::NonZeroUsize::new(threads).expect("threads >= 1");
        let rayon = Rayon::new(ThreadPoolBuilder::new(thread_count)).unwrap_or_else(|e| {
            eprintln!("error: failed to initialize Rayon parallel strategy ({threads} threads): {e}");
            std::process::exit(1);
        });
        let storage_profile = StorageProfile::production_with_index_scale(
            page_cache_mb,
            archive_mode,
            threads,
            index_scale,
        )
        .with_collection_index(enable_collection_index);
        let data_dir_display = data_dir.display().to_string();
        let mtc_tile_dir = data_dir.join("mtc_tiles");
        let scrub_res: Result<String, String> = {
            #[cfg(target_os = "linux")]
            if use_iouring_runtime {
                let rt_cfg =
                    commonware_runtime::iouring::Config::default().with_storage_directory(data_dir);
                let runner = commonware_runtime::iouring::Runner::new(rt_cfg);
                runner.start(|context| {
                    run_offline_storage_scrub(
                        context,
                        rayon,
                        storage_profile,
                        mtc_tile_dir,
                        data_dir_display,
                        "iouring",
                    )
                })
            } else {
                let rt_cfg = cw_tokio::Config::default().with_storage_directory(data_dir);
                let runner = cw_tokio::Runner::new(rt_cfg);
                runner.start(|context| {
                    run_offline_storage_scrub(
                        context,
                        rayon,
                        storage_profile,
                        mtc_tile_dir,
                        data_dir_display,
                        "tokio",
                    )
                })
            }
            #[cfg(not(target_os = "linux"))]
            {
                let _ = use_iouring_runtime;
                let rt_cfg = cw_tokio::Config::default().with_storage_directory(data_dir);
                let runner = cw_tokio::Runner::new(rt_cfg);
                runner.start(|context| {
                    run_offline_storage_scrub(
                        context,
                        rayon,
                        storage_profile,
                        mtc_tile_dir,
                        data_dir_display,
                        "tokio",
                    )
                })
            }
        };
        match scrub_res {
            Ok(json_out) => {
                println!("{json_out}");
                return;
            }
            Err(e) => {
                eprintln!("error: storage integrity scrub failed: {e}");
                std::process::exit(1);
            }
        }
    }
    if seed_argument && !dev {
        eprintln!("--key-seed requires --dev. Supply RTA_VALIDATOR_SEED for a validator.");
        std::process::exit(2);
    }
    let seed = match key_seed_hex {
        Some(h) => parse_seed_hex(&Zeroizing::new(h)).unwrap_or_else(|e| {
            eprintln!("error: {e}");
            std::process::exit(2);
        }),
        None => {
            eprintln!("error: --key-seed <64-hex> (or RTA_VALIDATOR_SEED) is required");
            std::process::exit(2);
        }
    };

    let sk = MlDsa65PrivateKey::from_seed_bytes(*seed);
    let pk = sk.public_key();
    let acct = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, pk.as_array(), 0);

    if print_pubkey && peers_spec.is_empty() {
        println!("account_id={acct}");
        println!("ml_dsa_65_pk_hex={}", hex::encode(pk.as_array()));
        return;
    }

    let thread_count = std::num::NonZeroUsize::new(threads).expect("threads >= 1");
    let rayon = Rayon::new(ThreadPoolBuilder::new(thread_count)).unwrap_or_else(|e| {
        eprintln!("error: failed to initialize Rayon parallel strategy ({threads} threads): {e}");
        std::process::exit(1);
    });

    let mut peers_list = parse_peers(&peers_spec).unwrap_or_else(|e| {
        eprintln!("error: {e}");
        std::process::exit(2);
    });
    if !peers_list.iter().any(|(p, _)| p == &pk) {
        peers_list.push((pk.clone(), p2p_bind));
    }

    let participants: Set<MlDsa65PublicKey> = peers_list
        .iter()
        .map(|(p, _)| p.clone())
        .try_collect()
        .unwrap_or_else(|e| {
            eprintln!("error: duplicate peer public keys: {e}");
            std::process::exit(2);
        });
    let local_idx = participants
        .iter()
        .position(|p| p == &pk)
        .expect("local peer") as u32;
    let wots_seed = || {
        let raw = Zeroizing::new(std::env::var("RTA_LANDMARK_WOTS_SEED").unwrap_or_default());
        parse_seed_hex(&raw).unwrap_or_else(|_| {
            eprintln!("expected a dedicated 32-byte RTA_LANDMARK_WOTS_SEED in hex");
            std::process::exit(2)
        })
    };
    if print_pubkey {
        println!("account_id={acct}");
        println!("ml_dsa_65_pk_hex={}", hex::encode(pk.as_array()));
        if std::env::var_os("RTA_LANDMARK_WOTS_SEED").is_some() {
            let tree = rta_zk::ValidatorWotsEpochTree::build_from_seed(
                &wots_seed(),
                local_idx,
                epoch,
                rta_zk::WOTS_SLOT_TREE_DEPTH,
            )
            .expect("valid WOTS tree depth");
            println!("validator_index={local_idx}");
            println!("wots_epoch_root_hex={}", hex::encode(tree.wots_epoch_root));
        }
        return;
    }
    hardening.emit_stderr_warnings("rta-validator", false, true);
    let peer_map: Map<MlDsa65PublicKey, Address> = peers_list
        .iter()
        .map(|(p, a)| (p.clone(), (*a).into()))
        .collect::<Vec<_>>()
        .try_into()
        .unwrap_or_else(|e| {
            eprintln!("error: peer map build failed: {e}");
            std::process::exit(2);
        });

    let mut val_accts: BTreeMap<MlDsa65PublicKey, AccountId> = BTreeMap::new();
    for p in participants.iter() {
        val_accts.insert(
            p.clone(),
            derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, p.as_array(), 0),
        );
    }

    if dev {
        if !p2p_bind.ip().is_loopback()
            || !rpc_bind.ip().is_loopback()
            || peers_list.iter().any(|(_, addr)| !addr.ip().is_loopback())
        {
            eprintln!("dev genesis requires loopback addresses");
            std::process::exit(2);
        }
    }
    if target_gas_per_window.is_some() && (!dev || genesis_file.is_some()) {
        eprintln!(
            "error: --target-gas-per-window is only valid with --dev when --genesis is omitted \
             (set target_gas_per_window on signed genesis snapshots via `rta-cli genesis set-target-gas`)"
        );
        std::process::exit(2);
    }
    let (template, genesis_chain) = if dev && genesis_file.is_none() {
        let mut template = GenesisTemplate::deterministic(
            &chain_id,
            0x51AB_0050,
            1_750_000_000_000,
            val_accts.clone(),
        );
        if let Some(target_gas) = target_gas_per_window {
            template
                .genesis_snapshot
                .set_target_gas_per_window(target_gas)
                .unwrap_or_else(|e| {
                    eprintln!("error: {e}");
                    std::process::exit(2);
                });
        }
        let mut genesis_chain = template
            .instantiate_chain(&template.genesis_snapshot)
            .expect("instantiate genesis chain");
        for (i, p) in participants.iter().enumerate() {
            let v_acct = val_accts[p];
            genesis_chain
                .apply_system_op(SystemOp::RegisterAccount {
                    account: v_acct,
                    add_bond_urta: 1_000 * MICRO_RTA,
                    add_liquid_urta: 50 * MICRO_RTA,
                    credential: PasskeyCredential {
                        webauthn_rp_id_sha256: None,
                        cred_id: format!("val-{i}"),
                        alg: CosePasskeyAlg::MlDsa65PostQuantum,
                        public_key_bytes: p.as_array().to_vec().into(),
                    },
                    derivation_nonce: 0,
                    pq_lock: true,
                })
                .expect("register genesis validator");
        }
        template.set_genesis_state_from_chain(&mut genesis_chain);
        (template, genesis_chain)
    } else if let Some(path) = genesis_file {
        let template = load_signed_template(&path, &chain_id, val_accts, dev).unwrap_or_else(|e| {
            eprintln!("invalid validator genesis: {e}");
            std::process::exit(2)
        });
        let chain = template
            .instantiate_chain(&template.genesis_snapshot)
            .expect("validated genesis");
        (template, chain)
    } else {
        eprintln!("choose a signed --genesis file or the isolated --dev mode");
        std::process::exit(2)
    };
    let landmark_cfg = template.landmark_wots().map(|(signed_epoch, roots)| {
        LandmarkWotsNodeConfig::build_for_epoch(
            local_idx,
            *signed_epoch,
            *wots_seed(),
            roots.iter().map(|root| **root).collect(),
            rta_core::committee::bft_quorum(participants.len()) as u32,
        )
        .unwrap_or_else(|e| {
            eprintln!("invalid validator WOTS configuration: {e}");
            std::process::exit(2)
        })
    });
    let genesis_digest = template.genesis_digest();
    let genesis_digest_bytes: [u8; 32] = genesis_digest
        .as_ref()
        .try_into()
        .expect("32-byte genesis digest");

    let epoch_start = template.epoch_start(epoch).unwrap_or_else(|e| {
        eprintln!("error: {e}");
        std::process::exit(2)
    });
    // Refuse foreign directories before Commonware initializes any partitions.
    if let Err(error) =
        rta_node::genesis::bind_validator_directory(&data_dir, genesis_digest_bytes, pk.as_array())
    {
        eprintln!("error: {error}");
        std::process::exit(1);
    }
    // Compare the vote keystore's sequence number with the chain directory's, so that a validator
    // halts instead of voting twice after one of the two was restored from a snapshot or wiped.
    // For the whole data_dir that only works if `RTA_VOTE_KEYSTORE_DIR` names another volume. The
    // committer task advances the opened store's checkpoints on L1 landmark boundaries.
    if !dev {
        let configured_key_dir = std::env::var("RTA_VOTE_KEYSTORE_DIR")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);
        let shares_data_dir = match &configured_key_dir {
            None => true,
            Some(kd) => {
                let canon_data = std::fs::canonicalize(&data_dir).unwrap_or_else(|_| data_dir.clone());
                let canon_kd = std::fs::canonicalize(kd).unwrap_or_else(|_| kd.clone());
                canon_kd.starts_with(&canon_data)
            }
        };
        if shares_data_dir {
            eprintln!(
                "WARN: RTA_VOTE_KEYSTORE_DIR is not set outside --data-dir ({}); \
                 point RTA_VOTE_KEYSTORE_DIR at a separate volume so whole-directory snapshot restores or wipes are detected",
                data_dir.display()
            );
        }
    }
    let vote_keystore = match rta_node::term_keys::verify_validator_startup_rollback(
        &data_dir,
        &template.chain_id,
        genesis_digest_bytes,
        &sk,
    ) {
        Ok(store) => store,
        Err(error) => {
            eprintln!("error: {error}");
            std::process::exit(1);
        }
    };
    let scheme = MlDsa65SimplexScheme::signer(
        &template.chain_id,
        participants.clone(),
        sk.clone(),
    )
    .expect("local validator key must be in participant set")
    .with_epoch_start(&epoch_start);

    let state = Arc::new(Mutex::new(ConsensusState::new(
        template.clone(),
        scheme.clone(),
    )));
    {
        let mut st = state.lock().unwrap();
        st.set_validator_epoch(epoch);
        st.set_wall_clock(rta_core::clock::monotonic_unix_now_ms);
        st.set_rpc_ready(false);
    }

    let (archive_tx, archive_rx) = futures::channel::mpsc::unbounded();
    let rpc_handle = spawn_validator_rpc_server(
        rpc_bind,
        Arc::clone(&state),
        pk.clone(),
        Some(archive_tx.clone()),
    )
    .unwrap_or_else(|e| {
        eprintln!("error: failed to bind validator RPC: {e}");
        std::process::exit(1);
    });

    let storage_profile = StorageProfile::production_with_index_scale(
        page_cache_mb,
        archive_mode,
        threads,
        index_scale,
    )
    .with_collection_index(enable_collection_index);
    println!(
        "rta-validator {} starting | account={} | p2p={} | rpc={} | peers={} | threads={} | page_cache_mb={} | app_cache_mb={} | archive_mode={} | collection_index={} | stateless_mode={} | data_dir={}",
        env!("CARGO_PKG_VERSION"),
        acct,
        p2p_bind,
        rpc_handle.local_addr,
        participants.len(),
        threads,
        storage_profile.effective_page_cache_mb(),
        app_cache_mb,
        archive_mode,
        enable_collection_index,
        stateless_validator,
        data_dir.display(),
    );

    let allow_private_ips = allow_private_ips_flag
        || !IpAddrExt::is_global(&p2p_bind.ip())
        || peers_list
            .iter()
            .any(|(_, addr)| !IpAddrExt::is_global(&addr.ip()));
    let data_dir_display = data_dir.display().to_string();
    let runtime_args = ValidatorRuntimeArgs {
        sk,
        dev,
        allow_private_ips,
        p2p_bind,
        participants_len: participants.len(),
        peer_map,
        data_dir_display,
        rayon,
        storage_profile,
        mtc_trust,
        genesis_digest_bytes,
        genesis_chain,
        template,
        state,
        app_cache_mb,
        epoch,
        epoch_start,
        archive_tx,
        archive_rx,
        landmark_cfg,
        scheme,
        vote_keystore,
    };
    #[cfg(target_os = "linux")]
    if use_iouring_runtime {
        println!("[rta-validator] Linux io_uring runtime selected (--runtime iouring)");
        let rt_cfg = commonware_runtime::iouring::Config::default().with_storage_directory(data_dir);
        let runner = commonware_runtime::iouring::Runner::new(rt_cfg);
        runner.start(|context| run_validator_runtime(context, runtime_args));
        return;
    }
    #[cfg(not(target_os = "linux"))]
    let _ = use_iouring_runtime;
    let rt_cfg = cw_tokio::Config::default().with_storage_directory(data_dir);
    let runner = cw_tokio::Runner::new(rt_cfg);
    runner.start(|context| run_validator_runtime(context, runtime_args));
}

struct ValidatorRuntimeArgs {
    sk: MlDsa65PrivateKey,
    dev: bool,
    allow_private_ips: bool,
    p2p_bind: SocketAddr,
    participants_len: usize,
    peer_map: Map<MlDsa65PublicKey, Address>,
    data_dir_display: String,
    rayon: Rayon,
    storage_profile: StorageProfile,
    mtc_trust: BTreeMap<
        rta_core::mtc_plants::MtcCaTrack,
        (
            rta_core::mtc_plants::MtcVerifierContext,
            rta_node::storage_engine::MtcValidatorLandmarkPolicy,
        ),
    >,
    genesis_digest_bytes: [u8; 32],
    genesis_chain: Box<rta_core::chain_kernel::Chain>,
    template: GenesisTemplate,
    state: Arc<Mutex<ConsensusState>>,
    app_cache_mb: usize,
    epoch: u64,
    epoch_start: rta_node::genesis::EpochStart,
    archive_tx: rta_node::consensus_node::ArchiveSender,
    archive_rx: futures::channel::mpsc::UnboundedReceiver<rta_node::consensus_node::ArchiveRequest>,
    landmark_cfg: Option<LandmarkWotsNodeConfig>,
    scheme: MlDsa65SimplexScheme,
    vote_keystore: rta_node::term_keys::TermVoteKeyStore,
}

async fn run_offline_storage_scrub<E>(
    context: E,
    rayon: Rayon,
    storage_profile: StorageProfile,
    mtc_tile_dir: PathBuf,
    data_dir_display: String,
    runtime_name: &'static str,
) -> Result<String, String>
where
    E: Spawner + Supervisor + Clock + Storage + Metrics + Send + Sync + 'static,
{
    let store = StorageEngine::open_with_mtc_dir(
        context.child("scrub_store"),
        "rta-validator",
        rayon,
        storage_profile,
        Some(mtc_tile_dir),
    )
    .await
    .map_err(|e| format!("open StorageEngine in {data_dir_display}: {e}"))?;
    let report = store.scrub_storage_integrity_with_options(64, true).await?;
    let (height, state_root_hex) = match store.commit_anchor() {
        Some(a) => (a.height, hex::encode(*a.state_root)),
        None => (0, hex::encode(store.state_root())),
    };
    serde_json::to_string_pretty(&serde_json::json!({
        "status": "ok",
        "runtime": runtime_name,
        "dataDir": data_dir_display,
        "committedHeight": height,
        "stateRootHex": state_root_hex,
        "activeStateEntries": report.active_state_entries,
        "verifiedStateProofs": report.verified_state_proofs,
        "verifiedArchiveBlocks": report.verified_archive_blocks,
        "verifiedHeaderTiles": report.verified_header_tiles,
        "verifiedBlobTiles": report.verified_blob_tiles,
        "verifiedMtcTiles": report.verified_mtc_tiles,
    }))
    .map_err(|e| e.to_string())
}

async fn run_validator_runtime<E>(context: E, args: ValidatorRuntimeArgs)
where
    E: Spawner
        + Supervisor
        + Clock
        + Network
        + Resolver
        + Storage
        + Metrics
        + CryptoRng
        + Send
        + Sync
        + 'static,
{
    let ValidatorRuntimeArgs {
        sk,
        dev,
        allow_private_ips,
        p2p_bind,
        participants_len,
        peer_map,
        data_dir_display,
        rayon,
        storage_profile,
        mtc_trust,
        genesis_digest_bytes,
        genesis_chain,
        template,
        state,
        app_cache_mb,
        epoch,
        epoch_start,
        archive_tx,
        archive_rx,
        landmark_cfg,
        scheme,
        vote_keystore,
    } = args;
    {
        let p2p_cfg = if dev {
            LookupConfig::local(
                clockless_pq_iso_upgrader(sk),
                b"RTA-P2P-VALIDATOR-V21",
                p2p_bind,
                NZUsize!(participants_len.max(4)),
                4 * 1024 * 1024,
                NZUsize!(256),
            )
        } else {
            let mut cfg = LookupConfig::recommended(
                clockless_pq_iso_upgrader(sk),
                b"RTA-P2P-VALIDATOR-V21",
                p2p_bind,
                NZUsize!(participants_len.max(4)),
                4 * 1024 * 1024,
                NZUsize!(256),
            );
            if allow_private_ips {
                cfg.allow_private_ips = true;
            }
            cfg
        };
        let (mut p2p_net, mut oracle) = LookupNetwork::new(context.child("p2p"), p2p_cfg);
        oracle.track(0, peer_map);

        let quota = Quota::per_second(NZU32!(500));
        let votes = p2p_net.register(CH_CONSENSUS_VOTES, quota);
        let certs = p2p_net.register(CH_CONSENSUS_CERTS, quota);
        let resolver = p2p_net.register(CH_CONSENSUS_RESOLVER, quota);
        let (bf_tx, bf_rx) = p2p_net.register(CH_BACKFILL, quota);
        // Reserve auxiliary protocol channels on the same authenticated PQ-hybrid transport.
        let _dacme = p2p_net.register(CH_DACME, quota);
        let _reshare = p2p_net.register(CH_RESHARE, quota);
        let _signing = p2p_net.register(CH_SIGNING, quota);
        let _mpc = p2p_net.register(CH_MPC_OFFLINE, quota);
        let _tkd = p2p_net.register(CH_TKD, quota);
        let (mb_tx, mb_rx) = p2p_net.register(CH_MEMPOOL_BATCH, quota);
        let (wots_tx, wots_rx) = p2p_net.register(CH_LANDMARK_WOTS, quota);

        let mtc_tile_dir = std::path::PathBuf::from(&data_dir_display).join("mtc_tiles");
        let mut store = StorageEngine::open_with_mtc_dir(
            context.child("store"),
            "rta-validator",
            rayon.clone(),
            storage_profile,
            Some(mtc_tile_dir),
        )
        .await
        .unwrap_or_else(|e| {
            eprintln!("error: failed to open StorageEngine in {data_dir_display}: {e}");
            std::process::exit(1);
        });

        for (ctx, lm_policy) in mtc_trust.into_values() {
            store.pin_mtc_cosigners_with_policy(ctx, lm_policy);
        }
        store.check_genesis(&genesis_digest_bytes,&genesis_chain.export_genesis_static_anchor())
            .unwrap_or_else(|e|{eprintln!("refusing validator directory: {e}");std::process::exit(1)});
        let mut restored_chain = template
            .instantiate_chain(&template.genesis_snapshot)
            .expect("instantiate base chain for cold-boot recovery");
        state.lock().unwrap().on_durable_upgrade(stop_for_upgrade);
        let app_cache_bytes = app_cache_mb.saturating_mul(1024 * 1024);
        let recovered = if app_cache_bytes > 0 {
            match store
                .restore_chain_paged(&mut restored_chain, app_cache_bytes, true, false)
                .await
            {
                Ok((Some(anchor), _)) => Ok(Some(anchor)),
                Ok((None, _)) => {
                    store
                        .seed_genesis_if_empty(&genesis_chain, genesis_digest_bytes)
                        .await
                        .unwrap_or_else(|e| {
                            eprintln!("error: failed to seed genesis state into StorageEngine: {e}");
                            std::process::exit(1);
                        });
                    store
                        .restore_chain_paged(&mut restored_chain, app_cache_bytes, true, false)
                        .await
                        .map(|(a, _)| a)
                }
                Err(e) => Err(e),
            }
        } else {
            store.restore_chain_state(&mut restored_chain).await
        };
        match recovered {
            Ok(Some(anchor)) => {
                if anchor.height > 0 {
                    if let Some(id) = restored_chain.records_economics().and_then(|q| {
                        q.required_halt(anchor.height, restored_chain.last_block_timestamp_ms)
                    }) {
                        if let Err(e) = store.flush_head().await {
                            eprintln!("Failed to sync restored upgrade boundary: {e}");
                            std::process::exit(1);
                        }
                        stop_for_upgrade(id);
                    }
                    println!(
                        "rta-validator recovered StorageEngine state at height #{} | state_root={} | paged={}",
                        anchor.height,
                        hex::encode(*anchor.state_root),
                        app_cache_bytes > 0,
                    );
                }
                let mut st = state.lock().unwrap();
                st.restore_checkpoint_chain(
                    Sha256Digest::from(*anchor.simplex_digest),
                    restored_chain,
                );
                if anchor.height > 0 {
                    st.set_last_storage_commit(rta_node::storage_engine::StorageCommitSummary {
                        height: anchor.height,
                        state_root: Sha256Digest::from(*anchor.state_root),
                        block_mmb_root: Sha256Digest::from(*anchor.block_mmb_root),
                        block_mmb_leaves: anchor.block_mmb_leaves,
                        ct_mmb_root: Sha256Digest::from(*anchor.ct_mmb_root),
                        ct_mmb_leaves: anchor.ct_mmb_leaves,
                    });
                }
            }
            Ok(None) => {
                store
                    .seed_genesis_if_empty(&genesis_chain, genesis_digest_bytes)
                    .await
                    .unwrap_or_else(|e| {
                        eprintln!("error: failed to seed genesis state into StorageEngine: {e}");
                        std::process::exit(1);
                    });
            }
            Err(e) => {
                eprintln!(
                    "error: failed to restore StorageEngine from {data_dir_display} (corrupt or incompatible storage, preserve the original directory for investigation): {e}"
                );
                std::process::exit(1);
            }
        }

        if let Err(e) = store.check_epoch_start(&epoch_start).await {
            eprintln!("refusing to start Simplex epoch {epoch}: {e}");
            std::process::exit(1);
        }
        let pending_blocks = store.take_pending_blocks();

        let committer = spawn_qmdb_committer_with_rollback_guard(
            context.child("committer"),
            store,
            Arc::clone(&state),
            archive_rx,
            vote_keystore,
        );
        let signed = {
            let st = state.lock().unwrap();
            st.set_rpc_ready(true);
            st.is_signed_genesis()
        };
        if let Some(cfg) = landmark_cfg {
            spawn_landmark_wots_actor(
                context.child("landmark_wots"),
                cfg,
                Arc::clone(&state),
                archive_tx.clone(),
                wots_tx,
                wots_rx,
            );
        }
        let automaton = SimplexAutomaton::new(Arc::clone(&state), bf_tx, Some(archive_tx))
            .with_slot_timer(context.child("slot_timer"));
        automaton.restore_pending_blocks(pending_blocks).await;
        let backfill = spawn_backfill_actor(context.child("backfill"), automaton.clone(), bf_rx);
        let micro_batch = spawn_micro_batch_actor(
            context.child("micro_batch"),
            Arc::clone(&state),
            mb_tx,
            mb_rx,
        );

        let mut timing = SimplexTimingConfig::default();
        timing.epoch = epoch;
        if signed{
            timing.leader_timeout=std::time::Duration::from_secs(4);
            timing.certification_timeout=std::time::Duration::from_secs(6);
            timing.skip_timeout=std::time::Duration::from_secs(12);
        }

        let p2p_handle = p2p_net.start();
        let simplex_page_cache = CacheRef::new(
            commonware_runtime::buffer::paged::page_size(16_384),
            NZUsize!(256),
        );
        let engine_handle = start_simplex_engine_with_strategy(
            context.child("simplex"),
            format!("rta-simplex-epoch-{epoch}"),
            scheme,
            rayon,
            simplex_page_cache,
            oracle,
            automaton,
            Sha256Digest::from(*epoch_start.digest),
            &timing,
            votes,
            certs,
            resolver,
        );

        let stopped = first_to_stop(vec![
            ("storage", committer),
            ("block exchange", backfill),
            ("micro-batch", micro_batch),
            ("network", p2p_handle),
            ("consensus", engine_handle),
        ])
        .await;
        eprintln!(
            "FATAL: the {stopped} task stopped, so the validator exits. Check the disk and the messages above. After a restart it continues from what is on disk."
        );
        std::process::exit(1);
    }
}
