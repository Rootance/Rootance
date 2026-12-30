//! Reproducible 100k / 1M Verifiable-Records Storage Benchmark (`rta-node`).
//!
//! Measures the exact six storage metrics highlighted during pre-testnet review on a real
//! disk-backed Commonware `tokio::Runner` (`StorageEngine` + `StateDb` + `ExternalValueStore`
//! + `PersistedPagedCoreIndex`):
//! 1. Resident memory (`RSS` MiB before/after bulk ingest & after cold paged restart);
//! 2. Cold paged restart latency (`StorageEngine::open` + `restore_chain_paged` + `ChainAuthSnapshot`);
//! 3. Cold read latency `P50 / P95 / P99` (µs) & Commonware blob reads comparing
//!    `get_raw_states_batch` vs `get_authenticated_states_batch` (both existing & nonexistent keys);
//! 4. Steady-state per-block disk reads & prefetch/commit latencies under mixed cold RMW blocks;
//! 5. Generational `ExternalValueStore` GC write amplification factor (`WAF`) & physical space reclamation;
//! 6. Disk footprint breakdown across `StateDb`, `ExternalValueStore`, and archives/indexes.
//!
//! Safe for 16 GB development hosts:
//! ```bash
//! CARGO_BUILD_JOBS=2 RAYON_NUM_THREADS=2 cargo run --profile ci -p rta-node --example storage_scale_bench -- --records 100000
//! CARGO_BUILD_JOBS=2 RAYON_NUM_THREADS=2 cargo run --profile ci -p rta-node --example storage_scale_bench -- --records 1000000
//! ```

use commonware_parallel::{rayon::ThreadPoolBuilder, Rayon};
use commonware_runtime::{
    tokio as cw_tokio, Metrics as _, Runner as _, Supervisor as _,
};
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen, SerDes};
use rta_core::{
    account_id::{derive_account_id, AccountId},
    chain_kernel::{Chain, ChainAuthSnapshot, CosePasskeyAlg, PasskeyCredential, MICRO_RTA},
    records::{
        app_record_state_key, AppRecordValueWire, AppStateRecord, AppValue, NamespaceOwner,
        RecordLifecycleStatus, ScalarAttr, FORMAL_SLOT,
    },
    state_delta::PreCommitDeltaHints,
    system_ops::SystemOp,
};
use rta_node::{
    consensus_node::GenesisTemplate,
    storage_engine::{
        FinalizedBlockArchive, StateIndexScale, StorageEngine, StorageProfile,
    },
};
use serde_bytes::{ByteArray, ByteBuf};
use std::{
    collections::BTreeMap,
    num::NonZeroUsize,
    path::{Path, PathBuf},
    process::Command,
    time::Instant,
};

#[derive(Clone, Debug)]
struct BenchArgs {
    records: usize,
    payload_bytes: usize,
    batch_size: usize,
    page_cache_mb: usize,
    app_cache_mb: usize,
    index_scale: StateIndexScale,
    threads: usize,
    read_samples: usize,
    mixed_blocks: usize,
    mixed_reads_per_block: usize,
    mixed_updates_per_block: usize,
    gc_overwrites: usize,
    data_dir: Option<PathBuf>,
    keep_dir: bool,
}

impl Default for BenchArgs {
    fn default() -> Self {
        Self {
            records: 100_000,
            payload_bytes: 256,
            batch_size: 2_500,
            page_cache_mb: 64,
            app_cache_mb: 32,
            index_scale: StateIndexScale::StandardP64k,
            threads: 2,
            read_samples: 512,
            mixed_blocks: 16,
            mixed_reads_per_block: 32,
            mixed_updates_per_block: 64,
            gc_overwrites: 20_000,
            data_dir: None,
            keep_dir: false,
        }
    }
}

fn parse_args() -> Result<BenchArgs, String> {
    let mut out = BenchArgs::default();
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let mut i = 0;
    while i < argv.len() {
        match argv[i].as_str() {
            "--records" => {
                i += 1;
                out.records = argv
                    .get(i)
                    .ok_or("missing --records value")?
                    .parse()
                    .map_err(|e| format!("invalid --records: {e}"))?;
            }
            "--payload-bytes" => {
                i += 1;
                out.payload_bytes = argv
                    .get(i)
                    .ok_or("missing --payload-bytes value")?
                    .parse()
                    .map_err(|e| format!("invalid --payload-bytes: {e}"))?;
            }
            "--batch-size" => {
                i += 1;
                out.batch_size = argv
                    .get(i)
                    .ok_or("missing --batch-size value")?
                    .parse()
                    .map_err(|e| format!("invalid --batch-size: {e}"))?;
            }
            "--page-cache-mb" => {
                i += 1;
                out.page_cache_mb = argv
                    .get(i)
                    .ok_or("missing --page-cache-mb value")?
                    .parse()
                    .map_err(|e| format!("invalid --page-cache-mb: {e}"))?;
            }
            "--app-cache-mb" => {
                i += 1;
                out.app_cache_mb = argv
                    .get(i)
                    .ok_or("missing --app-cache-mb value")?
                    .parse()
                    .map_err(|e| format!("invalid --app-cache-mb: {e}"))?;
            }
            "--index-scale" => {
                i += 1;
                out.index_scale = match argv
                    .get(i)
                    .ok_or("missing --index-scale value")?
                    .as_str()
                {
                    "standard" => StateIndexScale::StandardP64k,
                    "billion" => StateIndexScale::TenBillionP16m,
                    other => return Err(format!("unknown --index-scale '{other}' (use standard|billion)")),
                };
            }
            "--threads" => {
                i += 1;
                out.threads = argv
                    .get(i)
                    .ok_or("missing --threads value")?
                    .parse()
                    .map_err(|e| format!("invalid --threads: {e}"))?;
            }
            "--read-samples" => {
                i += 1;
                out.read_samples = argv
                    .get(i)
                    .ok_or("missing --read-samples value")?
                    .parse()
                    .map_err(|e| format!("invalid --read-samples: {e}"))?;
            }
            "--mixed-blocks" => {
                i += 1;
                out.mixed_blocks = argv
                    .get(i)
                    .ok_or("missing --mixed-blocks value")?
                    .parse()
                    .map_err(|e| format!("invalid --mixed-blocks: {e}"))?;
            }
            "--gc-overwrites" => {
                i += 1;
                out.gc_overwrites = argv
                    .get(i)
                    .ok_or("missing --gc-overwrites value")?
                    .parse()
                    .map_err(|e| format!("invalid --gc-overwrites: {e}"))?;
            }
            "--data-dir" => {
                i += 1;
                out.data_dir = Some(PathBuf::from(
                    argv.get(i).ok_or("missing --data-dir value")?,
                ));
            }
            "--keep-dir" => {
                out.keep_dir = true;
            }
            "-h" | "--help" => {
                println!(
                    "Usage: storage_scale_bench [--records N] [--payload-bytes B] [--batch-size K] \\\n  \
                     [--page-cache-mb MB] [--app-cache-mb MB] [--index-scale standard|billion] \\\n  \
                     [--threads T] [--read-samples S] [--mixed-blocks M] [--gc-overwrites G] \\\n  \
                     [--data-dir PATH] [--keep-dir]"
                );
                std::process::exit(0);
            }
            other => return Err(format!("unknown argument: {other}")),
        }
        i += 1;
    }
    if out.records == 0 || out.batch_size == 0 || out.threads == 0 {
        return Err("--records, --batch-size, and --threads must be >= 1".into());
    }
    Ok(out)
}

fn current_rss_mib() -> f64 {
    if let Ok(statm) = std::fs::read_to_string("/proc/self/statm") {
        if let Some(pages_str) = statm.split_whitespace().nth(1) {
            if let Ok(pages) = pages_str.parse::<u64>() {
                return (pages as f64 * 4096.0) / (1024.0 * 1024.0);
            }
        }
    }
    let pid = std::process::id().to_string();
    if let Ok(out) = Command::new("ps").args(["-o", "rss=", "-p", &pid]).output() {
        if let Ok(s) = String::from_utf8(out.stdout) {
            if let Ok(kib) = s.trim().parse::<u64>() {
                return kib as f64 / 1024.0;
            }
        }
    }
    0.0
}

#[derive(Default, Clone, Copy, Debug)]
struct DiskBreakdown {
    total_bytes: u64,
    state_db_bytes: u64,
    value_store_bytes: u64,
    archive_and_index_bytes: u64,
}

fn measure_disk_breakdown(dir: &Path) -> DiskBreakdown {
    fn walk(p: &Path, acc: &mut DiskBreakdown, top_name: Option<&str>) {
        let Ok(rd) = std::fs::read_dir(p) else {
            return;
        };
        for entry in rd.flatten() {
            let path = entry.path();
            let name = entry.file_name();
            let name_s = name.to_string_lossy();
            let cat = top_name.unwrap_or(&name_s);
            if let Ok(md) = entry.metadata() {
                if md.is_dir() {
                    walk(&path, acc, Some(cat));
                } else {
                    let len = md.len();
                    acc.total_bytes += len;
                    if cat.contains("val-imm-") || cat.contains("val-mut-") {
                        acc.value_store_bytes += len;
                    } else if cat.contains("state-") {
                        acc.state_db_bytes += len;
                    } else {
                        acc.archive_and_index_bytes += len;
                    }
                }
            }
        }
    }
    let mut b = DiskBreakdown::default();
    walk(dir, &mut b, None);
    b
}

/// Parses Commonware runtime Prometheus text counters (`blob_reads` / `reads` / `buffer_pool`).
fn sum_metric_lines(encoded: &str, needle: &str) -> u64 {
    let mut sum = 0u64;
    for line in encoded.lines() {
        if line.starts_with('#') || !line.contains(needle) {
            continue;
        }
        if let Some(val_str) = line.split_whitespace().last() {
            if let Ok(v) = val_str.parse::<u64>() {
                sum = sum.saturating_add(v);
            }
        }
    }
    sum
}

fn percentile_us(sorted_ns: &[u128], pct: f64) -> f64 {
    if sorted_ns.is_empty() {
        return 0.0;
    }
    let idx = (((sorted_ns.len() - 1) as f64) * pct).round() as usize;
    sorted_ns[idx.min(sorted_ns.len() - 1)] as f64 / 1_000.0
}

fn make_record_key(idx: usize) -> [u8; 8] {
    (idx as u64).to_be_bytes()
}

fn make_app_record(
    ns_owner: &NamespaceOwner,
    slug: &str,
    idx: usize,
    seq_no: u64,
    height: u64,
    ts_ms: u64,
    payload_bytes: usize,
) -> ([u8; 32], AppValue, usize, u64) {
    let rk = make_record_key(idx);
    let state_key = app_record_state_key(ns_owner, slug, FORMAL_SLOT, &rk).expect("state key");
    let mut body = vec![0u8; payload_bytes];
    let seed = ((idx as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15)) ^ seq_no.rotate_left(17);
    for (ci, chunk) in body.chunks_mut(8).enumerate() {
        let word = seed.wrapping_add(ci as u64).to_le_bytes();
        chunk.copy_from_slice(&word[..chunk.len()]);
    }
    let rec = AppStateRecord {
        schema_id: ByteArray::new([0xA5; 32]),
        seq_no,
        status: RecordLifecycleStatus::Active,
        updated_at_unix_ms: ts_ms,
        updated_at_height: height,
        updated_at_tx_idx: 0,
        expires_at_unix_ms: 0,
        attrs: vec![ScalarAttr::Uint64 { val: idx as u64 }],
        body: ByteBuf::from(body),
        locked_bond_gas: 0,
        bond_payer: None,
        revocable: false,
        module_role: None,
        storage_bytes_per_gas: 0,
    };
    let mut val = AppValue::Record(AppRecordValueWire::new(
        ns_owner.clone(),
        slug.to_string(),
        FORMAL_SLOT,
        ByteBuf::from(rk.to_vec()),
        rec,
        1,
    ));
    let bond = val.required_bond().expect("required_bond");
    if let AppValue::Record(ref mut w) = val {
        w.record.locked_bond_gas = bond;
    }
    let wlen = val.wire_len().unwrap_or(payload_bytes + 64);
    (state_key, val, wlen, bond)
}

fn build_boot_chain(owner: AccountId, owner_pk: Vec<u8>) -> Box<Chain> {
    let tmpl = GenesisTemplate::deterministic(
        "rta-storage-bench",
        0x51AB_BE4C,
        1_750_000_000_000,
        BTreeMap::new(),
    );
    let mut chain = tmpl
        .instantiate_chain(&tmpl.genesis_snapshot)
        .expect("instantiate deterministic genesis chain");
    chain
        .apply_system_op(SystemOp::RegisterAccount {
            account: owner,
            credential: PasskeyCredential {
                webauthn_rp_id_sha256: None,
                cred_id: "bench-0".into(),
                alg: CosePasskeyAlg::MlDsa65PostQuantum,
                public_key_bytes: owner_pk.into(),
            },
            derivation_nonce: 0,
            pq_lock: true,
            add_bond_urta: 0,
            add_liquid_urta: 1_000_000 * MICRO_RTA,
        })
        .expect("register bench owner");
    chain.clear_genesis_system_ops();
    let mut snap = chain.export_ledger_snapshot();
    snap.schedule_records(1).expect("schedule records");
    snap.schedule_records_q1(1).expect("schedule q1");
    chain.restore_ledger_snapshot(snap).expect("restore snap");
    chain
}

fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = x;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

fn main() {
    let args = parse_args().unwrap_or_else(|e| {
        eprintln!("error: {e}");
        std::process::exit(2);
    });
    let auto_dir = args.data_dir.is_none();
    let data_dir = args.data_dir.clone().unwrap_or_else(|| {
        std::env::temp_dir().join(format!(
            "rta_storage_scale_bench_{}_{}",
            args.records,
            std::process::id()
        ))
    });
    if auto_dir && data_dir.exists() {
        let _ = std::fs::remove_dir_all(&data_dir);
    }
    std::fs::create_dir_all(&data_dir).expect("create benchmark data_dir");

    let (pk, _) = ml_dsa_65::KG::keygen_from_seed(&[0x42; 32]);
    let pk_bytes = pk.into_bytes().to_vec();
    let owner = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, &pk_bytes, 0);
    let ns_owner = NamespaceOwner::Account {
        owner_account: owner,
    };
    let slug = "bench-records";
    let proposer = AccountId::GATEWAY_PROPOSER;
    let gen_digest = [0xBE; 32];

    let thread_count = NonZeroUsize::new(args.threads).expect("threads >= 1");
    let rayon = Rayon::new(ThreadPoolBuilder::new(thread_count)).expect("init Rayon");
    let profile = StorageProfile::production_with_index_scale(
        args.page_cache_mb,
        false,
        args.threads,
        args.index_scale,
    );

    let rss_start = current_rss_mib();
    println!(
        "=== Rootance Storage Scale Benchmark ===\n\
         records={} | payload_bytes={} | batch_size={} | page_cache_mb={} | app_cache_mb={} | \
         index_scale={:?} | threads={} | rss_init_mib={:.1}\n\
         data_dir={}",
        args.records,
        args.payload_bytes,
        args.batch_size,
        args.page_cache_mb,
        args.app_cache_mb,
        args.index_scale,
        args.threads,
        rss_start,
        data_dir.display()
    );

    let rt_cfg = cw_tokio::Config::default()
        .with_worker_threads(thread_count)
        .with_storage_directory(data_dir.clone());
    let runner = cw_tokio::Runner::new(rt_cfg);

    runner.start(|context| {
        let pk_bytes = pk_bytes.clone();
        let ns_owner = ns_owner.clone();
        let data_dir = data_dir.clone();
        let args = args.clone();
        async move {
            let mut chain = build_boot_chain(owner, pk_bytes.clone());
            chain.enable_paged_row_cache(args.app_cache_mb * 1024 * 1024, false, false);

            let t_open0 = Instant::now();
            let mut store = StorageEngine::open(
                context.child("ingest"),
                "bench",
                rayon.clone(),
                profile,
            )
            .await
            .expect("open StorageEngine");
            store
                .seed_genesis_if_empty(&chain, gen_digest)
                .await
                .expect("seed genesis");
            let init_ms = t_open0.elapsed().as_secs_f64() * 1_000.0;

            // -----------------------------------------------------------------
            // Phase 1: Bulk ingest `args.records` APPR rows in paged mode
            // -----------------------------------------------------------------
            let t_ingest = Instant::now();
            let mut parent_sd = gen_digest;
            let mut next_rec = 0usize;
            let mut h = 0u64;
            let mut logical_ingest_value_bytes = 0u64;
            while next_rec < args.records {
                h += 1;
                let end_rec = (next_rec + args.batch_size).min(args.records);
                let ts = chain.last_block_timestamp_ms + 2_000;
                let parent_hdr_root = store.header_tiled_log().root_hash();
                let prep = chain
                    .prepare_simplex_block_speculative(
                        proposer,
                        h,
                        ts,
                        h,
                        [h as u8; 32],
                        vec![],
                        vec![],
                        false,
                    )
                    .expect("prepare empty carrier block");

                let mut delta = prep.state_delta().clone();
                let mut added_rows = 0i64;
                let mut added_bond = 0u64;
                for idx in next_rec..end_rec {
                    let (rk, val, wlen, bond) = make_app_record(
                        &ns_owner,
                        slug,
                        idx,
                        1,
                        h,
                        ts,
                        args.payload_bytes,
                    );
                    logical_ingest_value_bytes += wlen as u64;
                    added_bond += bond;
                    delta.app_rows.insert(rk, Some(val));
                    added_rows += 1;
                }
                delta
                    .global_economics
                    .records
                    .as_mut()
                    .unwrap()
                    .locked_storage_gas_supply += added_bond;
                delta.global_economics.total_gas_supply += added_bond;
                delta.pre_commit_hints = Some(PreCommitDeltaHints {
                    prior_accounts: BTreeMap::new(),
                    app_rows_delta: added_rows,
                    stake_rows_delta: 0,
                    paged_beacon_rows_delta: 0,
                });

                let (tok, comm) = store
                    .prepare_speculative_block(parent_sd, h, &delta)
                    .await
                    .expect("prepare_speculative_block");
                let (blk, _) = chain
                    .finalize_prepared_simplex_block(prep, Some(comm))
                    .expect("finalize block");
                chain
                    .commit_finalized_state_delta(
                        &delta,
                        blk.header_hash(),
                        blk.to_summary("bench"),
                    )
                    .expect("commit chain delta");
                let mut hdr = blk.to_standalone_simplex_header(
                    chain.latest_strong_beacon,
                    chain.latest_strong_beacon_round,
                    None,
                );
                hdr.parent_digest = ByteArray::new(parent_sd);
                hdr.parent_header_log_root = ByteArray::new(parent_hdr_root);
                let sd = hdr.simplex_digest();
                store
                    .register_speculative_block(tok, sd, blk.header_hash())
                    .expect("register_speculative_block");
                store
                    .commit_block(
                        FinalizedBlockArchive {
                            ledger_block: &blk,
                            simplex_digest: sd,
                            simplex_block: b"bench",
                            certificate: b"qc",
                            certified_digest: sd,
                        },
                        &delta,
                    )
                    .await
                    .expect("commit_block");
                parent_sd = sd;
                next_rec = end_rec;
            }
            store.sync().await.expect("sync store after ingest");
            let ingest_secs = t_ingest.elapsed().as_secs_f64();
            let rss_after_ingest = current_rss_mib();
            let disk_after_ingest = measure_disk_breakdown(&data_dir);
            let committed_root = store.state_root();
            println!(
                "\n[1. Ingest & Footprint]\n\
                 - blocks_committed       : {h} (init={init_ms:.1} ms)\n\
                 - ingest_elapsed_s       : {ingest_secs:.2} s ({:.0} records/s)\n\
                 - rss_after_ingest_mib   : {rss_after_ingest:.1} MiB (delta={:+.1} MiB)\n\
                 - logical_appr_mib       : {:.2} MiB\n\
                 - disk_total_mib         : {:.2} MiB (StateDb={:.2} MiB | ValueStore={:.2} MiB | Archive+Idx={:.2} MiB)",
                args.records as f64 / ingest_secs.max(1e-6),
                rss_after_ingest - rss_start,
                logical_ingest_value_bytes as f64 / (1024.0 * 1024.0),
                disk_after_ingest.total_bytes as f64 / (1024.0 * 1024.0),
                disk_after_ingest.state_db_bytes as f64 / (1024.0 * 1024.0),
                disk_after_ingest.value_store_bytes as f64 / (1024.0 * 1024.0),
                disk_after_ingest.archive_and_index_bytes as f64 / (1024.0 * 1024.0),
            );

            // -----------------------------------------------------------------
            // Phase 2: Cold Paged Restart (`open` + `restore_chain_paged` + `ChainAuthSnapshot`)
            // -----------------------------------------------------------------
            drop(store);
            drop(chain);

            let t_reopen = Instant::now();
            let mut store = StorageEngine::open(
                context.child("cold_reopen"),
                "bench",
                rayon.clone(),
                profile,
            )
            .await
            .expect("reopen StorageEngine");
            let open_engine_ms = t_reopen.elapsed().as_secs_f64() * 1_000.0;

            let t_restore = Instant::now();
            let mut restored_chain = build_boot_chain(owner, pk_bytes);
            let (anchor_opt, used_fast_index) = store
                .restore_chain_paged(
                    &mut restored_chain,
                    args.app_cache_mb * 1024 * 1024,
                    false,
                    false,
                )
                .await
                .expect("restore_chain_paged");
            let restore_paged_ms = t_restore.elapsed().as_secs_f64() * 1_000.0;

            let t_auth = Instant::now();
            let auth_snap = ChainAuthSnapshot::from_chain(&restored_chain);
            let auth_snap_ms = t_auth.elapsed().as_secs_f64() * 1_000.0;
            let total_restart_ms = t_reopen.elapsed().as_secs_f64() * 1_000.0;
            let rss_after_restart = current_rss_mib();

            assert!(anchor_opt.is_some());
            assert_eq!(store.state_root(), committed_root);
            assert_eq!(auth_snap.height, h);
            println!(
                "\n[2. Cold Paged Restart]\n\
                 - used_fast_paged_index  : {used_fast_index}\n\
                 - engine_open_ms         : {open_engine_ms:.2} ms\n\
                 - restore_chain_paged_ms : {restore_paged_ms:.2} ms\n\
                 - auth_snapshot_ms       : {auth_snap_ms:.2} ms\n\
                 - total_cold_restart_ms  : {total_restart_ms:.2} ms\n\
                 - rss_after_restart_mib  : {rss_after_restart:.1} MiB",
            );

            // -----------------------------------------------------------------
            // Phase 3: Cold Read Latency & Cost (`get_raw_states_batch` vs `get_authenticated_states_batch`)
            // -----------------------------------------------------------------
            let samples = args.read_samples.max(1);
            let hit_keys_raw: Vec<[u8; 32]> = (0..samples)
                .map(|i| {
                    let idx = (splitmix64(0x1000 + i as u64) as usize) % args.records;
                    app_record_state_key(&ns_owner, slug, FORMAL_SLOT, &make_record_key(idx))
                        .unwrap()
                })
                .collect();
            let hit_keys_auth: Vec<[u8; 32]> = (0..samples)
                .map(|i| {
                    let idx = (splitmix64(0x2000 + i as u64) as usize) % args.records;
                    app_record_state_key(&ns_owner, slug, FORMAL_SLOT, &make_record_key(idx))
                        .unwrap()
                })
                .collect();
            let miss_keys_raw: Vec<[u8; 32]> = (0..samples)
                .map(|i| {
                    let idx = args.records + 1_000_000 + i;
                    app_record_state_key(&ns_owner, slug, FORMAL_SLOT, &make_record_key(idx))
                        .unwrap()
                })
                .collect();
            let miss_keys_auth: Vec<[u8; 32]> = (0..samples)
                .map(|i| {
                    let idx = args.records + 2_000_000 + i;
                    app_record_state_key(&ns_owner, slug, FORMAL_SLOT, &make_record_key(idx))
                        .unwrap()
                })
                .collect();

            let m_before_raw_hit = sum_metric_lines(&context.encode(), "reads_total");
            let mut lat_raw_hit = Vec::with_capacity(samples);
            for k in &hit_keys_raw {
                let t0 = Instant::now();
                let res = store.get_raw_states_batch(std::slice::from_ref(k)).await.unwrap();
                lat_raw_hit.push(t0.elapsed().as_nanos());
                assert!(res[0].1.is_some());
            }
            let raw_hit_reads =
                sum_metric_lines(&context.encode(), "reads_total").saturating_sub(m_before_raw_hit);
            lat_raw_hit.sort_unstable();

            let m_before_auth_hit = sum_metric_lines(&context.encode(), "reads_total");
            let mut lat_auth_hit = Vec::with_capacity(samples);
            for k in &hit_keys_auth {
                let t0 = Instant::now();
                let res = store
                    .get_authenticated_states_batch(std::slice::from_ref(k))
                    .await
                    .unwrap();
                lat_auth_hit.push(t0.elapsed().as_nanos());
                assert!(res[0].1.is_some());
            }
            let auth_hit_reads = sum_metric_lines(&context.encode(), "reads_total")
                .saturating_sub(m_before_auth_hit);
            lat_auth_hit.sort_unstable();

            let m_before_raw_miss = sum_metric_lines(&context.encode(), "reads_total");
            let mut lat_raw_miss = Vec::with_capacity(samples);
            for k in &miss_keys_raw {
                let t0 = Instant::now();
                let res = store.get_raw_states_batch(std::slice::from_ref(k)).await.unwrap();
                lat_raw_miss.push(t0.elapsed().as_nanos());
                assert!(res[0].1.is_none());
            }
            let raw_miss_reads = sum_metric_lines(&context.encode(), "reads_total")
                .saturating_sub(m_before_raw_miss);
            lat_raw_miss.sort_unstable();

            let m_before_auth_miss = sum_metric_lines(&context.encode(), "reads_total");
            let mut lat_auth_miss = Vec::with_capacity(samples);
            for k in &miss_keys_auth {
                let t0 = Instant::now();
                let res = store
                    .get_authenticated_states_batch(std::slice::from_ref(k))
                    .await
                    .unwrap();
                lat_auth_miss.push(t0.elapsed().as_nanos());
                assert!(res[0].1.is_none());
            }
            let auth_miss_reads = sum_metric_lines(&context.encode(), "reads_total")
                .saturating_sub(m_before_auth_miss);
            lat_auth_miss.sort_unstable();

            // Also measure 32-key batched authenticated prefetch (consensus `PrefetchRawStates` pattern):
            let batch_count = (samples / 16).max(4);
            let mut lat_auth_batch32 = Vec::with_capacity(batch_count);
            for b in 0..batch_count {
                let batch_keys: Vec<[u8; 32]> = (0..32usize)
                    .map(|j| {
                        let idx =
                            (splitmix64(0x9000 + (b * 32 + j) as u64) as usize) % args.records;
                        app_record_state_key(&ns_owner, slug, FORMAL_SLOT, &make_record_key(idx))
                            .unwrap()
                    })
                    .collect();
                let t0 = Instant::now();
                let res = store.get_authenticated_states_batch(&batch_keys).await.unwrap();
                lat_auth_batch32.push(t0.elapsed().as_nanos());
                assert_eq!(res.len(), 32);
            }
            lat_auth_batch32.sort_unstable();

            println!(
                "\n[3. Cold Read Latency & Authenticated Read Cost ({samples} point queries)]\n\
                 - raw_hit   (mempool/RPC) : P50={:6.1} µs | P95={:6.1} µs | P99={:6.1} µs | blob_reads/op={:.2}\n\
                 - auth_hit  (inclusion)   : P50={:6.1} µs | P95={:6.1} µs | P99={:6.1} µs | blob_reads/op={:.2} ({:.2}x P95)\n\
                 - raw_miss  (mempool DoS) : P50={:6.1} µs | P95={:6.1} µs | P99={:6.1} µs | blob_reads/op={:.2}\n\
                 - auth_miss (exclusion)   : P50={:6.1} µs | P95={:6.1} µs | P99={:6.1} µs | blob_reads/op={:.2}\n\
                 - auth_batch_32 (consensus): P50={:6.1} µs | P95={:6.1} µs ({:.1} µs/key)",
                percentile_us(&lat_raw_hit, 0.50),
                percentile_us(&lat_raw_hit, 0.95),
                percentile_us(&lat_raw_hit, 0.99),
                raw_hit_reads as f64 / samples as f64,
                percentile_us(&lat_auth_hit, 0.50),
                percentile_us(&lat_auth_hit, 0.95),
                percentile_us(&lat_auth_hit, 0.99),
                auth_hit_reads as f64 / samples as f64,
                percentile_us(&lat_auth_hit, 0.95)
                    / percentile_us(&lat_raw_hit, 0.95).max(0.1),
                percentile_us(&lat_raw_miss, 0.50),
                percentile_us(&lat_raw_miss, 0.95),
                percentile_us(&lat_raw_miss, 0.99),
                raw_miss_reads as f64 / samples as f64,
                percentile_us(&lat_auth_miss, 0.50),
                percentile_us(&lat_auth_miss, 0.95),
                percentile_us(&lat_auth_miss, 0.99),
                auth_miss_reads as f64 / samples as f64,
                percentile_us(&lat_auth_batch32, 0.50),
                percentile_us(&lat_auth_batch32, 0.95),
                percentile_us(&lat_auth_batch32, 0.95) / 32.0,
            );

            // -----------------------------------------------------------------
            // Phase 4: Per-Block Disk Reads & Latency (Mixed Cold Prefetch + Updates)
            // -----------------------------------------------------------------
            let m_before_blocks = sum_metric_lines(&context.encode(), "reads_total");
            let w_before_blocks = sum_metric_lines(&context.encode(), "writes_total");
            let mut block_prefetch_ns = Vec::with_capacity(args.mixed_blocks);
            let mut block_commit_ns = Vec::with_capacity(args.mixed_blocks);
            for bi in 0..args.mixed_blocks {
                h += 1;
                let ts = restored_chain.last_block_timestamp_ms + 2_000;
                let prefetch_keys: Vec<[u8; 32]> = (0..args.mixed_reads_per_block)
                    .map(|j| {
                        let idx = (splitmix64(0xC000 + (bi * 256 + j) as u64) as usize)
                            % args.records;
                        app_record_state_key(&ns_owner, slug, FORMAL_SLOT, &make_record_key(idx))
                            .unwrap()
                    })
                    .collect();
                let t_pf = Instant::now();
                let fetched = store
                    .get_authenticated_states_batch(&prefetch_keys)
                    .await
                    .expect("block authenticated prefetch");
                block_prefetch_ns.push(t_pf.elapsed().as_nanos());
                assert_eq!(fetched.len(), args.mixed_reads_per_block);

                let t_cm = Instant::now();
                let parent_hdr_root = store.header_tiled_log().root_hash();
                let prep = restored_chain
                    .prepare_simplex_block_speculative(
                        proposer,
                        h,
                        ts,
                        h,
                        [h as u8; 32],
                        vec![],
                        vec![],
                        false,
                    )
                    .unwrap();
                let mut delta = prep.state_delta().clone();
                for u_idx in 0..args.mixed_updates_per_block {
                    let rec_idx = (splitmix64(0xD000 + (bi * 256 + u_idx) as u64) as usize)
                        % args.records;
                    let (rk, val, _, _) = make_app_record(
                        &ns_owner,
                        slug,
                        rec_idx,
                        2 + bi as u64,
                        h,
                        ts,
                        args.payload_bytes,
                    );
                    delta.app_rows.insert(rk, Some(val));
                }
                delta.pre_commit_hints = Some(PreCommitDeltaHints {
                    prior_accounts: BTreeMap::new(),
                    app_rows_delta: 0,
                    stake_rows_delta: 0,
                    paged_beacon_rows_delta: 0,
                });
                let (tok, comm) = store
                    .prepare_speculative_block(parent_sd, h, &delta)
                    .await
                    .unwrap();
                let (blk, _) = restored_chain
                    .finalize_prepared_simplex_block(prep, Some(comm))
                    .unwrap();
                restored_chain
                    .commit_finalized_state_delta(
                        &delta,
                        blk.header_hash(),
                        blk.to_summary("mix"),
                    )
                    .unwrap();
                let mut hdr = blk.to_standalone_simplex_header(
                    restored_chain.latest_strong_beacon,
                    restored_chain.latest_strong_beacon_round,
                    None,
                );
                hdr.parent_digest = ByteArray::new(parent_sd);
                hdr.parent_header_log_root = ByteArray::new(parent_hdr_root);
                let sd = hdr.simplex_digest();
                store
                    .register_speculative_block(tok, sd, blk.header_hash())
                    .unwrap();
                store
                    .commit_block(
                        FinalizedBlockArchive {
                            ledger_block: &blk,
                            simplex_digest: sd,
                            simplex_block: b"mix",
                            certificate: b"qc",
                            certified_digest: sd,
                        },
                        &delta,
                    )
                    .await
                    .unwrap();
                parent_sd = sd;
                block_commit_ns.push(t_cm.elapsed().as_nanos());
            }
            let total_block_reads = sum_metric_lines(&context.encode(), "reads_total")
                .saturating_sub(m_before_blocks);
            let total_block_writes = sum_metric_lines(&context.encode(), "writes_total")
                .saturating_sub(w_before_blocks);
            block_prefetch_ns.sort_unstable();
            block_commit_ns.sort_unstable();
            println!(
                "\n[4. Steady-State Mixed Blocks ({} blocks: {} auth reads + {} updates/block)]\n\
                 - blob_reads_per_block    : {:.1} reads/block (blob_writes_per_block={:.1})\n\
                 - auth_prefetch_p50_p95   : P50={:.2} ms | P95={:.2} ms\n\
                 - merkleize_commit_p50_p95: P50={:.2} ms | P95={:.2} ms",
                args.mixed_blocks,
                args.mixed_reads_per_block,
                args.mixed_updates_per_block,
                total_block_reads as f64 / args.mixed_blocks.max(1) as f64,
                total_block_writes as f64 / args.mixed_blocks.max(1) as f64,
                percentile_us(&block_prefetch_ns, 0.50) / 1_000.0,
                percentile_us(&block_prefetch_ns, 0.95) / 1_000.0,
                percentile_us(&block_commit_ns, 0.50) / 1_000.0,
                percentile_us(&block_commit_ns, 0.95) / 1_000.0,
            );

            // -----------------------------------------------------------------
            // Phase 5: Generational `ExternalValueStore` GC Write Amplification
            // -----------------------------------------------------------------
            let gc_total = args.gc_overwrites.min(args.records);
            if gc_total > 0 {
                store.sync().await.unwrap();
                let disk_before_overwrites = measure_disk_breakdown(&data_dir);
                let mut logical_overwrite_bytes = 0u64;
                let mut cursor = 0usize;
                let ow_batch = args.batch_size.min(2_500);
                while cursor < gc_total {
                    h += 1;
                    let end = (cursor + ow_batch).min(gc_total);
                    let ts = restored_chain.last_block_timestamp_ms + 2_000;
                    let parent_hdr_root = store.header_tiled_log().root_hash();
                    let prep = restored_chain
                        .prepare_simplex_block_speculative(
                            proposer,
                            h,
                            ts,
                            h,
                            [h as u8; 32],
                            vec![],
                            vec![],
                            false,
                        )
                        .unwrap();
                    let mut delta = prep.state_delta().clone();
                    for idx in cursor..end {
                        let (rk, val, wlen, _) = make_app_record(
                            &ns_owner,
                            slug,
                            idx,
                            100 + h,
                            h,
                            ts,
                            args.payload_bytes,
                        );
                        logical_overwrite_bytes += wlen as u64;
                        delta.app_rows.insert(rk, Some(val));
                    }
                    delta.pre_commit_hints = Some(PreCommitDeltaHints {
                        prior_accounts: BTreeMap::new(),
                        app_rows_delta: 0,
                        stake_rows_delta: 0,
                        paged_beacon_rows_delta: 0,
                    });
                    let (tok, comm) = store
                        .prepare_speculative_block(parent_sd, h, &delta)
                        .await
                        .unwrap();
                    let (blk, _) = restored_chain
                        .finalize_prepared_simplex_block(prep, Some(comm))
                        .unwrap();
                    restored_chain
                        .commit_finalized_state_delta(
                            &delta,
                            blk.header_hash(),
                            blk.to_summary("ow"),
                        )
                        .unwrap();
                    let mut hdr = blk.to_standalone_simplex_header(
                        restored_chain.latest_strong_beacon,
                        restored_chain.latest_strong_beacon_round,
                        None,
                    );
                    hdr.parent_digest = ByteArray::new(parent_sd);
                    hdr.parent_header_log_root = ByteArray::new(parent_hdr_root);
                    let sd = hdr.simplex_digest();
                    store
                        .register_speculative_block(tok, sd, blk.header_hash())
                        .unwrap();
                    store
                        .commit_block(
                            FinalizedBlockArchive {
                                ledger_block: &blk,
                                simplex_digest: sd,
                                simplex_block: b"ow",
                                certificate: b"qc",
                                certified_digest: sd,
                            },
                            &delta,
                        )
                        .await
                        .unwrap();
                    parent_sd = sd;
                    cursor = end;
                }
                store.sync().await.unwrap();
                let disk_pre_gc = measure_disk_breakdown(&data_dir);
                let pre_gc_val_delta = disk_pre_gc
                    .value_store_bytes
                    .saturating_sub(disk_before_overwrites.value_store_bytes);

                let root_before_gc = store.state_root();
                let t_gc = Instant::now();
                let gc_report = store
                    .compact_external_values()
                    .await
                    .expect("compact_external_values");
                store.sync().await.unwrap();
                let gc_ms = t_gc.elapsed().as_secs_f64() * 1_000.0;
                assert_eq!(store.state_root(), root_before_gc);
                let disk_post_gc = measure_disk_breakdown(&data_dir);
                let rss_final = current_rss_mib();

                // Estimate physical value-store write amplification across overwrite + compaction:
                // during `compact_external_values`, live survivors are copied forward once while
                // dead overwritten blobs are dropped.
                let copied_survivor_est = disk_post_gc.value_store_bytes;
                let total_physical_val_written = pre_gc_val_delta.saturating_add(copied_survivor_est);
                let gc_waf = total_physical_val_written as f64
                    / logical_overwrite_bytes.max(1) as f64;
                let marginal_ingest_waf =
                    pre_gc_val_delta as f64 / logical_overwrite_bytes.max(1) as f64;

                println!(
                    "\n[5. Generational ExternalValueStore GC ({gc_total} mutable overwrites)]\n\
                     - logical_overwrite_mib   : {:.2} MiB\n\
                     - val_store_pre_gc_mib    : {:.2} MiB (+{:.2} MiB, compressed_write_ratio={marginal_ingest_waf:.2}x)\n\
                     - val_store_post_gc_mib   : {:.2} MiB (net_reclaimed={:.2} MiB)\n\
                     - gc_survivors_copied     : {} blobs | dead_reclaimed={} blobs | elapsed={gc_ms:.1} ms\n\
                     - full_cycle_gc_waf       : {gc_waf:.2}x (incl. full live-set survivor copy at N={})\n\
                     - rss_final_mib           : {rss_final:.1} MiB",
                    logical_overwrite_bytes as f64 / (1024.0 * 1024.0),
                    disk_pre_gc.value_store_bytes as f64 / (1024.0 * 1024.0),
                    pre_gc_val_delta as f64 / (1024.0 * 1024.0),
                    disk_post_gc.value_store_bytes as f64 / (1024.0 * 1024.0),
                    disk_pre_gc
                        .value_store_bytes
                        .saturating_sub(disk_post_gc.value_store_bytes) as f64
                        / (1024.0 * 1024.0),
                    gc_report.migrated_live_blobs,
                    gc_report.reclaimed_blobs_total,
                    args.records,
                );
            }
        }
    });

    if auto_dir && !args.keep_dir {
        let _ = std::fs::remove_dir_all(&data_dir);
    }
}
