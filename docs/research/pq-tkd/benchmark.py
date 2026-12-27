"""Measure local IBE operations, retention, vault storage, prepared extraction and handover."""
import argparse
import json
import hashlib
import platform
import os
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[3]
CONTROL = "133642064b5f2eee2d3bc6d98615d30233892fd1"
ORIGINAL = "c78840a0292ac6c1d71428925ba4911655d1a623"
FIXTURES = {
    CONTROL: "d79d1a73f714291703bf7721414ac69c24138c06",
    ORIGINAL: "e776297f806f63905b123969513ce12501ec889b",
}
# Paths in the two pinned controls and their measurement fixtures.
CRYPTO = Path("crates/qtn-core/src/pq_vetkd/measurements.rs")
VAULT = Path("crates/qtn-node/src/signer_vetkd_masters.rs")
CHUNK_TEST = "multi_master_chunked_blob_storage_65_slots_x_5_masters_and_cache"
SWEEP_TEST = "scoped_retention_sweep_timings"


def test_span(text, name):
    fn = text.index("    fn " + name + "()")
    start = text.rindex("    #[test]", 0, fn)
    return start, text.index("    #[test]", fn)


def fixture(revision, path):
    return subprocess.check_output(["git", "show", f"{FIXTURES[revision]}:{path}"], cwd=ROOT)


def prepare_control(tree, revision=CONTROL):
    # Overlay measurement code only. Build and run the parent's production implementation.
    tar = tree / "source.tar"
    subprocess.run(["git", "archive", "--output", str(tar), revision], cwd=ROOT, check=True)
    subprocess.run(["tar", "-xf", str(tar), "-C", str(tree)], check=True)
    (tree / CRYPTO).parent.mkdir(parents=True, exist_ok=True)
    (tree / CRYPTO).write_bytes(fixture(revision, CRYPTO))
    if revision == ORIGINAL:
        with (tree / CRYPTO.parent.with_suffix(".rs")).open("a") as f:
            f.write("\n#[cfg(test)] mod measurements;\n")
        return
    before, current = (tree / VAULT).read_text(), fixture(revision, VAULT).decode()
    a, b = test_span(before, CHUNK_TEST.replace("65_slots", "64_slots"))
    cases = []
    for name in [CHUNK_TEST, SWEEP_TEST]:
        i, j = test_span(current, name)
        cases.append(current[i:j])
    (tree / VAULT).write_text(before[:a] + "".join(cases) + before[b:])


def measure(tree, dest, revision=None, timings_only=False):
    env = dict(os.environ, CARGO_BUILD_JOBS="2", RAYON_NUM_THREADS="2")
    if revision:
        cache = Path(env.get("QTN_BENCH_CACHE", tree)).resolve()
        # The test overlay belongs to the selected revision. Never let mtimes
        # embedded in an archive hide a change of workspace source.
        for src in (tree / "crates").rglob("*.rs"):
            src.touch()
        env.update(CARGO_TARGET_DIR=str(cache / "target"), CARGO_BUILD_BUILD_DIR=str(cache / "build"))
    prefix = "qtn" if revision is not None else "rta"
    cmd = ["cargo", "test", "--locked", "--no-run", "--message-format=json-render-diagnostics",
           "-p", f"{prefix}-core", "--lib"]
    if revision != ORIGINAL:
        cmd.extend(["-p", f"{prefix}-node"])
    if revision is None:
        cmd.extend(["-p", "rta-mpc"])
    with (dest / "build.log").open("w") as log:
        build = subprocess.run(cmd, cwd=tree, env=env, text=True, stdout=subprocess.PIPE, stderr=log)
    if build.returncode:
        raise RuntimeError(f"build failed; see {dest / 'build.log'}")
    binaries = {}
    for line in build.stdout.splitlines():
        item = json.loads(line)
        if item.get("executable"):
            binaries[item["target"]["name"]] = item["executable"]
    # Report peak RSS of each child independently. Do not include rustc or rely
    # on /usr/bin/time reading macOS clock sysctls in restricted environments.
    if not hasattr(os, "wait4"):
        raise RuntimeError("benchmark.py requires POSIX wait4")
    crypto_mod = "pq_vetkd::measurements" if revision is not None else "pq_tkd::measurements"
    cases = [
        ("crypto", f"{prefix}_core", [crypto_mod, "--ignored"]),
        ("sweep", f"{prefix}_node", [SWEEP_TEST, "--ignored"]),
        ("vault", f"{prefix}_node", [CHUNK_TEST]),
    ]
    if timings_only:
        cases[0][2].extend(["--skip", "rounding_study"])
    if revision == ORIGINAL:
        cases = cases[:1]
    if not revision:
        for name in ("order", "order-2", "order-3", "order-4"):
            cases.append((name, "rta_core", ["sample_g_order_latency", "--ignored"]))
        cases.extend([
            ("handover", "rta_node", ["multi_master_cross_epoch_batch_handover_preserves_dispute_retention"]),
            ("wal", "rta_node", ["multi_master_streaming_replay_keeps_all_three_tombstones"]),
            ("page", "rta_node", ["multi_master_page_migration_expiry_and_retry"]),
            ("public", "rta_core", ["multi_master_simplex_activation_filter_restart_expiry_and_pruned_replay"]),
            ("small", "rta_core", ["prepared_three_of_five_and_four_of_six_recover_identity_keys"]),
            ("refill", "rta_mpc", ["cached_epoch_factor_refills_after_vault_reload"]),
        ])
    for name, binary, args in cases:
        case_env = dict(env)
        if name.startswith("order"):
            case_env["QTN_BENCH_REVERSE_RTT"] = "1" if name in {"order-2", "order-3"} else "0"
        with (dest / (name + ".log")).open("w") as log:
            with subprocess.Popen(
                [binaries[binary], *args, "--nocapture", "--test-threads=1"],
                cwd=tree, env=case_env, stdout=log, stderr=subprocess.STDOUT,
            ) as proc:
                _, status, usage = os.wait4(proc.pid, 0)
                proc.returncode = os.waitstatus_to_exitcode(status)
                if proc.returncode:
                    raise subprocess.CalledProcessError(proc.returncode, proc.args)
                peak_bytes = usage.ru_maxrss * (1 if sys.platform == "darwin" else 1024)
                log.write(f"\n{peak_bytes} maximum resident set size (bytes)\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group()
    source.add_argument("--control", action="store_true", help="Test the archived 1336420 control")
    source.add_argument("--original", action="store_true", help="Test the archived c78840a baseline")
    parser.add_argument("--output", type=Path, required=True, help="Empty directory for raw logs")
    parser.add_argument("--timings-only", action="store_true",
                        help="Repeat the current production timing suite without the experimental rounding study")
    args = parser.parse_args()
    if args.timings_only and (args.control or args.original):
        parser.error("--timings-only applies to the current implementation")
    dest = args.output.resolve()
    dest.mkdir(parents=True, exist_ok=True)
    if any(dest.iterdir()):
        parser.error("choose an empty output directory to preserve earlier runs")
    revision = CONTROL if args.control else ORIGINAL if args.original else None
    manifest = {
        "source": revision or subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip(),
        "fixture": FIXTURES.get(revision),
        "rustc": subprocess.check_output(["rustc", "--version"], text=True).strip(),
        "profile": "test", "build_jobs": 2, "rayon_threads": 2, "test_threads": 1,
    }
    manifest["machine"] = platform.machine()
    manifest["runner_sha256"] = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
    manifest["dirty"] = not revision and bool(subprocess.check_output(
        ["git", "status", "--porcelain", "--", "crates", "Cargo.toml", "Cargo.lock", ".cargo"], cwd=ROOT
    ))
    if not revision:
        manifest["fixture"] = manifest["source"]
    if args.timings_only:
        manifest["timings_only"] = True
    (dest / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    if revision:
        with tempfile.TemporaryDirectory(prefix="qtn-tkd-control-") as scratch:
            tree = Path(scratch)
            prepare_control(tree, revision)
            measure(tree, dest, revision)
    else:
        measure(ROOT, dest, timings_only=args.timings_only)
