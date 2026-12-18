"""Measure local IBE operations, retention, vault storage, prepared extraction and handover."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[3]
CONTROL = "1336420"
CRYPTO = Path("crates/qtn-core/src/pq_vetkd/measurements.rs")
VAULT = Path("crates/qtn-node/src/signer_vetkd_masters.rs")
CHUNK_TEST = "multi_master_chunked_blob_storage_65_slots_x_5_masters_and_cache"
SWEEP_TEST = "scoped_retention_sweep_timings"


def test_span(text, name):
    fn = text.index("    fn " + name + "()")
    start = text.rindex("    #[test]", 0, fn)
    return start, text.index("    #[test]", fn)


def prepare_control(tree):
    # Overlay measurement code only. Build and run the parent's production implementation.
    tar = tree / "source.tar"
    subprocess.run(["git", "archive", "--output", str(tar), CONTROL], cwd=ROOT, check=True)
    subprocess.run(["tar", "-xf", str(tar), "-C", str(tree)], check=True)
    (tree / CRYPTO).write_bytes((ROOT / CRYPTO).read_bytes())
    before, current = (tree / VAULT).read_text(), (ROOT / VAULT).read_text()
    a, b = test_span(before, CHUNK_TEST.replace("65_slots", "64_slots"))
    cases = []
    for name in [CHUNK_TEST, SWEEP_TEST]:
        i, j = test_span(current, name)
        cases.append(current[i:j])
    (tree / VAULT).write_text(before[:a] + "".join(cases) + before[b:])


def measure(tree, dest, control):
    env = dict(os.environ, CARGO_BUILD_JOBS="2", RAYON_NUM_THREADS="2")
    if control:
        env.update(CARGO_TARGET_DIR=str(tree / "target"), CARGO_BUILD_BUILD_DIR=str(tree / "build"))
    cmd = ["cargo", "test", "--locked", "--no-run", "--message-format=json-render-diagnostics",
           "-p", "qtn-core", "-p", "qtn-node", "--lib"]
    with (dest / "build.log").open("w") as log:
        build = subprocess.run(cmd, cwd=tree, env=env, text=True, stdout=subprocess.PIPE, stderr=log)
    if build.returncode:
        raise RuntimeError(f"build failed; see {dest / 'build.log'}")
    binaries = {}
    for line in build.stdout.splitlines():
        item = json.loads(line)
        if item.get("executable"):
            binaries[item["target"]["name"]] = item["executable"]
    timer = ["/usr/bin/time", "-l" if sys.platform == "darwin" else "-v"]
    cases = [
        ("crypto", "qtn_core", ["pq_vetkd::measurements", "--ignored"]),
        ("sweep", "qtn_node", [SWEEP_TEST, "--ignored"]),
        ("vault", "qtn_node", [CHUNK_TEST]),
    ]
    if not control:
        for name in ("order", "order-2", "order-3", "order-4"):
            cases.append((name, "qtn_core", ["sample_g_order_latency", "--ignored"]))
        cases.append(("handover", "qtn_node",
                      ["multi_master_cross_epoch_batch_handover_preserves_dispute_retention"]))
    for name, binary, args in cases:
        case_env = dict(env)
        if name.startswith("order"):
            case_env["QTN_BENCH_REVERSE_RTT"] = "1" if name in {"order-2", "order-3"} else "0"
        with (dest / (name + ".log")).open("w") as log:
            subprocess.run([*timer, binaries[binary], *args, "--nocapture", "--test-threads=1"],
                           cwd=tree, env=case_env, stdout=log, stderr=subprocess.STDOUT, check=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--control", action="store_true", help="Test the archived 1336420 control")
    parser.add_argument("--output", type=Path, required=True, help="Empty directory for raw logs")
    args = parser.parse_args()
    dest = args.output.resolve()
    dest.mkdir(parents=True, exist_ok=True)
    if any(dest.iterdir()):
        parser.error("choose an empty output directory to preserve earlier runs")
    if args.control:
        with tempfile.TemporaryDirectory(prefix="qtn-vetkd-control-") as scratch:
            tree = Path(scratch)
            prepare_control(tree)
            measure(tree, dest, True)
    else:
        measure(ROOT, dest, False)
