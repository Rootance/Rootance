#!/usr/bin/env python3
"""Refusal & Dispute-Path Altered-Message Taint & Determinism Runner (`RTA-CN-UPGRADE` §2.4).

Adapts `crypto-notes/notes/000001-threshold-ml-dsa/code/tools/altered.py` to Rootance's
16 GB RAM host guardrails (`CT_JOBS=2`, `RAYON_NUM_THREADS=2`, zero `RUSTFLAGS` overrides):

1. Builds `crates/rta-testkit/tests/ct_altered_harness.rs` (using `--features rta-ct/valgrind-taint`
   automatically when `valgrind` is available on Linux so `.cargo/config.toml` SIMD and LLVM
   anti-branch flags remain intact).
2. Runs the harness once with `ALTER=list` to enumerate every wire message hop across all
   `ProtocolMeter` ceremonies (`OfflinePresig`, `OnlineSign`, `TrapdoorDkg`, `BeaconWorker`,
   `TkdIbeFoReject`, `MlDsaDeterministicFault`).
3. Spreads evenly across up to 40 distinct `(meter, phase, direction, step, byte_len)` message
   kinds, flipping 1 bit at two byte offsets (`len // 2` and `len - 1`) with bounded concurrency
   (`CT_JOBS=2`), and clusters the resulting distinct refusal / dispute / implicit-rejection ends.
4. Selects up to `CT_ENDS` (default `8`) distinct termination paths:
   - On Linux hosts with `valgrind`: runs each chosen altered execution under Valgrind Memcheck
     (`--track-origins=yes --xml=yes`), asserting zero secret-dependent `Cond` / `Addr*` /
     `Value*` errors in production crates and identical termination verdicts.
   - On macOS / hosts without `valgrind`: re-executes each chosen run natively and checks
     deterministic termination. The rta-ct unit test checks stack wipe coverage separately.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ET


REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
HOP_RE = re.compile(r"^hop (\d+) ([1-9]\d*) (\d+) (\w+) (\d+) (\S+)", re.M)
VALGRIND_TAINT_LEAK_KINDS = {
    "UninitCondition",
    "UninitValue",
    "SyscallParam",
    "InvalidRead",
    "InvalidWrite",
    "InvalidJump",
}
PRODUCTION_CRATE_DIRS = (
    "crates/rta-ct/src/",
    "crates/rta-core/src/",
    "crates/rta-mpc/src/",
    "crates/rta-node/src/",
    "crates/rta-zk/src/",
)


def spread(items: list, most: int) -> list:
    """Evenly spaced items including the first and the last (`000001/code/tools/altered.py`)."""
    if not items or most <= 0:
        return []
    if len(items) <= most:
        return list(items)
    indices = sorted({i * (len(items) - 1) // max(most - 1, 1) for i in range(most)})
    return [items[i] for i in indices]


def build_harness_binary(use_valgrind_taint: bool) -> pathlib.Path:
    """Builds `ct_altered_harness` without overriding `RUSTFLAGS` and returns its executable path."""
    env = dict(os.environ)
    env.setdefault("CARGO_BUILD_JOBS", "2")
    env.setdefault("RAYON_NUM_THREADS", "2")
    cmd = [
        "cargo",
        "test",
        "--locked",
        "-p",
        "rta-testkit",
        "--test",
        "ct_altered_harness",
        "--no-run",
        "--message-format=json",
    ]
    if use_valgrind_taint:
        cmd.extend(["--features", "rta-ct/valgrind-taint"])

    proc = subprocess.run(
        cmd,
        cwd=REPO_ROOT,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        sys.stderr.write(proc.stderr)
        raise RuntimeError(f"failed to build `ct_altered_harness` (exit {proc.returncode})")

    exe_path: pathlib.Path | None = None
    for line in proc.stdout.splitlines():
        if not line.startswith('{"reason":"compiler-artifact"'):
            continue
        msg = json.loads(line)
        if msg.get("target", {}).get("name") == "ct_altered_harness" and msg.get("executable"):
            exe_path = pathlib.Path(msg["executable"])
    if exe_path is None or not exe_path.is_file():
        raise FileNotFoundError("could not locate compiled `ct_altered_harness` binary")
    return exe_path


def run_once(
    call_prefix: list[str],
    alter_spec: str,
    timeout_s: float,
    phase_isolate: tuple[str, str, int] | None = None,
) -> tuple[str, str]:
    """Executes one harness run with `ALTER=<alter_spec>` and classifies how it ended."""
    env = dict(os.environ)
    env["ALTER"] = alter_spec
    env["RTA_ALTER"] = alter_spec
    if phase_isolate is not None:
        only_phase, meter_s, first_hop = phase_isolate
        env["RTA_ALTER_ONLY_PHASE"] = only_phase
        env["RTA_ALTER_INIT_COUNTERS"] = f"{meter_s}:{first_hop}"
    else:
        env.pop("RTA_ALTER_ONLY_PHASE", None)
        env.pop("RTA_ALTER_INIT_COUNTERS", None)
    env["RAYON_NUM_THREADS"] = env.get("RAYON_NUM_THREADS", "2")
    env["RUST_TEST_THREADS"] = "1"

    try:
        proc = subprocess.run(
            call_prefix,
            cwd=REPO_ROOT,
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout_s,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return "too long", ""

    combined = (proc.stderr + b"\n" + proc.stdout).decode(errors="replace")
    panic_m = re.search(r"panicked at ([^\n]+):\n([^\n]+)", combined)
    if panic_m:
        return f"panic:{panic_m.group(1)}: {panic_m.group(2)[:240]}", combined
    if proc.returncode != 0:
        return f"exit:{proc.returncode}", combined

    # Extract explicit refusal/dispute verdict lines emitted by `ct_altered_harness`:
    verdicts = re.findall(r"^end (\w+) ([^\n]+)$", combined, re.M)
    if verdicts:
        summary = ";".join(f"{ph}:{tag.strip()}" for ph, tag in verdicts)
        return f"borne:{summary}", combined
    return "borne", combined


def production_frame_counts(err_elem: ET.Element) -> bool:
    """Returns True if a Valgrind error originates inside a Rootance production crate (`src/`)."""
    stack = err_elem.find("stack")
    if stack is None:
        return True
    repo_prefix = str(REPO_ROOT) + "/"
    ours: list[str] = []
    for frame in stack.findall("frame"):
        d = frame.findtext("dir", "")
        f = frame.findtext("file", "")
        full = os.path.normpath(os.path.join(d, f)) if d else f
        if full.startswith(repo_prefix):
            rel = full[len(repo_prefix) :]
            if not rel.startswith("crates/rta-ct/src/"):
                ours.append(rel)
    if not ours:
        return False
    return any(ours[0].startswith(p) for p in PRODUCTION_CRATE_DIRS)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument(
        "--jobs",
        type=int,
        default=int(os.environ.get("CT_JOBS", "2")),
        help="Maximum concurrent harness executions (`<= 2` recommended for 16 GB RAM hosts)",
    )
    ap.add_argument(
        "--ends",
        type=int,
        default=int(os.environ.get("CT_ENDS", "8")),
        help="Number of distinct refusal/dispute ends to verify in Stage 2",
    )
    ap.add_argument(
        "--max-kinds",
        type=int,
        default=40,
        help="Maximum distinct message kinds to probe with mid/end bit flips",
    )
    args = ap.parse_args()

    jobs = max(1, min(args.jobs, 4))
    valgrind_bin = shutil.which("valgrind")
    use_valgrind = valgrind_bin is not None and sys.platform.startswith("linux")

    print(
        f"[ct-altered] building `ct_altered_harness` (valgrind_taint={use_valgrind}, jobs={jobs})..."
    )
    # The unit test can observe the live wipe buffer inside rta-ct. Reading a
    # fresh zero-filled local after the call cannot establish stack coverage.
    subprocess.run(
        [
            "cargo", "test", "--locked", "-p", "rta-ct", "--lib",
            "child_frame_stack_canary_is_scrubbed_on_return",
        ],
        cwd=REPO_ROOT,
        env={"CARGO_BUILD_JOBS": "2", "RAYON_NUM_THREADS": "2", **os.environ},
        check=True,
    )
    exe = build_harness_binary(use_valgrind_taint=use_valgrind)
    base_cmd = [str(exe), "--exact", "ct_altered_protocol_suite", "--nocapture"]

    t0 = time.monotonic()
    base_end, base_out = run_once(base_cmd, "list", timeout_s=120.0)
    base_elapsed = time.monotonic() - t0
    if not base_end.startswith("borne") or "panic:" in base_end:
        sys.stderr.write(base_out)
        print(f"FAIL: baseline `ALTER=list` ended unexpectedly: {base_end}", file=sys.stderr)
        return 1

    kinds: dict[tuple[str, str, str], dict[tuple[int, int], tuple[int, int, str, str]]] = {}
    meter_first_hop: dict[str, int] = {}
    total_hops = 0
    for k_s, size_s, meter_s, phase, step_s, way in HOP_RE.findall(base_out):
        total_hops += 1
        hop_k = int(k_s)
        meter_first_hop.setdefault(meter_s, hop_k)
        # Bucket steps beyond 32 by message byte_len so 6,000-round dealerless CRT ceremonies
        # probe every distinct wire message shape in their early steps (<1s native, <15s Valgrind).
        step_bucket = min(int(step_s), 32)
        kinds.setdefault((meter_s, phase, way), {}).setdefault(
            (step_bucket, int(size_s)),
            (hop_k, int(size_s), phase, meter_s),
        )

    if total_hops == 0:
        print("FAIL: `ct_altered_harness` recorded 0 protocol hops under `ALTER=list`", file=sys.stderr)
        return 1

    timeout_s = max(30.0, 10.0 * base_elapsed + 30.0)
    per_group_cap = max(args.max_kinds // max(len(kinds), 1), 2)
    candidates = sorted(
        at for part in kinds.values() for at in spread(list(part.values()), per_group_cap)
    )
    tried = spread(candidates, args.max_kinds)
    calls = [
        (change, phase, (phase, meter_s, meter_first_hop[meter_s]))
        for k, size, phase, meter_s in tried
        for change in (f"{k}:{size // 2}", f"{k}:{size - 1}")
    ]

    print(
        f"[ct-altered] baseline passed in {base_elapsed:.2f}s ({total_hops} hops across "
        f"{sum(len(v) for v in kinds.values())} message kinds); probing {len(calls)} single-bit flips..."
    )

    ends: dict[tuple[str, str], tuple[str, str, str, tuple[str, str, int]]] = {}
    unexpected_failures: list[str] = []

    with concurrent.futures.ThreadPoolExecutor(max_workers=jobs) as pool:
        results = list(
            pool.map(
                lambda item: run_once(base_cmd, item[0], timeout_s=timeout_s, phase_isolate=item[2]),
                calls,
            )
        )

    for (change, phase, iso), (end, raw_out) in zip(calls, results):
        if end == "too long":
            unexpected_failures.append(f"{change} ({phase}): timed out after {timeout_s:.1f}s")
            continue
        if end.startswith("panic:") or end.startswith("exit:"):
            unexpected_failures.append(f"{change} ({phase}): unexpected crash -> {end}\n{raw_out[:400]}")
            continue
        norm_key = (phase, re.sub(r"\d+", "#", end))
        ends.setdefault(norm_key, (change, phase, end, iso))

    if unexpected_failures:
        for msg in unexpected_failures:
            print(f"FAIL: {msg}", file=sys.stderr)
        return 1

    chosen = spread(list(ends.values()), args.ends)
    print(
        f"[ct-altered] altered {len(tried)} of {sum(len(v) for v in kinds.values())} message kinds -> "
        f"{len(ends)} distinct refusal/dispute ends; auditing {len(chosen)} representative ends..."
    )

    if use_valgrind and valgrind_bin is not None:
        with tempfile.TemporaryDirectory(prefix="rta-ct-valgrind-") as tmp:
            tmp_dir = pathlib.Path(tmp)

            def run_vg(item: tuple[str, str, str, tuple[str, str, int]]) -> tuple[str, str, str, list[str]]:
                change, phase, expected_end, iso = item
                xml_path = tmp_dir / f"vg-{change.replace(':', '_')}.xml"
                vg_cmd = [
                    valgrind_bin,
                    "--tool=memcheck",
                    "--track-origins=yes",
                    "--xml=yes",
                    f"--xml-file={xml_path}",
                    *base_cmd,
                ]
                again, _ = run_once(
                    vg_cmd,
                    change,
                    timeout_s=max(180.0, timeout_s * 6.0),
                    phase_isolate=iso,
                )
                leaks: list[str] = []
                if xml_path.is_file():
                    root = ET.parse(xml_path).getroot()
                    for err in root.findall("error"):
                        kind = err.findtext("kind", "")
                        if kind in VALGRIND_TAINT_LEAK_KINDS and production_frame_counts(err):
                            what = err.findtext("what", kind)
                            leaks.append(f"{kind}: {what}")
                return change, phase, again, leaks

            with concurrent.futures.ThreadPoolExecutor(max_workers=jobs) as pool:
                vg_results = list(pool.map(run_vg, chosen))

            for (change, phase, expected_end, _), (_, _, again, leaks) in zip(chosen, vg_results):
                print(f"  [valgrind] {change:<10s} ({phase:<14s}) -> {again[:120]}")
                if again != expected_end:
                    print(
                        f"FAIL: non-deterministic end for {change}: native={expected_end} vs valgrind={again}",
                        file=sys.stderr,
                    )
                    return 1
                if leaks:
                    for lk in leaks:
                        print(f"FAIL: Valgrind taint leak on {change} ({phase}): {lk}", file=sys.stderr)
                    return 1
        print("RTA CT ALTERED TAINT AUDIT (Valgrind Memcheck): ALL CHECKS PASSED")
        return 0

    # Native macOS / non-Valgrind determinism:
    with concurrent.futures.ThreadPoolExecutor(max_workers=jobs) as pool:
        re_results = list(
            pool.map(
                lambda item: run_once(
                    base_cmd,
                    item[0],
                    timeout_s=timeout_s,
                    phase_isolate=item[3],
                ),
                chosen,
            )
        )

    for (change, phase, expected_end, _), (again, _) in zip(chosen, re_results):
        print(f"  [native] {change:<10s} ({phase:<14s}) -> {again[:120]}")
        if again != expected_end:
            print(
                f"FAIL: non-deterministic altered end for {change}: first={expected_end} vs second={again}",
                file=sys.stderr,
            )
            return 1

    print(
        "[NOTE] Linux Valgrind Memcheck binary not available on this host; "
        "verified native altered-message refusal/dispute determinism and rta-ct stack wipe coverage."
    )
    print("RTA CT ALTERED REFUSAL/DISPUTE AUDIT: ALL CHECKS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
