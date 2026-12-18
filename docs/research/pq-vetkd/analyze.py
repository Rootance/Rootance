"""Recompute the paper's tables and conservative single-encryption bound."""
import argparse
import csv
import re
import tempfile
import math
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent
Q = (1 << 30) - (1 << 18) + 1
B2 = 268_335_000_000_000
N = 256


def records(name):
    with (ROOT / (name + ".csv")).open(encoding="utf-8") as f:
        yield from csv.DictReader(f)


OPS = {"raw_id": 32, "clone": 1024, "raw_enc": 32, "enc": 256, "dec": 256}
ID_PATHS = {"shared": 32, "equal_bytes": 32, "uncached": 32}


def capture(log, label):
    source = log.read_text(encoding="utf-8")
    assert re.search(r"test result: ok\. 3 passed; 0 failed", source)
    counts = re.findall(r"rounding,(\d+,\d+,\d+,\d+,\d+,\d+)", source)
    assert counts == (ROOT / "rounding.csv").read_text().splitlines()[1:]
    files = {}
    for tag, suffix, ops in [("timing", "", OPS), ("id_path", "-id", ID_PATHS)]:
        rows = re.findall(rf"{tag},(\d+),(\w+),(\d+),(\d+)", source)
        assert len(rows) == 15 * len(ops)
        assert {(int(b), op) for b, op, _, _ in rows} == {
            (i, op) for i in range(1, 16) for op in ops
        }
        assert all(int(n) == ops[op] and int(ns) > 0 for _, op, n, ns in rows)
        lines = ["batch,operation,repeats,elapsed_ns", *(",".join(r) for r in rows)]
        files[label + suffix + ".csv"] = "\n".join(lines) + "\n"
    return files


def peak_rss(report):
    rss = re.search(r"^\s*(\d+)\s+maximum resident set size", report, re.MULTILINE)
    if rss:
        return int(rss[1])
    return 1024 * int(re.search(r"Maximum resident set size \(kbytes\): (\d+)", report)[1])


def duration_ns(duration):
    value, unit = re.fullmatch(r"([0-9.]+)(s|ms|µs|ns)", duration).groups()
    return round(float(value) * {"s": 1e9, "ms": 1e6, "µs": 1e3, "ns": 1}[unit])


def capture_storage(directory, label):
    vault = (directory / "vault.log").read_text()
    sweep = (directory / "sweep.log").read_text()
    for report in [vault, sweep]:
        assert "test result: ok. 1 passed; 0 failed" in report
    masters, slots, ns, chunk, total = re.search(r"vault_import,(\d+),(\d+),(\d+),(\d+),(\d+)", vault).groups()
    assert (int(masters), int(slots)) == (5, 65) and int(total) > 5 * int(chunk)
    peak = peak_rss(vault)
    vault_csv = (
        "masters,slots_per_master,import_ns,max_chunk_bytes,all_chunk_bytes,process_peak_rss_bytes\n"
        + ",".join([masters, slots, ns, chunk, total, str(peak)]) + "\n"
    )
    rows = re.findall(r"sweep,(\d+),(\d+),(\d+),(\d+)", sweep)
    assert len(rows) == 45 and all(int(n) == 32 and int(ns) > 0 for _, _, n, ns in rows)
    assert {(int(b), int(k)) for b, k, _, _ in rows} == {(i, k) for i in range(1,16) for k in (0, 1000, 20000)}
    sweep_csv = "batch,operation,repeats,elapsed_ns\n" + "\n".join(",".join(r) for r in rows) + "\n"
    files = {label + "-sweep.csv": sweep_csv, label + "-vault.csv": vault_csv}
    if label == "current":
        order_rows = ["run,position,rtt_ms,rounds,preparation_ns,sample_g_ns,through_client_ns"]
        for run, filename in enumerate(["order.log", "order-2.log", "order-3.log", "order-4.log"], 1):
            order = (directory / filename).read_text()
            assert "test result: ok. 1 passed; 0 failed" in order
            prep = re.findall(r"offline preparation=(\S+)", order)
            totals = re.findall(r"9-of-13 RTT=(\d+)ms rounds=(\d+) SampleG=(\S+) through client=(\S+)", order)
            expected = [10, 2] if run in (2, 3) else [2, 10]
            assert len(prep) == 2 and [int(t[0]) for t in totals] == expected
            for pos, (preparation, (rtt, rounds, sample, client)) in enumerate(zip(prep, totals), 1):
                durations = [duration_ns(v) for v in [preparation, sample, client]]
                assert int(rounds) == 25 and 0 < durations[1] <= durations[2]
                order_rows.append(",".join(map(str, [run, pos, rtt, rounds, *durations])))
        files["order.csv"] = "\n".join(order_rows) + "\n"
        report = (directory / "handover.log").read_text()
        assert "test result: ok. 1 passed; 0 failed" in report
        data = re.search(r"vault_handover,(\d+),(\d+),(\d+),(\d+),(\d+)", report).groups()
        assert tuple(map(int, data[:3])) == (3, 4, 1) and int(data[4]) > 0
        files["handover.csv"] = ("masters,slots_per_master,pending_deliveries,handover_ns,proof_bytes,process_peak_rss_bytes\n"
                                 + ",".join([*data, str(peak_rss(report))]) + "\n")
    return files


def timing(name, ops=OPS):
    results = defaultdict(dict)
    for row in records(name):
        op, i = row["operation"], int(row["batch"])
        assert i not in results[op] and int(row["repeats"]) == ops[op]
        results[op][i] = int(row["elapsed_ns"]) / int(row["repeats"]) / 1000
    assert set(results) == set(ops)
    for op, values in results.items():
        assert set(values) == set(range(1, 16))
        samples = sorted(values.values())
        print(f"{name:12} {op:12} us  {samples[3]:9.5f} {samples[7]:9.5f} {samples[11]:9.5f}")
    return {op: sorted(v.values())[7] for op, v in results.items()}


def rounding():
    rows, norms = {}, {}
    for row in records("rounding"):
        i, l2, width, n, failed, errors = map(int, row.values())
        assert 0 < l2 <= B2 and norms.setdefault(i, l2) == l2
        assert (i, width) not in rows and n == 256
        assert failed <= n and failed <= errors <= failed * N
        rows[i, width] = n, failed, errors
    assert len(rows) == 24
    for d in [30, 29, 28, 27, 26, 17]:
        n, failures, wrong = (sum(v) for v in zip(*(rows[i, d] for i in range(4))))
        size = (42 * N * d) // 8 + N
        print(f"{d} bits   {size} B   {failures}/{n} failures   {wrong}/{n*N} wrong bits")
        if d == 30:
            assert not wrong
        if d == 17:
            assert failures == n
    # The current code uses a rounded reciprocal for c_v, not division by q.
    reciprocal = ((1 << 40) + Q // 2) // Q
    assert reciprocal == 1024
    rounding_bound = math.ceil(Q / 512 + (1 << 30) - Q + 0.5)
    threshold = Q // 4 - rounding_bound
    log2_bound = math.log2(2 * N) - threshold**2 / (4 * (1 + B2) * math.log(2))
    print("epsilon_v <=", rounding_bound, "T =", threshold, "log2 bound =", log2_bound)
    typical = math.sqrt(42 * N) * 150_000
    print("17-bit scale heuristic", Q * typical / ((1 << 17) * math.sqrt(12)))
    for days in (1095, 1096):
        pulses = days * 86400 // 600
        print(days, pulses, pulses * 5, (1 << 20) - 4096 - pulses * 5, pulses * 29568)


def cache_storage():
    b_packed = 6 * 30 * N * 30 // 8
    b_transpose = 30 * 6 * N * 4
    a_transpose = 12 * 6 * N * 4
    previous = b_packed + b_transpose + (42 * 6 * N * 4)
    current = b_packed + b_transpose
    assert (previous, current, a_transpose) == (615_168, 357_120, 73_728)
    print(f"Per MPK arrays {previous:,} -> {current:,} bytes ({1-current/previous:.2%} reduction)")
    print(f"32 MPKs {32*current:,} bytes ({32*current/2**20:.2f} MiB), plus {a_transpose:,} bytes per shared seed")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--capture", type=Path, help="Import the directory produced by benchmark.py")
    parser.add_argument("--label", choices=["current", "review-base"], default="current")
    args = parser.parse_args()
    if args.capture:
        files = capture(args.capture / "crypto.log", args.label)
        files.update(capture_storage(args.capture, args.label))
        with tempfile.TemporaryDirectory(dir=ROOT) as scratch:
            for name, content in files.items():
                (Path(scratch) / name).write_text(content, encoding="utf-8")
            for name in files:
                (Path(scratch) / name).replace(ROOT / name)
    rounding()
    cache_storage()
    before, after, current = timing("before"), timing("after"), timing("current")
    for op in before:
        print(f"{op:8} median before/after = {before[op] / after[op]:.3f}, historical after/current = {after[op] / current[op]:.3f}")
    if (ROOT / "review-base.csv").exists():
        review = timing("review-base")
        for op in OPS:
            print(f"{op:8} median current/review-base = {current[op] / review[op]:.3f}")
    for label in ["review-base-id", "current-id"]:
        if (ROOT / (label + ".csv")).exists():
            timing(label, ID_PATHS)
    for label in ["review-base", "current"]:
        if (ROOT / (label + "-sweep.csv")).exists():
            timing(label + "-sweep", {"0": 32, "1000": 32, "20000": 32})
            row, = records(label + "-vault")
            print(f"{label} vault import {int(row['import_ns']) / 1e9:.3f} s, "
                  f"largest chunk {int(row['max_chunk_bytes']):,} B, "
                  f"whole process peak RSS {int(row['process_peak_rss_bytes']) / (1 << 20):.2f} MiB")
