"""Recompute the paper's tables and conservative single-encryption bound."""
import argparse
import hashlib
import csv
import re
import json
import statistics
import math
from collections import defaultdict
from pathlib import Path

from verify_artifacts import DATASETS

ROOT = Path(__file__).resolve().parent
DATA = ROOT
HISTORICAL = {
    "original": ("c78840a0292ac6c1d71428925ba4911655d1a623", "e776297f806f63905b123969513ce12501ec889b"),
    "review-base": ("133642064b5f2eee2d3bc6d98615d30233892fd1", "d79d1a73f714291703bf7721414ac69c24138c06"),
}
Q = (1 << 30) - (1 << 18) + 1
B2 = 268_335_000_000_000
N = 256


def records(name):
    with (DATA / (name + ".csv")).open(encoding="utf-8") as f:
        yield from csv.DictReader(f)


OPS = {"raw_id": 32, "clone": 1024, "raw_enc": 32, "enc": 256, "dec": 256}
ID_PATHS = {"shared": 32, "equal_bytes": 32, "uncached": 32}


def capture(log, label, timings_only=False):
    source = log.read_text(encoding="utf-8")
    n = 2 if label == "original" or timings_only else 3
    assert f"test result: ok. {n} passed; 0 failed" in source
    counts = re.findall(r"rounding,(\d+,\d+,\d+,\d+,\d+,\d+)", source)
    if timings_only:
        assert label == "current" and not counts
    else:
        assert counts == (ROOT / "rounding.csv").read_text().splitlines()[1:]
    files = {}
    for tag, suffix, ops in [("timing", "", OPS), ("id_path", "-id", ID_PATHS)]:
        if label == "original" and tag == "id_path":
            continue
        rows = re.findall(rf"{tag},(\d+),(\w+),(\d+),(\d+)", source)
        assert len(rows) == 15 * len(ops)
        assert {(int(b), op) for b, op, _, _ in rows} == {
            (i, op) for i in range(1, 16) for op in ops
        }
        assert all(int(n) == ops[op] and int(ns) > 0 for _, op, n, ns in rows)
        lines = ["batch,operation,repeats,elapsed_ns", *(",".join(r) for r in rows)]
        files[label + suffix + ".csv"] = "\n".join(lines) + "\n"
    return files


def log_path(directory, name):
    # Collection logs use .log; distributed raw transcripts use .txt.
    path = directory / (name + ".log")
    return path if path.is_file() else directory / (name + ".txt")


def peak_rss(report):
    rss = re.search(r"^\s*(\d+)\s+maximum resident set size", report, re.MULTILINE)
    if rss:
        return int(rss[1])
    return 1024 * int(re.search(r"Maximum resident set size \(kbytes\): (\d+)", report)[1])


def duration_ns(duration):
    value, unit = re.fullmatch(r"([0-9.]+)(s|ms|µs|ns)", duration).groups()
    return round(float(value) * {"s": 1e9, "ms": 1e6, "µs": 1e3, "ns": 1}[unit])


def capture_storage(directory, label):
    vault = log_path(directory, "vault").read_text()
    sweep = log_path(directory, "sweep").read_text()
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
        order_rows = ["run,position,rtt_ms,rounds,preparation_ns,sample_g_ns,through_client_ns,contribute_ns,aggregate_ns,recover_ns"]
        for run, name in enumerate(["order", "order-2", "order-3", "order-4"], 1):
            order = log_path(directory, name).read_text()
            assert "test result: ok. 1 passed; 0 failed" in order
            stages = re.findall(r"stages_ns,(\d+),(\d+),(\d+)", order)
            assert len(stages) == 2
            prep = re.findall(r"offline preparation=(\S+)", order)
            totals = re.findall(r"9-of-13 RTT=(\d+)ms rounds=(\d+) SampleG=(\S+) through client=(\S+)", order)
            expected = [10, 2] if run in (2, 3) else [2, 10]
            assert len(prep) == 2 and [int(t[0]) for t in totals] == expected
            for pos, (preparation, (rtt, rounds, sample, client)) in enumerate(zip(prep, totals), 1):
                durations = [duration_ns(v) for v in [preparation, sample, client]]
                assert int(rounds) == 25 and 0 < durations[1] <= durations[2]
                parts = list(map(int, stages[pos - 1]))
                assert sum(parts) == durations[2] - durations[1]
                order_rows.append(",".join(map(str, [run, pos, rtt, rounds, *durations, *parts])))
        files["order.csv"] = "\n".join(order_rows) + "\n"
        report = log_path(directory, "handover").read_text()
        assert "test result: ok. 1 passed; 0 failed" in report
        data = re.search(r"vault_handover,(\d+),(\d+),(\d+),(\d+),(\d+)", report).groups()
        assert tuple(map(int, data[:3])) == (3, 4, 1) and int(data[4]) > 0
        files["handover.csv"] = ("masters,slots_per_master,pending_deliveries,handover_ns,proof_bytes,process_peak_rss_bytes\n"
                                 + ",".join([*data, str(peak_rss(report))]) + "\n")
        extras = [
            ("wal", r"wal_replay,(\d+),(\d+),(\d+)", "frames,reopen_ns,bitmap_words"),
            ("page", r"page_expiry,(\d+),(\d+),(\d+),(\d+)", "slots,expired,expiry_ns,encoded_page_bytes"),
            ("public", r"public_tpk,canonical=(\d+),signed=(\d+)", "canonical_bytes,signed_bytes"),
        ]
        for name, pattern, columns in extras:
            report = log_path(directory, name).read_text()
            assert "test result: ok. 1 passed; 0 failed" in report
            data, = re.findall(pattern, report)
            files[name+".csv"] = columns + ",process_peak_rss_bytes\n" + ",".join((*data, str(peak_rss(report)))) + "\n"
        samples = re.findall(r"staged_expiry,(\d+),(\d+),(\d+)", log_path(directory, "page").read_text())
        assert [int(s) for s, _, _ in samples] == list(range(1, 48))
        assert all(int(ns) > 0 and int(size) == 8 + (63 - int(s)) * 20 for s, ns, size in samples)
        files["staged-expiry.csv"] = "slot,expiry_ns,encoded_page_bytes\n" + "".join(",".join(row) + "\n" for row in samples)
        refill = log_path(directory, "refill").read_text()
        assert "test result: ok. 1 passed; 0 failed" in refill
        cold, cached = re.search(r"3-of-5 one slot cold=(\S+) cached=(\S+)", refill).groups()
        files["refill.csv"] = (
            "cold_ns,cached_ns,process_peak_rss_bytes\n"
            + f"{duration_ns(cold)},{duration_ns(cached)},{peak_rss(refill)}\n"
        )
        report = log_path(directory, "small").read_text()
        assert "test result: ok. 1 passed; 0 failed" in report
        small = re.findall(r"(\d+)-of-(\d+) RTT=0ms rounds=(\d+)", report)
        assert small == [("3", "5", "25"), ("4", "6", "25")]
        files["small.csv"] = "threshold,members,rounds\n" + "".join(",".join(row)+"\n" for row in small)
    return files


def timing(name, ops=OPS):
    results = defaultdict(dict)
    for row in records(name):
        op, i = row["operation"], int(row["batch"])
        assert i not in results[op] and int(row["repeats"]) == ops[op]
        assert int(row["elapsed_ns"]) > 0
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


def summary():
    rows = [{k:int(v) for k,v in row.items()} for row in records("order")]
    assert len(rows) == 8
    assert {(r["run"],r["position"],r["rtt_ms"]) for r in rows} == {
        (i,j,delays[j-1]) for i,delays in enumerate([[2,10],[10,2],[10,2],[2,10]],1) for j in (1,2)
    }
    for row in rows:
        assert row["rounds"] == 25 and all(v > 0 for v in row.values())
        assert row["through_client_ns"] == sum(row[k+"_ns"] for k in ("sample_g","contribute","aggregate","recover"))
        row["serial_ns"] = row["preparation_ns"] + row["through_client_ns"]
    for rtt in (2,10):
        obs = [r for r in rows if r["rtt_ms"] == rtt]
        for k in ("preparation","sample_g","contribute","aggregate","recover","through_client","serial"):
            xs = [r[k+"_ns"]/1e6 for r in obs]
            print(f"RTT={rtt} {k:16} median ms {statistics.median(xs):.5f} [{min(xs):.4f}, {max(xs):.4f}]")
    for name, expected in [
        ("handover",(3,4,1)),("page",(65,1)),("wal",(4096,)),("public",(165,3514)),
    ]:
        row, = records(name)
        nums = tuple(map(int, row.values()))
        assert nums[:len(expected)] == expected and min(nums) > 0
        if name == "page":
            assert int(row["encoded_page_bytes"]) == 8 + 63*20
        if name == "wal":
            assert int(row["bitmap_words"]) == 194
        print(name, row, "peak MiB", round(int(row["process_peak_rss_bytes"])/2**20,2))
    refill, = records("refill")
    assert all(int(v) > 0 for v in refill.values())
    print("3/5 single-slot refill", refill)
    samples = sorted(int(row["expiry_ns"]) for row in records("staged-expiry"))
    assert len(samples) == 47
    print("Single expiry during staged refill, us: median %.3f, nearest-rank p95 %.3f, max %.3f"
          % (samples[23] / 1000, samples[44] / 1000, samples[-1] / 1000))
    assert [tuple(map(int,r.values())) for r in records("small")] == [(3,5,25),(4,6,25)]


def report(label):
    timing(label)
    if label == "original":
        return
    timing(label + "-id", ID_PATHS)
    timing(label + "-sweep", {"0": 32, "1000": 32, "20000": 32})
    row, = records(label + "-vault")
    assert (int(row["masters"]),int(row["slots_per_master"])) == (5,65)
    assert int(row["all_chunk_bytes"]) > int(row["max_chunk_bytes"])*5 > 0
    print(label, row, "peak MiB", round(int(row["process_peak_rss_bytes"])/2**20,2))
    if label == "current":
        summary()


def dataset_files(directory, label, manifest):
    assert manifest["dirty"] is False
    assert re.fullmatch("[0-9a-f]{40}", manifest["source"])
    expected = HISTORICAL.get(label, (manifest["source"], manifest["source"]))
    assert (manifest["source"], manifest["fixture"]) == expected
    assert manifest["profile"] == "test"
    assert [manifest[k] for k in ("build_jobs", "rayon_threads", "test_threads")] == [2, 2, 1]
    files = capture(log_path(directory, "crypto"), label, manifest.get("timings_only", False))
    if label != "original":
        files.update(capture_storage(directory, label))
    return files


def checksums(directory):
    entries = []
    for path in sorted(directory.rglob("*"), key=lambda p: p.relative_to(directory).as_posix()):
        if path.is_file() and path.name != "SHA256SUMS":
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
            entries.append(f"{digest}  {path.relative_to(directory).as_posix()}\n")
    return "".join(entries)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--capture", type=Path, help="Read benchmark.py raw logs")
    parser.add_argument("--output", type=Path, help="New directory for the dataset")
    parser.add_argument("--label", choices=["original", "review-base", "current"], default="current")
    parser.add_argument("--datasets", type=Path, default=DATASETS, help="Parent of the measurement datasets")
    args = parser.parse_args()
    if not __debug__:
        parser.error("validation requires Python assertions")
    if bool(args.capture) != bool(args.output):
        parser.error("--capture and --output must be supplied together")
    if args.capture:
        manifest_path = args.capture / "manifest.json"
        files = dataset_files(args.capture, args.label, json.loads(manifest_path.read_text()))
        DATA = args.output
        DATA.mkdir(parents=True, exist_ok=False)
        for name, content in files.items():
            (DATA / name).write_bytes(content.encode("utf-8"))
        (DATA / "manifest.json").write_bytes(manifest_path.read_bytes())
        raw_dir = DATA / "raw"
        raw_dir.mkdir()
        for path in sorted(args.capture.glob("*.log")):
            if path.name != "build.log":
                (raw_dir / (path.stem + ".txt")).write_bytes(path.read_bytes())
        (DATA / "SHA256SUMS").write_bytes(checksums(DATA).encode("utf-8"))
        report(args.label)
    else:
        if not args.datasets.is_dir():
            parser.error(f"Missing {args.datasets}. See Published measurements in README.md or use --datasets.")
        rounding()
        cache_storage()
        datasets = [(name, name) for name in ("original", "review-base", "current")]
        for repeat in ("final-cli", "worker-cleanup"):
            if (args.datasets / repeat).is_dir():
                datasets.append((repeat, "current"))
        for directory, label in datasets:
            DATA = args.datasets / directory
            assert (DATA / "SHA256SUMS").read_text() == checksums(DATA)
            manifest = json.loads((DATA / "manifest.json").read_text())
            for name, content in dataset_files(DATA / "raw", label, manifest).items():
                assert (DATA / name).read_text() == content, (label, name)
            print(directory, manifest["source"])
            report(label)
