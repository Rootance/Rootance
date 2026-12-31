#!/usr/bin/env python3
"""16 GB Host-Friendly Incremental Cached Source Mutation Auditor (`RTA-CN-UPGRADE` §3.3).

Adapts `crypto-notes/notes/000001-threshold-ml-dsa/code/tools/{random-mutants.py,test-mutants.py}`
to Rootance's workspace and 16 GB RAM host guardrails:

- **Zero `target/` cloning**: Applies 1 source mutation at a time in-place inside a signal-safe
  `try/finally` restoration block so incremental `[profile.test]` (`incremental = true`,
  `codegen-units = 256`) recompiles only the single touched CGU in ~1s with `< 2.5 GB` RSS.
- **Strictly serialized Cargo execution**: Runs one `cargo nextest` (or `cargo test` fallback)
  process at a time with `CARGO_BUILD_JOBS=2` and `RAYON_NUM_THREADS=2`, never overriding `RUSTFLAGS`.
- **Single-test killer cache (`misc/mutants/kill_map.tsv`)**:
  Records `mutant_id -> (verdict, source_digest, package, killer_filter, elapsed_s)`.
  - `--cached`: Skips rows whose target source file + mutation row digest already match a verified
    `caught` entry in `kill_map.tsv`, and runs only the single targeted killer test for new or
    modified files (`< 3 min` even across large edits, `< 1 s` when clean).
  - `--rerun-all`: Forces re-execution of the targeted killer test for every row in
    `misc/mutants/critical_mutants.tsv` regardless of digest cache hits.
  - `--sample <crate_dir> <count>`: Deterministically draws `count` candidate mutations from a
    crate's `src/` tree using SHA-256 seeding (`random-mutants.py` algorithm).
"""

from __future__ import annotations

import argparse
import dataclasses
import hashlib
import os
import pathlib
import re
import shutil
import signal
import subprocess
import sys
import time


REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
TRACKED_MUTANTS_TSV = REPO_ROOT / "scripts" / "critical_mutants.tsv"
MISC_MUTANTS_TSV = REPO_ROOT / "misc" / "mutants" / "critical_mutants.tsv"
DEFAULT_MUTANTS_TSV = TRACKED_MUTANTS_TSV if TRACKED_MUTANTS_TSV.is_file() else MISC_MUTANTS_TSV
DEFAULT_KILL_MAP_TSV = REPO_ROOT / "misc" / "mutants" / "kill_map.tsv"


@dataclasses.dataclass(frozen=True)
class MutantSpec:
    mutant_id: str
    rel_path: str
    old_text: str
    new_text: str
    package: str
    killer_filter: str
    rationale: str


@dataclasses.dataclass
class KillRecord:
    mutant_id: str
    verdict: str
    digest: str
    package: str
    killer_filter: str
    elapsed_s: float


def unescape_tsv_field(raw: str) -> str:
    return raw.replace("\\n", "\n").replace("\\t", "\t")


def load_mutants(path: pathlib.Path, only_regex: str) -> list[MutantSpec]:
    if not path.is_file():
        raise FileNotFoundError(f"mutant list not found: {path}")
    specs: list[MutantSpec] = []
    seen_ids: set[str] = set()
    filt = re.compile(only_regex) if only_regex else None
    for lineno, raw_line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        parts = raw_line.split("\t")
        if len(parts) < 6:
            raise ValueError(f"{path}:{lineno}: expected >= 6 TSV columns, got {len(parts)}")
        mid = parts[0].strip()
        if filt and not filt.search(mid):
            continue
        if mid in seen_ids:
            raise ValueError(f"{path}:{lineno}: duplicate mutant_id `{mid}`")
        seen_ids.add(mid)
        specs.append(
            MutantSpec(
                mutant_id=mid,
                rel_path=parts[1].strip(),
                old_text=unescape_tsv_field(parts[2]),
                new_text=unescape_tsv_field(parts[3]),
                package=parts[4].strip(),
                killer_filter=parts[5].strip(),
                rationale=parts[6].strip() if len(parts) > 6 else "",
            )
        )
    return specs


def strip_line_comments_for_digest(rs_bytes: bytes) -> bytes:
    return re.sub(rb"(?m)^[ \t]*//(?![/!]).*?\n", b"\n", rs_bytes)


def compute_mutant_digest(spec: MutantSpec) -> str:
    target = REPO_ROOT / spec.rel_path
    h = hashlib.sha256()
    h.update(spec.rel_path.encode("utf-8"))
    h.update(b"\0")
    h.update(spec.old_text.encode("utf-8"))
    h.update(b"\0")
    h.update(spec.new_text.encode("utf-8"))
    h.update(b"\0")
    h.update(spec.package.encode("utf-8"))
    h.update(b"\0")
    h.update(spec.killer_filter.encode("utf-8"))
    h.update(b"\0")
    if target.is_file():
        raw = target.read_bytes()
        h.update(strip_line_comments_for_digest(raw))
        h.update(f"|occ={raw.count(spec.old_text.encode('utf-8'))}".encode("utf-8"))
    return h.hexdigest()[:12]


def load_kill_map(path: pathlib.Path) -> dict[str, KillRecord]:
    records: dict[str, KillRecord] = {}
    if not path.is_file():
        return records
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        s = raw_line.strip()
        if not s or s.startswith("#"):
            continue
        parts = raw_line.split("\t")
        if len(parts) < 6:
            continue
        records[parts[0]] = KillRecord(
            mutant_id=parts[0],
            verdict=parts[1],
            digest=parts[2],
            package=parts[3],
            killer_filter=parts[4],
            elapsed_s=float(parts[5]),
        )
    return records


def save_kill_map(path: pathlib.Path, specs: list[MutantSpec], records: dict[str, KillRecord]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    lines = [
        "# Generated by `python3 -B scripts/mutation_audit.py`",
        "# mutant_id\tverdict\tdigest\tpackage\tkiller_filter\telapsed_s",
    ]
    caught = 0
    for sp in specs:
        rec = records.get(sp.mutant_id)
        if rec is None:
            continue
        if rec.verdict in ("caught", "does_not_compile"):
            caught += 1
        lines.append(
            f"{rec.mutant_id}\t{rec.verdict}\t{rec.digest}\t{rec.package}\t"
            f"{rec.killer_filter}\t{rec.elapsed_s:.2f}"
        )
    lines.append(f"# summary: {caught}/{len(specs)} critical security mutants killed")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def has_nextest() -> bool:
    if shutil.which("cargo-nextest") is None:
        return False
    proc = subprocess.run(
        ["cargo", "nextest", "--version"],
        cwd=REPO_ROOT,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=False,
    )
    return proc.returncode == 0


def run_targeted_test(
    use_nextest: bool,
    package: str,
    killer_filter: str,
    timeout_s: int,
) -> tuple[int, str, float]:
    """Runs the single targeted killer test filter with 16 GB RAM host parallelism bounds."""
    env = dict(os.environ)
    env["CARGO_BUILD_JOBS"] = env.get("CARGO_BUILD_JOBS", "2")
    env["RAYON_NUM_THREADS"] = env.get("RAYON_NUM_THREADS", "2")
    env["CARGO_TERM_COLOR"] = "never"

    # Optional `<target_kind>:<target_name>::<test_substring>` syntax in `killer_filter`,
    # e.g. `test:dropped_rules_audit::rule_drop_` or plain `<test_substring>`.
    target_args: list[str] = []
    filt_str = killer_filter
    if "::" in killer_filter and killer_filter.split("::", 1)[0].startswith(("test:", "lib")):
        head, filt_str = killer_filter.split("::", 1)
        if head == "lib":
            target_args = ["--lib"]
        elif head.startswith("test:"):
            target_args = ["--test", head.split(":", 1)[1]]

    filt_args = [filt_str] if filt_str else []
    if use_nextest:
        cmd = [
            "cargo",
            "nextest",
            "run",
            "--locked",
            "-p",
            package,
            *target_args,
            *filt_args,
        ]
    else:
        cmd = [
            "cargo",
            "test",
            "--locked",
            "-p",
            package,
            *target_args,
            *filt_args,
            "--",
            "--test-threads=2",
        ]

    t0 = time.monotonic()
    proc = subprocess.Popen(
        cmd,
        cwd=REPO_ROOT,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        start_new_session=True,
    )
    try:
        out_s, err_s = proc.communicate(timeout=timeout_s)
        elapsed = time.monotonic() - t0
        return proc.returncode, err_s + "\n" + out_s, elapsed
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        proc.communicate()
        return 124, "TIMEOUT", time.monotonic() - t0


SWAPS = [
    (" <= ", " < "),
    (" < ", " <= "),
    (" >= ", " > "),
    (" > ", " >= "),
    (" == ", " != "),
    (" != ", " == "),
    (" && ", " || "),
    (" || ", " && "),
    (" + ", " - "),
    (" - ", " + "),
    ("wrapping_add", "wrapping_sub"),
    ("wrapping_sub", "wrapping_add"),
]
SKIP_LINE_RE = re.compile(
    r"^\s*(?://|#\[|#!\[|use |pub use |mod |pub mod |impl|where|type |pub type |trait |"
    r"(?:pub(?:\(\w+\))? )?(?:const )?(?:unsafe )?fn |(?:debug_)?assert|const _|\"|[A-Z]\w*\(?.* => )"
)


def sample_random_mutants(crate_rel: str, count: int) -> int:
    """Deterministic SHA-256 seeded mutant sampler ported from `000001/code/tools/random-mutants.py`."""
    crate_dir = (REPO_ROOT / crate_rel).resolve()
    src_dir = crate_dir / "src"
    if not src_dir.is_dir():
        print(f"error: `{src_dir}` does not exist", file=sys.stderr)
        return 2
    found: list[tuple[str, str, str]] = []
    draw = lambda item: hashlib.sha256("\t".join((crate_rel, *item)).encode("utf-8")).digest()

    for path in sorted(src_dir.rglob("*.rs")):
        rel_to_repo = str(path.relative_to(REPO_ROOT))
        if "test" in rel_to_repo:
            continue
        text = path.read_text(encoding="utf-8")
        prod_head = re.split(
            r"(?m)^#\[cfg\((?:all\()?test\b.*\n(?:#\[.*\n)*(?:pub(?:\(\w+\))? )?mod \w+ \{",
            text,
        )[0]
        lines = prod_head.split("\n")
        for k, line in enumerate(lines[:-1]):
            if SKIP_LINE_RE.match(line) or "\t" in line or "\\n" in line:
                continue
            code = re.sub(r'"(\\.|[^"])*"', lambda m: "_" * len(m.group(0)), line.split("//")[0])
            muts: list[str] = []
            for old, new in SWAPS:
                for at in re.finditer(re.escape(old), code):
                    muts.append(line[: at.start()] + new + line[at.end() :])
            if not muts:
                continue
            above = next(
                (
                    n
                    for n in range(4)
                    if k >= n and text.count("\n".join(lines[k - n : k + 1]) + "\n") == 1
                ),
                None,
            )
            if above is None:
                continue
            prefix = "".join(x + "\\n" for x in lines[k - above : k])
            rows = [(rel_to_repo, prefix + line + "\\n", prefix + m + "\\n") for m in muts]
            found.extend(sorted(rows, key=draw)[:1])

    found.sort(key=draw)
    pkg_name = crate_dir.name
    print(f"# Sampled {min(count, len(found))} mutants from {crate_rel} ({len(found)} eligible lines)")
    for idx, (rel_p, old_s, new_s) in enumerate(sorted(found[:count]), start=1):
        print(f"S{idx:02d}\t{rel_p}\t{old_s}\t{new_s}\t{pkg_name}\tlib::\tsampled")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--list", type=pathlib.Path, default=DEFAULT_MUTANTS_TSV)
    ap.add_argument("--kill-map", type=pathlib.Path, default=DEFAULT_KILL_MAP_TSV)
    ap.add_argument("--only", default="", help="Regex filter on `mutant_id`")
    ap.add_argument(
        "--cached",
        action="store_true",
        help="Skip mutants whose source+spec SHA-256 digest matches a verified kill in `kill_map.tsv`",
    )
    ap.add_argument(
        "--rerun-all",
        action="store_true",
        help="Force re-running every mutant's single killer test even on digest cache hit",
    )
    ap.add_argument(
        "--timeout",
        type=int,
        default=int(os.environ.get("MUTANT_TIMEOUT_SECONDS", "300")),
        help="Per-mutant Cargo timeout in seconds",
    )
    ap.add_argument(
        "--sample",
        nargs=2,
        metavar=("CRATE_DIR", "COUNT"),
        help="Sample COUNT deterministic random mutants from CRATE_DIR and print TSV rows",
    )
    args = ap.parse_args()

    if args.sample:
        return sample_random_mutants(args.sample[0], int(args.sample[1]))

    all_specs = load_mutants(args.list, "")
    run_specs = load_mutants(args.list, args.only)
    if not run_specs:
        print("error: no mutant rows matched", file=sys.stderr)
        return 2

    # Pre-validate that every mutant snippet uniquely applies before running anything!
    for sp in run_specs:
        fpath = REPO_ROOT / sp.rel_path
        if not fpath.is_file():
            print(f"error: {sp.mutant_id}: missing file {sp.rel_path}", file=sys.stderr)
            return 2
        src = fpath.read_text(encoding="utf-8")
        occ = src.count(sp.old_text)
        if occ != 1:
            print(
                f"error: {sp.mutant_id}: target snippet occurs {occ} times in {sp.rel_path} (expected 1)",
                file=sys.stderr,
            )
            return 2
        if sp.old_text == sp.new_text:
            print(f"error: {sp.mutant_id}: new_text identical to old_text", file=sys.stderr)
            return 2

    records = load_kill_map(args.kill_map)
    use_nextest = has_nextest()

    # Determine which rows actually need execution:
    todo: list[tuple[MutantSpec, str]] = []
    cached_hits = 0
    for sp in run_specs:
        dig = compute_mutant_digest(sp)
        existing = records.get(sp.mutant_id)
        if (
            args.cached
            and not args.rerun_all
            and existing is not None
            and existing.digest == dig
            and existing.verdict in ("caught", "does_not_compile")
        ):
            cached_hits += 1
            continue
        todo.append((sp, dig))

    if not todo:
        print(
            f"RTA MUTATION AUDIT (`--cached`): {cached_hits}/{len(run_specs)} critical mutants "
            "verified clean via SHA-256 source+killer digest cache (0 survivors)."
        )
        return 0

    # Verify unique baseline killer tests pass on the unmutated tree first!
    # Use `max(args.timeout, 420)` on baseline warm-up so a cold `[profile.test]` build of
    # `commonware-*` + `rta-node` with `CARGO_BUILD_JOBS=2` never hits a premature timeout, and
    # coalesce multiple `test:<bin>::...` killers from the same small test binary into one pass.
    baseline_groups: dict[tuple[str, str], list[str]] = {}
    for sp, _ in todo:
        if "::" in sp.killer_filter and sp.killer_filter.split("::", 1)[0].startswith("test:"):
            head, sub = sp.killer_filter.split("::", 1)
            baseline_groups.setdefault((sp.package, head), []).append(sub)
        else:
            baseline_groups.setdefault((sp.package, sp.killer_filter), [])

    unique_killers: list[tuple[str, str]] = []
    for (pkg, key), subs in sorted(baseline_groups.items()):
        if key.startswith("test:") and len(set(subs)) > 1:
            # Run the whole integration test binary once in baseline check (< 1s for dropped_rules_audit).
            unique_killers.append((pkg, f"{key}::"))
        elif key.startswith("test:") and subs:
            unique_killers.append((pkg, f"{key}::{subs[0]}"))
        else:
            unique_killers.append((pkg, key))

    baseline_timeout = max(args.timeout, 420)
    print(
        f"[mutation-audit] {cached_hits} cached hits, {len(todo)} mutants to execute "
        f"(runner={'cargo-nextest' if use_nextest else 'cargo-test'}); checking {len(unique_killers)} baseline targets..."
    )
    for pkg, kfilt in unique_killers:
        rc, out, dt = run_targeted_test(use_nextest, pkg, kfilt, baseline_timeout)
        if rc != 0:
            sys.stderr.write(out[-1200:])
            print(
                f"error: baseline killer `{pkg} :: {kfilt}` failed on unmutated source (rc={rc})",
                file=sys.stderr,
            )
            return 2

    active_restore: tuple[pathlib.Path, str] | None = None

    def restore_on_signal(signum: int, _frame: object) -> None:
        nonlocal active_restore
        if active_restore is not None:
            p, orig = active_restore
            p.write_text(orig, encoding="utf-8")
            active_restore = None
        sys.exit(128 + signum)

    old_sigint = signal.signal(signal.SIGINT, restore_on_signal)
    old_sigterm = signal.signal(signal.SIGTERM, restore_on_signal)

    survivors: list[MutantSpec] = []
    try:
        for idx, (sp, dig) in enumerate(todo, start=1):
            fpath = REPO_ROOT / sp.rel_path
            orig_text = fpath.read_text(encoding="utf-8")
            mutated_text = orig_text.replace(sp.old_text, sp.new_text, 1)
            active_restore = (fpath, orig_text)
            try:
                fpath.write_text(mutated_text, encoding="utf-8")
                rc, out, dt = run_targeted_test(
                    use_nextest, sp.package, sp.killer_filter, args.timeout
                )
            finally:
                fpath.write_text(orig_text, encoding="utf-8")
                active_restore = None

            if rc == 0:
                verdict = "SURVIVED"
                survivors.append(sp)
            elif rc == 124:
                verdict = "caught_timeout"
            elif "could not compile" in out or "error[" in out:
                verdict = "does_not_compile"
            else:
                verdict = "caught"

            records[sp.mutant_id] = KillRecord(
                mutant_id=sp.mutant_id,
                verdict=verdict,
                digest=dig,
                package=sp.package,
                killer_filter=sp.killer_filter,
                elapsed_s=dt,
            )
            save_kill_map(args.kill_map, all_specs, records)
            print(
                f"  [{idx:02d}/{len(todo):02d}] {sp.mutant_id:<28s} {verdict:<16s} "
                f"({dt:5.2f}s) <- {sp.package} :: {sp.killer_filter}"
            )
    finally:
        signal.signal(signal.SIGINT, old_sigint)
        signal.signal(signal.SIGTERM, old_sigterm)

    if survivors:
        for sp in survivors:
            print(
                f"FAIL: mutant {sp.mutant_id} ({sp.rel_path}: {sp.rationale}) SURVIVED `{sp.package} :: {sp.killer_filter}`!",
                file=sys.stderr,
            )
        return 1

    print(
        f"RTA MUTATION AUDIT: ALL {len(run_specs)} CRITICAL MUTANTS KILLED "
        f"({len(todo)} executed, {cached_hits} digest-cached, 0 survivors)"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
