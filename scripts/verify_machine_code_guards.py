#!/usr/bin/env python3
"""Machine-code security & determinism audit for compiled Rootance artifacts (`RTA-CN-UPGRADE` §2.4).

Adapts `crypto-notes` (`tools/ct/float/float.py` & `000001/code/tools/machine-code.py`) to both
macOS Mach-O / `.rlib` (`objdump` / `llvm-objdump`) and Linux ELF / `.rlib`:

1. **Zero Floating-Point Consensus & Crypto Machine-Code Gate**:
   Disassembles `librta_ct.rlib`, `librta_zk.rlib`, `librta_core.rlib`, and `librta_mpc.rlib`
   from `target/<profile>/deps/` (or `target/<profile>/`), scanning every instruction on `x86_64`
   and `aarch64` for hardware floating-point arithmetic/conversions or soft-float ABI calls.
   Any function outside `scripts/float_allowlist.txt` fails closed. Additionally, any symbol belonging
   to consensus or cryptographic modules is HARD-FORBIDDEN even if someone edits the allowlist.

2. **Anti-Folding Fault-Countermeasure Gate (`MlDsa65PrivateKey::sign_twice_and_verify`)**:
   Disassembles `librta_node.rlib` (or `rta-validator` binary when present, including under
   `--profile release` ThinLTO `codegen-units = 1`) and verifies that `sign_twice_and_verify`
   remains uninlined and retains **at least 2 distinct** underlying `try_sign_with_seed` call sites
   (`bl` on AArch64, `call` on x86_64) so compiler/LTO upgrades never fold the Groot Bruinderink–
   Pessl dual-sign fault check into a single pass.

Run after building `--profile ci` (or `--profile release`):
    python3 -B scripts/verify_machine_code_guards.py --profile ci
"""

from __future__ import annotations

import argparse
import os
import pathlib
import platform
import re
import shutil
import subprocess
import sys


REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
DEFAULT_ALLOWLIST = REPO_ROOT / "scripts" / "float_allowlist.txt"

# Adapted directly from `crypto-notes/tools/ct/float/float.py`:
X86_FP_OP = re.compile(
    r"^(?:"
    r"v?(?:add|sub|mul|div|sqrt|min|max|minmax|rcp\w*|rsqrt\w*|round|rndscale|reduce|scalef|"
    r"getexp|getmant|range|fixupimm|fpclass|exp2|frcz|fc?mulc|fc?maddc|dp\w*|h(?:add|sub)|"
    r"addsub|cmp\w*|u?comx?i?|4?fn?m(?:add|sub)\w*)(?:[ps][dsh]|bf16)[xyz]?"
    r"|v?cvt\w+|vbcstne\w+|pf\w+|pi2f\w"
    r"|f(?!ldz$|free|n?init$|n?clex$|incstp|decstp|nop|wait|xsave|xrstor|n?save|rstor|"
    r"n?st(?:cw|sw|env)|ld(?:cw|env)|emms|xch)\w+"
    r")$"
)

ARM_FP_OP = re.compile(
    r"^(?:"
    r"f(?!mov$|csel$|dup$|cpy$|abs$|neg$)\w+"
    r"|[su]cvtf\w*"
    r"|bf(?![icm]$|xil$)\w+"
    r"|(?:ld|st)b?f(?:add|max|min)\w*"
    r")$"
)

SOFT_FLOAT_SYM = re.compile(
    r"__(?:(?:add|sub|mul|div|neg|cmp|eq|ne|ge|gt|le|lt|unord|powi)[hsdtxb][fc][23]"
    r"|(?:extend|trunc)[hsdtxb]f[hsdtxb]f2"
    r"|fix(?:uns)?[hsdtxb]f[sdt]i"
    r"|float(?:un)?[sdt]i[hsdtxb]f)"
)

# Modules where floating-point instructions are unconditionally forbidden regardless of allowlist.
HARD_FORBIDDEN_SUBSTRINGS = (
    "rta_ct::",
    "rta_zk::",
    "rta_mpc::",
    "rta_core::chain_kernel::",
    "rta_core::state_delta::",
    "rta_core::state_tree::",
    "rta_core::block::",
    "rta_core::clock::",
    "rta_core::committee::",
    "rta_core::rewards::",
    "rta_core::stake::",
    "rta_core::ring::",
    "rta_core::keccak_simd::",
    "rta_core::fast_mldsa::",
    "rta_core::pq_tkd::",
    "rta_core::mp12_mpc::",
    "rta_core::bitsliced_mpc::",
    "rta_core::mtc_plants::",
    "rta_core::fast_plane::",
    "rta_core::dkg::",
    "rta_core::stash::",
    "rta_core::signer::",
    "rta_core::shamir::",
)

FUNC_HDR_RE = re.compile(r"^[0-9a-fA-F]+\s+<([^>]+)>:\s*$")
RELOC_LINE_RE = re.compile(
    r"^\s*[0-9a-fA-F]+:\s+(?:R_[A-Z0-9_]+|[A-Z0-9_]+_RELOC_[A-Z0-9_]+|RELOC_)\b"
)
# Matches `objdump -d --no-show-raw-insn` lines: `<hex-addr>:\t<mnemonic>[ <operands>]`.
INSN_LINE_RE = re.compile(r"^\s*[0-9a-fA-F]+:\s+([A-Za-z][A-Za-z0-9_.]*)(?:\s+(.*))?$")
X86_INSN_PREFIXES = frozenset(
    {
        "addr32",
        "data16",
        "data32",
        "lock",
        "rep",
        "repe",
        "repz",
        "repne",
        "repnz",
        "notrack",
        "bnd",
        "cs",
        "ds",
        "es",
        "fs",
        "gs",
        "ss",
        "rex",
        "rex.w",
        "rex.b",
        "rex.x",
        "rex.r",
        "rex.rb",
        "rex.rx",
        "rex.xb",
        "rex.rxb",
        "rex.wr",
        "rex.wb",
        "rex.wx",
        "rex.wrb",
        "rex.wrx",
        "rex.wxb",
        "rex.wrxb",
    }
)
X86_CALLEE_SAVED_REGS = frozenset({"%rbx", "%rbp", "%r12", "%r13", "%r14", "%r15"})
COMMENT_ADDR_RE = re.compile(r"#\s*(?:0x)?([0-9a-fA-F]+)\b")


def parse_insn_line(line: str, arch: str) -> tuple[str, str] | None:
    """Parses one `--no-show-raw-insn` disassembly line into `(mnemonic, operands)`."""
    if RELOC_LINE_RE.match(line):
        return None
    im = INSN_LINE_RE.match(line)
    if not im:
        return None
    op = im.group(1).lower()
    rest = (im.group(2) or "").strip()
    if arch == "x86_64":
        while op in X86_INSN_PREFIXES and rest:
            parts = rest.split(None, 1)
            next_op = parts[0].lower()
            if not re.fullmatch(r"[a-z][a-z0-9_.]*", next_op):
                break
            op = next_op
            rest = parts[1].strip() if len(parts) > 1 else ""
    return op, rest


def _parse_v0_base62(s: str, i: int) -> tuple[int, int]:
    """Parses RFC 2603 base-62 integer terminated by `_` (`_` alone = 0, else `val + 1`)."""
    if i < len(s) and s[i] == "_":
        return 0, i + 1
    alphabet = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
    val = 0
    while i < len(s) and s[i] != "_":
        d = alphabet.find(s[i])
        if d < 0:
            break
        val = val * 62 + d
        i += 1
    if i < len(s) and s[i] == "_":
        i += 1
    return val + 1, i


def _parse_v0_disambiguator(s: str, i: int) -> int:
    if i < len(s) and s[i] == "s":
        _, i = _parse_v0_base62(s, i + 1)
    return i


def _parse_v0_ident(s: str, i: int) -> tuple[str, int]:
    if i < len(s) and s[i] == "u":
        i += 1
    m = re.match(r"^(\d+)", s[i:])
    if not m:
        return "?", i + 1
    ln = int(m.group(1))
    i += len(m.group(1))
    if i < len(s) and s[i] == "_":
        i += 1
    ident = s[i : i + ln]
    return ident, i + ln


def rust_v0_demangle_def_path(raw_sym: str) -> str:
    """Demangles a Rust RFC 2603 v0 `_R...` symbol into its canonical defining path `crate::mod::item`."""
    sym = raw_sym.split(".llvm.", 1)[0]
    if sym.startswith("__R"):
        body = sym[3:]
    elif sym.startswith("_R"):
        body = sym[2:]
    else:
        return ""

    depth_guard = 0

    def parse_path(i: int) -> tuple[str, int]:
        nonlocal depth_guard
        depth_guard += 1
        if depth_guard > 96 or i >= len(body):
            return "?", len(body)
        tag = body[i]
        if tag == "C":
            i = _parse_v0_disambiguator(body, i + 1)
            ident, i = _parse_v0_ident(body, i)
            return ident, i
        if tag == "N":
            ns = body[i + 1] if i + 1 < len(body) else "?"
            i = _parse_v0_disambiguator(body, i + 2)
            parent, i = parse_path(i)
            if ns in ("C", "S"):
                return f"{parent}::{{closure}}", i
            ident, i = _parse_v0_ident(body, i)
            return f"{parent}::{ident}", i
        if tag == "M":
            i = _parse_v0_disambiguator(body, i + 1)
            _impl_mod, i = parse_path(i)
            self_ty, i = parse_type(i)
            return self_ty, i
        if tag == "X":
            i = _parse_v0_disambiguator(body, i + 1)
            _impl_mod, i = parse_path(i)
            self_ty, i = parse_type(i)
            _trait_p, i = parse_path(i)
            return self_ty, i
        if tag == "Y":
            self_ty, i = parse_type(i + 1)
            _trait_p, i = parse_path(i)
            return self_ty, i
        if tag == "I":
            base, i = parse_path(i + 1)
            args: list[str] = []
            while i < len(body) and body[i] != "E":
                arg, nxt = parse_generic_arg(i)
                if nxt <= i:
                    break
                args.append(arg)
                i = nxt
            if i < len(body) and body[i] == "E":
                i += 1
            return f"{base}<{', '.join(args)}>", i
        if tag == "B":
            ref_off, i_after = _parse_v0_base62(body, i + 1)
            if 0 <= ref_off < i:
                resolved, _ = parse_path(ref_off)
                return resolved, i_after
            return "?", i_after
        return "?", i + 1

    def parse_type(i: int) -> tuple[str, int]:
        if i >= len(body):
            return "?", i
        c = body[i]
        if c in "abcharstuvzde":
            return c, i + 1
        if c in "lmxyfgopn":
            return c, i + 1
        if c in ("R", "Q"):
            j = i + 1
            if j < len(body) and body[j] == "L":
                _, j = _parse_v0_base62(body, j + 1)
            inner, j = parse_type(j)
            return f"&{inner}", j
        if c in ("P", "O", "S"):
            inner, j = parse_type(i + 1)
            return f"[{inner}]", j
        if c == "A":
            inner, j = parse_type(i + 1)
            _, j = parse_const(j)
            return f"[{inner}; N]", j
        if c == "T":
            j = i + 1
            elems: list[str] = []
            while j < len(body) and body[j] != "E":
                el, nxt = parse_type(j)
                if nxt <= j:
                    break
                elems.append(el)
                j = nxt
            if j < len(body) and body[j] == "E":
                j += 1
            return f"({', '.join(elems)})", j
        if c == "B":
            ref_off, i_after = _parse_v0_base62(body, i + 1)
            if 0 <= ref_off < i:
                resolved, _ = parse_type(ref_off)
                return resolved, i_after
            return "?", i_after
        return parse_path(i)

    def parse_const(i: int) -> tuple[str, int]:
        if i >= len(body):
            return "0", i
        if body[i] == "B":
            _, j = _parse_v0_base62(body, i + 1)
            return "C", j
        if body[i] == "p":
            return "_", i + 1
        j = i + 1
        if j < len(body) and body[j] == "n":
            j += 1
        while j < len(body) and body[j] != "_":
            j += 1
        return "C", min(len(body), j + 1)

    def parse_generic_arg(i: int) -> tuple[str, int]:
        if i < len(body) and body[i] == "L":
            _, j = _parse_v0_base62(body, i + 1)
            return "'_", j
        if i < len(body) and body[i] == "K":
            return parse_const(i + 1)
        return parse_type(i)

    dem, _ = parse_path(0)
    return dem if dem and dem != "?" else ""


def defining_path_without_generics(demangled: str) -> str:
    """Strips `<...>` generic type arguments so `serde_json::Foo<rta_core::Bar>::visit`
    evaluates its defining crate (`serde_json::Foo::visit`) rather than type arguments."""
    out: list[str] = []
    depth = 0
    for ch in demangled:
        if ch == "<":
            depth += 1
        elif ch == ">":
            depth = max(0, depth - 1)
        elif depth == 0:
            out.append(ch)
    return "".join(out)


def rust_legacy_demangle(sym: str) -> str:
    """Lightweight demangler for Rust v0 (`_R...`) and legacy (`_ZN...E`) symbol names."""
    v0 = rust_v0_demangle_def_path(sym)
    if v0:
        return v0
    s = sym.lstrip("_")
    if not s.startswith("ZN") and sym.startswith("_ZN"):
        s = sym[1:]
    if s.startswith("ZN") and s.endswith("E"):
        body = s[2:-1]
        parts: list[str] = []
        idx = 0
        while idx < len(body):
            if body[idx] == "$":
                break
            m = re.match(r"^(\d+)", body[idx:])
            if not m:
                break
            ln = int(m.group(1))
            idx += len(m.group(1))
            seg = body[idx : idx + ln]
            idx += ln
            seg = (
                seg.replace("$LT$", "<")
                .replace("$GT$", ">")
                .replace("$LP$", "(")
                .replace("$RP$", ")")
                .replace("$C$", ",")
                .replace("$u20$", " ")
                .replace("$u7b$", "{")
                .replace("$u7d$", "}")
                .replace("..", "::")
            )
            parts.append(seg)
        if parts:
            # Drop trailing 17-char `h0123456789abcdef` hash component if present.
            if len(parts) > 1 and re.fullmatch(r"h[0-9a-f]{16}", parts[-1]):
                parts.pop()
            return "::".join(parts)
    return sym


def find_objdump() -> str:
    for cand in ("llvm-objdump", "objdump"):
        found = shutil.which(cand)
        if found:
            return found
    raise RuntimeError("neither `llvm-objdump` nor `objdump` found in PATH")


def detect_arch() -> str:
    mach = platform.machine().lower()
    if mach in ("arm64", "aarch64"):
        return "aarch64"
    if mach in ("x86_64", "amd64"):
        return "x86_64"
    raise RuntimeError(f"unsupported host architecture for machine-code guard: {mach}")


def target_dir_for_profile(profile: str) -> pathlib.Path:
    base = pathlib.Path(os.environ.get("CARGO_TARGET_DIR", REPO_ROOT / "target"))
    if profile == "dev":
        return base / "debug"
    return base / profile


def parse_cargo_artifacts_jsonl(
    lines: list[str],
    rlibs_out: dict[str, pathlib.Path],
    feat_counts: dict[str, int],
    bins_out: dict[str, pathlib.Path],
) -> None:
    """Extracts `.rlib` and binary artifact paths from Cargo JSON lines."""
    import json

    for line in lines:
        line = line.strip()
        if not line.startswith("{"):
            continue
        msg = json.loads(line)
        if msg.get("reason") != "compiler-artifact":
            continue
        target = msg.get("target", {})
        raw_name = target.get("name", "")
        target_name = raw_name.replace("-", "_")
        f_cnt = len(msg.get("features", []))
        for fn in msg.get("filenames", []):
            if fn.endswith(".rlib") and f_cnt >= feat_counts.get(target_name, -1):
                rlibs_out[target_name] = pathlib.Path(fn)
                feat_counts[target_name] = f_cnt
        exe = msg.get("executable")
        if exe and "bin" in target.get("kind", []):
            bins_out[raw_name] = pathlib.Path(exe)


def find_rlibs_via_cargo(
    profile: str,
    packages: tuple[str, ...],
    extra_bins: tuple[str, ...] = (),
) -> tuple[dict[str, pathlib.Path], dict[str, pathlib.Path]]:
    """Resolves exact `.rlib` and binary paths via `cargo build --message-format=json` (handles custom & Cargo 1.100+ `build-dir`)."""
    env = dict(os.environ)
    env.setdefault("CARGO_BUILD_JOBS", "2")
    cmd = ["cargo", "build", "--locked", "--lib", "--message-format=json"]
    if profile == "dev":
        pass
    elif profile == "release":
        cmd.append("--release")
    else:
        cmd.extend(["--profile", profile])
    for pkg in packages:
        cmd.extend(["-p", pkg])
    for bin_name in extra_bins:
        cmd.extend(["--bin", bin_name])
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
        raise RuntimeError(f"cargo build --message-format=json failed (rc={proc.returncode})")

    out: dict[str, pathlib.Path] = {}
    feat_counts: dict[str, int] = {}
    bins: dict[str, pathlib.Path] = {}
    parse_cargo_artifacts_jsonl(proc.stdout.splitlines(), out, feat_counts, bins)
    return out, bins


def find_rlib(
    profile_dir: pathlib.Path,
    crate_stem: str,
    cargo_map: dict[str, pathlib.Path],
) -> pathlib.Path:
    if crate_stem in cargo_map and cargo_map[crate_stem].is_file():
        return cargo_map[crate_stem]
    direct = profile_dir / f"lib{crate_stem}.rlib"
    if direct.is_file():
        return direct
    matches = sorted(
        (profile_dir / "deps").glob(f"lib{crate_stem}-*.rlib"),
        key=lambda p: p.stat().st_mtime,
        reverse=True,
    )
    if not matches:
        # Cargo 1.100+ new build-dir layout stores intermediate `.rlib`s in per-unit directories
        # under `target/<profile>/build-unit` or `target/build/...` rather than `target/<profile>/deps`.
        search_roots = [profile_dir]
        build_dir = profile_dir.parent / "build"
        if build_dir.is_dir():
            search_roots.append(build_dir)
        found: list[pathlib.Path] = []
        for root in search_roots:
            if root.is_dir():
                found.extend(root.rglob(f"lib{crate_stem}-*.rlib"))
        matches = sorted(found, key=lambda p: p.stat().st_mtime, reverse=True)
    if not matches:
        raise FileNotFoundError(
            f"could not find lib{crate_stem}.rlib under {profile_dir} "
            "(build `--profile` first or pass `--artifacts <cargo-json>`)"
        )
    return matches[0]


def load_allowlist(path: pathlib.Path) -> list[str]:
    patterns: list[str] = []
    if not path.is_file():
        return patterns
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.split("#", 1)[0].strip()
        if line:
            patterns.append(line)
    return patterns


def scan_rlib_for_floats(
    objdump_bin: str,
    arch: str,
    rlib_path: pathlib.Path,
    allowlist: list[str],
) -> tuple[int, int, list[str]]:
    fp_re = ARM_FP_OP if arch == "aarch64" else X86_FP_OP
    proc = subprocess.run(
        [objdump_bin, "-d", "--no-show-raw-insn", str(rlib_path)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        check=True,
    )
    cur_func = "<unknown>"
    insn_count = 0
    accepted_funcs: set[str] = set()
    violations: dict[str, set[str]] = {}

    for line in proc.stdout.splitlines():
        fh = FUNC_HDR_RE.match(line)
        if fh:
            cur_func = rust_legacy_demangle(fh.group(1))
            continue
        parsed = parse_insn_line(line, arch)
        if not parsed:
            continue
        op, rest = parsed
        insn_count += 1

        hit: str | None = None
        if fp_re.match(op):
            if arch == "x86_64" and op == "fstp" and rest.startswith("st("):
                pass
            else:
                hit = op
        elif op in ("bl", "call", "callq", "b", "jmp", "jmpq"):
            sm = SOFT_FLOAT_SYM.search(rest)
            if sm:
                hit = f"{sm.group(0)}()"

        if hit is not None:
            def_path = defining_path_without_generics(cur_func)
            hard_banned = any(sub in def_path for sub in HARD_FORBIDDEN_SUBSTRINGS)
            allowed = (not hard_banned) and any(pat in def_path for pat in allowlist)
            if allowed:
                accepted_funcs.add(cur_func)
            else:
                violations.setdefault(cur_func, set()).add(hit)

    fail_lines = [
        f"{rlib_path.name} :: {fn} -> {', '.join(sorted(ops))}"
        for fn, ops in sorted(violations.items())
    ]
    return insn_count, len(accepted_funcs), fail_lines


def find_nm() -> str | None:
    return shutil.which("llvm-nm") or shutil.which("nm")


def load_binary_symbol_maps(
    objdump_bin: str,
    artifact_path: pathlib.Path,
) -> tuple[list[str], dict[int, list[str]], dict[int, list[str]]]:
    """Loads target symbol candidates, `vaddr -> [raw_sym]`, and ELF GOT `slot_vaddr -> [raw_sym]`."""
    if artifact_path.suffix == ".rlib":
        return [], {}, {}

    target_cands: list[str] = []
    addr_to_syms: dict[int, list[str]] = {}
    nm_bin = find_nm()
    if nm_bin:
        proc = subprocess.run(
            [nm_bin, str(artifact_path)],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            check=False,
        )
        if proc.returncode == 0:
            for line in proc.stdout.splitlines():
                parts = line.split()
                if not parts:
                    continue
                raw_sym = parts[-1]
                if len(parts) >= 3:
                    try:
                        addr = int(parts[0], 16)
                        addr_to_syms.setdefault(addr, []).append(raw_sym)
                    except ValueError:
                        pass
                if "sign_twice_and_verify" not in raw_sym:
                    continue
                dem = rust_legacy_demangle(raw_sym)
                if "MlDsa65PrivateKey" in dem and "sign_twice_and_verify" in dem:
                    if raw_sym not in target_cands:
                        target_cands.append(raw_sym)
                    # Mach-O `nm` prefixes symbols with `_`, while some `objdump` versions match either form.
                    if raw_sym.startswith("_") and raw_sym[1:] not in target_cands:
                        target_cands.append(raw_sym[1:])

    # Resolve ELF PIE GOT-indirect calls (`call *0x...(%rip) # <got_addr> <_GLOBAL_OFFSET_TABLE_+...>`)
    # by mapping dynamic relocation offsets (`.rela.dyn` / `.rela.plt`) to target symbols.
    got_to_syms: dict[int, list[str]] = {}
    dyn = subprocess.run(
        [objdump_bin, "-R", str(artifact_path)],
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
        check=False,
    )
    if dyn.returncode == 0:
        for line in dyn.stdout.splitlines():
            parts = line.split()
            if len(parts) < 3:
                continue
            try:
                slot_addr = int(parts[0], 16)
            except ValueError:
                continue
            rtype = parts[1]
            val = parts[2]
            if rtype.endswith("RELATIVE"):
                m_target = re.search(r"(?:\+0x|^0x)([0-9a-fA-F]+)$", val)
                if m_target:
                    target_addr = int(m_target.group(1), 16)
                    syms = addr_to_syms.get(target_addr)
                    if syms:
                        got_to_syms.setdefault(slot_addr, []).extend(syms)
            elif any(k in rtype for k in ("GLOB_DAT", "JUMP_SLOT", "_64", "ABS64")):
                sym = val.split("@", 1)[0].split("+", 1)[0]
                if sym:
                    got_to_syms.setdefault(slot_addr, []).append(sym)

    # Fallback for `.relr.dyn` (`DT_RELR` packed relative relocations on modern Linux toolchains)
    # and non-PIE static `.got` slots where the target vaddr is stored directly in `.got` / `.got.plt`.
    if addr_to_syms:
        got_dump = subprocess.run(
            [objdump_bin, "-s", "-j", ".got", "-j", ".got.plt", str(artifact_path)],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            check=False,
        )
        if got_dump.returncode == 0:
            for line in got_dump.stdout.splitlines():
                m_row = re.match(r"^\s*([0-9a-fA-F]+)\s+((?:[0-9a-fA-F]{8}\s+){1,4})", line)
                if not m_row:
                    continue
                base_addr = int(m_row.group(1), 16)
                hex_bytes = bytes.fromhex("".join(m_row.group(2).split()))
                for off in range(0, len(hex_bytes) - 7, 8):
                    slot_addr = base_addr + off
                    if slot_addr in got_to_syms:
                        continue
                    target_addr = int.from_bytes(hex_bytes[off : off + 8], "little")
                    syms = addr_to_syms.get(target_addr)
                    if syms:
                        got_to_syms.setdefault(slot_addr, []).extend(syms)

    return target_cands, addr_to_syms, got_to_syms


def disassemble_target_function(
    objdump_bin: str,
    artifact_path: pathlib.Path,
    target_cands: list[str],
) -> str:
    for sym in target_cands:
        # `llvm-objdump` / macOS `objdump` accepts `--disassemble-symbols=<sym>`, while GNU binutils
        # `objdump` accepts `--disassemble=<sym>`.
        for flag in (f"--disassemble-symbols={sym}", f"--disassemble={sym}"):
            fast = subprocess.run(
                [objdump_bin, "-dr", "--no-show-raw-insn", flag, str(artifact_path)],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                check=False,
            )
            if (
                fast.returncode == 0
                and "<" in fast.stdout
                and "sign_twice_and_verify" in fast.stdout
            ):
                return fast.stdout
    proc = subprocess.run(
        [objdump_bin, "-dr", "--no-show-raw-insn", str(artifact_path)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        check=True,
    )
    return proc.stdout


def _classify_callee_symbols(raw_syms: list[str]) -> str | None:
    """Returns `'sign'`, `'verify'`, or `None` for a list of candidate callee symbols."""
    for raw in raw_syms:
        dem = rust_legacy_demangle(raw)
        for cand in (dem, raw):
            if "try_sign_with_seed" in cand or "try_sign_mu_with_seed" in cand:
                return "sign"
    for raw in raw_syms:
        dem = rust_legacy_demangle(raw)
        for cand in (dem, raw):
            if "verify" in cand and "sign_twice_and_verify" not in cand:
                return "verify"
    return None


def _resolve_operand_symbols(
    rest: str,
    addr_to_syms: dict[int, list[str]],
    got_to_syms: dict[int, list[str]],
) -> list[str]:
    syms: list[str] = []
    # Direct symbol annotation without `+0x...` offset (ignores intra-function self-offsets and
    # `_GLOBAL_OFFSET_TABLE_+0x...`).
    m_sym = re.search(r"<([^>+]+)>", rest)
    if m_sym:
        syms.append(m_sym.group(1))
    # RIP-relative / PIE comment target address (`# 68b70 <_GLOBAL_OFFSET_TABLE_+0x390>` or
    # `# 9848 <_RNv...>`): check GOT dynamic relocations first, then direct symbol addresses.
    m_addr = COMMENT_ADDR_RE.search(rest)
    if m_addr:
        addr = int(m_addr.group(1), 16)
        if addr in got_to_syms:
            syms.extend(got_to_syms[addr])
        if addr in addr_to_syms:
            syms.extend(addr_to_syms[addr])
    return syms


def verify_double_sign_unfolded(
    objdump_bin: str,
    arch: str,
    artifact_path: pathlib.Path,
) -> tuple[bool, str]:
    target_cands, addr_to_syms, got_to_syms = load_binary_symbol_maps(objdump_bin, artifact_path)
    disasm_text = disassemble_target_function(objdump_bin, artifact_path, target_cands)
    call_mnemonics = {"bl", "blr"} if arch == "aarch64" else {"call", "callq"}
    tail_jmp_mnemonics = {"b"} if arch == "aarch64" else {"jmp", "jmpq"}
    in_target = False
    target_symbol = ""
    sign_calls = 0
    verify_calls = 0
    total_calls = 0
    last_was_call = False
    last_call_counted_sign = False
    last_call_counted_verify = False
    # Tracks hoisted function-pointer loads (`lea ...(%rip), %r12` / `mov ...(%rip), %r12`) for
    # indirect calls (`call *%r12`) on x86_64 PIC/PIE builds.
    reg_targets: dict[str, list[str]] = {}

    for line in disasm_text.splitlines():
        fh = FUNC_HDR_RE.match(line)
        if fh:
            dem = rust_legacy_demangle(fh.group(1))
            if "MlDsa65PrivateKey" in dem and "sign_twice_and_verify" in dem:
                in_target = True
                target_symbol = dem
                sign_calls = 0
                verify_calls = 0
                total_calls = 0
                last_was_call = False
                last_call_counted_sign = False
                last_call_counted_verify = False
                reg_targets.clear()
            elif in_target:
                break
            continue
        if not in_target:
            continue

        # Relocation line immediately following a `bl`/`call` in relocatable `.rlib` objects:
        if RELOC_LINE_RE.match(line) or (last_was_call and ("RELOC" in line or "R_" in line)):
            if last_was_call:
                reloc_kind = _classify_callee_symbols([line])
                if reloc_kind == "sign" and not last_call_counted_sign:
                    sign_calls += 1
                    last_call_counted_sign = True
                elif reloc_kind == "verify" and not last_call_counted_verify:
                    verify_calls += 1
                    last_call_counted_verify = True
            continue

        parsed = parse_insn_line(line, arch)
        if not parsed:
            continue
        op, rest = parsed

        # Track hoisted x86_64 RIP-relative address / GOT loads into registers (`lea`/`mov`).
        if arch == "x86_64" and op in ("lea", "leaq", "mov", "movq") and "(%rip)" in rest:
            m_dst = re.search(r",\s*(%[a-z0-9]+)\b", rest.split("#", 1)[0])
            if m_dst:
                reg = m_dst.group(1)
                resolved = _resolve_operand_symbols(rest, addr_to_syms, got_to_syms)
                if resolved:
                    reg_targets[reg] = resolved
                else:
                    reg_targets.pop(reg, None)
            last_was_call = False
            continue

        is_call = op in call_mnemonics
        is_ext_tail_jmp = False
        resolved_syms: list[str] = []
        if is_call:
            resolved_syms = _resolve_operand_symbols(rest, addr_to_syms, got_to_syms)
            if not resolved_syms and arch == "x86_64":
                m_ind = re.match(r"^\*(%[a-z0-9]+)\b", rest)
                if m_ind and m_ind.group(1) in reg_targets:
                    resolved_syms = reg_targets[m_ind.group(1)]
        elif op in tail_jmp_mnemonics:
            cand_syms = _resolve_operand_symbols(rest, addr_to_syms, got_to_syms)
            if not cand_syms and arch == "x86_64":
                m_ind = re.match(r"^\*(%[a-z0-9]+)\b", rest)
                if m_ind and m_ind.group(1) in reg_targets:
                    cand_syms = reg_targets[m_ind.group(1)]
            if _classify_callee_symbols(cand_syms) is not None:
                is_ext_tail_jmp = True
                resolved_syms = cand_syms
        elif arch == "x86_64" and reg_targets:
            # Invalidate any tracked register overwritten by a non-RIP-relative instruction.
            m_dst = re.search(r",\s*(%[a-z0-9]+)\b", rest.split("#", 1)[0])
            if m_dst:
                reg_targets.pop(m_dst.group(1), None)

        last_was_call = is_call or is_ext_tail_jmp
        last_call_counted_sign = False
        last_call_counted_verify = False
        if last_was_call:
            total_calls += 1
            kind = _classify_callee_symbols(resolved_syms)
            if kind == "sign":
                sign_calls += 1
                last_call_counted_sign = True
            elif kind == "verify":
                verify_calls += 1
                last_call_counted_verify = True
            if arch == "x86_64":
                for reg in list(reg_targets):
                    if reg not in X86_CALLEE_SAVED_REGS:
                        reg_targets.pop(reg, None)

    if not target_symbol:
        return (
            False,
            f"`MlDsa65PrivateKey::sign_twice_and_verify` symbol missing/inlined in {artifact_path.name}",
        )

    ok = sign_calls >= 2 and verify_calls >= 1 and total_calls >= 3
    return (
        ok,
        f"{artifact_path.name} :: `{target_symbol}` has {sign_calls} `try_sign_with_seed` calls "
        f"and {verify_calls} verify calls ({total_calls} total calls; expected >= 2 sign + >= 1 verify)",
    )


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument(
        "--profile",
        default="ci",
        help="Cargo build profile directory to inspect (`ci`, `release`, `test`, or `dev`)",
    )
    ap.add_argument(
        "--allowlist",
        type=pathlib.Path,
        default=DEFAULT_ALLOWLIST,
        help="Path to floating-point display function allowlist",
    )
    ap.add_argument(
        "--no-build",
        action="store_true",
        help="Inspect already-built artifacts under `target/<profile>` without invoking `cargo build`",
    )
    ap.add_argument(
        "--artifacts",
        action="append",
        default=[],
        type=pathlib.Path,
        metavar="JSONL",
        help="Cargo `--message-format=json*` output file(s) providing exact `.rlib` and binary paths",
    )
    ap.add_argument(
        "--require-bin",
        action="append",
        default=[],
        metavar="BIN",
        help="Fail closed unless linked binary `target/<profile>/<BIN>` exists, is fresh, and passes anti-folding checks",
    )
    args = ap.parse_args()

    objdump_bin = find_objdump()
    arch = detect_arch()
    prof_dir = target_dir_for_profile(args.profile)
    allowlist = load_allowlist(args.allowlist)
    required_bins: list[str] = list(dict.fromkeys(args.require_bin))

    # Snapshot pre-existing `librta_node-*.rlib` mtime BEFORE running any metadata `cargo build`
    # so feature-set differences (`rta-core/standalone-gateway` vs multi-host `rta-node`) never
    # falsely mark a freshly linked `rta-validator` binary as stale.
    pre_node_rlib_mtime: float | None = None
    if not args.no_build:
        pre_node_rlibs = sorted(
            (prof_dir / "deps").glob("librta_node-*.rlib"),
            key=lambda p: p.stat().st_mtime,
            reverse=True,
        )
        pre_node_rlib_mtime = pre_node_rlibs[0].stat().st_mtime if pre_node_rlibs else None

    cargo_rlibs: dict[str, pathlib.Path] = {}
    cargo_feat_counts: dict[str, int] = {}
    cargo_bins: dict[str, pathlib.Path] = {}
    for artifact_file in args.artifacts:
        parse_cargo_artifacts_jsonl(
            artifact_file.read_text(encoding="utf-8").splitlines(),
            cargo_rlibs,
            cargo_feat_counts,
            cargo_bins,
        )

    if not args.no_build:
        # Build `-p rta-node` (along with any `--require-bin` node binaries so they stay fresh)
        # in one invocation: Cargo emits `compiler-artifact` records for `rta_ct` (`hw-mode`),
        # `rta_zk`, `rta_mpc`, and `rta_node` with zero `standalone-gateway` feature pollution.
        node_bins = tuple(
            b for b in required_bins if b in ("rta-validator", "rta-signer", "rta-gateway")
        )
        rlibs, bins = find_rlibs_via_cargo(
            args.profile,
            ("rta-node",),
            extra_bins=node_bins,
        )
        cargo_rlibs.update(rlibs)
        cargo_bins.update(bins)
        # Also resolve `rta-core` with its default `standalone-gateway` feature so `acme_server`
        # and all standalone gateway modules are scanned for illegal FP instructions as well.
        core_rlibs, core_bins = find_rlibs_via_cargo(
            args.profile,
            ("rta-core",),
        )
        cargo_rlibs.update(core_rlibs)
        cargo_bins.update(core_bins)
        if node_bins:
            pre_node_rlib_mtime = None

    total_insns = 0
    total_accepted = 0
    all_failures: list[str] = []

    for stem in ("rta_ct", "rta_zk", "rta_core", "rta_mpc"):
        rlib = find_rlib(prof_dir, stem, cargo_rlibs)
        insns, accepted, fails = scan_rlib_for_floats(objdump_bin, arch, rlib, allowlist)
        total_insns += insns
        total_accepted += accepted
        all_failures.extend(fails)
        status = "PASS" if not fails else "FAIL"
        print(
            f"[{status}] {rlib.name}: {insns} instructions scanned, "
            f"{len(fails)} illegal FP functions, {accepted} allowlisted display functions"
        )

    # Check `sign_twice_and_verify` in `librta_node.rlib`, plus `rta-validator` (and any
    # `--require-bin` targets) under `prof_dir` (covers ThinLTO!).
    checked_double_sign = False
    node_rlib: pathlib.Path | None = None
    try:
        node_rlib = find_rlib(prof_dir, "rta_node", cargo_rlibs)
        ok, detail = verify_double_sign_unfolded(objdump_bin, arch, node_rlib)
        checked_double_sign = True
        print(f"[{'PASS' if ok else 'FAIL'}] {detail}")
        if not ok:
            all_failures.append(detail)
    except FileNotFoundError:
        pass

    candidate_bins = list(dict.fromkeys(["rta-validator", *required_bins]))
    ref_rlib_mtime = (
        pre_node_rlib_mtime
        if pre_node_rlib_mtime is not None
        else (node_rlib.stat().st_mtime if node_rlib is not None else None)
    )
    for bin_name in candidate_bins:
        bin_path = prof_dir / bin_name
        if not bin_path.is_file() and bin_name in cargo_bins:
            bin_path = cargo_bins[bin_name]
        is_required = bin_name in required_bins
        if not bin_path.is_file():
            if is_required:
                msg = f"required linked binary `{bin_path}` not found"
                print(f"[FAIL] {msg}")
                all_failures.append(msg)
            continue
        if ref_rlib_mtime is not None and bin_path.stat().st_mtime + 1.0 < ref_rlib_mtime:
            msg = (
                f"{bin_path.name} is older than librta_node.rlib "
                f"(rebuild `--bin {bin_name} --profile {args.profile}` to audit linked binary)"
            )
            if is_required:
                print(f"[FAIL] {msg}")
                all_failures.append(msg)
            else:
                print(f"[SKIP] {msg}")
            continue
        ok, detail = verify_double_sign_unfolded(objdump_bin, arch, bin_path)
        checked_double_sign = True
        print(f"[{'PASS' if ok else 'FAIL'}] {detail}")
        if not ok:
            all_failures.append(detail)

    if not checked_double_sign:
        all_failures.append(
            f"neither `rta-validator` nor `librta_node.rlib` found under {prof_dir}"
        )

    if all_failures:
        for f in all_failures:
            print(f"FAIL: {f}", file=sys.stderr)
        return 1

    print(
        f"RTA MACHINE-CODE GUARDS ({arch}, profile={args.profile}): "
        f"ALL CHECKS PASSED ({total_insns} instructions audited, {total_accepted} display helpers allowlisted)"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
