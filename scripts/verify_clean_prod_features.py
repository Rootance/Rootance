#!/usr/bin/env python3
"""Verifies that Rootance production crates and binaries are 100% free of test/simulation features.

Enforces the Clean-Slate feature-isolation invariants (`RTA-CN-UPGRADE` §3.2):
1. `rta-core`, `rta-mpc`, `rta-node`, `rta-zk`, `rta-cli`, and `rta-ct` define ZERO `simulation`,
   `dev-dealer`, or `dev-single-host` Cargo features.
2. `crates/rta-testkit` sets `publish = false` and never appears in the normal/build dependency
   graph of any production binary (`rta-validator`, `rta-signer`, `rta-gateway`, `rta-cli`,
   `rta-core`).
3. `rta-ct/valgrind-taint` is never enabled in any production binary.
4. `rta-cli` remains strictly decoupled with ZERO `commonware-*` dependencies.
5. Multi-host node binaries (`rta-validator`, `rta-signer`, `rta-gateway`) do NOT activate
   `rta-core/standalone-gateway`.

Run from repository root:
    python3 -B scripts/verify_clean_prod_features.py
"""

from __future__ import annotations

import pathlib
import re
import subprocess
import sys


REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent

BANNED_PROD_FEATURES = {
    "simulation",
    "dev-dealer",
    "dev-single-host",
}

PROD_CRATE_TOMLS = [
    REPO_ROOT / "crates" / "rta-ct" / "Cargo.toml",
    REPO_ROOT / "crates" / "rta-zk" / "Cargo.toml",
    REPO_ROOT / "crates" / "rta-core" / "Cargo.toml",
    REPO_ROOT / "crates" / "rta-mpc" / "Cargo.toml",
    REPO_ROOT / "crates" / "rta-node" / "Cargo.toml",
    REPO_ROOT / "crates" / "rta-cli" / "Cargo.toml",
]

PROD_PACKAGES = [
    ("rta-node", ["rta-validator", "rta-signer", "rta-gateway"], False),
    ("rta-cli", ["rta-cli"], True),
    ("rta-core", ["rta-core"], True),
    ("rta-mpc", [], False),
    ("rta-zk", [], False),
    ("rta-ct", [], False),
]


def parse_features_section(toml_text: str) -> set[str]:
    in_features = False
    found: set[str] = set()
    for raw_line in toml_text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        if line.startswith("[") and line.endswith("]"):
            in_features = line == "[features]"
            continue
        if in_features and "=" in line:
            key = line.split("=", 1)[0].strip().strip('"')
            found.add(key)
    return found


def check_cargo_tomls() -> list[str]:
    errors: list[str] = []
    for toml_path in PROD_CRATE_TOMLS:
        text = toml_path.read_text(encoding="utf-8")
        feats = parse_features_section(text)
        illegal = feats & BANNED_PROD_FEATURES
        if illegal:
            errors.append(
                f"{toml_path.relative_to(REPO_ROOT)} still defines banned features: {sorted(illegal)}"
            )

    testkit_toml = REPO_ROOT / "crates" / "rta-testkit" / "Cargo.toml"
    if not testkit_toml.is_file():
        errors.append("crates/rta-testkit/Cargo.toml is missing")
    else:
        tk_text = testkit_toml.read_text(encoding="utf-8")
        if not re.search(r"^\s*publish\s*=\s*false\s*$", tk_text, re.MULTILINE):
            errors.append("crates/rta-testkit/Cargo.toml must declare `publish = false`")
    return errors


def check_package_tree(pkg: str, bin_names: list[str], allow_standalone_gateway: bool) -> list[str]:
    errors: list[str] = []
    cmd = [
        "cargo",
        "tree",
        "--locked",
        "--edges",
        "normal,build",
        "--prefix",
        "none",
        "--format",
        "{p} [{f}]",
        "-p",
        pkg,
    ]
    if pkg == "rta-core" and allow_standalone_gateway:
        cmd.extend(["--features", "standalone-gateway"])
    out = subprocess.check_output(cmd, cwd=REPO_ROOT, text=True)
    for raw in out.splitlines():
        line = raw.strip()
        if not line:
            continue
        m = re.match(r"^([A-Za-z0-9_-]+)\s+v[^\[]+\[(.*)\]$", line)
        if not m:
            continue
        crate_name, feat_csv = m.group(1), m.group(2).strip()
        feats = {f.strip() for f in feat_csv.split(",") if f.strip()}

        if crate_name == "rta-testkit":
            errors.append(f"package `{pkg}` links test-only crate `rta-testkit`!")
        if pkg == "rta-cli" and crate_name.startswith("commonware-"):
            errors.append(f"package `rta-cli` links forbidden dependency `{crate_name}`!")
        for banned in (*BANNED_PROD_FEATURES, "valgrind-taint", "__internal_rule_drop_audit"):
            if banned in feats:
                errors.append(
                    f"package `{pkg}` activates banned feature `{banned}` on `{crate_name}`!"
                )
        if (
            not allow_standalone_gateway
            and crate_name == "rta-core"
            and "standalone-gateway" in feats
        ):
            errors.append(
                f"multi-host package `{pkg}` unexpectedly activates `rta-core/standalone-gateway`!"
            )

    # If compiled binaries exist under `target/ci` or `target/release`, audit their symbol tables too.
    for prof in ("ci", "release"):
        for bin_name in bin_names:
            bin_path = REPO_ROOT / "target" / prof / bin_name
            if bin_path.is_file():
                nm_out = subprocess.run(
                    ["nm", str(bin_path)],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,
                    text=True,
                    check=False,
                ).stdout
                if "rta_testkit" in nm_out:
                    errors.append(
                        f"compiled binary `{bin_path.relative_to(REPO_ROOT)}` contains `rta_testkit` symbols!"
                    )
    return errors


def main() -> int:
    errors = check_cargo_tomls()
    for pkg, bin_names, allow_standalone in PROD_PACKAGES:
        pkg_errs = check_package_tree(pkg, bin_names, allow_standalone)
        errors.extend(pkg_errs)
        if not pkg_errs:
            label = f"{pkg} ({', '.join(bin_names)})" if bin_names else pkg
            print(f"[PASS] {label} dependency & feature graph is clean")

    if errors:
        for err in errors:
            print(f"[FAIL] {err}", file=sys.stderr)
        return 1

    print("RTA CLEAN PROD FEATURES CHECK: ALL CHECKS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
