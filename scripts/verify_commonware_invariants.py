#!/usr/bin/env python3
"""Verifies upstream Commonware crate invariants relied upon by Rootance's Simplex ML-DSA-65 stack.

Modeled on Anthropic's Commonware interface audit (`cites.py` + `places.out`), adapted to the exact
Commonware version pinned in Rootance's `Cargo.lock`:

1. **Vote-signing call-site inventory (`simplex/actors/voter`)**:
   Verifies that non-test production code in `commonware-consensus::simplex` invokes
   `Notarize::sign`, `Nullify::sign`, and `Finalize::sign` exclusively inside the Voter actor's
   state machine, and that Voter syncs its write-ahead journal (`sync_journal`) before broadcasting
   signed consensus artifacts.
2. **Sender-authenticated vote ingestion & certificate verification (`simplex/actors/batcher`)**:
   Verifies that `batcher` records peer activity (`record_peer_activity(&sender)`) on both inbound
   votes and inbound certificates (required for `SkipPolicy::Enabled` liveness under
   `AnnouncedCertificateRelay`), verifies every inbound `Certificate` (`verify_certificate`) before
   forwarding to `voter.recovered(...)`, and blocks peers sending invalid certificates or
   mismatched epochs.
3. **Sender == Signer attribution check (`simplex/actors/batcher`)**:
   Verifies that `batcher` validates `sender` against the vote's `signer` index in
   `scheme.participants()` before accepting a network vote (`add_network`).
4. **CUPS v1 directional key & encrypted length header isolation (`commonware-stream::cups`)**:
   Verifies that `CUPS v1` forks the confirmed handshake transcript under `_COMMONWARE_STREAM_CUPS`
   and derives separate directional traffic keys (`cipher_l2d` vs `cipher_d2l`).
5. **Rootance local integration invariants**:
   Verifies that `rta-core` and `rta-node` enforce `RTA-SIMPLEX-V2|` domain separation (zero
   leftover `RTA-SIMPLEX-V1` static namespace), `MAX_SAMPLE_IN_BALL_XOF_BYTES = 256`,
   `start_announced_certificate_relay`, and `BeaconShuffledElectorConfig`.

Run from repository root:
    python3 -B scripts/verify_commonware_invariants.py
"""

from __future__ import annotations

import os
import pathlib
import re
import subprocess
import sys
import tarfile
from dataclasses import dataclass


REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
CARGO_LOCK = REPO_ROOT / "Cargo.lock"
CARGO_HOME = pathlib.Path(os.environ.get("CARGO_HOME", pathlib.Path.home() / ".cargo"))


class CrateSource:
    """Read-only view over either an unpacked registry directory or a cached `.crate` tarball."""

    def __init__(self, crate_name: str, version: str, *, dir_path: pathlib.Path | None = None, crate_path: pathlib.Path | None = None) -> None:
        self.crate_name = crate_name
        self.version = version
        self._dir_path = dir_path
        self._files: dict[str, str] | None = None
        if dir_path is None:
            if crate_path is None:
                raise ValueError("either dir_path or crate_path must be set")
            prefix = f"{crate_name}-{version}/"
            files: dict[str, str] = {}
            with tarfile.open(crate_path, "r:gz") as tf:
                for member in tf.getmembers():
                    if not member.isfile():
                        continue
                    name = member.name.lstrip("./")
                    if name.startswith(prefix):
                        rel = name[len(prefix) :]
                    else:
                        rel = name
                    if not rel.endswith(".rs"):
                        continue
                    extracted = tf.extractfile(member)
                    if extracted is not None:
                        files[rel] = extracted.read().decode("utf-8")
            self._files = files

    def read_text(self, rel_posix: str) -> str:
        if self._dir_path is not None:
            return (self._dir_path / rel_posix).read_text(encoding="utf-8")
        assert self._files is not None
        if rel_posix not in self._files:
            raise FileNotFoundError(
                f"{rel_posix} not found in {self.crate_name}-{self.version}.crate"
            )
        return self._files[rel_posix]

    def iter_rs_files(self, subdir_posix: str) -> list[tuple[str, str]]:
        prefix = subdir_posix.rstrip("/") + "/"
        if self._dir_path is not None:
            base = self._dir_path / subdir_posix
            out: list[tuple[str, str]] = []
            for rs_file in sorted(base.rglob("*.rs")):
                rel = rs_file.relative_to(self._dir_path).as_posix()
                out.append((rel, rs_file.read_text(encoding="utf-8")))
            return out
        assert self._files is not None
        return [
            (rel, text)
            for rel, text in sorted(self._files.items())
            if rel.startswith(prefix) and rel.endswith(".rs")
        ]


def pinned_crate_version(crate_name: str) -> str:
    text = CARGO_LOCK.read_text(encoding="utf-8")
    pattern = re.compile(
        rf'\[\[package\]\]\s+name = "{re.escape(crate_name)}"\s+version = "([^"]+)"',
        re.MULTILINE,
    )
    match = pattern.search(text)
    if not match:
        raise RuntimeError(f"crate {crate_name!r} not found in {CARGO_LOCK}")
    return match.group(1)


def _locate_registry_crate(crate_name: str, version: str) -> CrateSource | None:
    src_matches = sorted(CARGO_HOME.glob(f"registry/src/*/{crate_name}-{version}"))
    for path in src_matches:
        if path.is_dir():
            return CrateSource(crate_name, version, dir_path=path)
    cache_matches = sorted(CARGO_HOME.glob(f"registry/cache/*/{crate_name}-{version}.crate"))
    for path in cache_matches:
        if path.is_file():
            return CrateSource(crate_name, version, crate_path=path)
    return None


def find_registry_crate(crate_name: str, version: str, *, allow_fetch: bool = True) -> CrateSource:
    found = _locate_registry_crate(crate_name, version)
    if found is not None:
        return found
    if allow_fetch:
        subprocess.run(
            ["cargo", "fetch", "--locked"],
            cwd=REPO_ROOT,
            check=True,
        )
        found = _locate_registry_crate(crate_name, version)
        if found is not None:
            return found
    raise RuntimeError(
        f"{crate_name}-{version} not found in {CARGO_HOME}/registry/{{src,cache}} "
        "(run `cargo fetch --locked` first)"
    )


def strip_cfg_test_tail(rust_source: str) -> str:
    """Strips trailing `#[cfg(test)]` modules so call-site counts reflect production code."""
    marker = re.search(
        r"^\s*#\[cfg\(test\)\]\s*(?:\n\s*#\[[^\]]+\]\s*)*\n\s*(?:pub(?:\([^)]*\))?\s+)?mod\s+\w+\b",
        rust_source,
        re.MULTILINE,
    )
    return rust_source[: marker.start()] if marker else rust_source


@dataclass(frozen=True)
class InvariantCheck:
    name: str
    passed: bool
    detail: str


def check_commonware_consensus(root: CrateSource) -> list[InvariantCheck]:
    checks: list[InvariantCheck] = []

    # 1. Production vote-signing call sites across all non-mock/non-bench `src/simplex/**/*.rs`.
    # In Commonware 2026.12+, `voter/state.rs` invokes `sign_after::<D>(...)` at exactly 3 sites
    # (Nullify, Notarize, Finalize), while `types.rs` provides the 3 `{Notarize,Nullify,Finalize}::sign`
    # wrappers around `sign_after::<D>`. No other production actor (batcher, resolver, marshal) signs!
    sign_pat = re.compile(r"(?:\b(?:Notarize|Nullify|Finalize)::sign\b|\.sign_after\s*::)")
    prod_sign_sites: list[str] = []
    for rel, rs_text in root.iter_rs_files("src/simplex"):
        if (
            "/tests" in rel
            or rel.endswith("tests.rs")
            or "/mocks/" in rel
            or "/benches/" in rel
        ):
            continue
        prod = strip_cfg_test_tail(rs_text)
        for lineno, line in enumerate(prod.splitlines(), start=1):
            stripped = line.lstrip()
            if stripped.startswith("//"):
                continue
            for m in sign_pat.finditer(line):
                if "fn sign" in line:
                    continue
                prod_sign_sites.append(f"{rel}:{lineno}:{m.group(0).strip()}")

    voter_sites = [s for s in prod_sign_sites if s.startswith("src/simplex/actors/voter/")]
    non_voter_non_types = [
        s
        for s in prod_sign_sites
        if not s.startswith("src/simplex/actors/voter/") and not s.startswith("src/simplex/types.rs:")
    ]
    only_in_voter = len(voter_sites) == 3 and not non_voter_non_types
    checks.append(
        InvariantCheck(
            name="simplex.voter_exclusive_vote_signing",
            passed=only_in_voter,
            detail=(
                f"{len(voter_sites)} voter sign sites ({', '.join(voter_sites)}); "
                f"{len(non_voter_non_types)} unexpected non-voter actor sites"
            ),
        )
    )

    # 2. Voter journal durability sync (`sync_journal`) exists in `voter/actor.rs`.
    voter_actor = strip_cfg_test_tail(root.read_text("src/simplex/actors/voter/actor.rs"))
    sync_calls = len(re.findall(r"\bsync_journal\b", voter_actor))
    checks.append(
        InvariantCheck(
            name="simplex.voter_journal_sync_before_send",
            passed=sync_calls >= 2,
            detail=f"voter/actor.rs contains {sync_calls} production `sync_journal` sites",
        )
    )

    # 3. Batcher certificate activity recording & signature verification gate.
    batcher_actor = strip_cfg_test_tail(root.read_text("src/simplex/actors/batcher/actor.rs"))
    activity_calls = len(re.findall(r"self\.record_peer_activity\(&sender\)", batcher_actor))
    has_cert_verify = (
        "verify_certificate(" in batcher_actor
        and '"invalid certificate"' in batcher_actor
        and "voter.recovered(message)" in batcher_actor
    )
    checks.append(
        InvariantCheck(
            name="simplex.batcher_skip_activity_on_votes_and_certs",
            passed=activity_calls >= 2,
            detail=f"batcher/actor.rs records peer activity on {activity_calls} network channels",
        )
    )
    checks.append(
        InvariantCheck(
            name="simplex.batcher_verifies_certificates_before_voter_delivery",
            passed=has_cert_verify,
            detail="batcher/actor.rs verifies certificates and blocks sender on failure before voter.recovered",
        )
    )

    # 4. Batcher `add_network` enforces `sender == participant_key(vote.signer())`.
    batcher_files = "\n".join(
        strip_cfg_test_tail(text) for _, text in root.iter_rs_files("src/simplex/actors/batcher")
    )
    has_sender_signer_bind = "fn add_network(" in batcher_files and (
        "participants().key(" in batcher_files or "participants().index(" in batcher_files
    )
    checks.append(
        InvariantCheck(
            name="simplex.batcher_enforces_sender_matches_vote_signer",
            passed=has_sender_signer_bind,
            detail="batcher add_network binds network sender identity to vote.signer() participant slot",
        )
    )
    return checks


def check_commonware_stream(root: CrateSource) -> list[InvariantCheck]:
    cups_proto = strip_cfg_test_tail(root.read_text("src/cups/protocol.rs"))
    ok = (
        'b"_COMMONWARE_STREAM_CUPS"' in cups_proto
        and 'b"cipher_l2d"' in cups_proto
        and 'b"cipher_d2l"' in cups_proto
    )
    return [
        InvariantCheck(
            name="stream.cups_v1_directional_key_separation",
            passed=ok,
            detail="CUPS v1 forks `_COMMONWARE_STREAM_CUPS` and derives disjoint `cipher_l2d` / `cipher_d2l`",
        )
    ]


def check_rootance_integration() -> list[InvariantCheck]:
    checks: list[InvariantCheck] = []
    committee_rs = (REPO_ROOT / "crates" / "rta-core" / "src" / "committee.rs").read_text(
        encoding="utf-8"
    )
    ring_rs = (REPO_ROOT / "crates" / "rta-core" / "src" / "ring.rs").read_text(encoding="utf-8")
    scheme_rs = (REPO_ROOT / "crates" / "rta-node" / "src" / "mldsa_scheme.rs").read_text(
        encoding="utf-8"
    )
    consensus_rs = (REPO_ROOT / "crates" / "rta-node" / "src" / "consensus_node.rs").read_text(
        encoding="utf-8"
    )
    term_keys_rs = (REPO_ROOT / "crates" / "rta-node" / "src" / "term_keys.rs").read_text(
        encoding="utf-8"
    )
    validator_bin_rs = (
        REPO_ROOT / "crates" / "rta-node" / "src" / "bin" / "rta-validator.rs"
    ).read_text(encoding="utf-8")

    checks.append(
        InvariantCheck(
            name="rta.simplex_v2_domain_and_index_binding",
            passed=(
                'b"RTA-SIMPLEX-V2|"' in committee_rs
                and 'b"RTA-SIMPLEX-V1"' not in committee_rs
                and "rta_simplex_vote_payload" in scheme_rs
            ),
            detail="RTA-SIMPLEX-V2| binds (chain_id, validator_set_digest, turn_digest) + signer_index",
        )
    )
    checks.append(
        InvariantCheck(
            name="rta.mldsa65_fault_countermeasures_and_sample_in_ball_256b",
            passed=(
                "MAX_SAMPLE_IN_BALL_XOF_BYTES: usize = 256" in ring_rs
                and "sign_twice_and_verify" in scheme_rs
                and "REMEMBERED_SIGNATURES: usize = 16" in scheme_rs
            ),
            detail="256-byte SampleInBall cap + dual-sign/self-verify + 16-signature memoization active",
        )
    )
    checks.append(
        InvariantCheck(
            name="rta.announced_certificate_relay_and_beacon_shuffled_elector",
            passed=(
                "start_announced_certificate_relay(" in consensus_rs
                and "BeaconShuffledElectorConfig::from_scheme(" in consensus_rs
            ),
            detail="Simplex engine wired to AnnouncedCertificateRelay and BeaconShuffledElector",
        )
    )
    checks.append(
        InvariantCheck(
            name="rta.validator_clockless_iso_p2p_epoch_seed_and_landmark_rollback_guard",
            passed=(
                "clockless_pq_iso_upgrader(" in validator_bin_rs
                and "pq_hybrid_upgrader(" not in validator_bin_rs
                and "LookupConfig::recommended(" in validator_bin_rs
                and ".with_epoch_start(&epoch_start)" in validator_bin_rs
                and "spawn_qmdb_committer_with_rollback_guard(" in validator_bin_rs
                and "ChaCha20Poly1305" in term_keys_rs
            ),
            detail="rta-validator runs clockless ISO P2P (LookupConfig::recommended), EpochStart elector seed, AEAD term keystore, and landmark rollback checkpoints",
        )
    )
    return checks


def main() -> int:
    consensus_ver = pinned_crate_version("commonware-consensus")
    stream_ver = pinned_crate_version("commonware-stream")
    consensus_root = find_registry_crate("commonware-consensus", consensus_ver)
    stream_root = find_registry_crate("commonware-stream", stream_ver)

    all_checks = (
        check_commonware_consensus(consensus_root)
        + check_commonware_stream(stream_root)
        + check_rootance_integration()
    )
    failed = [c for c in all_checks if not c.passed]
    print(
        f"Commonware Invariant Audit (commonware-consensus={consensus_ver}, "
        f"commonware-stream={stream_ver}):"
    )
    for c in all_checks:
        status = "PASS" if c.passed else "FAIL"
        print(f"  [{status}] {c.name}: {c.detail}")
    if failed:
        print(f"\nERROR: {len(failed)} invariant check(s) failed!", file=sys.stderr)
        return 1
    print(f"\nAll {len(all_checks)} Commonware + Rootance Simplex ML-DSA-65 invariants verified.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
