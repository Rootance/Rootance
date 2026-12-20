"""Check the published file inventories and the reproduction ZIP embedded in the paper."""
import argparse
import hashlib
from io import BytesIO
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
from zipfile import ZipFile

HERE = Path(__file__).resolve().parent
OUTPUT = HERE.parents[2] / "output"
DEFAULT_PDF = OUTPUT / "pdf/pq-vetkd.zh-CN.pdf"
RELEASE = Path("runs/2026-12-20")
DATASETS = OUTPUT / "pq-vetkd" / RELEASE
INVENTORIES = {"original": 3, "review-base": 8, "current": 26, "final-cli": 26, "worker-cleanup": 26}


def attachment_paths(root):
    # Only the sources come from the checkout being tested. Keep the original
    # ZIP paths for the local measurements, including during the CRLF check.
    sources = {name: root / name for name in (
        ".gitattributes", "README.md", "paper.zh-CN.md", "rounding.csv", "coefficients.csv",
        "correctness_vectors.py", "analyze.py", "benchmark.py", "render.py",
        "validation.txt", "verify_artifacts.py",
    )}
    if not DATASETS.is_dir():
        raise FileNotFoundError(f"Restore {DATASETS} as described in README.md under Published measurements")
    sources[(RELEASE / "README.md").as_posix()] = DATASETS / "README.md"
    for name, count in INVENTORIES.items():
        for path in verify_dataset(DATASETS / name, count):
            sources[(RELEASE / path.relative_to(DATASETS)).as_posix()] = path
    return dict(sorted(sources.items()))


def verify_dataset(directory, expected_count):
    files = [p for p in directory.rglob("*") if p.is_file() and p.name != "SHA256SUMS"]
    lines = [f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.relative_to(directory).as_posix()}"
             for p in sorted(files, key=lambda p: p.relative_to(directory).as_posix())]
    if len(lines) != expected_count or lines != (directory / "SHA256SUMS").read_text().splitlines():
        raise ValueError(f"{directory.name}: incomplete dataset or SHA256SUMS mismatch")
    return [*files, directory / "SHA256SUMS"]


def verify_release(root, pdf=None):
    from pypdf import PdfReader
    sources = attachment_paths(root)
    data, = PdfReader(pdf or DEFAULT_PDF).attachments["pq-vetkd-reproduction.zip"]
    with ZipFile(BytesIO(data)) as archive:
        if archive.namelist() != list(sources):
            raise ValueError("PDF attachment inventory differs from the release")
        for name, path in sources.items():
            if archive.read(name) != path.read_bytes():
                raise ValueError(f"stale PDF attachment: {name}")
    print(f"Verified {sum(INVENTORIES.values())} measurement files and {len(sources)} PDF entries")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--pdf", type=Path, help="Check a separately rendered PDF against this directory")
    mode.add_argument("--crlf-checkout", action="store_true",
                      help="Check the local PDF against HEAD sources checked out with core.autocrlf=true")
    args = parser.parse_args()
    if args.crlf_checkout:
        repo = Path(subprocess.check_output(["git", "rev-parse", "--show-toplevel"], cwd=HERE, text=True).strip())
        revision = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo, text=True).strip()
        relative = HERE.relative_to(repo)
        with TemporaryDirectory(prefix="qtn-paper-crlf-") as checkout:
            subprocess.run(["git", "clone", "--quiet", "--shared", "--no-checkout", str(repo), checkout], check=True)
            subprocess.run(["git", "-c", "core.autocrlf=true", "checkout", "--quiet", revision, "--", relative.as_posix()],
                           cwd=checkout, check=True)
            print(f"CRLF checkout of {revision}")
            verify_release(Path(checkout) / relative)
    else:
        verify_release(HERE, args.pdf)
