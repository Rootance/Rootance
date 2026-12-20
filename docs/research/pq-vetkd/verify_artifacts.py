"""Check the published file inventories and the reproduction ZIP embedded in the paper."""
import argparse
import hashlib
from io import BytesIO
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
from zipfile import ZipFile

HERE = Path(__file__).resolve().parent
RELEASE = Path("runs/2026-12-20")
HISTORICAL = {"original": 3, "review-base": 8, "current": 26, "final-cli": 26}


def attachment_paths(root):
    sources = [root / name for name in (
        ".gitattributes", "README.md", "paper.zh-CN.md", "rounding.csv", "coefficients.csv",
        "correctness_vectors.py", "analyze.py", "benchmark.py", "render.py",
        "validation.txt", "verify_artifacts.py",
    )]
    sources.extend(p for p in (root / RELEASE).rglob("*") if p.is_file())
    return sorted(sources, key=lambda p: p.relative_to(root).as_posix())


def verify_dataset(directory, expected_count):
    files = [p for p in directory.rglob("*") if p.is_file() and p.name != "SHA256SUMS"]
    lines = [f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.relative_to(directory).as_posix()}"
             for p in sorted(files, key=lambda p: p.relative_to(directory).as_posix())]
    if len(lines) != expected_count or lines != (directory / "SHA256SUMS").read_text().splitlines():
        raise ValueError(f"{directory.name}: incomplete dataset or SHA256SUMS mismatch")
    return len(lines)


def verify_pdf(root, pdf_path):
    from pypdf import PdfReader
    data, = PdfReader(pdf_path).attachments["pq-vetkd-reproduction.zip"]
    sources = attachment_paths(root)
    with ZipFile(BytesIO(data)) as archive:
        if archive.namelist() != [p.relative_to(root).as_posix() for p in sources]:
            raise ValueError("PDF attachment inventory differs from the release")
        for p in sources:
            if archive.read(p.relative_to(root).as_posix()) != p.read_bytes():
                raise ValueError(f"stale PDF attachment: {p.relative_to(root)}")
    return len(sources)


def verify_release(root, pdf=None):
    historical = sum(verify_dataset(root / RELEASE / name, count) for name, count in HISTORICAL.items())
    current = verify_dataset(root / RELEASE / "worker-cleanup", 26)
    attached = verify_pdf(root, pdf or root / "paper.zh-CN.pdf")
    print(f"Historical files {historical}/63, worker-cleanup files {current}/26, PDF entries {attached}/{attached}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--pdf", type=Path, help="Check a separately rendered PDF against this directory")
    mode.add_argument("--crlf-checkout", action="store_true",
                      help="Verify the committed paper revision in a fresh core.autocrlf=true Git checkout")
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
