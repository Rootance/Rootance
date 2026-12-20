# Measurements of December 20, 2026

The first four collections ran on an Apple M1 Pro with 16 GiB memory, macOS 27.3 (26C62), Rust 1.99.1 and Python 3.15.2. Each manifest identifies the exact implementation, test fixture and benchmark driver. Cargo used the repository test profile and ARM target features. Test processes ran one at a time with two Rayon threads. CPU frequency and background system load were uncontrolled.

| Collection | Purpose |
| --- | --- |
| [Original](original/manifest.json) | Pre-cache reference with its own compatible measurement module |
| [Review control](review-base/manifest.json) | Historical control with pinned compatible test overlays |
| [Current](current/manifest.json) | Unmodified measurement source at the implementation commit in its manifest |

The [final CLI confirmation](final-cli/manifest.json) repeats the same library workloads after the separate synchronous HTTP deadline fix. Each directory contains the captured stdout and stderr in `raw/`. The integer timings in the CSVs are nanoseconds. The RSS column records the peak of that individual test process in bytes, including fixture generation. Run `shasum -a 256 -c SHA256SUMS` inside a collection to verify the files. The [analysis script](../../analyze.py) also parses every transcript and compares it with the corresponding CSV.

The source control for the engineering review itself was `d0bd045`. The archived root-level CSVs in the parent research directory represent an earlier campaign. The versioned collections above supply the paper’s current tables.

The [worker maintenance repeat](worker-cleanup/manifest.json) collects production timings with `benchmark.py --timings-only`. Its 26 files have a separate checksum inventory. The four historical collections retain their original bytes and manifests.
