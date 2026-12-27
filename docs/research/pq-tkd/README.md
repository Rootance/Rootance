# PQ-TKD correctness and resource isolation

[中文研究稿](paper.zh-CN.md) · [测量数据与 PDF 生成](#published-measurements) · [使用指南](../../pq-tkd.zh-CN.md) · [Wire contract](../../api-reference.md#pq-tkd-explicit-master-compatibility)

This is a reproducible engineering study of the pre-testnet QTN implementation. It includes a conditional honest-decryption bound and a counterexample to enabling the proposed 17-bit suite. It makes no claim of a complete adaptive security proof or external audit.

The implementation table and published data below describe the archived 30-bit ciphertext encoding and its parameters. The current checkout uses 27-bit modulus switching and batched `SampleG` preparation. Reproduce the published results from the pinned revisions below. The current `rounding_study` starts with the production 27-bit ciphertext and measures further rounding.

## Implementation boundary

| Layer | Available | Remaining work |
| --- | --- | --- |
| Offline IBE | Exact 30-bit CBOR envelope, keyed FO and AEAD, five-key isolation, validated MPK and common matrix caches | Suite 2 is rejected. Any future lossy scheme needs its own correctness and security analysis. |
| Directory | Authenticated registry and budget entries, monotone generations and nonoverlapping sparse ranges, purpose-aware public pulse alignment | External trust anchors and current authenticated publications are required for offline selection. |
| Simplex | Signed explicit-master orders, proven execution rosters, scoped UTC archives and dedicated Beacon scheduling with K₀ exhausted | Preregistered transport handles and user reservation transactions remain open. |
| DKG and handover | Same-seed independent key generation, quorum certificate over the active target roster, adjacent epoch, complete live master set and online intra-epoch `ReplenishTkdMasterPool` with `PRIOR_HEADER` compatibility for in-flight attempts | Cross-epoch trapdoor reshare provisioning remains operator-orchestrated. |
| Signer | Bounded chunk writes, durable retirement recovery (with read-only retired MPKs retained on L1), paged expiry, streamed WAL recovery, retried chunk deletions and public dispute proofs prepared before epoch cutover | Operator backups, device sanitization and host rollback are outside the storage model. |
| Transport | Keyed signed requests support an inline private TPK or the public deterministic timelock reference | Registered transport handles remain reserved. |
| SampleG | Exact public interpolation tables and shared right-input evaluations, active checks retained | 25 online rounds observed. The proposed single-round replacement lacks a complete proof for the current tape and mask protocol. |

## Activation and compatibility

Existing snapshots without an activation policy remain on their original rules. To create a *new* test network with reservations, the signed genesis builder sets the following before producing the snapshot and its signatures.

```rust
chain.threshold_accounting.tkd_policy =
    Some(rta_core::threshold::TkdPolicy::at_height(activation_height)?);
```

New signed `TkdPolicy::at_height` policies commit `registered_beacon = true` at key 3. Old policies omit the key and preserve their original MP12 K₀ route across replay. Activation follows the height committed in genesis. The optional configuration is part of a newly signed genesis. Retrofitting it into an existing historical snapshot would change that snapshot's commitment. The new freeze leaf and handover certificate affect consensus. Nodes that retain an older deployment need a coordinated state and protocol upgrade. The pre-testnet snapshot loader enforces the storage schema version.

Starting at the configured height, each block settles overdue orders before testing activation. Calls at the inclusive deadline still count. Beacon records carry K only once the policy is live. Remaining attempts take priority over the maintenance reserve. If the old queue is already overcommitted, new admissions wait while existing calls settle or expire. A terminal authorized attempt may still deliver with U = L. The K₀ fee floor applies to newly admitted paid Protocol 21 orders only. Direct single-host simulation retains its prior settlement model. The signed-genesis committee self-test still runs the complete legacy protocol. The optional fields are additive and absent from legacy encodings. The opt-in fee floor applies to ordinary expiry and closure. Evidence-based compensation for an invalid delivered key remains separate.

The caller of `PinnedDirectory::publish` authenticates the publication, chain, generation and initial snapshot externally. The caller of `import_tkd_master` authenticates the roster, shared seed, public key ID and new anchor. Use a dedicated empty TKD identity vault for the scoped layout. It does not mix a legacy header with scoped custody. Vault retirement assumes external verification of finality, the retention deadline and the absence of outstanding obligations. The store can enforce local evidence retention only. Do not run a legacy single-key rotation on this layout.

## Published measurements

The [December 20 archive](https://github.com/Rootance/rootance/tree/aee69ed12cc599a9881b4aef907df429dccb4c3a/docs/research/pq-vetkd/runs/2026-12-20) contains the raw logs, CSVs, source revisions and checksums for the paper. Git tracks the [manuscript](paper.zh-CN.md) and scripts. Measurements and rendered PDFs live under the repository's ignored `output/` directory.

From the repository root, restore the published measurements once if `output/pq-tkd/runs/` is absent. This requires the archive commit in your local Git history. The command preserves existing files.

```sh
mkdir -p output/pq-tkd
git archive aee69ed12cc599a9881b4aef907df429dccb4c3a:docs/research/pq-vetkd runs | tar -xk -C output/pq-tkd
python3 -B docs/research/pq-tkd/analyze.py
```

The default dataset directory is `output/pq-tkd/runs/2026-12-20/`. See `current/current.csv` for offline timings, `current/order.csv` for stage timings, `final-cli/` for the CLI repeat and `worker-cleanup/` for recovery measurements.

On macOS with ReportLab 5.1.0, pypdf 7.4.1 and the system CJK fonts, render and check `output/pdf/pq-tkd.zh-CN.pdf` with the following commands.

```sh
python3 -B docs/research/pq-tkd/render.py
python3 -B docs/research/pq-tkd/verify_artifacts.py
python3 -B docs/research/pq-tkd/verify_artifacts.py --crlf-checkout
```

The renderer checks the five inventories before embedding the data and sources in `pq-tkd-reproduction.zip`. The verifier compares every attachment entry byte for byte. The CRLF check reads the same local outputs and compares the text sources against a fresh checkout of `HEAD` with `core.autocrlf=true`. Run it after committing any changes to the embedded sources.

## Reproduction

To collect fresh measurements, start in the repository root. The detached worktrees below select the archived collectors. The historical controls require their Git objects and the fixed fixture commits listed below. The current collector also supports `--original` and `--control`. Both modes use the archived `qtn-*` paths and packages. A run without either flag uses the local `rta-*` crates. Each build uses the workspace ISA baseline, two build jobs, two Rayon threads and one test at a time. Run the following commands sequentially.

```sh
out="$PWD/output/pq-tkd/repeat"
python3 -B docs/research/pq-tkd/correctness_vectors.py
git worktree add --detach /tmp/qtn-tkd-controls 693704944633fc0b087ee940c8918d62a51e8027
(
  cd /tmp/qtn-tkd-controls || exit 1
  python3 -B docs/research/pq-vetkd/benchmark.py --original --output "$out/original"
  python3 -B docs/research/pq-vetkd/benchmark.py --control --output "$out/control"
)
git worktree add --detach /tmp/qtn-tkd-source 0dccd1a5e732c071e93022b0385ccb78deeeeade
(
  cd /tmp/qtn-tkd-source || exit 1
  python3 -B docs/research/pq-vetkd/benchmark.py --output "$out/current"
)
python3 -B docs/research/pq-tkd/analyze.py --capture "$out/original" --label original --output "$out/results/original"
python3 -B docs/research/pq-tkd/analyze.py --capture "$out/control" --label review-base --output "$out/results/review-base"
python3 -B docs/research/pq-tkd/analyze.py --capture "$out/current" --label current --output "$out/results/current"
git worktree add --detach /tmp/qtn-tkd-final 34b18993a7bd738ade64ebd4da6add1015ac377a
(
  cd /tmp/qtn-tkd-final || exit 1
  python3 -B docs/research/pq-vetkd/benchmark.py --output "$out/repeat"
)
python3 -B docs/research/pq-tkd/analyze.py --capture "$out/repeat" --label current --output "$out/results/final-cli"
python3 -B docs/research/pq-tkd/analyze.py --datasets "$out/results"
```

Choose fresh paths for each collection. By default the archived checkouts have isolated builds. For repeated runs, set `QTN_BENCH_CACHE` to a separate cache for each historical revision. The current run uses the ordinary Cargo target. The historical collector is archived at `693704944633fc0b087ee940c8918d62a51e8027`. The current collector also times a 3/5 single-slot refill with recomputed and restored factors. Each result directory contains its source and fixture revisions, CPU architecture, Rust version, compilation profile, runner digest, raw transcripts, CSVs and SHA-256 inventory. Analysis checks the inventory and rebuilds each table from its transcripts. It leaves prior datasets intact.

| Dataset | Measurement code | Archived directory or fixture |
| --- | --- | --- |
| Historical implementation `c78840a` | `e776297` test module, compatible with its packed-byte type | `original/` |
| Earlier review control `1336420` | `d79d1a7` offline, sweep and 65-slot test functions | `review-base/` |
| Repaired implementation | Tests compiled from the same commit as production | `current/` |
| Repeat after the synchronous CLI deadline change | Same library code and workload, clean final CLI source | `final-cli/` |
| Independent arithmetic fixture | Python schoolbook negacyclic multiplication and integer scalar codec, checked by Rust | [256 coefficient vectors](coefficients.csv) |
| Fixed honest-decryption experiment | Four public test seeds, six encodings, 256 messages per key | [All 24 rows](rounding.csv) |

Offline timings use the legacy in-memory wire format, a 64-byte plaintext and a warm validated MPK. The tables report the median and fourth and twelfth order statistics of 15 batch means. The no-expiry sweep observes an unchanged prefix amid 0, 1,000 or 20,000 unrelated bindings. Actual expiry measures a 65-slot index with a staged refill, including a failed unlink and cold retry. Encoded page bytes exclude metadata backend amplification. WAL reopening uses 4,096 historical authorizations and zero remaining deliveries. Whole-process peak RSS includes fixtures, allocator and deterministic storage with a test KDF. It excludes the compiler.

The 9/13 local harness runs four independent processes with balanced 2 and 10 ms simulated RTT order. Each row records preparation, the 25-round online exchange, contribution, aggregation and client recovery. The serial total adds preparation and client time **within each order** before taking a median. RTT simulation only affects online exchanges. These measurements exclude validator finality, RPC and a real network. A separate CI-profile gateway E2E at `34b1899` ran both CLI commands over HTTP with 13 loopback replica daemons. The observed private extraction took 44.19 s and legacy derivation took 41.12 s. Each incremented the successful-request counter once. This is one observation per command.

The conditional honest-decryption calculation in `analyze.py` assumes an already valid identity key and independent honest encryption noise. The paired decoder shares the Rust NTT and unpacking functions with production. The independent coefficient fixture covers arithmetic and wire rounding only. A 357,120-byte per-key estimate counts the packed B and its expanded transform, with 73,728 bytes separately shared per public seed. Validation canonicalizes independently decoded equal MPKs onto the cached packed allocation.

The CSVs beside the manuscript and original entries in [validation.txt](validation.txt) preserve earlier runs. The December 20 tables in the [paper](paper.zh-CN.md) use the [published measurements](#published-measurements). The engineering review was written against `d0bd045`. The `1336420` control predates that review and includes a different slot format.

Run the slow-response CLI regression from the current workspace. To reproduce the archived run at `9e2e1b1`, use `qtn-cli` for both the package and binary and select `tests::synchronous_vetkd_waits_for_a_delayed_response_without_reposting` on that revision. A loopback server reads one POST and waits 92 seconds before returning HTTP 503. The test requires the CLI to deliver that response with no second request.

```sh
CARGO_BUILD_JOBS=2 RAYON_NUM_THREADS=2 cargo test --locked -p rta-cli --bin rta-cli \
  tests::long_post_waits_for_a_delayed_response_without_reposting -- --ignored --exact --test-threads=1
```

## Worker maintenance repeat

The [archived worker-cleanup measurement](#published-measurements) pins implementation and collector to `9e2e1b1cc4d05484328c345789a9ad0721ff67e1`. From a clean checkout of that revision, run the following commands with fresh output paths. This mode repeats the production timing workloads, including the offline IBE timings, four RTT trials, vault import, expiry, WAL replay, handover and single-slot refill.

```sh
python3 -B docs/research/pq-vetkd/benchmark.py --timings-only --output output/pq-vetkd/worker-raw
python3 -B docs/research/pq-vetkd/analyze.py --capture output/pq-vetkd/worker-raw --output output/pq-vetkd/worker-tables
```

On the M1 Pro, the 4,096-frame WAL reopen took 16.37 ms and the three-master handover with one archived proof took 4.066 s. Each is one observation. Seven additional WAL reopens in fresh processes had a median of 1.81 ms and a range of 1.59–11.43 ms. Across 47 single-slot expiries during a staged refill, the median was 212.7 µs and the nearest-rank p95 was 423.2 µs.

The worker regression uses one pinned test validator on loopback, a certified Simplex block and real QMDB proofs. A persistent orphan unlink error is injected before the worker receives a framed rotation job. A separate holder promotes a staged pool while the error persists. A second rotation injects a private dispute-input deletion failure after the epoch commits and checks the refusal and the subsequent retry. The CLI regression uses a recording HTTP server and sends one valid signed order as its positive control.

Run the storage and CLI failure regressions in isolation from the repository root.

```sh
CARGO_BUILD_JOBS=2 RAYON_NUM_THREADS=2 cargo nextest run --locked -p rta-node -p rta-cli \
  --lib --bin rta-cli --test threshold_order --test-threads=1 \
  -E 'test(/worker_rotation_|mixed_legacy_and_scoped_expiry|invalid_order_arguments/)'
```

## December 20 repair regressions

| Priority and finding | Regression evidence |
| --- | --- |
| P1 · execution epoch | `historical_delivery_uses_execution_epoch_across_two_handovers` verifies three recoveries of the first epoch's ciphertext across 3/5 → 4/6 → 3/5. The signed-order integration test checks the actual ledger receipt, aggregate, archive and replay. |
| P1 · private extraction admission | The CLI checks TPK/TSK pairing and K before the paid request. The ACME E2E checks Gas, pending orders, completed receipts, available slots and the success counter before and after rejection. |
| P1 · exact UTC selection | `exact_utc_requires_matching_active_record_and_inline_requests_pin_k` covers the first and last valid seconds, both sides of the half-open range, pulse rollover, retired-from-writing status and mismatched purpose or K. |
| P2 · atomic public UTC archive | `tkd_archive_failure_never_produces_an_empty_paid_operation` covers recovery, encoding and height errors. `permanent_timelock_replays_from_canonical_gateway_block` checks fee rollback, successful archival and witness-free replay. |
| P2 · registered Beacon scheduling | `registered_beacon_with_exhausted_k0_settles_and_replays` checks the publisher key tag, key-pinned seed, scheduled hold, independent use and slot cursors, strong settlement and both replay formats. |
| P2 · cold WAL and lifetime indexes | `multi_master_streaming_replay_keeps_all_three_tombstones` reopens 4,096 expired authorizations and checks all three uniqueness rules. Cross-epoch and legacy retention tests retrieve proofs until their deadline and report absence after cleanup. |
| P2 · actual slot expiry | `multi_master_page_migration_expiry_and_retry` upgrades a flat index and measures single-slot expiries while an independent refill is staged. Its untouched page survives and the staged slot can be promoted after restart. |
| P2 · failed chunk removal | The same test injects repeated deletion errors, checks pending cleanup, reopens and verifies that only the unreferenced chunk was removed. |
| P3 · independently decoded MPKs | The envelope test retains separate validation handles for equal encoded keys, checks pointer sharing of the packed B and preserves per-handle quorum metadata. |

## Regression coverage for the review ending at `1336420`

| Review item | Acceptance condition exercised |
| --- | --- |
| P1-1 · finalized reveal | A future candidate slot can close while GLOBAL at the signed tip is still open. A stale height, round or root fails reveal authorization. |
| P1-2 · interrupted retirement | Reopen with a durable tombstone and a residual hot binding. Unrelated masters remain usable and the retired slot stays spent. |
| P1-3 · historical delivery | Rotate three masters with an outstanding delivery, reopen, retrieve the actual proof and verify it against the original output and roster. |
| P1-4 · online registered extraction | Enqueue a signed K₁ request with K₀ exhausted. Verify a real threshold aggregate, decrypt the payload, check the scoped archive and replay full and pruned blocks. Retry after an authorized expiry uses free capacity. |
| P1-5 · handover certificate | Reject an inactive target epoch, a missing live master and a signature over the prior roster. Accept a certificate for the adjacent active target. |
| P1-6 · execution height | Refuse a quorum-signed future retirement before sunset. Accept it at the signed execution height. |
| P1-7 · missing ciphertext | Remove and then substitute a committed ciphertext. Both settlements fail before any contribution or bond is changed. Restore the original and settle. |
| P2-1 · late shares | Mixed-round reveals count only toward their own round. An unrelated honest member attracts no fault. |
| P2-2 · directory ordering | Reject overlapping, reversed and stale-generation ranges in the ledger and offline directory, including across UTC purpose variants. |
| P2-3 · pulse grids | The ordinary public-pulse entry point selects the daily grid of a far-future tiered master. Boundary counts agree with pointwise enumeration. |
| P2-4 · streaming | Five masters with 65 slots cross a physical chunk boundary. Both chunks survive reopen and a consumed prefix reclaims only its own chunk. |
| P2-5 · expiry | Expired obligations and observed unused slots are reclaimed across restart. Indexed unbound slots and per-slot deadlines keep unrelated live deliveries off the sweep path. |
| P2-6 · driver files | Remove superseded public records after worker confirmation, preserve the active and future files, and repeat the cleanup. |

The consensus cases run in [the clock and beacon integration suite](../../../crates/rta-core/tests/bft_clock_and_beacon.rs). The [vault regressions](../../../crates/rta-node/src/signer_tkd_masters.rs) use deterministic storage and a test KDF. The [driver regressions](../../../crates/rta-node/src/bin/signer/beacon.rs) cover public-file retention.

## RFC acceptance matrix

| Case | Evidence and limitations |
| --- | --- |
| MM-01, MM-02 | Simplex filter versus strict commit, rejected second hold, cold state restore, pruned replay, fee table for 0–5 authorizations |
| MM-03 | Quorum certification binds target roster, threshold, epoch, member anchors and per-master pair roots. An epoch change alone grants no extraction capacity to an unprovisioned holder. |
| MM-04 | Five same-seed independent local DKGs, shared matrix allocation, cross-key replacement, typed envelope tampering |
| MM-05, MM-06 | Five imports, same positions, cold restart, per-key monotonic usage, retirement after local retention. The three-key fixture tests inclusive dispute deadlines, expiry of unused slots, WAL replay after cleanup and retirement with only a prior epoch header. The retention-only fixture simulates an epoch change. MM-12 exercises the actual storage rotation procedure and verifies the original delivery after reopening. An interrupted second-key append was tested with partial retention. The suite does not enumerate every storage fault. |
| MM-07 | A signed non-genesis UTC order consumes one K₁ authorization, delivers a quorum aggregate, recovers the plaintext and writes the scoped archive. K₀ accounting is checked through replay. |
| MM-08 | UTC leap-year and range tests, explicit pulse rounding, wrong-purpose rejection, locked request |
| MM-09 | Explicit-master public transport and verified client recovery. Registered handles and storage bonds remain open. |
| MM-10 | The 17-bit target failed honest decoding. Exact suite retained. No constant-time certification or 50 μs claim. |
| MM-11 | Ephemeral round settlement checks the finalized freeze, complete committed ciphertexts and round-specific shares before updating balances. |
| MM-12 | After rotating three imported masters and reopening the vault, the original delivery proof verifies against the original epoch anchor. |

## Interpretation of the beacon bound

For correctly generated keys, honest bounded noise and a complete ciphertext, the worst-case coefficient error is 1,540,085 against a decoding threshold of 2,095,104. This integer bound concerns correct decoding of a complete honest ciphertext in the separate ephemeral Beacon implementation. It does not measure key extraction, network failures or the distribution of outputs when participants withhold shares. The ephemeral batch configuration and acceptance checks can be read in [beacon_pke.rs](../../../crates/rta-core/src/beacon_pke.rs) and [beacon_air.rs](../../../crates/rta-zk/src/beacon_air.rs) at the source in the current manifest. ML-KEM is used for separate transport in this prototype. [NIST FIPS 203](https://csrc.nist.gov/pubs/fips/203/final)
