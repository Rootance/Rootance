# PQ-vetKD correctness and resource isolation

[中文论文 PDF](paper.zh-CN.pdf) · [中文研究稿](paper.zh-CN.md) · [使用指南](../../pq-vetkd.zh-CN.md) · [Wire contract](../../api-reference.md#pq-vetkd-explicit-master-compatibility)

This is a reproducible engineering study of the pre-testnet QTN implementation. It includes a conditional honest-decryption bound and a counterexample to enabling the proposed 17-bit suite. It makes no claim of a complete adaptive security proof or external audit.

## Implementation boundary

| Layer | Available | Remaining work |
| --- | --- | --- |
| Offline IBE | Exact 30-bit CBOR envelope, keyed FO and AEAD, five-key isolation, validated MPK and common matrix caches | Suite 2 is rejected. Any future lossy scheme needs its own correctness and security analysis. |
| Directory | Authenticated registry and budget entries, monotone generations and nonoverlapping sparse ranges, purpose-aware public pulse alignment | External trust anchors and current authenticated publications are required for offline selection. |
| Simplex | Signed explicit-master orders, source-specific reservations, lifetime and per-epoch cursors, scoped automatic UTC archives and replay | Preregistered transport handles and user reservation transactions remain open. |
| DKG and handover | Same-seed independent key generation, quorum certificate over the active target roster, adjacent epoch, complete live master set and online intra-epoch `ReplenishVetKdMasterPool` with `PRIOR_HEADER` compatibility for in-flight attempts | Cross-epoch trapdoor reshare provisioning remains operator-orchestrated. |
| Signer | Bounded chunk writes, durable retirement recovery (with read-only retired MPKs retained on L1), slot-indexed expiry, pre-erasure archival of public prior-epoch delivery proofs (`0 B` cross-epoch secret retention) | Operator backups, device sanitization and host rollback are outside the storage model. |
| Transport | Keyed signed requests support an inline private TPK or the public deterministic timelock reference | Registered transport handles remain reserved. |
| SampleG | Exact public interpolation tables and shared right-input evaluations, active checks retained | 25 online rounds observed. The proposed single-round replacement lacks a complete proof for the current tape and mask protocol. |

## Activation and compatibility

Existing snapshots without an activation policy remain on their original rules. To create a *new* test network with reservations, the signed genesis builder sets the following before producing the snapshot and its signatures.

```rust
chain.threshold_accounting.vetkd_policy =
    Some(qtn_core::threshold::VetKdPolicy::at_height(activation_height)?);
```

Activation follows the height committed in genesis. The optional configuration is part of a newly signed genesis. Retrofitting it into an existing historical snapshot would change that snapshot's commitment. The new freeze leaf and handover certificate affect consensus. Nodes that retain an older deployment need a coordinated state and protocol upgrade. The pre-testnet snapshot loader enforces the storage schema version.

Starting at the configured height, each block settles overdue orders before testing activation. Calls at the inclusive deadline still count. Beacon records carry K only once the policy is live. Remaining attempts take priority over the maintenance reserve. If the old queue is already overcommitted, new admissions wait while existing calls settle or expire. A terminal authorized attempt may still deliver with U = L. The K₀ fee floor applies to newly admitted paid Protocol 21 orders only. Direct single-host simulation retains its prior settlement model. The signed-genesis committee self-test still runs the complete legacy protocol. The optional fields are additive and absent from legacy encodings. The opt-in fee floor applies to ordinary expiry and closure. Evidence-based compensation for an invalid delivered key remains separate.

The caller of `PinnedDirectory::publish` authenticates the publication, chain, generation and initial snapshot externally. The caller of `import_vetkd_master` authenticates the roster, shared seed, public key ID and new anchor. Use a dedicated empty vetKD identity vault for the scoped layout. It does not mix a legacy header with scoped custody. Vault retirement assumes external verification of finality, the retention deadline and the absence of outstanding obligations. The store can enforce local evidence retention only. Do not run a legacy single-key rotation on this layout.

## Reproduction

Use the repository root and the workspace CPU baseline. Execute Cargo commands separately, with two build jobs, two Rayon threads and one test at a time. No large distributed DKG, 64-validator mesh or batch STARK benchmark is required.

```sh
python3 -B docs/research/pq-vetkd/analyze.py
python3 -B scripts/verify_lattice_security.py
CARGO_BUILD_JOBS=2 RAYON_NUM_THREADS=2 cargo test -p qtn-core --lib pq_vetkd::measurements -- --ignored --nocapture --test-threads=1
CARGO_BUILD_JOBS=2 RAYON_NUM_THREADS=2 cargo nextest run -p qtn-core --lib --test bft_clock_and_beacon --test-threads=1 -E 'test(/registered_master_signed|ephemeral_beacon|multi_master|threshold::budget|pq_vetkd::envelope|pq_vetkd::lifecycle|scoped_extraction|fold_basis_matches|active_checks_reject|prepared_three|vetkd_directory|master_budget_is_global|simplex_threshold_authorization_is_persistent|test_wave4_vetkd|pruned_beacon_seeds_replay|permanent_timelock_replays|offline_ibe_10k|test_block_replay_reproduces_every_state_root/)'
CARGO_BUILD_JOBS=2 RAYON_NUM_THREADS=2 cargo test -p qtn-mpc --lib pinned_plan_three_of_five_agrees_and_recovers -- --nocapture --test-threads=1
CARGO_BUILD_JOBS=2 RAYON_NUM_THREADS=2 cargo test -p qtn-node --lib -- signer_vault:: tip_cache_single_flight_retries --test-threads=1
CARGO_BUILD_JOBS=2 RAYON_NUM_THREADS=2 cargo check --workspace --all-targets
```

The loopback gateway test needs Python with PyCA cryptography 50 or later for ML-DSA CSRs. Build `qtn-core` and `qtn-cli` with the ci profile. This suite exercises an ephemeral local simulator, including CLI verification of the proof, keyed requests, offline envelope recovery, exact archive query paths, refusal of mismatched pins and explicit pulse rounding.

```sh
CARGO_BUILD_JOBS=2 RAYON_NUM_THREADS=2 cargo build --profile ci -p qtn-core -p qtn-cli --bins
QTN_PROFILE=ci RAYON_NUM_THREADS=1 TOKIO_WORKER_THREADS=2 python3 -B scripts/e2e_acme_client.py
```

To reproduce the paired review comparison, run the following commands sequentially from the repository root. Use a fresh output directory for each execution. The control runner exports `1336420` and installs the same test-only workloads. It leaves the control’s production code unchanged. The two Cargo builds are bounded to two jobs. Each timed executable runs by itself with two Rayon threads. Capture the eight measurement logs for the current tree and three for the control before importing their numeric records.

```sh
python3 -B docs/research/pq-vetkd/benchmark.py --control --output /tmp/vetkd-control
python3 -B docs/research/pq-vetkd/benchmark.py --output /tmp/vetkd-current
python3 -B docs/research/pq-vetkd/analyze.py --capture /tmp/vetkd-control --label review-base
python3 -B docs/research/pq-vetkd/analyze.py --capture /tmp/vetkd-current --label current
```

The sweep test keeps one real slot bound, adds 0, 1,000 or 20,000 unrelated live in-memory obligations and times 32 observations per batch. It measures lookup cost on an unchanged observed prefix. The vault test imports five masters with 65 slots each and reads the actual chunk lengths back from storage. Its interval excludes DKG. Peak resident set size is taken for the **whole test process**, including fixture generation, allocator, mock storage and cold reopen. The separate three-master handover test times rotation with one outstanding delivery, then verifies the retained proof after a restart. These storage experiments use a deterministic backend and a reduced test KDF.

The test-only [measurement harness](../../../crates/qtn-core/src/pq_vetkd/measurements.rs) uses ChaCha20Rng seeds 0x514D0000 through 0x514D0003. Its synthetic fixtures must never be used for real encryption. To repeat the original baseline, use a separate copy of revision `c78840a0292ac6c1d71428925ba4911655d1a623`, add only the harness at the same path and append `#[cfg(test)] mod measurements;` to `pq_vetkd.rs`. Run the same measurement command. Lines starting with or containing `rounding,` and `timing,` are CSV records after the marker. Compare deterministic counts exactly. Timing depends on host load and compilation.

| File | Contents |
| --- | --- |
| [rounding.csv](rounding.csv) | Four key-specific squared norms and six paired quantization settings. Seed and bit error counts agreed before and after the cache change. |
| [before.csv](before.csv), [after.csv](after.csv), [current.csv](current.csv) | The original baseline, the earlier cache revision and the current implementation. Each file has 75 raw elapsed times with repetition counts. The 24 deterministic rounding rows reproduced byte for byte. |
| [Review control](review-base.csv), [final timings](current.csv) | Identical offline operations at the reviewed tip and with the repairs. |
| [Control ID lookup](review-base-id.csv), [current ID lookup](current-id.csv) | Shared immutable bytes, separately allocated equal bytes and cold uncached validation. |
| [Control sweep](review-base-sweep.csv), [current sweep](current-sweep.csv) | Fifteen batch means for each live-binding population. |
| [Control vault](review-base-vault.csv), [current vault](current-vault.csv), [current handover](handover.csv) | Serialized chunk bytes, observed wall time and whole-process peak RSS. |
| [Single prepared order](order.csv) | Online time through client recovery and separately timed preparation for 9 of 13 holders with 2 ms and 10 ms simulated RTT. Four independent processes, each measuring both delays, with balanced first and second positions. |
| [validation.txt](validation.txt) | Selected test results, local end-to-end stages and SHA-256 checksums for the data and measurement harness |
| [analyze.py](analyze.py) | Standard-library checks for row counts, error totals, conditional bound, quantile ranks, speed ratios and storage sizes |
| [render.py](render.py) | Optional macOS PDF rendering using ReportLab, Songti, STHeiti, Arial and Times New Roman |

The current layout shares 73,728 bytes per distinct public seed. Per MPK, 172,800 packed bytes and a 184,320-byte transformed table give 357,120 bytes of principal arrays. At 32 entries this is 10.90 MiB. A shared reference can keep an evicted allocation alive. The benchmark reports the median of fifteen post-warmup batch means and their fourth and twelfth order statistics. Key generation, cold expansion, network, consensus and durable writes are outside the timer. The raw ID measurement reuses the identical immutable buffer. An independently decoded buffer incurs a byte comparison. The benchmark uses the exact legacy ciphertext encoding.

The paired comparison used the direct review parent `1336420` and the same single-host workload.

| Measurement | Review parent | Repairs |
| --- | ---: | ---: |
| Warm encryption, 64 B, median µs | 49.86 | 52.75 |
| Warm decryption, 64 B, median µs | 57.77 | 60.25 |
| Prefix observation with 20,000 unrelated live bindings, median µs | 2,289.7 | 0.042 |
| Five-master import, 65 slots each, single observation in seconds | 0.556 | 0.499 |
| Peak RSS of the whole import test process, MiB | 204.8 | 161.4 |

For each simulated RTT, two orders ran first in a fresh process and two ran second. At 2 ms simulated RTT, the median time through client recovery was 194.0 ms and the four observations ranged from 183.4 to 882.6 ms. At 10 ms, the median was 458.4 ms with a range of 455.8 to 497.4 ms. All eight runs used 25 online rounds. [Order measurements](order.csv)

The maximum serialized chunk was 5,168,488 bytes. Rotating three masters with one challengeable private-TPK delivery (plus one public-TPK delivery requiring zero archival) took 2.83 s including public proof generation. The cold-reopened proof was 454,487 bytes and verified under the original epoch roster. The host ran the control and repair series in sequence with uncontrolled clock frequency and background load. Small timing differences should be interpreted at that scale.

The historical validation log preserves the earlier run. The current run also exercises mismatched freeze roots, missing ciphertext witnesses, interrupted retirement, a real prior-epoch dispute proof and a signed K₁ extraction. The K₀ migration regression still checks the original refund and the activation boundary.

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

The consensus cases run in [the clock and beacon integration suite](../../../crates/qtn-core/tests/bft_clock_and_beacon.rs). The [vault regressions](../../../crates/qtn-node/src/signer_vetkd_masters.rs) use deterministic storage and a test KDF. The [driver regressions](../../../crates/qtn-node/src/bin/signer/beacon.rs) cover public-file retention.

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

For correctly generated keys, honest bounded noise and a complete ciphertext, the worst-case coefficient error is 1,540,085 against a decoding threshold of 2,095,104. The script also reports a conditional upper bound of 13,745.6 on the norm of the difference between two admissible openings. Existence or computational uniqueness of such openings and bias under adaptive withholding require separate analysis. ML-KEM secures a separate transport component of this prototype. [NIST FIPS 203](https://csrc.nist.gov/pubs/fips/203/final)
