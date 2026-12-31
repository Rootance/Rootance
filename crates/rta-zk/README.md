# `rta-zk`

Plonky3 (`0.8.0`) 31-bit **`KoalaBear`** quintic-extension (`QuinticTrinomialExtensionField<KoalaBear>`, `p^5 ≈ 2^154.94`) + `Poseidon2KoalaBear<16>` / `Poseidon2KoalaBear<24>` + SIMD LogUp Zero-Knowledge STARK circuits and deterministic FIPS 203 `ML-KEM` (`ML-KEM-768`) verifiable sub-share delivery for **Rootance** (`github.com/Rootance/rootance`).

> **Audit & Soundness Regime Notice (`ZK-01`)**: Every STARK in `rta-zk` achieves **unconditional `>= 128`-bit Proven Johnson-Bound soundness** (zero conjectured proximity-gap assumption), verified in [`scripts/verify_lattice_security.py`](../../scripts/verify_lattice_security.py):
> 1. **Compact Proof Tier (`log_blowup = 5` / `B = 32`, `Q = 47`, `16`-bit query PoW -> `133.50` query bits)**: used for on-chain, light-client, and `MlDsaKoalaAir` proofs (`FinalityAggregateAir`, `ZkSignDisputeProofV4`, `SignDisputeAir`, `ReshareDealAir`, `ReshareAccAir`, `DkgBindAir`, `NonceBindAir`, `SignAndShareAir`, `PairSeedDeriveAir`).
> 2. **Fast-LDE Large-Trace Tier (`log_blowup = 4` / `B = 16`, `Q = 58`, `16`-bit query PoW -> `132.00` query bits, `-50%` LDE RAM & FFT time)**: used for wide/tall `>= 4,096`-row circuits (`BeaconShortnessAir` `613 x 4,096`, `TkdExtractShareAir` `112 x 4,096`, and `TkdAnchorBatchAir` `8,192..32,768`).
> 3. **Conjecture-Free RS Polynomial Multipliers (`rs_poly_multiplier`, `feature = "experimental-rs-pcs"`, Theorem 1G)**: `28` column openings (`139.44` unconditional composite bits) for $k \le 256$ Reed-Solomon tables (prototype PCS gated off in production node builds until wired into a live AIR).
>
> **Independent third-party cryptographic audit sign-off remains a mainnet prerequisite** ([RFC-001](../../docs/multi-node-architecture-rfc.md)).

## What's Included

- **`KoalaBear` Quintic-Extension & `Poseidon2` Commitments (`stark_config`, `poseidon`, `secret_trace`, `rs_poly_multiplier`)**:
  - 31-bit `KoalaBear` (`p = 2^31 - 2^24 + 1`) + degree-5 extension field, 9-limb `Perm24` `MerkleTreeHidingMmcs` (`139.45`-bit digest collision resistance, `185.93`-bit sponge capacity), two-tier unconditional Proven Johnson-Bound `HidingFriPcs` (`B=32, Q=47` compact & `B=16, Q=58` Fast-LDE), `version = 1` `ZkStarkProofEnvelope`, Theorem 1G `RsPolyMultiplierProofV1`, and `ZeroizingFlatMatrix` secret-witness zeroization on drop.
- **SIMD Vectorized LogUp Range & Permutation Bus (`lookup_range`)**:
  - `8,192`-row `Range13` & `32,768`-row `Range15` preprocessed range tables + `Poseidon2KoalaSubAir` LogUp bus, parallelized via `<Val as Field>::Packing` / `ExtensionPacking` + `rayon`.
- **Rate-8 `MlDsaKoalaAir` (`mldsa_air`, `reshare`, `threshold`)**:
  - `130` main columns, `41` quintic permutation columns and `168` rows per block for the ML-DSA binding and dispute circuits. Normal directed share delivery carries zero STARK bytes.
- **Dispute-Only Module-MP12 `TkdExtractShareAir` (`tkd_share`, `tkd_air`)**:
  - Exact `112` columns × `4,096` rows proving 1-round Ring-LWE (`Z_Q[Y]/(Y^2048 + 1)`) dense-ternary transport-blinded key-share extraction over `Q = 2^30 - 2^18 + 1` via a 512-point cyclic NTT quotient and `F_{Q^5}` Horner folding across arbitrary dynamic `t-of-n` committees (`0` STARKs on the normal optimistic `PQ-TKD` extraction path; invoked strictly on dispute).
- **ZK-VSR Delivery & Two-Layer Asymmetric Landmark Finality (`finality_air`, `kem_delivery`)**:
  - FIPS 203 `ML-KEM-768.Encaps_internal` + `ChaCha20-Poly1305` complaint replay (`replay_subshare_complaint`) and 47-query Proven Johnson-Bound 43-of-64 WOTS-C `FinalityAggregateAir` (11-level `ValidatorWotsEpochTree` `2,048` slots/epoch locked in-circuit via degree-3 `COL_SLOT_REM` shift-register + upper 6-level validator tree, `16,384` trace rows, zero cross-slot forgery).

## Build & Test (16 GB RAM Host Guardrail)

Run targeted single-threaded `--release` tests from the workspace root (never run unfiltered full-workspace test suites concurrently on 16 GB hosts):

```bash
# Targeted single-threaded release test for reshare & Johnson-bound dispute STARKs
CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 CARGO_BUILD_JOBS=1 \
  cargo test --release -p rta-zk --lib reshare -- --test-threads=1

# Reproducible lattice & dual-regime KoalaBear deg-5 STARK composite soundness audit
python3 -B scripts/verify_lattice_security.py
```

## Related Crates & Documentation

- Sibling crates: [`rta-core`](../rta-core/README.md) · [`rta-mpc`](../rta-mpc/README.md) · [`rta-node`](../rta-node/README.md) · [`rta-cli`](../rta-cli/README.md)
- [RFC-001: Multi-Node Architecture, ZK-VSR Resharing & Accountable MPC](../../docs/multi-node-architecture-rfc.md) ([中文](../../docs/multi-node-architecture-rfc.zh-CN.md))
- [Protocol & Cryptography Blueprint](../../docs/blueprint.md) ([中文](../../docs/blueprint.zh-CN.md))
- License: [Apache-2.0](../../LICENSE)
