# AGENTS.md — Rootance (`rta`)

> This codebase is yours: what it's for and how it's built are your call, and you'll keep building on it.
>
> **Status**: Active-development multi-host testnet-ready prototype (**Core Subsystems + RFC-001 M1–M4, RFC-002 PR-1–PR-4, BFT Wall-Clock / PQ Randomness Beacon RFC & RFC-004 L1 Merkle Tree Block (`MTB`) landed**; internal wire-protocol, storage-schema, and signer-vault version headers will reset to `1` at public testnet launch). Keep security caveats honest in docs and code comments — never claim production FIPS 140-3 Level 3 HSM custody, CCADB/WebTrust audit completion, or external third-party cryptographic audit sign-off until mainnet audits are completed.

---

## 1. Workspace Layout

```text
rootance/
├── Cargo.toml                 # Cargo virtual workspace (resolver = "2"), shared version & deps
├── Cargo.lock                 # Unified Rust lockfile (keep committed)
├── crates/
│   ├── rta-zk/                # Plonky3 KoalaBear deg-5 + SIMD LogUp STARKs (58-query Proven Johnson-Bound ZkSignDisputeProofV4 / ReshareDeal/AccAir, MlDsaKoalaAir, dispute-only TkdExtractShareAir, FinalityAggregateAir) & FIPS 203 ML-KEM (`ML-KEM-768`) delivery
│   ├── rta-core/              # Core protocol lib + unified node daemon binary (`rta-core`)
│   │   └── src/
│   │       ├── account_id.rs  # 16B unified Base64URL AccountId, derivation, vanity miner
│   │       ├── chain_kernel.rs# Zero-clone OverlayMap/CertRegistryOverlay 3-state MapSavepoint E-RoT PoS-BFT state machine, lock-free ChainAuthSnapshot, TkdIdentityScope, Passkey COSE_Sign1, Gas controller & witness-free replay
│   │       ├── block.rs       # FinalizedPublicBlock, SimplexHeader, SimplexAncestryProof, L1LandmarkRecord, surgical PQ SegWit (CanonicalTxEntry + DetachedWitnessBundle) & RFC 9162 intra-block subtrees
│   │       ├── state_delta.rs # 21-namespace RTA-STATE-V8 keyspace (incl. NS_BEACON_BUF, NS_BEACON, NS_TPK & NS_STAKE_CHECKPOINT), O(1) GlobalEconomicsState, PersistedCertState & StateDelta
│   │       ├── state_tree.rs  # Incremental crit-bit Merkle tree behind the standalone state root, V8StateProof & TrackedMap change tracking
│   │       ├── system_ops.rs  # Typed gateway SystemOp journal (incl. AppendMtcLogEntry, SubmitBeaconSeed, AnchorTimestampDigest, ArchivePublicTimelockKey) sealed into blocks
│   │       ├── clock.rs       # Bounded monotonic BFT wall-clock milliseconds & 2 s wall-slot emission (ChainClock)
│   │       ├── committee.rs   # L2 signer registry, CommitteeEpochState, Plonky3ReshareProofVerifier, TkdSelfTestAttestation & fraud proofs
│   │       ├── rewards.rs     # StakingRewardLedger (35% validator / 40% L2 signer pro-rata rewards)
│   │       ├── light_client.rs# Light-client inclusion & exclusion proof verification
│   │       ├── identity.rs    # Identity URI registry (DNS / account-scoped / opaque ownership rules)
│   │       ├── stable_codec.rs# Compact integer-keyed CBOR *Repr codecs (RFC 8949)
│   │       ├── storage.rs     # Atomic state.cbor + incremental gateway.wal + 0600 devnet_keys.cbor persistence
│   │       ├── acme_server.rs # Unified HTTP gateway (ACME v2 + PLANTS MTC Standalone & 202->200 Landmark routes, C2SP /mtc/* tiles, Chain RPC, state proofs, /metrics)
│   │       ├── bitsliced_mpc.rs# Unified active-secure GF(2^4) \subset GF(2^128) DN07/BBCG+19/BGIN19 bit-sliced MPC engine & zero-z-leakage dispute bridge
│   │       ├── p2p_node.rs    # Pinned-identity CBOR + COSE_Sign1 TCP daemons, WAL tombstones, bounded quarantine, DNS-01
│   │       ├── dkg.rs / stash.rs / signer.rs / ring.rs / shamir.rs
│   │       ├── fast_plane.rs  # 43-of-64 52-bit NTT lattice BFT finality & PQ-ICCSA
│   │       ├── pq_tkd.rs / tkd_protocol.rs / mp12_mpc.rs # Module-MP12 true offline FO-IBE (see the warm 64 B measurements in `docs/research/pq-tkd`), active-secure oblivious `SampleG` (`sample_g_draws = 1`), dense RLWE-2048 tpk, optimistic 0-STARK derive & dispute-only 58-query Johnson-bound 112x4096 TkdExtractShareAir
│   │       ├── mtc_plants/    # IETF PLANTS (`draft-ietf-plants-merkle-tree-certs-09`) TrustAnchorId (PEN 56555, Rootance Authority), C2SP `0x06` ML-DSA-44 signed-note cosigners, `SEQUENCE OF IA5String` prefix, 12-step clock-anchored O(log R) verifier, height-8 tiled log & O(Δ) zero-clone ledger overlays
│   │       ├── records/       # RFC-003 Verifiable Records (`APPC` / `APPR` collections & dual-slot records, bounded `VerifyGuard` policies, guarded `PQ-TKD`, OV/EV RA claims, `PQ-Auth` & `G1–G3` governance)
│   │       ├── x509.rs / csr.rs / pki_chain.rs / time_util.rs
│   │       ├── lib.rs         # Public module exports & integration test suite
│   │       └── main.rs        # Simulation exporter & `--serve` node entrypoint
│   ├── rta-mpc/               # Hardware-accelerated accountable pure-Rust MPC (arXiv:2601.20917)
│   │   └── src/
│   │       ├── gf2_128_hw.rs / gf256.rs # Hardware `vmull_p64`/`pclmulqdq` GF(2^128) SPDZ MACs, 128-way bit-sliced comparators & SWAR GF(2^8) Shamir/RS checks
│   │       ├── aead_channel.rs# 1-RTT mutual ML-KEM + ML-DSA (`ML-KEM-768` / `ML-DSA-65`) handshake -> ChaCha20-Poly1305 streams, EchoTranscriptHasher & dispute frames
│   │       ├── dabit_esc.rs / shamir_mpc.rs # ESC Cut-and-Choose daBits (~4.0 triples/daBit), Beaver triples & Kogge-Stone/CSA HighBits
│   │       ├── dkg.rs / tkd_trapdoor_dkg.rs # Dynamic `t-of-n` ML-DSA (`ML-DSA-65`) DKG (`NodeId > 20`) & Schur-complement Module-MP12 trapdoor DKG + MPK-invariant reshare
│   │       ├── offline.rs     # Dealerless AEAD 16-slot pre-signature pipeline (`PreSigBundleManifest`, unbiased 20-bit FIPS 204 nonces `~97%` bundle hit rate, zero `w_0` leakage)
│   │       ├── online.rs      # Pre-Open MAC/Echo gated online signing (`ExcludeSilent` liveness retry, zero rejected-`z` leakage, `Equivocation`/`InvalidShare`)
│   │       └── wire.rs        # Wire framing for Commonware `CH_MPC_OFFLINE`
│   ├── rta-node/              # Commonware multi-host BFT stack (`rta-validator`, `rta-signer`, `rta-gateway`) & Byzantine + faulty-storage chaos sim
│   │   └── src/
│   │       ├── mldsa_scheme.rs# Attributable deterministic FIPS 204 ML-DSA-65 Simplex Scheme & equivocation bridge
│   │       ├── pq_transport.rs# Multiplexed commonware-p2p over X25519 + FIPS 203 ML-KEM + ML-DSA PQ-hybrid Upgrader (channels 0..=10 incl. CH_MEMPOOL_BATCH=9 & CH_LANDMARK_WOTS=10)
│   │       ├── mtc_tiled_store.rs # Height-8 (`8,192 B` immutable tile) `C2SP mtc-tlog` dual-track store (`Track A log 1..=0x8000`, `Track B log 0x8001..=0xFFFF`) & `MtcMirrorCosignerNode`
│   │       ├── storage_engine.rs # Four-pillar StorageEngine<E, S> (StateDb p64k/mmb, ColdCanonicalArchive + 24h PrunableAuthArchive + permanent LandmarkAnchorStore, height-8 RFC 9162 L1HeaderTiledLog, dual-track MtcTiledLogStore + journal, HeadMeta)
│   │       ├── consensus_node.rs # Simplex Automaton/Relay/Reporter (1,024-tx single-pass MapSavepoint filter, sender-hashed primary/backup MicroBatch, CompactProposal, BeaconShuffledElector PrebuiltNextProposal & LandmarkAnchored cold catch-up)
│   │       ├── signer_vault.rs# Commonware ping-pong Metadata Argon2id (64 MiB) encrypted vault + 128B fixed::Journal<E, ConsumedNonceFrame> WAL + epoch erasure
│   │       ├── local_tbs.rs   # Independent local X.509/CRL TBS reconstruction (no blind signing)
│   │       ├── mpc_offline.rs # Signed `CH_MPC_OFFLINE` Profile P2 runtime & two-layer asymmetric 58-query `FinalityAggregateAir` landmark checkpoints
│   │       ├── validator_rpc.rs / gateway_edge.rs # Verifiable KeyValueProof/ExclusionProof/L1HeaderTiledLog/AnchoredMtcInclusionProof + 3-tier CBOR/JSON (`simplex-landmark` 0-sig < 1 KB / `simplex-stark` / `simplex-mldsa65`) proofs + `/chain/tlog/*` & Keep-Alive batch gateway proxy
│   │       ├── chaos_sim.rs   # Deterministic Byzantine + silent-exclusion + active-slashing + `storage::faulty` torn-write chaos simulation suites
│   │       └── bin/{rta-validator,rta-signer,rta-gateway}.rs # incl. `rta-signer --driver` autonomous L2 threshold / StrongBeacon order driver
│   └── rta-cli/               # Standalone zero-runtime-dependency CLI binary (`rta-cli`, strictly zero `commonware-*` deps)
│       └── src/main.rs        # Uses only `rta_core::*` public APIs (incl. PLANTS `mtc-verify`, `beacon` / PQ TSA & offline Module-MP12 `tkd`)
├── sdks/                      # Multi-language SDKs (rust, ts, python, go, swift, kotlin)
├── apps/                      # First-party clients (mobile/PWA operator app, explorer, wallet)
├── scripts/
│   ├── e2e_acme_client.py     # 16-stage live ACME v2 + Chain RPC + CLI + cold-restart E2E
│   ├── verify_lattice_security.py # Reproducible Core-SVP MLWE + PQ-TKD flooding + Plonky3 STARK security audit (+ `--emit-sage` for malb/lattice-estimator)
│   └── verify_openssl.py      # External OpenSSL 4.1+ X.509v3 / AIA / CDP / CRL verifier
└── docs/                      # Bilingual specs, AccountId design, API reference & user guides
```

- Declare shared Rust versions and third-party crates in root `Cargo.toml` (`[workspace.package]` / `[workspace.dependencies]`), and inherit them via `.workspace = true` in member crates.
- Keep `crates/rta-cli` strictly decoupled via `rta_core` public APIs and minimal dependencies.

---

## 2. Build, Test & Verification Commands

> **CRITICAL — 16 GB RAM Host Guardrail (Bounded Parallelism, Fast Incremental Profiles):**
> - Local development hosts may have **only 16 GB physical RAM**. **Do NOT** run unfiltered `cargo test --release --workspace --all-targets`, multi-GB Plonky3 STARK batch benchmarks, large multi-party distributed DKG/MPC stress runs, or full `64 L1 + 13 L2` (`run_64_l1_13_l2_byzantine_chaos`) mesh simulations during development — they can exhaust RAM, thrash swap, and freeze the host.
> - **Use the fast incremental `[profile.test]` + `cargo-nextest` (`.config/nextest.toml`) instead of monolithic `--release` (`codegen-units = 1`)**:
>   - `[profile.test]` compiles with `opt-level = 2`, `incremental = true`, `codegen-units = 256`, `debug = "line-tables-only"`, delivering ~92–97% of `--release` lattice/STARK runtime speed while keeping incremental rebuilds to seconds and rustc RSS modest.
>   - `.config/nextest.toml` runs up to `3` lightweight tests concurrently in isolated processes (`test-threads = 3`) while automatically serializing heavy STARK / chaos / cluster tests inside the `heavy-mem` group (`max-threads = 1`) so 16 GB hosts never OOM.
>   - For E2E binaries, use `--profile ci` (`opt-level = 2`, `codegen-units = 16`, `lto = false`, `target/ci/*`) with `RTA_PROFILE=ci` instead of slow `--release` (`codegen-units = 1`).
> - **Serialize all Cargo invocations**: NEVER run two `cargo` commands concurrently. Use `CARGO_BUILD_JOBS=2` (or `3` on Apple Silicon with `[profile.test]`) and `RAYON_NUM_THREADS=2` (or `RAYON_NUM_THREADS=1 TOKIO_WORKER_THREADS=2` for multi-process E2E helpers).
> - **NEVER override `RUSTFLAGS`**: `.cargo/config.toml` sets the workspace CPU ISA baseline to `+avx2,+pclmulqdq` (`x86_64` Haswell+) and `+neon,+aes` (`aarch64` ARMv8-A+Crypto / Apple Silicon). Overriding `RUSTFLAGS` wipes out SIMD acceleration (making STARK/MPC tests 3–6× slower) and invalidates the compiled target cache.

Run fast, 16 GB-safe commands from the repository root (`rootance/`):

```bash
# 1. Fast workspace compile & lint gate (ALWAYS pass with 0 warnings before finishing Rust changes)
CARGO_BUILD_JOBS=2 cargo check --workspace --all-targets

# 2. Fast targeted tests with bounded parallelism (`[profile.test]` + `.config/nextest.toml`)
#    (Light tests run 3-way parallel; heavy STARK/chaos/cluster tests serialize automatically!)
CARGO_BUILD_JOBS=2 RAYON_NUM_THREADS=2 cargo nextest run -p <crate> <specific_test_filter>
# Example lightweight chaos check (use instead of the heavy 64+13 simulation):
CARGO_BUILD_JOBS=2 RAYON_NUM_THREADS=2 cargo nextest run -p rta-node v3_lightweight_byzantine_chaos
# Fallback if cargo-nextest is not installed:
CARGO_BUILD_JOBS=2 RAYON_NUM_THREADS=2 cargo test -p <crate> --lib <specific_test_filter> -- --test-threads=2

# 3. Fast E2E / CLI binary build (`--profile ci`: 3-5x faster than `--release` `codegen-units=1`)
CARGO_BUILD_JOBS=2 cargo build --profile ci --workspace --bins

# 4. Lightweight E2E & cryptographic parameter checks
python3 -B scripts/verify_lattice_security.py
RTA_PROFILE=ci python3 -B scripts/e2e_acme_client.py
RTA_PROFILE=ci RAYON_NUM_THREADS=1 TOKIO_WORKER_THREADS=2 python3 -B scripts/e2e_threshold_nodes.py

# 5. External X.509v3 + CRL check (only after exporting certs_out/* via `./target/ci/rta-core`)
python3 -B scripts/verify_openssl.py
```

**Operational caveats:**
- Everyday tests no longer need `--release`: `[profile.test]` already runs at `opt-level = 2` with incremental compilation and 256 codegen units. Reserve `--release` (`codegen-units = 1`) for final distribution builds (`release.yml`) and formal benchmarks.
- Always run Python with **`python3 -B`** to avoid leaving `__pycache__/` in the working tree.
- Do **not** run `./target/{ci,release}/rta-core` without `--serve` unless you specifically need to regenerate `certs_out/` artifacts.
- `scripts/e2e_acme_client.py` auto-resolves binaries relative to repo root (`CARGO_TARGET_DIR` and `RTA_PROFILE` respected if set) and asserts that `/acme/directory` reports the active workspace version from root `Cargo.toml`. Keep workspace version updates synchronized across root `Cargo.toml`, `acme_server.rs`, and `e2e_acme_client.py` (and omit hardcoded version numbers from `docs/` during active pre-testnet development; internal protocol/schema/vault versions reset to `1` at public testnet launch).

---

## 3. Protocol & Engineering Invariants

1. **Deterministic integer consensus math**: Never use floating-point (`f32`/`f64`) inside consensus state transitions, `block_base_emission_urta`, `EmissionEmaState`, `GasRateState`, or reward splits. Use checked `u64` / `u128` arithmetic only (`f64` is permitted exclusively for human-readable CLI/log display).
2. **E-RoT pure-BME `Gas` model** (do not break or reintroduce removed legacy concepts):
   - No renewable `Quota` energy pool, no `F_burst`/`F_floor`, no external fiat oracle, no reverse `Gas -> RTA` redemption, no `EmissionEmaState` burn recycling (`0%` burn recycle; every `Gas` mint burn and `50%` slash burn is permanent), and no privileged on-chain `Sponsor` role (`SponsorEabFeeBurn` is intentionally removed; fiat billing stays off-chain).
   - Every `AccountId` holds symmetric `minted_gas` (1-hop transferable via `TransferGas`) and `received_gas` (0-hop consume-only, **always spent before `minted_gas`**), plus refundable escrows `locked_storage_gas` and `locked_governance_gas`.
   - `BurnRtaForGas` at `total_gas() == 0` must inline-mint and consume its `1 Gas` tx fee (checked against `max_burn_urta`) so funded accounts cannot soft-lock; `ActivateAccount` likewise self-activates a prefunded counterfactual `AccountId` (`>= 1.0 RTA`) in a single signature.
   - Revocation (`GAS_COST_REVOCATION`) and `VetoAccountRecovery` are **`0 Gas`** and must never be blocked.
   - Five-pool Proof-of-Service split uses **2 Active Work Pools + 3 Watermark Reserve Pools (`35 / <=40 / <=15 / <=5 / <=5`)** (`validator / signer / archive / treasury / insurance`, with `treasury_pool_bps` governable in `0..=1,000` sharing the `10%` budget with `insurance`) under **cap-at-mint** (`0` phantom mint-then-burn inflation) over smooth exponential slot emission (`1.00 -> 0.25 RTA/slot`, `T_half = 2.5 yr`; mainnet reference genesis `100M RTA` allocates `30 / 22 / 18 / 15 / 10 / 5` across keyless `TREASURY_POOL` / `6m+3.5y` ecosystem & genesis operators / `1y+4y` team / `1y+3y` supporters / liquid launch & liquidity / keyless `INSURANCE_POOL`): `SIGNER_POOL` inflow scales linearly as `raw_40% * min(active_l2_workload_units, target_l2_workload_units) / target_l2_workload_units` (`DEFAULT_TARGET_L2_WORKLOAD_UNITS = 160`, `G2`-governable in `16..=1,600`), `ARCHIVE_POOL` stops minting at `2%` of total supply (`ARCHIVE_POOL_CAP_BPS = 200`), `TREASURY_POOL` stops minting at `10%` of total supply (`TREASURY_POOL_CAP_BPS = 1,000`), and `INSURANCE_POOL` stops minting at `5%` of total supply (`INSURANCE_POOL_CAP_BPS = 500`). Non-system block proposers earn up to `10%` of one slot's `VALIDATOR_POOL` inflow scaled by `min(gas_consumed, 100) / 100` and capped at `(gas_consumed * gas_price_urta) / 2` (so self-spam is unprofitable even at `MIN_GAS_MINT_RATE_URTA = 100`).
   - Single-layer quorum-gated `GasRateState`: a single `gas_price_urta` (`[100, 10_000_000]` `uRTA/Gas`, committed into `block_state_root` under `RTA-BLOCK-STATE-ROOT-V8|`) steps at most `±12.5%` every 4 hours (`RESERVE_RATE_STEP_BLOCKS = 7,200` slots) toward the stake-weighted median of `SetReserveGasRateVote` strictly from active L1 roster members (`beacon_l1_validators`) once `>= 66.67%` (`GAS_PRICE_VOTE_QUORUM_BPS = 6,667`) of eligible active L1 stake has voted (so steering the median always takes more than `1/3` of eligible stake); hourly mint safety ceiling is `MAX_HOURLY_GAS_MINT = 10_000_000 Gas`, and `RequestThresholdX509Cert` applies an isolated 1-hour X.509 congestion multiplier (`1x..=4x` above `x509_target_gas_per_window`, default `DEFAULT_X509_TARGET_GAS_PER_WINDOW = 10_000`, enforced against signed `max_gas`) without altering `gas_price_urta`.
   - Per-source stake, single-row blended commission, tiered unbonding & cliff/linear vesting (`stake/`, `account.rs`): `AccountState` uses a clean 15-key layout (`1..=15`) with on-demand `Option<Box<...>>` cold extensions (`stake`, `vesting`, `recovery`, `validator_consensus`) that auto-collapse to `None` when empty. Each delegation edge (`DelegatedStake`) stores a single row `{ amount_urta, warmup, locked_commission_urta }` (delegated principal is never slashed; existing `locked_commission_urta` is immune to validator commission hikes, ratchets down on top-ups after a commission cut, enforces signed `max_commission_bps` on `DelegateStake`/`RedelegateStake`, and allows instant multi-hop `RedelegateStake` among active L1 roster validators). Unbonding tranches enforce `14 days` for L1 self-bond / delegations and `28 days` for L2 signer self-bond against physical BFT wall-clock milliseconds (`unlock_unix_ms` when `genesis_unix_ms > 0`, falling back to `unlock_height` only on clockless test snapshots), while active L1 roster validators maintain `>= min(max(gov_min_l1_bond, MIN_ACTIVE_L1_VALIDATOR_BOND_URTA), current_bond)` + `inbound_delegated <= 20 * l1_self_bond` and active L2 committee/reshare/master signers maintain `>= min(gov_min_l2_bond, current_bond)` until rotated out. `VestingSchedule` allows staking/delegation/unbonding of locked principal and spending earned rewards while enforcing `post_tx_own_total >= unvested_floor(now_ms)` (`VESTING_LOCKED`) on all outbound debits, clamping `initial_locked_urta` on slashing, and auto-clearing at `now >= end_unix_ms`.
   - Lazy `Q64.64` F1 staking rewards (`stake/rewards.rs`, `rewards.rs`): the `35%` share accrues in `VALIDATOR_POOL` (self-bond and inbound commission count strictly while `!l1_roster_inactive`, whereas delegators always earn `outbound_delegated - outbound_commission_deduction`) and the workload-capped `SIGNER_POOL` share accrues pro rata to `min(l2_signer_bond_urta, 5 * min_l2_bond) * l2_workload_units` (`Root = 1`, `Ica = 2`, `Tkd = 3`) strictly while `l2_missed_duties < 2` and `NS_SIGNER.active == true` (clearing missed-duty strikes via `RegisterL2Signer` requires a beacon-bound `ML-DSA-65` `liveness_sig` under `auth_pk`); each pool balance must always equal its `outstanding_urta` + `carry_urta` (checked on restore and by `assert_reward_pools_solvent` in tests). Rewards leave the pools only through `ClaimStakingRewards`.
   - Bounded monotonic BFT wall clock & slot decoupling (`clock.rs`, `consensus_node.rs`): Simplex block `height` advances contiguously (`1, 2, 3, ...`), while `timestamp_unix_ms` is strictly monotonic (`ts > parent_ts`) and bounded by `MAX_FUTURE_CLOCK_SKEW_MS = 5_000` on live BFT voting (never against local `SystemTime::now()` during historical catch-up/replay). Emission (`wall_slot_emission_slots`), 1 h `GasRateState` windows, 4 h `gas_price_urta` steps, and 30 d decay steps advance by 2-second wall slots (`wall_slot(genesis_unix_ms, timestamp_unix_ms)`), so same-slot burst blocks emit `0` slots (`emission_slots == 0`) without inflating supply. Gateway code that embeds a height (SMT proofs, height-locked calls) must pin it with `next_block_height()` + `GatewayOperation.at_height`, never `height + 1`.
   - Two-layer PQ randomness beacon (`FastBeacon` + `StrongBeacon`) & UTC timelock: every block commits a proposer stateless-seed `RANDAO` preimage (`ServiceStakedPosSeal.{randao_reveal, next_randao_commit}`, `SimplexBlock.{randao_reveal, next_randao_commit}`) mixed with `latest_strong_beacon` into `fast_beacon` (`block.block_entropy == fast_beacon`). Every `W = 30` wall slots (`DEFAULT_STRONG_BEACON_WINDOW_SLOTS = 30`, falling back to `DEFAULT_BEACON_WINDOW_BLOCKS = 30` in clockless tests), `StrongBeacon` freezes collection, commits `seed_set_root` into the threshold derivation request, and resolves via deterministic public transport keypair `tpk_pub` (`derive_public_transport_keypair` via `SHA3-256 -> ChaCha20Rng` over `chain:<chain_id>|beacon-round:<round>` / `seed`), accepting at most `K = (f+1).min(n)` seeds from the certified L1 `beacon_l1_validators` roster (`>= 10 RTA` bond; a signed `SubmitBeaconSeed` fallback tx costs `50 Gas` (`GAS_COST_BEACON_SEED`), the proposer `SystemOp` is free), slashing garbage ciphertexts (`SLASH_BPS_BEACON_GARBAGE = 100`), marking rounds with `< min_contributors` as `weak = true` (without advancing `latest_strong_beacon`), and deleting `NS_BEACON_BUF` in the same `StateDelta`. Public UTC timelocks (`TkdIdentityScope::TimeLockUnixSec`, `chain:<chain_id>|timelock-utc:<secs>` / `public`) are write-once archived as compact `26,880 B` 20-bit packed payloads (`PackedTkdIdentityKeyV3`) in `NS_BEACON` once `last_block_timestamp_ms >= unlock_unix_secs * 1_000`. Document timestamps (`AnchorTimestampDigest` tx / `POST /pki/tsa/timestamp`, `1 Gas`, read via `GET /pki/tsa/timestamp/{digestHex}`) bind strictly to the finalizing block's `timestamp_unix_ms` and verify offline under either `"standalone-v8"` or `"simplex-mldsa65-v1"` (CLI defaults to `UNPINNED` error unless consensus key / validator set is pinned or `--allow-unpinned` is passed).
3. **Single source of truth & `AccountId` safety**:
   - `AcmeGatewayState` reads authoritative `credentials` and `pq_lock` directly from `Chain.accounts` — never duplicate keys or ratchet state in off-chain maps.
   - System reserved IDs `0..=u32::MAX` (`AccountId::is_system_reserved()`) must remain rejected as tx senders, registration targets, transfer/mint recipients, guardians, and delegation targets.
   - Once `pq_lock = true`, classical `COSE -7` (`ES256`) must remain rejected across **all** state-mutating paths. Preserve lockout guards preventing revocation of the last credential (or last `ML-DSA-65` credential under `pq_lock`).
   - **Every ledger mutation goes through a block**: user actions are `SignedPasskeyTx` transactions (executed via zero-clone `OverlayMap` / `CertRegistryOverlay` + `MtcDualTrackFrontier`); gateway-side mutations (faucet, ACME account opening / welcome burn, EAB sponsor seeding, `AppendMtcLogEntry`, certificate records & ownership, identity bindings, revocations, `keyChange`) are typed `SystemOp`s applied with `apply_system_op` and sealed by `settle_gateway_operation` (ops + fee atomically, undo on failure). `acme_server.rs` must never write `chain.accounts`, `cert_registry`, `cert_owners` or `identity_registry` directly. Adding a mutation path means adding a `SystemOp` variant, and `replay_block` must still reproduce every state root (covered by `test_block_replay_reproduces_every_state_root_and_rejects_tampering`).
   - Identity URIs (`identity.rs`): `scheme://<dns-name>` / `did:web:` need fresh proof of DNS control, `rta://<AccountId>/` belongs to that account, `urn:` / non-web `did:` are first come + owner only, and `dns:` is reserved for ACME. Re-binding supersedes (revokes, reason `4`) the previous record in the same block.
4. **Compact CBOR & `StableCodec` (`crates/rta-core/src/stable_codec.rs`)**:
   - Key `0` is reserved; use positive integer CBOR keys (`cbor2::Cbor`) matching between domain structs and `*Repr`.
   - With `cbor2::Cbor` on enums (`SystemPrimitivePayload`), reusing an integer key across two variants requires the **exact same Rust field name** in both variants (e.g., `shortlived` uses key `35` in both `RegisterMtcCert` and `RequestThresholdX509Cert`).
   - Encode binary fields strictly with `serde_bytes::ByteBuf` / `serde_bytes::ByteArray<N>` (never raw `Vec<u8>` or `[u8; N]`).
   - Bump `STORAGE_SCHEMA_VERSION` in `crates/rta-core/src/storage.rs` whenever making an incompatible change to persisted CBOR schemas.
   - When adding many fields to `serde_json::json!({ ... })` in `acme_server.rs`, split nested objects into local `let *_json = json!({ ... });` bindings instead of raising `#![recursion_limit]`.
5. **Security & zero-dependency discipline**:
   - Zeroize secret keys, nonces, rejected signing slots, and loaded genesis seeds on drop (`zeroize`).
   - Preserve per-replica `fsync`ed WAL tombstones (`fixed::Journal<E, ConsumedNonceFrame>` in `rta-signer`, `wal/replica-*.wal` in single-host `rta-core`), private-IP SSRF blocking for public HTTP-01 (the default; loopback only with `--loopback-http01` / `--dev`), minimal-DER CSR validation, and pure `serverAuth` EKU isolation on Track A profiles.
   - Threshold signing: every threshold `ML-DSA` (`ML-DSA-65`) signature passes the release gate (independent `fips204` verification under the committee key) inside `aggregate_bundle_and_finalize` before it is returned. Pre-signature bundles and TKD session ids are single-use: after a failed round, retry with a fresh bundle or session (`TKD_RETRY_SHIFT`, base IDs strictly `< TKD_BASE_SESSION_LIMIT = 2^56`) and other replicas, never re-send one to a different signer set. Signer selection (`choose_live_signers`, per-call exclusion, suspected replicas) only affects liveness; replay checks the recorded receipts, not who signed.
   - Secure defaults: the faucet, ACME welcome grant, loopback HTTP-01 and the well-known devnet EAB key stay **off** unless `--dev` (or the individual flag) is passed.
   - WebPKI rules: RFC 8659 CAA is checked before the challenge and must be at most `CAA_MAX_AGE_SECS` (8 h) old at finalize; validity periods are inclusive (`notAfter = notBefore + days * 86_400 - 1`); serials derive from `block_entropy` (`fast_beacon`, binding `latest_strong_beacon` + `RANDAO` reveal, never from predictable public data alone); subscriber revocation reasons are limited to `0, 1, 3, 4, 5, 9` (`validate_subscriber_revocation_reason`) and revocation is never blocked by billing or the block rate; the ICA CRL is signed by the ICA and the ICA's own revocation status by the root (`/pki/root-crl.pem`); CRLs are re-signed on every revocation and, when served, once older than half of their 7-day validity, with strictly increasing `cRLNumber`s.
   - dACME attestors only corroborate domain control: every DNS name needs its own quorum of distinct attestors from `dacme_attestor_pks` (`dacme_quorum()` = `bft_quorum(dacme_attestor_pks.len())`, `9` of `13` on the devnet; empty set fails closed on both on-chain and HTTP ACME paths). Never derive that quorum from a signing threshold, and never draw a signing quorum from the attestors.
   - Avoid adding new external dependencies unless strictly justified.
   - Keep `stack` usage small in lattice code (heap-allocate large NTT matrices so unit tests pass under the default 2 MiB Rust thread stack).

---

## 4. Documentation

- **Public Brand & Decentralized Blockchain Threshold Narrative Policy**: Canonical brand is **Rootance** (`rootance.org`, `github.com/Rootance/rootance`, subject DN `O=Rootance Authority`, crates `rta-*`, native token `RTA` / `uRTA`, single-hop service fuel `Gas`). Public website (`apps/web/`), `README.md` / `README.zh-CN.md`, and technical/overview documentation present Rootance directly as a **decentralized post-quantum threshold root-of-trust PoS-BFT blockchain** — keeping consensus authorization, dealerless lattice threshold committees, per-source `RTA` staking/slashing, cap-at-mint 5-pool Proof-of-Service economics, and pure-BME single-hop `Gas` (`0-Gas` prepaid priority revocation) fully transparent and strictly aligned with `crates/rta-core`. Frame `Rootance Authority` as a zero-on-chain-privilege legal compliance interface entity delegated for Phase 3 Track A public browser root-program audits (never as a central operator or prerequisite for Track B sovereign operation). Never use `金库` for key vaults in Simplified Chinese (`单点密钥库` / `密钥库`). Omit hardcoded version numbers (`v0.5.0`, `STORAGE_SCHEMA_VERSION = ...`) from public docs.
- **Keep bilingual docs synchronized** whenever modifying tokenomics, CLI subcommands, HTTP routes, CBOR keys, `SystemOp` variants or domain-separation tags:
  - `README.md` & `README.zh-CN.md` (overview, quickstart, docs table)
  - `docs/whitepaper.md` & `docs/whitepaper.zh-CN.md`
  - `docs/master-key-custody-explained.md` & `docs/master-key-custody-explained.zh-CN.md` (plain-language dealerless threshold custody & staking accountability guide)
  - `docs/merkle-tree-blocks.md` & `docs/merkle-tree-blocks.zh-CN.md` (general-reader L1 Merkle Tree Block `MTB` guide)
  - `docs/threshold-mldsa65.md` & `docs/threshold-mldsa65.zh-CN.md` (general-reader threshold `ML-DSA` guide)
  - `docs/pq-tkd.md` & `docs/pq-tkd.zh-CN.md` (general-reader `PQ-TKD` guide)
  - `docs/merkle-tree-certificates.md` & `docs/merkle-tree-certificates.zh-CN.md` (general-reader IETF PLANTS `MTC` guide)
  - `docs/trusted-time-and-randomness-beacon.md` & `docs/trusted-time-and-randomness-beacon.zh-CN.md` (general-reader BFT trusted time, `FastBeacon` / `StrongBeacon`, UTC `tlock` & PQ TSA guide)
  - `docs/verifiable-records.md` & `docs/verifiable-records.zh-CN.md` (developer guide for Verifiable Records & `rta-records`)
  - `docs/verifiable-records-reference.md` & `docs/verifiable-records-reference.zh-CN.md` (Verifiable Records, `PQ-Auth`, OV/EV & governance protocol reference)
  - `docs/blueprint.md` & `docs/blueprint.zh-CN.md`
  - `docs/threshold-protocol-21.md` & `docs/threshold-protocol-21.zh-CN.md`
  - `docs/multi-node-architecture-rfc.md` & `docs/multi-node-architecture-rfc.zh-CN.md` (multi-host BFT, ZK-VSR resharing & Profile P2 MPC roadmap)
  - `docs/storage-architecture-rfc.md` & `docs/storage-architecture-rfc.zh-CN.md` (RFC-002 four-pillar QMDB Current / MMB / Archive storage engine & fixed-frame WAL)
  - `docs/governance-and-roles.md` & `docs/governance-and-roles.zh-CN.md`
  - `docs/user-guide.md` & `docs/user-guide.zh-CN.md`
  - `docs/api-reference.md` (endpoint table, payload examples, RFC 8610 CDDL, error codes)
  - `docs/account-id-design.md` & `docs/account-id-design.zh-CN.md` (if `AccountId` / `AccountState` changes)
- **Multi-language expansion**: Place new client libraries under `sdks/<lang>/` and end-user/operator applications under `apps/<app>/` with their own language-native manifests and READMEs, referencing `docs/api-reference.md` as the wire contract.
