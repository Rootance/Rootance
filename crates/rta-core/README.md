# `rta-core`

Core protocol library and unified single-host Devnet node binary for **Rootance** (`github.com/Rootance/rootance`).

> **Testnet Candidate Notice**: `rta-core` provides the canonical ledger state machine (zero-clone 3-state `MapSavepoint` `OverlayMap` / `CertRegistryOverlay`, lock-free `ChainAuthSnapshot`, surgical PQ SegWit + RFC 9162 `L1HeaderTiledLog` & `V8` state commitments) and unified single-host Devnet simulator (`--dev-single-host-direct-sign --dev`). For multi-host Commonware BFT consensus, PQ-hybrid P2P, four-pillar `StorageEngine` (`QMDB Current` + height-8 RFC 9162 `L1HeaderTiledLog` + `MtcTiledLogStore` + `ColdCanonicalArchive` / `PrunableAuthArchive` / `LandmarkAnchorStore`), process-isolated daemons, and hardware-accelerated accountable MPC, see [`rta-node`](../rta-node/README.md) and [`rta-mpc`](../rta-mpc/README.md). **Do NOT use in production or custody sensitive data before external audits**—independent third-party cryptographic audits, multi-ASN domain validation, and certified FIPS 140-3 Level 3 HSM / CCADB compliance remain mainnet prerequisites ([RFC-001](../../docs/multi-node-architecture-rfc.md), [RFC-002](../../docs/storage-architecture-rfc.md), [Blueprint §5](../../docs/blueprint.md)).

The default `standalone-gateway` feature builds the HTTP simulator and its snapshot codecs. The CLI enables it for the ACME wire types. A standalone build of `rta-node` or `rta-mpc` uses the protocol library without this feature.

## What's Included

- **Post-Quantum Threshold CA (`ring`, `shamir`, `dkg`, `stash`, `signer`, `bitsliced_mpc`, `pki_chain`)**: Dynamic `t-of-n` (`9-of-13` / `11-of-16`, `NodeId > 20`) threshold `ML-DSA` (FIPS 204 / RFC 9881, instantiated with `ML-DSA-65`) with unified active-secure `GF(2^4) \subset GF(2^128)` bit-sliced MPC, `w_1`-only 16-slot `PreSigBundleManifestV3` pre-signatures, zeroized unopened rejected slots, `Poseidon2KoalaBear` share/nonce commitments, and zero-`z`-leakage `ZkSignDisputeProofV4` dispute hooks implemented with [`rta-mpc`](../rta-mpc/README.md).
- **Committee Lifecycle, ZK-VSR Resharing & Slashing (`committee`, `threshold`, `threshold_history`)**: L2 signer registry, dynamic post-genesis DKG registration, `CommitteeEpochState`, Plonky3 `KoalaBear` `Plonky3ReshareProofVerifier` (47-query Proven Johnson-Bound `ZkSignDisputeProofV4` / `SignDisputeAir`, `ReshareDealAir`, `ReshareAccAir`, and 58-query dispute-only `TkdExtractShareAir`), FIPS 203 `ML-KEM` (`ML-KEM-768`) dispute replay, and attributable slashing.
- **Fast Lattice BFT & `PQ-ICCSA` (`fast_plane`)**: `43-of-64` two-round flooding finality over `Q_C = 2^52 - 4095` (`N = 2,560`, `≥128-bit` PQ MLWE/MSIS).
- **Module-MP12 True Offline `PQ-TKD` & Zero-Bias PQ Randomness Beacon (`pq_tkd`, `tkd_protocol`)**: `k = 6, m_0 = 12, b = 64, ell = 5, m_1 = 30, sk = 42` over `Q = 2^30 - 2^18 + 1` (`134.4`-bit quantum / `148.0`-bit classical Core-SVP) with `ValidatedMpk` `~30 µs` 0-STARK / 0-RPC offline FO-IBE encryption (`tkd_ibe_encrypt`), `~34 µs` reusable 0-RPC offline decryption (`tkd_ibe_decrypt`), private distributed `SampleG`, dense ternary `Z_Q[Y]/(Y^2048 + 1)` Ring-LWE transport blinding (plus `derive_public_transport_keypair` `tpk_pub` & `26,880 B` 20-bit `PackedTkdIdentityKeyV3`), optimistic 0-STARK algebraic extraction (dispute-only `112 × 4,096` `TkdExtractShareAir`), and hybrid symmetric ratcheting across `AccountPrivate`, `VerifiedDomain`, `TimeLock`, `TimeLockUnixSec` UTC public timelocks, and `BeaconRound` zero-bias `StrongBeacon`.
- **IETF PLANTS MTC (`mtc_plants`) & WebPKI (`x509`, `csr`, `time_util`)**: Full `draft-ietf-plants-merkle-tree-certs-09` implementation: `draft-ietf-tls-trust-anchor-ids-08` `TrustAnchorId`, RFC 9925 unsigned MTC CA certificates (`id-pe-mtcCertificationAuthority-SHA256 = 1.3.6.1.5.5.7.1.38`) physically isolating Track A (`<PEN>.1`, `log_number 1..=32768`) and Track B (`<PEN>.2`, `log_number 32769..=65535`), `id-alg-mtcProof = 1.3.6.1.5.5.7.6.67` Standalone (`ML-DSA-44` CA + external Mirror Cosigners) & 0-signature Landmark-Relative X.509 certificates, mandatory clock-anchored 12-step $O(\log R)$ verifier (`< 2 µs` Landmark path), height-8 (`8,192 B` immutable tile) `C2SP mtc-tlog` tiled log store, and zero-clone `OverlayMap` / `CertRegistryOverlay` + `3,104 B` `Copy` `MtcDualTrackFrontier`.
- **Sovereign E-RoT PoS-BFT Ledger (`account_id`, `chain_kernel`, `block`, `state_delta`, `system_ops`, `clock`, `rewards`, `stake`, `light_client`, `identity`, `stable_codec`, `storage`)**:
  - Unified 16-byte canonical Base64URL `AccountId` with tail-nonce derivation, parallel vanity mining, reserved pool IDs (`0..=u32::MAX`), and mandatory `COSE_Sign1` PoP.
  - Real `COSE -49` (`ML-DSA-65`, RFC 9964) and `COSE -7` (`ES256`, NIST P-256) Passkey authentication with irreversible `pq_lock` quantum ratchet and lockout guards.
  - Deterministic dual-bucket admission (`32,000` state Gas / `256` threshold orders per block), pure-BME symmetric single-hop `Gas` (`BurnRtaForGas` 100% permanent `RTA` burn, `minted_gas -> received_gas` 1-hop transfer, single-layer `>= 66.67%` active-L1-stake quorum `gas_price_urta` + isolated `1x..=4x` X.509 surge), cap-at-mint five-pool Proof-of-Service settlement (`35 / <=40 / <=15 / <=5 / <=5` across 2 active work pools + 3 watermark reserve pools), prepaid `0-Gas` priority revocation path, and tiered validator / L2 signer unbonding cooldowns (`14d` L1 / `28d` L2 signer).
  - [Verifiable Records](../../docs/verifiable-records.md) supports bounded policies, application state proofs, detachable signatures and refundable storage bonds on explicitly scheduled test chains. It is disabled by default.
  - Native genesis-first [per-source stake accounting & cliff/linear vesting](../../docs/verifiable-records-reference.md#stake-accounting): separates L1 validator/delegator and L2 signer principal, enforces active-committee `SIGNER_POOL` gating (`l2_reward_active`), auto-collapses zero-stake accounts back to `None`, enforces `VestingSchedule` floors on outbound debits, and credits two lazy `Q64.64` F1 reward indices (`Chain::staking_reward_balance`).
  - [Team governance](../../docs/verifiable-records-reference.md#transparent-team-governance) runs transparent votes on application records within the permissions granted by the owner. Fixed rosters and member tables work alongside native stake checkpoints. Proposal escrow and storage bonds reconcile separately.
  - Clean-Slate `V8` block commitments `(state_root, parent_header_log_root / block_mmb_root, ct_mmb_root)`, height-8 RFC 9162 `L1HeaderTiledLog` (`SimplexHeader`, `< 1.1 KB` `SimplexAncestryProof`, `L1LandmarkRecord`), surgical PQ SegWit (`CanonicalTxEntry` + `DetachedWitnessBundle` & witness-free `replay_canonical_block`), bounded monotonic BFT wall clock + stateless-seed `RANDAO` (`FastBeacon`) + zero-bias `StrongBeacon`, zero-clone 3-state `MapSavepoint` block execution (`OverlayMap` / `CertRegistryOverlay` + `MtcDualTrackFrontier`), incremental 21-namespace `StateDelta` write-through collector (`RTA-STATE-V8|<NS>|`), 3-tier binary CBOR light-client proofs (`SimplexBeaconProofCbor`, `SimplexTsaProofCbor`, `SimplexTxProofCbor`), compact integer-keyed canonical CBOR (`cbor2`) persistence (`state.cbor`, incremental `gateway.wal`, `0600` `devnet_keys.cbor`), and `prepare_simplex_block_filtered_with_randao` / `restore_from_state_entries` hooks for Commonware BFT (`RFC-002`, `RFC-004`).
- **Unified HTTP Gateway (`acme_server`)**: RFC 8555 ACME v2 (`ML-DSA-65` + `ES256`, `HTTP-01` + RFC 1035 `DNS-01` wildcards, `EAB`, `keyChange`, `profile: "mtc"` / `"mtc-track-b"` returning Standalone MTC + `Link: rel="acme-optional-alternate"` `202 -> 200` 0-signature Landmark-Relative `/acme/cert/{id}/landmark`), static `C2SP mtc-tlog` `/mtc/{track}/{log_no}/{checkpoint,landmarks,consistency,tile/*}` & `/pki/mtc/{track}/{ca.pem,cosigners.json,advance-landmark}`, Track B `mTLS` / `PQ-ICCSA` / offline `PQ-TKD`, Chain Ledger RPC, and Prometheus `/metrics`.

## Build, Test & Run (16 GB RAM Host Guardrail)

Run fast, 16 GB-safe targeted tests and `--profile ci` builds from the workspace root:

```bash
# Run targeted unit tests (< 500 MB RAM; [profile.test] runs at opt-level = 2)
CARGO_BUILD_JOBS=2 RAYON_NUM_THREADS=2 cargo nextest run -p rta-core mtc_plants

# Build the single-host devnet simulator binary (./target/ci/rta-core)
CARGO_BUILD_JOBS=2 cargo build --profile ci -p rta-core --bins

# Start a persistent single-host Devnet simulator (requires BOTH --dev-single-host-direct-sign
# and --dev; all single-host Root/ICA ML-DSA-65 & PQ-TKD keys derive from genesis_seed)
./target/ci/rta-core --serve --dev-single-host-direct-sign --dev \
  --bind 127.0.0.1:18880 \
  --http01-port 18881 \
  --data-dir ./my-rta-devnet \
  --dns-resolver 1.1.1.1:53

# Or run the local simulation and export certs_out/* artifacts
./target/ci/rta-core
```

See `./target/ci/rta-core --help` for all daemon flags (`--dev`, `--public-url`, `--sponsor-eab`).

## Related Crates, Documentation & License

- Sibling crates: [`rta-zk`](../rta-zk/README.md) · [`rta-mpc`](../rta-mpc/README.md) · [`rta-node`](../rta-node/README.md) · [`rta-cli`](../rta-cli/README.md)
- [Whitepaper](../../docs/whitepaper.md) ([中文](../../docs/whitepaper.zh-CN.md))
- [Protocol, Cryptography & Economics Blueprint](../../docs/blueprint.md) ([中文](../../docs/blueprint.zh-CN.md))
- [RFC-001: Multi-Node Architecture, ZK-VSR Resharing & Profile P2 MPC](../../docs/multi-node-architecture-rfc.md) ([中文](../../docs/multi-node-architecture-rfc.zh-CN.md))
- [RFC-002: Clean-Slate Four-Pillar Storage Architecture](../../docs/storage-architecture-rfc.md) ([中文](../../docs/storage-architecture-rfc.zh-CN.md))
- [Governance & Stakeholder Roles](../../docs/governance-and-roles.md) ([中文](../../docs/governance-and-roles.zh-CN.md))
- [Unified `AccountId` Specification](../../docs/account-id-design.md) ([中文](../../docs/account-id-design.zh-CN.md))
- [HTTP / CBOR / COSE API Reference (49 Routes)](../../docs/api-reference.md)
- [User & Developer Guide](../../docs/user-guide.md) ([中文](../../docs/user-guide.zh-CN.md))
- License: [Apache-2.0](../../LICENSE)

## [Threshold protocol 21](../../docs/threshold-protocol-21.md)

Simplex processes asynchronous orders and typed decisions. Use a new schema 16 data directory for the local simulator.
