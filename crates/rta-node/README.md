# `rta-node`

Multi-host BFT consensus, post-quantum hybrid P2P networking, four-pillar Commonware `QMDB Current` / `MMB` / `Archive` storage (`RFC-002`), process-isolated daemon binaries (`rta-validator`, `rta-signer`, `rta-gateway`), `CH_MPC_OFFLINE` Profile P2 runtime, and deterministic `64 L1 + 13 L2` + `storage::faulty` torn-write Byzantine chaos simulator for **Rootance** (`github.com/Rootance/rootance`).

Built on [Commonware](https://commonware.xyz) (`2026.12.0`, `simplex` BFT, `authenticated::lookup` P2P, `qmdb::current`, `mmb::full`, `archive::prunable` / `immutable`, `journal::contiguous::fixed`, `metadata`), `rta-core`, `rta-zk`, and `rta-mpc`.

> **Platform & Mainnet Notice**: `rta-node` targets Unix hosts (**Linux** and **macOS**) because `commonware-runtime` uses Unix positioned I/O (`FileExt` / `preadv2` / `io_uring`). **Do not deploy active pre-testnet baseline on mainnet or to hold real funds before external audits**—independent third-party cryptographic audits, multi-ASN domain validation, and certified FIPS 140-3 Level 3 HSM / CCADB compliance remain explicit mainnet gates ([RFC-001](../../docs/multi-node-architecture-rfc.md), [RFC-002](../../docs/storage-architecture-rfc.md)).

## Upgrading validators

`rta-validator` authenticates P2P links with the clockless 3-message ISO/IEC 9798-3 PQ-hybrid handshake (`clockless_pq_iso_upgrader`: `X25519 + FIPS 203 ML-KEM-768 + FIPS 204 ML-DSA-65` + CUPS v1 `ChaCha20-Poly1305`), eliminating wall-clock NTP skew disconnects. Validators running an earlier `SAKE` handshake cannot connect to upgraded peers.

A network cannot be upgraded in place. Votes are now signed under `RTA-SIMPLEX-V2|`, so certificates in an earlier data directory or vote journal no longer verify, and peers would block a validator that sent them. Stop all validators, [sign a new genesis](../../docs/threshold-protocol-21.md#distributed-ceremonies-and-holder-processes) and start each one with an empty data directory. Upgraded binaries refuse an earlier genesis or data directory.

Builds that already kept a `vote-keystore` stored the validator's private seed in it. Delete such directories, including backups.

## Isolated Binaries (Strict Privilege Separation)

| Binary | Role & Key Custody Boundary |
| :--- | :--- |
| **`rta-validator`** | L1 Commonware `simplex` BFT validator (`commonware_parallel::Rayon` multicore execution). Holds **only** its own FIPS 204 `ML-DSA-65` consensus key (zero L2 CA signing shares, zero nonce pools, zero `devnet_keys.cbor`). Persists canonical ledger state (`StateDb` `p64k` + `EightCap`), split `ColdCanonicalArchive` + 24h `PrunableAuthArchive` + permanent `LandmarkAnchorStore` (`zstd` compressed), height-8 RFC 9162 `L1HeaderTiledLog`, and height-8 (`8,192 B` immutable tile) `C2SP mtc-tlog` dual-track [`MtcTiledLogStore`] via [`StorageEngine`], serving self-verifying `KeyValueProof` / `ExclusionProof` / `L1HeaderTiledLog` / `AnchoredMtcInclusionProof`, 3-tier binary CBOR (`simplex-landmark` 0-sig `< 1 KB`, `simplex-stark`, `simplex-mldsa65`) Beacon/TSA/Tx proofs, `/rpc/tlog/*`, `/rpc/mtc/{track}/{log_no}/*`, and `POST /rpc/tx` & `POST /rpc/tx/batch`. |
| **`rta-signer`** | Isolated L2 threshold CA & `PQ-TKD` signer. Holds **only** its encrypted Commonware ping-pong [`Metadata`] vault (`ChaCha20-Poly1305` + memory-hard RFC 9106 `Argon2id` `64 MiB` KDF + `CRC32`, unlocked via `0600` `--passphrase-file` or `--passphrase-stdin`) and 128-byte fixed-frame `CRC32`-verified append-only Nonce WAL (`journal::contiguous::fixed::Journal<E, ConsumedNonceFrame>`). Refuses `devnet_keys.cbor`, never blind-signs gateway TBS bytes, and supports `--mpc-self-test` with `--features simulation`. |
| **`rta-gateway`** | Stateless untrusted HTTP / ACME / Chain-RPC edge proxy with persistent `UpstreamKeepAlivePool` and sender-hashed `(primary, backup)` dual-delivery (`POST /chain/tx`, `POST /chain/tx/batch`). Holds **zero** private keys, **zero** signing shares, **zero** nonces, and **zero** mutable ledger state; horizontally scalable with automatic failover across `--validators`. |

## Modules

- **`mldsa_scheme`**: Attributable deterministic FIPS 204 `ML-DSA-65` implementation of Commonware's `simplex::Scheme` (parallelized across `Strategy`) with `(chain_id, validator_set_digest, turn_digest)` + `signer_index` domain binding (`RTA-SIMPLEX-V2|`), pre-expanded FIPS 204 keys, 16-entry signed/verified caches, Groot Bruinderink–Pessl dual-computation + self-verification fault kill-switch, 256-byte `SampleInBall` XOF enforcement, and `activity_to_l1_equivocation` bridge feeding equivocation evidence directly into `Chain` slashing.
- **`term_keys`**: Dual-slot ping-pong [`TermVoteKeyStore`] (`0600`, `ChaCha20-Poly1305` AEAD encryption at rest for rotated/pending term seeds, coupled vote-keystore vs. chain-directory snapshot-rollback guard enforced by `rta-validator` at startup and on every committed L1 landmark boundary; point `RTA_VOTE_KEYSTORE_DIR` at another volume, because the default `<data-dir>/vote-keystore` is restored or wiped together with the data directory, which the guard then cannot notice), plus verified library primitives for term-scoped L1 consensus vote-key rotation (`VoteKeyPost` signed by the active term vote key + `PoP` under the new vote key, `<= f` carried-key cap, and post-finality `T = N - f` [`TurnHandoverCertificate`] via [`LocalFinalityLedger`], ready for future on-chain epoch handover and light-client `turn_digest` wire integration).
- **`pq_transport`**: `clockless_pq_iso_upgrader` (active in `rta-validator`: clockless 3-message ISO challenge-response + CUPS v1, `48 B` `SHAKE256` [`PeerIdentityDigest`], self-dial rejection, static-signature [`IdentityEphemeralHedge`] ephemeral KEM RNG, and pre-crypto [`HandshakeRateLimiter`]) alongside `pq_hybrid_upgrader` (SAKE v1 + CUPS v1 library upgrader), implementing `X25519 + FIPS 203 ML-KEM-768 + FIPS 204 ML-DSA-65` mutual authentication and `ChaCha20-Poly1305` transport across 11 reserved channel IDs (`CH_CONSENSUS_VOTES = 0` .. `CH_TKD = 8`, `CH_MEMPOOL_BATCH = 9`, `CH_LANDMARK_WOTS = 10`).
- **`mtc_tiled_store`**: Height-8 (`8,192 B` immutable tile) `C2SP mtc-tlog@v0.2.0` + `tlog-tiles@v1.0.0` dual-track MTC issuance log engine (`Track A <PEN>.1` `log_number 1..=32768`, `Track B <PEN>.2` `log_number 32769..=65535`), `O(1)` retired-generation whole-directory pruning (`< 1 ms` per 1,000-entry batch append), and independent [`MtcMirrorCosignerNode`] consistency/policy auditor.
- **`storage_engine`**: Four-pillar `StorageEngine<E, S>` (`RFC-002` + `RFC-004` L1 MTB): `StateDb` (`qmdb::current::ordered::variable::partitioned::p64k::Db` over `mmb::Family`, `GRAFT_CHUNK_BYTES = 32`, `KeyValueProof` & `ExclusionProof`), split `ColdCanonicalArchive` (`StoredCanonicalBlock`, surgical PQ SegWit) + 24h `PrunableAuthArchive` (`AUTH_HOT_RETENTION_BLOCKS = 43,200`) + permanent `LandmarkAnchorStore`, height-8 RFC 9162 `L1HeaderTiledLog` + `fixed::Journal<E, FixedBytes<32>>` (retiring `BlockMmb`), dual-track `MtcTiledLogStore` + `journal::contiguous::variable::Journal`, and `HeadMeta` (`Metadata` dual-blob ping-pong) with Window A/B/C crash alignment. Blocks above the committed height are kept in the `pending-blocks` journal, synced before each vote, so consensus resumes even if all validators stopped at once.
- **`consensus_node`**: `SimplexAutomaton`, `Relay`, `Reporter`, pull-based `AnnouncedCertificateRelay` (~100 B `Announce` with `Strategy`-parallelized verification, 0-pull local vote reconstruction, 16 B secret-salted 8 B signature fingerprints, 100 ms responder hold + `(a - f)` credit pricing, and `SkipPolicy::Enabled` liveness attribution), `BeaconShuffledElector` (per-`N`-view window Fisher-Yates leader schedule seeded from `(chain_id, validator_set_digest, turn_digest)` and the signed `EpochStart` boundary anchor on later epochs), `spawn_backfill_actor`, `spawn_micro_batch_actor` (`CH_MEMPOOL_BATCH = 9` primary 50 ms / backup 250 ms silent dedup), and `spawn_landmark_wots_actor` (`CH_LANDMARK_WOTS = 10` piggybacked 58-query STARK aggregation), wired to `Chain`'s single-pass `1,024`-tx 3-state `MapSavepoint` filter, `CompactProposal` + non-blocking `PendingBatchAssembly`, vote-window `PrebuiltNextProposal`, and `LandmarkAnchored` cold catch-up.
- **`signer_vault`**: Commonware `Metadata` dual-blob encrypted L2 vault + 128-byte `fixed::Journal<E, ConsumedNonceFrame>` Nonce/TKD tombstone WAL + cryptographic `Zeroize` erasure of retired epoch shares.
- **`local_tbs`**: Zero-blind-signing local X.509 & CRL TBS reconstruction verifying finalized L1 Simplex `ML-DSA-65` certificates, per-SAN `dACME` quorums, and fresh RFC 8659 CAA timestamps (`<= 8h`).
- **`mpc_offline`**: Signed `SignedMpcOfflineEnvelope` transport on `CH_MPC_OFFLINE`, `ProfileP2CommitteeRuntime` (`rta-mpc` integration), and `LightClientFinalityCheckpoint` (`FinalityAggregateAir` compressed checkpoints).
- **`validator_rpc` & `gateway_edge`**: HTTP RPC server for validators (including `/rpc/account/{id}/proof`, `/rpc/cert/{smt_key_hex}/proof`, `/rpc/state/proof/{state_key_hex}`, `/rpc/mmb/block/{leaf_idx}/proof`, `/rpc/mmb/ct/{leaf_idx}/proof`, and `/rpc/mtc/{track}/{log_no}/{checkpoint,landmarks,tile/*}`) and stateless failover reverse proxy (`/mtc/*`, `/chain/*`) for edge gateways.
- **`chaos_sim`**: Deterministic Byzantine chaos simulators covering `f` silent L2 signer 1-retry exclusion (`0` false slashing), active MPC equivocation / share poisoning & poisoned `PQ-TKD` share on-chain slashing (`0` secret leakage), missing Mirror Cosigner rejection, and `commonware_runtime::storage::faulty` partial-page torn-write crash recovery across all 4 storage pillars and L2 Nonce/TKD WAL.

### Landmark aggregation

For optional WOTS aggregation, each validator uses a separate 32-byte seed in `RTA_LANDMARK_WOTS_SEED` (hex). Before signing genesis, run `rta-validator --print-pubkey --peers <full-roster> --epoch <epoch>` on each validator. Put the public `wots_epoch_root_hex` values in `validator_index` order in optional `PublicGenesis` CBOR key 10 as `[epoch, [root, ...]]`, with each root encoded as 32 bytes. All validator and committee votes cover this field. The node checks its own root at startup. Keep each seed private and unique to the network and epoch. With no roster, a different epoch or exhausted slots, the validator retains the ML-DSA quorum certificate. The backup prover can take over after five seconds.

### Starting a later Simplex epoch

The CLI, validators and signers use the same `rta_core::genesis::PublicGenesis` wire type. Import `rta_node::genesis::LoadPublicGenesis` to call `PublicGenesis::load` or `load_local_testnet` in node integrations. Before endorsing, [check the embedded snapshot and digest](../../docs/threshold-protocol-21.md#distributed-ceremonies-and-holder-processes).

Epoch 0 starts at genesis. For `--epoch N` with `N > 0`, `PublicGenesis` must carry CBOR key 11, `{1: epoch, 2: height, 3: digest}`, naming the finalized block that the epoch continues from. Stop all validators, then run each one alone in the old epoch, where it cannot finalize new blocks, and compare the committed heights. Take the highest block and its `digest` from `/rpc/block/{height}`. A BFT quorum of validators signs `PublicGenesis::validator_vote_digest()`, which covers the genesis digest and key 11. The genesis digest itself does not change, so committee votes and validator directories stay valid. A validator refuses to start if `--epoch` differs from the signed epoch, if its own block at that height is a different one, or if it committed later blocks in another epoch. A validator that has not reached the height yet starts and fetches the missing blocks from its peers.

## Build, Test & Quick Start

For [lightweight protocol 21 acceptance](../../docs/threshold-protocol-21.md#lightweight-acceptance) from the workspace root, run `python3 -B scripts/accept_threshold_light.py` alone on Linux or macOS. The launcher builds only the [disposable example](examples/threshold_light.rs) and its dependencies. Use a dedicated machine for the release suite below.

```bash
# Run targeted lightweight multi-host consensus, storage & chaos check (< 500 MB RAM)
CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 CARGO_BUILD_JOBS=1 \
  cargo test --release -p rta-node --lib v3_lightweight_byzantine_chaos -- --test-threads=1

# Build all 3 isolated binaries into ./target/release/
CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 CARGO_BUILD_JOBS=1 \
  cargo build --release -p rta-node --bins

# 1. Run the standalone 3-of-5 Profile P2 MPC self-test
CARGO_BUILD_JOBS=2 RAYON_NUM_THREADS=2 cargo run --profile ci -p rta-node --features simulation --bin rta-signer -- --mpc-self-test

# 2. Print a validator's ML-DSA-65 public key & AccountId
./target/release/rta-validator --dev --key-seed 0101010101010101010101010101010101010101010101010101010101010101 --print-pubkey

# 3. Initialize and inspect an isolated Argon2id-encrypted Commonware L2 signer vault
(umask 077 && printf '%s\n' "replace-with-strong-passphrase" > ./signer-1.pass)
./target/release/rta-signer --init-vault --vault-dir ./signer-1 --passphrase-file ./signer-1.pass --node-id 1 --slot ica --epoch 1
./target/release/rta-signer --inspect-vault --vault-dir ./signer-1 --passphrase-file ./signer-1.pass

# 4. Run a stateless edge gateway proxying one or more validators
./target/release/rta-gateway --validators 127.0.0.1:26657 --bind 127.0.0.1:8443
```

Inspect full CLI options (`--page-cache-mb`, `--archive-mode`, `--threads`, etc.) with `--help` on each binary.

## Related Crates & Documentation

- Sibling crates: [`rta-zk`](../rta-zk/README.md) · [`rta-core`](../rta-core/README.md) · [`rta-mpc`](../rta-mpc/README.md) · [`rta-cli`](../rta-cli/README.md)
- [RFC-002: Clean-Slate Four-Pillar Storage Architecture](../../docs/storage-architecture-rfc.md) ([中文](../../docs/storage-architecture-rfc.zh-CN.md))
- [RFC-001: Multi-Node Architecture, ZK-VSR Resharing & Profile P2 MPC](../../docs/multi-node-architecture-rfc.md) ([中文](../../docs/multi-node-architecture-rfc.zh-CN.md))
- [User & Developer Guide](../../docs/user-guide.md) ([中文](../../docs/user-guide.zh-CN.md))
- License: [Apache-2.0](../../LICENSE)

## [Threshold protocol 21](../../docs/threshold-protocol-21.md)

Provide signed `--genesis` for the public 64-validator configuration. Loopback `--dev` selects deterministic genesis or, with `--genesis`, a signed 4–63 validator test network. The HTTP daemon serves health and vault status. Use `--ceremony` for a pinned one-shot mesh, `--endorse-genesis` to approve a checked genesis digest and `--worker` for private supervised jobs. The worker independently fetches validator reports and Current proofs. Production signing remains disabled.
