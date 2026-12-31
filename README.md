<picture>
  <source media="(prefers-color-scheme: dark)" srcset="brand/logo-mark.svg">
  <img align="right" src="brand/logo-mark-light.svg" alt="" width="72">
</picture>

# Rootance

[简体中文](README.zh-CN.md) · [Website](https://rootance.org) · [Quickstart](#quickstart) · [Whitepaper](docs/whitepaper.md) · [User guide](docs/user-guide.md) · [API reference](docs/api-reference.md)

**Rootance** is an open-source, verifiable, decentralized root-of-trust blockchain (sovereign PoS-BFT chain) written in Rust — *building a decentralized root of trust for the digital world.* It anchors a post-quantum threshold CA (`ML-DSA`), Merkle Tree Certificates (`MTC`), threshold key derivation (`PQ-TKD`), and trusted time in deterministic blockchain consensus: independent staked operators hold lattice key shares under attributable STARK slashing; pure-BME single-hop `Gas` (`100%` permanent `RTA` burn, `0-Gas` prepaid priority revocation) funds five Proof-of-Service reward pools; and clients verify authorizations, certificates, and receipts offline against sub-kilobyte cryptographic proofs.

For example, a deployment tool can encrypt a bootstrap secret for a domain before the server comes online. Once the operator proves control of that domain, a threshold committee delivers encrypted key shares. The recipient recovers the key locally and decrypts offline.

> [!WARNING]
> Rootance is in active development ahead of public testnet. Do not use it for production TLS or sensitive data. Independent cryptographic audits, certified HSM custody, and public browser trust are still pending.

## What you can do

| Task | How it works |
| --- | --- |
| [Automate certificate issuance](docs/user-guide.md#4-acme-v2-certificate-automation) | Request X.509 and MTC certificates over ACME v2. Track A is restricted to TLS servers. Track B supports mutual TLS and agent identities. Revocation is prepaid at issuance (`0 Gas`) and uses a dedicated priority path exempt from rate limits. |
| [Verify a Merkle Tree Certificate (MTC)](docs/merkle-tree-certificates.md) | Check an inclusion proof against a cosigned checkpoint or a previously trusted landmark. Export the evidence for sub-kilobyte offline verification. |
| [Encrypt for an identity](docs/pq-tkd.md) | Use the master public key to encrypt offline (`0 Gas`). `PQ-TKD` controls who can extract a reusable decryption key for an on-chain account or verified identity. |
| [Can a node operator steal the master key?](docs/master-key-custody-explained.md) | Plain-language guide to dealerless threshold custody, 4-layer signer vaults, 28-day staked STARK slashing accountability, proactive resharing, and honest security boundaries. |
| [PQ-TKD research](docs/research/pq-tkd/README.md) · [Chinese paper](docs/research/pq-tkd/paper.zh-CN.md) | Reproduce honest-decryption vectors, cross-epoch delivery, dedicated Beacon settlement, and the measured costs of offline IBE, WAL recovery, and slot expiry. |
| [Use consensus time and randomness](docs/trusted-time-and-randomness-beacon.md) | Timestamp a file digest, schedule public decryption at a UTC time, or verify a post-quantum randomness beacon. |
| [Verify blockchain state](docs/merkle-tree-blocks.md) | A light client checks accounts, stake, and records against a finalized block. L1 Merkle Tree Blocks (MTB) verify historical headers in `< 1 KB` with zero signatures against a cached landmark. |

## Quickstart

**Timestamp this README, then verify the timestamp offline.** You need stable Rust, Cargo, and `curl` on macOS or Linux. Open two terminals in the repository root.

**1. Start the simulator in terminal 1.** This builds only the simulator and CLI. The simulator derives its keys from a single local seed and keeps state in memory. Use `--dev` only on loopback.

```bash
export CARGO_BUILD_JOBS=2 RAYON_NUM_THREADS=2
cargo build --locked --profile ci -p rta-core -p rta-cli --bins
./target/ci/rta-core --serve --dev-single-host-direct-sign --dev --bind 127.0.0.1:18880
```

**2. Wait for `Listen URL`, then switch to terminal 2.** Save the local consensus key digest before requesting the timestamp. The CLI registers a local test account and anchors the SHA3-256 digest in a finalized block. The file stays on your machine.

```bash
demo=$(mktemp -d)
curl -fsS http://127.0.0.1:18880/chain/status -o "$demo/devnet.json"
./target/ci/rta-cli keygen --alg mldsa65 --out "$demo/key.json"
./target/ci/rta-cli beacon tsa --key "$demo/key.json" --file README.md > "$demo/token.json"
```

**3. Stop the node with Ctrl+C in terminal 1.** Back in terminal 2, verify the saved token against the file and the consensus key digest.

```bash
./target/ci/rta-cli verify timestamp-token --file README.md \
  --token "$demo/token.json" --trusted-pk "$demo/devnet.json"
```

Look for `"status": "VALID"` and `"consensusKeyPinned": true`. The field `anchoredTimestampUnixMs` gives the time of the block that first recorded the digest. Try changing `--file` to `Cargo.toml` to see the verifier reject a different file.

This demo trusts the simulator you started. For a remote network, obtain the consensus key or validator roster independently. The [light client guide](docs/user-guide.md#54-light-client-account-proofs) explains how to pin it.

## How the multi-host blockchain works

1. **L1 PoS validators authorize an order.** A gateway forwards a signed request (metered by single-hop `Gas` minted from permanently burned `RTA`, or provisioned via standard EAB; emergency revocations cost `0 Gas`). In the reference configuration, 43 of 64 staked validators must agree to finalize a block under Simplex consensus.
2. **Staked L2 threshold committees sign or derive.** Each holder independently verifies the finalized on-chain authorization and reconstructs the TBS payload locally (no blind signing). The root CA requires 11 of 16 holders; the issuing CA and key-derivation committees each require 9 of 13, backed by 28-day exit cooldowns and attributable STARK slashing. [Threshold signing](docs/threshold-mldsa65.md) produces a standard FIPS 204 `ML-DSA` signature (instantiated with `ML-DSA-65`). The [implementation study](docs/research/threshold-mldsa65/README.md) covers costs and protocol assumptions.
3. **Proof-of-Service settlement and offline client verification.** Finalized blocks record receipts and settle cap-at-mint rewards across validators, threshold signers, and transparency archive mirrors. Clients verify receipts and `< 1 KB` proofs offline against a pinned network key or landmark, checking fresh revocation status for certificates.

For deployment, start with the [multi-node architecture](docs/multi-node-architecture-rfc.md) and [signer setup](docs/threshold-protocol-21.md#issuer-driver). Use fresh storage for incompatible development builds. Keep each signer vault paired with its own journal. Each committee must pass a self-test and have the result finalized on-chain before serving requests. Full cross-host acceptance is still pending.

The ephemeral beacon driver uses joint custody. Dealing requires local pipes to the whole roster and every member's signed acceptance and masked check. A quorum then signs the manifest and reveals each round. Master handover requires both committees and a public test for each key. MP12 key generation and replenishment verify masked opening proofs offline. Read the [offline MPC collusion and share verification limits](docs/pq-tkd.md) before deployment.

## Repository guide

| Crate | Responsibility | Further reading |
| --- | --- | --- |
| [`rta-core`](crates/rta-core/README.md) | PoS-BFT state machine, `RTA` / single-hop `Gas` economics, PKI services, and local simulator | [Protocol, crypto & economics blueprint](docs/blueprint.md) · [Governance & stake accountability](docs/governance-and-roles.md) · [Team voting](docs/verifiable-records-reference.md#transparent-team-governance) · [Protocol governance](docs/verifiable-records-reference.md#protocol-governance) · [Sealed voting](docs/verifiable-records-reference.md#sealed-voting) |
| [`rta-records`](sdks/rust/README.md) | Publish and verify application records | [Build an application on Rootance](docs/verifiable-records.md) · [Runnable example](sdks/rust/examples/release_digest.rs) · [Protocol reference](docs/verifiable-records-reference.md) |
| [`rta-cli`](crates/rta-cli/README.md) | Keys, requests, and offline proof verification | [Account IDs](docs/account-id-design.md) · [CLI commands](docs/user-guide.md#6-rta-cli--passkey-account-reference) |
| [`rta-node`](crates/rta-node/README.md) | `rta-validator`, `rta-signer`, and `rta-gateway` | [Storage and recovery](docs/storage-architecture-rfc.md) |
| [`rta-mpc`](crates/rta-mpc/README.md) | Distributed key generation, signing, and resharing | [Threshold protocol](docs/threshold-protocol-21.md) |
| [`rta-zk`](crates/rta-zk/README.md) | STARK proofs for disputes, resharing, and finality | [Proof design](docs/multi-node-architecture-rfc.md#23-unified-plonky3-subsystem-cratesrta-zk) |

For a local check, run the commands below one at a time. The [lightweight acceptance suite](docs/threshold-protocol-21.md#lightweight-acceptance) needs Python 3 and covers signing, recovery, and key derivation. Reserve full cluster tests for dedicated hosts.

```bash
CARGO_BUILD_JOBS=2 RAYON_NUM_THREADS=2 cargo check --workspace --all-targets
python3 -B scripts/accept_threshold_light.py
```

[Apache-2.0 license](LICENSE) · [Website source](apps/web/README.md) · [Brand assets](brand/README.md)
