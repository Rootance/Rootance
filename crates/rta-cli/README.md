# `rta-cli`

Standalone, zero-runtime-dependency user, developer, and validator operator CLI for **Rootance** (`github.com/Rootance/rootance`).

Built strictly on top of `rta-core`'s public Rust APIs with **zero `commonware-*` dependencies** and no external HTTP or OpenSSL runtime dependencies. Supports global `--format <json|cbor>` (`RTA_FORMAT` env var, `--json` / `--cbor` aliases; defaults to human-readable `json`, rejecting mixed `--format` vs `.json`/`.cbor` file extensions). Generated key and extracted identity secret files are saved atomically with Unix mode `0600` in isomorphic JSON or RFC 8949 CBOR.

## Capabilities

- **Keys & Vanity `AccountId` Mining**: `keygen` (`mldsa65` / `es256`, optional `--prefix` / `--suffix`), `vanity` (parallel zero-private-key miner, 1 `Keccak-f[1600]` per attempt).
- **Chain & Operator Inspection**: `status`, `reserve-votes`, `faucet` (devnet only: the node must run with `--enable-faucet` or `--dev`), `account` (incl. pending staking rewards), `blocks` (incl. system-op kinds), `audit-smt`.
- **Signed `COSE_Sign1` Transactions (`tx <subcmd> [--cbor]`)**:
  - Transfers & staking: `transfer`, `bond`, `unbond` (`14d` L1 / `28d` L2 signer cooldown), `claim` (unbonded stake), `claim-rewards` (validator / L2 signer staking rewards), `delegate`, `undelegate`.
  - After [stake accounting activation](../../docs/verifiable-records-reference.md#stake-accounting), `bond` and `unbond` select L1. Use `bond-l2` and `unbond-l2` for signer principal, or `redelegate --validator <from> --to-validator <to> --amount <QTN>` to move a delegation.
  - Passkey lifecycle & onboarding: `add-key` (with optional `--enable-pq-lock`), `revoke-key`, `set-guardian`, `register-account` (automatically attaches mandatory `COSE_Sign1` PoP).
- **IETF PLANTS MTC, PQ Randomness Beacon, PQ TSA & Offline Module-MP12 `PQ-TKD`**:
  - `mtc` (`tree-head`, `ca`, `cosigners`, `checkpoint`, `landmarks` across `--track track-a|track-b`).
  - `tkd` (`keygen-tpk`, pure offline `encrypt` with `--scope-account` / `--scope-domain` / `--scope-timelock` / `--scope-timelock-utc`, one-time `extract-key` (`--public-tpk`) / `recover-key`, infinite 0-RPC offline `decrypt`, single-step `derive`, and `timelock-encrypt` / `timelock-decrypt`).
  - `beacon` (`landmarks` Fetch & pin verified `L1LandmarkRecord`s; `get` latest / `--round` / `--height` with `--cbor` & `--known-landmark` `< 1 KB` 0-sig Landmark proofs; offline `verify`; PQ TSA `tsa`, `tsa-get` `--cbor` `--known-landmark`, and `verify-tsa`).
- **Offline Verification**: `verify cert` (RFC 9881 `ML-DSA-65`), `mtc-verify` / `verify mtc` (clock-anchored 12-step `draft-ietf-plants-merkle-tree-certs-09` verifier supporting both Standalone `CA + >= 2 Mirror Cosigners` and 0-signature Landmark-Relative certificates), `verify timestamp-token` (offline PQ TSA anchor verification), and `verify account-proof` (light client: account leaf → Merkle path → `V8` block state root → `43-of-64` `BlockFinality` signature; pin the consensus key with `--consensus-pk-digest`).

## Transparent team voting

Use [`rta-cli gov`](../../docs/user-guide.md#g1-team-voting) on an explicitly enabled G1 chain. The CLI can create a sample configuration, install a module, manage its roster and vault, submit an action and inspect, vote, veto, close or prune a proposal. Supply independently pinned, same-root proofs for the config and proposal. The action digest shown by `gov inspect` is required for voting and closure. Use `--projection` and `--read-collections` with matching canonical CBOR files for membership-dependent proposals and vetoes. The [G2 and G3 guide](../../docs/user-guide.md#g2-protocol-operations) covers system commands and sealed votes.

## Offline stake review

For a verified parent at height 1000, run `rta-cli stake-audit --snapshot ledger.cbor --mapping sources.cbor --height 1001`. Use a compact ledger snapshot and a canonical [source mapping](../../docs/api-reference.md#g0-stake-accounting). Compare the principal, weights, deadlines and both pool reconciliations before approving the digest. With `--genesis-digest`, `--out` and optional detached `--votes`, it also packages an approval for a validator restart. The command reads no signing key and cannot activate a network.

## Organization test orders

These commands use an isolated Simplex chain with an explicit [organization registry at genesis](../../docs/verifiable-records-reference.md#organization-claims-and-issuance). The example uses the registered slug `test-ra`, an empty new collection and one OV claim. Set `CHAIN` and `URL` to the intended chain and gateway. Read `INSTANCE` from the finalized descriptor after creation. Use the expected subscriber credential ID in place of `pq`. `DN` is canonical `VerifiedOrgSubjectDn` CBOR, `DOSSIER` is the SHA3-256 digest of the encrypted dossier envelope in hex, and `EXPIRES_MS` is an absolute expiry within 397 days.

```bash
rta-cli ov-ev create-claims --url "$URL" --chain-id "$CHAIN" --key ra.json --ra-slug test-ra --vault-gas 100 --max-gas 150
rta-cli ov-ev claim-prepare --url "$URL" --chain-id "$CHAIN" --key ra.json --ra-slug test-ra --instance "$INSTANCE" --subscriber "$CORP" --subscriber-cred pq --tier 1 --claim-key "$CLAIM_HEX" --dn-cbor "$DN" --dossier-sha3 "$DOSSIER" --expires-ms "$EXPIRES_MS" --max-gas 8 --out request.cbor
```

Transfer only `request.cbor` to the subscriber. On the subscriber machine compare the displayed chain, operator, formal accreditation key, subscriber, subject, dossier digest, tier, expiry, record key and sequence with the agreed values. Use that reviewed transaction ID as `TXID`. Keep both key files on their respective machines.

```bash
rta-cli ov-ev claim-inspect --tx request.cbor
rta-cli ov-ev claim-cosign --chain-id "$CHAIN" --key subscriber.json --tx request.cbor --expect-id "$TXID" --out signed.cbor
rta-cli ov-ev claim-submit --url "$URL" --chain-id "$CHAIN" --tx signed.cbor
```

After finality, save matching CBOR [record responses](../../docs/api-reference.md#verifiable-records) for `sys:ra/accreditations/746573742d7261` and `self:<RA>/org-claims/<claim_hex>`. Use the same certified header for both and pin your own minimum height. Supply the DER ML-DSA-65 CSR and a canonical CBOR array of bound dACME attestations for the actual subscriber and SPKI.

```bash
rta-cli ov-ev claim-verify --chain-id "$CHAIN" --trusted-pk validators.json --min-height "$HEIGHT" --ra-account "$RA" --subscriber "$CORP" --claim-key "$CLAIM_HEX" --proof-cbor claim.cbor --ra-proof-cbor ra.cbor --out reference.cbor
rta-cli ov-ev request-cert --url "$URL" --chain-id "$CHAIN" --key subscriber.json --claim-ref reference.cbor --profile ov-tls-45d --csr-der request.der --evidence-cbor evidence.cbor
```

Use `threshold status` to check the resulting call. The RA or subscriber can revoke a claim with `ov-ev revoke-claim --url "$URL" --chain-id "$CHAIN" --key subscriber.json --ra-account "$RA" --instance "$INSTANCE" --claim-key "$CLAIM_HEX" --seq "$SEQ" --reason 1`. Revoke any already issued certificates separately.

## Guarded application orders

For [Verifiable Records](../../docs/verifiable-records-reference.md#guarded-key-extraction), select the original master from a pinned directory proof. Supply a trusted validator set and a minimum height. The two local files must come from the same verification. Keep the private transport key off the gateway.

```bash
rta-cli tkd verify-key --app-use encrypt --key-id "$K" --chain-id "$CHAIN" --min-height "$HEIGHT" --trusted-pk validators.json --out mpk.cbor --record-out master.cbor
rta-cli tkd encrypt --chain-id "$CHAIN" --mpk mpk.cbor --master-record master.cbor --envelope --scope-app "self:$OWNER:docs:2:1" --suffix team/report --message "example" --out report.cbor
rta-cli tkd verify-key --app-use extract --key-id "$K" --chain-id "$CHAIN" --min-height "$LATEST" --trusted-pk validators.json --out original.cbor
rta-cli tkd request-key --key reader.json --chain-id "$CHAIN" --mpk original.cbor --tpk reader.cbor --app-envelope report.cbor --app-read-deps "$GRANT_KEY_HEX"
```

This example assumes a grant in slot zero and a previously generated `reader.cbor` transport public key. Omit `--app-read-deps` for a guard with no dependencies. Request submission is asynchronous.

## Build & Quick Start

Run from the workspace root:

```bash
# Build ./target/release/{rta-core,rta-cli}
cargo build --release --workspace --bins

# Inspect all commands and flags
./target/release/rta-cli --help

# Generate a post-quantum ML-DSA-65 key (with optional vanity prefix)
./target/release/rta-cli keygen --alg mldsa65 --prefix QT --out ./alice.json

# In another terminal, start a local-only devnet node (faucet + loopback HTTP-01 + devnet EAB key)
./target/release/rta-core --serve --dev-single-host-direct-sign --dev --data-dir ./my-rta-devnet

# Fund on local devnet, mint 200 Gas (zero-soft-lock bootstrap), and inspect status
./target/release/rta-cli faucet --key ./alice.json --liquid 50 --bond 20 --pq-lock
./target/release/rta-cli tx burn-gas --key ./alice.json --gas 200 --cbor
./target/release/rta-cli status

# Claim staking rewards and verify the account as a light client
./target/release/rta-cli tx claim-rewards --key ./alice.json --cbor
./target/release/rta-cli verify account-proof --id "$(python3 -c 'import json; print(json.load(open("alice.json"))["account_id"])')"

# Validator operator: vote on r_reserve floor & inspect live stake-weighted median
./target/release/rta-cli tx set-reserve-rate --key ./alice.json --rate 0.012 --cbor
./target/release/rta-cli reserve-votes
```

Default node endpoint is `--url http://127.0.0.1:18880`.

> Note: The built-in zero-dependency HTTP client speaks plaintext `http://`. When targeting a node behind an `https://` reverse proxy, use a local TLS tunnel or `curl`.

## Related Crates, Documentation & License

- Sibling crates: [`rta-zk`](../rta-zk/README.md) · [`rta-core`](../rta-core/README.md) · [`rta-mpc`](../rta-mpc/README.md) · [`rta-node`](../rta-node/README.md)
- [User & Developer Guide — `rta-cli` Reference](../../docs/user-guide.md#6-rta-cli--passkey-account-reference) ([中文](../../docs/user-guide.zh-CN.md#6-rta-cli-命令行与-passkey-账户手册))
- [RFC-001: Multi-Node Architecture, ZK-VSR Resharing & Profile P2 MPC](../../docs/multi-node-architecture-rfc.md) ([中文](../../docs/multi-node-architecture-rfc.zh-CN.md))
- [HTTP / CBOR / COSE API Reference](../../docs/api-reference.md)
- License: [Apache-2.0](../../LICENSE)

## [Threshold protocol 21](../../docs/threshold-protocol-21.md)

Use `threshold order --file order.json --url <gateway>` (or `--cbor-file order.cbor` with `--format cbor`) and `threshold status --call-id 1 --url <gateway>` for the asynchronous gateway. Without pinned keys, returned proof data is marked unverified. Add `--validator-keys keys.json --chain-id CHAIN` to the status command with a trusted validator roster; `rta-cli` verifies finality and QMDB inclusion proofs for the returned height directly in-process offline (with zero `rta-validator` runtime dependency). This does not establish that the height is the latest available.
