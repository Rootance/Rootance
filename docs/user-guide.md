# Rootance User & Developer Guide

**[English](user-guide.md) | [简体中文](user-guide.zh-CN.md)** · [Whitepaper](whitepaper.md) · [Protocol Blueprint](blueprint.md) · [Threshold ML-DSA](threshold-mldsa65.md) · [PQ-TKD](pq-tkd.md) · [MTC Certificates](merkle-tree-certificates.md) · [Governance & Roles](governance-and-roles.md) · [AccountId Spec](account-id-design.md) · [API Reference](api-reference.md)

> **Development Prototype & Security Boundary**
> This repository ships both the **single-host persistent ACME simulator** (`rta-core --serve --dev-single-host-direct-sign --dev`) and the **multi-process Commonware BFT & threshold stack** (`rta-validator`, `rta-signer`, `rta-gateway`), alongside the zero-runtime-dependency `rta-cli` tool covering unified 16-byte `AccountId`, ACME v2 (`ML-DSA-65` + `ES256`), dual-track IETF PLANTS Merkle Tree Certificates (`MTC`), Track B `PQ-ICCSA` / `mTLS`, Module-MP12 offline `PQ-TKD`, and light-client state proofs.
> **It is an unaudited development prototype: never use it as a production TLS trust anchor or to hold real funds.** In single-host simulator mode, all devnet keys derive deterministically from `genesis_seed`; internal storage/wire/vault version headers evolve during development and will reset to `1` at public testnet launch. See [§7.3 Three-Tier Maturity Status & Mainnet Roadmap](#73-three-tier-maturity-status--mainnet-roadmap).

---

## Contents

1. [5-Minute Quickstart](#1-5-minute-quickstart)
2. [Core Concepts & Security Model](#2-core-concepts--security-model)
3. [Running a Node & HTTPS Reverse Proxy](#3-running-a-node--https-reverse-proxy)
4. [ACME v2 Certificate Automation](#4-acme-v2-certificate-automation)
5. [Track B Developer Workflows (Agents, mTLS, MTC, PQ-TKD, Light Clients)](#5-track-b-developer-workflows-agents-mtls-mtc-pq-tkd-light-clients)
6. [`rta-cli` & Passkey Account Reference](#6-rta-cli--passkey-account-reference)
7. [Persistence, Monitoring & Prototype Boundaries](#7-persistence-monitoring--prototype-boundaries)
8. [Advanced Governance, Organization & Multi-Host Workflows](#8-advanced-governance-organization--multi-host-workflows)

---

## 1. 5-Minute Quickstart

### 1.1 Prerequisites

- **Rust toolchain**: standard `rustc` / `cargo` (Rust 2021 edition)
- **Local demo** requires `curl` and Python 3.
- **External Python verification (optional)**: Python 3.10+ with `cryptography>=50.0` (bundling **OpenSSL 4.1+** with `ML-DSA-65` support)

### 1.2 Build & Verify (16 GB RAM Safe Workflow)

> **Workstation RAM Note**: Serialize `cargo` commands (`CARGO_BUILD_JOBS=2`) and avoid running unfiltered `cargo test --workspace` on 16 GB development laptops; reserve full multi-process stress suites for high-memory CI hosts and use `scripts/accept_threshold_light.py` or targeted `-- --test-threads=1` filters locally.

```bash
git clone https://github.com/Rootance/rootance.git
cd rootance

# 1. Fast workspace compile gate & build all 5 workspace binaries
export CARGO_BUILD_JOBS=2 RAYON_NUM_THREADS=2
cargo check --locked --workspace --all-targets
cargo build --locked --profile ci --workspace --bins

# 2. (Optional) Run reproducible lattice/STARK security checks & lightweight threshold acceptance
python3 -B scripts/verify_lattice_security.py
python3 -B scripts/accept_threshold_light.py

# 3. (Optional) Export sample certificates & MTC artifacts to certs_out/ and verify with OpenSSL 4.1+ & 16-stage ACME E2E
./target/ci/rta-core
pip install "cryptography>=50.0"
python3 -B scripts/verify_openssl.py
RTA_PROFILE=ci python3 -B scripts/e2e_acme_client.py
```

The build produces five standalone executables:
- `./target/ci/rta-core` — single-host PoS-BFT simulator, ACME v2 / C2SP MTC gateway, Chain RPC, and isolated local replica cluster
- `./target/ci/rta-validator` — multi-host Commonware `simplex` L1 BFT validator with four-pillar `StorageEngine`
- `./target/ci/rta-signer` — isolated L2 threshold `ML-DSA` & `PQ-TKD` signer (`--init-vault`, `--ceremony`, `--endorse-genesis`, `--worker`, `--driver`, `--replenish-tkd`, `--inspect-vault`, `--register-l2`, plus HTTP status daemon mode, unlocked via `--passphrase-file` / `--passphrase-stdin`). Reprovision prior development vaults and state snapshots on upgrade; never transplant an old WAL into a new vault.
- `./target/ci/rta-gateway` — stateless horizontal HTTP / RPC / C2SP tile edge proxy
- `./target/ci/rta-cli` — zero-runtime-dependency user & developer CLI (strictly zero `commonware-*` dependencies)

### 1.3 Run a Persistent Local Devnet

In a first terminal, start a persistent node in **local-only** development mode (`--dev` enables loopback HTTP-01, local devnet account provisioning, and the devnet EAB key; never use it on a network-reachable node):

```bash
./target/ci/rta-core --serve --dev-single-host-direct-sign --dev \
  --bind 127.0.0.1:18880 \
  --http01-port 18881 \
  --data-dir ./my-rta-devnet
```

In a second terminal, open the same repository root and use `rta-cli` to generate post-quantum keys, register an account with `pq_lock`, anchor a file timestamp, and verify light-client proofs offline:

```bash
# Save the local consensus key digest for pinned offline verification
curl -fsS http://127.0.0.1:18880/chain/status -o ./devnet.json

# Generate a FIPS 204 ML-DSA-65 (COSE -49, RFC 9964) Passkey credential
./target/ci/rta-cli keygen --alg mldsa65 --out ./alice.json

# Register the account on the local devnet (defaults: 100 RTA liquid + 20 RTA L1 self-bond) and bootstrap 200 Gas via permanent RTA burn
./target/ci/rta-cli faucet --key ./alice.json --pq-lock
./target/ci/rta-cli tx burn-gas --key ./alice.json --gas 200

# Anchor a post-quantum timestamp for README.md and verify it offline
./target/ci/rta-cli beacon tsa --key ./alice.json --file README.md > ./token.json
./target/ci/rta-cli verify timestamp-token --file README.md --token ./token.json --trusted-pk ./devnet.json

# Inspect account balances (incl. pending staking rewards), pq_lock state, and finalized height, then claim rewards
./target/ci/rta-cli account --key ./alice.json
./target/ci/rta-cli status
./target/ci/rta-cli tx claim-rewards --key ./alice.json

# Verify Alice's account state as a light client: account leaf -> Merkle path -> state root -> BFT finality signature
ALICE_ID=$(python3 -B -c 'import json; print(json.load(open("alice.json"))["account_id"])')
./target/ci/rta-cli verify account-proof --id="$ALICE_ID" --trusted-pk ./devnet.json
```

Stop the node with `Ctrl+C` and **restart it with the same `--data-dir ./my-rta-devnet`**: the Root CA, registered accounts, `pq_lock` state, wall-clock slot clock, issued certificates, CRLs, MTC window id, pending system-op journal, and per-replica WAL anti-replay tombstones are all restored.

For per-source stake accounting, G1/G2/G3 governance ceremonies, organization (`OV`/`EV`) test certificates, and multi-host `PQ-TKD` order workflows, jump to [§8 Advanced Governance, Organization & Multi-Host Workflows](#8-advanced-governance-organization--multi-host-workflows).

---

## 2. Core Concepts & Security Model

### 2.1 Dual-Root Architecture

| Track                                    | Use cases                                                                                                                  | Typical profiles                                                                    |       Browser root store?       |
| :--------------------------------------- | :------------------------------------------------------------------------------------------------------------------------- | :---------------------------------------------------------------------------------- | :-----------------------------: |
| **Track A (public WebPKI-compliant root)** | Public browser-facing HTTPS (aligned with Chrome 2027 CQRP and the CA/B BRs)                                               | `tls-server` (90 days, pure `serverAuth`), `shortlived` (7 days, pure `serverAuth`) |  Yes (mainnet needs CCADB approval)  |
| **Track B (native sovereign root)**       | **Usable today**: AI Agent identity (`PQ-ICCSA`), zero-trust microservice mTLS (SPIFFE), `dMsg` encrypted messaging, IoT, Web3 RPC | `tls-client` (pure `clientAuth`), `mtls` (dual EKU + `uri` SANs), `PQ-ICCSA`        | No (offline verification via MTC / SDK) |

### 2.2 Monotonic Wall-Clock Consensus, `RTA` / Single-Hop `Gas` Economics & `0-Gas` Priority Revocation

- **Decoupled Block Height & Physical Wall-Clock Slots**: Simplex block `height` increases contiguously by one (`1, 2, 3, ...`), while finalized BFT timestamps (`timestamp_unix_ms`) determine 2-second physical wall slots. Idle intervals may skip wall slots and burst traffic may finalize multiple blocks within one slot without inflating slot emissions or shortening protocol cooldown windows (`14 days` L1 validator / `28 days` L2 threshold signer) and `StrongBeacon` rounds.
- **`RTA` & Symmetric Single-Hop `Gas` (`100%` Permanent Burn, Anti-Soft-Lock)**: `1 RTA = 1,000,000 uRTA` backs PoS per-source staking, attributable STARK slashing, and five-pool (`35 / <=40 / <=15 / <=5 / <=5` 2-work-pool + 3-watermark-reserve cap-at-mint) Proof-of-Service settlement. Callers invoke `tx burn-gas` (`BurnRtaForGas`) at the active `>= 66.67%` active-L1-stake quorum median `gas_price_urta` (`±12.5%` max step per 4h) to **permanently burn `100%`** of spent `RTA` into `minted_gas` (transferable at most once via `tx transfer-gas` into the recipient's `received_gas`, which is **always spent first** and cannot be re-transferred or redeemed back to `RTA`). A `0-Gas` `RTA`-funded account calling `tx burn-gas` inline-mints and consumes its `1 Gas` tx fee automatically. Core schedule: light state & `PQ TSA` = **`1 Gas`**; 7-day MTC = **`2 Gas`**; standard MTC / `PQ-ICCSA` = **`5 Gas`**; **certificate & identity revocation = `0 Gas` (prepaid at issuance)**; `PQ-TKD` key extraction = **`50 Gas`** (`0 Gas` offline encrypt/decrypt); threshold X.509 short-lived / standard = **`80` / `120 Gas`** (base, with isolated `1×..=4×` hourly surge on unsharded X.509 overload).
- **`0-Gas` Priority Emergency Revocation**: Bypasses the gateway’s ordinary block rate limits and works even at zero account balance. Use `POST /acme/revoke-cert` for certificates and `POST /pki/iccsa/revoke` for agent identities. Check the issuing CA’s CRL for X.509 leaves, the signed revocation feed for MTCs, and the credential bound to the identity URI for agents.
- **External Account Binding (`HS256` EAB) & Enterprise Onboarding**: Links a new ACME account to off-chain fiat-billed enterprise credentials. Submit an `ML-DSA-44` CSR for MTC profiles and an `ML-DSA-65` CSR for traditional X.509 profiles.


### 2.3 Irreversible Quantum Ratchet (`pq_lock`) & Lockout Guards

- An account may first register a classical **`ES256` (NIST P-256, `COSE -7`)** key for compatibility with existing devices and ACME clients.
- After adding an **`ML-DSA-65` (`COSE -49`, RFC 9964)** key and enabling `pq_lock = true`, classical `ES256` is **permanently rejected** for **every** state-changing operation (transfers, unbonding, issuance, rotation, adding new classical keys).
- **Credential guards**:
  - An existing credential id is **never overwritten**, the same public key can not be bound twice, and an account holds at most 16 credentials; ACME `keyChange` goes through the same guards as on-chain transactions;
  - `RevokePasskey` refuses to remove an account's **last credential**, and under `pq_lock = true` its **last `ML-DSA-65` credential**;
  - the credential invariants are re-checked after every transaction;
  - before enabling `pq_lock`, add at least two post-quantum hardware keys and bind a guardian account with `tx set-guardian`.

### 2.4 Blocks, System Ops & Replayability

- Each live block carries reconstructible user transactions plus **29 typed consensus system operations** (faucet, ACME account opening and welcome burn, EAB sponsor seeding, height-8 tiled MTC log appends/rotation/pruning, certificate registry records and ownership, identity bindings and superseding, revocations, `keyChange`, validator slashing, ephemeral beacon batch registration/seed submission/settlement, multi-master `PQ-TKD` lifecycle/handover/dispute operations, PQ TSA anchors, public UTC timelock archival, plus Simplex threshold commands and gateway orders). All are committed under the block state root (`RTA-BLOCK-STATE-ROOT-V8|`); the gateway never mutates the ledger outside of blocks.
- A certified validator pays `50 Gas` for a signed `SubmitBeaconSeed` fallback. Proposer system operations are free. Any authenticated account can repeat a TSA POST to retrieve the first anchor at no extra cost.
- `GET /chain/blocks` lists each block's system-op kinds in `system_op_kinds`; `GET /chain/block/{h}` returns the full block body while the block is still retained in memory (the latest 128 blocks).
- `Chain::replay_block` re-executes blocks from the parent state and requires identical results. System ops are still authorized by the operator (they are not user-signed), and the replaying party needs the same genesis configuration.

---

## 3. Running a Node & HTTPS Reverse Proxy

### 3.1 `rta-core --serve` Flags

The single-host simulator requires **both** `--dev-single-host-direct-sign` and `--dev` (acknowledging that all single-host Root/ICA & `PQ-TKD` keys derive from `genesis_seed`). Start with an empty directory. Multi-host deployment (`--genesis`, `rta-signer` ceremonies, drivers, and pool maintenance) is documented in the [multi-process guide](threshold-protocol-21.md).

The defaults are the **secure configuration**: public-DNS HTTP-01 (with SSRF blocking), CAA checking, no faucet, no welcome grant and no EAB keys.

| Flag                         | Default                      | Description                                                                                                 |
| :--------------------------- | :--------------------------- | :---------------------------------------------------------------------------------------------------------- |
| `--dev-single-host-direct-sign` | off                       | Explicitly enable the isolated single-host development signer (requires `--dev`)                            |
| `--bind <IP:PORT>`           | `127.0.0.1:18880`            | Node HTTP listen address                                                                                    |
| `--public-url <URL>`         | `http://<bind>`              | External base URL behind a reverse proxy (checked against the ACME JWS `url`; used for certificate AIA/CDP) |
| `--dns-resolver <IP:PORT>`   | In public mode, the first `/etc/resolv.conf` nameserver is used for CAA | Enables RFC 8555 `dns-01` TXT lookups and RFC 8659 CAA checks (e.g. `1.1.1.1:53`) and unlocks wildcard `*.example.com`; answers are checked for source address and question section, with TCP fallback on truncation |
| `--data-dir <PATH>`          | in-memory                    | Atomic CBOR persistence (`state.cbor`, `devnet_keys.cbor`, `vaults/{root,ica,mirrors}/`, `wal/replica-*.wal`) |
| `--target-gas-per-window <GAS>` | `10000`                   | Initial 1-hour window Gas target on fresh genesis                                                           |
| `--sponsor-eab <KID:SECRET>` | none                         | Registers an HS256 sponsor EAB key (repeatable)                                                             |
| `--operator-token <TOKEN>`   | none (disabled unless `--dev`) | Operator bearer token (`Authorization: Bearer <TOKEN>`) gating administrative `POST /pki/mtc/{track}/{advance-landmark,rotate-log,prune-expired}` (`401`/`403` otherwise) |
| `--mtc-landmark-interval-secs <SECS>` | `3600`              | Interval for background landmark publication, rotation and pruning. Set to `0` to disable the scheduler. ACME finalize still checks the entry threshold. |
| `--mtc-max-log-age-days <DAYS>` | `30`                    | The scheduler rotates a fully landmarked log this many days after its first landmark (`0` disables age-based rotation). Old logs qualify for pruning once their last certificate has been expired for over 7 days. |
| `--mtc-max-log-entries <N>`  | `0` (disabled)               | Entry threshold for rotation. Concurrent orders can take the log past this threshold. With the scheduler off, finalize waits for landmark coverage of all entries before rotating. |
| `--dev`                      | off                          | **Local development only**: enables `--loopback-http01 --enable-faucet --auto-fund --devnet-sponsor`, plus the well-known operator token `rta-devnet-operator-token-v3` |
| `--loopback-http01`          | off                          | Validates HTTP-01 for **any domain** against `127.0.0.1:<http01-port>` (local testing only)                 |
| `--http01-port <PORT>`       | `18881`                      | Loopback HTTP-01 test port                                                                                  |
| `--enable-faucet`            | off                          | Enables the unauthenticated `POST /chain/faucet`                                                            |
| `--auto-fund`                | off                          | Welcome grant for new non-EAB ACME accounts (50 RTA + 1,000 Gas)                                            |
| `--devnet-sponsor`           | off                          | Registers the publicly known `devnet-sponsor-1` EAB key (`rta-devnet-sponsor-hmac-secret-v4`, prefunded with `10,000 RTA` at genesis) |

> `--public-http01`, `--strict-billing` and `--no-faucet` are still accepted for old scripts but are now the default behavior (no-ops). At startup the node prints a prominent warning listing every insecure development option that is enabled.

### 3.2 HTTPS Reverse Proxy (Caddy Example)

> **Security warning**: Never expose `--dev` (which turns on the unauthenticated faucet, loopback HTTP-01, publicly known `devnet-sponsor-1` EAB secret, and well-known `rta-devnet-operator-token-v3` token) to a public network. Always pass a strong random `--operator-token` and restrict ingress at the reverse proxy.

```bash
./target/ci/rta-core --serve --dev-single-host-direct-sign --dev \
  --bind 127.0.0.1:18880 \
  --public-url https://acme.example.org \
  --dns-resolver 1.1.1.1:53 \
  --operator-token "<strong-random-operator-token>" \
  --data-dir /var/lib/rta-devnet \
  --sponsor-eab "partner-1:<strong random secret>"
```

Note that `--dev` is required by the single-host simulator binary (`rta-core`) and activates the devnet defaults above—keep this instance strictly behind private network ACLs / localhost tunnels during isolated integration testing, and use the multi-process `rta-validator` + `rta-signer` + `rta-gateway` stack for networked testnets.

The matching `Caddyfile`:

```caddyfile
acme.example.org {
    reverse_proxy 127.0.0.1:18880
}
```

---

## 4. ACME v2 Certificate Automation

### 4.1 Algorithms & Client Compatibility

| Item                    | Supported                                                                                                                                        | Notes                                                                                                                                        |
| :---------------------- | :----------------------------------------------------------------------------------------------------------------------------------------------- | :------------------------------------------------------------------------------------------------------------------------------------------- |
| **ACME account JWS**    | `ML-DSA-65` (RFC 9964 `kty: AKP`), **`ES256` (NIST P-256 `kty: EC`)**                                                                            | Works with standard `ES256` ACME clients (Certbot / Caddy / Lego, ...); an `ES256` account can upgrade to `ML-DSA-65` and enable `pqLock` with `POST /acme/key-change` |
| **CSR key algorithm**   | **`ML-DSA-44`** (RFC 9881 OID `2.16.840.1.101.3.4.3.17`, parameters absent) for **MTC** profiles; **`ML-DSA-65`** (OID `2.16.840.1.101.3.4.3.18`, parameters absent) for classic X.509 profiles | Generate `ML-DSA-44` / `ML-DSA-65` PKCS#10 CSRs with OpenSSL 3.5+ / 4.1+ or `cryptography>=50.0` |
| **Challenge types**     | `http-01`, `dns-01` (incl. wildcard `*.example.com`)                                                                                             | Wildcards are `dns-01` only; `http-01` is validated by the replicas in parallel and needs an **overlapping quorum ≥ 9/13 across all SANs**   |
| **CAA (RFC 8659)**      | `issue` / `issuewild`, CNAME chains, the critical flag                                                                                           | The issuer domain is `rootance.org`; checked before the challenge, and finalize requires a result no older than 8 hours (BR §3.2.2.8) |
| **External account binding (EAB)** | `HS256` (RFC 8555 §7.3.4)                                                                                                             | Once bound, the sponsor account pays and burns `RTA` automatically                                                                           |
| **X.509 & MTC extensions** | 126-bit random X.509 serials (or deterministic `(log_number << 48) \| index` MTC serials), strict EKU isolation, **CDP** (X.509 leaf → `/pki/crl.pem`, ICA → root-signed `/pki/root-crl.pem`; MTC revocations → CA-signed `/pki/mtc/{track}/cosigners.json`), **AIA `caIssuers`** (`/pki/ica.pem`), MTC CA log-prefix discovery (`1.3.6.1.4.1.64829.2.2`) | DV certificates strip unvalidated `O`/`C` fields and reject unvalidated email SANs; validity periods count both endpoints |

### 4.2 Certificate Profiles (`profile` field on `/acme/new-order`)

| `profile`              |        Validity        | EKU                         | `uri` SANs | Format & Use case                                    |
| :--------------------- | :--------------------: | :-------------------------- | :--------: | :--------------------------------------------------- |
| `tls-server` (default) | 90 days (≤ 100-day limit) | pure `serverAuth`        |     no     | Standard `ML-DSA-65` X.509v3 HTTPS servers           |
| `shortlived`           | 7 days (exactly 604,800 s) | pure `serverAuth`       |     no     | `ML-DSA-65` X.509v3 BR short-lived + ARI renewal     |
| `mtc` (`mtc-track-a`)  | 7 days (Track A `<PEN>.1`) | pure `serverAuth`       |     no     | IETF PLANTS Standalone + 0-sig Landmark MTC (`log 1..=32768`) |
| `mtcShortlived`        | 7 days (Track A `<PEN>.1`) | pure `serverAuth`       |     no     | Explicit short-lived Track A IETF PLANTS MTC (`log 1..=32768`) |
| `mtcServer`            | 45 days (Track A `<PEN>.1`, ≤ 47d) | pure `serverAuth` |    no     | Standard Track A server IETF PLANTS MTC (`log 1..=32768`) |
| `tls-client`           |        90 days         | pure `clientAuth`           |   **yes**  | Track B client / Agent X.509v3 authentication        |
| `mtls`                 |        90 days         | `serverAuth` + `clientAuth` |   **yes**  | Track B microservice / SPIFFE mutual TLS (not for public browsers) |
| `mtcClient`            | 90 days (Track B `<PEN>.2`) | pure `clientAuth`      |   **yes**  | Sovereign Track B pure-`clientAuth` IETF PLANTS MTC (`log 32769..=65535`) |
| `mtc-track-b`          | 90 days (Track B `<PEN>.2`) | `serverAuth` + `clientAuth` | **yes** | Sovereign Track B dual-EKU IETF PLANTS MTC (`log 32769..=65535`) |

All **10** primary profile keys advertised in `/acme/directory` are listed above (`mtc` and `mtc-track-a` share the same 7-day Track A behavior; kebab/camel aliases such as `mtc-shortlived`, `mtc-server`, `mtc-client`, and `mtcMtls` are also accepted).

The host of a `uri` SAN must be a DNS name validated in the same order (e.g. `spiffe://gw-1.dmsg.net/agent` requires the order to include and validate `gw-1.dmsg.net`).

### 4.3 Typical ACME Flow & Dynamic ARI

1. **`GET /acme/directory`** returns the endpoints plus the supported `profiles` and `supportedChallenges`.
2. **`HEAD /acme/new-nonce`** returns a single-use `Replay-Nonce`.
3. **`POST /acme/new-account`** opens an account with an `ML-DSA-65` or `ES256` JWK (optionally with `externalAccountBinding`). The on-chain account is written to a block as a `RegisterAccount` system op.
4. **`POST /acme/new-order`** submits `identifiers` (`dns` and Track B `uri`) and the `profile`.
5. **`POST /acme/authz/{id}`** → deploy the `http-01` file (`/.well-known/acme-challenge/{token}` containing `{token}.{thumbprint}`) or the `dns-01` TXT record (`_acme-challenge.{base_domain}` containing `base64url(SHA256(keyAuth))`) → **`POST /acme/chall/{id}`**: CAA is checked first (`urn:ietf:params:acme:error:caa` if issuance is forbidden), then the 13 dACME replicas validate in parallel (no global lock is held during network I/O; only `pending` authorizations can be triggered).
6. **`POST /acme/finalize/{id}`** submits an `ML-DSA-44` DER CSR for MTC profiles (`mtc*`) or an `ML-DSA-65` DER CSR for classic X.509 profiles. The node checks that the CAA result is at most 8 hours old → runs a read-only check of the `Gas` balance or EAB sponsor (`2 Gas` for short-lived `mtc`/`mtc-track-b`, `80 Gas` for X.509 `shortlived`, `120 Gas` for 90-day X.509) → either appends `AppendMtcLogEntry` + gathers external Mirror Cosigner `CosignedSubtree` signatures (`mtc` / `mtc-track-b`, failing closed on Track A if mirror quorum `< 2`) or signs `9-of-13` threshold X.509 → settles the certificate record, ownership, identity bindings and fee atomically in **one block**. A failed signature or mirror quorum shortage charges nothing and leaves no "ghost" record. The response includes `certificate`, `rtaSerialHex`, `rtaAriCertId` (RFC 9773 DER `AKI` + minimal-DER serial) and `rtaFeeReceipt`.
7. **`GET /acme/renewal-info/{rtaAriCertId}`** (RFC 9773 ARI): an active certificate gets a suggested window at 2/3 of its lifetime (with `Retry-After: 21600`); **once revoked, the window immediately becomes `[now, now + 1h]`**.
8. **`POST /acme/revoke-cert`** accepts reason codes `0, 1, 3, 4, 5, 9` and returns `badRevocationReason` for other values. The gateway journals the revocation before updating ARI. It re-signs the issuing CA’s CRL for traditional X.509 leaves and updates the track’s signed revocation status for MTCs.
9. **`POST /acme/key-change`** (RFC 8555 §7.3.5): a nested inner JWS upgrades an `ES256` account to `ML-DSA-65` without losing state (add `"pqLock": true` to the inner payload to enable the irreversible quantum ratchet at the same time).

A complete runnable Python example (with `ML-DSA-65`, `ES256`, `EAB`, wildcard `DNS-01`, CAA, `keyChange`, `mTLS`, revocation, staking rewards and account proofs) is in [`scripts/e2e_acme_client.py`](../scripts/e2e_acme_client.py).

### 4.4 Verifying Certificates with OpenSSL 4.1+ / `rta-cli`

```bash
# Option A: verify the ML-DSA-65 issuer signature offline with rta-cli
./target/ci/rta-cli verify cert \
  --cert certs_out/leaf_dmsg.pem \
  --issuer certs_out/ica_apac.pem

# Option B: full RFC 9881 + RFC 5280 path validation with Python cryptography (OpenSSL 4.1+)
python3 -B scripts/verify_openssl.py

# Download the live root, the intermediate CA, the issuing CA's CRL and the root-signed CRL
curl -s http://127.0.0.1:18880/pki/root.pem     -o root.pem
curl -s http://127.0.0.1:18880/pki/ica.pem      -o ica.pem
curl -s http://127.0.0.1:18880/pki/crl.pem      -o crl.pem
curl -s http://127.0.0.1:18880/pki/root-crl.pem -o root-crl.pem
```

Each CRL has a seven-day validity period. When serving a CRL, the gateway refreshes each list that is at least 3.5 days old. Each signature advances `cRLNumber`.

---

## 5. Track B Developer Workflows (Agents, mTLS, MTC, PQ-TKD, Light Clients)

### 5.1 AI Agent `PQ-ICCSA` Credential Lifecycle

`PQ-ICCSA` identities live in the on-chain **identity registry** and are certified immediately by the `43-of-64` post-quantum fast consensus plane. Who may bind which URI:

| URI form                                          | Rule                                                                                          |
| :------------------------------------------------ | :-------------------------------------------------------------------------------------------- |
| `scheme://<dns-name>/...`, `did:web:<dns-name>`   | The same ACME account must hold a valid authorization for that host (proof of DNS control); a fresh proof transfers ownership |
| `rta://<AccountId>/...`                           | Only that `AccountId` (case-sensitive)                                                                         |
| `urn:<nid>:<nss>`, `did:<method>:<id>` (non-web)  | First come; afterwards only the owner can re-bind it. Ownership survives revocation so the name can not be squatted |
| `dns:...`                                         | Reserved for ACME validation results; can not be registered manually                         |

Re-binding (rotation or a domain transfer) revokes the old record as `superseded (4)` in the same block, so old offline credentials stop verifying.

```bash
# 1. Register an Agent credential (the linked ACME kid is created and cached automatically)
#    agent://planner.dmsg.net/core needs an ACME validation of planner.dmsg.net by this account;
#    without DNS validation use urn:dmsg:planner or rta://<your AccountId>/planner instead
./target/ci/rta-cli iccsa register \
  --key ./alice.json \
  --uri "agent://planner.dmsg.net/core" \
  --spki-hash "1111111111111111111111111111111111111111111111111111111111111111"

# 2. Query the credential and its verifiable state inclusion proof (public)
./target/ci/rta-cli iccsa get --uri "agent://planner.dmsg.net/core"

# 3. Rotate the key (owner account only; the old record is superseded)
./target/ci/rta-cli iccsa rotate \
  --key ./alice.json \
  --uri "agent://planner.dmsg.net/core" \
  --spki-hash "2222222222222222222222222222222222222222222222222222222222222222"

# 4. Revoke the credential (updates the verifiable certificate registry & CRL)
./target/ci/rta-cli iccsa revoke \
  --key ./alice.json \
  --uri "agent://planner.dmsg.net/core" \
  --reason 1
```

When verifying `PQ-ICCSA` credentials offline, require a fresh consensus proof (by default at most 1,800 blocks, about 1 hour old) so stale historical state is not accepted.

### 5.2 IETF PLANTS Merkle Tree Certificates & `C2SP mtc-tlog` Verification

ACME orders with `profile: "mtc"` (Track A `<PEN>.1`, `log_number 1..=32768`) or `profile: "mtc-track-b"` (Track B `<PEN>.2`, `log_number 32769..=65535`) append a canonical `MTCLogEntry` into the height-8 (`8,192 B` immutable tile) `C2SP mtc-tlog` store, immediately return a **Standalone MTC** (`id-alg-mtcProof = 1.3.6.1.5.5.7.6.67`, co-signed by the CA Cosigner + `>= 2` independent Mirror Cosigners) with `Link: <.../acme/cert/{id}/landmark>; rel="acme-optional-alternate"`, and serve a **0-signature Landmark-Relative MTC** (`HTTP 202 Accepted` + `Retry-After` -> `HTTP 200 OK`) once the next Landmark advances:

```bash
# Fetch dual-track MTC tree-head metadata, unsigned RFC 9925 MTC CA trust anchor, cosigner roster, checkpoint & C2SP landmarks
./target/ci/rta-cli mtc tree-head --out ./tree_head.json
./target/ci/rta-cli mtc ca --track track-a --out ./track_a_ca.pem
./target/ci/rta-cli mtc cosigners --track track-a --out ./track_a_cosigners.json
./target/ci/rta-cli mtc checkpoint --track track-a --out ./checkpoint.txt
./target/ci/rta-cli mtc landmarks --track track-a --out ./landmarks.txt

# Mandatory clock-anchored 12-step verifier (pinned --ca and --cosigners required; verifies Standalone CA + >=2 Mirror Cosigners OR 0-sig Landmark-Relative MTC)
./target/ci/rta-cli mtc-verify \
  --cert ./mtc_cert.pem \
  --ca ./track_a_ca.pem \
  --cosigners ./track_a_cosigners.json
```

Add `--save-evidence proof.json` to export verification inputs for this certificate. Offline, keep the same certificate and pinned CA and mirror keys and pass `--evidence proof.json`. Refresh expired revocation status. Track B defaults to log 32769.

> **C2SP & Checkpoint Profile Note**: Rootance serves standard `c2sp.org/signed-note` checkpoints (`<origin>\n<size>\n<base64_root>\n\n— <signer_name> <base64(key_id_4B || timestamp_u64_be || sig)>`) and height-8 (`8,192 B`) `C2SP tlog-tiles` under `/mtc/{track}/{log_no}/*` using **`0x06` `ML-DSA-44` (`2,420 B` signature)** for CA & external Mirror Cosigners (with C2SP `0x06` PK-bound 4-byte `key_id` and independent per-mirror witness timestamps, matching `c2sp.org/mtc-tlog` & Chrome CQRP) under Rootance IANA PEN `56555` (`CA ID 56555.<track>`, log `56555.<track>.0.<log_no>`, and C2SP log-prefix discovery extension OID `1.3.6.1.4.1.64829.2.2` encoded as ASN.1 `SEQUENCE OF IA5String`), while classic X.509 CA keys and Passkey accounts remain on NIST Level 3 `ML-DSA-65`. `rta-cli verify mtc` and `rta-cli mtc-verify` require locally pinned `--ca` and `--cosigners` files by default (and also accept local `--checkpoint-file`, `--landmarks-file`, and `--revocation-status` for fully offline verification; `--allow-unpinned` must be passed explicitly for structural-only inspection). Beacon, timestamp and account proofs require the appropriate trust anchor by default; see [§5.4](#54-light-client-account-proofs).

Multi-host validators can pin [checkpoint trust files](merkle-tree-certificates.md) per track with `--mtc-trust`. `mtc-verify` prefers discovered HTTPS prefixes. The built-in client lacks TLS, so use offline evidence or explicitly select an HTTP endpoint in a controlled environment. CBOR beacon and TSA verification rejects missing pins by default with `SIMPLEX_PROOF_UNPINNED`. Reserve `--allow-unpinned` for diagnostics.

### 5.3 Module-MP12 threshold identity encryption

Senders encrypt offline with the authenticated master public key and target scope. Receivers request extraction, recover the identity key with their local transport secret, and check its algebraic relation and norm bounds before offline decryption. The study measures local computation separately from online extraction. [Performance study](research/pq-tkd/README.md)

**PQ-TKD options**: Use a pinned MPK file and `--chain-id` for custom chains. Pass `--envelope` on both `tkd encrypt` and `tkd decrypt` for explicit-key canonical CBOR (encryption requires a typed scope; only `--public-pulse` opts in to rounding a UTC lock up to the master's grid). For UTC files, use `timelock-encrypt` with `--envelope` or `--master-key-id <64hex>` (`timelock-decrypt` detects the format automatically; envelopes require a pinned local `--mpk`). See [PQ-TKD workflows](pq-tkd.md).

```bash
# 0. Save the network's MPK once so encrypt/decrypt/timelock-encrypt/timelock-decrypt run 100% offline (0 RPC)
curl -fsS http://127.0.0.1:18880/pki/tkd/mpk -o ./mpk.json

# 1. Pure offline encryption (0 STARK, 0 RPC; supports --scope-account / --scope-domain / --scope-timelock)
./target/ci/rta-cli tkd encrypt \
  --mpk ./mpk.json \
  --key ./alice.json \
  --suffix "vault-2026" \
  --message "top-secret-api-token" \
  --out ./vault.ct.json

# 2a. Extract reusable identity secret key ONCE (saved with 0600 permissions), then decrypt unlimited ciphertexts offline (0 RPC):
./target/ci/rta-cli tkd extract-key \
  --key ./alice.json \
  --mpk ./mpk.json \
  --suffix "vault-2026" \
  --out ./alice_vault.sk.json
./target/ci/rta-cli tkd decrypt \
  --mpk ./mpk.json \
  --sk-id ./alice_vault.sk.json \
  --ct ./vault.ct.json

# 2b. Or single-command convenience roundtrip:
./target/ci/rta-cli tkd derive \
  --key ./alice.json \
  --ct ./vault.ct.json

# 3. Public UTC Timelock (encrypt offline to a Unix timestamp; archive once via --public-tpk; anyone decrypts via /chain/timelock/utc/{secs}):
UNLOCK_UTC=$(($(date +%s) + 2))
./target/ci/rta-cli tkd timelock-encrypt \
  --mpk ./mpk.json \
  --unlock-utc "$UNLOCK_UTC" \
  --message "embargoed-release-secret" \
  --out ./timelock.ct.json
sleep 3
./target/ci/rta-cli tkd extract-key \
  --key ./alice.json \
  --mpk ./mpk.json \
  --scope-timelock-utc "$UNLOCK_UTC" \
  --public-tpk \
  --out ./timelock.sk.json
./target/ci/rta-cli tkd timelock-decrypt --mpk ./mpk.json --ct ./timelock.ct.json

# 4. PQ Randomness Beacon & Trusted Timestamp Authority (TSA):
./target/ci/rta-cli beacon get --out ./beacon_latest.json
./target/ci/rta-cli beacon verify --proof ./beacon_latest.json --domain "raffle-v1" --trusted-pk ./devnet.json
./target/ci/rta-cli beacon tsa --key ./alice.json --file ./vault.ct.json --out ./tsa_token.json
./target/ci/rta-cli verify timestamp-token --token ./tsa_token.json --file ./vault.ct.json --trusted-pk ./devnet.json
```

> With 27-bit modulus-switched coefficients, the compact ciphertext adds 36,560 bytes to the plaintext. Resharing preserves the master public key. Signers use the new epoch’s material for delivery.

Add `--async` to `extract-key` or `derive` to submit the paid request asynchronously and poll for the result.

### 5.4 Light-Client Account Proofs

`rta-cli verify account-proof` detects standalone JSON, multi-host JSON and binary CBOR. Use `--id` to fetch from a gateway or `--proof` to read a local file. Supply `--id` with a file to check the intended account. An exclusion requires `--id` and returns `exists: false` and `account: null`.

The standalone gateway returns a `V8StateProof`. The CLI checks the account record and Merkle path, recomputes the block state root and verifies finality. Obtain the consensus key digest independently, for example from a trusted genesis file. If the account changed after the last block, the gateway returns HTTP 409. Retry after the next block.

```bash
./target/ci/rta-cli verify account-proof --id "$ALICE_ID" --consensus-pk-digest "$PK_DIGEST"
```

Multi-host gateways return QMDB proofs. The CLI authenticates the Simplex header and checks the account key against its state root. It reads balances and credential counts from the verified record and ignores JSON display fields.

```bash
# Fetch CBOR and verify ML-DSA finality with an independently verified local roster
./target/ci/rta-cli verify account-proof --id "$ALICE_ID" --cbor --omit-pks --trusted-pk validators.json
# Request a proof covered by a cached landmark
./target/ci/rta-cli verify account-proof --id "$ALICE_ID" --known-landmark 7 --landmarks anchors.cbor --trusted-pk validators.json --wots-root "$WOTS_ROOT"
# Verify a proof with an inline STARK offline
./target/ci/rta-cli verify account-proof --proof account.cbor --id "$ALICE_ID" --wots-root "$WOTS_ROOT"
```

The gateway selects the finality proof according to landmark availability. `--landmarks` accepts independently trusted anchors or landmark records to verify. `--wots-root` supplies the 32-byte anchor bound to the validator count. Missing trust anchors cause a nonzero exit by default. Use `--allow-unpinned` only for diagnostics. Unpinned results are marked `UNPINNED` and an explicit pin mismatch still fails.

---

## 6. `rta-cli` & Passkey Account Reference

Global flags: `--url <URL>` (default `http://127.0.0.1:18880`) and `--format <json|cbor>` (`RTA_FORMAT` env var, `--json` / `--cbor` aliases; defaults to human-readable `json`, and rejects conflicting `--format` vs `.json`/`.cbor` file extensions). On Unix, key files are written atomically with `0600` permissions in isomorphic JSON or CBOR.

| Command               | Purpose                                            | Key arguments                                                                                        |
| :-------------------- | :------------------------------------------------- | :--------------------------------------------------------------------------------------------------- |
| `threshold`           | Submit or inspect Simplex threshold orders (`order` / `status`) | `order --file <f.json\|cbor>` (`--cbor-file` alias) or `status --call-id <id> [--validator-keys <json> --chain-id <id> --delivery-out <f> --aggregate-out <f>]` |
| `keygen`              | Create an `ML-DSA-65` or `ES256` key file          | `--alg mldsa65\|es256 --out <file> [--cred-id <id>] [--prefix/--suffix <pat>]` (explicit values required on all options) |
| `status`              | Chain height, monotonic wall-slot clock, consensus public key & P2P liveness | `[--url <url>] [--out <file>]`                                                            |
| `faucet`              | Local devnet account registration / top-up (node needs `--enable-faucet` / `--dev`; PoP attached automatically) | `--key <file> [--liquid <RTA>] [--bond <RTA>] [--gas <UNITS>] [--pq-lock]`         |
| `account`             | Inspect `RTA`/`Gas`/stake balances, registered credentials, `pq_lock`, nonce, and guardian state | `--key <file>` or `--id <22-b64url>` (`--id=-xxx` supported) `[--out <file>]`    |
| `vanity`              | Multi-threaded vanity `AccountId` mining with no private key | `--key <file>` or `--alg <alg> --pubkey <hex>`, with `--prefix/--suffix [--ignore-case] [--threads N]` (explicit values required on all options) |
| `blocks`              | Paginated finalized block summaries (incl. system-op kinds) | `[--from 0] [--limit 20]`                                                                   |
| `audit-smt`           | Export every certificate registry record and revocation date | `[--url <url>]`                                                                            |
| `reserve-votes`       | Inspect active L1 validator `gas_price_urta` votes & quorum median | `[--url <url>]`                                                                     |
| `genesis`             | Configure and check an unsealed genesis snapshot   | `set-target-gas`, `set-min-bonds`, `validate-mainnet`. See [Threshold Protocol 21](threshold-protocol-21.md#distributed-ceremonies-and-holder-processes) |
| `tx`                  | Passkey txs: `transfer`, `burn-gas`, `transfer-gas`, `set-reserve-rate`, `add-key`, `revoke-key`, `set-guardian`, `register-account`, `bond`, `unbond`, `bond-l2`, `unbond-l2`, `delegate`, `undelegate`, `redelegate`, `claim`, `claim-rewards`, `replenish-tkd`, `submit-tkd-dispute`, `register-l2-signer` | `--key <f> ... [--format json\|cbor]` (`burn-gas --gas <N> [--to <id>] [--max-rta <RTA>]`; `transfer-gas --to <id> --gas <N>`; `transfer --to <id> --amount <RTA>`; `set-reserve-rate --rate <RTA>`; `replenish-tkd` / `submit-tkd-dispute` / `register-l2-signer` take `--file <f.json\|cbor>`) |
| `iccsa`               | `register` / `rotate` / `get` / `revoke`           | See [§5.1](#51-ai-agent-pq-iccsa-credential-lifecycle)                                               |
| `mtc`                 | `tree-head` (`--cbor`) / `ca` / `cosigners` / `checkpoint` / `landmarks` | Only `tree-head` supports `--cbor` / `--format cbor`; the others return PEM, JSON, or C2SP `text/plain` |
| `mtc-verify`          | Clock-anchored 12-step IETF PLANTS verifier        | `--cert <pem> --ca <pem> --cosigners <json>` (or explicit `--allow-unpinned`)                         |
| `tkd`               | `verify-key` / `keygen-tpk` / `register-tpk` / `reserve-use` / `encrypt` / `extract-key` / `request-key` / `recover-key` / `decrypt` / `derive` / `timelock-encrypt` / `timelock-decrypt` | See [§5.3](#53-module-mp12-threshold-identity-encryption) and [PQ-TKD Guide](pq-tkd.md) (`--mpk` offline, `--tpk-id <hex> --tsk <f>` for registered handles) |
| `beacon`              | `landmarks` / `get` / `verify` / `tsa` / `tsa-get` / `verify-tsa` (PQ randomness beacon & TSA) | `landmarks --format cbor --trusted-pk validators.json [--out <f>]`, `get [--round R\|--height H] [--format cbor] [--known-landmark L]`, `verify --proof <f> [--landmarks <f>]`, `tsa --key <f> --file <f>`, `tsa-get --file <f> [--format cbor] [--known-landmark L]` |
| `gov`                 | G1 team voting, G2 protocol governance & G3 sealed voting | See [§8](#8-advanced-governance-organization--multi-host-workflows)                               |
| `ov-ev`               | Organization (`OV`/`EV`) claim creation, inspection & cert ordering | See [§8](#8-advanced-governance-organization--multi-host-workflows)                        |
| `pq-auth`               | `pq-auth vectors` public interoperability vector check | Never pass a private seed; see [§8](#8-advanced-governance-organization--multi-host-workflows)      |
| `verify`              | Offline cryptographic checks: `cert` / `mtc` / `account-proof` / `timestamp-token` | `--cert`/`--issuer`, `--cert --ca --cosigners`, `--id`/`--proof`, or `--token <f> [--file <f>] [--trusted-pk <f>]` |

> **Browser WebAuthn / platform Passkeys note**: `POST /chain/tx` verifies a standard RFC 9052 `COSE_Sign1` that directly wraps `SignedPasskeyTx::signing_digest()` (`external_aad = "RTA-COSE-TX-V5|" || chain_id || sender || nonce`). Native browser/platform WebAuthn assertions (`authenticatorData || SHA256(clientDataJSON)`) are supported through the PQ-Auth SDK layer (`@rootance/pq-auth`); direct chain-kernel WebAuthn assertion wrapping remains on the mainnet roadmap.

---

## 7. Persistence, Monitoring & Prototype Boundaries

### 7.1 `--data-dir` Layout

```text
<data-dir>/
├── devnet_keys.cbor      # 0600, atomic; 32-byte genesis seed + public CA/attestor metadata (NEVER for production!)
├── state.cbor            # atomic (.tmp + fsync + rename) RFC 8949 canonical CBOR full snapshot (version-guarded)
├── vaults/
│   ├── root/replica-*.cbor   # isolated 11-of-16 Root CA replica vaults (no private shares in gateway memory)
│   ├── ica/replica-*.cbor    # isolated 9-of-13 Issuing CA replica vaults + presignature slot shares
│   └── mirrors/mirror-*.cbor # isolated external MtcMirrorCosignerDaemon vaults + verified frontiers
└── wal/
    ├── replica-1.wal     # per-replica fsync'ed append-only tombstones (B:<bundle_id> / V:<tkd_session>)
    ├── ...
    └── replica-13.wal
```

- On restart the node reads `state.cbor` (strictly rejecting incompatible schema headers cleanly), restores the dual-track IETF PLANTS height-8 tiled logs and checkpoints, and validates `ct_mmb_root`, credential invariants and reward-pool conservation. Each Root/ICA replica and external Mirror Cosigner loads its isolated vault + `wal/replica-*.wal` (or 128-byte `fixed::Journal` in `rta-signer`) and **strictly rejects any replay or overwrite of a consumed `bundle_id` or `tkd_session_id`**, then refills fresh presignature bundles from `next_bundle_id` with the OS CSPRNG.
- Memory and disk are bounded: the latest 128 full blocks, 65,536 block summaries, 65,536 syscall receipts and 256 consensus signatures are kept in the single-host simulator, and the RPC anti-replay nonce window is `2^16`.
- The built-in HTTP client of `rta-cli` speaks plain `http://` only; behind a production `https://` reverse proxy use `curl` or a local TLS tunnel.

### 7.2 Prometheus Metrics (`GET /metrics`)

| Metric                                                                           | Type            | Meaning                                            |
| :------------------------------------------------------------------------------- | :-------------- | :------------------------------------------------- |
| `rta_block_height`                                                               | gauge           | Current finalized PoS-BFT block height (decoupled from 2 s wall-clock slots) |
| `rta_mtc_window_id`                                                              | gauge           | Current rolling dual-track MTC checkpoint window id |
| `rta_active_certificates` / `rta_revoked_certificates`                           | gauge           | Active / revoked certificate registry records (`O(1)`) |
| `rta_presig_bundles_available`                                                   | gauge           | Available `9-of-13` presignature bundles (refilled below 2) |
| `rta_presig_refills_total`                                                       | counter         | Presignature bundles refilled so far               |
| `rta_total_supply_urta` / `rta_active_stake_urta`                                | gauge           | Total supply / active bonded + delegated stake (`uRTA`) |
| `rta_cumulative_burned_urta`                                                     | counter         | Cumulative permanent burns (`uRTA`)                |
| `rta_gas_price_urta` / `rta_gas_mint_rate_urta`                                  | gauge           | Active quorum-gated `RTA→Gas` price (`uRTA` per `1 Gas`) |
| `rta_base_block_reward_urta` / `rta_gas_supply_total`                            | gauge           | Current smooth base slot reward (`uRTA`) / unconsumed network `Gas` |
| `rta_gas_minted_total` / `rta_gas_consumed_total`                                | counter         | Cumulative minted / consumed `Gas`                 |
| `rta_accounts_total` / `rta_http_requests_total`                                 | gauge / counter | On-chain accounts / HTTP requests                  |
| `rta_certs_issued_total` / `rta_certs_revoked_total` / `rta_tkd_derived_total` | counter         | Issuance / revocation / `TKD` derivation counts  |
| `rta_tkd_perturbation_slots_available`                                         | gauge           | Minimum available `PQ-TKD` perturbation slots across active replicas |

### 7.3 Three-Tier Maturity Status & Mainnet Roadmap

The current codebase cleanly distinguishes **three deployment & security tiers**:
1. **Single-host ACME simulator (`rta-core --serve --dev-single-host-direct-sign --dev`)**: requires `--dev` and runs Root (`11-of-16`), ICA (`9-of-13`), `PQ-TKD` (`9-of-13`) and external HTTP `MtcMirrorCosignerDaemon` services over isolated per-replica vaults (`vaults/{root,ica,mirrors}/`, zero private shares in gateway structs; all simulator keys derive from `genesis_seed`) on one machine for rapid local ACME / CLI integration testing.
2. **Multi-process BFT & Threshold stack (`crates/rta-node` + `crates/rta-mpc` + `crates/rta-zk`)**: runs independent `rta-validator` (Commonware `simplex` + attributable `ML-DSA-65` votes + four-pillar `StorageEngine`), `rta-signer` (`--ceremony` dealerless MPC DKG / `--worker` RFC 9106 `Argon2id` `64 MiB` encrypted vault unlocked via `0600` `--passphrase-file` + `128 B` `fixed::Journal` WAL + optimistic `PQ-TKD` with dispute-only `TkdExtractShareAir`) and stateless `rta-gateway` daemons over `X25519 + ML-KEM + ML-DSA` (`ML-KEM-768` / `ML-DSA-65`) PQ-hybrid P2P transport.
3. **Remaining Mainnet Launch Gates (Not Yet Production-Certified)**:
   - **External third-party cryptographic audit**: formal external review of the accountable `rta-mpc` Profile P2 circuit, Schur-complement Module-MP12 trapdoor DKG/reshare, and `KoalaBear` quintic-extension Plonky3 AIRs.
   - **HSMs, Multi-ASN MPIC & Public Root Stores (Track A)**: PKCS#11 / KMIP **FIPS 140-3 Level 3 HSM** ceremonies, multi-perspective (multi-ASN) DNS / HTTP / **CAA** corroboration (single resolver today), **`TLS-ALPN-01`**, and WebTrust / ETSI / CCADB audits.
   - **Operator-free `SystemOp` retirement, Guardian recovery & browser WebAuthn**: replacing operator-authorized gateway `SystemOp`s with signed validator/user transactions everywhere, adding time-locked guardian multisig recovery execution, native WebAuthn `authenticatorData || SHA256(clientDataJSON)` verification, and programmable Wasm/Move `PQ-TKD` access policies.

---

## 8. Advanced Governance, Organization & Multi-Host Workflows

### Per-source staking, redelegation & vesting

[Per-source stake accounting](verifiable-records-reference.md#stake-accounting) is active natively from genesis block 0. Each staking transaction costs `1 Gas` and takes decimal `RTA` amounts. `bond` and `unbond` manage L1 validator self-bond (`14-day` physical cooldown), `bond-l2` and `unbond-l2` manage L2 threshold signer self-bond (`28-day` physical cooldown), and `delegate` / `redelegate` enforce a signed `--max-commission-bps` ceiling (default: the validator's current commission) while moving delegated stake instantly among active L1 roster validators with original deposit dates preserved.

```bash
rta-cli tx bond-l2 --key key.json --amount 100
rta-cli tx unbond-l2 --key key.json --amount 1
rta-cli tx redelegate --key key.json --validator "$FROM" --to-validator "$TO" --amount 1 --max-commission-bps 1000
```

Inspect `stake` (and optional `vesting` / `spendable_liquid_urta`) on `rta-cli account` (`GET /chain/account/{id}`) for individual tranche deadlines and `l2_reward_active` status. `tx claim` releases matured tranches and `tx claim-rewards` withdraws accrued whole `uRTA` rewards (which remain spendable immediately even while principal is under a `VestingSchedule`).

### Restore signer rewards after missed duties

A signer that misses two consecutive on-chain duties stops earning until it proves that its key is online. The proof is signed by the vault key and expires with the current `StrongBeacon` round, about a minute. Stop any process using the vault, then run both commands together. Each `rta-signer` process opening a vault takes an exclusive file lock. On `SIGNER_VAULT_BUSY`, stop the current holder. The OS releases the lock at exit. Leave `.rta-signer.lock` in place. `OPERATOR` is the account that bonded and registered the seat, and `ENDPOINT` is the hint to publish for it.

```bash
rta-signer --register-l2 "$OPERATOR" --endpoint "$ENDPOINT" --chain-id "$CHAIN" \
  --validator-rpc "$VALIDATOR" --vault-dir "$VAULT" --passphrase-file "$PASS" > register.cbor &&
  rta-cli tx register-l2-signer --key operator.json --file register.cbor --url "$GATEWAY"
```

The same pair registers a new signer once its L2 bond is in place.

### G1 team voting

Use an isolated [chain with team voting enabled](verifiable-records-reference.md#transparent-team-governance) with funded accounts. This example uses Bash, a team key in `team.json`, its account ID in `TEAM`, and the chain ID and gateway in `CHAIN` and `URL`. The sample gives the owner one fixed vote and permits only signaling. Files containing rules, actions and proofs are canonical CBOR. The CLI uses the primary signing key. See the G2 section for detached signatures. For a proposal or veto that reads membership, supply `--projection projection.cbor --read-collections references.cbor`. The second canonical CBOR file contains an array of exact collection references, one per formal record key in projection slot order. Preserve that order even when several slots use one collection. `gov inspect` shows the original `grantVeto` for standing grants. Use fresh config proofs for cancellation.

```bash
rta-cli gov sample-config --ns "self:$TEAM" --out rules.cbor
rta-cli gov install --chain-id "$CHAIN" --url "$URL" --key team.json \
  --ns "self:$TEAM" --instance dao --config rules.cbor --vault-bond 100 --max-gas 200
```

After finality set `MIN` to a recent independently trusted height. Pin the chain with `validators.json`, or use `--consensus-pk-digest` for a standalone chain. Set `MEMO` to the 64 hex digits of the memo’s SHA3-256 digest. Use `--action action.cbor` for other authorized actions.

```bash
curl -fsS "$URL/chain/app/record/self:$TEAM/dao-config/616374697665/proof?format=cbor" -o config.cbor
rta-cli gov propose --ns "self:$TEAM" --instance dao --chain-id "$CHAIN" --url "$URL" \
  --config-proof config.cbor --trusted-pk validators.json --min-height "$MIN" \
  --key team.json --memo-sha3 "$MEMO" --deposit 10 --max-gas 100
```

For proposal 1, refresh both proofs after submission. Retry if their heights or roots differ. Inspect the entire action and deadlines before setting `ACTION` to the returned `actionDigest`. The memo and action have different digests.

```bash
curl -fsS "$URL/chain/app/record/self:$TEAM/dao-config/616374697665/proof?format=cbor" -o config.cbor
curl -fsS "$URL/chain/app/record/self:$TEAM/dao-proposals/0000000000000001/proof?format=cbor" -o proposal.cbor
gov_flags=(--ns "self:$TEAM" --instance dao --chain-id "$CHAIN" --url "$URL"
  --config-proof config.cbor --proposal-proof proposal.cbor --proposal 1
  --trusted-pk validators.json --min-height "$MIN")
rta-cli gov inspect "${gov_flags[@]}"
```

```bash
rta-cli gov vote "${gov_flags[@]}" --key team.json --expect-action "$ACTION" --choice yes --max-gas 1
```

Refresh the proofs and minimum height before each later operation. Use `gov execute` with the same proof flags, `--expect-action`, signing key and `--max-gas 5` after unlock. Before unlock a designated vetoer may use `gov veto` with `--max-gas 0`. After voting ends and the proposal is terminal, use `gov prune --ballot-keys <hex[,hex...]>` with those proof flags and zero fee. For a native vote choose `--role validator` or `--role delegator --validator <snapshot-id>`.

For rosters use `gov create-roster --instance members --slot 0 --vault-bond 100` before binding, then `gov member --member <id> --member-proof <cbor> --weight <n>` or `--remove` with the module config proof. Use `gov vault --table ballots --table-proof <collection-proof.cbor> --operation withdraw --amount <free-gas>` to drain the free vault for 1 Gas. The table proof is an APPC proof, the config proof is for its `active` record. Use `fund` to replenish it. Finish with `gov uninstall` as the team owner using the current config proof and `--max-gas 0`.

### G2 protocol operations

On a [protocol governance network](verifiable-records-reference.md#protocol-governance), use `--ns sys:gov --instance core`. Fetch the official config and proposal proofs under `/chain/app/record/sys:gov/config/616374697665/proof` and `/chain/app/record/sys:gov/proposals/<id_be64_hex>/proof`. Use the G1 inspection flow above with these two files. Supply the reviewed action digest for each decision. For `gov propose` provide a canonical `GovernanceAction::System` with `--action` and the appropriate `--deposit`. Use `gov vote --role validator` for L1 and `gov vote --role l2 --choice yes` or `no` for the separate chamber. The reviewer uses `gov review --decision endorse` or `veto`. After execution, use `gov complete-roster --roster map.cbor` or, for a team instance, `gov complete-rotation --credentials keys.cbor`.

For typed proposals, `gov propose-upgrade --spec upgrade.cbor --deposit 2000` takes the canonical upgrade spec. A council hotfix uses `--hotfix --deposit 0`. Use `gov propose-committee --slot ica --members roster.json --threshold 9 --source-epoch 4 --deposit 1000` with a JSON array of `[node_id, "account_id"]` pairs or a canonical CBOR map. Set `--ttl-ms` for a mandate shorter than the fourteen-day default. Both commands require the same chain, config proof, trust, height, key and fee flags as `gov propose`. The delivery aliases are `complete-dacme-roster --roster` and `complete-cred-rotation --creds`. For landmark-relative proofs add `--landmark record.cbor` with an independently pinned validator set or WOTS root.

To prepare an emergency restriction, use `gov restrict --restriction restriction.cbor` with config proof, pinned trust, key and debit cap. Add `--projection claims.cbor --nonce N --out tx.cbor` to save the signed transaction without broadcasting. Each participant independently checks the chain, action, participants, fee and nonce and pins the reviewed digest. Run `gov sign-approval --tx tx.cbor --chain-id "$CHAIN" --expect-digest "$DIGEST" --key member.json --out member.sig`. For an ML-DSA replacement use `gov sign-pop` with the same flags and zero-based `--index`. Repeat the original command without `--out`, adding `--approvals a.sig,b.sig` in projection order or `--pops first.sig,second.sig` in credential order. For other credential types supply the whole detached `--witness bundle.cbor`. Keep each signing key on its own device.

Set `TARGET` to an exact platform identifier in the release plan and `BINARY` to the local file. Refresh `MIN` independently to reject stale proofs. This command only verifies the artifact.

```bash
curl -fsS "$URL/chain/app/record/sys:gov/upgrade-plan/616374697665/proof?format=cbor" -o plan.cbor
rta-cli gov verify-binary --chain-id "$CHAIN" --trusted-pk validators.json \
  --min-height "$MIN" --proof plan.cbor --platform "$TARGET" --binary "$BINARY"
```

### G3 sealed voting

Use an isolated [network with sealed voting enabled](verifiable-records-reference.md#sealed-voting). The procedure below uses the pinned G1/G2 proof arguments. Refresh proofs together before each step. `CONFIG` and `PROPOSAL` are the CBOR config and proposal proofs. `ID` and `ACTION` are the inspected proposal ID and action digest. `PIN` is the local validator set, `MIN` an independently chosen minimum height, and `MPK` the verified public key file for the proposed master.

1. For a team, create rules with `gov sample-config --sealed` and install them. For Class 2 or 3, use the existing protocol instance. Add `--sealed --master-key-id "$K" --unlock-utc "$END" --slots 64 --reveal-ms 86400000` to the proposal command. Set the debit limit high enough for storage, fee, deposit and a further 50 Gas. Use `gov inspect` to check the approved master, exact cutoff, mirrors and archive state key.
2. Build `mirrors.cbor` as a [record projection](api-reference.md#g3-sealed-voting) with just two co-signer claims in strictly increasing account order. Prepare the vote locally. Keep the terminal and shell history private. The CLI generates the salt and saves an encrypted envelope and the signed transaction. Do not broadcast yet.
3. Send identical copies to both mirror operators over your chosen channels. Each operator independently reviews the transaction digest, proposal, location and retention deadline, runs the signing command with their own key and returns the raw signature. The CLI syncs and verifies the stored file before signing. Keep the actual envelope at each mirror through `retain_until_ms`. Run `gov audit-mirror` with the same proof, directory and digest arguments to verify the copy without writing. A failed local check calls for repair and evidence collection.
4. Submit exactly the prepared transaction with the two signatures in projection order. At cutoff, fetch `/chain/state/proof/$ARCHIVE_KEY` as CBOR at the common finalized root. If absent, the proposer uses `gov request-pulse`. Wait for confirmed inclusion before revealing. Any funded account may relay an opening with the formal ballot proof and the original envelope. Refresh the proofs, call `gov execute` at reveal end, and again after any delay.

The following Bash example uses an L1 validator. Set `NONCE` to its next transaction nonce. Supply `DIGEST` from the independently checked vote transaction. Use each mirror's own directory and key when running its commands.

```bash
trust=(--chain-id "$CHAIN" --trusted-pk "$PIN" --min-height "$MIN" --proposal-proof "$PROPOSAL")
proposal=(--ns sys:gov --instance core --config-proof "$CONFIG" --proposal "$ID" --expect-action "$ACTION")
rta-cli gov vote "${trust[@]}" "${proposal[@]}" --sealed --role validator --choice yes \
  --projection mirrors.cbor --mpk "$MPK" --ciphertext vote-envelope.cbor --out vote.cbor \
  --key voter.json --nonce "$NONCE" --max-gas 1

prepared=(--tx vote.cbor --expect-digest "$DIGEST")
rta-cli gov sign-approval "${trust[@]}" "${prepared[@]}" --key mirror.json \
  --mirror-dir "$STORE" --ciphertext vote-envelope.cbor --out mirror.sig
rta-cli gov audit-mirror "${trust[@]}" "${prepared[@]}" --mirror-dir "$STORE"
rta-cli gov submit-sealed "${trust[@]}" "${prepared[@]}" --url "$URL" --approvals first.sig,second.sig

rta-cli gov request-pulse "${trust[@]}" "${proposal[@]}" --url "$URL" --key proposer.json \
  --archive-proof absence.cbor --max-gas 50
rta-cli gov reveal "${trust[@]}" "${proposal[@]}" --url "$URL" --key relay.json --max-gas 0 \
  --voter "$VOTER" --role validator --ballot-proof ballot.cbor --archive-proof inclusion.cbor \
  --auto-decrypt-from-beacon --mpk "$MPK" --ciphertext vote-envelope.cbor
```

### Verifying a threshold order

Submit a signed order with `rta-cli threshold order --file order.json --url URL` (or `--cbor-file order.cbor` with `--format cbor`). The CLI checks all arguments before contacting the gateway. It accepts one order file and one optional URL. Use `--aggregate-out`, `--delivery-out` and verification options with `threshold status`.

Run `rta-cli threshold status --call-id 1 --url URL --chain-id CHAIN --validator-keys keys.json` with a trusted JSON or CBOR validator roster. Zero-dependency `rta-cli` verifies finality (`Landmark`, `Stark`, or `Mldsa65`) and QMDB state proofs directly in-process without needing an external `rta-validator` binary. Without pinned keys the CLI marks results unverified. The proof establishes inclusion at the returned height, with no guarantee of freshness. Use `RTA_VALIDATOR_SEED` for a deployed validator. The `--key-seed` option requires `--dev`.

### Organization test certificates

On an explicitly configured chain, the RA uses `rta-cli ov-ev create-claims` and `claim-prepare`. The subscriber reviews the exact transaction ID and fields with `claim-inspect` before using `claim-cosign`. After submission and finality, use `claim-verify` with the two record proofs at one head. Submit a signed CSR-derived order with `request-cert`. Its signed spending limit defaults to the live next-block quote. Pass `--max-gas` to accept a higher price under congestion. See the [commands](../crates/rta-cli/README.md#organization-test-orders) and [authorization requirements](verifiable-records-reference.md#organization-claims-and-issuance).

### PQ-Auth on a test chain

Run `rta-cli pq-auth vectors` to compare public test outputs with the [browser](../sdks/ts/README.md), [Swift](../sdks/swift/README.md) and [Rust](../sdks/rust/README.md) SDKs. Never supply a private seed to this command. Before enrolling, pin the portal schedule and verify the current release. Budget for storage bonds and one extraction per new root or independent site. Keep a backup of off-chain ciphertext. Set up [PQ-Auth](verifiable-records-reference.md#pq-auth-device-login-and-recovery) guardians and site recovery before losing a device. Check the finalized request ID and veto an unexpected replacement within 48 hours.

### Multi-master & Simplex `PQ-TKD` extraction

For [guarded key extraction](verifiable-records-reference.md#guarded-key-extraction), use `tkd verify-key --app-use encrypt` to authenticate the active identity master and directory. Save `--out` and `--record-out` to distinct files. Encrypt with `--chain-id`, `--mpk`, `--master-record`, `--envelope` and `--scope-app`. Recheck the original master ID with `--app-use extract` before submitting `tkd request-key --app-envelope <file> --app-read-deps <hex,...>`. Supply formal state keys in guard slot order and omit the list when empty.

Use `threshold status --delivery-out delivery.json` (or `delivery.cbor` with `--format cbor`) to save the verified delivery proof. After rotation, `tkd recover-key --delivery delivery.json` uses the original execution epoch directly in `rta-cli`. Supply `--validator-keys`, `--chain-id` and `--call-id` for both steps. Supply `--master-record` even for exact-second UTC encryption to check coverage before writing the ciphertext.

For a private scope, retain the secret half of the transport keypair created by `tkd keygen-tpk` and send only the public half. Under the activated policy you can register the public half once with `tkd register-tpk --key <f> --tpk <tpk.cbor> [--periods 1..12]` (30-day periods). After finalization, pass the printed handle as `--tpk-id <hex>` to `request-key` (on standalone `extract-key` / `derive`, pairing `--tpk-id` also requires a typed scope and the matching `--tsk <tsk.cbor>`). `tkd reserve-use --key <f> --master-key-id <hex> [--periods 1..36] [--from-recovery]` reserves a five-attempt slot for your next private extraction under that master. See the [API reference](api-reference.md) for limits.

On Simplex, `POST /pki/tkd/derive` accepts **both** JSON (the `rta-cli tkd request-key` default) and canonical CBOR (`--format cbor`). The standalone server accepts ACME JWS for the genesis key and returns a directory exclusion proof if there are no registered keys. For a public UTC lock, supply `--scope-timelock-utc` and `--public-tpk`; after delivery, `timelock-decrypt` uses the envelope's master and second to retrieve the public key. See [PQ-TKD commands and proof verification](pq-tkd.md) and [Threshold Protocol 21](threshold-protocol-21.md#issuer-driver) for operator driver flags (`--issuer-jobs`, `tx replenish-tkd`).

The driver reports accepted submissions before finality. A pending handover can temporarily delay extraction. Keep the original key ID and check the finalized order before retrying. Operators should follow the [recovery and custody instructions](threshold-protocol-21.md).
