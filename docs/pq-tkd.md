# `PQ-TKD`: Post-Quantum Threshold Key Derivation & Offline Encryption

> **Language**: English | [简体中文](pq-tkd.zh-CN.md) · **Related**: [Master Key Custody Explained](master-key-custody-explained.md) · [Whitepaper](whitepaper.md) · [Threshold ML-DSA Guide](threshold-mldsa65.md) · [MTC Certificates Guide](merkle-tree-certificates.md) · [Trusted Time & Beacon Guide](trusted-time-and-randomness-beacon.md) · [Protocol Blueprint](blueprint.md) · [AccountId Spec](account-id-design.md) · [User Guide](user-guide.md)

This guide introduces **`PQ-TKD`** (*Post-Quantum Threshold Key Derivation*), Rootance's decentralized key-derivation and offline Identity-Based Encryption (`IBE`) subsystem. It is written for application developers and general technical readers who want to understand what `PQ-TKD` unlocks, how it stays private even from the nodes running it, and how to use it in real applications.

---

## 1. The Developer's Key-Management Dilemma

Suppose you are building an encrypted cloud vault, an autonomous AI agent secret store, a cross-device password manager, or a sealed-bid auction. Today you face an uncomfortable trade-off:

- **Option A — Centralized Cloud KMS (AWS KMS, GCP KMS, hosted Vault)**: You get programmable access policies and account recovery, **but one cloud provider holds the master secret** and represents a single point of breach, outage, or compulsion.
- **Option B — Pure Local Seed Phrase**: You eliminate central custodians, **but**:
  1. You cannot encrypt data *to* a domain, service, or user before they generate and publish a public key;
  2. Losing a local device without backing up raw keys elsewhere means permanent data loss;
  3. You cannot build **trustless time-lock encryption** ("encrypt a payload today that becomes decryptable at block height `500,000` even if the sender disappears").

**`PQ-TKD` provides a third path**:

- Each registered master has its own public key, threshold trapdoor shares and lifetime extraction budget. Senders select an authenticated key that covers the intended scope.
- A sender with the MPK and identity encrypts offline, including before the recipient has obtained an identity key. This requires zero network RPCs or client proof.
- A receiver makes one authorized extraction request. The holders run oblivious SampleG and encrypt their contributions under the receiver’s transport key. Private delivery relies on the transport and threshold security assumptions. A disputed output can be checked against the signer’s committed digest.
- After verifying the identity key, the receiver can reuse it for ciphertexts under that master, chain and identity. Section 5 reports the measured encryption, decryption and extraction costs.

---

## 2. Authorization scopes (`TkdIdentityScope`)

`TkdIdentityScope` defines the following scopes. Application extraction requires a separate genesis opt-in.

| Scope Variant | Canonical Identity Prefix | Who Can Encrypt? | Who Can Extract the Decryption Key? | Everyday Use Cases |
| :--- | :--- | :--- | :--- | :--- |
| **`AccountPrivate`** | `"chain:<chain_id>\|self:<AccountId>"` + `sub_identity` | Anyone offline with `MPK` (usually the account owner across devices) | **Only `owner`**, proven via a Passkey (`COSE_Sign1`) or account transaction (including after guardian social recovery) | Passkey-recoverable app vaults, cross-device E2EE database keys, deterministic agent sub-keys |
| **`VerifiedDomain`** | `"chain:<chain_id>\|dacme:<identity_uri>"` | Anyone offline with `MPK` knowing the target domain or agent URI | **Only the account proving live `dACME` DNS / `IdentityRegistry` ownership** of that domain or URI | Bootstrapping secrets to a server or AI agent (`agent://...`, `https://...`) before its first boot |
| **`TimeLock`** | `"chain:<chain_id>\|timelock:<unlock_height>"` + `sub_identity` | Anyone offline with `MPK` | **Nobody** before `height < unlock_height`; **anyone permissionlessly** once `height >= unlock_height` | Height-locked sealed-bid auctions, scheduled disclosures, dead-man switches |
| **`TimeLockUnixSec`** | `"chain:<chain_id>\|timelock-utc:<secs>"` (default sub-identity `"public"`) | Anyone offline with `MPK` for any future Unix UTC timestamp | **Nobody** before BFT finalized clock reaches `unlock_unix_secs * 1000` (`HTTP 425 Too Early`); **anyone permissionlessly** thereafter (first `--public-tpk` extraction writes once on-chain as a `26,880 B` 20-bit packed lattice payload; `GET /chain/timelock/utc/{secs}` includes the `StateProofEnvelope` in both JSON and CBOR, serving standalone JSON with `max-age=60` + `Vary: Accept`, standalone CBOR with `max-age=31536000, immutable`, and multi-host gateway responses as `immutable` in both formats) | Post-quantum `tlock`, embargoed CVE/press releases, sealed governance ballots, UTC-scheduled decryption |
| **`AppStateGuarded`** | `chain:<chain_id>\|app:self:<AccountId>:<slug>:<instance>:<policy>` | Senders with the verified active identity MPK | Callers authorized by the [collection read guard](verifiable-records-reference.md#guarded-key-extraction) using Simplex and private transport | Team documents |
| **`BeaconRound`** | `"chain:<chain_id>\|beacon-round:<round>"` (default sub-identity `"seed"`) | Certified L1 validators submitting encrypted 32 B entropy seeds | **Consensus-only automatic round settlement** using a deterministic public transport keypair; direct user transactions are rejected (`TKD_RESERVED_BEACON_SCOPE`) | Subset-invariant post-quantum randomness beacon (`StrongBeacon`) |

An account URI in `VerifiedDomain` uses `rta://<AccountId>/...` and requires the named account. Changing the case of the Base64URL ID or path changes the derivation input.

The [team voting tables](verifiable-records-reference.md#transparent-team-governance) and permanent rosters cannot be used as guarded derivation targets or dependencies. A public signaling result contains no decryption grant.

With [protocol governance](verifiable-records-reference.md#protocol-governance), a formal proposal row can serve as a read dependency for a named active master in the same team. Only an executed scoped grant authorizes its explicit subject and slash-delimited prefix. Cancellation and emergency pause are checked again before release. Ordinary signals, ballots and member tables never grant access.

[Sealed voting](verifiable-records-reference.md#sealed-voting) uses an active named UTC master, a fixed-size plaintext and the ordinary public identity. The verifier binds the exact master ID and cutoff and checks the recovered opening against the ballot commitment. A public key for another master at that second cannot substitute.

---

The [organization test registry](verifiable-records-reference.md#genesis-registry-and-fixed-template) reserves `chain:<chain_id>|app:sys:ra:audit-access:2:1` for audit grants. It requires a named identity master and an exact RA slug in the first component.

A [PQ-Auth](verifiable-records-reference.md#pq-auth-device-login-and-recovery) vault uses the owner’s `AccountPrivate` scope. Authenticate the identity directory for new encryption. Keep the master ID, typed header and full ciphertext. A replacement device submits a fresh inline transport public key for the original master after verifying its envelope. Repeated valid extractions recover the same sealed plaintext even if the extracted key bytes differ.

## 3. Intuition: How Lattice Trapdoor IBE & Blinded Extraction Work

You do not need deep lattice theory to grasp the four moving parts behind `PQ-TKD`.

```mermaid
sequenceDiagram
    participant S as "Sender (100% Offline)"
    participant C as "Rootance L1 Consensus"
    participant K as "t-of-n rta-signer Committee"
    participant R as "Receiver (Client)"

    Note over S: Has public MPK = (rho_A, B)
    S->>S: "1. Hash (scope, identity) -> target u_id"
    S->>R: "Send FO-IBE Ciphertext (Offline, 0 RPC)"

    Note over R: Wants reusable key sk_id
    R->>R: "2. Generate ephemeral RLWE-2048 (tpk, tsk)"
    R->>C: "DeriveTkdIdentityKey (scope, sub_id, tpk)"
    C->>K: "Finalized authorization order"
    K->>K: "3. Oblivious SampleG + blinded share under tpk (0 STARK happy path; 58-Q STARK on dispute)"
    K->>R: "AggregatedEncryptedTkdShare + verified receipt"
    R->>R: "4. Unblind with tsk & check [A_0 | B] sk_id == u_id (mod Q)"
    R->>R: "5. Verify and decrypt ciphertexts locally"
```

### 3.1 The Lattice Lock: Easy to Check, Hard to Invert Without the Trapdoor

Arithmetic runs over degree-256 polynomials modulo the 30-bit NTT-friendly prime $Q = 2^{30} - 2^{18} + 1 = 1{,}073{,}479{,}681$ ($R_Q = \mathbb{Z}_Q[X]/(X^{256}+1)$).

1. **Master Public Key (`MPK = (rho_A, B)`)**: Defines a public lattice matrix $[A_0 \mid B]$ of dimensions $6 \times 42$ (`k = 6, m_0 = 12, m_1 = 30`).
2. **Identity Target ($\mathbf{u}_{\mathsf{id}}$)**: Any scoped identity string hashes deterministically via `SHAKE256` into a 6-polynomial target vector $\mathbf{u}_{\mathsf{id}} \in R_Q^6$.
3. **Identity Secret Key ($\mathbf{sk}_{\mathsf{id}}$)**: A *short* 42-polynomial vector (calibrated to $\sigma_{\text{pre}} = 64{,}000$, with every coefficient bounded by $\|\mathbf{sk}_{\mathsf{id}}\|_\infty \le \beta_{\text{sk}} = 480{,}000$ ($7.5\sigma$) and $\|\mathbf{sk}_{\mathsf{id}}\|_2^2 \le 48{,}850{,}000{,}000{,}000$) satisfying:
   $$[A_0 \mid B] \cdot \mathbf{sk}_{\mathsf{id}} \equiv \mathbf{u}_{\mathsf{id}} \pmod Q$$

The committee jointly samples a short preimage using shares of the Micciancio–Peikert (Module-MP12) trapdoor. The Core-SVP figures in Section 5 are parameter estimates under a specified cost model. Protocol confidentiality also depends on sampling, transport, composition and usage assumptions.

### 3.2 Offline Sender Encryption

Because $\mathbf{u}_{\mathsf{id}}$ can be computed from the identity string alone, a sender never talks to the blockchain to encrypt:

- The sender encapsulates a 256-bit symmetric key to the MPK and identity using a Dual-Regev construction with Fujisaki–Okamoto (FO) re-encryption, then encrypts the payload with authenticated encryption.
- The receiver checks the FO re-encryption and authentication tag before releasing plaintext. A full adaptive chosen-ciphertext security proof for this instantiation remains open.
- For batch trial decryption, pass candidate keys from a single master. The scope and any nonempty recipient identity must match. Ordinary ciphertexts may omit the identity. Registered beacon seeds must retain their public routing fields. The Rust API returns the index and plaintext only for a unique match.
- The compact ciphertext adds 36,560 bytes to the plaintext. A 64-byte plaintext occupies 36,624 bytes. After the initial key envelope, the symmetric ratchet uses 80 bytes for a subsequent 64-byte message.

### 3.3 Optimistic 1-Round Blinded Extraction & Dispute-Only `KoalaBear` STARK

If signers simply returned their partial shares of $\mathbf{sk}_{\mathsf{id}}$ in plaintext over the network, any validator or gateway relaying the response could assemble $\mathbf{sk}_{\mathsf{id}}$ and read the user's messages!

Rootance prevents this using **dense-ternary Ring-LWE transport blinding + optimistic algebraic verification**:

1. **Ephemeral Dense-Ternary Ring-LWE Transport Key (`tpk`, `tsk`)**: Before requesting extraction, the client generates a fresh post-quantum transport keypair over the degree-2048 polynomial ring $\mathbb{Z}_Q[Y]/(Y^{2048}+1)$ with dense ternary secrets ($P(\pm 1) = 7/64$, `188.3-bit` classical / `170.9-bit` quantum Core-SVP, `> 539-bit` quantum ISD). Eight degree-256 polynomials pack cleanly into a single degree-2048 polynomial.
2. **Active-Secure Oblivious `SampleG` & Optimistic Blinded Share (`0` Happy-Path STARKs)**: Each signer verifies that L1 finalized the bounded pre-authorized request and that the assigned perturbation slot lies within committee capacity (replenishable via on-chain pool refill). Signers then execute an active-secure **oblivious `SampleG`** protocol (`sample_g_draws = 1`, $\sigma_G = 150$, never revealing per-slot `SampleG` draws or trapdoor correlations), draw fresh per-slot random masking polynomials, and encrypt their partial lattice share directly under `tpk`. On the normal optimistic path, **zero STARK proofs are generated**; if a private-`tpk` delivery is challenged on-chain, a 58-query Proven Johnson-Bound `KoalaBear` dispute STARK verifies each signer's contribution against witness-certified per-signer digests (slashing invalid or equivocated shares while preserving Protocol 21's non-slashing silence rule).
3. **Homomorphic Aggregation**: Because Ring-LWE ciphertexts are additively homomorphic modulo $Q$, the encrypted shares combine cleanly into one compact `AggregatedEncryptedTkdShare`: `8` packed `u` polynomials (28-bit modulus-switched, `7,168 B`) + `84` packed `v` polynomials (23-bit modulus-switched, `61,824 B`) = **`68,992 B`** total (`-21.9%` vs. uncompressed 30-bit shares, while single-replica dispute shares stay exact 30-bit).

For public beacons and UTC timelocks, the chain ID, canonical scope and identity determine the transport keypair. Nodes cache up to 64 public pairs and reuse their transformed polynomials. Randomly generated client transport keys stay outside this cache. Every recovered identity key still undergoes the full algebraic check.

### 3.4 Local Identity-Key Verification and Offline Decryption

When the receiver downloads the aggregated ciphertext and decrypts it locally with `tsk` to obtain $\mathbf{sk}_{\mathsf{id}}$, **the client does not have to trust the gateway or aggregator at all**. It immediately checks exact algebraic and Euclidean/infinity norm bounds in microseconds:

1. **Exact algebraic match**: $[A_0 \mid B] \cdot \mathbf{sk}_{\mathsf{id}} \equiv \mathbf{u}_{\mathsf{id}} \pmod Q$
2. **Calibrated norm bounds**: $\|\mathbf{sk}_{\mathsf{id}}\|_\infty \le 480{,}000$ ($7.5\sigma$) and Euclidean norm $\|\mathbf{sk}_{\mathsf{id}}\|_2^2 \le 48{,}850{,}000{,}000{,}000$ (`TKD_MAX_SK_L2_SQ`)

After verification the key is reusable offline for the same MPK, chain and identity. Each ciphertext still requires FO re-encryption and authentication checks. Section 7 discusses failure probabilities and parameter assumptions. For public broadcast scopes (`BeaconRound` and public `TimeLockUnixSec` archival), `derive_public_transport_keypair(chain_id, scope, identity)` deterministically derives `(tpk_pub, tsk_pub)` from public inputs so every L1 node can unblind and verify the exact same `AggregatedEncryptedTkdShare` without modifying any L2 `rta-signer` vault or `TkdExtractShareAir` circuit, and `PackedTkdIdentityKeyV3` packs the 42-polynomial key in 20-bit offset-binary (`26,880 B` raw lattice payload).

---

## 4. Committee Rotation, Multi-Master Directory & Long-Lived Time-Locks

Resharing preserves a master's encryption material while replacing committee shares. Until archival, an opening also depends on the original master's extraction status, available signers, remaining budget, and physical slots. On signed Simplex chains with the registered-Beacon genesis policy, an ephemeral batch takes precedence for randomness rounds; an uncovered round uses the active registered beacon master covering that round (or `K₀` in a directory gap), and the single-host simulator uses `K₀`.

Key lifecycle guarantees in Rootance:

- **MPK-Invariant Resharing**: Committee resharing supports arbitrary dynamic `t-of-n` → `t'-of-n'` rosters while keeping **`MPK = (rho_A, B)` bit-for-bit identical**. Every active master with remaining maintenance and lifetime budget must publish a verified handover self-test extraction before rotation completes.
- **Lifetime Extraction Budget**: Protocol 21 enforces **1,048,576 authorizations per master over its lifetime**. Neither pool replenishment nor resharing resets cumulative usage.
- **Bounded On-Chain Multi-Master Directory & 30-Year Time-Locks**: To decouple long-horizon time-locks and high-volume identity traffic from one master's `2^20` ceiling, L1 maintains up to **16 live masters** sharing genesis `rho_A`, supporting quorum-signed registration, lifecycle transitions (`Active -> ExtractOnly -> Retired`), and atomic cross-epoch batch handovers. Long-horizon UTC masters support up to **30-year** tiered public time-lock pulses (`600 s` <1y, `3,600 s` 1–5y, `86,400 s` 5–30y) with pooled retry holds, key-scoped archives, and offline directory verification (`rta-cli tkd verify-key`). Periodic `StrongBeacon` rounds can run on dedicated ephemeral threshold RLWE-PKE batches consuming **0** MP12 trapdoor authorizations.
- **Registered Transport Keys & Targeted Reservations**: Clients can preregister reusable transport public keys (`register-tpk`, `1..=12` 30-day periods; capped at **`1,024` global** and **`16` per account** active entries) and reserve targeted extraction windows (`reserve-use`, `1..=36` periods for exact-second UTC timelocks; up to **`8` slots per `(master, account)`**), with expired entries reclaimed incrementally per block.
- **Committee Fault Thresholds & Offline Verification**: L1, DKG, resharing, and refill require `4 <= n <= 31`, `2f + 1 <= t <= n - f`, and `t <= 21` (`f = floor((n-1)/3)`), covering the full BFT fault budget `f` during online `SampleG`. Note the passive vault confidentiality boundary: compromising **`f + 1` local encrypted signer vaults** (`5` vaults in `9-of-13`, below the `t = 9` online release quorum) suffices to reconstruct offline preprocessing masks. During setup and refill ceremonies, dealers verify bounded norms and anchor openings in batches of up to 22 slots (using 30-query ceremony STARKs), while online extraction remains proof-free unless disputed (using 58-query dispute STARKs).
- **Online Prepared Extraction**: When idle and connected to validators, signers can prepare 8 identity-independent slots at a time (up to 32 warm in RAM), allowing any threshold-size subset of the preparing roster to finish online `SampleG` in **≤ 20 exchanges** plus one final digest confirmation. Cold starts or roster changes fall back to online generation.

Low-level ceremony equations, CBOR key assignments, domain-separation tags, and replenishment operator procedures are documented in [Threshold Protocol 21 (`#pool-replenish`)](threshold-protocol-21.md#pool-replenish) and the [API Reference](api-reference.md).

## 5. Key Parameters & Performance Summary

| Parameter / Metric | Value in Rootance | Notes |
| :--- | :--- | :--- |
| **Lattice Construction** | Module-MP12 Gadget Trapdoor + Dual-Regev FO-IBE | Ring $R_Q = \mathbb{Z}_Q[X]/(X^{256}+1)$, $Q = 2^{30}-2^{18}+1 < p_{\text{KB}}$ |
| **Dimensions & Bounds** | $(k, m_0, m_1) = (6, 12, 30)$, $b=64, \ell=5$ | $\mathbf{sk}_{\mathsf{id}} = 42$ polys (`26,880 B` 20-bit packed payload) · `68,992 B` aggregated 28/23-bit transport share · $\sigma_G = 150, \sigma_{\text{pre}} = 64{,}000, \beta_{\text{sk}} = 480{,}000$ |
| **Lattice Security (Core-SVP)** | `148.0b` / `134.4b` MPK & FO-IBE · `188.3b` / `170.9b` dense `tpk` | Master public key, FO-IBE ciphertext & dense ternary `RLWE-2048` transport blinding |
| **Offline encryption / decryption** | **51.64 / 59.36 µs** | 64-byte message, warm validated MPK, M1 Pro, repository test profile. Median of 15 batch means with 256 operations each. [Archived timings](research/pq-tkd/README.md#published-measurements) |
| **Dispute Proof (`TkdExtractShareAir`)** | `112 cols × 4,096 rows` (`KoalaBear` deg-5, `58` FRI queries) | `0` STARKs on optimistic happy path; **`131.70-bit` Proven Johnson-Bound** (`134.12-bit` conjectured) on dispute |
| **Extraction and usage** | Bounded per-order authorization quota on-chain. | Each master permits up to 2²⁰ authorizations. Local decryption consumes none. |

### 9-of-13 extraction benchmark

Four fresh processes each measured two local 9/13 orders, balancing the order of simulated RTTs. From preparation completion to client recovery, medians were **213.1 ms** at 2 ms RTT and **469.9 ms** at 10 ms RTT, both over 25 rounds. Including each order’s preparation, medians were 5.205 s and 5.692 s. The timer excludes actual network transport, storage and finality. [Archived stage timings](research/pq-tkd/README.md#published-measurements)

A full repeat at the final CLI revision `34b18993a7bd` measured 51.94 / 59.69 µs for warm 64 B encryption/decryption and 372.6 / 648.7 ms through client recovery at 2 / 10 ms simulated RTT. [Archived repeat](research/pq-tkd/README.md#published-measurements)

The historical figures below are medians of three interleaved release runs on one Apple Silicon host. One delay was injected per synchronized exchange. Timing covers sampling, nine signed contributions, one witness aggregation and client decryption. The baseline relayed signed full rounds. The new path routed only the intended ciphertext. In-process channels exclude finality, validator requests, disk, TCP setup, bandwidth limits and the final Mesh confirmation.

| Simulated RTT | Baseline, 155 rounds | Prepared, 25 rounds | Online speedup | Including preparation |
| --- | ---: | ---: | ---: | ---: |
| 2 ms | 6.761 s | 207 ms | 32.7× | 4.768 s |
| 10 ms | 8.538 s | 468 ms | 18.2× | 4.926 s |

Each preparation is consumed once. Sustained throughput depends on how quickly holders can replace it. In a separate 3-of-5 single-slot test using the optimized test profile, replenishment took 72.80 s with factor recomputation and 3.71 s with reuse (one observation per path after reopening the vault). Run the current extraction and refill measurements separately.

```sh
CARGO_BUILD_JOBS=2 RAYON_NUM_THREADS=2 cargo test -p rta-core --lib sample_g_order_latency -- --ignored --test-threads=1 --nocapture
CARGO_BUILD_JOBS=2 RAYON_NUM_THREADS=2 cargo test -p rta-mpc --lib cached_epoch_factor_refills -- --test-threads=1 --nocapture
```

---

## 6. Hands-On CLI Walkthrough & Multi-Master Workflows

You can test the entire offline-encrypt → blinded-derive → local-decrypt loop against a local `rta-core` simulator in under a minute (using 16 GB RAM-safe `--profile ci` binaries):

```bash
# 0. Build fast CI-profile binaries
cargo build --profile ci -p rta-core -p rta-cli

# 1. Start a local development node in Terminal 1 (default HTTP port 18880)
./target/ci/rta-core --serve --dev-single-host-direct-sign --dev --data-dir /tmp/rta-dev

# 2. Create and register a post-quantum ML-DSA-65 devnet account in Terminal 2
./target/ci/rta-cli keygen --alg mldsa65 --out /tmp/alice.json
./target/ci/rta-cli faucet --key /tmp/alice.json --pq-lock

# 3. Save the network's Master Public Key (MPK) once, then encrypt 100% OFFLINE!
ALICE_ID=$(python3 -c 'import json; print(json.load(open("/tmp/alice.json"))["account_id"])')
curl -s http://127.0.0.1:18880/pki/tkd/mpk -o /tmp/mpk.json

./target/ci/rta-cli tkd encrypt \
  --mpk /tmp/mpk.json \
  --scope-account "$ALICE_ID" \
  --suffix "vault/notes" \
  --message "Post-quantum offline secret!" \
  --out /tmp/cipher.json

# 4. Generate an ephemeral RLWE-2048 transport keypair & extract + self-verify sk_id once (pure JSON default; pass `--format cbor` with `.cbor` files for pure CBOR)
./target/ci/rta-cli tkd keygen-tpk --out-tpk /tmp/tpk.json --out-tsk /tmp/tsk.json
./target/ci/rta-cli tkd extract-key \
  --key /tmp/alice.json \
  --mpk /tmp/mpk.json \
  --scope-account "$ALICE_ID" \
  --suffix "vault/notes" \
  --tpk /tmp/tpk.json \
  --tsk /tmp/tsk.json \
  --out /tmp/sk_id.json

# 5. Decrypt locally using the verified identity key.
./target/ci/rta-cli tkd decrypt \
  --mpk /tmp/mpk.json \
  --sk-id /tmp/sk_id.json \
  --ct /tmp/cipher.json

# 6. Post-Quantum UTC Public Timelock (pure CBOR `--format cbor` + `0x51` typed `--envelope` example)
curl -s -H "Accept: application/cbor" http://127.0.0.1:18880/pki/tkd/mpk -o /tmp/mpk.cbor
./target/ci/rta-cli keygen --format cbor --alg mldsa65 --out /tmp/alice.cbor
./target/ci/rta-cli faucet --format cbor --key /tmp/alice.cbor --pq-lock
UNLOCK_UTC=$(($(date +%s) + 2))
./target/ci/rta-cli tkd timelock-encrypt --format cbor \
  --mpk /tmp/mpk.cbor \
  --chain-id rta-sovereign-devnet-5 \
  --unlock-utc "$UNLOCK_UTC" \
  --message "Embargoed post-quantum advisory!" \
  --envelope --out /tmp/timelock_ct.cbor
sleep 3
./target/ci/rta-cli tkd extract-key --format cbor \
  --key /tmp/alice.cbor \
  --mpk /tmp/mpk.cbor \
  --scope-timelock-utc "$UNLOCK_UTC" \
  --public-tpk \
  --out /tmp/timelock_sk.cbor
./target/ci/rta-cli tkd timelock-decrypt --format cbor \
  --mpk /tmp/mpk.cbor \
  --chain-id rta-sovereign-devnet-5 --ct /tmp/timelock_ct.cbor
```

### Multi-Master Directory, Envelopes & Multi-Host Workflows

- **Authenticated Keys & `0x51` Canonical Envelopes**: Verify a standalone master key via `rta-cli tkd verify-key` (add `--record-out master.cbor` for registered UTC masters). Pass `--envelope --mpk <file> --chain-id <chain>` to `tkd encrypt`, `decrypt`, and `timelock-encrypt` to use canonical 27-bit CBOR envelopes (passing `--master-key-id <64hex>` or `--master-record <file>` selects the same format and checks status, purpose, and coverage). By default exact seconds are preserved; add `--public-pulse` to snap to the verified master's grid (`600 s`, `3,600 s`, or `86,400 s`).
- **Format Consistency & Idempotent Retries**: `rta-cli` defaults to JSON (`.json`) and supports pure binary CBOR (`--format cbor` / `.cbor`) end-to-end—never mix `.json` and `.cbor` artifacts in one workflow. Standalone `extract-key` and `derive` wait up to 240 seconds with a payload-derived `Idempotency-Key` (retrying once on connection error or `502`–`504`); pass `--async` to poll instead.

```sh
# 1. Verify a standalone K₀ entry using an out-of-band chain ID, key ID, min height & consensus pin
./target/ci/rta-cli tkd verify-key --chain-id "$CHAIN" --key-id "$K0" --min-height "$HEIGHT" --consensus-pk-digest "$PIN" --out mpk.json

# 2. Enqueue a public UTC extraction through a multi-host gateway (pass --tpk or --tpk-id for private scopes)
./target/ci/rta-cli tkd request-key --url "$GATEWAY" --key alice.json --mpk mpk.json \
  --master-key-id "$K" --scope-timelock-utc "$UTC" --public-tpk

# 3. Export a verified delivery receipt and recover a private identity key offline
./target/ci/rta-cli threshold status --url "$GATEWAY" --call-id "$CALL" --chain-id "$CHAIN" \
  --validator-keys validators.json --delivery-out delivery.json --aggregate-out agg.json
./target/ci/rta-cli tkd recover-key --mpk mpk.json --tsk tsk.json --delivery delivery.json \
  --validator-keys validators.json --chain-id "$CHAIN" --call-id "$CALL" \
  --scope "$CANONICAL_SCOPE" --identity "$IDENTITY" --out identity.json
```

Once `register-tpk` is finalized, pass `--tpk-id <hex>` to `request-key` (or pair `--tpk-id` with `--tsk <file>` and a typed scope on standalone `extract-key` / `derive`). The [multi-master correctness study](research/pq-tkd/paper.zh-CN.md) and [reproduction package](research/pq-tkd/README.md) document why 17-bit rounding failed and bound the earlier exact 30-bit encoding; formal bounds for the current 27-bit deterministic rounding remain open pre-mainnet work.

### Codebase Map

| Module | Role |
| :--- | :--- |
| [`crates/rta-core/src/pq_tkd.rs`](../crates/rta-core/src/pq_tkd.rs) | Module-MP12 Gadget Trapdoor, `CachedA0` shared `rho_A`, SIMD (`NEON`/`AVX2`) NTT/`CBD_4`/`6×7` Montgomery dot products, `TkdIdentityScope`, Dual-Regev FO-IBE offline `encrypt` / `decrypt`, `RLWE-2048` transport blinding, and algebraic key verification |
| [`crates/rta-core/src/pq_tkd/`](../crates/rta-core/src/pq_tkd/) | Canonical `0x51` envelope codec (`envelope.rs`), multi-master lifecycle & 30-year tiered `UtcLong` budgets (`lifecycle.rs`), and pinned client key directory (`directory.rs`) |
| [`crates/rta-core/src/beacon_pke.rs`](../crates/rta-core/src/beacon_pke.rs) | Batch ephemeral threshold RLWE-PKE (`Q_MLDSA, k=6, CBD_4`, `4.7 KiB` CT, `208.2b/188.9b` Core-SVP, 0% DFR) decoupling `StrongBeacon` from MP12 trapdoor budgets |
| [`crates/rta-core/src/mp12_mpc.rs`](../crates/rta-core/src/mp12_mpc.rs) | Active-secure oblivious `SampleG` (`sample_g_draws = 1`) over `R_Q` with MAC-verified secret syndrome projection |
| [`crates/rta-mpc/src/tkd_trapdoor_dkg.rs`](../crates/rta-mpc/src/tkd_trapdoor_dkg.rs) | Distributed Schur-complement trapdoor generation, perturbation pool replenishment, and `MPK`-invariant dynamic `t-of-n` resharing |
| [`crates/rta-core/src/tkd_protocol.rs`](../crates/rta-core/src/tkd_protocol.rs) | Threshold extraction session state machine (`0 Gas` offline encrypt/decrypt, `50 Gas` one-time reusable key extraction), `TkdSelfTestAttestation`, share aggregation, and `28-day`-cooldown `L2` fraud stake slashing (`50%` `SLASH_BPS_SIGNING_FRAUD`) |
| [`crates/rta-zk/src/tkd_share.rs`](../crates/rta-zk/src/tkd_share.rs) | `112 × 4,096` Plonky3 `KoalaBear` `TkdExtractShareAir` (`58`-query Proven Johnson-Bound dispute proof) |

After a pool or epoch is finalized, a signer can activate it while deletion of an unreferenced slot chunk is pending. A checkpoint also expires legacy K0 records at the same height. A private dispute input has a separate durable deletion queue. If removal fails after the new epoch commits, the worker reports the pending cleanup and retries before confirming readiness. [Signer storage and recovery](storage-architecture-rfc.md#recovery-of-imported-tkd-masters)

On an Apple M1 Pro at commit 9e2e1b1, a 4,096-frame WAL reopened in 16.37 ms. A three-master handover with one archived proof took 4.066 s. Both figures are single observations from the test profile. Seven additional WAL reopens in fresh processes had a median of 1.81 ms and a range of 1.59–11.43 ms. [Worker measurements](research/pq-tkd/README.md#worker-maintenance-repeat)

---

## 7. Prototype Boundaries & Pre-Mainnet Security Gates

Rootance maintains strict transparency about pre-mainnet launch gates (internal wire-protocol, storage-schema, and vault-format version headers will reset to `1` when the public testnet launches):

1. **Single-Host Simulator vs. Multi-Host Signer Custody**: `rta-core --serve --dev-single-host-direct-sign --dev` derives all test keys deterministically from a local `genesis_seed` for rapid development simulation; non-simulation deployments must run isolated multi-host `rta-signer` nodes with `Argon2id`-encrypted vaults (`--passphrase-file`) and dealerless distributed trapdoor DKG (`rta_mpc::tkd_trapdoor_dkg`).
2. **Soundness Regimes**: Both resharing STARKs (`ReshareDealAir` / `ReshareAccAir`, `>= 129.1 bits`) and dispute-only `TkdExtractShareAir` (`131.70 bits` Proven Johnson-Bound, `134.12 bits` conjectured) run at `58` FRI queries (`log_blowup = 4`, `16`-bit query PoW).
3. **External Cryptographic Audit & Peak Memory Profiling**: Independent third-party cryptanalysis of the active-adversary multi-query oblivious `SampleG` distribution, decryption failure rate (`DFR`) across all valid short preimages, and `TkdExtractShareAir` constraints — plus high-memory profiling of multi-slot offline DKG/perturbation batches — remain mandatory mainnet launch gates. The 27-bit ciphertext and 28/23-bit transport noise margins in `scripts/verify_lattice_security.py` use a model of independent, centered rounding errors. A bound for the actual deterministic modulus-switching error remains open.
