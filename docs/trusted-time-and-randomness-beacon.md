# On-Chain Trusted Time & Post-Quantum Randomness Beacon

> **Language**: English | [简体中文](trusted-time-and-randomness-beacon.zh-CN.md) · **Related**: [Whitepaper](whitepaper.md) · [Threshold ML-DSA Guide](threshold-mldsa65.md) · [PQ-TKD Guide](pq-tkd.md) · [MTC Certificates Guide](merkle-tree-certificates.md) · [Protocol Blueprint](blueprint.md) · [Storage RFC-002](storage-architecture-rfc.md) · [User Guide](user-guide.md)

This guide explains how Rootance provides **BFT-trusted physical wall-clock time**, a **two-layer post-quantum public randomness beacon** (`FastBeacon` + round-finalized `StrongBeacon`), **post-quantum UTC time-lock encryption (`tlock`)**, and a **post-quantum Trusted Timestamp Authority (`PQ TSA`)** — all without trusting any single server, NTP operator, or classical elliptic-curve assumption. It is written for application developers, security engineers, and general technical readers.

---

## 1. Why Trust Infrastructure Needs Unforgeable Time & Quantum-Safe Randomness

A public Certificate Authority and decentralized trust ledger relies on two invisible foundations every second: **what time it is**, and **unpredictable randomness**. If either foundation is weak, security breaks in subtle ways:

### 1.1 Three Traps of Naive Blockchain Clocks

1. **The Fast-Block Distortion Trap**: Many chains hardcode *"1 block = 2 seconds"* into protocol windows and cooldown math. As soon as consensus speeds up during traffic bursts (for example, finalizing 4 blocks inside a single second), window intervals accelerate 8× and a "14-day" unbonding lockup shrinks to less than two days!
2. **Leader Time-Warping**: If a single block proposer can freely stamp a block days into the future or rewind timestamps backward, it can prematurely expire domain `CAA` checks, unlock time-locked secrets early, or forge backdated timestamps.
3. **Sync-Time Forking**: Conversely, if nodes naively check historical blocks against their *current* local clock (`SystemTime::now()`) while syncing or recovering from a crash, honest nodes can disagree on historical validity and split the chain.

### 1.2 The Post-Quantum Randomness Gap (Why Classical `drand` / BLS VRF Cannot Simply Be Copied)

Today's best-known public randomness beacons (such as League of Entropy's `drand` or Ethereum's BLS randomness) rely on **unique threshold signatures over pairing-friendly elliptic curves (`BLS12-381`)** — where *any* quorum of `t` out of `n` signers produces the **exact same signature byte-for-byte**, leaving zero room for an attacker to shop among different subsets.

Unfortunately:
- **Quantum computers break `BLS12-381` completely** via Shor's algorithm.
- **Post-quantum lattice trapdoors are inherently randomized, not unique**: in Module-Lattice trapdoor sampling (`Module-MP12` GPV preimage sampling), there are exponentially many valid short secret keys $\mathbf{sk}_{\mathsf{id}}$ satisfying $[A_0 \mid B]\,\mathbf{sk}_{\mathsf{id}} \equiv \mathbf{u}_{\mathsf{id}} \pmod Q$. Two different `9-of-13` subsets produce **two different valid keys** ($\mathbf{sk}^{(A)} \ne \mathbf{sk}^{(B)}$). If a protocol naively hashed $\mathbf{sk}_{\mathsf{id}}$ as its beacon output, a malicious aggregator could try up to $\binom{13}{9} = 715$ signer subsets and pick whichever output favored them!

Rootance solves **both** problems cleanly from first principles.

---

## 2. Part I: Bounded Monotonic BFT Trusted Wall-Clock Time

Rootance cleanly separates **block ordering** (`height = 1, 2, 3, ...`) from **physical elapsed time** (`timestamp_unix_ms` and 2-second `wall_slot`s):

```mermaid
flowchart LR
    subgraph Consensus["Simplex BFT Live Voting (2f+1 = 43/64 Quorum)"]
        L["Leader Proposal\nts = max(parent_ts + 1 ms, now_ms)"] --> V["Honest Voters Check:\n1. ts >= parent_ts + 1 ms (Strict Monotonic)\n2. ts <= voter_now_ms + 5,000 ms (Live Upper Bound)"]
    end

    subgraph Windows["2-Second Physical Wall-Slot Engine (SLOT_MS = 2,000 ms)"]
        V --> S["wall_slot = floor((ts - genesis_ms) / 2,000)\nslot_delta = clamp(slot - prev_slot, 0, 1,800)"]
        S --> B0["Same-Slot Burst Block (250 ms):\nslot_delta = 0 (Windows Do Not Accelerate!)"]
        S --> B1["Steady 2 s Heartbeat:\nslot_delta = 1"]
    end
```

### 2.1 How Live Voting vs. Historical Replay Stay 100% Fork-Free

- **Strict Monotonicity (`ts >= parent_ts + 1 ms`)**: Consensus time can **never** move backward — not even by 1 millisecond.
- **Live Voting Upper-Bound Gate (`+5,000 ms`) & Async Suspend**: During live Simplex `Notarize` voting (`crates/rta-node/src/consensus_node.rs`), honest validators refuse proposals whose `timestamp_unix_ms` exceeds their `Instant`-anchored `MonotonicWallClock` by more than `MAX_FUTURE_CLOCK_SKEW_MS = 5,000 ms` (if ahead by `< 2 * MAX_FUTURE_CLOCK_SKEW_MS`, `Automaton::verify` asynchronously suspends until the timestamp enters the `<= +5,000 ms` window before voting, while `MonotonicWallClock` detects and recovers cleanly from forward host NTP jumps instead of pinning the process). Because a block needs $2f+1$ (`43-of-64`) votes to finalize, at least $f+1$ (`22`) **honest** validators confirm the timestamp is not ahead of live wall time.
- **Pure Deterministic Catch-Up & Replay**: Once a block carries a valid $2f+1$ finality certificate, historical sync and `replay_block` check **only** `ts >= parent_ts + 1 ms` — **never** local `SystemTime::now()`. A node syncing months later reproduces every state root deterministically with zero risk of clock-skew forks.

### 2.2 Sub-Second Burst Blocks Without Accelerating Protocol Windows

- **Adaptive Pacing**: Under load, Simplex proposes burst blocks every **`250 ms`** (`MIN_BURST_PACE_MS`); when idle, it maintains a steady **`2,000 ms`** (`TARGET_SIMPLEX_PACE_MS`) heartbeat so time-locks and timestamps advance smoothly even with zero user traffic.
- **Wall-Slot Decoupling**: Protocol windows, committee cooldown deadlines, and `StrongBeacon` collection intervals all advance by **elapsed 2-second physical wall slots**, *not* raw block height. Four `250 ms` burst blocks inside the same 2-second slot advance the wall-slot clock **once** (`1` slot on the first block, **`0` slots** on the remaining three).
- **Physical Unbonding Cooldowns (`unlock_unix_ms`)**: Staking unbonding tranches enforce real physical milliseconds — **14 days** (`1,209,600,000 ms`) for L1 validators/delegators and **28 days** (`2,419,200,000 ms`) for L2 signers — impervious to block-rate bursts.
- [Stake accounting](verifiable-records-reference.md#stake-accounting) tracks deadlines per source. Only clockless test snapshots use height. A mixed account can claim its released L1 tranche while L2 continues cooling. The UTC day used for maturity never rounds down an unlock time. Beacon eligibility and penalties use L1 collateral.
- [Team governance](verifiable-records-reference.md#transparent-team-governance) uses the accepted block timestamp for voting, veto and dispatch. Voting ends at the deadline, execution starts at unlock, and the execution window excludes its end. Native snapshots use the UTC day at submission and the accepted ordinal within that block.
- [Protocol governance](verifiable-records-reference.md#protocol-governance) limits beacon roster and window changes to idle rounds. Upgrade plans require both the committed height and BFT timestamp. Fast blocks alone cannot shorten the preparation interval.
- [Sealed voting](verifiable-records-reference.md#sealed-voting) uses the BFT timestamp of a requested, key-scoped UTC archive. The archive wait is strictly less than 24 hours. A timely archive starts a 24–48 hour reveal window, followed by the proposal delay. There is no automatic backfill.

### 2.3 How Accurate Is On-Chain Trusted Time?

| Metric | Value in Rootance | Practical Meaning |
| :--- | :--- | :--- |
| **Timestamp Resolution** | **`1 ms`** (`u64` Unix ms) | Every block header commits `timestamp_unix_ms` at millisecond granularity |
| **Honest-Leader Accuracy** *(with ms-synced NTP/PTP hosts)* | **`~1–10 ms`** | Honest leaders (`> 2/3` of blocks) stamp their local monotonic UTC directly at proposal time |
| **Byzantine-Leader Skew Bound** | **Single leader: `-1 block interval` to `+5,000 ms`** | Default `+5 s` upper bound tolerates ordinary WAN NTP drift (tightenable on PTP/NTS clusters). Note: while a single Byzantine leader can only lag by one interval, **consecutive** Byzantine leaders can advance timestamps by `+1 ms`/block and lag chain time by multiple intervals until an honest leader catches up. |
| **Event Anchoring & Timelock Cadence** | **`~250–500 ms` (burst) / `2 s` (idle)** | Discrete block sampling resolution for PQ TSA timestamps and UTC timelock unlocking |

---

## 3. Part II: Two-Layer Post-Quantum Randomness Beacon

Different applications need different trade-offs between per-block availability and a threshold round’s stronger release conditions. Rootance combines two interlocked post-quantum layers:

| Layer | Cadence | Latency | Cryptographic Mechanism | Bias Resistance | Best For |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`FastBeacon`** | **Every block** | `0` extra blocks | Proposer stateless-seed `SHA3-256` `RANDAO` preimage reveal mixed with `latest_strong_beacon` | Unpredictable before proposal (`1-bit` withholding option if a malicious leader skips its slot; note that a broadcast proposal before a Simplex view-change reveals its `randao_reveal` early) | X.509 serial entropy, high-frequency dApp / game randomness, per-block `dACME` sampling |
| **`StrongBeacon`** | **Every $W = 30$ wall slots** *(~60 s steady; `30` blocks when clockless)* | `1` threshold round | Certified L1 validators commit encrypted 32 B seeds before window freeze → frozen seed-set commitment resolved by L2 `9-of-13` extraction via public `tpk_pub` | **No last-revealer grinding under honest L2 threshold**: frozen collection window before decryption trigger, `K = min(f_1 + 1, n)` certified L1 slots, slashing on garbage ciphertexts, and `weak = true` flag (never advancing `latest_strong_beacon`) when `< min_contributors` commit | High-stakes lotteries, validator/committee sortition, epoch self-test challenges, external PQ-`drand` consumers |

```mermaid
sequenceDiagram
    participant V as "Certified L1 Validators"
    participant C as "Rootance L1 Consensus"
    participant S as "L2 rta-signer Committee (9-of-13)"

    Note over V,C: "Window (W = 30 wall slots): Open Seed Collection"
    V->>C: "Encrypt 32 B random seed_i offline to chain:<id>|beacon-round:<r> / seed"
    C->>C: "Buffer ciphertexts (up to K = min(f_1 + 1, n) certified L1 validators)"

    Note over C,S: "Slot Boundary Reached: Freeze Window & Auto-Enqueue (Automatic)"
    C->>S: "Freeze collection (reject late/delivery-block seeds), commit seed_set_root + public tpk_pub"
    S->>C: "Deliver AggregatedEncryptedTkdShare (optimistic 0-STARK; 58-Q STARK on dispute)"

    Note over C: "Resolution Block: On-Chain Unblind, Verify seed_set_root & Prune"
    C->>C: "1. Unblind sk_beacon with public tsk_pub & verify [A_0|B] sk == u_id (mod Q)"
    C->>C: "2. Batch FO-IBE decrypt buffered seeds sorted by AccountId (slash malformed ciphertexts)"
    C->>C: "3. If distinct committers >= K & valid >= 1 -> update StrongBeacon_r (else mark weak=true) & clear buffer"
```

### 3.1 Layer 1: Crash-Safe Stateless-Seed `RANDAO` (`FastBeacon`)

Traditional `RANDAO` implementations force validators to pre-compute a 1,000,000-step hash chain and store it on disk — if a disk crashes or fails over, the validator loses its place and bricks its node.

Rootance uses **stateless-seed forward commitments**:
- At proposal `nonce = k`, the validator deterministically derives its current reveal $r_k = \text{SHA3-256}(\text{"RTA-RANDAO-SECRET-V1|"} \parallel \text{seed} \parallel \text{chain\_id} \parallel \text{acct} \parallel k)$ and its *next* commitment $C_{k+1} = \text{SHA3-256}(\text{"RTA-RANDAO-COMMIT-V1|"} \parallel \dots \parallel r_{k+1})$ in microseconds with **zero mutable RANDAO disk files**.
- Consensus verifies $\text{SHA3-256}(\dots \parallel k \parallel r_k) == \text{AccountState.randao\_commit}$ (`INVALID_RANDAO_REVEAL` on mismatch or omission), advances `randao_nonce = k + 1`, and mixes $r_k$ with `latest_strong_beacon` from the parent state to produce `fast_beacon` (`block.block_entropy`). (If a new `StrongBeacon` settles in the same block, it enters `fast_beacon` starting on the next block.)

### 3.2 Finalized Seed Sets & Ephemeral Threshold Opening

On signed Simplex networks with the registered-Beacon genesis policy, publishers read `mp12_master_key_id` from `/rpc/beacon/status`. A covering **ephemeral threshold RLWE-PKE batch** has priority so `StrongBeacon` rounds consume zero `PQ-TKD` master-key authorizations; when no ephemeral batch covers a round, publishers fall back to the active registered beacon master (or `K₀` in a directory gap). Accepted seeds and any pending extraction lock the route for that round.

Before settlement, validators verify every ciphertext against its frozen commitment, then fold valid seeds in canonical account order (marking weak rounds without overwriting the last strong output). Signers independently verify the frozen seed-set root and their local share commitment against a fresh finalized head before returning a reveal share—discarding late shares from other rounds before counting. Low-level batch-dealing manifest keys, dealer verification proofs, per-round file cleanup journals, and decoding-margin details are specified in [Threshold Protocol 21](threshold-protocol-21.md).

---

## 4. Three Ready-to-Use Application Capabilities

### 4.1 Verifiable Public Randomness (`PQ-drand` HTTP & Domain-Separated Tape)

- Fetch the latest or historical beacon with light-client proofs via `GET /chain/randomness/latest`, `GET /chain/randomness/{height}`, or `GET /chain/randomness/round/{round}` (returning isomorphic JSON or CBOR `BeaconProofEnvelope` bundles—standalone Merkle proofs with authenticated summary/window metadata, or multi-host 3-tier Simplex `Landmark`, `Stark`, and `Mldsa65` finality proofs).
- Derive collision-free per-application randomness using:
  - `derive_onchain_randomness` (`"RTA-RANDOM-TAPE-V1|"`) on tip/height proofs (binding `(chain_id, height, fast_beacon, latest_strong_beacon, app_domain, app_context)`), or
  - `derive_strong_beacon_round_randomness` (`"RTA-STRONG-BEACON-DERIVE-V1|"`) on `round` queries (binding `(chain_id, round, resolved_height, strong_beacon, app_domain, app_context)` so the derived output never changes as later blocks finalize, and rejecting `weak == true` rounds).
- Internally, Rootance already feeds this entropy into **126-bit X.509 certificate serials**, **unbiased Fisher-Yates `dACME` attestor sampling**, and **committee epoch self-test challenges**.

For a roster of `n` dACME attestors the sample size is `min(n, max(13, bft_quorum(n) + 4))`. If the sample is smaller than the roster, every attestation for a name must use the same signed `issued_at_height`. Validators reproduce the draw using the beacons and candidate IDs from the 32-height checkpoint interval containing the issuance height. Checkpoints cover the full 14,400-block lifetime. Current keys and the full current roster still determine the quorum. Both 13- and 14-member pools use the full roster, with quorums of 9 and 10 respectively.

If TKD cannot enqueue a round with buffered seeds for `max(4 × window, TTL)` slots (heights on a clockless chain), the chain records a weak round, clears the buffer and releases the seed hold without slashing. Normal unbonding deadlines still apply. An enqueued order follows its own expiry.

### 4.2 Post-Quantum Public UTC Time-Lock Encryption (`TimeLockUnixSec` / PQ `tlock`)

A frozen empty round records a weak result. A delivered public UTC key is archived under its original master and second. A query with `?key_id=` selects that archive. Exact seconds are the default. Explicit pulse alignment uses the grid of the authenticated master.

Need to publish an encrypted vulnerability advisory, sealed auction bid, governance ballot, or press release today that becomes readable by the public at **`2027-01-01 00:00:00 UTC`** — even if the author goes completely offline?

1. **Offline Zero-RPC Encryption (`51.64 µs`)**: Anyone with `MPK` encrypts offline to `TimeLockUnixSec` (canonical scope `"chain:<chain_id>|timelock-utc:<secs>"`, default sub-identity `"public"`). No account and no network connection required!
2. **BFT Clock Enforcement (`HTTP 425 Too Early`)**: On both single-host and multi-host deployments, before finalized BFT time (`last_block_timestamp_ms`) reaches `unlock_unix_secs * 1000`, `GET /chain/timelock/utc/{secs}` and `POST /pki/tkd/derive` strictly refuse extraction with `425 Too Early` and a `Retry-After` countdown header.
3. **Extract Once, Cache Forever on CDN (`26,880 B` Lattice Payload)**: Once unlocked, the first caller to extract with `--public-tpk` (concurrent/duplicate derivations are deduplicated) triggers write-once on-chain archival of `PublicTimelockKeyRecord` (`26,880 B` 20-bit offset-binary lattice payload + compact CBOR metadata). Every subsequent reader worldwide fetches `GET /chain/timelock/utc/{secs}` (`200 OK`; both JSON and CBOR include the `StateProofEnvelope` — standalone marks CBOR `immutable` and JSON `max-age=60` + `Vary: Accept`, while multi-host gateways mark both `immutable`) and decrypts unlimited ciphertexts offline in **`59.36 µs`**!

Offline encryption and decryption timings are the medians of 15 batch means for a 64-byte message with a warm validated MPK, using the repository test profile on one M1 Pro. [Method and data](research/pq-tkd/README.md)

### 4.3 Post-Quantum Trusted Timestamp Authority (`AnchorTimestampDigest` / `POST /pki/tsa/timestamp`)

Traditional RFC 3161 Timestamp Authorities rely on a single company's RSA/ECDSA clock server. Rootance's PQ TSA anchors any 32-byte `SHA3-256` document, release binary, or git commit digest into `NS_BEACON` (`TimestampAnchorRecord`) — available via `POST /pki/tsa/timestamp` on single-host nodes and via the signed `AnchorTimestampDigest` passkey transaction (`rta-cli beacon tsa --multi-host`) + `GET /pki/tsa/timestamp/{digestHex}` (`rta-cli beacon tsa-get`) on multi-host clusters. A repeat POST from any authenticated account returns `200 OK`, `already_anchored: true` and the first anchor with its original `submitter`, at no extra charge. A signed transaction still rejects duplicate anchors (for low-entropy documents, hash a salted commitment `SHA3-256(salt || document)` to prevent dictionary probing). Each token proves **two directions of time simultaneously**:
- **"Existed no later than block time $T$ (RFC 3161 upper-bound semantics)"**: `anchored_timestamp_unix_ms` equals the exact finalizing block's `timestamp_unix_ms`, certified by the consensus quorum (`43-of-64` on standalone or `>= 2f+1` `ML-DSA-65` Simplex certificate on multi-host).
- **"Could not have been backdated before height $H$"**: The anchor record binds `(fast_beacon, latest_strong_beacon)` from that exact finalizing block.

---

### 4.4 Proofs and clock monitoring

On multi-host nodes, a TSA proof authenticates the indexed transaction or system operation under the corresponding root in the finalized header. A system operation must also match the header height and time. Pin the validator set or an authenticated landmark before relying on a proof.

The gateway serves finalized heights, settled rounds, anchored digests and unlocked UTC keys with `Cache-Control: public, max-age=31536000, immutable` in JSON and CBOR. The proof records the state at issuance. Use `/chain/randomness/latest` for a fresh tip. That endpoint and locked `425` responses use `no-store`.

Monitor `clock_jump_events_total`, `last_clock_drift_ms` (absolute drift at the last jump) and `proposal_lag_warnings_total` on `/chain/status` or `/rpc/status`. Each jump over 2.5 seconds and each live proposal over 60 seconds late counts, even during the 30-second log cooldown.

## 5. Hands-On CLI Quickstart (1 Minute)

Start a local development node and test all three primitives end-to-end with `rta-cli` (which has **zero `commonware-*` or OpenSSL runtime dependencies**):

For UTC files, `tkd timelock-encrypt --envelope` writes canonical CBOR. The alternative `--master-key-id <64hex>` selects the same format and checks the ID against the local MPK. Pass an independently authenticated `--mpk` and the expected `--chain-id`. `timelock-decrypt` detects the envelope, checks the chain, master and UTC scope, then queries `/chain/timelock/utc/{secs}?key_id={K}` for the public identity. Supply `--key` for offline opening or a custom suffix. An explicit envelope flag or ID rejects legacy input. Without either flag, encryption still uses the legacy format and decryption also accepts legacy JSON and CBOR.

```bash
# 0. Build fast CI-profile binaries (16 GB RAM-safe)
cargo build --profile ci -p rta-core -p rta-cli

# 1. Start a local development node in Terminal 1
./target/ci/rta-core --serve --dev-single-host-direct-sign --dev --data-dir /tmp/rta-time-demo

# 2. Create & fund a post-quantum ML-DSA-65 account in Terminal 2
./target/ci/rta-cli keygen --alg mldsa65 --out /tmp/alice.json
./target/ci/rta-cli faucet --key /tmp/alice.json --pq-lock
# Note: On remote/production clusters, obtain `PK_PIN` (or `--validator-set-digest` for multi-host
# Simplex clusters) from an independent out-of-band genesis source! `rta-cli beacon verify` and
# `verify timestamp-token` exit non-zero with an `..._UNPINNED` error unless a pin is passed
# (or `--allow-unpinned` is explicitly given for local TOFU testing). Standalone proofs report
# BEACON_PROOF_UNPINNED or TSA_TOKEN_UNPINNED, Simplex proofs report SIMPLEX_PROOF_UNPINNED.
# For cross-epoch ancestry, pin the validator set of the directly certified descendant.
PK_PIN=$(curl -s http://127.0.0.1:18880/chain/status | python3 -c 'import json,sys; print(json.load(sys.stdin)["consensusPkDigestHex"])')
curl -s http://127.0.0.1:18880/pki/tkd/mpk -o /tmp/mpk.json

# 3. Fetch & verify the post-quantum randomness beacon offline (plus derive app-scoped randomness)
./target/ci/rta-cli beacon get --out /tmp/beacon.json
./target/ci/rta-cli beacon verify \
  --proof /tmp/beacon.json \
  --consensus-pk-digest "$PK_PIN" \
  --domain "lottery-draw-v1" \
  --context "round-42"

# 4. Post-quantum UTC time-lock encryption (encrypt 100% offline -> wait for UTC unlock -> archive & decrypt offline in pure JSON)
UNLOCK_UTC=$(($(date +%s) + 3))
./target/ci/rta-cli tkd timelock-encrypt \
  --mpk /tmp/mpk.json \
  --chain-id rta-sovereign-devnet-5 \
  --unlock-utc "$UNLOCK_UTC" \
  --message "Embargoed until $UNLOCK_UTC UTC!" \
  --out /tmp/sealed.ct.json
sleep 4
./target/ci/rta-cli tkd extract-key \
  --key /tmp/alice.json \
  --mpk /tmp/mpk.json \
  --scope-timelock-utc "$UNLOCK_UTC" \
  --public-tpk \
  --out /tmp/timelock.sk.json
./target/ci/rta-cli tkd timelock-decrypt --mpk /tmp/mpk.json --ct /tmp/sealed.ct.json

# 5. Post-quantum Trusted Timestamp Authority (use `--multi-host` on Simplex clusters, `tsa-get` to fetch existing tokens)
./target/ci/rta-cli beacon tsa \
  --key /tmp/alice.json \
  --file /tmp/sealed.ct.json \
  --out /tmp/tsa_token.json
./target/ci/rta-cli beacon tsa-get --file /tmp/sealed.ct.json
./target/ci/rta-cli verify timestamp-token \
  --token /tmp/tsa_token.json \
  --file /tmp/sealed.ct.json \
  --consensus-pk-digest "$PK_PIN"

# 6. Multi-host < 1 KB 0-signature Landmark-anchored binary CBOR Beacon & TSA proofs (RFC-004 L1 MTB)
./target/ci/rta-cli beacon landmarks --format cbor --trusted-pk ./validators.json --out /tmp/landmarks.cbor
./target/ci/rta-cli beacon get --height 12 --format cbor --known-landmark 1 --out /tmp/beacon_lm.cbor
./target/ci/rta-cli beacon verify --proof /tmp/beacon_lm.cbor --landmarks /tmp/landmarks.cbor
./target/ci/rta-cli beacon tsa-get --file /tmp/sealed.ct.json --format cbor --known-landmark 1 --out /tmp/tsa_lm.cbor
./target/ci/rta-cli verify timestamp-token --token /tmp/tsa_lm.cbor --file /tmp/sealed.ct.json --landmarks /tmp/landmarks.cbor
```

### Codebase Map

| Module | Role |
| :--- | :--- |
| [`crates/rta-core/src/clock.rs`](../crates/rta-core/src/clock.rs) | `SLOT_MS = 2,000`, `MIN_BURST_PACE_MS = 250`, `MAX_FUTURE_CLOCK_SKEW_MS = 5,000`, `monotonic_unix_now_ms`, and `wall_slot_emission_slots` |
| [`crates/rta-node/src/consensus_node.rs`](../crates/rta-node/src/consensus_node.rs) | Simplex BFT monotonic wall-clock proposal pacing, live `+5 s` voter skew gate, stateless-seed `RANDAO`, and automatic `StrongBeacon` seed submission (free proposer `SystemOp`, `50 Gas` signed `SubmitBeaconSeed` fallback, `1%` L1 self-bond slash on garbage ciphertexts, and `1 Gas` `PQ TSA` timestamp anchoring) |
| [`crates/rta-node/src/bin/signer/beacon.rs`](../crates/rta-node/src/bin/signer/beacon.rs), [`crates/rta-node/src/signer_beacon.rs`](../crates/rta-node/src/signer_beacon.rs) | `rta-signer --driver` ephemeral batch scheduler (per-worker dealing, sealed share relay, manifest signatures, reveal / reconstruct / settle) and the worker-side encrypted share store |
| [`crates/rta-core/src/beacon_pke.rs`](../crates/rta-core/src/beacon_pke.rs) | Batch ephemeral RLWE-PKE with 4,720-byte ciphertexts, a single reveal round, committed share verification and a conditional honest-decoding bound |
| [`crates/rta-core/src/pq_tkd.rs`](../crates/rta-core/src/pq_tkd.rs) | `derive_public_transport_keypair` (`tpk_pub`), `TkdIdentityScope::{TimeLockUnixSec, BeaconRound}`, `Purpose::UtcLong` 30-year tiered pulses, and `26,880 B` 20-bit `PackedTkdIdentityKeyV3` |
| [`crates/rta-core/src/state_delta.rs`](../crates/rta-core/src/state_delta.rs) | Beacon buffer, settled beacon records, public timelock archives, timestamp anchors, and multi-master key directory namespaces (see [Storage Architecture RFC-002](storage-architecture-rfc.md)) |
| [`crates/rta-core/src/light_client.rs`](../crates/rta-core/src/light_client.rs) | Standalone dual-format (`WireFormat::Json` / `WireFormat::Cbor`) offline verifiers `verify_randomness_beacon_proof_wire`, `verify_timestamp_token_wire`, `verify_tkd_master_wire`, and `verify_app_master_wire` |

---

## 6. Prototype Boundaries & Pre-Mainnet Security Gates

In keeping with Rootance's engineering transparency (internal wire-protocol, storage-schema, and signer-vault version headers will reset to `1` at public testnet launch):

1. **Deployment and batch operation.** The single-host simulator derives test keys from its genesis seed. The batch driver currently needs joint custody of local worker pipes during dealing and assembles batches normally covering 64 rounds (maximum 128). Active ephemeral batches consume zero `PQ-TKD` authorizations per covered round, while uncovered rounds fall back to the active beacon master. Once a round receives its first seed, outgoing committee members defer retirement until L1 settles or times out the round, and every worker independently verifies the finalized frozen seed-set proof before revealing. A missing witness pauses settlement until recovered. See [Threshold Protocol 21](threshold-protocol-21.md#pool-replenish) for key provisioning, batch-dealing wire rules, and replenishment procedures.
2. **Liveness & Downtime Recovery**: If the L2 `PQ-TKD` committee is temporarily unreachable or perturbation pool slots are exhausted, `FastBeacon` continues advancing every block with zero consensus stall. Under-threshold rounds (`< min_contributors`) settle cleanly with `weak = true` without overwriting `latest_strong_beacon`, and wall-slot cadence (`W = 30` slots) advances window origins cleanly without replaying backlogged empty rounds once `9-of-13` signers resume.
3. **External Audit Gate**: Independent third-party cryptographic review of the `RANDAO` + `Module-MP12` `StrongBeacon` composition (including universal all-preimages FO-IBE decryption equivalence and active-adversary multi-query bounds), WAN clock-skew soak testing, and FIPS 140-3 Level 3 HSM / CCADB compliance remain mandatory prerequisites before mainnet launch.
