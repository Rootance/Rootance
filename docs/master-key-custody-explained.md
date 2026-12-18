# Can a Node Operator Steal the Master Key? — A Plain-Language Guide to Threshold Key Custody

> **Language**: English | [简体中文](master-key-custody-explained.zh-CN.md) · **Related**: [`PQ-vetKD` Guide](pq-vetkd.md) · [Threshold ML-DSA-65 Guide](threshold-mldsa65.md) · [Threshold Protocol 21 Spec](threshold-protocol-21.md) · [Trusted Time & Randomness Beacon](trusted-time-and-randomness-beacon.md) · [Storage Architecture RFC](storage-architecture-rfc.md) · [Governance & Roles](governance-and-roles.md)

Whenever newcomers or engineers hear that a network has a single Master Public Key capable of encrypting to any account, domain, or future timestamp — or signing X.509 certificates — their very first question is almost always the same:

> **"Where is the master private key stored? What stops a hosting provider, malicious operator, or hacker with root access to a signer machine from copying the disk and stealing it?"**

This guide explains how master keys are generated, stored, used, rotated, and retired in plain language — without heavy cryptographic notation — and states honestly **what attacks are prevented and where the real security boundaries lie**.

---

## 1. The Short Answer: No Single Operator Can Steal It

**Even if a malicious operator (or fewer than `t` colluding operators) has full `root` access, the vault passphrase, the entire hard drive, and a complete memory dump of their signer machine, they still cannot steal the master key.**

There is one fundamental reason: **the complete master private key never exists on any machine at any point in its entire lifetime.**

- A signer node never stores an "encrypted copy of the master key." It stores only **its own single mathematical puzzle piece (a secret share)**;
- Under threshold Shamir secret sharing, fewer than `t` pieces are information-theoretically indistinguishable from pure random noise — not merely "hard to crack," they contain **strictly zero bits of information** about the master secret;
- Even when signing a certificate or deriving a user's decryption key, the committee **never reassembles the master key on any server**. Each signer computes a partial contribution locally from its share, and those partial results combine directly into the final signature or an encrypted reply.

---

## 2. Everyday Comparison: Three Models of Key Custody

| Custody Model | Plain Analogy | Does the Full Master Key Ever Exist? | Impact of 1 Malicious Operator or Compromised Server |
| :--- | :--- | :--- | :--- |
| **Centralized Cloud KMS / Traditional CA** | One skeleton key locked inside one company's vault | **Always exists** | Insider abuse, breach, or legal compulsion compromises everything |
| **Generate-Then-Split Offline Backup** | Make the full skeleton key on Machine A, then saw it into pieces | **Exists at birth** | Anyone who controlled Machine A (or kept a memory snapshot) owns the key |
| **QuantumTrust Threshold Custody** | Nobody ever makes the full key; nodes generate shares independently and compute blindfolded | **Never exists anywhere** | Copying disk + RAM of `< t` machines yields **0 bits** of the master key |

QuantumTrust Network isolates committees by role:

- **Root CA committee**: `11-of-16` (at least 11 of 16 independent signers required);
- **Issuing CA (ICA) committee**: `9-of-13` (at least 9 of 13 required);
- **`PQ-vetKD` key-derivation committee**: `9-of-13` (at least 9 of 13 required).

---

## 3. Inside a Signer's Hard Drive: The 4-Layer Isolated Vault

Inside each `qtn-signer` daemon (implemented in `crates/qtn-node/src/signer_vault.rs`, `signer_material.rs`, and `signer_vetkd_masters.rs`), local custody is separated into four encrypted layers:

```mermaid
flowchart TB
    Pass["Operator Local Passphrase (never on-chain)"] -->|"Argon2id 64 MiB · 3 passes"| RootKey["Vault Root Key"]
    RootKey -->|"ChaCha20-Poly1305"| VaultMeta["1. Root Vault (vault_meta): persistent auth_sk_seed + ephemeral epoch kem_dk"]

    VaultMeta -->|"Epoch-bound key SHA3(node_id + epoch + kem_dk)"| StaticMeta["2. Quasi-Static Metadata (vetkd_slots): single-share HEADER + SLOT_INDEX + RETIRED"]
    VaultMeta -->|"Epoch-bound key (per-slot AEAD)"| Blobs["3. Chunked Disk Blobs (VSK1 Blobs): 64-slot one-time blinding chunks (cold on disk, unlinked once spent)"]
    VaultMeta -->|"Persistent identity key auth_sk_seed"| HotMeta["4. WAL & Dispute Meta (nonce_wal + scoped_runtime_meta): 128B anti-replay WAL + cross-epoch BINDINGs (zero trapdoor secret)"]
```

1. **Root Vault (`vault_meta`)**: Protected with memory-hard `Argon2id` (`64 MiB`, 3 passes) + `ChaCha20-Poly1305` and CRC32 ping-pong persistence. It stores two distinct keys:
   - A **persistent node identity key** (`auth_sk_seed`) used to authenticate protocol messages and protect cross-epoch dispute evidence;
   - An **ephemeral per-epoch key** (`kem_dk`) that is destroyed and replaced on every committee epoch rotation.
2. **Per-Master Share Headers (`HEADER` in `vetkd_slots`)**: Holds only this node's **single share** of each live master trapdoor, encrypted under the **epoch-bound** `kem_dk` and authenticated (AAD) against the finalized on-chain anchor commitment.
3. **One-Time Blinding Slots (`VSK1` Chunked Disk Blobs)**: Every `PQ-vetKD` derivation consumes a one-time randomized perturbation slot so repeated extractions leak nothing about the trapdoor. Encrypted slots live in 64-slot chunks on disk (**not resident in RAM**), are decrypted one slot at a time only after a WAL tombstone is synced, and empty chunk files are automatically unlinked after expiration.
4. **Anti-Replay WAL (`nonce_wal`) + High-Frequency Dispute Metadata (`scoped_runtime_meta`)**:
   - A fixed 128-byte `fsync`-enforced journal guarantees **"sync tombstone first, open slot second,"** preventing crashes or operators from reusing a one-time slot;
   - Dispute retention records (`BINDING`) contain **no trapdoor secret** and are encrypted with the persistent identity key so a node can still prove honest behavior for prior-epoch disputes even after erasing the old epoch's `kem_dk` and trapdoor shares.

---

## 4. Six Insider & Hacker Attack Scenarios — What Actually Happens?

### Scenario 1: "I operate the node. I have `root` and the passphrase, and I decrypt everything on disk."
- **Outcome: You still cannot steal the master key.**
- You can read your own single share — nothing more. In a `9-of-13` committee, 1 share (or even 8 shares) reveals mathematically zero information about the master secret, even to a quantum computer. You cannot forge a certificate or decrypt any user's ciphertext.

### Scenario 2: "I play the long game: compromise 4 nodes in Epoch 1, then 5 different nodes in Epoch 2."
- **Outcome: The pieces do not fit together.**
- Across every epoch boundary, the committee runs **proactive cross-epoch resharing** (`rotate_scoped_masters_batch`): the external Master Public Key stays identical, while every live master secret is re-split into a **brand-new independent Shamir polynomial** under a fresh `kem_dk`, and all prior-epoch headers and chunk blobs are deleted.
- Four shares from Epoch 1 and five shares from Epoch 2 belong to incompatible polynomials. An attacker must compromise at least `t` independent operators **within the same epoch**.

### Scenario 3: "I bypass the blockchain and use my share offline to sign a rogue certificate or unlock someone's time-lock early."
- **Outcome: Blocked.**
- A single node cannot produce a valid signature or identity key alone. Every honest peer independently verifies the **finalized L1 on-chain authorization** before participating — reconstructing certificate TBS bytes locally, verifying consensus timestamps/heights for time-locks, and verifying account or domain ownership. Unfinalized off-chain requests are rejected outright.

### Scenario 4: "When helping a user derive their decryption key, can signers peek at the user's key?"
- **Outcome: Zero bits learned.**
- When requesting a private key derivation in `PQ-vetKD`, the user supplies a fresh ephemeral post-quantum transport public key (`tpk`). Each signer encrypts its partial derivation share **directly to `tpk`** before sending it out.
- Only the user holding the matching transport secret key (`tsk`) can locally combine `t` encrypted shares into the usable decryption key. Signers, L1 validators, gateways, and network eavesdroppers see only ciphertext.

### Scenario 5: "If I can't steal the key, what if I send fake shares to corrupt output, or go offline to stall the network?"
- **Sending fake shares (active malice)**: Honest peers and on-chain verifiers detect invalid outputs immediately. Dispute-only zero-knowledge STARK proofs (`VetKdExtractShareAir` / `ZkSignDisputeProofV4`) or linear verification (for ephemeral beacons) **cryptographically attribute the exact cheater** and slash their L2 stake bond (locked behind a **28-day** unbonding cooldown so cheaters cannot withdraw and flee).
- **Going offline (silence)**: As long as `>= t` healthy signers are online (e.g., 9 of 13), the protocol excludes silent nodes and completes normally. Honest nodes experiencing network blips are **never slashed for silence**.

### Scenario 6: "I was removed from the committee, but I kept a secret disk image from before I left."
- **Outcome: Useless.**
- Normal departure runs `erase_superseded` to wipe that epoch's `kem_dk`, headers, and chunk blobs. Even if a malicious operator kept a covert disk clone, once the next epoch resharing activates, the old share cannot combine with new-epoch signers and cannot reconstruct the master secret on its own.

---

## 5. Why Multiple Purpose-Isolated Master Keys & Automatic Retirement Matter

Putting every workload onto one immortal master key increases long-term exposure. QuantumTrust reduces the attack surface in two ways:

1. **Decoupling High-Frequency Public Beacons**: The every-minute `StrongBeacon` uses **batch ephemeral threshold RLWE-PKE keys** (`beacon_pke.rs`) that are publicly opened once per round and immediately discarded — consuming **zero** long-term `PQ-vetKD` trapdoor derivations and leaving zero historical custody burden.
2. **Bounded Live Directory & Scheduled Sunset**: Long-horizon UTC time-locks (covering 15–30 years per key) and private identity encryption use separate master keys with an explicit `Active -> Extract-Only -> Retired` lifecycle and a hard cap of **`<= 16` live masters**. Once a master passes its sunset grace window and retires, signers stop resharing it and discard its shares permanently.

---

## 6. Honest Security Boundaries: When *Is* There Real Risk?

Good security engineering is explicit about what cryptography **cannot** solve on its own:

1. **Threshold Collusion or Correlated Compromise (`>= t` Signers in the Same Epoch)**
   - This is the fundamental mathematical boundary of any `(t, n)` threshold scheme: if `>= 9` of 13 signers in the same epoch are secretly controlled by one entity, hosted on the same compromised cloud account, or collude off-chain, they can pool their shares, reconstruct the live master key for that epoch, and silently decrypt historical ciphertexts or forge signatures.
   - **Real security = threshold math × operational independence**: Mainnet deployment requires independent operators across distinct jurisdictions, organizations, cloud providers, and bare-metal infrastructure, backed by transparent stake accountability.
2. **Software Vault vs. Hardware HSM & Flash Wear Leveling**
   - This codebase is an active pre-mainnet prototype: signer vaults currently use a **software `Argon2id + ChaCha20-Poly1305` vault with in-memory `zeroize`**, and have **not yet completed production FIPS 140-3 Level 3 HSM custody integration or external third-party cryptographic audits**.
   - In addition, filesystem `unlink` cannot guarantee physical erasure of SSD flash cells due to drive wear leveling (explicitly noted in code comments).
   - Local vault encryption protects against disk theft, backup leaks, unauthorized local processes, and cross-epoch recovery — **the security model never assumes a root operator cannot inspect their own single share**. Protection against malicious operators comes from **threshold splitting (`< t` reveals nothing) + proactive epoch resharing + finalized on-chain authorization + attributable slashing**.
3. **Single-Host Dev Simulator Is Not Production Security**
   - The `--dev-single-host-direct-sign --dev` developer simulator deterministically derives test keys on one machine for local testing and **must never be used for real assets or real secrets**. Real threshold custody exists only across independently operated multi-host `qtn-validator` + `qtn-signer` clusters.

---

## 7. Further Reading & Source Map

- **Application Guides**: [`PQ-vetKD` Guide](pq-vetkd.md) · [Trusted Time & Randomness Beacon](trusted-time-and-randomness-beacon.md)
- **Protocol Specifications**: [Threshold Protocol 21](threshold-protocol-21.md) · [Threshold ML-DSA-65](threshold-mldsa65.md) · [Storage Architecture RFC](storage-architecture-rfc.md)
- **Key Implementation Files**:
  - Isolated signer vault & fixed WAL: [`crates/qtn-node/src/signer_vault.rs`](../crates/qtn-node/src/signer_vault.rs)
  - Epoch-bound vs. persistent dispute material keying: [`crates/qtn-node/src/signer_material.rs`](../crates/qtn-node/src/signer_material.rs)
  - Chunked multi-master storage, streaming batch handover & crash self-healing: [`crates/qtn-node/src/signer_vetkd_masters.rs`](../crates/qtn-node/src/signer_vetkd_masters.rs)
  - Dealerless DKG & resharing: [`crates/qtn-mpc/src/vetkd_trapdoor_dkg.rs`](../crates/qtn-mpc/src/vetkd_trapdoor_dkg.rs)
  - Ephemeral `StrongBeacon` threshold PKE (zero master key usage): [`crates/qtn-core/src/beacon_pke.rs`](../crates/qtn-core/src/beacon_pke.rs)
