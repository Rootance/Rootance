# Can a Node Operator Steal the Master Key? — A Plain-Language Guide to Threshold Key Custody

> **Language**: English | [简体中文](master-key-custody-explained.zh-CN.md) · **Related**: [`PQ-TKD` Guide](pq-tkd.md) · [Threshold ML-DSA Guide](threshold-mldsa65.md) · [Threshold Protocol 21 Spec](threshold-protocol-21.md) · [Trusted Time & Randomness Beacon](trusted-time-and-randomness-beacon.md) · [Storage Architecture RFC](storage-architecture-rfc.md) · [Governance & Roles](governance-and-roles.md)

Whenever newcomers or engineers hear that a network has a single Master Public Key capable of encrypting to any account, domain, or future timestamp — or signing X.509 certificates — their very first question is almost always the same:

> **"Where is the master private key stored? What stops a hosting provider, malicious operator, or hacker with root access to a signer machine from copying the disk and stealing it?"**

This guide explains how master keys are generated, stored, used, rotated, and retired in plain language — without heavy cryptographic notation — and states honestly **what attacks are prevented and where the real security boundaries lie**.

---

## 1. What a signer can read

A person who controls an unlocked signer can copy its share, epoch keys and node identity. With independently operated holders and correctly implemented dealerless generation, one such share is insufficient for a threshold operation. A single-host simulator can hold the whole test fixture. A common backup or administrator can put several nominally separate holders in the same trust domain.

## 2. Where the trust lies

| Custody model | Sensitive location | Consequence of compromise |
| --- | --- | --- |
| Centralized signing service | Its signing device and access controls | An authorized client may be able to request signatures. Export depends on the device. |
| Generate then split | The original generator and any retained copies | Compromise during generation can expose the original key. |
| Dealerless threshold generation | Independent holders, their hosts and provisioning channels | Collecting enough same-epoch shares compromises that master. A smaller coalition can disrupt service or expose its protocol state. |

In the reference deployment, Rootance isolates committees by role (actual authority always follows the on-chain certified roster):

- **Root CA committee**: `11-of-16` (at least 11 of 16 independent signers required);
- **Issuing CA (ICA) committee**: `9-of-13` (at least 9 of 13 required);
- **`PQ-TKD` key-derivation committee**: `9-of-13` (at least 9 of 13 required).

---

## 3. Inside a Signer's Hard Drive: The 4-Layer Isolated Vault

Inside each `rta-signer` daemon (implemented in `crates/rta-node/src/signer_vault.rs`, `signer_material.rs`, and `signer_tkd_masters.rs`), local custody is separated into four encrypted layers:

```mermaid
flowchart TB
    Pass["Operator Local Passphrase (never on-chain)"] -->|"Argon2id 64 MiB · 3 passes"| RootKey["Vault Root Key"]
    RootKey -->|"ChaCha20-Poly1305"| VaultMeta["1. Root Vault (vault_meta): persistent auth_sk_seed + ephemeral epoch kem_dk"]

    VaultMeta -->|"Epoch-bound key SHA3(node_id + epoch + kem_dk)"| StaticMeta["2. Quasi-Static Metadata (tkd_slots): single-share HEADER + SLOT_INDEX + RETIRED"]
    VaultMeta -->|"Epoch-bound key (per-slot AEAD)"| Blobs["3. Chunked Disk Blobs (VSK1 Blobs): 64-slot one-time blinding chunks (cold on disk, unlinked once spent)"]
    VaultMeta -->|"Persistent identity key auth_sk_seed"| HotMeta["4. WAL & Dispute Meta (nonce_wal + scoped_runtime_meta): 128B anti-replay WAL + cross-epoch BINDINGs (zero trapdoor secret)"]
```

1. **Root Vault (`vault_meta`)**: Protected with memory-hard `Argon2id` (`64 MiB`, 3 passes) + `ChaCha20-Poly1305` and CRC32 ping-pong persistence. It stores two distinct keys:
   - A **persistent node identity key** (`auth_sk_seed`) used to authenticate protocol messages and protect cross-epoch dispute evidence;
   - An **ephemeral per-epoch key** (`kem_dk`) that the software replaces on committee rotation.
2. **Per-Master Share Headers (`HEADER` in `tkd_slots`)**: Holds only this node's **single share** of each live master trapdoor, encrypted under the **epoch-bound** `kem_dk` and authenticated (AAD) against the finalized on-chain anchor commitment.
3. **One-time blinding slots** are encrypted individually and packed into cold disk chunks of at most 64 slots. During provisioning, ceremony participants verify new slots in batches (up to 22 slots per proof) before syncing every chunk and publishing the updated header and index. The input shares, metadata, and cryptographic workspace occupy memory separately.
4. **The WAL and dispute records** bind the master, epoch, session, use index, slot, and delivered output. Before returning a share, a signer syncs the WAL and retains the public inputs needed if a delivery is challenged. Before committee rotation, it generates and durably saves proofs for any deliveries still inside their dispute window, encrypted under its persistent identity key. If an older record lacks retained inputs, rotation waits until that record's dispute window expires.

## 4. What happens after compromise or failure

- **Compromised holder.** Root access permits copying the local share and impersonating that holder. Threshold confidentiality assumes fewer than the required number of independently secured holders are compromised, along with secure protocol transcripts and implementation.
- **Cross-epoch compromise.** Resharing preserves the public key and replaces the distribution of shares. Operators must protect old snapshots, swap, recovery credentials and storage replicas. Sufficient old shares remain sensitive even after the chain retires an epoch.
- **Unauthorized request.** An honest signer checks the finalized order, its master and the committee commitments before reserving a slot. A copied share gives an adversary the capabilities of the compromised member.
- **Private extraction.** A client supplies its own transport public key and verifies the recovered identity key. Public timelocks deliberately use a reproducible transport keypair so everyone can recover the same archived result.
- **Faulty delivery or missing data.** An optimistic delivery can be challenged against the actual signed output. A challenge has a deadline. A missing beacon ciphertext stops settlement until recovery. A quorum of available, correctly provisioned participants is required for progress.
- **Blockchain authorization & on-chain `RTA` stake slashing.** If every threshold node belonged to one company or non-profit organization, a single administrative directive could still assemble a quorum. Rootance instead anchors threshold committees in a decentralized PoS-BFT blockchain: honest signers refuse any request lacking finalized `43-of-64` consensus authorization (no blind signing), and each independent L2 operator posts substantial per-source `RTA` self-bond (`100,000 RTA` mainnet reference floor with a mandatory **28-day physical wall-clock unbonding cooldown**). Proven DKG/reshare complaint faults (`25%` slash) or poisoned signing/`PQ-TKD` shares (`50%` slash) deterministically forfeit the offender's collateral on-chain (`50%` permanently burned, `50%` routed to `INSURANCE_POOL`), while two consecutive missed duties suspend `SIGNER_POOL` (`40%`) rewards.

## 5. Rotation and retirement

The active directory supports up to 16 live masters. Rotating a committee requires the complete live set, the next epoch, and the target roster's certificate. A retired-master marker is the local commit point; on restart, the vault finishes removing the corresponding runtime metadata before loading its caches. A previously saved proof can establish what the old signer delivered using only public evidence, valid through the inclusive retention deadline. Fresh ephemeral beacon decryption batches use a dedicated public key per round and consume zero `PQ-TKD` master-key authorizations for covered rounds.

## 6. Deployment boundary

The prototype uses a software vault, memory clearing and logical file deletion. SSD wear levelling, snapshots and external backups affect physical recovery. The current evidence covers deterministic storage interruptions, restart, quorum extraction and an old-epoch proof. Production HSM custody, a complete adaptive security proof and independent cryptographic audit remain open.

## 7. Further Reading & Source Map

- **Application Guides**: [`PQ-TKD` Guide](pq-tkd.md) · [Trusted Time & Randomness Beacon](trusted-time-and-randomness-beacon.md)
- **Protocol Specifications**: [Threshold Protocol 21](threshold-protocol-21.md) · [Threshold ML-DSA](threshold-mldsa65.md) · [Storage Architecture RFC](storage-architecture-rfc.md)
- **Key Implementation Files**:
  - Isolated signer vault & fixed WAL: [`crates/rta-node/src/signer_vault.rs`](../crates/rta-node/src/signer_vault.rs)
  - Epoch-bound vs. persistent dispute material keying: [`crates/rta-node/src/signer_material.rs`](../crates/rta-node/src/signer_material.rs)
  - Chunked multi-master storage, streaming batch handover & crash self-healing: [`crates/rta-node/src/signer_tkd_masters.rs`](../crates/rta-node/src/signer_tkd_masters.rs)
  - Dealerless DKG & resharing: [`crates/rta-mpc/src/tkd_trapdoor_dkg.rs`](../crates/rta-mpc/src/tkd_trapdoor_dkg.rs)
  - Ephemeral `StrongBeacon` threshold PKE (zero master key usage): [`crates/rta-core/src/beacon_pke.rs`](../crates/rta-core/src/beacon_pke.rs)
