# Rootance Whitepaper

**[English](whitepaper.md) | [简体中文](whitepaper.zh-CN.md)** · [Protocol Blueprint](blueprint.md) · [Threshold ML-DSA-65](threshold-mldsa65.md) · [PQ-vetKD](pq-vetkd.md) · [MTC Certificates](merkle-tree-certificates.md) · [L1 Merkle Tree Blocks (MTB)](merkle-tree-blocks.md) · [Trusted Time & Beacon](trusted-time-and-randomness-beacon.md) · [Governance & Roles](governance-and-roles.md) · [User Guide](user-guide.md) · [AccountId Spec](account-id-design.md) · [API Reference](api-reference.md)

**A Decentralized Post-Quantum Threshold Root-of-Trust Network**
*Building a decentralized root of trust for the digital world. — Trust a quorum, not a key vault.*

- **Architecture Scope**: Sovereign PoS-BFT Consensus, Multi-Node Threshold Architecture ([RFC-001](multi-node-architecture-rfc.md)), Four-Pillar Verifiable Storage ([RFC-002](storage-architecture-rfc.md)) & L1 Merkle Tree Blocks ([MTB Guide](merkle-tree-blocks.md))
- **Open-Source License**: Apache-2.0 (`github.com/Rootance/rootance`)
- **Canonical Domain & DNS `CAA` Identity**: `rootance.org` (`0 issue "rootance.org"`)
- **Authority Distinguished Names**: `O=Rootance Authority` (`CN=Rootance Root G1` / `CN=Rootance Issuing CA G1`)

---

## Abstract

Digital trust across the modern internet rests on two fragile foundations. First, classical public-key cryptography built on elliptic-curve discrete logarithms (ECDSA `P-256`) and integer factorization (RSA) admits polynomial-time attacks on fault-tolerant quantum computers, while "Harvest Now, Decrypt Later" (HNDL) interception already threatens long-lived confidential data today. Second, although browser root programs and IETF standards working groups (such as IETF PLANTS Merkle Tree Certificates, TLS certificate compression, and trust-anchor negotiation) are actively eliminating wire-level post-quantum handshake bloat, incumbent Certificate Authorities (CAs) and cloud Key Management Services (KMS) still concentrate root signing authority and master decryption secrets inside single-operator Hardware Security Module (HSM) key vaults—magnifying the blast radius of single-point breaches or mis-issuance when millions of certificates condense under a single signed Merkle tree head.

**Rootance** is a self-sustaining, open-source (Apache-2.0) sovereign blockchain purpose-built for Post-Quantum Threshold Public Key Infrastructure (PKI) and decentralized confidential key derivation. Rootance eliminates single-vault private-key custody by distributing root authority across independent lattice threshold committees: **`11-of-16` and `9-of-13` threshold `ML-DSA-65` (FIPS 204)** sign standard post-quantum X.509 certificates, CRLs, and rolling tree heads; a **`43-of-64` post-quantum Simplex BFT finality plane (`2.0 s` wall-clock slots) and L1 Merkle Tree Block (`MTB`) architecture** anchor **dual-track height-8 tiled IETF PLANTS Merkle Tree Certificates (`ct_mmb_root`) alongside a unified block-header history tree (`L1HeaderTiledLog`)**—keeping both 0-signature Landmark-Relative certificate proofs and historical block landmark proofs **strictly under `1 KB` (verified offline via pure hashing in microseconds)**; and a zero-knowledge-accountable **Module-MP12 true offline `PQ-vetKD`** committee (`51.64 µs` 0-STARK sender encryption, optimistic 1-round blinded key extraction, dispute-only `112 × 4,096` `KoalaBear` `VetKdExtractShareAir` accountability, `59.36 µs` reusable offline decryption) delivers reusable post-quantum identity keys to on-chain applications, cross-network AI agents, and end-to-end encrypted workspaces.

Strategically, Rootance introduces a **Dual-Root Parallel Architecture**: **Track B (Sovereign Native Trust Root)** launches first to secure cross-network AI agent credentials (`PQ-ICCSA`), zero-trust service meshes (SPIFFE / `mTLS`), encrypted workspaces (`dMsg`), IoT fleets, and offline light clients; **Track A (Public WebPKI Compliance Root)** enforces CA/Browser Forum Baseline Requirements and Chrome Quantum-resistant Root Program (`CQRP`) invariants directly inside consensus from Block Zero, creating a clean, auditable path to public browser trust stores under the non-profit **`Rootance Authority`**. Operationally, Rootance pairs deterministic per-block resource admission with an unthrottled **priority revocation lane**—ensuring emergency certificate and identity revocations are never delayed by congestion—while holding consensus validators and threshold key holders cryptographically accountable through verifiable fraud and dispute proofs.

---

## Table of Contents

1. [The Twin Crises of Digital Trust](#1-the-twin-crises-of-digital-trust)
2. [Design Philosophy & Five First Principles](#2-design-philosophy--five-first-principles)
3. [Dual-Root Parallel Architecture: Track B Sovereign Root & Track A WebPKI Root](#3-dual-root-parallel-architecture-track-b-sovereign-root--track-a-webpki-root)
4. [Full-Stack Post-Quantum Lattice Cryptography](#4-full-stack-post-quantum-lattice-cryptography)
5. [Merkle Tree Certificates (MTC), L1 Merkle Tree Blocks (MTB) & the Replayable State Machine](#5-merkle-tree-certificates-mtc-l1-merkle-tree-blocks-mtb--the-replayable-state-machine)
6. [Unified 16-Byte `AccountId` & the Irreversible `pq_lock` Ratchet](#6-unified-16-byte-accountid--the-irreversible-pq_lock-ratchet)
7. [Decentralized Domain Validation (dACME / MPIC) & Sovereign Identity (`PQ-ICCSA`)](#7-decentralized-domain-validation-dacme--mpic--sovereign-identity-pq-iccsa)
8. [Service Admission, Priority Revocation & Cryptographic Accountability](#8-service-admission-priority-revocation--cryptographic-accountability)
9. [Multi-Party Governance Matrix & Off-Chain Legal Bridge](#9-multi-party-governance-matrix--off-chain-legal-bridge)
10. [Threat Analysis & Prototype Honesty Boundaries](#10-threat-analysis--prototype-honesty-boundaries)
11. [Four-Phase Gate-Driven Mainnet Roadmap](#11-four-phase-gate-driven-mainnet-roadmap)
12. [Conclusion & Normative References](#12-conclusion--normative-references)

---

## 1. The Twin Crises of Digital Trust

### 1.1 The Post-Quantum Cutoff & Industry Convergence on Merkle Tree Proofs

Public-key infrastructure faces the sharpest cryptographic transition in internet history:

1. **Classical Asymmetry Obsolescence & HNDL**: Shor's algorithm breaks ECDSA and RSA in polynomial time on a fault-tolerant quantum computer. For confidential communications, private workspaces, and sovereign identity assertions, adversaries are already executing Harvest Now, Decrypt Later (HNDL) collection against classical ciphertexts.
2. **Hard Browser Root Program Deadlines**: Chrome finalized the **MTC-only Chrome Quantum-resistant Root Program (`CQRP`)**—confirming it will not add traditional post-quantum X.509 roots to the Chrome Root Store—while the Chrome Root Program mandates full automation support and `id-kp-serverAuth`-only subscriber certificates effective **`2027-03-15`**. Concurrently, the CA/Browser Forum mandated a stepped compression of maximum TLS subscriber certificate lifetimes: **`200 days → 100 days (March 2027) → 47 days (March 2029)`**. Frictionless automated renewal and compact post-quantum proofs are mandatory operational prerequisites.
3. **The Root-Custody Blind Spot Behind Industry Handshake Optimization**: Standardized lattice signatures (such as NIST FIPS 204 `ML-DSA-65`, with `1,952 B` public keys and `3,309 B` signatures) are kilobyte-scale compared to `64 B` elliptic-curve signatures. To prevent TLS handshake overhead, the broader industry and IETF working groups (including IETF PLANTS, RFC 8879 certificate compression, and trust-anchor negotiation) are rapidly converging on **Merkle Tree Certificates (MTC)**—replacing per-leaf CA signatures with compact hash inclusion paths. Yet wire-format optimization leaves the root governance vulnerability untouched: **when millions of subscriber certificates derive authority from a single periodic Landmark Tree Head, signing power over that tree head becomes even more concentrated than in traditional PKI.**

### 1.2 Structural Fragility of Single-Vault Custody

Whether an incumbent CA issues post-quantum X.509 chains or Merkle Tree Certificates, retaining a **single-vault custodian** topology preserves three structural hazards:

- **Single-Point Compromise Equals Global Forgery**: Whether stored in an offline root vault, an online Issuing CA, or an MTC tree-head signing appliance, a monolithic private key—or a single corporate control plane authorized to invoke it—remains a catastrophic single point of failure. Insider coercion, supply-chain compromise, or validation logic bypasses allow arbitrary domain impersonation or unauthorized subtree signing.
- **Detection After the Fact, Not Prevention Before Issuance**: Certificate Transparency (CT) logs and external mirrors audit certificates *after* a single CA vault has unilaterally signed them; passive logging cannot cryptographically block an unauthorized signature prior to issuance.
- **The Centralized KMS Paradox**: Autonomous AI agents, zero-trust workloads, and end-to-end encrypted platforms require dynamic, identity-scoped secret derivation. Cloud KMS offerings force developers to trust a single cloud provider not to inspect, subpoena-expose, or unilaterally freeze tenant secrets, whereas purely local device keys fail across multi-device recovery and programmable delegation.

QTN addresses both layers by uniting **IETF PLANTS sub-kilobyte Merkle architectures** with **verifiable lattice quorums and a deterministic state machine**: **no single machine, operator, or jurisdiction holds complete root signing authority or master key-derivation secrets, and every certificate log append, revocation, and key derivation executes as a bit-exact replayable consensus transition.**

---

## 2. Design Philosophy & Five First Principles

Every subsystem in Rootance is governed by five non-negotiable engineering principles:

1. **Quorum Over Key Vault**: Across the `11-of-16` Root CA, `9-of-13` Issuing CA, `43-of-64` BFT validator set, and `9-of-13` `PQ-vetKD` committee, the target mainnet architecture ensures full private keys never assemble inside any single-point key vault.
2. **Zero-Float Bit-Exact Determinism**: From polynomial Number Theoretic Transforms (NTT) and tiled Merkle Tree Certificate and block proof verification to monotonic BFT wall-clock slot progression, the consensus kernel executes **zero floating-point operations**, relying exclusively on checked integer arithmetic and RFC 8949 canonical integer-keyed CBOR serialization.
3. **Priority Revocation Never Blocks**: Security infrastructure must never obstruct a compromised operator from revoking a leaked certificate. Gateway revocations (`/acme/revoke-cert` and `/pki/iccsa/revoke`) journal `SystemOp::RevokeCertRecord` on a dedicated priority path, **exempt from block rate limits and `MAX_PENDING_SYSTEM_OPS` backlog caps**.
4. **One-Way Post-Quantum Security Ratchet**: Rootance supports classical `ES256` (NIST P-256) keys and unmodified ACME clients for smooth onboarding, paired with an account-level irreversible boolean `pq_lock` that permanently disables classical elliptic-curve authentication across both the chain kernel and the ACME gateway once sealed in a block.
5. **Cryptographic Accountability Over Implicit Trust**: Validator equivocation, active-MPC transcript faults, and invalid `PQ-vetKD` share deliveries generate deterministic, independently verifiable cryptographic fraud evidence (`ZkSignDisputeProofV4`, `VetKdExtractShareAir`) rather than relying on opaque operator promises.

---

## 3. Dual-Root Parallel Architecture: Track B Sovereign Root & Track A WebPKI Root

Public browser root store inclusion (Chrome, Apple, Mozilla, Microsoft) typically requires 2–5 years of operational history, strict legal entity accountability, and recurring WebTrust / ETSI audits—yet AI agent networks, zero-trust service meshes, and encrypted communication suites need post-quantum, vault-free trust immediately. To break the cold-start deadlock, Rootance runs **two strictly isolated parallel trust tracks over a single replayable PoS-BFT ledger**.

```mermaid
flowchart TB
    subgraph Kernel["Rootance Deterministic Consensus & Threshold Crypto Kernel"]
        BFT["43-of-64 Simplex ML-DSA-65 BFT & Landmark STARKs (2.0s Wall-Clock Slots)"]
        SMT["Dual-Track IETF PLANTS Height-8 Tiled Log (ct_mmb_root)"]
        TDSA["Threshold ML-DSA-65 Committees (Root 11-of-16 / ICA 9-of-13)"]
        VETKD["Accountable 9-of-13 Module-MP12 Offline PQ-vetKD Committee"]
        BFT --> SMT
        BFT --> TDSA
        BFT --> VETKD
    end

    subgraph TrackB["Track B: Sovereign Native Trust Root (PEN 56555.2 · Day-1 Production)"]
        ICCSA["PQ-ICCSA Cross-Network AI Agent Credentials"]
        DMSG["Encrypted Workspaces (dMsg) & Zero-Trust mTLS Meshes"]
        IOT["IoT Device Fleets & < 1 KB 0-Sig Landmark Light Clients"]
    end

    subgraph TrackA["Track A: Public WebPKI Compliance Root (PEN 56555.1 · Rootance Authority)"]
        MTC["CQRP-Aligned Merkle Tree Certificates (< 1 KB Inline Proof)"]
        X509["Threshold ML-DSA-65 Compatible X.509 Certificates (<= 100d)"]
        CRL["Dynamic RFC 9773 ARI + Root/ICA Dual CRLs + Witness Mirrors"]
    end

    SMT --> TrackB
    VETKD --> TrackB
    SMT --> MTC
    TDSA --> MTC
    TDSA --> X509
    TDSA --> CRL
```

### 3.1 Track B: Sovereign Native Trust Root

Track B (`<56555>.2`) anchors trust directly in Rootance's authenticated validator roster (or pinned WOTS landmark anchor) and `43-of-64` BFT finality without waiting on third-party browser gatekeepers:

- **Offline Sub-Kilobyte Verification**: Relying parties pin the validator-set digest or rolling MTC / L1 landmark anchor and verify `< 1 KB` IETF PLANTS Merkle Tree Certificate proofs, post-quantum timestamp tokens (PQ TSA), randomness beacons, and authenticated light-client state proofs completely offline in microseconds—with zero OCSP phone-home latency or browsing-history leakage.
- **Flagship Workloads**:
  - **Cross-Network AI Agent Credentials (`PQ-ICCSA`)**: Cryptographically binds autonomous agents to a unified `AccountId`, corroborated DNS domain ownership, and scoped identity URIs.
  - **Encrypted Workspaces (`dMsg`) & Confidential Collaboration**: Combines MTC identity proofs with `PQ-vetKD` identity-scoped key derivation for seedless encrypted vault recovery and end-to-end messaging without centralized key-escrow servers.
  - **Zero-Trust Microservices (SPIFFE / `mTLS`) & Edge Fleets**: Replaces single-instance internal key vaults with a Byzantine-fault-tolerant threshold authority.

### 3.2 Track A: Public WebPKI Compliance Root

Track A (`<56555>.1`) is legally stewarded by the non-profit **`Rootance Authority`** (`O=Rootance Authority`) and **hard-codes WebPKI Baseline Requirements and Chrome `CQRP` invariants directly into consensus state transitions from Block Zero**:

| Compliance Dimension | WebPKI / CQRP Mandate | QTN Consensus Enforcement |
| :--- | :--- | :--- |
| **Strict EKU Isolation** | Server TLS authentication and S/MIME email protection must never co-exist in one leaf cert | `EndEntityTlsServer` encodes pure `id-kp-serverAuth`; `EndEntitySmime` encodes pure `id-kp-emailProtection`; mixed EKUs are deterministically rejected |
| **Inclusive Validity Cap** | `<= 100 days` inclusive by March 2027 (`<= 47 days` by March 2029) | Inclusive bound `notAfter = notBefore + days * 86,400 - 1` capped strictly at `<= 100 days` (default `90 days = 3,888,000` 2s slots; `shortlived` profile exact `7 days = 604,800 s`) |
| **Serial Number Entropy** | CA/B Forum BR §7.1 requires $\ge 64$ bits of CSPRNG positive serial entropy | 16-byte positive **126-bit** CSPRNG serials for X.509 (ACME gateway draws from OS CSPRNG; on-chain tx requests derive deterministically from `block_entropy` and tx index), or `(log_number << 48) \| index` for PLANTS MTC |
| **8-Hour Fresh DNS CAA** | BR §3.2.2.8 requires CAA verification within 8 hours prior to issuance | Checked before challenge validation and enforced within `CAA_MAX_AGE_SECS = 8 h` at ACME `finalize` (`0 issue "rootance.org"`) |
| **Dual-Tier CRLs & Monotonic `cRLNumber`** | Both leaf CRL and Root-signed ICA CRL required with strictly monotonic numbering | Publishes `/pki/crl.pem` (leaf) and `/pki/root-crl.pem` (Root-signed ICA) with 7-day `nextUpdate`, auto-resigning immediately on revocation or at 3.5 days; subscriber reason codes restricted to `{0, 1, 3, 4, 5, 9}` |
| **Dynamic RFC 9773 ARI** | Automated short-notice renewal orchestration | `/acme/renewal-info/{certID}` serves a window at `2/3` lifetime (`Retry-After: 21600`) and shifts immediately to `[now, now + 1h]` upon revocation |
| **Witness Cosigning & Certified HSM Path** | Split-view protection via external witnesses & FIPS 140-3 Level 3 custody | Implements IETF PLANTS (`draft-ietf-plants-merkle-tree-certs`) RFC 9925 unsigned MTC CA trust anchors (`id-pe-mtcCertificationAuthority-SHA256 = 1.3.6.1.5.5.7.1.38`), `id-alg-mtcProof = 1.3.6.1.5.5.7.6.67` Standalone & 0-signature Landmark-Relative MTCs, `CA + >= 2` independent Mirror Cosigner quorum, and height-8 (`8,192 B` immutable tile) `C2SP mtc-tlog` serving; mainnet targets certified **FIPS 140-3 Level 3 HSM** cosigning & WebTrust/CCADB audits |

---

## 4. Full-Stack Post-Quantum Lattice Cryptography

Rootance eliminates every dependency on integer factorization, elliptic curves, or bilinear pairings across its core trust planes, grounding all threshold primitives in **Module Learning With Errors (MLWE)**, **Module Short Integer Solution (MSIS)**, and **hash-based zero-knowledge STARKs (Plonky3 `KoalaBear`)**.

| Subsystem | Quorum & Ring Parameters | Hardness Assumption & Internal Security Estimate (Pending External Audit) | Protocol Role |
| :--- | :--- | :--- | :--- |
| **Threshold `ML-DSA-65` Signing** | Root `11-of-16` ( $f = 5$ ) / ICA `9-of-13` ( $f = 4$ ) <br> $q = 8,380,417$ (23-bit NTT), $(K, L) = (6, 5)$, $N = 1,280$ | Bit-exact FIPS 204 output (`1,952 B` PK, `3,309 B` sig); key shares carry `~182-bit` classical / `~165-bit` quantum MLWE strength | Signs standard X.509 Root, Issuing CA, compatible leaf certificates, and dual-tier CRLs via hardware-accelerated $\mathrm{GF}(2^4) \subset \mathrm{GF}(2^{128})$ accountable bit-sliced MPC |
| **Simplex BFT Finality & WOTS-C Landmark STARKs** | `43-of-64` ( $f = 21$ ) attributable `ML-DSA-65` voting <br> `KoalaBear` $p = 2^{31} - 2^{24} + 1$ quintic ext + 58-query FRI | FIPS 204 L3 header voting + two-layer asymmetric `FinalityAggregateAir` **`>= 131.8-bit` unconditional Proven Johnson-Bound** (single-host simulator retains $Q_C = 2^{52} - 4095$ fast lattice plane) | Certifies fixed `~460 B` `SimplexHeader` finality (`250 ms` burst / `2.0 s` wall-clock slots) and 30-slot `< 1 KB` 0-signature historical landmarks |
| **Module-MP12 True Offline `PQ-vetKD`** | Dynamic `t-of-n` (`9-of-13` / `11-of-16`) <br> $Q = 2^{30} - 2^{18} + 1$, $(k, m_0, m_1) = (6, 12, 30)$, $\mathrm{sk} = 42$ | `148.0-bit` classical / `134.4-bit` quantum Core-SVP trapdoor & FO-IBE; dense-ternary `188.3b / 170.9b` $\mathbb{Z}_Q[Y] / (Y^{2048} + 1)$ Ring-LWE transport blinding; dispute-only `131.70b` Proven Johnson-Bound `VetKdExtractShareAir` | `51.64 µs` 0-STARK offline sender encryption + optimistic 0-STARK 1-round blinded identity-key extraction (`59.36 µs` reusable offline decryption) across `AccountPrivate`, `VerifiedDomain`, `TimeLock`, `TimeLockUnixSec`, and round-finalized `StrongBeacon` |
| **Wire Format & Account Auth** | `cbor2` (RFC 8949) + `cose2` (RFC 9052 / 9053 / 9964) | `ML-DSA-65` (`COSE -49`, `kty: AKP`) post-quantum; `ES256` (`COSE -7`, `33 B` compressed SEC1) transitional support | Canonical integer-keyed serialization, account registration PoP, signed Passkey transactions, and `X25519 + ML-KEM-768 + ML-DSA-65` hybrid P2P transport |

### 4.1 Threshold `ML-DSA-65` (Zero-Modification FIPS 204 Compatibility)

Operating over the polynomial ring $R_q = \mathbb{Z}_q[X] / (X^{256} + 1)$ (modulus $q = 8,380,417$), distributed `ML-DSA-65` must enforce rejection sampling on $z = y + c \cdot s_1$ and low-bit rounding hints without leaking key-share correlations across aborted attempts. QTN hardens its threshold signing pipeline with six defenses:

1. **Uniform Mod-9 Share Summation** ( $f + 1$ contributors): At least $f + 1$ contributors (`5` for `9-of-13`, `6` for `11-of-16`) sample uniform $\mathcal{U}[-4, 4]$ polynomials summed modulo 9, matching the exact FIPS 204 secret distribution.
2. **Share commitments.** Each worker binds its private openings to the committee and slot using salted Poseidon2 commitments. The offline ceremony checks the committed lift and its proof before staging a bundle.
3. **Strict High-Bits Truncation** ( $w_1 = \mathsf{HighBits}(Ay)$ ): Sixteen-slot pre-signature bundles assemble unbiased 20-bit nonces inside malicious-secure bit-sliced MPC (`~97%` per-bundle hit rate), exporting only $w_1$ while never opening $w_0$ or rejected $z$ candidates.
4. **Accountability.** The signed delivery header commits to the authorized message. Normal delivery carries no STARK. A dispute can use a signed `SignAndShareAir` proof, a recipient-specific ciphertext replay or two conflicting signed broadcasts bound to the same lock. Rejected responses stay private. Timeouts and uncorroborated alarms incur no penalty.
5. **Write-ahead journal.** A holder syncs its 128-byte journal frames before releasing shares. Recovery retires interrupted allocations. Checkpoints record the journal size. Rolling back all local storage together requires separate operational safeguards.
6. **Independent Release Gate & `ExcludeSilent` Live Quorum Selection**: Before an aggregated signature leaves the aggregator, an independent FIPS 204 implementation (the `fips204` crate) must accept it under the committee public key, withholding arithmetic or fault-injection errors. Unreachable or silent replicas are isolated automatically and retried with a fresh pre-signature bundle, never reusing a spent bundle across different signer sets.

### 4.2 `43-of-64` Simplex Post-Quantum BFT Finality & Two-Layer Asymmetric Landmark STARKs

To combine attributable double-sign slashing, high-throughput block execution, and sub-kilobyte historical light-client verification, the multi-host consensus stack (`crates/rta-node`) pairs **Commonware `simplex` attributable `ML-DSA-65` header voting with 30-slot two-layer asymmetric WOTS-C Landmark STARK aggregation** (while retaining the 52-bit NTT prime $Q_C = 2^{52} - 4095$ noise-flooding plane with `FLOOD_BOUND = 2^40` in the single-host Devnet simulator):

- **Fixed `~460 B` `SimplexHeader` Voting & Wall-Slot Decoupling**: Validators sign compact header digests (referencing a 2-byte sorted validator index rather than an inline `1,952 B` public key), supporting `250 ms` burst blocks under active load and `2.0 s` physical wall-clock slots (`15,768,000` slots/year) with zero extra base emission on same-slot burst blocks.
- **Two-Layer Asymmetric 58-Query `FinalityAggregateAir` Landmarks**: Each validator locally derives its own `2,048` per-epoch landmark WOTS-C public keys in `< 15 ms`; every 30 wall-clock slots, background aggregation compresses $2f + 1$ validator endorsements into a single **`>= 131.8-bit` unconditional Proven Johnson-Bound** Plonky3 `KoalaBear` STARK, enabling `< 1 KB` 0-signature offline verification for all covered blocks, beacons, and timestamps.

### 4.3 Module-MP12 True Offline `PQ-vetKD` (FO-IBE)

Every live master requires a public test extraction during handover, charged to its maintenance allowance. Both committees must endorse the handover. The incoming quorum attests to the exact test outputs. During distributed preprocessing the triple source limits confidentiality to at most `min(t−1, n−t, floor((n−1)/3))` colluding participants. Participants verify masked opening proofs during offline ceremonies. Ordinary online extraction remains proof-free. The [vetKD implementation notes](pq-vetkd.md) describe the remaining reliance on joint custody.

The [multi-master correctness study](research/pq-vetkd/README.md) rules out 17-bit rounding for these parameters. The conditional bound for exact 30-bit encoding covers honest decoding. Active security of the full construction remains an open proof obligation. Simplex explicit-master orders reserve and consume the certified key’s own budget. Covered public UTC deliveries write a key-scoped archive.

Offline encryption and decryption timings are the medians of 15 batch means for a 64-byte message with a warm validated MPK, using the repository test profile on one M1 Pro. [Method and data](research/pq-vetkd/README.md)

QTN re-architects verifiable encrypted threshold key derivation on **Module-MP12 lattice trapdoors** (parameters $k = 6, m_0 = 12, b = 64, \ell = 5, m_1 = 30, \mathrm{sk} = 42$ over $R_Q = \mathbb{Z}_Q[X] / (X^{256} + 1)$, modulus $Q = 2^{30} - 2^{18} + 1 = 1,073,479,681$, delivering `148.0-bit` classical / `134.4-bit` quantum Core-SVP security):

1. **Pure Offline Sender Encryption (`51.64 µs`, `0` STARK, `0` RPC)**: Senders encrypt directly against the static master public key $\mathsf{MPK} = (\rho_A, B = G - A_0 R \bmod Q)$ and chain-bound target scope (`AccountPrivate`, `VerifiedDomain`, `TimeLock`, or `TimeLockUnixSec`) using Fujisaki–Okamoto re-encryption and authenticated encryption, with zero per-ciphertext zero-knowledge proofs or blockchain calls.
2. **Optimistic 1-Round Blinded Reusable Key Extraction (Dispute-Only 58-Query Proven Johnson-Bound `112 × 4,096` `KoalaBear` `VetKdExtractShareAir`)**: Authorized receivers extract their reusable identity secret key $\mathbf{sk} _ {\mathsf{id}}$ once. Using active-secure oblivious `SampleG` (`sample_g_draws = 1`, with $\sigma _ G = 150$, $\sigma _ {\mathrm{pre}} = 150,000$, and $\beta _ {\mathrm{sk}} = 1,125,000$, zero public `SampleG` seed) and dense-ternary $\mathbb{Z}_Q[Y] / (Y^{2048} + 1)$ Ring-LWE transport blinding, replicas release blinded shares after `fsync`ing a monotonic `128 B` WAL tombstone (`0` STARKs on the happy path; `58`-query `131.70-bit` Proven Johnson-Bound / `134.12-bit` conjectured `VetKdExtractShareAir` invoked strictly on dispute). One round refers to the receiver’s request and receipt. Holders exchange multiple authenticated Mesh messages. They persist the actual epoch slot before reading its secrets and sync the delivery path and dispute digests before returning a contribution.
3. **Algebraic Self-Verification, Reusable Offline Decryption (`59.36 µs`) & MPK-Invariant Reshare**: Receivers unblind, verify $[A_0 \mid B] \mathbf{sk} _ {\mathsf{id}} \equiv \mathbf{u} _ {\mathsf{id}} \pmod Q$ and $\lVert \mathbf{sk} _ {\mathsf{id}} \rVert _ {\infty} \le \beta _ {\mathrm{sk}}$ locally, and decrypt past and future ciphertexts for the same identity offline—while $\mathsf{MPK} = (\rho_A, B)$ remains bit-identical across dynamic committee reshares.

---

## 5. Merkle Tree Certificates (MTC), L1 Merkle Tree Blocks (MTB) & the Replayable State Machine

### 5.1 Sub-Kilobyte Dense IETF PLANTS Scaling

Under QTN's IETF PLANTS (`draft-ietf-plants-merkle-tree-certs`) Merkle Tree Certificate architecture, routine TLS handshakes omit multi-level CA post-quantum signature chains. Instead, canonical `MTCLogEntry` records append into physically partitioned dual-track height-8 (`8,192 B` immutable tile) `C2SP tlog-tiles` trees (`Track A 56555.1` `log_number 1..=32768`, `Track B 56555.2` `log_number 32769..=65535`) committed into every finalized block's `ct_mmb_root`. Under Rootance IANA PEN `56555` + C2SP log-prefix OID `1.3.6.1.4.1.64829.2.2` (`SEQUENCE OF IA5String`) and the `0x06` `ML-DSA-44` `c2sp.org/signed-note` profile, QTN serves two complementary certificate forms—self-contained **Standalone cosigned MTCs** (`CA + >= 2` independent external Mirror Cosigners for cold peers) and `< 2 µs` **0-signature Landmark-Relative MTCs** for landmark-synced clients:

| Entries in Landmark Window $W$ | Inclusion Path Siblings | 0-Signature Landmark-Relative `mtcProof` | Standalone Cosigned MTC (`CA + 2 Mirrors`) | Ratio vs. Single `ML-DSA-65` Signature (`3,309 B`) |
| :--- | :---: | :---: | :--- | :--- |
| `256` (`1` height-8 tile) | `8` | **`~300 B`** (`0` sigs) | `~10.3 KB` (self-contained 3-party cosigs + path) | **`9.1%` of one signature** |
| `65,536` (`256` tiles) | `16` | **`~556 B`** (`0` sigs) | `~10.6 KB` | **`16.8%` of one signature** |
| `1,048,576` (`1M` window) | `20` | **`~684 B`** (`0` sigs) | `~10.7 KB` | **`20.7%` of one signature** |
| `16,777,216` (`16.7M` window) | `24` | **`~812 B` (strictly `< 1 KB`)** | `~10.8 KB` | **`24.5%` of one signature** |

Even across multi-million-certificate landmark windows, a 0-signature Landmark-Relative `id-alg-mtcProof` (`1.3.6.1.5.5.7.6.67`) fits strictly under `1 KB`—less than a quarter of a single bare `ML-DSA-65` signature and well within one Ethernet MTU and TCP initial congestion window—while the mandatory clock-anchored 12-step verifier (`verify_mtc_certificate`) enforces trust-anchor binding, serial-range isolation, landmark validity, and CA-signed `RevokedSerialRange` $O(\log R)$ binary-search exclusion completely offline.

A landmark-relative certificate relies on a checkpoint the client has authenticated. The publisher pins the CA and mirror keys per track and verifies signatures binding the log identity, prefix length, root and observation time. Track A requires the CA and two independent mirror organizations. Track B requires the CA and one independent witness organization. Rotated keys from one operator count once.

### 5.2 L1 Merkle Tree Blocks (`MTB`), Surgical Witness Separation & Deterministic Replay

QTN brings the same tiled Merkle tree and landmark design down into the L1 blockchain substrate itself (see the [L1 Merkle Tree Blocks Guide](merkle-tree-blocks.md) and [RFC-002](storage-architecture-rfc.md)), enforcing a strict **zero off-block state mutation** invariant across every finalized `SimplexHeader`:

- **`state_root`**: Unified 21-namespace active state root (`QtnStateDb::root()` supporting both `KeyValueProof` and `ExclusionProof` across `GLOBAL`, `ACCT`, `DELEG`, `RVOTE`, `CERT`, `IDENT`, `DACME`, `SIGNER`, `COMM`, `SLASH`, `REWARD`, `SYSCALL`, `RECEIPT`, `SYSOP`, `THIST`, `BBUF`, `BEACON`, `VK`, `APPC`, `APPR`, `STKCP`);
- **`parent_header_log_root` & `ct_mmb_root`**: Unified height-8 RFC 9162 block-header tiled log root (`L1HeaderTiledLog`, allowing descendant certificates and 30-slot `L1LandmarkRecord` checkpoints to endorse all ancestor blocks, serving `< 1 KB` 0-signature `"simplex-landmark"` proofs and static `/chain/tlog/tile/*` CDN tiles) alongside the dual-track IETF PLANTS transparency log root;
- **Surgical Post-Quantum Witness Separation & Four Intra-Block RFC 9162 Subtrees (`tx_subtree_root`, `system_ops_subtree_root`, `receipts_subtree_root`, `witness_subtree_root`)**: Strips transient `3,309 B` authentication signatures into `DetachedWitnessBundle` (verified in full before live `Notarize` voting and prunable from `PrunableAuthArchive` 24 hours after landmark coverage, cutting archival footprint by `92%–96%`), paired with lock-free `ChainAuthSnapshot` parallel pre-verification, tri-state `MapSavepoint` single-pass filtering, `CH_MEMPOOL_BATCH` primary/backup deduplicated micro-batches, and `~1.35 KB` `CompactProposal` broadcasts supporting up to **`1,024` post-quantum transactions per block**;
- **[Simplex Threshold Protocol](threshold-protocol-21.md) & 17 Typed `SystemOp` Variants**: Commits payer, expiry, execution lock, master-key usage, and historical dispute evidence (bounded per-order attempt accounting with signed-genesis key slots activating only after verified on-chain committee self-tests), alongside ordered digests of `FaucetCredit`, `RegisterAccount`, `SeedSponsorAccount`, `UpsertCertRecord`, `AppendMtcLogEntry`, `RevokeCertRecord`, `SetCertOwner`, `BindIdentity`, `SupersedeIdentity`, `RotateCredential`, `SlashValidator`, `SubmitBeaconSeed`, `AnchorTimestampDigest`, `ArchivePublicTimelockKey`, `Threshold`, and `EnqueueGatewayOrder`;
- **BFT Wall-Clock & Two-Layer PQ Randomness Commitments**: Monotonic 2-second wall-slot delta (`0` on same-slot burst blocks), deterministic state commitments, and `block_entropy` (`FastBeacon` mixing proposer stateless-seed `RANDAO` reveal with the round-finalized `StrongBeacon`).

Via `replay_block` and witness-pruned `replay_canonical_block`, any auditing node re-executes historical blocks from parent state—even after 24-hour transient witness bundles have been pruned—and reproduces bit-identical state roots, while the zero-`commonware-*`-dependency `rta-cli` verifies account, certificate, beacon, and post-quantum timestamp proofs offline.

---

## 6. Unified 16-Byte `AccountId` & the Irreversible `pq_lock` Ratchet

### 6.1 Three-Way Bijection & System-Reserved Namespace (`0 ..= u32::MAX`)

QTN unifies L1 PoS-BFT accounts, Passkey transactions, ACME v2 (`kid`), `PQ-ICCSA`, and `PQ-vetKD` under a **single 16-byte (`128-bit`) big-endian `AccountId` (`u128`)**:

- **Strict 22-Character Base64URL Bijection**: Raw `[u8; 16]` bytes (encoded as `17 B` `bstr(16)` in CBOR), `u128`, and 22-character unpadded Base64URL strings form an exact $1 : 1$ bijection. Because $22 \times 6 = 132$ bits carry 4 trailing padding bits, those 4 bits MUST be zero—restricting the 22nd character to `{A, Q, g, w}` (`^[A-Za-z0-9_-]{21}[AQgw]$`) and eliminating string malleability.
- **System-Reserved Low 32-Bit Range (`0 ..= u32::MAX`)**: Every ID with zeroed high 96 bits starts with `AAAAAAAAAAAAAAAA` (16 `'A'`s) in Base64URL and is permanently reserved for keyless protocol accounts (`0..=6`), built-in system module namespaces (`0x0100..=0x0105`), and `TESTNET_RESERVED_START = 0x8000_0000` (prohibited on mainnet).

### 6.2 Tail-Nonce 15× Single-Permutation Vanity Speedup & Zero-Key Outsourcing

Registrable user accounts (`> u32::MAX`) derive deterministically from the canonical initial public key and a 128-bit `nonce`:

$$
\mathsf{AccountId} = \mathsf{SHA3\text{-}256}\big(\texttt{"QTN-ACCOUNT-ID|"} \parallel \mathsf{i32be}(\mathsf{alg}) \parallel \mathsf{u32be}(|\mathsf{pk}|) \parallel \mathsf{pk} \parallel \mathsf{u128be}(\mathsf{nonce})\big)[0..16]
$$

Placing `nonce` at the **tail** eliminates the post-quantum hashing penalty:

- An `ML-DSA-65` public key is `1,952 B` (`1,975 B` with header). SHA3-256 absorbs input in `136 B` sponge blocks.
- The first `14` full blocks (`1,904 B`) depend *only* on the static public key; the `71 B` remainder plus the `16 B` `nonce` totals **`87 B < 136 B`** (similarly `72 B` for `ES256`, `127 B` for `ML-DSA-44`, and `47 B` for `ML-DSA-87`).
- Miners pre-absorb the static public key once, clone the `~224 B` sponge state, and execute **exactly 1 `Keccak-f[1600]` permutation per candidate `nonce` instead of 15 (`15×` speedup)**—and because derivation requires only the public key, vanity searches can be outsourced to untrusted GPU clusters with **zero private-key exposure**.
- On-chain `RegisterAccount` enforces a mandatory domain-separated `COSE_Sign1` Proof-of-Possession (PoP) over `(AccountId, derivation_nonce, cred_id, pq_lock)`, preventing mempool front-running and parameter tampering.

### 6.3 Multi-Key Rotation & the Irreversible `pq_lock` Ratchet

Each `AccountState` binds up to 16 credentials (`COSE -7` `ES256` and `COSE -49` `ML-DSA-65`), and the ACME gateway reads `credentials` and `pq_lock` directly from `QuantumTrustChain.accounts` with zero state duplication.

Once an owner engages **`pq_lock = true`** (via on-chain `RotateOrAddPasskey` or ACME `POST /acme/key-change` with `"pqLock": true`):
1. `pq_lock` latches **monotonically and irreversibly** (`false → true`);
2. Classical `COSE -7` (`ES256`) signatures are **permanently rejected** across every state-mutating transaction and ACME endpoint;
3. Built-in **`LOCKOUT_GUARD` invariants** refuse any mutation that would remove an account's last remaining credential—or its last `ML-DSA-65` credential while `pq_lock` is active.

---

## 7. Decentralized Domain Validation (dACME / MPIC) & Sovereign Identity (`PQ-ICCSA`)

### 7.1 Drop-In RFC 8555 Post-Quantum ACME Gateway

QTN exposes a 15-route **RFC 8555 (ACME v2)** and **RFC 9773 (ARI)** gateway compatible with unmodified standard clients (Certbot, Caddy, Traefik, Lego, Kubernetes `cert-manager`):

- **Six Purpose-Scoped Profiles**: Track A offers pure-`serverAuth` `tls-server` (90 days), `shortlived` (7 days + dynamic ARI), and IETF PLANTS `mtc` (`mtc-track-a`, 7 days); Track B offers pure-`clientAuth` `tls-client`, URI-SAN-capable `mtls`, and sovereign IETF PLANTS `mtc-track-b`.
- **Quorum Challenge Validation & MPIC Path**: After CNAME-aware RFC 8659 `CAA` verification and private-IP SSRF blocking, dACME attestors validate `HTTP-01` or pure-Rust RFC 1035 `DNS-01` (`*.example.com` wildcards supported) in parallel. Every requested DNS SAN needs its own BFT quorum of distinct attestors (`dacme_quorum()` equals $n - \lfloor (n - 1) / 3 \rfloor$, `9` of the `13` devnet attestors; otherwise `DACME_QUORUM_REQUIRED`), independent of the `9-of-13` ICA signing committee, whose signing quorum is never drawn from the attestors. On the local devnet the replica daemons double as attestors; mainnet moves attestation to geographically distributed L1 validators performing multi-ASN Multi-Perspective Issuance Corroboration (MPIC).

### 7.2 On-Chain Identity Registry & `PQ-ICCSA` Agent Credentials

For cross-organization AI agents and zero-trust workloads, QTN maintains an on-chain **`IdentityRegistry`** enforcing four deterministic namespace rules—with re-binding atomically superseding (`reason = 4`) prior active records in the same block:

| Identity URI Form | Consensus Authorization & Ownership Rule |
| :--- | :--- |
| **`scheme://<dns-name>/...` & `did:web:<dns-name>`** | Caller account must hold a fresh corroborated dACME authorization for `<dns-name>` (a fresh DNS proof also transfers ownership cleanly upon domain sale) |
| **`rta://<AccountId>/...`** | Account-scoped namespace; exclusively registrable, rotatable, and revocable by `<AccountId>` |
| **`urn:<nid>:<nss>` & non-web `did:<method>:<id>`** | First-come, owner-only thereafter; ownership persists across revocations to prevent name squatting |
| **`dns:...`** | Reserved for validated ACME domain bindings |

Remote peers verify an agent's organizational identity, domain authority, post-quantum `ML-DSA-65` signature, and non-revoked block freshness locally in microseconds via an attached `< 1 KB` Merkle inclusion proof—and pair `PQ-ICCSA` with `PQ-vetKD` to establish escrow-free post-quantum channels across encrypted workspaces (`dMsg`).

---

## 8. Service Admission, Priority Revocation & Cryptographic Accountability

Public trust infrastructure requires predictable latency under load, guaranteed emergency revocation during active incidents, and attributable fault isolation across independent operators—without exposing relying parties or certificate automation pipelines to speculative fee spikes.

### 8.1 Bounded Block & Committee Admission

Rootance decouples physical time from block height using a **bounded monotonic BFT wall clock (`2.0 s` wall-clock slots)** while bounding per-block execution work:

- **Deterministic Block Admission Caps**: Each finalized block enforces strict structural ceilings on canonical transaction entries, detached `COSE_Sign1` post-quantum witnesses, and queued threshold committee orders (`ML-DSA-65` X.509 issuance, `PQ-vetKD` key extraction, and `StrongBeacon` round resolution).
- **Short-Lived Certificate Preference**: IETF PLANTS Merkle Tree Certificate registrations (`7-day` short-lived profile) commit compact leaves into the height-8 tiled transparency log (`ct_mmb_root`) without invoking interactive online `ML-DSA-65` per-leaf signing rounds, reserving interactive `9-of-13` threshold signing capacity for legacy X.509 compatibility and periodic Landmark checkpoints.

### 8.2 Dedicated Priority Revocation Lane

Revoking a compromised TLS server key, mutual-TLS workload certificate, or `PQ-ICCSA` agent credential is a non-negotiable public security operation:

- **Congestion-Exempt Gateway Revocation**: `POST /acme/revoke-cert` (RFC 8555) and `POST /pki/iccsa/revoke` validate subscriber or domain authorization and immediately journal `SystemOp::RevokeCertRecord` through a dedicated priority lane—**exempt from ordinary per-block admission throttling and `MAX_PENDING_SYSTEM_OPS` queue caps**.
- **Immediate CRL & RFC 9773 ARI Propagation**: Every finalized revocation immediately advances the monotonic `cRLNumber`, re-signs the active CRL, updates the $O(\log R)$ sorted revocation range commitment for Landmark MTC verifiers, and shifts RFC 9773 ACME Renewal Information (`GET /acme/renewal-info/{cert_id}`) to an immediate renewal window so automated ACME clients replace compromised credentials without manual intervention.

### 8.3 Attributable Consensus & Threshold Accountability

Every consensus and threshold committee role operates under machine-verifiable accountability:

1. **L1 Simplex BFT Equivocation & Clock Bounds**: Double-voting on conflicting proposals at the same view produces compact, self-verifying `ML-DSA-65` equivocation evidence; live block proposals exceeding `MAX_FUTURE_CLOCK_SKEW_MS = 5,000` are deterministically rejected by honest validators.
2. **L2 Active-Secure MPC & Zero-Knowledge Dispute Proofs**: Online threshold `ML-DSA-65` signing verifies $\mathrm{GF}(2^{128})$ SPDZ MACs and echo transcripts *before* opening masked shares (`Zero Rejected-z Leakage`). Any malformed share or reshare dealing is attributable via 58-query Proven Johnson-Bound `KoalaBear` STARKs (`ZkSignDisputeProofV4`, `ReshareDealAir`, `ReshareAccAir`).
3. **Optimistic `PQ-vetKD` with Dispute-Only STARK Verification**: Happy-path identity key extraction runs with zero STARK prover overhead; if an encrypted share fails local lattice relation checks against committed verification keys, `VetKdExtractShareAir` (`112 × 4,096`) pinpoints the faulty signer replica on-chain, and `28-day` L2 signer cooldown windows prevent rapid exit after a fault.

### 8.4 Standard ACME EAB & Enterprise Integration

Rootance preserves 100% wire compatibility with standard enterprise certificate automation (`certbot`, `caddy`, `acme.sh`, `cert-manager`). Organizations and platform operators authenticate automated enrollment fleets via standard **RFC 8555 §7.3.4 External Account Binding (`HS256` EAB)** or on-chain `COSE_Sign1` Passkey credentials without custom billing proxies or proprietary client plugins.

---

## 9. Multi-Party Governance Matrix & Off-Chain Legal Bridge

Bridging a decentralized PoS-BFT state machine with regulated public browser root programs requires explicit separation of powers across nine stakeholder groups (specified in full in [governance-and-roles.md](governance-and-roles.md)):

1. **Separation of Powers & Zero God-Keys**: L1 block finality and domain corroboration (validators), L2 threshold share and HSM custody (independent signers), and Track A legal/audit representation (non-profit `Rootance Authority`) are structurally separated. The Foundation holds **zero backdoor recovery keys**, cannot mutate ledger state outside finalized blocks, and cannot unlock `pq_lock`; conversely, operators cannot bypass pure EKU, `<= 100-day` validity, or 8-hour fresh CAA rules enforced in consensus.
2. **Four Pre-Mainnet Legal Instruments**:
   - **RFC 3647 Certificate Policy & CPS (CP/CPS)**: Binds Dual-Track isolation, validity bounds, and CRL/ARI SLAs for CCADB audits;
   - **ACME Subscriber Agreement**: To be published via `/acme/directory` `meta.termsOfService` *(not yet emitted in the current prototype)* and JWS-accepted at account creation, binding rightful domain control and mandatory priority compromise revocation;
   - **Relying Party Agreement**: Defines signature-chain, expiry, and CRL/MTC verification duties alongside transparent audit and mis-issuance accountability;
   - **L2 HSM Custody & Signer SLA**: Pairs on-chain 28-day accountable operator cooldowns with off-chain FIPS 140-3 Level 3 physical dual-control and audit obligations.

---

## 10. Threat Analysis & Prototype Honesty Boundaries

Threshold delivery is established by a finalized receipt. Issuers provide pre-signature bundles and order evidence. The extraction committee replenishes single-use material jointly. MTC clients may [export verification evidence](merkle-tree-certificates.md) for a certificate. Offline verification still requires fresh revocation status.

Public trust infrastructure cannot afford vague claims. Below we separate architectural protocol defenses from the explicit engineering boundaries of the current development prototype.

### 10.1 Core Threat Mitigation Matrix

| Threat Vector | Rootance Architectural Defense |
| :--- | :--- |
| **Fault-Tolerant Quantum Adversary (Shor / Grover)** | FIPS 204 `ML-DSA-65` certificates, consensus votes & transactions (RFC 9881 / RFC 9964), 58-query Proven Johnson-Bound `KoalaBear` STARK landmarks & dispute proofs, high-dimension MLWE/MSIS Module-MP12 `PQ-vetKD` (`~130–165b` internal quantum Core-SVP estimates), and 256-bit `SHA-256` / `SHA3-256` Merkle trees |
| **Classical Passkey Downgrade Attack** | Irreversible account-level `pq_lock` ratchet + `LOCKOUT_GUARD` invariants permanently barring `COSE -7` (`ES256`) across chain kernel and ACME gateway |
| **Crash / Rollback Threshold Nonce Reuse** | Hedged nonces + mandatory pre-share `fsync` monotonic WAL tombstones (`128 B` `fixed::Journal` frames in `rta-signer`, `wal/replica-*.wal` in simulator) + immediate `zeroize` on rejected slots |
| **Mempool Front-Running & Encoding Malleability** | Strict `{A, Q, g, w}` 22nd Base64URL char, canonical `33 B` compressed SEC1 keys, transfers restricted to registered IDs, and mandatory `COSE_Sign1` registration PoP |
| **Resource Exhaustion & Revocation Starvation** | Strict per-block admission caps paired with a dedicated, rate-limit-exempt priority revocation lane (`/acme/revoke-cert`, `/pki/iccsa/revoke`) |

### 10.2 Three-Tier Maturity & Remaining Mainnet Gates (Do Not Use Unaudited Builds in Production)

The current codebase distinguishes **three deployment & trust tiers**: *(i)* the single-host ACME simulator (`rta-core --serve --dev-single-host-direct-sign --dev`, failing closed unless `--dev` is explicitly passed) where all devnet keys derive deterministically from `genesis_seed` across isolated per-replica vaults (`vaults/{root,ica,mirrors}/`) and external HTTP `MtcMirrorCosignerDaemon` services; *(ii)* the multi-process BFT and threshold daemon stack (`rta-validator`, RFC 9106 `Argon2id` `rta-signer --passphrase-file`, `rta-gateway` over Commonware `simplex` + `X25519 + ML-KEM-768 + ML-DSA-65` PQ-hybrid transport, L1 Merkle Tree Blocks `MTB`, four-pillar `QtnStorageEngine`, unified active-secure $\mathrm{GF}(2^4) \subset \mathrm{GF}(2^{128})$ bit-sliced MPC + 58-query Proven Johnson-Bound `SignDisputeAir` / `ReshareDealAir` / `ReshareAccAir` / `FinalityAggregateAir`, Module-MP12 true offline FO-IBE + optimistic `PQ-vetKD`, and dual-track height-8 tiled IETF PLANTS MTC logs — note that internal wire/schema/vault version headers will reset cleanly to `1` upon public testnet launch); and *(iii)* four mandatory mainnet certification gates:

1. **External Third-Party Cryptographic Audit**: Obtaining formal independent third-party audit sign-off across the unified $\mathrm{GF}(2^4) \subset \mathrm{GF}(2^{128})$ active-MPC engine (`bitsliced_mpc` / `rta-mpc`), distributed `SampleG` `pq_vetkd`, and `KoalaBear` Plonky3 AIR constraints.
2. **Operator-Authorized `SystemOp`s → Fully Signed Consensus Transactions**: In the single-host ACME simulator, gateway `SystemOp`s are operator-authorized (devnet faucet and welcome grants are disabled by default unless `--dev`); mainnet requires user/validator-signed transactions across all entrypoints plus multi-operator archive mirrors.
3. **Single-Resolver Checks → Multi-ASN MPIC Corroboration**: `HTTP-01`, `DNS-01`, and `CAA` currently query from one network vantage point; mainnet requires multi-ASN Multi-Perspective Issuance Corroboration (MPIC) by L1 validators and `TLS-ALPN-01`.
4. **Certified HSMs, Browser Interop & WebTrust / ETSI Audits**: Track A runs in software (`fips_140_3_l3_hsm_attested = false`); public root inclusion requires certified **FIPS 140-3 Level 3 HSM** ceremonies, external browser MTC interoperability testing, WebTrust / ETSI / CCADB audits, native browser WebAuthn assertion verification, and time-locked guardian recovery transactions.

---

## 11. Four-Phase Gate-Driven Mainnet Roadmap

Rootance advances strictly by **publicly verifiable security and compliance exit gates** rather than arbitrary marketing dates:

| Phase | Engineering Scope | Mandatory Exit Gate |
| :--- | :--- | :--- |
| **Phase 0: Full-Stack Prototype, L1 Merkle Tree Blocks (`MTB`) & Multi-Node BFT Foundation**<br>*(Implemented in Repository)* | Open-source `rta-zk` (`KoalaBear` quintic-extension + 58-query Proven Johnson-Bound STARKs), `rta-core`, `rta-mpc`, `rta-node` (Commonware `simplex` BFT, L1 `MTB` witness separation & `1,024` txs/block compact proposals, height-8 RFC 9162 `L1HeaderTiledLog`, `< 1 KB` 0-signature landmark proofs, bounded monotonic wall clock + `RANDAO`, PQ-hybrid P2P, four-pillar `QtnStorageEngine`) & zero-dep `rta-cli`; unified 16 B `AccountId`; Module-MP12 offline FO-IBE `PQ-vetKD`, round-finalized `StrongBeacon`, public UTC timelocks & PQ TSA; dual-track IETF PLANTS height-8 tiled MTCs; dynamic ARI, dual CRLs & deterministic resource admission | Reproducible lattice/STARK parameter audit, lightweight threshold acceptance, external OpenSSL 4.1+ X.509v3/CRL verifier, 16-stage live ACME E2E, and Byzantine + `storage::faulty` chaos suites passing |
| **Phase 1: Cryptographic Hardening, Verifiable App State & Public Multi-Host Testnet**<br>*(Version Reset to `1` at Testnet Genesis)* | Unified honest-majority malicious-secure bit-sliced MPC engine consolidation, verifiable app state & declarative policy primitives (native WebAuthn assertions & time-locked recovery), multi-ASN MPIC domain corroboration across distributed L1 validators, and independent third-party cryptographic audit | Sustained WAN fault-injected operation across independent validators and cross-jurisdictional signers with all critical/high audit findings resolved |
| **Phase 2: Track B Sovereign Mainnet Launch**<br>*(Sovereign Mainnet)* | Rootance Mainnet Genesis; Track B production launch for `PQ-ICCSA` AI agents, encrypted workspaces (`dMsg`), offline `PQ-vetKD`, and zero-trust `mTLS`; multi-language light-client SDKs | Publicly verifiable dealerless genesis ceremony transcript published; multi-operator L1 validator and L2 threshold signer committees verified end-to-end |
| **Phase 3: Track A HSM Ceremony & Public Root Store Inclusion**<br>*(Public WebPKI & `CQRP` Inclusion)* | `Rootance Authority` executes witnessed cross-jurisdictional FIPS 140-3 Level 3 HSM ceremonies, completes browser MTC interoperability & WebTrust / ETSI audits, and submits to Chrome `CQRP`, Mozilla, and Apple root programs | Unqualified WebTrust / ETSI audit reports issued and root inclusion accepted into public MTC-capable browser trust stores |

---

## 12. Conclusion & Normative References

As quantum computing erodes classical public-key assumptions and autonomous AI agents scale machine-to-machine authentication by orders of magnitude, the internet needs both the wire-level efficiency of IETF PLANTS sub-kilobyte Merkle proofs and a root-custody model that eliminates single-operator HSM vaults.

**Rootance** delivers a cohesive, open-source synthesis: **lattice threshold quorums** replace single-point key vaults; **`< 1 KB` dual-track IETF PLANTS Merkle Tree Certificates and L1 Merkle Tree Blocks (`MTB`)** pair post-quantum security with microsecond offline verification; **optimistic zero-knowledge-accountable offline `PQ-vetKD`** brings escrow-free confidential key derivation to every account and cross-network agent; and **zero-float deterministic consensus paired with an unthrottled priority revocation lane** anchors global public trust infrastructure without single-vendor capture.

**Trust a quorum, not a key vault.**

### Normative Standards & Academic References

1. **NIST FIPS 204** — *Module-Lattice-Based Digital Signature Standard (`ML-DSA`)*, National Institute of Standards and Technology, August 2024.
2. **NIST FIPS 203** — *Module-Lattice-Based Key-Encapsulation Mechanism Standard (`ML-KEM`)*, National Institute of Standards and Technology, August 2024.
3. **NIST FIPS 202** — *SHA-3 Standard: Permutation-Based Hash and Extendable-Output Functions*, August 2015.
4. **IETF PLANTS / Chrome Root Program (`CRP` & `CQRP`)** — *Merkle Tree Certificates (MTC) for TLS* (`draft-ietf-plants-merkle-tree-certs`), [Chrome Quantum-resistant Root Program Policy](https://googlechrome.github.io/chromerootprogram/cqrp/policy/), and [Chrome Root Program Policy](https://googlechrome.github.io/chromerootprogram/crp/policy/) (`2027-03-15` automation & dedicated `serverAuth` milestones).
5. **CA/Browser Forum** — *Baseline Requirements for the Issuance and Management of Publicly-Trusted TLS Server Certificates* (`100-day` / `47-day` validity schedule, §3.2.2.8 8h `CAA`, & Multi-Perspective Issuance Corroboration).
6. **RFC 9881** — *Internet X.509 Public Key Infrastructure — Algorithm Identifiers for the Module-Lattice-Based Digital Signature Algorithm (`ML-DSA`)*.
7. **RFC 9964** — *`ML-DSA` for JOSE and COSE (`COSE -49`, `kty: AKP`)*.
8. **RFC 8555 & RFC 9773** — *Automatic Certificate Management Environment (ACME)* & *ACME Renewal Information (ARI) Extension*.
9. **RFC 8659** — *DNS Certification Authority Authorization (CAA) Resource Record*.
10. **RFC 8949 & RFC 9052 / 9053** — *Concise Binary Object Representation (CBOR)* & *CBOR Object Signing and Encryption (COSE)*.
11. **RFC 3647** — *Internet X.509 Public Key Infrastructure Certificate Policy and Certification Practices Framework*.
12. **Micciancio, D., & Peikert, C. (MP12) / Amber (`BCHK+`)** — *Trapdoors for Lattices: Simpler, Tighter, Faster, Smaller* (EUROCRYPT 2012) & Lattice Threshold Identity-Based Key Derivation (`IACR ePrint 2026/021`).
