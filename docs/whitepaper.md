# Rootance Whitepaper

**[English](whitepaper.md) | [简体中文](whitepaper.zh-CN.md)** · [Protocol Blueprint](blueprint.md) · [Threshold ML-DSA](threshold-mldsa65.md) · [PQ-TKD](pq-tkd.md) · [MTC Certificates](merkle-tree-certificates.md) · [L1 Merkle Tree Blocks (MTB)](merkle-tree-blocks.md) · [Trusted Time & Beacon](trusted-time-and-randomness-beacon.md) · [Governance & Roles](governance-and-roles.md) · [User Guide](user-guide.md) · [AccountId Spec](account-id-design.md) · [API Reference](api-reference.md)

**A Decentralized Post-Quantum Threshold PKI & Confidential Key-Derivation Sovereign Blockchain**
*Building a decentralized root of trust for the digital world. — Trust a quorum, not a key vault.*

- **Architecture Scope**: Sovereign PoS-BFT Consensus, Multi-Node Threshold Architecture ([RFC-001](multi-node-architecture-rfc.md)), Four-Pillar Verifiable Storage ([RFC-002](storage-architecture-rfc.md)), L1 Merkle Tree Blocks ([MTB Guide](merkle-tree-blocks.md)) & E-RoT Proof-of-Service Tokenomics
- **Open-Source License**: Apache-2.0 (`github.com/Rootance/rootance`)
- **Canonical Domain & DNS `CAA` Identity**: `rootance.org` (`0 issue "rootance.org"`)
- **Authority Distinguished Names**: `O=Rootance Authority` (`CN=Rootance Root G1` / `CN=Rootance Issuing CA G1`)
- **Native Asset & Service Fuel**: Sovereign PoS token **`RTA`** (`1 RTA = 1,000,000 uRTA`) + pure-BME single-hop **`Gas`** (`minted_gas` / `received_gas`, `0-Gas` prepaid priority revocation)

---

## Abstract

Digital trust across the modern internet rests on two fragile foundations. First, classical public-key cryptography built on elliptic-curve discrete logarithms (ECDSA `P-256`) and integer factorization (RSA) admits polynomial-time attacks on fault-tolerant quantum computers, while "Harvest Now, Decrypt Later" (HNDL) interception already threatens long-lived confidential data today. Second, although browser root programs and IETF standards working groups (such as IETF PLANTS Merkle Tree Certificates, TLS certificate compression, and trust-anchor negotiation) are actively eliminating wire-level post-quantum handshake bloat, incumbent Certificate Authorities (CAs) and cloud Key Management Services (KMS) still concentrate root signing authority and master decryption secrets inside single-operator Hardware Security Module (HSM) key vaults—magnifying the blast radius of single-point breaches or mis-issuance when millions of certificates condense under a single signed Merkle tree head.

**Rootance** is a self-sustaining, open-source (Apache-2.0) sovereign blockchain purpose-built for Post-Quantum Threshold Public Key Infrastructure (PKI) and decentralized confidential key derivation. Rootance eliminates single-vault private-key custody by distributing root authority across independent lattice threshold committees: **`11-of-16` and `9-of-13` threshold `ML-DSA` (FIPS 204, instantiated with `ML-DSA-65`)** sign standard post-quantum X.509 certificates, CRLs, and rolling tree heads; a **`43-of-64` post-quantum Simplex BFT finality plane (`2.0 s` wall-clock slots) and L1 Merkle Tree Block (`MTB`) architecture** anchor **dual-track height-8 tiled IETF PLANTS Merkle Tree Certificates (`ct_mmb_root`) alongside a unified block-header history tree (`L1HeaderTiledLog`)**—keeping both 0-signature Landmark-Relative certificate proofs and historical block landmark proofs **strictly under `1 KB` (verified offline via pure hashing in microseconds)**; and a zero-knowledge-accountable **Module-MP12 true offline `PQ-TKD`** committee (`51.64 µs` 0-STARK sender encryption, optimistic 1-round blinded key extraction, dispute-only `KoalaBear` STARK accountability, `59.36 µs` reusable offline decryption) delivers reusable post-quantum identity keys to on-chain applications, cross-network AI agents, and end-to-end encrypted workspaces.

Strategically, Rootance introduces a **Dual-Root Parallel Architecture**: **Track B (Sovereign Native Trust Root)** operates natively on permissionless blockchain consensus, threshold quorums, and on-chain `RTA` staking/slashing—with zero reliance on centralized administrative bodies or browser gatekeepers—launching on Day 1 to secure cross-network AI agent credentials (`PQ-ICCSA`), zero-trust service meshes (SPIFFE / `mTLS`), encrypted workspaces (`dMsg`), IoT fleets, and offline light clients; **Track A (Public WebPKI Compliance Root)** enforces CA/Browser Forum Baseline Requirements and Chrome Quantum-resistant Root Program (`CQRP`) invariants directly inside consensus from Block Zero, enabling on-chain governance to delegate a **zero-on-chain-privilege legal compliance interface entity** (`O=Rootance Authority`) when bridging into public browser root programs in Phase 3. Economically, Rootance runs a zero-float **E-RoT (Equilibrium Root-of-Trust) Proof-of-Service model**—combining **`100%` permanent-burn single-hop `Gas`**, **cap-at-mint five-pool rewards**, and a **prepaid `0-Gas` unthrottled priority revocation lane** so emergency revocations never stall on empty balances or block congestion, while attributable STARK dispute proofs enforce deterministic stake slashing across validators and threshold signers.

---

## Table of Contents

1. [The Twin Crises of Digital Trust](#1-the-twin-crises-of-digital-trust)
2. [Design Philosophy & Five First Principles](#2-design-philosophy--five-first-principles)
3. [Dual-Root Parallel Architecture: Track B Sovereign Root & Track A WebPKI Root](#3-dual-root-parallel-architecture-track-b-sovereign-root--track-a-webpki-root)
4. [Full-Stack Post-Quantum Lattice Cryptography](#4-full-stack-post-quantum-lattice-cryptography)
5. [Merkle Tree Certificates (MTC), L1 Merkle Tree Blocks (MTB) & the Replayable State Machine](#5-merkle-tree-certificates-mtc-l1-merkle-tree-blocks-mtb--the-replayable-state-machine)
6. [Unified 16-Byte `AccountId` & the Irreversible `pq_lock` Ratchet](#6-unified-16-byte-accountid--the-irreversible-pq_lock-ratchet)
7. [Decentralized Domain Validation (dACME / MPIC) & Sovereign Identity (`PQ-ICCSA`)](#7-decentralized-domain-validation-dacme--mpic--sovereign-identity-pq-iccsa)
8. [E-RoT Proof-of-Service Tokenomics, `0-Gas` Priority Revocation & Stake Slashing](#8-e-rot-proof-of-service-tokenomics-0-gas-priority-revocation--stake-slashing)
9. [On-Chain Sovereign Governance & Track A Legal Compliance Interface](#9-on-chain-sovereign-governance--track-a-legal-compliance-interface)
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

Rootance addresses both layers by uniting **IETF PLANTS sub-kilobyte Merkle architectures** with **verifiable lattice quorums and a deterministic state machine**: **no single machine, operator, or jurisdiction holds complete root signing authority or master key-derivation secrets, and every certificate log append, revocation, and key derivation executes as a bit-exact replayable consensus transition.**

---

## 2. Design Philosophy & Five First Principles

Every subsystem in Rootance is governed by five non-negotiable engineering principles:

1. **Quorum Over Key Vault**: Across the `11-of-16` Root CA, `9-of-13` Issuing CA, `43-of-64` BFT validator set, and `9-of-13` `PQ-TKD` committee, the target mainnet architecture ensures full private keys never assemble inside any single-point key vault.
2. **Zero-Float Bit-Exact Determinism**: From polynomial Number Theoretic Transforms (NTT) and tiled Merkle Tree Certificate and block proof verification to monotonic BFT wall-clock slot progression, token emission, `Gas` pricing, and `Q64.64` staking reward distribution, the consensus kernel executes **zero floating-point operations**, relying exclusively on checked integer arithmetic and RFC 8949 canonical integer-keyed CBOR serialization.
3. **Prepaid `0-Gas` Priority Revocation Never Blocks**: Security infrastructure must never obstruct a compromised operator from revoking a leaked certificate due to empty balances or congestion. Revocation cost is prepaid at issuance so on-chain `RevokeCert` permanently costs **`0 Gas`**, while gateway revocations (`/acme/revoke-cert` and `/pki/iccsa/revoke`) execute on a dedicated priority path **exempt from block rate limits and backlog caps**.
4. An **account upgrade to post-quantum signatures** is irreversible once the owner activates `pq_lock`. An account can start with `ES256` and add an `ML-DSA-65` credential. After activation, the ledger and ACME gateway reject classical signatures for state changes.
5. **Cryptographic & Economic Accountability Over Implicit Trust**: If every threshold signer reported to a single organization, threshold cryptography would collapse back into a single administrative trust domain. Rootance requires independent operators to post slashable per-source `RTA` stake (`14-day` L1 / `28-day` L2 physical wall-clock cooldowns): validator equivocation, active-MPC transcript faults, and invalid `PQ-TKD` share deliveries generate verifiable cryptographic proofs that deterministically slash faulty collateral on-chain (`50%` permanently burned, `50%` routed to `INSURANCE_POOL`).

---

## 3. Dual-Root Parallel Architecture: Track B Sovereign Root & Track A WebPKI Root

Public browser root store inclusion (Chrome, Apple, Mozilla, Microsoft) typically requires 2–5 years of operational history, strict legal entity accountability, and recurring WebTrust / ETSI audits—yet AI agent networks, zero-trust service meshes, and encrypted communication suites need post-quantum, vault-free trust immediately. To break the cold-start deadlock, Rootance runs **two strictly isolated parallel trust tracks over a single replayable PoS-BFT ledger**.

```mermaid
flowchart TB
    subgraph Kernel["Rootance Deterministic Consensus & Threshold Crypto Kernel"]
        BFT["43-of-64 Simplex ML-DSA BFT & Landmark STARKs (2.0s Wall-Clock Slots)"]
        SMT["Dual-Track IETF PLANTS Height-8 Tiled Log (ct_mmb_root)"]
        TDSA["Threshold ML-DSA Committees (Root 11-of-16 / ICA 9-of-13)"]
        TKD["Accountable 9-of-13 Module-MP12 Offline PQ-TKD Committee"]
        BFT --> SMT
        BFT --> TDSA
        BFT --> TKD
    end

    subgraph TrackB["Track B: Sovereign Native Trust Root (PEN 56555.2 · Day-1 Production)"]
        ICCSA["PQ-ICCSA Cross-Network AI Agent Credentials"]
        DMSG["Encrypted Workspaces (dMsg) & Zero-Trust mTLS Meshes"]
        IOT["IoT Device Fleets & < 1 KB 0-Sig Landmark Light Clients"]
    end

    subgraph TrackA["Track A: Public WebPKI Compliance Root (PEN 56555.1 · Rootance Authority)"]
        MTC["CQRP-Aligned Merkle Tree Certificates (< 1 KB Inline Proof)"]
        X509["Threshold ML-DSA Compatible X.509 Certificates (<= 100d)"]
        CRL["Dynamic RFC 9773 ARI + Root/ICA Dual CRLs + Witness Mirrors"]
    end

    SMT --> TrackB
    TKD --> TrackB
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
  - **Encrypted Workspaces (`dMsg`) & Confidential Collaboration**: Combines MTC identity proofs with `PQ-TKD` identity-scoped key derivation for seedless encrypted vault recovery and end-to-end messaging without centralized key-escrow servers.
  - **Zero-Trust Microservices (SPIFFE / `mTLS`) & Edge Fleets**: Replaces single-instance internal key vaults with a Byzantine-fault-tolerant threshold authority.

### 3.2 Track A: Public WebPKI Compliance Root

Track A (`<56555>.1`) preserves permissionless blockchain consensus while **hard-coding WebPKI Baseline Requirements and Chrome `CQRP` invariants directly into consensus state transitions from Block Zero**. When advancing to Phase 3 public browser inclusion, on-chain governance and `TREASURY_POOL` delegate a **zero-on-chain-privilege legal compliance interface entity** (`O=Rootance Authority`—structured as a foundation or licensed compliance partner, never a prerequisite for Track B sovereign operation) to interface with CCADB and browser root audits:

| Compliance Dimension | WebPKI / CQRP Mandate | Rootance Consensus Enforcement |
| :--- | :--- | :--- |
| **Strict EKU Isolation** | Server TLS authentication and S/MIME email protection must never co-exist in one leaf cert | `EndEntityTlsServer` encodes pure `id-kp-serverAuth`; `EndEntitySmime` encodes pure `id-kp-emailProtection`; mixed EKUs are deterministically rejected |
| **Inclusive Validity Cap** | `<= 100 days` inclusive by March 2027 (`<= 47 days` by March 2029) | Inclusive bound `notAfter = notBefore + days * 86,400 - 1` capped strictly at `<= 100 days` (default `90 days = 3,888,000` 2s slots; `shortlived` profile exact `7 days = 604,800 s`) |
| **Serial Number Entropy** | CA/B Forum BR §7.1 requires $\ge 64$ bits of CSPRNG positive serial entropy | 16-byte positive **126-bit** CSPRNG serials for X.509 (ACME gateway draws from OS CSPRNG; on-chain tx requests derive deterministically from `block_entropy` and tx index), or `(log_number << 48) \| index` for PLANTS MTC |
| **8-Hour Fresh DNS CAA** | BR §3.2.2.8 requires CAA verification within 8 hours prior to issuance | Checked before challenge validation and enforced within `CAA_MAX_AGE_SECS = 8 h` at ACME `finalize` (`0 issue "rootance.org"`) |
| **Dual-tier CRLs** | Separate the leaf and CA revocation lists and advance `cRLNumber` on each signature | The gateway serves `/pki/crl.pem` for leaves and `/pki/root-crl.pem` for CA certificates. Both have seven-day validity. On a request for either list, the gateway refreshes any list at least 3.5 days old. Subscriber reason codes are limited to `{0, 1, 3, 4, 5, 9}`. |
| **Dynamic RFC 9773 ARI** | Automated short-notice renewal orchestration | `/acme/renewal-info/{certID}` serves a window at `2/3` lifetime (`Retry-After: 21600`) and shifts immediately to `[now, now + 1h]` upon revocation |
| **Witness Cosigning & Certified HSM Path** | Split-view protection via external witnesses & FIPS 140-3 Level 3 custody | Implements IETF PLANTS (`draft-ietf-plants-merkle-tree-certs-09`) RFC 9925 unsigned MTC CA trust anchors (`id-pe-mtcCertificationAuthority-SHA256 = 1.3.6.1.5.5.7.1.38`), `id-alg-mtcProof = 1.3.6.1.5.5.7.6.67` Standalone & 0-signature Landmark-Relative MTCs, `CA + >= 2` independent Mirror Cosigner quorum, deterministic multi-generation log rotation/retirement with rolling `[minSerial, maxSerial]` CA bounds, and height-8 (`8,192 B` immutable tile) `C2SP mtc-tlog` serving; mainnet targets certified **FIPS 140-3 Level 3 HSM** cosigning & WebTrust/CCADB audits |

---

## 4. Full-Stack Post-Quantum Lattice Cryptography

Rootance eliminates every dependency on integer factorization, elliptic curves, or bilinear pairings across its core trust planes, grounding all threshold primitives in **Module Learning With Errors (MLWE)**, **Module Short Integer Solution (MSIS)**, and **hash-based zero-knowledge STARKs (Plonky3 `KoalaBear`)**.

| Subsystem | Quorum & Ring Parameters | Hardness Assumption & Internal Security Estimate (Pending External Audit) | Protocol Role |
| :--- | :--- | :--- | :--- |
| **Threshold `ML-DSA` Signing** | Root `11-of-16` ( $f = 5$ ) / ICA `9-of-13` ( $f = 4$ ) <br> `ML-DSA-65`: $q = 8,380,417$ (23-bit NTT), $(K, L) = (6, 5)$, $N = 1,280$ | Bit-exact FIPS 204 output (`1,952 B` PK, `3,309 B` sig); key shares carry `~182-bit` classical / `~165-bit` quantum MLWE strength | Signs standard X.509 Root, Issuing CA, compatible leaf certificates, and dual-tier CRLs via hardware-accelerated $\mathrm{GF}(2^4) \subset \mathrm{GF}(2^{128})$ accountable bit-sliced MPC |
| **Simplex BFT Finality & WOTS-C Landmark STARKs** | `43-of-64` ( $f = 21$ ) attributable `ML-DSA-65` voting <br> `KoalaBear` $p = 2^{31} - 2^{24} + 1$ quintic ext + 47-query FRI | FIPS 204 L3 header voting + two-layer asymmetric `FinalityAggregateAir` **`>= 131.8-bit` unconditional Proven Johnson-Bound** (single-host simulator retains $Q_C = 2^{52} - 4095$ fast lattice plane) | Certifies fixed `~460 B` `SimplexHeader` finality (`250 ms` burst / `2.0 s` wall-clock slots) and 30-slot `< 1 KB` 0-signature historical landmarks |
| **Module-MP12 True Offline `PQ-TKD`** | Dynamic `t-of-n` (`9-of-13` / `11-of-16`) <br> $Q = 2^{30} - 2^{18} + 1$, $(k, m_0, m_1) = (6, 12, 30)$, $\mathrm{sk} = 42$ | `148.0-bit` classical / `134.4-bit` quantum Core-SVP trapdoor & FO-IBE; dense-ternary `188.3b / 170.9b` $\mathbb{Z}_Q[Y] / (Y^{2048} + 1)$ Ring-LWE transport blinding; dispute-only `131.70b` Proven Johnson-Bound `TkdExtractShareAir` | `51.64 µs` 0-STARK offline sender encryption + optimistic 0-STARK 1-round blinded identity-key extraction (`59.36 µs` reusable offline decryption) across `AccountPrivate`, `VerifiedDomain`, `TimeLock`, `TimeLockUnixSec`, and round-finalized `StrongBeacon` |
| **Wire Format & Account Auth** | `cbor2` (RFC 8949) + `cose2` (RFC 9052 / 9053 / 9964) | `ML-DSA-65` (`COSE -49`, `kty: AKP`) post-quantum; `ES256` (`COSE -7`, `33 B` compressed SEC1) transitional support | Canonical integer-keyed serialization, account registration PoP, signed Passkey transactions, and `X25519 + ML-KEM + ML-DSA` (`ML-KEM-768` / `ML-DSA-65`) hybrid P2P transport |

### 4.1 Threshold `ML-DSA` (Zero-Modification FIPS 204 Compatibility)

Instantiated with FIPS 204 `ML-DSA-65` over the polynomial ring $R_q = \mathbb{Z}_q[X] / (X^{256} + 1)$ (modulus $q = 8,380,417$), distributed `ML-DSA` must enforce rejection sampling on $z = y + c \cdot s_1$ and low-bit rounding hints without leaking key-share correlations across aborted attempts. Rootance hardens its threshold signing pipeline with six defenses:

1. **Uniform Mod-9 Share Summation** ( $f + 1$ contributors): At least $f + 1$ contributors (`5` for `9-of-13`, `6` for `11-of-16`) sample uniform $\mathcal{U}[-4, 4]$ polynomials summed modulo 9, matching the exact FIPS 204 secret distribution.
2. **Share commitments.** Each worker binds its private openings to the committee and slot using salted Poseidon2 commitments. The offline ceremony checks the committed lift and its proof before staging a bundle.
3. **Strict High-Bits Truncation** ( $w_1 = \mathsf{HighBits}(Ay)$ ): Sixteen-slot pre-signature bundles assemble unbiased 20-bit nonces inside malicious-secure bit-sliced MPC (`~97%` per-bundle hit rate), exporting only $w_1$ while never opening $w_0$ or rejected $z$ candidates.
4. **Accountability.** The signed delivery header commits to the authorized message. Normal delivery carries no STARK. A dispute can use a signed `SignAndShareAir` proof, a recipient-specific ciphertext replay or two conflicting signed broadcasts bound to the same lock. Rejected responses stay private. Timeouts and uncorroborated alarms incur no penalty.
5. **Write-ahead journal.** A holder syncs its 128-byte journal frames before releasing shares. Recovery retires interrupted allocations. Checkpoints record the journal size. Rolling back all local storage together requires separate operational safeguards.
6. **Independent Release Gate & `ExcludeSilent` Live Quorum Selection**: Before an aggregated signature leaves the aggregator, an independent FIPS 204 implementation (the `fips204` crate) must accept it under the committee public key, withholding arithmetic or fault-injection errors. Unreachable or silent replicas are isolated automatically and retried with a fresh pre-signature bundle, never reusing a spent bundle across different signer sets.

### 4.2 `43-of-64` Simplex Post-Quantum BFT Finality & Two-Layer Asymmetric Landmark STARKs

To combine attributable double-sign slashing, high-throughput block execution, and sub-kilobyte historical light-client verification, the multi-host consensus stack (`crates/rta-node`) pairs **Commonware `simplex` attributable `ML-DSA-65` header voting with 30-slot two-layer asymmetric WOTS-C Landmark STARK aggregation** (while retaining the 52-bit NTT prime $Q_C = 2^{52} - 4095$ noise-flooding plane with `FLOOD_BOUND = 2^40` in the single-host Devnet simulator):

- **Fixed `~460 B` `SimplexHeader` Voting & Wall-Slot Decoupling**: Validators sign compact header digests (referencing a 2-byte sorted validator index rather than an inline `1,952 B` public key), supporting `250 ms` burst blocks under active load and `2.0 s` physical wall-clock slots (`15,768,000` slots/year) with zero extra base emission on same-slot burst blocks.
- **Two-Layer Asymmetric 47-Query `FinalityAggregateAir` Landmarks**: Each validator locally derives its own `2,048` per-epoch landmark WOTS-C public keys in `< 15 ms`; every 30 wall-clock slots, background aggregation compresses $2f + 1$ validator endorsements into a single **`>= 131.8-bit` unconditional Proven Johnson-Bound** Plonky3 `KoalaBear` STARK, enabling `< 1 KB` 0-signature offline verification for all covered blocks, beacons, and timestamps.

### 4.3 Module-MP12 True Offline `PQ-TKD` (FO-IBE)

Rootance re-architects verifiable encrypted threshold key derivation on **Module-MP12 lattice trapdoors** (parameters $k = 6, m_0 = 12, b = 64, \ell = 5, m_1 = 30, \mathrm{sk} = 42$ over $R_Q = \mathbb{Z}_Q[X] / (X^{256} + 1)$, modulus $Q = 2^{30} - 2^{18} + 1 = 1,073,479,681$, delivering `148.0-bit` classical / `134.4-bit` quantum Core-SVP security):

1. **Pure Offline Sender Encryption (`51.64 µs`, `0` STARK, `0` RPC)**: Senders encrypt directly against the static master public key $\mathsf{MPK} = (\rho_A, B = G - A_0 R \bmod Q)$ and chain-bound target scope (`AccountPrivate`, `VerifiedDomain`, `TimeLock`, or `TimeLockUnixSec`) using Fujisaki–Okamoto re-encryption and authenticated encryption, with zero per-ciphertext zero-knowledge proofs or blockchain calls. Under the current packed wire encoding, the KEM ciphertext occupies `36,544 B` (27-bit modulus-switched packing), while preregistered transport keys and targeted reservations bound multi-user concurrency.
2. **Optimistic 1-Round Blinded Reusable Key Extraction (Dispute-Only STARK Accountability)**: Authorized receivers extract their reusable identity secret key $\mathbf{sk} _ {\mathsf{id}}$ once. Using active-secure oblivious `SampleG` (`sample_g_draws = 1`, with $\sigma _ G = 150$, $\sigma _ {\mathrm{pre}} = 64,000$, and $\beta _ {\mathrm{sk}} = 480,000$, zero public `SampleG` seed) and dense-ternary $\mathbb{Z}_Q[Y] / (Y^{2048} + 1)$ Ring-LWE transport blinding, replicas release blinded shares (aggregated as `68,992 B` 28/23-bit modulus-switched transport shares) after `fsync`ing a monotonic `128 B` WAL tombstone (`0` STARKs on the happy path; a 58-query Proven Johnson-Bound `KoalaBear` dispute STARK is invoked strictly on challenge). "One round" refers to the receiver’s request and receipt; signers exchange authenticated Mesh messages internally, persisting the actual epoch slot before reading its secrets and syncing delivery and dispute digests before returning a contribution.
3. **Algebraic Self-Verification, Reusable Offline Decryption (`59.36 µs`) & MPK-Invariant Reshare**: Receivers unblind, verify $[A_0 \mid B] \mathbf{sk} _ {\mathsf{id}} \equiv \mathbf{u} _ {\mathsf{id}} \pmod Q$ and $\lVert \mathbf{sk} _ {\mathsf{id}} \rVert _ {\infty} \le \beta _ {\mathrm{sk}}$ locally, and decrypt past and future ciphertexts for the same identity offline—while $\mathsf{MPK} = (\rho_A, B)$ remains bit-identical across dynamic committee reshares.

Every live master publishes a public test extraction during committee handover endorsed by both outgoing and incoming committees. During distributed preprocessing, the triple source limits confidentiality to at most `min(t−1, n−t, floor((n−1)/3))` colluding participants; ordinary online extraction remains proof-free. The [PQ-TKD guide](pq-tkd.md) and [multi-master study](research/pq-tkd/README.md) document these boundaries in detail: the archived 30-bit study rules out 17-bit rounding and proves its conditional honest-decoding bound for the exact 30-bit encoding (from which the `51.64 µs` / `59.36 µs` warm-MPK 64-byte medians on one M1 Pro are drawn), while a formal decoding bound for the current 27-bit deterministic rounding and a full active-security proof remain open pre-mainnet work.

---

## 5. Merkle Tree Certificates (MTC), L1 Merkle Tree Blocks (MTB) & the Replayable State Machine

### 5.1 Sub-Kilobyte Dense IETF PLANTS Scaling

Under Rootance's IETF PLANTS (`draft-ietf-plants-merkle-tree-certs-09`) Merkle Tree Certificate architecture, routine TLS handshakes omit multi-level CA post-quantum signature chains. Instead, canonical `MTCLogEntry` records append into physically partitioned dual-track height-8 (`8,192 B` immutable tile) `C2SP tlog-tiles` trees (`Track A 56555.1` `log_number 1..=32768`, `Track B 56555.2` `log_number 32769..=65535`) with deterministic multi-generation log rotation, retirement, and rolling `[minSerial, maxSerial]` CA bounds committed into every finalized block's `ct_mmb_root`. Under Rootance IANA PEN `56555` + C2SP log-prefix OID `1.3.6.1.4.1.64829.2.2` (`SEQUENCE OF IA5String`) and the `0x06` `ML-DSA-44` (`2,420 B` signature) `c2sp.org/signed-note` profile, Rootance serves two complementary certificate forms—self-contained **Standalone cosigned MTCs** (`CA + >= 2` independent external Mirror Cosigners for cold peers) and `< 2 µs` **0-signature Landmark-Relative MTCs** for landmark-synced clients:

| Entries in Landmark Window $W$ | Inclusion Path Siblings | 0-Signature Landmark-Relative `mtcProof` | Standalone Cosigned MTC (`CA + 2` `ML-DSA-44` Mirrors) | Ratio vs. Single `ML-DSA-65` Signature (`3,309 B`) |
| :--- | :---: | :---: | :--- | :--- |
| `256` (`1` height-8 tile) | `8` | **`~300 B`** (`0` sigs) | `~9.7 KB` X.509 DER (self-contained 3-party `ML-DSA-44` cosigs + path) | **`9.1%` of one signature** |
| `65,536` (`256` tiles) | `16` | **`~556 B`** (`0` sigs) | `~10.0 KB` | **`16.8%` of one signature** |
| `1,048,576` (`1M` window) | `20` | **`~684 B`** (`0` sigs) | `~10.1 KB` | **`20.7%` of one signature** |
| `16,777,216` (`16.7M` window) | `24` | **`~812 B` (strictly `< 1 KB`)** | `~10.2 KB` | **`24.5%` of one signature** |

Even across multi-million-certificate landmark windows, a 0-signature Landmark-Relative `id-alg-mtcProof` (`1.3.6.1.5.5.7.6.67`) fits strictly under `1 KB`—less than a quarter of a single bare `ML-DSA-65` signature and well within one Ethernet MTU and TCP initial congestion window—while the mandatory clock-anchored 12-step verifier enforces trust-anchor binding, serial-range isolation, landmark validity, and CA-signed `RevokedSerialRange` $O(\log R)$ binary-search exclusion completely offline.

A landmark-relative certificate relies on a checkpoint the client has authenticated. The publisher pins the CA and mirror keys per track and verifies signatures binding the log identity, prefix length, root and observation time. Track A requires the CA and two independent mirror organizations. Track B requires the CA and one independent witness organization. Rotated keys from one operator count once.

### 5.2 L1 Merkle Tree Blocks (`MTB`), Surgical Witness Separation & Deterministic Replay

Rootance brings the same tiled Merkle tree and landmark design down into the L1 blockchain substrate itself (see the [Protocol Blueprint](blueprint.md), [L1 Merkle Tree Blocks Guide](merkle-tree-blocks.md), and [RFC-002](storage-architecture-rfc.md)), enforcing a strict **zero off-block state mutation** invariant across every finalized `SimplexHeader`:

- **Unified 22-Namespace Verifiable State Root**: Commits accounts, delegations, certificates, identities, domain attestations, threshold committees, rewards, randomness beacons, registered transport keys, verifiable application collections and records, and per-source stake checkpoints under a single authenticated root supporting both inclusion and exclusion proofs;
- **Unified Block-Header & Certificate Log Roots**: Anchors every finalized header inside a height-8 RFC 9162 tiled log (enabling descendant certificates and 30-slot landmarks to endorse all ancestors and serve `< 1 KB` 0-signature proofs and static CDN tiles) alongside the dual-track IETF PLANTS transparency log root;
- **Surgical Post-Quantum Witness Separation**: Separates transient `3,309 B` authentication signatures into detached witness bundles—verified in full before live voting and prunable 24 hours after landmark coverage (cutting cold archival footprint by `92%–96%`)—while lock-free snapshot verification, single-pass rollback filtering, deduplicated micro-batches, and `~1.35 KB` compact proposals sustain up to **`1,024` post-quantum transactions per block**;
- **Typed Consensus System Operations (`29` variants) & Threshold Protocol**: Records every gateway issuance, revocation, identity binding, MTC log rotation/pruning, beacon settlement, multi-master `PQ-TKD` lifecycle handover, and dispute proof deterministically inside finalized blocks (see the [Protocol Blueprint](blueprint.md) and [API Reference](api-reference.md) for the complete catalog);
- **BFT Wall-Clock & Two-Layer PQ Randomness Commitments**: Advances protocol windows, cooldowns, and beacon epochs by monotonic 2-second wall-clock slots (`0` delta on same-slot burst blocks) and binds `block_entropy` (`FastBeacon`) from proposer `RANDAO` reveals mixed with the round-finalized `StrongBeacon`.

Any auditing node can replay historical blocks deterministically from parent state—even after 24-hour transient witness bundles have been pruned—to reproduce bit-identical state roots, while the zero-runtime-dependency `rta-cli` verifies account, certificate, beacon, and post-quantum timestamp proofs offline in both JSON and binary CBOR.

---

## 6. Unified 16-Byte `AccountId` & the Irreversible `pq_lock` Ratchet

### 6.1 Three-Way Bijection & System-Reserved Namespace (`0 ..= u32::MAX`)

Rootance unifies L1 PoS-BFT accounts, Passkey transactions, ACME v2 (`kid`), `PQ-ICCSA`, and `PQ-TKD` under a **single 16-byte (`128-bit`) big-endian `AccountId` (`u128`)**:

- **Strict 22-Character Base64URL Bijection**: Raw `[u8; 16]` bytes (encoded as `17 B` `bstr(16)` in CBOR), `u128`, and 22-character unpadded Base64URL strings form an exact $1 : 1$ bijection. Because $22 \times 6 = 132$ bits carry 4 trailing padding bits, those 4 bits MUST be zero—restricting the 22nd character to `{A, Q, g, w}` (`^[A-Za-z0-9_-]{21}[AQgw]$`) and eliminating string malleability.
- **System-Reserved Low 32-Bit Range (`0 ..= u32::MAX`)**: Every ID with zeroed high 96 bits starts with `AAAAAAAAAAAAAAAA` (16 `'A'`s) in Base64URL and is permanently reserved for keyless protocol accounts (`0..=6`), built-in system module namespaces (`0x0100..=0x0105`), and `TESTNET_RESERVED_START = 0x8000_0000` (prohibited on mainnet).

### 6.2 Tail-Nonce 15× Single-Permutation Vanity Speedup & Zero-Key Outsourcing

Registrable user accounts (`> u32::MAX`) derive deterministically from the canonical initial public key and a 128-bit `nonce`:

$$
\mathsf{AccountId} = \mathsf{SHA3\text{-}256}\big(\texttt{"RTA-ACCOUNT-ID|"} \parallel \mathsf{i32be}(\mathsf{alg}) \parallel \mathsf{u32be}(|\mathsf{pk}|) \parallel \mathsf{pk} \parallel \mathsf{u128be}(\mathsf{nonce})\big)[0..16]
$$

Placing `nonce` at the **tail** eliminates the post-quantum hashing penalty:

- An `ML-DSA-65` public key is `1,952 B` (`1,975 B` with header). SHA3-256 absorbs input in `136 B` sponge blocks.
- The first `14` full blocks (`1,904 B`) depend *only* on the static public key; the `71 B` remainder plus the `16 B` `nonce` totals **`87 B < 136 B`** (similarly `72 B` for `ES256`, `127 B` for `ML-DSA-44`, and `47 B` for `ML-DSA-87`).
- Miners pre-absorb the static public key once, clone the `~224 B` sponge state, and execute **exactly 1 `Keccak-f[1600]` permutation per candidate `nonce` instead of 15 (`15×` speedup)**—and because derivation requires only the public key, vanity searches can be outsourced to untrusted GPU clusters with **zero private-key exposure**.
- On-chain `RegisterAccount` enforces a mandatory domain-separated `COSE_Sign1` Proof-of-Possession (PoP) over `(AccountId, derivation_nonce, cred_id, pq_lock)`, preventing mempool front-running and parameter tampering.

### 6.3 Multi-Key Rotation & the Irreversible `pq_lock` Ratchet

Each `AccountState` binds up to 16 credentials (`COSE -7` `ES256` and `COSE -49` `ML-DSA-65`), and the ACME gateway reads `credentials` and `pq_lock` directly from `Chain.accounts` with zero state duplication.

Once an owner engages **`pq_lock = true`** (via on-chain `RotateOrAddPasskey` or ACME `POST /acme/key-change` with `"pqLock": true`):
1. `pq_lock` latches **monotonically and irreversibly** (`false → true`);
2. Classical `COSE -7` (`ES256`) signatures are **permanently rejected** across every state-mutating transaction and ACME endpoint;
3. Built-in **`LOCKOUT_GUARD` invariants** refuse any mutation that would remove an account's last remaining credential—or its last `ML-DSA-65` credential while `pq_lock` is active.

---

## 7. Decentralized Domain Validation (dACME / MPIC) & Sovereign Identity (`PQ-ICCSA`)

### 7.1 RFC 8555 Post-Quantum ACME Gateway

Rootance implements ACME v2 and ACME Renewal Information (ARI). An ACME client can use `ES256` or `ML-DSA-65` for account requests. To finalize an order, it must submit an `ML-DSA-65` PKCS#10 certificate signing request (CSR).

- **Ten Purpose-Scoped ACME Profiles (plus Organization Claims)**: Track A offers pure-`serverAuth` `tls-server` (90 days), `shortlived` (7 days + dynamic ARI), and IETF PLANTS MTC profiles `mtc` / `mtcShortlived` / `mtc-track-a` (7 days) and `mtcServer` (45 days); Track B offers pure-`clientAuth` `tls-client` (90 days), URI-SAN-capable `mtls` (90 days), pure-`clientAuth` `mtcClient` (90 days), and dual-EKU `mtc-track-b` (90 days). Organization-validated (`OV`/`EV`) X.509 issuance is additionally supported via signed Simplex orders governed by Registration Authorities (see the [Verifiable Records Reference](verifiable-records-reference.md)).
- **Quorum Challenge Validation & MPIC Path**: After CNAME-aware RFC 8659 `CAA` verification and private-IP SSRF blocking, dACME attestors validate `HTTP-01` or pure-Rust RFC 1035 `DNS-01` (`*.example.com` wildcards supported) in parallel. Every requested DNS SAN needs its own BFT quorum of distinct attestors (`dacme_quorum()` equals $n - \lfloor (n - 1) / 3 \rfloor$, `9` of the `13` devnet attestors; otherwise `DACME_QUORUM_REQUIRED`), independent of the `9-of-13` ICA signing committee, whose signing quorum is never drawn from the attestors. On the local devnet the replica daemons double as attestors; mainnet moves attestation to geographically distributed L1 validators performing multi-ASN Multi-Perspective Issuance Corroboration (MPIC).

### 7.2 On-Chain Identity Registry & `PQ-ICCSA` Agent Credentials

For cross-organization AI agents and zero-trust workloads, Rootance maintains an on-chain **`IdentityRegistry`** enforcing four deterministic namespace rules—with re-binding atomically superseding (`reason = 4`) prior active records in the same block:

| Identity URI Form | Consensus Authorization & Ownership Rule |
| :--- | :--- |
| **`scheme://<dns-name>/...` & `did:web:<dns-name>`** | Caller account must hold a fresh corroborated dACME authorization for `<dns-name>` (a fresh DNS proof also transfers ownership cleanly upon domain sale) |
| **`rta://<AccountId>/...`** | Account-scoped namespace; exclusively registrable, rotatable, and revocable by `<AccountId>` |
| **`urn:<nid>:<nss>` & non-web `did:<method>:<id>`** | First-come, owner-only thereafter; ownership persists across revocations to prevent name squatting |
| **`dns:...`** | Reserved for validated ACME domain bindings |

Remote peers verify an agent's organizational identity, domain authority, post-quantum `ML-DSA-65` signature, and non-revoked block freshness locally in microseconds via an attached `< 1 KB` Merkle inclusion proof—and pair `PQ-ICCSA` with `PQ-TKD` to establish escrow-free post-quantum channels across encrypted workspaces (`dMsg`).

---

## 8. E-RoT Proof-of-Service Tokenomics, `0-Gas` Priority Revocation & Stake Slashing

A threshold network without permissionless blockchain consensus and economic skin-in-the-game inevitably degenerates into either a single-entity consortium or a donation-dependent utility unable to fund global independent operators. Rootance implements a deterministic, zero-float **E-RoT (Equilibrium Root-of-Trust) Proof-of-Service economic engine** (`crates/rta-core/src/chain_kernel/economics.rs`): the native PoS token **`RTA`** (`1 RTA = 1,000,000 uRTA`) secures consensus staking, attributable slashing, and five-pool operator incentives, while **`100%` permanently burned symmetric single-hop `Gas`** meters deterministic protocol capacity without exposing relying parties or emergency revocations to speculative fee auctions.

### 8.1 Self-Sustaining Demand Flywheel & Off-Chain Fiat / EAB Decoupling

Block emissions serve strictly as a diminishing cold-start security subsidy; long-term sustainability is driven by real external demand purchasing and permanently burning `RTA` to mint `Gas`:

1. **Three Value-Capture Pillars**: *(i)* high-frequency machine identity (`PQ-ICCSA` AI agents), multi-cloud zero-trust `mTLS`, and `OV`/`EV` organization credentials; *(ii)* **escrow-free `PQ-TKD` confidential key derivation, seedless `PQ-Auth` passkey vault recovery, UTC public timelocks, and sealed governance voting**—high-margin confidential primitives that single-vendor cloud KMS cannot replicate without single-point decryption risk; and *(iii)* refundable `Verifiable Records` storage bonds and `CQRP` independent mirror witnessing.
2. **Zero Fiat Oracles & Zero Privileged On-Chain Sponsors**: The consensus kernel contains no external fiat oracle and grants no privileged on-chain `Sponsor` role. Crypto-native callers invoke `BurnRtaForGas` directly, whereas Web2 enterprises onboard seamlessly in fiat via standard **RFC 8555 §7.3.4 External Account Binding (`HS256` EAB)** or permissionless `ShardedOnboardingPool` accounts that burn `RTA` on-chain to credit single-hop `Gas`.

### 8.2 Reference Mainnet Genesis (`100M RTA`) & Smooth Exponential Emission (`0%` Burn Recycle)

The pre-mainnet reference initial supply is **`100,000,000 RTA`** (`MAINNET_GENESIS_SUPPLY_URTA`; local devnets start at `0`—final mainnet allocations and vesting schedules bind to the ceremony-endorsed `PublicGenesis` verified via `rta-cli genesis validate-mainnet`):

| Reference Genesis Bucket | Share | Reference Amount (`RTA`) | On-Chain Vesting & Protocol Role |
| :--- | :---: | :---: | :--- |
| **Day-One `TREASURY_POOL` On-Chain Reserve** | **`30%`** | `30,000,000` | `GENESIS_ALLOC_TREASURY_SEED_BPS = 3,000`; locked directly in keyless `AccountId::TREASURY_POOL` and disbursed strictly via `G2` governance with audit report digests for ecosystem grants, mirror cold-start, and Phase 3 Track A compliance/HSM audits |
| **Ecosystem & Genesis Operators** | **`22%`** | `22,000,000` | `GENESIS_ALLOC_ECOSYSTEM_BPS = 2,200`; on-chain `VestingSchedule` enforcing **6-month cliff + 3.5-year linear unlock** (locked principal may stake on L1/L2 from Day 1) |
| **Core Contributors** | **`18%`** | `18,000,000` | `GENESIS_ALLOC_TEAM_BPS = 1,800`; on-chain `VestingSchedule` enforcing **1-year cliff + 4-year linear unlock** |
| **Early Infrastructure & Strategic Supporters** | **`15%`** | `15,000,000` | `GENESIS_ALLOC_SUPPORTERS_BPS = 1,500`; on-chain `VestingSchedule` enforcing **1-year cliff + 3-year linear unlock** |
| **Initial Public Launch & Market Liquidity** | **`10%`** | `10,000,000` | `GENESIS_ALLOC_LIQUIDITY_BPS = 1,000`; unlocked at genesis to ensure public distribution and deep `BurnRtaForGas` onboarding liquidity |
| **Day-One `INSURANCE_POOL` Seed** | **`5%`** | `5,000,000` | `GENESIS_ALLOC_INSURANCE_SEED_BPS = 500`; locked directly in keyless `AccountId::INSURANCE_POOL`, filling the `5%` protocol mis-issuance reserve watermark on Day 1 |

To avoid Bitcoin-style cliff halving shocks while eliminating wash-burn recycling exploits, gross base emission advances strictly by elapsed **2-second physical wall-clock slots** (`15,768,000` slots/year; `0` slots on same-slot burst blocks) along a **30-day (`1,296,000`-slot) integer exponential decay** ($T_{1/2} = 2.5$ years, **`0%` burn recycling**):

$$
R_{\mathrm{base}}(s) = R_{\mathrm{tail}} + \left\lfloor \frac{(R_{\mathrm{init}} - R_{\mathrm{tail}}) \cdot 977{,}469{,}294^{\lfloor s / 1{,}296{,}000 \rfloor}}{10^{9 \lfloor s / 1{,}296{,}000 \rfloor}} \right\rfloor
$$

Gross emission decays smoothly from $R_{\mathrm{init}} = 1.00\text{ RTA/slot}$ to a perpetual security floor of $R_{\mathrm{tail}} = 0.25\text{ RTA/slot}$ (**`3,942,000 RTA/year`** gross ceiling). Under the **2 Active Work Pools + 3 Watermark Reserve Pools** cap-at-mint schedule (at the 3 genesis L2 committees = `81` workload units and a zero-burn conservative baseline), actual Year-1 minting is **`~10.64M RTA` (`10.64%` effective inflation, of which `2.16M` fills the keyless `ARCHIVE_POOL` reserve—leaving `7.95%` circulating staking rewards)**, declining smoothly to `5.02%` in Year 3 (`123.65M`), `3.41%` in Year 5 (`133.08M`), `1.94%` in Year 10 (`149.60M`), and `1.54%` in Year 15 (`162.51M`; even the theoretical uncapped gross ceiling declines from `14.39%` in Year 1 to `2.74%` in Year 10). Because **`100%` of `RTA` burned for `Gas` is permanently destroyed (zero recycling)**, net supply turns **strictly deflationary** whenever annual `Gas` burn exceeds actual minted emission (`<= 3.942M RTA/year` gross ceiling, `~2.3M RTA/year` at genesis committee scale).

### 8.3 Pure-BME Symmetric Single-Hop `Gas`, Dual-Bucket Admission, `0-Gas` Revocation & `2/3`-Quorum Pricing

Rootance `Gas` is a non-redeemable, pre-minted service capacity credit rather than a volatile per-block auction bid:

- **Symmetric Single-Hop Transfer (`minted_gas` + `received_gas`) & Zero-Balance Bootstrap**: Every `AccountState` holds `minted_gas` (minted by permanently burning `RTA` via `BurnRtaForGas`, transferable **at most once** via `TransferGas`) and `received_gas` (`0`-hop consume-only balance credited by `TransferGas` or deposit refunds, **always spent before `minted_gas`**)—supporting seamless account migration and enterprise billing while **eliminating secondary `Gas` speculation at the protocol layer**. Calling `BurnRtaForGas` from an `RTA`-funded account with `total_gas() == 0` automatically inline-mints and consumes its `1 Gas` tx fee (checked against signed `max_burn_urta`), preventing account soft-locks; prefunded (`>= 1.0 RTA`) counterfactual accounts likewise self-activate in one signature via `ActivateAccount`.
- **Dual-Bucket Block Admission (`RFC-005`) & Dedicated Priority Revocation**: Each block isolates **Bucket 1 (L1 state & bandwidth cap `MAX_BLOCK_STATE_GAS = 32,000 Gas`)** from **Bucket 2 (L2 threshold order caps: `16` orders/block per identity shard, `64` X.509 orders/block, `256` total)** so state surges cannot starve MPC signing quorums. Gateway revocations (`POST /acme/revoke-cert`, `POST /pki/iccsa/revoke`) execute through a dedicated priority lane exempt from ordinary throttling and backlog caps.

| Operation Category | Fixed Cost (`Gas`) | Genesis Reference (`@ 0.01 RTA/Gas`) | Pricing & Security Rationale |
| :--- | :---: | :---: | :--- |
| **Light State & Trusted Timestamps** (`TransferRta`, `BurnRtaForGas`, `TransferGas`, rate vote, stake/delegate/claim, Passkey rotate & `pq_lock`, account register, guardian set, `AnchorTimestampDigest`, `SetInlinePqAuthAnchor`) | **`1`** | `0.01 RTA` | Single `COSE_Sign1` verification and state-leaf update (incl. `0-Gas` inline self-bootstrap) |
| **7-Day Short-Lived MTC Registration** (`shortlived: true`) | **`2`** | `0.02 RTA` | Appends compact leaf to height-8 tiled log (`0` per-leaf online threshold signatures), strongly incentivizing short-lived MTCs |
| **Standard MTC / `PQ-ICCSA` Identity Registration & Rotation** | **`5`** | `0.05 RTA` | Dual-track transparency log write or atomic identity registry binding/superseding |
| **Emergency Revocation & Recovery Veto** (`RevokeCert`, `VetoAccountRecovery`, `RevokeAppRecord`, `VetoStagedAppRecord`) | **`0` (Free)** | **`0.00 RTA` (Priority Lane)** | **Prepaid at issuance; zero-balance accounts can always revoke compromised keys immediately** |
| **`PQ-TKD` Identity Key Extraction / Signed `SubmitBeaconSeed` Fallback** | **`50`** | `0.50 RTA` | `9-of-13` blinded reusable identity key extraction (offline sender encryption & unlimited subsequent offline decryptions cost **`0 Gas`**; proposer beacon `SystemOp` is free) |
| **`9-of-13` Threshold `ML-DSA` Short-Lived X.509 (7d / 45d Org)** | **`80`** (base) | `0.80 RTA` | Interactive rejection-sampled threshold signing + dual-CRL maintenance + prepaid revocation |
| **`9-of-13` Threshold `ML-DSA` Standard X.509 (90d)** | **`120`** (base) | `1.20 RTA` | Multi-vantage dACME attestation + `9-of-13` online signing + 90-day CRL tracking + prepaid revocation |
| **Verifiable Application Records (`Verifiable Records`)** | `2 + ⌈KiB⌉ + deps` (write) | Refundable storage deposit | Locks per-byte refundable storage bonds returned in full to `received_gas` upon sweep/deletion (see [Reference](verifiable-records-reference.md#lifecycle-fees-and-storage-bonds)) |

- **Single-Layer `2/3`-Quorum-Gated `GasRateState` & Isolated X.509 Surge**: A single protocol-wide `gas_price_urta` (`[100, 10,000,000] uRTA/Gas`, genesis `10,000 uRTA = 0.01 RTA/Gas`, committed into `RTA-BLOCK-STATE-ROOT-V8|`) governs `RTA -> Gas` conversion. Only active L1 roster validators (`beacon_l1_validators`, weighted by `l1_self_bond + min(inbound_delegated, 20 × l1_self_bond)`) vote via standing `SetReserveGasRateVote` transactions; **only once `>= 66.67%` (`GAS_PRICE_VOTE_QUORUM_BPS = 6,667`) of eligible active stake has voted** does `gas_price_urta` step at most **`±12.5%`** per **4-hour** epoch (`7,200` slots) toward the stake-weighted `50%` median—ensuring price steering requires `> 1/3` of active stake, matching the BFT safety bound. Hourly `Gas` minting is bounded by `MAX_HOURLY_GAS_MINT = 10,000,000 Gas/h`, while unsharded `Ica` X.509 issuance applies an isolated `1×..=4×` hourly congestion multiplier above `x509_target_gas_per_window` (default `10,000 Gas/h`, guarded by signed `max_gas`) without altering `gas_price_urta` for MTCs or sharded `PQ-TKD`.

### 8.4 Cap-at-Mint Five-Pool Proof-of-Service (`35 / <=40 / <=15 / <=5 / <=5`), Per-Source Staking & Slashing

Slot emissions settle across **2 Active Work Pools (`75%`) + 3 Watermark Reserve Pools (`25%`)** using **cap-at-mint** accounting (unfilled shard capacity and excess above any reserve pool's `%`-of-supply watermark are never minted—eliminating phantom mint-then-burn inflation and rejecting `veToken` vote-bribing):

| System Reserve Pool (`AccountId`) | Base Share | Cap-at-Mint Ceiling & Guardrails | Proof-of-Service Role, Stake Floors & Reward Accrual |
| :--- | :---: | :--- | :--- |
| **`SIGNER_POOL` (`1`)**<br>L2 Threshold & HSM Work Pool | **Max `40%`** | Scales linearly by active workload against full shard capacity: $\lfloor \text{gross}_{40\%} \times \min(\text{active\_units}, \text{target\_units}) / \text{target\_units} \rfloor$ (default `target_l2_workload_units = 160`, `G2`-governable in `[16, 1,600]`; `81` genesis units, offline vacancies, and unlaunched shards are never minted) | Custodies Root (`1` unit), ICA (`2` units), and `PQ-TKD` (`3` units) shares; mainnet min self-bond **`100,000 RTA`** (devnet `100 RTA`), **`28-day` wall-clock cooldown**, `5×` per-seat reward bond cap; preserves `L2 > L1` risk-adjusted returns across all epochs and non-dilutive `RFC-005` shard expansion |
| **`VALIDATOR_POOL` (`6`)**<br>L1 Validators & dACME Work Pool | **Fixed `35%`** | Non-system proposer earns up to `10%` of slot inflow scaled by $\min(\text{gas}, 100)/100$ and capped at $\lfloor \text{gas} \cdot \text{gas\_price} / 2 \rfloor$ (self-spam loses $\ge 50\%$) | Secures `43-of-64` finality & multi-vantage domain validation; mainnet min self-bond **`10,000 RTA`** (devnet `10 RTA`), **`<= 20×` inbound delegation cap**, **`14-day` wall-clock cooldown**; single-row `DelegatedStake` locks `locked_commission_urta` against commission hikes |
| **`ARCHIVE_POOL` (`2`)**<br>MTC Archive & Mirror Reserve | **Max `15%`** | **Watermark cap = `2%` of total supply** (`ARCHIVE_POOL_CAP_BPS = 200`; stops minting when full, auto-replenishes after `G2` disbursements) | Starts at `0 RTA` and fills to an evergreen `2%` buffer funding historical block & height-8 `C2SP mtc-tlog` tile serving, CRL/ARI distribution, and independent `ML-DSA-44` mirror cosigning |
| **`TREASURY_POOL` (`4`)**<br>Ecosystem, R&D & Audit Reserve | **Default Max `5%`** | **Watermark cap = `10%` of total supply** (`TREASURY_POOL_CAP_BPS = 1,000`; shares a `10%` `G2`-governable envelope `treasury_pool_bps ∈ [0, 1,000]` with `INSURANCE_POOL`) | Seeded with `30M RTA` (`30% > 10%` watermark) at genesis so **ongoing treasury minting is `0` for years (zero redundant dilution)**; auto-replenishes only once long-term `G2` grants/audits draw balance below `10%` of supply |
| **`INSURANCE_POOL` (`3`)**<br>PKI Mis-Issuance Reserve | **Default Max `5%`** | **Watermark cap = `5%` of total supply** (`INSURANCE_POOL_CAP_BPS = 500`); seeded to full `5M RTA` watermark at genesis + **`50%` of all slashes** | Mints only minimal supply-growth deltas while full and refills at `5%` after any approved claim payout, maintaining an on-chain auditable accountability reserve |

**Vesting Floors (`VestingSchedule`) & Per-Source Attributable Slashing**: Unvested genesis principal may stake, delegate, and unbond freely (and claimed staking rewards are immediately spendable), while every outbound debit enforces `post_tx_own_total >= unvested_floor(now_ms)` (`VESTING_LOCKED`). Proven consensus equivocation, garbage beacon ciphertexts (`1%` slash), DKG/reshare complaint faults (`25%` slash), or online signing / `PQ-TKD` share fraud (`50%` slash) deduct strictly from the offending operator's source-specific self-bond and in-flight unbonding tranches (**delegated principal is never slashed**), permanently burning **`50%`** and routing **`50%` to `INSURANCE_POOL`**.

---

## 9. On-Chain Sovereign Governance & Track A Legal Compliance Interface

Rootance is governed natively by **permissionless PoS-BFT consensus, per-source staked committees, and tiered on-chain governance (`G1–G3`)**; an off-chain legal entity enters *only* in Phase 3 as a **zero-on-chain-privilege compliance interface** when bridging Track A into regulated public browser root programs (full nine-stakeholder matrix in [governance-and-roles.md](governance-and-roles.md)):

1. **On-Chain Sovereignty & Zero God-Keys**: Track B launches and evolves autonomously under `43-of-64` BFT consensus, threshold stake slashing, and `G2` protocol governance (matured L1 stake + L2 committee supermajority, with opt-in `G3` sealed voting)—requiring no foundation approval. The legal compliance interface entity delegated for Phase 3 Track A (`O=Rootance Authority`) holds **zero backdoor recovery keys**, cannot mutate ledger state outside finalized blocks, and cannot unlock `pq_lock`; conversely, node operators cannot bypass pure EKU, `<= 100-day` validity, or 8-hour fresh CAA rules enforced in consensus.
2. **Four Phase-3 Legal Instruments for Public Browser Inclusion (Track A)**:
   - **RFC 3647 Certificate Policy & CPS (CP/CPS)**: Published by the Track A compliance interface entity to map Dual-Track isolation, validity bounds, and CRL/ARI consensus invariants to CCADB audit criteria;
   - **ACME Subscriber Agreement**: To be published via `/acme/directory` `meta.termsOfService` *(not yet emitted in the current prototype)* and JWS-accepted at account creation, binding rightful domain control and mandatory **`0-Gas` priority compromise revocation**;
   - **Relying Party Agreement**: Defines signature-chain, expiry, and CRL/MTC verification duties alongside transparent audit accountability backed by the on-chain **`INSURANCE_POOL`** reserve;
   - **L2 HSM Custody & Signer SLA**: Pairs on-chain `100,000 RTA` bonds, `28-day` exit cooldowns, and STARK fraud slashing with off-chain FIPS 140-3 Level 3 physical dual-control and audit obligations for Track A signers.

---

## 10. Threat Analysis & Prototype Honesty Boundaries

Threshold delivery is established by a finalized receipt. Issuers provide pre-signature bundles and order evidence. The extraction committee replenishes single-use material jointly. MTC clients may [export verification evidence](merkle-tree-certificates.md) for a certificate. Offline verification still requires fresh revocation status.

Public trust infrastructure cannot afford vague claims. Below we separate architectural protocol defenses from the explicit engineering boundaries of the current development prototype.

### 10.1 Core Threat Mitigation Matrix

| Threat Vector | Rootance Architectural Defense |
| :--- | :--- |
| **Fault-Tolerant Quantum Adversary (Shor / Grover)** | FIPS 204 `ML-DSA` certificates, cosignatures, consensus votes & transactions (`ML-DSA-65` / `ML-DSA-44`, RFC 9881 / RFC 9964), Proven Johnson-Bound `KoalaBear` STARK landmarks & dispute proofs, high-dimension MLWE/MSIS Module-MP12 `PQ-TKD` (`~130–165b` internal quantum Core-SVP estimates), and 256-bit `SHA-256` / `SHA3-256` Merkle trees |
| **Classical Passkey Downgrade Attack** | Irreversible account-level `pq_lock` ratchet + `LOCKOUT_GUARD` invariants permanently barring `COSE -7` (`ES256`) across chain kernel and ACME gateway |
| **Crash / Rollback Threshold Nonce Reuse** | Hedged nonces + mandatory pre-share `fsync` monotonic WAL tombstones (`128 B` fixed-frame signer WAL, `wal/replica-*.wal` in simulator) + immediate `zeroize` on rejected slots |
| **Mempool Front-Running & Encoding Malleability** | Strict `{A, Q, g, w}` 22nd Base64URL char, canonical `33 B` compressed SEC1 keys, transfers restricted to registered IDs or `>= 1.0 RTA` counterfactual activation mailboxes, and mandatory `COSE_Sign1` registration PoP |
| **Resource Exhaustion, Wash-Burn Gaming & Revocation Starvation** | Dual-bucket block admission (`32,000` state Gas / `256` threshold orders) + `0-Gas` rate-limit-exempt priority revocation lane; `100%` permanent `Gas` burn (`0%` recycle) and proposer bonus capped at `<= 50%` of burned fee guarantee net loss on self-spam; `>= 66.67%` active-L1-stake quorum pricing & `10M Gas/h` mint ceiling block low-price hoarding |

### 10.2 Three-Tier Maturity & Remaining Mainnet Gates (Do Not Use Unaudited Builds in Production)

The current codebase distinguishes **three deployment & trust tiers**: *(i)* the single-host ACME simulator (`rta-core --serve --dev-single-host-direct-sign --dev`, failing closed unless `--dev` is explicitly passed) where all devnet keys derive deterministically from `genesis_seed` across isolated per-replica vaults (`vaults/{root,ica,mirrors}/`) and external HTTP mirror cosigner daemons; *(ii)* the multi-process BFT and threshold daemon stack (`rta-validator`, RFC 9106 `Argon2id` `rta-signer --passphrase-file`, `rta-gateway` over Commonware `simplex` + `X25519 + ML-KEM + ML-DSA` PQ-hybrid transport, L1 Merkle Tree Blocks `MTB`, four-pillar `StorageEngine`, unified active-secure $\mathrm{GF}(2^4) \subset \mathrm{GF}(2^{128})$ bit-sliced MPC + Proven Johnson-Bound dispute and finality STARKs, Module-MP12 true offline FO-IBE + optimistic `PQ-TKD`, opt-in verifiable records / WebAuthn / time-locked recovery / organization RA claims / governance tiers (`G1–G3`), and dual-track height-8 tiled IETF PLANTS MTC logs — note that internal wire/schema/vault version headers will reset cleanly to `1` upon public testnet launch); and *(iii)* four mandatory mainnet certification gates:

1. **External Third-Party Cryptographic Audit**: Obtaining formal independent third-party audit sign-off across the unified $\mathrm{GF}(2^4) \subset \mathrm{GF}(2^{128})$ active-MPC engine, distributed `SampleG` `pq_tkd` (including a formal decoding bound for the 27-bit deterministic rounding), and `KoalaBear` Plonky3 AIR constraints.
2. **Operator-Authorized `SystemOp`s → Fully Signed Consensus Transactions**: In the single-host ACME simulator, gateway `SystemOp`s are operator-authorized (devnet faucet and welcome grants are disabled by default unless `--dev`); mainnet requires user/validator-signed transactions across all entrypoints plus multi-operator archive mirrors.
3. **Single-Resolver Checks → Multi-ASN MPIC Corroboration**: `HTTP-01`, `DNS-01`, and `CAA` currently query from one network vantage point; mainnet requires multi-ASN Multi-Perspective Issuance Corroboration (MPIC) by L1 validators and `TLS-ALPN-01`.
4. **Certified HSMs, Browser Interop & WebTrust / ETSI Audits**: Track A runs in software (`fips_140_3_l3_hsm_attested = false`); public root inclusion requires certified **FIPS 140-3 Level 3 HSM** ceremonies, external browser MTC interoperability testing, and WebTrust / ETSI / CCADB audits.

---

## 11. Four-Phase Gate-Driven Mainnet Roadmap

Rootance advances strictly by **publicly verifiable security and compliance exit gates** rather than arbitrary marketing dates:

| Phase | Engineering Scope | Mandatory Exit Gate |
| :--- | :--- | :--- |
| **Phase 0: Full-Stack Prototype, L1 Merkle Tree Blocks (`MTB`), Verifiable Records & Multi-Node BFT Foundation**<br>*(Implemented in Repository)* | Open-source `rta-zk` (`KoalaBear` quintic-extension + Proven Johnson-Bound STARKs), `rta-core`, `rta-mpc`, `rta-node` (Commonware `simplex` BFT, L1 `MTB` witness separation & `1,024` txs/block compact proposals, height-8 RFC 9162 `L1HeaderTiledLog`, `< 1 KB` 0-signature landmark proofs, bounded monotonic wall clock + `RANDAO`, PQ-hybrid P2P, four-pillar `StorageEngine`) & zero-dep `rta-cli`; unified 16 B `AccountId`; Module-MP12 offline FO-IBE `PQ-TKD`, round-finalized `StrongBeacon`, public UTC timelocks & PQ TSA; opt-in verifiable records, guarded multi-master `PQ-TKD`, organization RA claims, consensus WebAuthn assertions & 48h time-locked recovery, and `G1–G3` governance tiers; dual-track IETF PLANTS height-8 tiled MTCs; dynamic ARI, dual CRLs & zero-float E-RoT Proof-of-Service economics (native per-source stake, single-layer `2/3`-quorum `Gas` pricing & cap-at-mint 5-pool settlement) | Reproducible lattice/STARK parameter audit, lightweight threshold acceptance, external OpenSSL 4.1+ X.509v3/CRL verifier, 16-stage live ACME E2E, and Byzantine + `storage::faulty` chaos suites passing |
| **Phase 1: Cryptographic Hardening, Default Activation & Public Incentivized Multi-Host Testnet**<br>*(Version Reset to `1` at Testnet Genesis)* | Unified honest-majority malicious-secure bit-sliced MPC engine consolidation, network-wide activation & interoperability for verifiable records / WebAuthn / time-locked recovery, multi-ASN MPIC domain corroboration across distributed L1 validators, and independent third-party cryptographic audit | Sustained WAN fault-injected operation across independent validators and cross-jurisdictional signers with all critical/high audit findings resolved |
| **Phase 2: Track B Sovereign Mainnet Launch**<br>*(Sovereign Mainnet)* | Rootance Mainnet Genesis (`100M RTA` reference supply incl. day-one keyless `30M TREASURY_POOL` and `5M INSURANCE_POOL` reserves validated via `PublicGenesis::validate_mainnet_economics`); Track B production launch for `PQ-ICCSA` AI agents, encrypted workspaces (`dMsg`), offline `PQ-TKD`, and zero-trust `mTLS`; multi-language light-client SDKs | Publicly verifiable dealerless genesis ceremony transcript published; multi-operator `64`-validator L1 roster, three L2 threshold committees, single-hop `RTA -> Gas` BME, and five-pool staking settlement verified end-to-end |
| **Phase 3: Track A HSM Ceremony & Public Root Store Inclusion**<br>*(Public WebPKI & `CQRP` Inclusion)* | The zero-on-chain-privilege Track A compliance interface entity (`O=Rootance Authority`, delegated via on-chain governance & `TREASURY_POOL`) coordinates cross-jurisdictional FIPS 140-3 Level 3 HSM ceremonies with independent L2 signers, completes browser MTC interoperability & WebTrust / ETSI audits, and submits to Chrome `CQRP`, Mozilla, and Apple root programs | Unqualified WebTrust / ETSI audit reports issued and root inclusion accepted into public MTC-capable browser trust stores |

---

## 12. Conclusion & Normative References

As quantum computing erodes classical public-key assumptions and autonomous AI agents scale machine-to-machine authentication by orders of magnitude, the internet needs both the wire-level efficiency of IETF PLANTS sub-kilobyte Merkle proofs and a decentralized root-custody model that eliminates single-operator HSM vaults and centralized administrative bottlenecks.

**Rootance** delivers a cohesive, open-source synthesis: **lattice threshold quorums** replace single-point key vaults; **`< 1 KB` dual-track IETF PLANTS Merkle Tree Certificates and L1 Merkle Tree Blocks (`MTB`)** pair post-quantum security with microsecond offline verification; **optimistic zero-knowledge-accountable offline `PQ-TKD`** brings escrow-free confidential key derivation to every account and cross-network agent; and **zero-float deterministic PoS-BFT consensus, `0-Gas` prepaid priority revocation, and `100%` permanent-burn E-RoT Proof-of-Service economics** sustain global public trust infrastructure without single-vendor capture.

**Trust a quorum, not a key vault.**

### Normative Standards & Academic References

1. **NIST FIPS 204** — *Module-Lattice-Based Digital Signature Standard (`ML-DSA`)*, National Institute of Standards and Technology, August 2024.
2. **NIST FIPS 203** — *Module-Lattice-Based Key-Encapsulation Mechanism Standard (`ML-KEM`)*, National Institute of Standards and Technology, August 2024.
3. **NIST FIPS 202** — *SHA-3 Standard: Permutation-Based Hash and Extendable-Output Functions*, August 2015.
4. **IETF PLANTS / Chrome Root Program (`CRP` & `CQRP`)** — *Merkle Tree Certificates (MTC) for TLS* (`draft-ietf-plants-merkle-tree-certs-09`), [Chrome Quantum-resistant Root Program Policy](https://googlechrome.github.io/chromerootprogram/cqrp/policy/), and [Chrome Root Program Policy](https://googlechrome.github.io/chromerootprogram/crp/policy/) (`2027-03-15` automation & dedicated `serverAuth` milestones).
5. **CA/Browser Forum** — *Baseline Requirements for the Issuance and Management of Publicly-Trusted TLS Server Certificates* (`100-day` / `47-day` validity schedule, §3.2.2.8 8h `CAA`, & Multi-Perspective Issuance Corroboration).
6. **RFC 9881** — *Internet X.509 Public Key Infrastructure — Algorithm Identifiers for the Module-Lattice-Based Digital Signature Algorithm (`ML-DSA`)*.
7. **RFC 9964** — *`ML-DSA` for JOSE and COSE (`COSE -49`, `kty: AKP`)*.
8. **RFC 8555 & RFC 9773** — *Automatic Certificate Management Environment (ACME)* & *ACME Renewal Information (ARI) Extension*.
9. **RFC 8659** — *DNS Certification Authority Authorization (CAA) Resource Record*.
10. **RFC 8949 & RFC 9052 / 9053** — *Concise Binary Object Representation (CBOR)* & *CBOR Object Signing and Encryption (COSE)*.
11. **RFC 3647** — *Internet X.509 Public Key Infrastructure Certificate Policy and Certification Practices Framework*.
12. **Micciancio, D., & Peikert, C. (MP12) / Amber (`BCHK+`)** — *Trapdoors for Lattices: Simpler, Tighter, Faster, Smaller* (EUROCRYPT 2012) & Lattice Threshold Identity-Based Key Derivation (`IACR ePrint 2026/021`).
