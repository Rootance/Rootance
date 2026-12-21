# Rootance · Ecosystem Stakeholders, Governance Boundaries & Rights-Obligations Specification

**[English](governance-and-roles.md) | [简体中文](governance-and-roles.zh-CN.md)** · [Whitepaper](whitepaper.md) · [Protocol Blueprint](blueprint.md) · [Threshold ML-DSA-65](threshold-mldsa65.md) · [PQ-vetKD](pq-vetkd.md) · [MTC Certificates](merkle-tree-certificates.md) · [User Guide](user-guide.md) · [AccountId Spec](account-id-design.md) · [API Reference](api-reference.md)

> **Status**: Active pre-testnet baseline (grounded in the `rootance` repository implementation; internal protocol and schema version headers reset to `1` at public testnet launch)
> **Scope**: Multi-party governance topology upon `Rootance` mainnet launch, on-chain cryptographic rights and obligations, and off-chain legal contract mappings required for public browser root-store inclusion (CCADB / Chrome CQRP / Mozilla / Apple).
> **Compliance Notice**: This document specifies protocol architecture, operational accountability, and industry-standard PKI governance mappings (RFC 3647 / CA/B Forum BR / WebTrust / ETSI). It does not constitute formal legal advice for any specific jurisdiction; binding mainnet legal instruments must be reviewed by qualified legal counsel retained by the Authority.

---

## 1. Architectural Context: Dual-Regime Governance & Parallel Trust Roots

Rootance bridges **two distinct enforcement regimes** across a unified deterministic ledger:

1. **On-Chain Cryptographic Accountability Regime (Code-Enforced)**: Governed deterministically by checked-integer Simplex BFT consensus (`43-of-64`), threshold lattice committees (`11-of-16` Root CA / `9-of-13` Issuing CA & `PQ-vetKD`), attributable zero-knowledge / active-MPC dispute proofs, and dedicated priority revocation—requiring zero discretionary human intervention.
2. **Off-Chain Public WebPKI Legal & Audit Regime (Law & Audit-Enforced)**: Public browser root programs (CCADB / Chrome CQRP) **only recognize an accountable legal entity (`O=Rootance Authority`)** bound by an RFC 3647 Certificate Policy / Certification Practice Statement (**CP/CPS**), certified `FIPS 140-3 Level 3 HSM` custody, and annual WebTrust / ETSI audits—they do not enter legal trust relationships with an anonymous validator set.

Across **Track A (Public WebPKI Compliance Root)** and **Track B (Sovereign Native Root, launching first for machine-to-machine zero-trust identity and confidential key derivation)**, the ecosystem comprises **9 core stakeholder groups**:

```mermaid
flowchart TB
  subgraph OffChain["Off-Chain Legal, Audit & Enterprise Onboarding Layer"]
    Roots["Browser Root Programs & Auditors (CCADB / WebTrust / ETSI)"]
    Auth["Non-Profit Root Foundation (Rootance Authority)"]
    Sponsor["Enterprise & ACME EAB Provisioning Operators"]
  end

  subgraph OnChain["On-Chain Simplex BFT Consensus & Threshold Service Layer"]
    L1["L1 Validators & Multi-Vantage dACME Nodes"]
    L2["L2 Threshold & FIPS HSM Signers"]
    Arc["MTC Archive & Independent Mirror Cosigners"]
    Guard["Account Recovery Guardians & Watchtowers"]
  end

  subgraph Demand["Subscribers & Relying Parties"]
    Sub["Certificate Subscribers & App Callers (Domains / AI Agents / dMsg)"]
    RP["Relying Parties (Public Browsers / Offline Light-Client Services)"]
  end

  Roots <-->|"CP/CPS Compliance Audits & Root Inclusion"| Auth
  Auth <-->|"HSM Custody SLAs & Compliance Audits"| L2
  Guard -->|"Social Recovery Attestation & Transparency Monitoring"| OnChain
  Sub -->|"RFC 8555 ACME / EAB or COSE_Sign1 Authorization"| Sponsor
  Sponsor -->|"Standard EAB Enrollment (Zero Consensus Privilege)"| OnChain
  OnChain -->|"ACME v2 Issuance / PQ-vetKD Derivation / Priority Revocation"| Sub
  Sub -->|"Present Certificates & <1 KB Merkle Proofs"| RP
  Arc -->|"Historical Tree Proofs & Independent Mirror Cosignatures"| RP
```

---

## 2. Executive Matrix of All Nine Stakeholder Groups

| Stakeholder Group | Ecosystem Role | Primary Rights & Authority | Operational / Legal Obligations | Consequence of Breach or Fault |
| :--- | :--- | :--- | :--- | :--- |
| **1. Root Foundation** (`Rootance Authority`) | Track A legal CA entity & neutral protocol steward | Represents `O=Rootance Authority` in CCADB / browser root programs | RFC 3647 CP/CPS maintenance, annual WebTrust/ETSI audits, zero backdoor keys | Browser root distrust; regulatory & audit liability |
| **2. L2 Threshold / HSM Signers** | Root/ICA threshold signing & `PQ-vetKD` share custody | Participate in `11-of-16` / `9-of-13` signing & key derivation | Certified HSM / Argon2id vault isolation, WAL tombstones, 28-day exit cooldown | Attributable ZK/MPC fault removal + Track A SLA recourse |
| **3. L1 Validators & dACME Nodes** | Block finality & multi-ASN domain validation | Propose/finalize Simplex blocks & corroborate dACME challenges | Strict clock bounds (`<= 5 s`), honest finality voting, 14-day exit cooldown | Equivocation fault isolation & validator set removal |
| **4. MTC Archive & Mirror Cosigners** | Full transparency archiving & CQRP third-party cosigning | Serve `C2SP mtc-tlog` tiles & independent `ML-DSA-44` witness cosignatures | High-availability tile serving & append-only consistency verification | Removal from trusted witness cosigner roster |
| **5. Enterprise & EAB Provisioners** | Standard RFC 8555 EAB fleet onboarding | Issue scoped `HS256` EAB credentials for automated ACME clients | Organization authorization hygiene (zero consensus privilege) | Revocation of compromised or misused EAB bindings |
| **6. Recovery Guardians & Watchtowers** | Opt-in account recovery helpers & log monitors | Co-sign social recovery rotations & audit public checkpoints | Independent key hygiene; zero unilateral control over protected accounts | Guardian replacement by account owner at any time |
| **7. Subscribers & Protocol Users** | Domain owners, AI-agent networks, encrypted workspaces | Permissionless ACME/MTC issuance, `pq_lock`, **priority emergency revocation** | Truthful domain/identity control & prompt compromise revocation | Mandatory certificate revocation upon key compromise or misuse |
| **8. Relying Parties & Root Stores** | Verifiers (browsers, service meshes, light clients) | Free offline CRL, MTC, MTB, and TSA proof verification | Verify signature chains, validity windows, and fresh revocation status | Unverified or expired certificate reliance borne at own risk |
| **9. Core Contributors & Auditors** | Protocol R&D, formal proofs & WebTrust/ETSI audits | Open-source Apache-2.0 contributions & public audit publication | Deterministic zero-float engineering, honest security boundary disclosure | Loss of audit accreditation or maintainer review standing |

---

## 3. Detailed Rights and Binding Obligations by Stakeholder

[Team governance](qvsp-reference.md#transparent-team-governance) is optional for application namespaces. The namespace owner signs the initial capability mask, exact target instances, and minimum delay. A vote can signal, change an authorized business record or guard, or update the rules within that grant. The team veto guard can cancel before unlock. A successful team vote grants no authority over protocol upgrades, signer keys, or public PKI. Standing decrypt grants retain their original veto guard.

[Protocol governance](qvsp-reference.md#protocol-governance) separates team permissions from the scheduled protocol instance. Root, ICA, and RA admission require endorsement from a dedicated reviewer before unlock. Three of five current council members can suspend derivations, revoke an RA, or cancel a pending upgrade. Hotfixes still need an L1 validator vote. Restoring service requires ordinary governance.

With [sealed voting](qvsp-reference.md#sealed-voting), two out of three independent mirror accounts must attest each stored envelope. All three and a current council quorum must jointly attest a proposal-wide outage to cancel on that ground. One missing copy cannot cancel a proposal. Class 1 and hotfix votes remain transparent.

### 3.1 Non-Profit Root Foundation (`Rootance Authority`)

The Foundation serves as the legal bridge between the decentralized BFT ledger and public browser root programs. Its charter enforces non-profit neutrality, operational transparency, and cryptographic non-interference:

- **Legal Authority Representation**: Acts as the accountable legal entity behind `O=Rootance Authority` (`CN=Rootance Root G1` / `CN=Rootance Issuing CA G1`) in applications and annual compliance renewals with Chrome (`CQRP`), Mozilla, Apple, and CCADB.
- **Zero Unilateral Cryptographic Control**: Holds **zero god-keys or recovery backdoors**, cannot forge `43-of-64` BFT finality or `11-of-16` / `9-of-13` threshold signatures, and cannot reverse an account's `pq_lock`.

### 3.2 L2 Threshold & FIPS HSM Signer Operators

Independent cross-jurisdictional operators holding shares of the Root CA (`11-of-16`), Issuing CA (`9-of-13`), and `PQ-vetKD` (`9-of-13`) master keys:

- **No Blind Signing**: Every `rta-signer` replica reconstructs X.509 / CRL / MTC TBS payloads locally from finalized L1 authorization proofs (`local_tbs.rs`) and enforces per-nonce `fsync` WAL tombstones before emitting any share.
- **Accountability & Handover**: Bound by 58-query `KoalaBear` STARK dispute proofs (`ZkSignDisputeProofV4`, `VetKdExtractShareAir`), a 28-day exit cooldown, and Track A FIPS 140-3 Level 3 HSM dual-control SLAs upon mainnet certification.

### 3.3 L1 Validators & Multi-Vantage dACME Operators

The `64` consensus validators running `rta-validator` (`43-of-64` Simplex quorum) and corroborating domain control (`HTTP-01`, `DNS-01`, RFC 8659 `CAA`):

- **Consensus & Clock Integrity**: Enforce deterministic state transitions, witness-free canonical block replay, and `<= 5 s` monotonic wall-clock bounds.
- **dACME attestors** confirm control of each DNS name using `dacme_attestor_pks` (9 of 13 on the reference devnet). The local simulator also runs these attestors on the issuing CA replicas. The two roles use separate keys and quorum checks.

### 3.4 MTC Archive Nodes & Independent Mirror Cosigners

- **Transparency & Witnessing**: Replicate immutable `8,192 B` height-8 `C2SP mtc-tlog` tiles and provide independent third-party `0x06` `ML-DSA-44` witness cosignatures (`>= 2` mirrors required alongside the CA cosigner on Track A checkpoints).

### 3.5 Enterprise & RFC 8555 EAB Provisioners

- **EAB provisioners** issue `HS256` credentials for ACME account registration. This role carries no consensus privileges. Clients still need an `ML-DSA-65` CSR to complete issuance.

### 3.6 Account Recovery Guardians & Independent Watchtowers

- **Opt-In Social Recovery & Monitoring**: Accounts may designate a guardian `AccountId` (`SetGuardianRecovery`) for time-locked credential recovery without granting unilateral daily signing rights, while public watchtowers continuously audit `C2SP mtc-tlog` consistency proofs and CRL freshness.

### 3.7 Certificate Subscribers & Confidential Primitive Callers

- **Rights & Duties**: Obtain standards-compliant X.509 / MTC certificates, lock accounts permanently to post-quantum authentication (`pq_lock`), derive `PQ-vetKD` identity keys, and invoke **unthrottled priority revocation** immediately upon any suspected key compromise.

### 3.8 Relying Parties & Root Store Operators

- **Offline Deterministic Verification**: Verify `< 1 KB` 0-signature Landmark MTC proofs, `ML-DSA-65` X.509 chains, dual CRLs, and BFT timestamp tokens offline in microseconds without querying trusted centralized OCSP responders.

### 3.9 Core Contributors, Open-Source Developers & Independent Auditors

- **Verifiable Engineering**: Maintain the Apache-2.0 Rust codebase (`rta-zk`, `rta-core`, `rta-mpc`, `rta-node`, `rta-cli`), reproducible lattice/STARK security scripts (`scripts/verify_lattice_security.py`), and independent third-party cryptographic and WebTrust/ETSI compliance audits.

---

## 4. Cross-Stakeholder Security & Accountability Loops

1. **Pre-Issuance Threshold Authorization vs. Post-Issuance Transparency**: L1 validators verify CAA and domain control before finalizing an order; L2 threshold signers independently reconstruct TBS payloads before releasing shares; independent Mirror Cosigners witness every MTC checkpoint before Track A clients accept Standalone proofs.
2. **Emergency revocation** takes priority at the gateway. Subscribers use `/acme/revoke-cert` for X.509 and MTC certificates, and owners use `/pki/iccsa/revoke` for agent identities. Monitors should check the issuing CA’s CRL, the track’s MTC status or the identity record respectively.
3. **Legal-to-Cryptographic Non-Interference**: `Rootance Authority` maintains Track A CP/CPS legal standing and audit compliance while threshold math prevents any single entity, court order, or compromised operator vault from unilaterally forging a root signature or decrypting `PQ-vetKD` ciphertexts.

---

## 5. Codebase & Specification Cross-References

- Core consensus, dual-track MTC, ACME v2 & `PQ-vetKD`: [`crates/rta-core/`](../crates/rta-core/README.md)
- Multi-host Simplex BFT, four-pillar storage & threshold daemons: [`crates/rta-node/`](../crates/rta-node/README.md)
- Active-secure hardware-accelerated threshold MPC: [`crates/rta-mpc/`](../crates/rta-mpc/README.md)
- Plonky3 `KoalaBear` dispute & finality STARKs: [`crates/rta-zk/`](../crates/rta-zk/README.md)
- Wire contract & HTTP / CBOR endpoints: [`docs/api-reference.md`](api-reference.md)

## Certifying a vetKD handover

The active target committee signs the complete live master set, member anchors and master-specific pair commitments. The signed target roster includes the epoch, threshold, account identities, authentication keys and transport keys. A master advances one epoch per handover. An already-authorized delivery can keep a retirement or local erasure pending until its order or dispute window closes.

The outgoing quorum endorses the digest under `QTN-VETKD-HANDOVER-OUTGOING-V1`. L1 pins its threshold, accounts and authentication key digests at registration or the last handover. Both quorums must remain active through inclusion. The outgoing authority may count slashable unbonding funds toward the minimum. Incoming members must meet it with locked bonds. After the ordinary cooldown, an active outgoing signer may withdraw any excess over the minimum. Only the shortfall covered by unbonding funds stays reserved for at most one additional day. Inactive or already insolvent signers have no such reserve. Complete handover before that deadline to avoid losing quorum. Their authentication and transport keys stay pinned until their authority ends. The incoming quorum signs the challenge and exact test outputs under `QTN-VETKD-BATCH-HANDOVER-SIG-V2`. Publish a test key per live master under `chain:<chain_id>|vetkd-handover:<epoch>` with the lower-case hexadecimal handover digest as identity. Use a dedicated single-use slot outside the user pool. Each successful handover consumes one maintenance authorization per key.
