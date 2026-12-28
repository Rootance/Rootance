# Rootance · Ecosystem Stakeholders, Governance Boundaries & Rights-Obligations Specification

**[English](governance-and-roles.md) | [简体中文](governance-and-roles.zh-CN.md)** · [Whitepaper](whitepaper.md) · [Protocol Blueprint](blueprint.md) · [Threshold ML-DSA-65](threshold-mldsa65.md) · [PQ-TKD](pq-tkd.md) · [MTC Certificates](merkle-tree-certificates.md) · [User Guide](user-guide.md) · [AccountId Spec](account-id-design.md) · [API Reference](api-reference.md)

> **Status**: Active pre-testnet baseline (grounded in the `rootance` repository implementation; internal protocol and schema version headers reset to `1` at public testnet launch)
> **Scope**: Multi-party governance topology upon `Rootance` mainnet launch, on-chain cryptographic rights and obligations, and off-chain legal contract mappings required for public browser root-store inclusion (CCADB / Chrome CQRP / Mozilla / Apple).
> **Compliance Notice**: This document specifies protocol architecture, operational accountability, and industry-standard PKI governance mappings (RFC 3647 / CA/B Forum BR / WebTrust / ETSI). It does not constitute formal legal advice for any specific jurisdiction; binding mainnet legal instruments must be reviewed by qualified legal counsel retained by the Authority.

---

## 1. Architectural Context: Dual-Regime Governance & Parallel Trust Roots

Rootance bridges **two distinct enforcement regimes** across a unified deterministic ledger:

1. **On-Chain Cryptographic Accountability Regime (Code-Enforced)**: Governed deterministically by checked-integer Simplex BFT consensus (`43-of-64`), threshold lattice committees (`11-of-16` Root CA / `9-of-13` Issuing CA & `PQ-TKD`), attributable zero-knowledge / active-MPC dispute proofs, and dedicated priority revocation—requiring zero discretionary human intervention.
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
  OnChain -->|"ACME v2 Issuance / PQ-TKD Derivation / Priority Revocation"| Sub
  Sub -->|"Present Certificates & <1 KB Merkle Proofs"| RP
  Arc -->|"Historical Tree Proofs & Independent Mirror Cosignatures"| RP
```

---

## 2. Executive Matrix of All Nine Stakeholder Groups

| Stakeholder Group | Ecosystem Role | Primary Rights & Authority | Operational / Legal Obligations | Consequence of Breach or Fault |
| :--- | :--- | :--- | :--- | :--- |
| **1. Root Foundation** (`Rootance Authority`) | Track A legal CA entity & neutral protocol steward | Represents `O=Rootance Authority` in CCADB / browser root programs | RFC 3647 CP/CPS maintenance, annual WebTrust/ETSI audits, zero backdoor keys | Browser root distrust; regulatory & audit liability |
| **2. L2 Threshold / HSM Signers** | Root/ICA threshold signing & `PQ-TKD` share custody | Participate in `11-of-16` / `9-of-13` signing & key derivation | Certified HSM / Argon2id vault isolation, WAL tombstones, 28-day exit cooldown | Attributable ZK/MPC fault removal + Track A SLA recourse |
| **3. L1 Validators & dACME Nodes** | Block finality & multi-ASN domain validation | Propose/finalize Simplex blocks & corroborate dACME challenges | Strict clock bounds (`<= 5 s`), honest finality voting, 14-day exit cooldown | Equivocation fault isolation & validator set removal |
| **4. MTC Archive & Mirror Cosigners** | Full transparency archiving & CQRP third-party cosigning | Serve `C2SP mtc-tlog` tiles & independent `ML-DSA-44` witness cosignatures | High-availability tile serving & append-only consistency verification | Removal from trusted witness cosigner roster |
| **5. Enterprise, EAB & Registration Authorities (`RA`)** | Standard RFC 8555 EAB fleet onboarding & opt-in OV/EV organization vetting | Issue scoped `HS256` EAB credentials; approved RAs corroborate organization identity claims | Organization authorization & claim verification hygiene (zero consensus privilege) | Revocation of compromised EAB bindings or suspension/revocation of an RA |
| **6. Recovery Guardians & Watchtowers** | Opt-in account recovery helpers & log monitors | Co-sign social recovery rotations & audit public checkpoints | Independent key hygiene; zero unilateral control over protected accounts | Guardian replacement by account owner at any time |
| **7. Subscribers & Protocol Users** | Domain owners, AI-agent networks, encrypted workspaces | Permissionless ACME/MTC issuance, `pq_lock`, **priority emergency revocation** | Truthful domain/identity control & prompt compromise revocation | Mandatory certificate revocation upon key compromise or misuse |
| **8. Relying Parties & Root Stores** | Verifiers (browsers, service meshes, light clients) | Free offline CRL, MTC, MTB, and TSA proof verification | Verify signature chains, validity windows, and fresh revocation status | Unverified or expired certificate reliance borne at own risk |
| **9. Core Contributors & Auditors** | Protocol R&D, formal proofs & WebTrust/ETSI audits | Open-source Apache-2.0 contributions & public audit publication | Deterministic zero-float engineering, honest security boundary disclosure | Loss of audit accreditation or maintainer review standing |

---

## 3. Detailed Rights and Binding Obligations by Stakeholder

### 3.1 Non-Profit Root Foundation (`Rootance Authority`)

The Foundation serves as the legal bridge between the decentralized BFT ledger and public browser root programs. Its charter enforces non-profit neutrality, operational transparency, and cryptographic non-interference:

- **Legal Authority Representation**: Acts as the accountable legal entity behind `O=Rootance Authority` (`CN=Rootance Root G1` / `CN=Rootance Issuing CA G1`) in applications and annual compliance renewals with Chrome (`CQRP`), Mozilla, Apple, and CCADB.
- **Zero Unilateral Cryptographic Control**: Holds **zero god-keys or recovery backdoors**, cannot forge `43-of-64` BFT finality or `11-of-16` / `9-of-13` threshold signatures, and cannot reverse an account's `pq_lock`.

### 3.2 L2 Threshold & FIPS HSM Signer Operators

Independent cross-jurisdictional operators holding shares of the Root CA (`11-of-16`), Issuing CA (`9-of-13`), and `PQ-TKD` (`9-of-13`) master keys:

- **No Blind Signing**: Every `rta-signer` replica reconstructs X.509 / CRL / MTC TBS payloads locally from finalized L1 authorization proofs (`local_tbs.rs`) and enforces per-nonce `fsync` WAL tombstones before emitting any share.
- **Accountability & Handover**: Bound by 58-query `KoalaBear` STARK dispute proofs, a 28-day exit cooldown, and Track A FIPS 140-3 Level 3 HSM dual-control SLAs upon mainnet certification. During a `PQ-TKD` committee handover, both outgoing and incoming quorums jointly endorse the complete live master set and verify a public self-test extraction per active master before retirement proceeds (wire domain tags and unbonding-reserve rules are detailed in [Threshold Protocol 21](threshold-protocol-21.md)).

### 3.3 L1 Validators & Multi-Vantage dACME Operators

The `64` consensus validators running `rta-validator` (`43-of-64` Simplex quorum) and corroborating domain control (`HTTP-01`, `DNS-01`, RFC 8659 `CAA`):

- **Consensus & Clock Integrity**: Enforce deterministic state transitions, witness-free canonical block replay, and `<= 5 s` monotonic wall-clock bounds.
- **dACME attestors** confirm control of each DNS name using `dacme_attestor_pks` (9 of 13 on the reference devnet). The local simulator also runs these attestors on the issuing CA replicas. The two roles use separate keys and quorum checks.

### 3.4 MTC Archive Nodes & Independent Mirror Cosigners

- **Transparency & Witnessing**: Replicate immutable `8,192 B` height-8 `C2SP mtc-tlog` tiles and provide independent third-party `0x06` `ML-DSA-44` witness cosignatures (`>= 2` mirrors required alongside the CA cosigner on Track A checkpoints).

### 3.5 Enterprise, EAB Provisioners & Registration Authorities (`RA`)

- **EAB Provisioners** issue `HS256` credentials for ACME account registration (carrying no consensus privileges; clients still submit an `ML-DSA-65` CSR to finalize issuance).
- **Registration Authorities (`RA`s)** are reviewer-endorsed organizations admitted under protocol governance to corroborate organization-validated (`OV`/`EV`) identity claims for signed issuance orders; an RA holds no block-finality or threshold-signing key material and can be revoked by council emergency quorum.

### 3.6 Account Recovery Guardians & Independent Watchtowers

- **Opt-In Social Recovery & Monitoring**: Accounts may designate either a single guardian `AccountId` (`SetGuardianRecovery`) or opt-in multi-party / policy-guarded recovery (48-hour time-lock with a 7-day high-risk freeze, see the [Verifiable Records Reference](verifiable-records-reference.md#pq-auth-device-login-and-recovery)) without granting unilateral daily signing rights, while public watchtowers continuously audit `C2SP mtc-tlog` consistency proofs and CRL freshness.

### 3.7 Certificate Subscribers & Confidential Primitive Callers

- **Rights & Duties**: Obtain standards-compliant X.509 / MTC certificates, lock accounts permanently to post-quantum authentication (`pq_lock`), derive `PQ-TKD` identity keys, and invoke **unthrottled priority revocation** immediately upon any suspected key compromise.

### 3.8 Relying Parties & Root Store Operators

- **Offline Deterministic Verification**: Verify `< 1 KB` 0-signature Landmark MTC proofs, `ML-DSA-65` X.509 chains, dual CRLs, and BFT timestamp tokens offline in microseconds without querying trusted centralized OCSP responders.

### 3.9 Core Contributors, Open-Source Developers & Independent Auditors

- **Verifiable Engineering**: Maintain the Apache-2.0 Rust codebase (`rta-zk`, `rta-core`, `rta-mpc`, `rta-node`, `rta-cli`), reproducible lattice/STARK security scripts (`scripts/verify_lattice_security.py`), and independent third-party cryptographic and WebTrust/ETSI compliance audits.

### 3.10 Optional On-Chain Governance Tiers (Stake Sources, Team, Protocol & Sealed Voting)

Rootance separates stake accountability from discretionary governance across four opt-in layers:

- **Native Per-Source Stake & Vesting**: Tracks L1 validator/delegator and L2 signer collateral separately from genesis block 0 (with active-committee `SIGNER_POOL` gating and cliff/linear vesting floors) so each source enforces its own cooldown deadline independently.
- **Transparent Team Governance (`G1`)**: Optional for application namespaces. The namespace owner signs an initial capability mask, target instances, and minimum delay. Team votes can signal, update authorized business records or guards, or amend rules inside that grant—with a team veto guard able to cancel before unlock—while never granting authority over protocol upgrades, signer keys, or public PKI.
- **Protocol Governance (`G2`)**: Separates team permissions from the scheduled protocol instance. Root CA, Issuing CA, and RA admission require endorsement from a dedicated reviewer before unlock; three of five current council members can suspend derivations, revoke an RA, or cancel a pending upgrade (hotfixes still require an L1 validator vote, and restoring service follows ordinary governance).
- **Sealed Voting (`G3`)**: Ballot envelopes require attestation from two of three independent mirror accounts (cancelling for a proposal-wide outage requires all three mirrors plus a council quorum). Routine Class 1 votes and hotfixes remain transparent.

---

## 4. Cross-Stakeholder Security & Accountability Loops

1. **Pre-Issuance Threshold Authorization vs. Post-Issuance Transparency**: L1 validators verify CAA and domain control before finalizing an order; L2 threshold signers independently reconstruct TBS payloads before releasing shares; independent Mirror Cosigners witness every MTC checkpoint before Track A clients accept Standalone proofs.
2. **Emergency revocation** takes priority at the gateway. Subscribers use `/acme/revoke-cert` for X.509 and MTC certificates, and owners use `/pki/iccsa/revoke` for agent identities. Monitors should check the issuing CA’s CRL, the track’s MTC status or the identity record respectively.
3. **Legal-to-Cryptographic Non-Interference**: `Rootance Authority` maintains Track A CP/CPS legal standing and audit compliance while threshold math prevents any single entity, court order, or compromised operator vault from unilaterally forging a root signature or decrypting `PQ-TKD` ciphertexts.

---

## 5. Codebase & Specification Cross-References

- Core consensus, dual-track MTC, ACME v2 & `PQ-TKD`: [`crates/rta-core/`](../crates/rta-core/README.md)
- Multi-host Simplex BFT, four-pillar storage & threshold daemons: [`crates/rta-node/`](../crates/rta-node/README.md)
- Active-secure hardware-accelerated threshold MPC: [`crates/rta-mpc/`](../crates/rta-mpc/README.md)
- Plonky3 `KoalaBear` dispute & finality STARKs: [`crates/rta-zk/`](../crates/rta-zk/README.md)
- Wire contract & HTTP / CBOR endpoints: [`docs/api-reference.md`](api-reference.md)
