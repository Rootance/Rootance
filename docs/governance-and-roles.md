# Rootance · Ecosystem Stakeholders, Governance Boundaries & Rights-Obligations Specification

**[English](governance-and-roles.md) | [简体中文](governance-and-roles.zh-CN.md)** · [Whitepaper](whitepaper.md) · [Protocol Blueprint](blueprint.md) · [Threshold ML-DSA](threshold-mldsa65.md) · [PQ-TKD](pq-tkd.md) · [MTC Certificates](merkle-tree-certificates.md) · [User Guide](user-guide.md) · [AccountId Spec](account-id-design.md) · [API Reference](api-reference.md)

> **Status**: Active pre-testnet baseline (grounded in the `rootance` repository implementation; internal protocol and schema version headers reset to `1` at public testnet launch)
> **Scope**: Decentralized PoS-BFT and threshold committee governance topology, on-chain per-source `RTA` staking and slashing boundaries, and the Phase-3 zero-privilege legal interface mapping required for public browser root-store inclusion (Track A / CCADB / Chrome CQRP / Mozilla / Apple).
> **Compliance Notice**: This document specifies protocol architecture, on-chain economic and cryptographic accountability, and industry-standard PKI governance mappings (RFC 3647 / CA/B Forum BR / WebTrust / ETSI). It does not constitute formal legal advice for any specific jurisdiction; Phase-3 Track A legal instruments must be reviewed by qualified legal counsel retained by the compliance interface entity.

---

## 1. Architectural Context: On-Chain Sovereign Consensus First, Legal Interface on Demand

Rootance follows a strict **"cryptographic consensus and stake accountability first, zero-privilege legal adapter on demand"** governance principle across a single deterministic blockchain:

1. **On-Chain Cryptographic & Economic Accountability Regime (Code-Enforced, Day-1 Track B Sovereignty)**: Governed deterministically by checked-integer Simplex PoS-BFT consensus (`43-of-64`), threshold lattice committees (`11-of-16` Root CA / `9-of-13` Issuing CA & `PQ-TKD`), per-source `RTA` stake bonds with physical wall-clock cooldowns (`14-day` L1 / `28-day` L2), attributable zero-knowledge / active-MPC dispute slashing (`50%` permanently burned + `50%` routed to `INSURANCE_POOL`), and a prepaid `0-Gas` priority revocation lane—requiring zero centralized administrator approval or discretionary human intervention.
2. **Phase-3 Public WebPKI Legal & Audit Bridge (Track A Browser Root Inclusion Only)**: Incumbent public browser root programs (CCADB / Chrome CQRP) institutionally require a named legal counterparty (`O=Rootance Authority`) bound by an RFC 3647 Certificate Policy / Certification Practice Statement (**CP/CPS**), certified `FIPS 140-3 Level 3 HSM` custody, and annual WebTrust / ETSI audits. Accordingly, `Rootance Authority` is scoped strictly as a **zero-on-chain-privilege legal compliance interface entity** delegated by on-chain governance and `TREASURY_POOL` in Phase 3 (structured as a foundation or licensed compliance partner—never a central network operator, and never a prerequisite for Track B sovereign operation).

Across **Track B (Sovereign Native Root, operating Day 1 on permissionless consensus and staked threshold committees)** and **Track A (Public WebPKI Compliance Root)**, the ecosystem comprises **9 core stakeholder groups**:

```mermaid
flowchart TB
  subgraph OnChain["On-Chain Sovereign Simplex PoS-BFT, Threshold Committees & RTA Staking"]
    L1["1. L1 PoS Validators & Multi-Vantage dACME Nodes (35% Pool · 14d Cooldown)"]
    L2["2. L2 Threshold & HSM Signer Operators (40% Pool · 28d Cooldown)"]
    Arc["3. MTC Archive Nodes & Independent Mirror Cosigners (15% Pool)"]
    Guard["7. Account Guardians, Sealed-Vote Mirrors & Watchtowers"]
  end

  subgraph Demand["On-Chain / Gateway Callers & Offline Relying Parties"]
    Sub["4. Subscribers & App Callers (Burn RTA for 1-Hop Gas · 0-Gas Priority Revoke)"]
    Sponsor["6. Enterprise, EAB Provisioners & Registration Authorities (RA)"]
    RP["8. Relying Parties (AI Agents / Light Clients / Public Browsers · 5% Insurance Pool)"]
  end

  subgraph OffChain["Phase-3 Track A Public Browser Compliance Bridge (Zero On-Chain Privilege)"]
    Auth["5. Track A Compliance Interface Entity (O=Rootance Authority)"]
    Roots["Browser Root Programs & Independent Auditors (CCADB / WebTrust / ETSI / Crypto)"]
  end

  Sub -->|"BurnRtaForGas / COSE_Sign1 or ACME v2"| OnChain
  Sub -->|"Fiat / RFC 8555 EAB Fleet Onboarding"| Sponsor
  Sponsor -->|"Mint 1-Hop Gas / EAB (Zero Consensus Privilege)"| OnChain
  OnChain -->|"Threshold Issuance / PQ-TKD Derivation / 0-Gas Priority Revocation"| Sub
  Guard -->|"48h Time-Locked Recovery / Sealed Ballot Mirrors / Log Audits"| OnChain
  Sub -->|"Present Certificates & <1 KB Merkle Proofs"| RP
  Arc -->|"C2SP Static Tiles & Independent ML-DSA-44 Cosignatures"| RP
  OnChain -.->|"Phase-3 G2 Governance & Treasury Mandate (Zero God-Keys)"| Auth
  Auth <-->|"HSM Custody SLAs & Annual CP/CPS Audits"| Roots
```

---

## 2. Executive Matrix of All Nine Stakeholder Groups

| Stakeholder Group | Ecosystem Role | Primary Rights & Economic Incentives | Stake Floors, Operational & Legal Duties | Consequence of Breach or Fault |
| :--- | :--- | :--- | :--- | :--- |
| **1. L1 PoS Validators & dACME Nodes** | Block finality, multi-ASN domain validation & `Gas` price voting | Propose/finalize blocks, vote in `>= 66.67%`-quorum `gas_price_urta`, earn **`35%` `VALIDATOR_POOL`** | Mainnet min self-bond **`10,000 RTA`** (`<= 20×` inbound delegation), `<= 5 s` clock bound, **`14-day` wall-clock cooldown** | Equivocation / garbage-beacon (`1%`) self-bond slashing (delegators unharmed) & roster removal |
| **2. L2 Threshold / HSM Signers** | Root/ICA threshold signing & `PQ-TKD` master share custody | Execute `11-of-16` / `9-of-13` signing & derivation, earn workload-capped (`1/2/3`) **`40%` `SIGNER_POOL`** | Mainnet min self-bond **`100,000 RTA`** (`5×` reward cap), isolated vaults + `128 B` WAL tombstones, **`28-day` cooldown** | Attributable STARK complaint (`25%`) / fraud (`50%`) slash (50% burned, 50% insurance); 2 missed duties pause rewards |
| **3. MTC Archive & Mirror Cosigners** | Full transparency archiving & witness cosigning | Serve `C2SP mtc-tlog` tiles & independent `ML-DSA-44` witness cosigs, earn capped **`15%` `ARCHIVE_POOL`** | High-availability tile serving, append-only consistency verification & independent key isolation | Reward suspension & governance removal from trusted mirror roster |
| **4. Subscribers & Confidential Callers** | Domain owners, AI agents, `dMsg` & on-chain apps | Burn `RTA` for 1-hop `Gas`, permissionless certs/`PQ-TKD`, engage `pq_lock`, **`0-Gas` priority revocation** | Truthful domain/identity control & immediate `0-Gas` revocation upon key compromise | Mandatory revocation of compromised or misused certificates/claims |
| **5. Track A Compliance Interface** (`O=Rootance Authority`) | Phase-3 zero-on-chain-privilege legal counterparty for browser roots | Delegated via `G2` governance & `TREASURY_POOL` (`30%` genesis reserve, `10%` supply watermark) to represent `O=Rootance Authority` in CCADB | Maintain RFC 3647 CP/CPS, coordinate annual WebTrust/ETSI audits, **zero god-keys or ledger mutation rights** | Browser root distrust or governance revocation of mandate; compliance audit liability |
| **6. Enterprise, EAB & Registration Authorities (`RA`)** | Web2 fiat onboarding & opt-in `OV`/`EV` organization vetting | Accept fiat & mint 1-hop `Gas` / issue `HS256` EAB; approved RAs co-sign organization claims | Organization authorization & vetting hygiene (zero block-finality or threshold-signing privilege) | Revocation of abused EAB bindings; `3/5` council emergency suspension/revocation of faulty RA |
| **7. Guardians, Ballot Mirrors & Watchtowers** | 48h social recovery, sealed-vote custody & log monitoring | Co-sign delayed recovery, attest `2/3` `G3` sealed ballots, audit transparency checkpoints | Independent key hygiene & ballot retention through deadline; zero unilateral daily account control | Instant `0-Gas` owner veto & guardian replacement; mirror disqualification |
| **8. Relying Parties & Root Programs** | Verifiers (service meshes, light clients, public browsers) | Free microsecond offline MTC, MTB, CRL & TSA verification; backed by **`5%` `INSURANCE_POOL`** | Verify signature chains, validity windows, and fresh revocation status | Unverified or stale reliance borne at verifier's own risk |
| **9. Core Contributors, Community & Auditors** | Protocol R&D, formal proofs, crypto & WebTrust audits | Apache-2.0 open-source evolution, ecosystem grant proposals & public audit publication | Zero-float deterministic engineering & honest prototype boundary disclosure | Loss of audit standing or maintainer review trust |

---

## 3. Detailed Rights and Binding Obligations by Stakeholder

### 3.1 L1 PoS Validators & Multi-Vantage dACME Operators

The `64` independent consensus validators running `rta-validator` (`43-of-64` Simplex quorum) corroborate domain control (`HTTP-01`, `DNS-01`, RFC 8659 `CAA`) and govern single-layer `Gas` pricing:

- **Stake Floors, Single-Row Commission & Wall-Clock Integrity**: Active mainnet roster validators maintain at least **`10,000 RTA`** self-bond (protocol floor `10 RTA`, inbound delegation capped at `<= 20 × self-bond`, **`14-day` physical wall-clock exit cooldown**), enforcing zero-float transitions, witness-free canonical block replay, and `<= 5 s` monotonic clock bounds. Single-row `DelegatedStake` locks each delegator's entry commission against unilateral hikes; active validators submit standing `SetReserveGasRateVote` quotes (`>= 66.67%` eligible stake quorum required to step `gas_price_urta` by up to `±12.5%` every 4 hours).
- **dACME attestors** confirm control of each DNS name under an independent BFT quorum over `dacme_attestor_pks` (9 of 13 on the reference devnet), separate from the `9-of-13` Issuing CA signing quorum.

### 3.2 L2 Threshold & FIPS HSM Signer Operators

Independent cross-jurisdictional operators holding shares of the Root CA (`11-of-16`, workload weight `1`), Issuing CA (`9-of-13`, weight `2`), and `PQ-TKD` (`9-of-13`, weight `3`) master keys:

- **High Self-Bond & No Blind Signing**: Mainnet signers post at least **`100,000 RTA`** self-bond (`SIGNER_POOL` reward weight capped at `5 × min_l2_bond` per seat to prevent whale crowding). Every `rta-signer` replica reconstructs X.509 / CRL / MTC TBS payloads locally from finalized L1 authorization proofs (`local_tbs.rs`) and `fsync`s monotonic `128 B` WAL tombstones before emitting any share.
- **Attributable STARK Slashing, Duty Gating & Handover**: Bound by Plonky3 `KoalaBear` STARK dispute proofs (`25%` complaint fault slash, `50%` signing/derivation fraud slash), a **`28-day` physical wall-clock exit cooldown**, and Phase-3 Track A FIPS 140-3 Level 3 HSM dual-control SLAs. Two consecutive missed duties pause `SIGNER_POOL` rewards until cleared with a `StrongBeacon`-bound `ML-DSA-65` `liveness_sig`. During a `PQ-TKD` committee handover, both outgoing and incoming quorums jointly endorse all live masters and verify a public self-test extraction per active master before retirement proceeds (detailed in [Threshold Protocol 21](threshold-protocol-21.md)).

### 3.3 MTC Archive Nodes & Independent Mirror Cosigners

- **Transparency & Witnessing (`15%` `ARCHIVE_POOL`, capped at-mint at `2%` of total supply)**: Replicate immutable `8,192 B` height-8 `C2SP mtc-tlog` tiles and `ColdCanonicalArchive` blocks, providing independent third-party `0x06` `ML-DSA-44` witness cosignatures (`CA + >= 2` independent mirror organizations required on Track A checkpoints; `CA + >= 1` on Track B, failing closed when unmet).

### 3.4 Certificate Subscribers & Confidential Primitive Callers

- **Permissionless Access & Public Safety Duties**: Burn `RTA` to mint 1-hop `minted_gas` (or consume enterprise-provisioned `received_gas` / EAB) to obtain standards-compliant X.509 and MTC certificates, latch accounts permanently to post-quantum auth (`pq_lock`), extract `PQ-TKD` identity keys, or publish Verifiable Records—and invoke **prepaid `0-Gas` unthrottled priority revocation** immediately upon any suspected key compromise.

### 3.5 Track A Legal Compliance Interface Entity (`O=Rootance Authority`, Zero On-Chain Privilege)

This role is **not** a central network operator or governing ruler; it is a specialized **legal and audit adapter** delegated on demand in Phase 3 (as a foundation or licensed compliance partner) solely to interface with legacy WebPKI regulatory frameworks:

- **Scoped Legal Counterparty Mandate**: Authorized by `G2` protocol governance and funded transparently via `TREASURY_POOL` to represent `O=Rootance Authority` (`CN=Rootance Root G1` / `CN=Rootance Issuing CA G1`) in CCADB, Chrome (`CQRP`), Mozilla, and Apple filings and annual WebTrust / ETSI audits. Track B sovereign workloads run without any dependency on this entity.
- **Zero Unilateral Cryptographic Control**: Holds **zero god-keys, recovery backdoors, or off-block state mutation rights**, cannot forge `43-of-64` BFT finality or `11-of-16` / `9-of-13` threshold signatures, cannot redirect staking rewards, and cannot reverse an account's `pq_lock`.

### 3.6 Enterprise, EAB Provisioners & Registration Authorities (`RA`)

- **Enterprise & EAB Provisioners** settle off-chain in fiat while burning `RTA` on-chain to mint single-hop `Gas` or issuing `HS256` External Account Bindings for ACME enrollment (carrying zero consensus privileges; clients still submit a post-quantum CSR to finalize issuance).
- **Registration Authorities (`RA`s)** are reviewer-endorsed organizations admitted under `G2` protocol governance to co-sign organization-validated (`OV`/`EV`) identity claims; an RA holds no block-finality or threshold-signing keys and can be suspended or revoked immediately by a `3/5` council emergency quorum.

### 3.7 Account Recovery Guardians, Sealed-Vote Mirrors & Independent Watchtowers

- **Opt-In Social Recovery, Coercion-Resistant Ballot Custody & Public Auditing**: Accounts may configure single-guardian or policy-guarded 48-hour time-locked recovery (with instant `0-Gas` owner veto and 7-day freeze, see the [Verifiable Records Reference](verifiable-records-reference.md#pq-auth-device-login-and-recovery)); `G3` sealed-vote mirrors provide `2-of-3` custody attestations for encrypted ballot envelopes; independent watchtowers continuously audit `C2SP mtc-tlog` consistency proofs and dual-CRL freshness.

### 3.8 Relying Parties & Browser Root Store Operators

- **Microsecond Offline Verification & On-Chain Insurance Backing**: Verify `< 1 KB` 0-signature Landmark MTC proofs, `ML-DSA` X.509 chains, dual CRLs, and BFT timestamp tokens offline in microseconds without centralized OCSP callbacks, backed by a transparently auditable on-chain `INSURANCE_POOL` reserve (capped at `5%` of total supply).

### 3.9 Core Contributors, Open-Source Community & Independent Auditors

- **Reproducible Engineering & Long-Term Vesting Alignment**: Maintain the Apache-2.0 Rust workspace (`rta-zk`, `rta-core`, `rta-mpc`, `rta-node`, `rta-cli`) and reproducible lattice/STARK security checks (`scripts/verify_lattice_security.py`); core contributor and early supporter genesis allocations enforce mandatory on-chain `VestingSchedule` cliffs and multi-year linear unlock floors aligned with long-term protocol security.

### 3.10 Optional On-Chain Governance Tiers (Stake Sources, Team, Protocol & Sealed Voting)

Rootance separates stake accountability from discretionary governance across four opt-in layers:

- **Native Per-Source Stake & Vesting**: Tracks L1 validator/delegator and L2 signer collateral separately from genesis block 0 (with active-committee `SIGNER_POOL` gating and cliff/linear vesting floors) so each source enforces its own cooldown deadline independently.
- **Transparent Team Governance (`G1`)**: Optional for application namespaces. The namespace owner signs an initial capability mask, target instances, and minimum delay. Team votes can signal, update authorized business records or guards, or amend rules inside that grant—with a team veto guard able to cancel before unlock—while never granting authority over protocol upgrades, signer keys, or public PKI.
- **Protocol Governance (`G2`)**: Separates team permissions from the scheduled protocol instance. Root CA, Issuing CA, and RA admission require endorsement from a dedicated reviewer before unlock; three of five current council members can suspend derivations, revoke an RA, or cancel a pending upgrade (hotfixes still require an L1 validator vote, and restoring service follows ordinary governance).
- **Sealed Voting (`G3`)**: Ballot envelopes require attestation from two of three independent mirror accounts (cancelling for a proposal-wide outage requires all three mirrors plus a council quorum). Routine Class 1 votes and hotfixes remain transparent.

---

## 4. Cross-Stakeholder Cryptographic & Economic Accountability Loops

1. **Pre-Issuance Threshold Authorization vs. Post-Issuance Witnessing**: L1 validators verify CAA and domain control before finalizing an order; L2 threshold signers independently reconstruct TBS payloads before releasing shares; independent Mirror Cosigners witness every MTC checkpoint before Track A clients accept Standalone proofs.
2. **Prepaid `0-Gas` Priority Revocation Loop**: Revocation cost is prepaid at issuance so on-chain `RevokeCert` costs `0 Gas`, while gateway `/acme/revoke-cert` and `/pki/iccsa/revoke` execute on a rate-limit-exempt priority lane—guaranteeing even zero-balance accounts can refresh dual CRLs, track MTC revocation status, and RFC 9773 ARI windows immediately under congestion.
3. **Anti-Speculation Single-Hop `Gas` & Slashing → `INSURANCE_POOL` Loop**: `100%` of `RTA` burned in `BurnRtaForGas` permanently exits supply, and single-hop `minted_gas -> received_gas` blocks secondary `Gas` speculation; proven L1 or L2 faults slash the offender's source-specific self-bond and unbonding tranches (never delegator principal), permanently burning **`50%`** (blocking self-exploit insurance gaming) and routing **`50%` to `INSURANCE_POOL`** (capped at `5%` of supply).
4. **On-Chain Sovereignty vs. Phase-3 Legal Non-Interference**: On-chain `PoS + G1/G2/G3` governance controls protocol parameters, committee handovers, and audit treasury disbursements; the Phase-3 Track A compliance interface entity (`O=Rootance Authority`) maps CP/CPS, Subscriber/Relying-Party agreements, and HSM audit SLAs externally, while threshold math and consensus rules prevent any single legal entity, court order, or compromised operator vault from unilaterally forging a root signature or decrypting `PQ-TKD` ciphertexts.

---

## 5. Codebase & Specification Cross-References

- Core consensus, dual-track MTC, ACME v2 & `PQ-TKD`: [`crates/rta-core/`](../crates/rta-core/README.md)
- Multi-host Simplex BFT, four-pillar storage & threshold daemons: [`crates/rta-node/`](../crates/rta-node/README.md)
- Active-secure hardware-accelerated threshold MPC: [`crates/rta-mpc/`](../crates/rta-mpc/README.md)
- Plonky3 `KoalaBear` dispute & finality STARKs: [`crates/rta-zk/`](../crates/rta-zk/README.md)
- Wire contract & HTTP / CBOR endpoints: [`docs/api-reference.md`](api-reference.md)
