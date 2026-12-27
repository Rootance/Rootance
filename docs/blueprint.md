# Rootance Protocol & Cryptography Specification

**[English](blueprint.md) | [简体中文](blueprint.zh-CN.md)** · [Whitepaper](whitepaper.md) · [Threshold ML-DSA-65](threshold-mldsa65.md) · [PQ-vetKD](pq-vetkd.md) · [MTC Certificates](merkle-tree-certificates.md) · [Governance & Roles](governance-and-roles.md) · [User Guide](user-guide.md) · [AccountId Spec](account-id-design.md) · [API Reference](api-reference.md)

> **Maturity Status**: `rootance` is an active-development **multi-host testnet-ready prototype** (`rta-node` Commonware BFT + unified active-secure `GF(2^4) \subset GF(2^128)` `rta-mpc` + `rta-zk` Plonky3 `KoalaBear` STARKs + single-host `rta-core --serve --dev-single-host-direct-sign --dev` simulator; internal protocol, storage-schema, and vault-format version headers will reset to `1` at public testnet launch), NOT externally audited production mainnet software. Sections below explicitly distinguish between *(i) multi-process testnet capabilities currently implemented*, *(ii) single-host simulator boundaries*, and *(iii) external audit, FIPS 140-3 Level 3 HSM, and CCADB mainnet launch prerequisites*.

- **Canonical Domain & DNS `CAA` Identity**: `rootance.org` (`0 issue "rootance.org"`)
- **Official Repository**: `https://github.com/Rootance/rootance`
- **Authority Distinguished Names**: `O=Rootance Authority, CN=Rootance Root G1` / `CN=Rootance Issuing CA G1`
- **Core Standards**: NIST **FIPS 204** (`ML-DSA-65`), IETF **RFC 9881** (X.509 ML-DSA), IETF **RFC 9964** (ML-DSA for JOSE/COSE, `COSE -49`, `kty: AKP`), IETF **RFC 9052 / 9053** (`COSE_Sign1` / `COSE_Key`), IETF **RFC 8949** (CBOR), IETF **RFC 8555** (ACME v2), IETF **RFC 9773** (ARI)

---

## 1. Positioning & Dual-Root Architecture

Rootance is designed as a **self-sustaining, sovereign post-quantum PKI public blockchain (App-Chain)** — not a centralized CA or grant-dependent utility. Because public browser root store onboarding (CCADB / Chrome / Mozilla) takes 2–5 years and imposes strict legal/HSM rules, Rootance decouples operations into **two parallel root tracks** secured by the same PoS-BFT chain:

| Dimension | Track A: Public WebPKI Compliance Root (CQRP / CCADB) | Track B: Sovereign Native Root (Day-1 Production) |
| :--- | :--- | :--- |
| **Target Relying Parties** | Public browsers (Chrome's quantum-resistant root store CQRS, Mozilla, Safari) | AI Agent meshes (`PQ-ICCSA`), zero-trust multi-cloud mTLS, encrypted email/chat (`dMsg`), IoT, Web3 RPCs & bridges |
| **Time to Market** | Multi-year WebTrust / ETSI + CCADB audit cycle | **Immediate** via light-client SDK / sidecar verifying `43-of-64` BFT finality & MTC proofs |
| **Key Custody** | Non-profit `Rootance Authority` + **off-the-shelf FIPS 140-3 Level 3 HSM `t-of-n` independent `ML-DSA-65` cosigning** (no dependency on uncertified custom threshold HSM firmware) | Decentralized `9-of-13` / `11-of-16` threshold `ML-DSA-65` + attributable ZK/MPC fault proofs & 28-day committee cooldowns |
| **Certificate Format** | IETF PLANTS **append-only dense Merkle Tree Certificates** (short-lived 7-day profile + ACME ARI + independent third-party mirror cosignatures) + RFC 9881 X.509 fallback | Compact Merkle inclusion proofs + pure `serverAuth` / pure `emailProtection` RFC 9881 X.509v3 profiles |

### 1.1 WebPKI Compliance Alignment (Chrome 2027 CQRP & CA/B BR)

Following Chrome's MTC-only [Chrome Quantum-resistant Root Program (`CQRP`) Policy](https://googlechrome.github.io/chromerootprogram/cqrp/policy/) (`2026-12-04`), Chrome Root Program Policy's **`2027-03-15`** automation and dedicated `serverAuth` milestones, and CA/Browser Forum maximum TLS validity reductions (`200d → 100d in March 2027 → 47d in March 2029`), `rta-core` enforces:
- **Pure EKU isolation**: Dedicated `CertProfile::EndEntityTlsServer` (`id-kp-serverAuth` only) and `CertProfile::EndEntitySmime` (`id-kp-emailProtection` only), rejecting mixed EKU leaf certs.
- **Unforgeable `<= 100-day` expiry**: X.509 leaf certificates default to **90 days** (`3,888,000` 2s blocks; CQRP short-lived profile = 7 days), while IETF PLANTS MTC profiles cover short-lived `mtc` / `mtcShortlived` / `mtc-track-a` (7 days), `mtcServer` (45 days, `<= 47d`), and sovereign Track B `mtcClient` / `mtc-track-b` (90 days), committed inside `MTCLogEntry` and verified against the clock-anchored 12-step PLANTS verifier (`verify_mtc_certificate`).
- **CA/B BR §7.1 serial entropy**: 16-byte positive serial numbers carrying **126 bits** of CSPRNG output (floor: 64). Gateway-issued certificates use the gateway CSPRNG; certificates requested by on-chain transactions derive their serial from the block proposer's CSPRNG seed (`SHA3-256("QTN-TX-SERIAL-V7|" || block_entropy || tx_index)`), unpredictable before the block and reproducible when the block is replayed.
- **Inclusive validity periods**: `notAfter = notBefore + days × 86,400 − 1 s` (RFC 5280 / BR §1.6.1 count both bounds), so the 7-day profile is exactly 604,800 s — a BR short-lived certificate — and 90-day leaves stay under the 100-day cap.
- The issuing CA signs the leaf certificate revocation list (CRL) at `/pki/crl.pem`. The root signs the CRL for CA certificates at `/pki/root-crl.pem`. Subscriber reason codes are limited to `{0, 1, 3, 4, 5, 9}`. Code `0` omits the `reasonCode` extension.
- **CAA (RFC 8659)**: checked through the configured resolver (CNAME/alias walk, `issue` / `issuewild`, critical flags) before challenge validation and required to be at most 8 h old at issuance (BR §3.2.2.8). Single vantage point in the current prototype.
- **Independent Mirror Cosignatures & C2SP Profile (`draft-ietf-plants-merkle-tree-certs-09`)**: `MtcCheckpoint` and Standalone MTCs enforce `CA Cosigner` + `>= 2` independent third-party `0x06` `ML-DSA-44` Mirror Cosigner services over `"subtree/v1\n\0"` (failing closed on Track A if mirror quorum is missing, with C2SP PK-bound `key_id` and per-mirror witness timestamps), alongside 0-signature Landmark-Relative MTCs (`< 2 µs` verification, $O(\log R)$ binary-search revocation) and height-8 (`8,192 B` immutable tile) `C2SP tlog-tiles` + `c2sp.org/signed-note` checkpoints under Rootance IANA PEN `56555` + C2SP log-prefix OID `1.3.6.1.4.1.64829.2.2` (`SEQUENCE OF IA5String`).
- **Dense IETF PLANTS MTC Scaling (`id-alg-mtcProof = 1.3.6.1.5.5.7.6.67`)**: Replacing the retired 256-level Sparse Merkle `CompressedSmtProof`, dense append-only height-8 tiled MTC trees scale logarithmically as `32 B × ⌈log₂(landmark_span)⌉`:

| Entries in Landmark Window (`W`) | Inclusion Path Siblings | 0-Signature Landmark-Relative `mtcProof` Size | Standalone MTC (`CA + 2 Mirrors`, `3 × 2,420 B` `ML-DSA-44`) |
| :---: | :---: | :---: | :---: |
| `256` (`1` height-8 tile) | `8` | **`~300 B`** (`0` `ML-DSA-65` sigs) | `~9.7 KB` total X.509 DER (`mtcProof` `~7.5 KB`) |
| `65,536` (`256` tiles) | `16` | **`~556 B`** (`0` `ML-DSA-65` sigs) | `~9.9 KB` total X.509 DER (`mtcProof` `~7.8 KB`) |
| `1,048,576` (`1M` window) | `20` | **`~684 B`** (`0` `ML-DSA-65` sigs) | `~10.1 KB` total X.509 DER (`mtcProof` `~7.9 KB`) |
| `16,777,216` (`16.7M` window) | `24` | **`~812 B` (strictly `< 1 KB`)** | `~10.2 KB` total X.509 DER (`mtcProof` `~8.0 KB`) |

---

## 2. Consensus Accountability, Priority Revocation & Admission Control

### 2.1 Bounded Monotonic BFT Wall-Clock & Slot Decoupling

Rootance separates contiguous Simplex block `height` (`1, 2, 3, ...`) from physical consensus time (`timestamp_unix_ms`):

- **Monotonicity & Skew Bounds**: Every finalized block enforces `timestamp_unix_ms > parent.timestamp_unix_ms`. Live BFT validators reject proposals exceeding `MAX_FUTURE_CLOCK_SKEW_MS = 5_000` ahead of local wall-clock time, while historical replay and cold catch-up verify deterministic parent-child monotonicity without consulting `SystemTime::now()`.
- **2-Second Wall-Clock Slots**: Protocol windows, committee cooldown deadlines (`14 days` L1 validator / `28 days` L2 threshold signer via `unbond_unlock_unix_ms`), and `StrongBeacon` collection intervals (`W = 30` wall slots) advance strictly by 2-second physical wall slots (`wall_slot(genesis_unix_ms, timestamp_unix_ms)`). Burst blocks finalized within the same 2-second window never accelerate security cooldowns or beacon windows.

### 2.2 Dedicated Priority Revocation & Rate-Limit Exemption

- **Unthrottled Emergency Revocation**: Compromised-key revocation (`RevokeCert`, `POST /acme/revoke-cert`, `POST /pki/iccsa/revoke`) is treated as a public security invariant. Gateway revocations immediately journal `SystemOp::RevokeCertRecord` on a dedicated priority path that bypasses ordinary block rate limits and `MAX_PENDING_SYSTEM_OPS` backlog caps.
- Revoking a traditional X.509 leaf through ACME triggers a new issuing-CA CRL. MTC revocations update the signed status for that track. When serving either CRL, the gateway refreshes each list that has reached half of its seven-day lifetime. Each signature advances `cRLNumber`.

### 2.3 Standard ACME EAB & Off-Chain Enterprise Integration

- ACME clients discover endpoints at `/acme/directory` and sign account requests with `ES256` or `ML-DSA-65`. Finalization requires a PKCS#10 CSR signed with the subscriber’s `ML-DSA-65` key, even for an `ES256` account.
- Operators can supply an `HS256` External Account Binding (EAB) in the signed `/acme/new-account` request. On-chain Passkey transactions use a separate `COSE_Sign1` interface.

---

## 3. Cryptographic Parameters & Security Estimates

Estimates below use the standard core-SVP BKZ primal uSVP / SIS methodology (`0.292b` classical, `0.265b` quantum):

| Subsystem | Ring / Modulus | Dimension `N` | Secret / Error | Dealers | Classical / Quantum Security | Status & Caveats |
| :--- | :--- | :---: | :--- | :---: | :--- | :--- |
| **Threshold `ML-DSA-65`** (`dkg`/`stash`/`signer` + `crates/rta-mpc`) | `q = 8,380,417` (`23-bit` NTT) | `K=6, L=5` (`1280`) | Exact `U[-4, 4]` (`σ = 2.58`) | `f + 1` (`5` or `6`) | **182.2b / 165.4b** MLWE (FIPS 204 L3) | `crates/rta-mpc` provides both the `active` wire-authenticated reference worker engine (`signer_worker.rs`) and the hardware-accelerated 128-way bit-sliced `GF(2^128)` + 1-RTT PQ AEAD 16-slot engine (`~19.6%` single-slot / `~97%` bundle acceptance, `ExcludeSilent` retry; converging onto a single honest-majority malicious-secure bit-sliced engine before mainnet audit). |
| **Fast BFT Plane** (`fast_plane.rs`, Devnet only) | `Q_C = 2^52 - 4095` (`52-bit` NTT) | `K=L=10` (`2560`) | Exact `U[-4, 4]`, flood `2^40` | `f + 1 = 22` | **~146.6b / ~133.0b** MLWE · **~144.0b / ~130.6b** MSIS | Retained for single-host Devnet compat only; superseded in multi-host `crates/rta-node` by Commonware `simplex` + independent attributable FIPS 204 `ML-DSA-65` votes over `~460 B` `SimplexHeader` + 58-query Proven Johnson-Bound (`131.85b`) two-layer asymmetric `43-of-64` Plonky3 `KoalaBear` `FinalityAggregateAir` landmark STARKs. |
| **Module-MP12 Offline `PQ-vetKD`** (`pq_vetkd.rs` + `mp12_mpc.rs` + `rta-zk`) | `Q = 2^30 - 2^18 + 1` (`30-bit` NTT) | `k=6, m_0=12, m_1=30` (`sk=42` polys) | Trapdoor & IBE `U[-2, 2]`, active-secure oblivious `SampleG` (`sample_g_draws = 1`, `σ_G = 150`, `σ_pre = 64,000`, `β_sk = 480,000`), dense-ternary `tpk` `P(±1)=7/64` | Dynamic `t-of-n` (`NodeId > 20`) | **148.0b / 134.4b** MPK & FO-IBE · **188.3b / 170.9b** dense `RLWE-2048` `tpk` · **131.70b** Proven Johnson (`58` Q) / **134.12b** conj dispute STARK | **True Offline FO-IBE + Optimistic Extraction (Dispute-Only `58`-Q `112 × 4,096` `VetKdExtractShareAir`).** Senders encrypt offline in `51.64 µs` (`ValidatedMpk`, `0` STARK, `0` RPC); receivers extract `sk_id` once (`0` happy-path STARKs, self-verified via `[A_0 | B] sk_id ≡ u_id (mod Q)` and norm bounds) and decrypt unlimited ciphertexts offline in `59.36 µs`; `MPK = (rho_A, B)` stays bit-identical across reshares. |
| **Passkey Auth (`cose2`)** | `COSE -7` (`ES256` P-256) + `COSE -49` (`ML-DSA-65`, **RFC 9964**) + opt-in PQ-II `-65570` hybrid | — | OS CSPRNG | — | Real NIST P-256 (classical) + FIPS 204 L3 (PQ) | Irreversible `pq_lock` disables `COSE -7` for **ALL** state-mutating transactions once enabled. Unbound `COSE_Sign1` (context `webauthn-cose-49-mldsa65-rfc9964`) is default for CLI/SDK transactions; opt-in PQ-II (`Q4`) accepts RP-bound WebAuthn assertions (`ES256` & `-65570` hybrid). |

Offline encryption and decryption timings are the medians of 15 batch means for a 64-byte message with a warm validated MPK, using the repository test profile on one M1 Pro. [Method and data](research/pq-vetkd/README.md)

### 3.1 Trust Model as Implemented

Read this before relying on the threshold claims above:

- **Threshold execution.** `rta-core --serve --dev-single-host-direct-sign --dev` runs the development simulator (requiring `--dev`). Simplex processes typed orders, attempts and receipts. The [Simplex threshold protocol notes](threshold-protocol-21.md) distinguish the isolated MPC reference modules from the daemon capabilities. Each caller may have one pending vetKD derivation. Selected holders exchange masked data over an authenticated Mesh. The slot index resets per epoch while the master use index continues across rotations. Unissued cancellations remain outside the CRL. Active revocations are included by snapshot height. Holders verify the same-root proof bundle from `/rpc/threshold/proofs/{slot}/{call_id}` independently. Only a dedicated grant can authorize self-testing under an inactive key. The signer rejects a proof source that cannot provide complete same-root paths and retries within a bounded challenge.
- **Estimates & external audits.** All Core-SVP MLWE estimates, `PQ-vetKD` flooding margins, and Plonky3 STARK soundness bounds are verified reproducibly via `python3 -B scripts/verify_lattice_security.py` (with `--emit-sage` export for upstream `malb/lattice-estimator`). Independent third-party cryptographic audits and FIPS 140-3 Level 3 HSM / CCADB compliance remain mandatory mainnet prerequisites.

---

## 4. Wire Formats: CBOR (`cbor2`) & COSE (`cose2`)

- **P2P Replica TCP RPC (`crates/rta-core/src/p2p_node.rs`)**: Encoded as compact **RFC 8949 binary CBOR** (`cbor2::to_vec`) wrapped in **RFC 9052 / RFC 9964 `COSE_Sign1`** (`alg = -49` `ML-DSA-65`, `external_aad = "QTN-P2P-COSE-V3|" || rpc_nonce`). Replayed `rpc_nonce`s and unauthenticated callers are rejected.
- **Passkey Credentials & Transactions (`crates/rta-core/src/chain_kernel.rs`)**: Credentials export/import canonical **`COSE_Key`** CBOR (`kty = 2 / EC2 / P-256` for `-7`; `kty = 7 / AKP` for `-49` per RFC 9964). Every transaction signature is a verified **`COSE_Sign1`** covering the complete, length-prefixed transaction digest and `external_aad = (chain_id, sender, nonce)`.
- **IETF PLANTS MTC Checkpoints & Tiles (`crates/rta-core/src/mtc_plants/` & `crates/rta-node/src/mtc_tiled_store.rs`)**: Canonical RFC 8949 CBOR `MtcCheckpoint`, `C2SP mtc-tlog` `checkpoint`/`landmarks`, and `8,192 B` immutable height-8 tiles.

### 4.1 Blocks, Light Clients & Deterministic Replay (`RFC-002`)

- **State root** (`QTN-BLOCK-STATE-ROOT-V8|`): chain id, height, block timestamp, parent hash, unified `state_root` (`StateDb::root()` over 22 `QTN-STATE-V8|<NS>|` namespaces), `block_mmb_root` (mapped from `L1HeaderTiledLog` `parent_header_log_root`), `ct_mmb_root` (dual-track IETF PLANTS height-8 tiled logs), transaction / pending-syscall / receipt roots, wall-clock slot delta (`wall_slot_emission_slots`, `0..=1,800`), the system-operations root, `block_entropy` (`FastBeacon`), and the per-block accounting root (`QTN-BLOCK-ACCOUNTING-V8|`, committing `pos_seal.randao_reveal` & `next_randao_commit`). Light clients also check strictly increasing heights, monotonic timestamps, bounded `emission_slots <= 1,800` (1 h cap, `0` on same-slot burst blocks), and that the transaction / system-operation roots match the block body.
- **Unified state tree & `StateDb` ([RFC-002](storage-architecture-rfc.md))**: replaces the legacy `merkle.rs` `accounts_root` with a single 22-namespace keyspace (`GLOBAL`, `ACCT`, `DELEG`, `RVOTE`, `CERT`, `IDENT`, `DACME`, `SIGNER`, `COMM`, `SLASH`, `REWARD`, `SYSCALL`, `RECEIPT`, `SYSOP`, `THIST`, `BBUF`, `BEACON`, `VK`, `APPC`, `APPR`, `STKCP`, `TPK`) hashed as `Sha256("QTN-STATE-V8|<NS>|" || canonical_id)` over `partitioned::p64k`, supporting both active `KeyValueProof` (`Inclusion`) and non-existence `ExclusionProof`.
- **Light clients**: `GET /chain/account/{id}/proof` (and multi-host `GET /rpc/account/{id}/proof`, `GET /rpc/cert/{smt_key_hex}/proof`, `GET /rpc/randomness/*`) returns the account/cert/beacon state, its inclusion or exclusion proof, the latest block's header fields and its finality proof (`Simplex` supports 3-tier `Landmark` / `Stark` / `Mldsa65` proofs selected via `--known-landmark`, `--wots-root`, and `--trusted-pk`); `rta-cli verify account-proof --consensus-pk-digest <hex>` (and `rta-cli beacon verify` / `verify timestamp-token`) checks leaf → `state_root` → `QTN-BLOCK-STATE-ROOT-V8|` → signature.
- **No off-block state changes**: gateway and Simplex threshold actions that are not direct user-signed transactions — all **29 typed `SystemOp` variants** (faucet/account/sponsor/Gas mint, cert/MTC append/rotate/prune/revoke/owner, identity bind/supersede, credential rotate, validator slash, `StrongBeacon` & ephemeral beacon batch registration/seed/settlement, multi-master `PQ-vetKD` lifecycle/handover/pool/dispute operations, PQ TSA anchor, UTC timelock archival, `Threshold`, and `EnqueueGatewayOrder`) — are journaled and sealed into blocks (`system_ops_root`); a gateway fee and its operations settle atomically in one block.
- Certified validators submit beacon seeds via proposer system operations or signed `SubmitBeaconSeed` fallback transactions. Any authenticated account can repeat a TSA POST to retrieve the first anchor at no extra cost.
- **Replay**: blocks carry their full transactions, system operations, gateway fee and proposer entropy; `Chain::replay_block` re-executes a block from its parent state with the recorded height, timestamp, entropy and syscall receipts and requires an identical block. Multi-host `rta-validator` nodes persist canonical blocks in `ColdCanonicalArchive`, hot 24h witnesses/certificates in `PrunableAuthArchive`, and permanent anchors in `LandmarkAnchorStore` (`rta-core` keeps the last 128 full blocks in memory and summaries for 65,536). Limits: the replayer needs the same genesis configuration (CA identities, attestor keys), and system operations are authorized by the operator rather than user signatures.

---

## 5. Honest Prototype Boundaries & Mainnet Roadmap

| Component | Current Multi-Host Testnet & Simulator State | Mainnet Prerequisite |
| :--- | :--- | :--- |
| **BFT Consensus Engine** | Multi-host `rta-validator` over Commonware `simplex` + attributable FIPS 204 `ML-DSA-65` votes (plus in-process `FastConsensusPlane` in `rta-core --serve --dev-single-host-direct-sign --dev`) | Cross-region WAN incentivized testnet soak + external consensus audit |
| **DKG & Threshold Signing** | `crates/rta-mpc` Profile P2 dealerless DKG, hardware `GF(2^128)` SPDZ MACs, unbiased 20-bit FIPS 204 16-slot nonces (`~97%` bundle acceptance) & isolated per-replica vaults (`0` rejected-`z` leakage) | Full distributed preprocessing soak & external third-party cryptographic audit |
| **Transport Confidentiality** | `X25519 + FIPS 203 ML-KEM-768 + ML-DSA-65` PQ-hybrid P2P transport in `rta-node` & `1-RTT` mutual PQ AEAD in `rta-mpc` | External protocol review & hardware key-store integration |
| **Persistence & Tombstones** | Four-pillar `StorageEngine` (`p64k` QMDB + `ColdCanonicalArchive` / 24h `PrunableAuthArchive` / `LandmarkAnchorStore` + height-8 RFC 9162 `L1HeaderTiledLog` + `MtcTiledLogStore`) & `128 B` `fixed::Journal` WAL (schema and vault versions reset to `1` at public testnet launch) | Hardware HSM monotonic counters & exhaustive physical power-cut testing |
| **MTC Tree Structure** | `draft-ietf-plants-merkle-tree-certs-09` height-8 (`8,192 B` tile) `C2SP mtc-tlog` dual-track append-only logs (`Track A log 1..=32768`, `Track B log 32769..=65535`) + Standalone & 0-sig Landmark-Relative X.509 MTCs | External browser interoperability & CCADB / Chrome CQRP root-store audit |
| **dACME Domain Validation** | Public-DNS `HTTP-01` by default (private-IP SSRF blocked; loopback only with `--dev`) + hardened `dns-01` (wildcards, TC→TCP, CNAME) + RFC 8659 `CAA` via one resolver; the replica daemons double as attestors under their own per-name quorum (`9` of `13`), separate from the ICA signers | L1 validators attesting from independent ASNs: multi-vantage DNS / HTTP / CAA corroboration and `TLS-ALPN-01` |
| **Block Replay & Archival** | `replay_block` over retained full blocks (last 128 in `rta-core`; persistent `zstd` `ColdCanonicalArchive` + 24h `PrunableAuthArchive` + permanent `LandmarkAnchorStore` in `rta-node`) | Multi-operator archival mirrors & external audit tooling |
| **Gateway System Operations** | Operator-authorized `SystemOp`s sealed into blocks (faucet / welcome grant are devnet-only and off by default) | Every state change as a user- or validator-signed transaction; no operator-privileged minting |
| **L2 Signer Tier** | On-chain `RegisterL2Signer` & Plonky3 `KoalaBear` ZK-VSR resharing (`rta-node` / `rta-zk`) | Certified HSM attestation & mainnet operational governance |
| **WebAuthn Passkeys** | Unbound `COSE_Sign1` default for CLI/SDK transactions, plus opt-in PQ-II (`Q4`) RP-bound WebAuthn assertions (`ES256` & `-65570` hybrid) | Mainnet-wide browser passkey enrollment UX & external audit |
| **Reusable-Key Offline IBE** | Module-MP12 true offline FO-IBE (`ValidatedMpk` `51.64 µs` encrypt / `59.36 µs` decrypt) + private distributed `SampleG` + dense-ternary `RLWE-2048` `tpk` + optimistic 0-STARK derive (dispute-only `112 × 4,096` `VetKdExtractShareAir`) + Schur-complement trapdoor DKG/reshare with offline anchor STARKs | External third-party cryptographic audit sign-off & programmable access policies |
| **HSM Custody & Audit** | Software prototype (`fips_140_3_l3_hsm_attested = false`) | PKCS#11 / FIPS 140-3 Level 3 HSMs + independent cryptographic & WebTrust / ETSI audits |

### 5.1 Worker & Registered-Key Notes

- Local workers use canonical CBOR. See the [holder interface](api-reference.md#63-local-holder-interface) for the five integer keys of `IssuerJob` and the order and decision fields of `CancelVetKd`. Optional stored transcript key 8 carries the rotation threshold. The 20-bit QSSU metadata combines the low version nibble with a 16-bit recipient.
- Registered keys carry epoch-specific slot limits and outgoing committee pins. L1 verifies both endorsements and each master’s test key before opening the new pool. The incoming committee signs the test outputs as well as the challenge. Refill checks every retained opening against the old and new anchors. See the [operator protocol](threshold-protocol-21.md).
