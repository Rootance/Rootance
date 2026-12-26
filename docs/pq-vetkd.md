# `PQ-vetKD`: Post-Quantum Threshold Key Derivation & Offline Encryption

> **Language**: English | [简体中文](pq-vetkd.zh-CN.md) · **Related**: [Master Key Custody Explained](master-key-custody-explained.md) · [Whitepaper](whitepaper.md) · [Threshold ML-DSA-65 Guide](threshold-mldsa65.md) · [MTC Certificates Guide](merkle-tree-certificates.md) · [Trusted Time & Beacon Guide](trusted-time-and-randomness-beacon.md) · [Protocol Blueprint](blueprint.md) · [AccountId Spec](account-id-design.md) · [User Guide](user-guide.md)

This guide introduces **`PQ-vetKD`** (*Post-Quantum Verifiably Encrypted Threshold Key Derivation*), Rootance's decentralized key-derivation and offline Identity-Based Encryption (`IBE`) subsystem. It is written for application developers and general technical readers who want to understand what `PQ-vetKD` unlocks, how it stays private even from the nodes running it, and how to use it in real applications.

---

## Multi-master study and availability

The [paper in Chinese](research/pq-vetkd/paper.zh-CN.md) and [reproduction package](research/pq-vetkd/README.md) document 1,024 failed seed decodings out of 1,024 paired trials with 17-bit rounding under the earlier parameters. The current explicit-key envelope uses 27-bit modulus-switched coefficients and an 8-bit scalar polynomial. Rust callers with independently authenticated publications can use `PinnedDirectory` for half-open intervals, historical keys and identity write-pointer changes. Within each purpose, generations increase and ranges may have gaps but cannot overlap. Uncovered coordinates return `MASTER_NOT_READY`. Use `verify_contiguous()` to check for internal gaps. The authenticated directory includes K₀ and registered masters. Submit a registered-key extraction with a signed Simplex transaction. The holder checks the order, the matching K record, its pair commitments and the committee against the same finalized root. Legacy registrations need certified pair roots before they can serve online orders.

Pass `--envelope --mpk <file> --chain-id <chain>` to both `vetkd encrypt` and `vetkd decrypt` for typed, canonical CBOR. Specify a typed scope for encryption. Both ciphertext containers now use the 27-bit coefficient encoding. A public pulse uses the verified master record’s grid, with 600-second, hourly or daily intervals for a tiered master. Use `--master-record` from `verify-key --record-out`, or `--legacy-k0` for the original grid. By default exact seconds are preserved. Public UTC `extract-key` uses the explicit K₀ deterministic reference. Private identities require client-controlled transport keys.

For UTC files, `vetkd timelock-encrypt --envelope` writes canonical CBOR. The alternative `--master-key-id <64hex>` selects the same format and checks the ID against the local MPK. Pass an independently authenticated `--mpk` and the expected `--chain-id`. `timelock-decrypt` detects the envelope, checks the chain, master and UTC scope, then queries `/chain/timelock/utc/{secs}?key_id={K}` for the public identity. Supply `--key` for offline opening or a custom suffix. An explicit envelope flag or ID rejects legacy input. Without either flag, encryption still uses the legacy format and decryption also accepts legacy JSON and CBOR.

Verify a standalone K₀ entry using an independently obtained chain ID, expected K₀, minimum trusted height and consensus key digest. `rta-cli` defaults to human-readable JSON (`.json`) and supports pure CBOR (`--format cbor` / `.cbor`) end-to-end — choose one format per workflow rather than mixing `.json` and `.cbor` artifacts.

```sh
rta-cli vetkd verify-key --chain-id "$CHAIN" --key-id "$K0" --min-height "$HEIGHT" --consensus-pk-digest "$PIN" --out mpk.json
```

To enqueue a public UTC order through a multi-host gateway, obtain the certified MPK and sign with the paying account. A private extraction uses a locally generated transport keypair and `--tpk`. The gateway returns transaction admission. After finalization the public archive is addressable by K and UTC second.

```sh
rta-cli vetkd request-key --url "$GATEWAY" --key alice.json --mpk mpk.json \
  --master-key-id "$K" --scope-timelock-utc "$UTC" --public-tpk
```

For a private identity, use the finalized call ID to export the verified delivery proof (`ThresholdStatusResponse`). The validator keys pin the status proof directly inside zero-dependency `rta-cli` (no external `rta-validator` binary is required). Recover and verify locally with the original scope, MPK and transport secret:

```sh
rta-cli threshold status --url "$GATEWAY" --call-id "$CALL" --chain-id "$CHAIN" \
  --validator-keys validators.json --delivery-out delivery.json \
  --aggregate-out agg.json
rta-cli vetkd recover-key --mpk mpk.json --tsk tsk.json --delivery delivery.json \
  --validator-keys validators.json --chain-id "$CHAIN" --call-id "$CALL" \
  --scope "$CANONICAL_SCOPE" --identity "$IDENTITY" --out identity.json
```

Pass `--format cbor` (with `.cbor` file extensions throughout) to run the exact same workflow in pure binary CBOR. The portable `ThresholdStatusResponse` (`delivery.json` or `delivery.cbor`) carries the finality proof (`Landmark`, `Stark`, or `Mldsa65`) and QMDB inclusion proof. Supply the expected chain, call ID and trusted validator keys independently. Recovery uses K, threshold and member count from the proven execution epoch. The raw `--aggregate-out` is optional. For older receipts use `--agg-share` with the authenticated MPK parameters from the original epoch. The share count alone cannot establish the threshold. Receipt pins and `--call-id` require `--delivery` because a raw aggregate carries no receipt proof.

For registered UTC masters, save the authenticated record with `verify-key --record-out master.cbor` and use `timelock-encrypt --master-record master.cbor`. Both exact and pulse modes check status, purpose and the effective second. The right endpoint belongs to the next window. A bare MPK cannot establish coverage. Standalone `extract-key` checks supplied inline transport files as a pair before derivation and includes K for typed private scopes. Once `register-tpk` is finalized, use `--tpk-id <hex>` in `request-key`, or supply the matching `--tsk <file>` and a typed scope for standalone `extract-key` or `derive`. A failed public UTC key recovery, archive construction or atomic settlement incurs no derivation fee.

The `extract-key` and legacy `derive` commands allow up to 240 seconds for the paid JWS POST. They send an `Idempotency-Key` derived from the payload and resubmit once with the same key after a connection error or `502`–`504`; `--async` polls for the result instead. The gateway keeps jobs in memory, so after a gateway restart a lost response leaves settlement uncertain.

## 1. The Developer's Key-Management Dilemma

Suppose you are building an encrypted cloud vault, an autonomous AI agent secret store, a cross-device password manager, or a sealed-bid auction. Today you face an uncomfortable trade-off:

- **Option A — Centralized Cloud KMS (AWS KMS, GCP KMS, hosted Vault)**: You get programmable access policies and account recovery, **but one cloud provider holds the master secret** and represents a single point of breach, outage, or compulsion.
- **Option B — Pure Local Seed Phrase**: You eliminate central custodians, **but**:
  1. You cannot encrypt data *to* a domain, service, or user before they generate and publish a public key;
  2. Losing a local device without backing up raw keys elsewhere means permanent data loss;
  3. You cannot build **trustless time-lock encryption** ("encrypt a payload today that becomes decryptable at block height `500,000` even if the sender disappears").

**`PQ-vetKD` provides a third path**:

- Each registered master has its own public key, threshold trapdoor shares and lifetime extraction budget. Senders select an authenticated key that covers the intended scope.
- A sender with the MPK and identity encrypts offline, including before the recipient has obtained an identity key. This requires zero network RPCs or client proof.
- A receiver makes one authorized extraction request. The holders run oblivious SampleG and encrypt their contributions under the receiver’s transport key. Private delivery relies on the transport and threshold security assumptions. A disputed output can be checked against the signer’s committed digest.
- After verifying the identity key, the receiver can reuse it for ciphertexts under that master, chain and identity. Section 5 reports the measured encryption, decryption and extraction costs.

---

## 2. Authorization scopes (`VetKdIdentityScope`)

`VetKdIdentityScope` defines the following scopes. Application extraction requires a separate genesis opt-in.

| Scope Variant | Canonical Identity Prefix | Who Can Encrypt? | Who Can Extract the Decryption Key? | Everyday Use Cases |
| :--- | :--- | :--- | :--- | :--- |
| **`AccountPrivate`** | `"chain:<chain_id>\|self:<AccountId>"` + `sub_identity` | Anyone offline with `MPK` (usually the account owner across devices) | **Only `owner`**, proven via a Passkey (`COSE_Sign1`) or account transaction (including after guardian social recovery) | Passkey-recoverable app vaults, cross-device E2EE database keys, deterministic agent sub-keys |
| **`VerifiedDomain`** | `"chain:<chain_id>\|dacme:<identity_uri>"` | Anyone offline with `MPK` knowing the target domain or agent URI | **Only the account proving live `dACME` DNS / `IdentityRegistry` ownership** of that domain or URI | Bootstrapping secrets to a server or AI agent (`agent://...`, `https://...`) before its first boot |
| **`TimeLock`** | `"chain:<chain_id>\|timelock:<unlock_height>"` + `sub_identity` | Anyone offline with `MPK` | **Nobody** before `height < unlock_height`; **anyone permissionlessly** once `height >= unlock_height` | Height-locked sealed-bid auctions, scheduled disclosures, dead-man switches |
| **`TimeLockUnixSec`** | `"chain:<chain_id>\|timelock-utc:<secs>"` (default sub-identity `"public"`) | Anyone offline with `MPK` for any future Unix UTC timestamp (`0 Gas`) | **Nobody** before BFT finalized clock reaches `unlock_unix_secs * 1000` (`HTTP 425 Too Early`); **anyone permissionlessly** thereafter (first `--public-tpk` extraction writes once into `NS_BEACON` as a `26,880 B` 20-bit packed lattice payload; `GET /chain/timelock/utc/{secs}` serves JSON with `Cache-Control: public, max-age=60` + `Vary: Accept`, and CBOR `?format=cbor` that carries the state proof with `Cache-Control: public, max-age=31536000, immutable`) | Post-quantum `tlock`, embargoed CVE/press releases, sealed governance ballots, UTC-scheduled decryption |
| **`AppStateGuarded`** | `chain:<chain_id>\|app:self:<AccountId>:<slug>:<instance>:<policy>` | Senders with the verified active identity MPK | Callers authorized by the [QVSP read guard](qvsp-reference.md#guarded-key-extraction) using Simplex and private transport | Team documents |
| **`BeaconRound`** | `"chain:<chain_id>\|beacon-round:<round>"` (default sub-identity `"seed"`) | Certified L1 validators (`beacon_l1_validators`, `>= 10 QTN` bond) submitting encrypted 32 B entropy seeds to `NS_BEACON_BUF` | **Consensus-only (`0 Gas` automatic syscall)** using deterministic public transport keypair `tpk_pub` (`derive_public_transport_keypair`); direct user transactions are rejected (`VETKD_RESERVED_BEACON_SCOPE`) | Subset-invariant post-quantum randomness beacon (`StrongBeacon`) |

An account URI in `VerifiedDomain` uses `rta://<AccountId>/...` and requires the named account. Changing the case of the Base64URL ID or path changes the derivation input.

The [team voting tables](qvsp-reference.md#transparent-team-governance) and permanent rosters cannot be used as guarded derivation targets or dependencies. A public signaling result contains no decryption grant.

With [protocol governance](qvsp-reference.md#protocol-governance), a formal proposal row can serve as a read dependency for a named active master in the same team. Only an executed scoped grant authorizes its explicit subject and slash-delimited prefix. Cancellation and emergency pause are checked again before release. Ordinary signals, ballots and member tables never grant access.

[Sealed voting](qvsp-reference.md#sealed-voting) uses an active named UTC master, a fixed-size plaintext and the ordinary public identity. The verifier binds the exact master ID and cutoff and checks the recovered opening against the ballot commitment. A public key for another master at that second cannot substitute.

---

The [organization test registry](qvsp-reference.md#genesis-registry-and-fixed-template) reserves `chain:<chain_id>|app:sys:ra:audit-access:2:1` for audit grants. It requires a named identity master and an exact RA slug in the first component.

A [PQ-II](qvsp-reference.md#pq-ii-device-login-and-recovery) vault uses the owner’s `AccountPrivate` scope. Authenticate the identity directory for new encryption. Keep the master ID, typed header and full ciphertext. A replacement device submits a fresh inline transport public key for the original master after verifying its envelope. Repeated valid extractions recover the same sealed plaintext even if the extracted key bytes differ.

## 3. Intuition: How Lattice Trapdoor IBE & Blinded Extraction Work

You do not need deep lattice theory to grasp the four moving parts behind `PQ-vetKD`.

```mermaid
sequenceDiagram
    participant S as "Sender (100% Offline)"
    participant C as "QTN L1 Consensus"
    participant K as "t-of-n rta-signer Committee"
    participant R as "Receiver (Client)"

    Note over S: Has public MPK = (rho_A, B)
    S->>S: "1. Hash (scope, identity) -> target u_id"
    S->>R: "Send FO-IBE Ciphertext (Offline, 0 RPC)"

    Note over R: Wants reusable key sk_id
    R->>R: "2. Generate ephemeral RLWE-2048 (tpk, tsk)"
    R->>C: "DeriveVetKdIdentityKey (scope, sub_id, tpk)"
    C->>K: "Finalized authorization order"
    K->>K: "3. Oblivious SampleG + blinded share under tpk (0 STARK happy path; 58-Q STARK on dispute)"
    K->>R: "AggregatedEncryptedVetKdShare + verified receipt"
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
- The compact ciphertext adds 36,560 bytes to the plaintext. A 64-byte plaintext occupies 36,624 bytes. After the initial key envelope, the symmetric ratchet uses 80 bytes for a subsequent 64-byte message.

### 3.3 Optimistic 1-Round Blinded Extraction & Dispute-Only `KoalaBear` STARK

If signers simply returned their partial shares of $\mathbf{sk}_{\mathsf{id}}$ in plaintext over the network, any validator or gateway relaying the response could assemble $\mathbf{sk}_{\mathsf{id}}$ and read the user's messages!

Rootance prevents this using **dense-ternary Ring-LWE transport blinding + optimistic algebraic verification**:

1. **Ephemeral Dense-Ternary Ring-LWE Transport Key (`tpk`, `tsk`)**: Before requesting extraction, the client generates a fresh post-quantum transport keypair over the degree-2048 polynomial ring $\mathbb{Z}_Q[Y]/(Y^{2048}+1)$ with dense ternary secrets ($P(\pm 1) = 7/64$, `188.3-bit` classical / `170.9-bit` quantum Core-SVP, `> 539-bit` quantum ISD). Eight degree-256 polynomials pack cleanly into a single degree-2048 polynomial.
2. **Active-Secure Oblivious `SampleG` & Optimistic Blinded Share (`0` Happy-Path STARKs)**: Each signer verifies that L1 finalized the authorization (`50 Gas` prepaid; failure costs 10 Gas per finalized attempt with a 5 Gas minimum under the new reservation policy) and that `slot_id < capacity` in the on-chain perturbation pool (replenishable via `ReplenishVetKdPerturbationPool`). Signers then execute an active-secure **oblivious `SampleG`** protocol (`crates/rta-core/src/mp12_mpc.rs`, `sample_g_draws = 1`, $\sigma_G = 150$, per-lane post-opening folding challenges, never revealing per-slot `SampleG` draws or trapdoor correlations), draw fresh per-slot random masking polynomials, and encrypt their partial lattice share directly under `tpk`. On the normal optimistic path, **zero STARK proofs are generated**; if a private-`tpk` delivery is challenged on-chain (`ChallengeDeliveredVetKd`), **`VetKdExtractShareAir`** (`crates/rta-zk/src/vetkd_share.rs`, `112 columns × 4,096 rows` over 31-bit `KoalaBear`, **`58` FRI queries**, `131.70-bit` unconditional Proven Johnson-Bound / `134.12-bit` conjectured soundness, 1 MiB protocol cap per proof) verifies each signer's STARK against the witness-certified per-signer `output_digests` (slashing invalid or equivocated shares and refunding `paid_gas` to `received_gas`, while `FinalizeVetKdChallenge` upholds Protocol 21's non-slashing silence rule and requires an algebraic `VetKdInvalidDeliveryProof` before refunding unanswered challenges).
3. **Homomorphic Aggregation**: Because Ring-LWE ciphertexts are additively homomorphic modulo $Q$, the encrypted shares combine cleanly into one compact `AggregatedEncryptedVetKdShare` (`8` packed `u` polynomials + `84` packed `v` polynomials).

For public beacons and UTC timelocks, the chain ID, canonical scope and identity determine the transport keypair. Nodes cache up to 64 public pairs and reuse their transformed polynomials. Randomly generated client transport keys stay outside this cache. Every recovered identity key still undergoes the full algebraic check.

### 3.4 Local Identity-Key Verification and Offline Decryption

When the receiver downloads the aggregated ciphertext and decrypts it locally with `tsk` to obtain $\mathbf{sk}_{\mathsf{id}}$, **the client does not have to trust the gateway or aggregator at all**. It immediately checks exact algebraic and Euclidean/infinity norm bounds in microseconds:

1. **Exact algebraic match**: $[A_0 \mid B] \cdot \mathbf{sk}_{\mathsf{id}} \equiv \mathbf{u}_{\mathsf{id}} \pmod Q$
2. **Calibrated norm bounds**: $\|\mathbf{sk}_{\mathsf{id}}\|_\infty \le 480{,}000$ ($7.5\sigma$) and Euclidean norm $\|\mathbf{sk}_{\mathsf{id}}\|_2^2 \le 48{,}850{,}000{,}000{,}000$ (`VETKD_MAX_SK_L2_SQ`)

After verification the key is reusable offline for the same MPK, chain and identity. Each ciphertext still requires FO re-encryption and authentication checks. Section 7 discusses failure probabilities and parameter assumptions. For public broadcast scopes (`BeaconRound` and public `TimeLockUnixSec` archival), `derive_public_transport_keypair(chain_id, scope, identity)` deterministically derives `(tpk_pub, tsk_pub)` from public inputs so every L1 node can unblind and verify the exact same `AggregatedEncryptedVetKdShare` without modifying any L2 `rta-signer` vault or `VetKdExtractShareAir` circuit, and `PackedVetKdIdentityKeyV3` packs the 42-polynomial key in 20-bit offset-binary (`26,880 B` raw lattice payload).

---

## 4. Committee rotation and long-lived time locks

Resharing preserves the encryption material. Until archival, an opening also depends on the original master's extraction status, available holders, remaining budget and physical slots. A planned window alone cannot guarantee future delivery. On signed Simplex with a new genesis budget policy (`VetKdPolicy` key 3 set to true), an ephemeral batch takes precedence. An uncovered round uses the active registered `Purpose::Beacon` master covering the round, or K₀ in a directory gap. Seed publication, the five-attempt scheduled hold, authorization and settlement all use the same K. The single-host simulator uses K₀.

In Rootance:

- Committee resharing (`ReshareDealAir` and `ReshareAccAir`, supporting arbitrary dynamic `t-of-n` $\rightarrow$ `t'-of-n'` rosters and `NodeId > 20`) re-splits the secret trapdoor shares $R$ over $Q = 1{,}073{,}479{,}681$ while keeping **`MPK = (rho_A, B)` bit-for-bit identical**.
- Protocol 21 enforces **1,048,576 authorizations per master over its lifetime** (`threshold::MASTER_LIMIT`). Neither replenishment nor resharing resets usage. A policy cap alone does not establish the statistical security of repeated sampling.
- **Bounded On-Chain Multi-Master Directory & Long-Horizon Time-Locks (`NS_VETKD_KEY`)**: To decouple decades-long time-locks and high-volume identity traffic from a single master's `2^20` ceiling, L1 maintains a bounded multi-master directory (`<= 16` live masters sharing genesis `rho_A` via a `72 KiB` `CachedA0` NTT table and `Arc<ByteBuf>` MPK payloads) with quorum-signed registration (`SystemOp::RegisterVetKdMaster`), lifecycle transitions (`Active -> ExtractOnly { sunset_height } -> Retired { retired_height }` via `SystemOp::TransitionVetKdMasterStatus`), and atomic cross-epoch batch handover (`SystemOp::CompleteVetKdBatchHandover` + signer `rotate_scoped_masters_batch`). Long-horizon UTC masters (`Purpose::UtcLong { first_year, span_years: 1..=30, tiered }`) support up to **30-year** tiered public time-lock pulses (`600 s` <1y, `3,600 s` 1–5y, `86,400 s` 5–30y) with pooled retry holds, key-scoped `"TL2|"` archives, and offline light-client verification (`verify_vetkd_directory_json` / `verify_vetkd_master_json`, `rta-cli vetkd verify-key`). Meanwhile, periodic `StrongBeacon` rounds can run on a dedicated batch ephemeral threshold RLWE-PKE (`beacon_pke.rs`), consuming **0** MP12 trapdoor derivations.

Each registered master records a slot bound for every epoch with usage and for its current epoch (CBOR key 12). Registration pauses until handover completes. The signed handover includes the new bounds for all live keys (key 54). A refill only changes the active epoch.

L1, distributed key generation, resharing and refill require `4 ≤ n ≤ 31`, `2f + 1 ≤ t ≤ n − f` and `t ≤ 21` with `f = floor((n−1)/3)`, so both offline preprocessing and online `SampleG` (`f_sample_g = floor((t−1)/2) ≥ f`) tolerate the full BFT fault budget `f` (for example, `4-of-7`, `7-of-13` and `9-of-10` are rejected; `5-of-7` and `9-of-13` are accepted). Note the passive vault confidentiality boundary (`mp12_passive_vault_breach_threshold(n, t) = f + 1`): because degree-`f` Beaver preprocessing masks and perturbation-slot `b_slot` shares are distributed across the roster, passive compromise of **`f + 1` local encrypted signer vaults** (`5` vaults in `9-of-13`, lower than the `t = 9` online release quorum) suffices to reconstruct `b_slot` and compromise master trapdoor confidentiality. Both multiplication differences receive fresh zero sharings when the input degree exceeds the triple degree.

Each dealer proves that every coefficient lies in the exact interval `[-round(6σ), round(6σ)]` (capping worst-case `f`-corrupt dealer spike collisions against `β_sk` while keeping local honest resampling `< 0.03%`) and that each vector’s squared norm lies between 80% and 120% of the nominal second moment, rounded down. Checks cover at most four slots together and constrain the two components of each slot separately. Radix-64 digit equations with bounded signed carries prevent field wraparound. The parties verify the input degree and batch the bit and norm checks using local products at twice the offline degree. They jointly choose independent coordinate permutations and signs after dealing. These checks do not prove independent Gaussian sampling. The degree, norm, signed permutation and refresh challenges use `MP12-GAUSSIAN-DEGREE-V3`, `MP12-GAUSSIAN-NORM-V3`, `MP12-GAUSSIAN-SHUFFLE-V3` and `MP12-GAUSSIAN-REFRESH-V3`, respectively.

Each slot commits to the common offset and the member’s linear image. Peers check the validated `Y_R` at setup, open the prior anchor’s fixed fields on refill and verify that the new images interpolate to the public offset at the required degree. The dispute proof binds the same perturbation vector to the member’s image under `QTN-VETKD-EXTRACT-FS1-V4|`. Resharing uses `QTN-VETKD-RESHARE-DEALER-V1|` and `QTN-VETKD-RESHARE-AAD-V4|` to authenticate the dealer polynomial commitment. Recipients check each outgoing contribution before aggregation.

The joint custodian also checks the exact packets, equality of the old and new constant terms and the sharing degrees of the Schur factor, private masks and offsets. At refill completion, each member rechecks the finalized usage cursor locally before pruning. Retained openings are batched and verified at their positions in both trees.

**Offline anchor checks.** Before participant DKG or refill publishes anchors, each member fixes its padded trapdoor image, epoch pad commitment and each new perturbation commitment. New slots are checked in batches of up to 22. For each batch the participants share 35 fresh mask polynomials at degree `t−1`, and each member commits to its own mask evaluations before the common challenge. The roster and batch proof contexts use `QTN-MP12-ANCHOR-ROSTER-V2|` and `QTN-MP12-ANCHOR-BATCH-PROOF-V1|`.

The offline relation (AIR ID 11, `VetKdAnchorBatchAir`) proves a whole batch in one STARK. For a random `τ` in `F_{Q^5}` and five random vectors `z^(k)`, it checks `T0 = M0 + Σ τ^i p_i` over every polynomial of every slot's perturbation, and `T1,k + Z_R z^(k) = M1,k + (S_pad A_pad + E_pad) z^(k)` for `k = 0..4`. Peers check all 35 masked responses at every roster position for degree below `t`. This complements the public `Y_R` check. Before voting they compare the verified commitments with the final tree, even if consumed historical slots were pruned during generation. Neither the masks nor the private openings are published. In-process joint DKG and resharing helpers hold all openings and check the raw shares directly. Joint resharing also pins the old finalized anchors and verifies equality of the old and new constant terms.

On the independent path each participant produces one proof for every group of up to 22 new slots (at least one per DKG or refill) and verifies the roster’s proofs. These ceremony proofs use the 30-query configuration: their FRI query soundness is `134.51` bits under the conjectured proximity gap but only `76.0` bits under the unconditional Johnson bound, below the 58-query dispute proofs. Responses are streamed in bounded frames. This adds offline work and network traffic. Ordinary authorized online extraction still needs no proof unless disputed. No external audit or wide-area capacity measurement has been completed. These checks do not certify independently sampled Gaussian inputs, the entire MPC execution, or material imported from earlier ceremonies. Use fresh ceremonies and compatible workers for testing.

---

The client submits one extraction request. With `mpc_peers` configured, the selected holders form an authenticated Mesh. The supervisor starts the job, collects encrypted contributions and streams them to witnesses. Each holder receives the same envelope commitments and only its own private ciphertext. Signatures, AEAD and PRG inputs use a checked, two-byte big-endian round number. Holders authorize approval, sampling and derivation. A witness may reuse a fresh derivation authorization once for the same decision and vault checkpoint. Nine successful holders need 27 authorization checks in this case. Each check can contact multiple validators.

With a threshold of at least three, including even thresholds, idle holders can prepare secret random bits, two-bit one-hot indicator tables and multiplication masks ahead of time. When connected to validators, the driver prepares eight slots at a time across all healthy roster workers, and any threshold-size subset of that roster can consume a slot; at most 32 slots are kept warm. This uses fresh link secrets, checks the multiplication tape once per batch and keeps each single-use slot only in RAM. All participants must agree on the preparation digest, and each slot has its own digest under `QTN-SAMPLEG-BATCH-SLOT-V1|`. If an order arrives before the next poll, the driver checks the same group once for a completed result. A holder outside the preparing roster or a worker restart invalidates the preparation. The worker closes unfinished sessions before reusing its Mesh port.

The online circuit indexes the shared indicators with public masked digits, computes borrows in parallel and checks the multiplication tape and masked syndrome before releasing the difference. The seven independent lanes fold 1,024 inputs at a time and retain commit then reveal challenges. With preparation, tests bound the online phase at 20 exchanges plus a final Mesh digest confirmation. On cold start, a roster change or a cache miss they can generate randomness online. Include preparation, validator requests, disk, transport and finality when measuring sustained throughput.

The public `rho_a`, `b_packed` and `mpk_digest` stay fixed. Extraction uses the proven epoch’s `threshold` and `num_parties`. Retain the corresponding epoch parameters for historical receipts. With offline `--mpk`, pass `--chain-id` for a custom chain. An empty UTC suffix becomes `public`. Other suffixes are 1–128 bytes from `[A-Za-z0-9._:/@+-]`. The chain-aware helpers are `try_vetkd_ibe_encrypt_scoped` and `client_recover_scoped_identity_key_for_chain`. [Pool replenishment](threshold-protocol-21.md#pool-replenish) stores individual encrypted slots and waits for finality on the new commitments.

## 5. Key Parameters & Performance Summary

| Parameter / Metric | Value in `qtn` | Notes |
| :--- | :--- | :--- |
| **Lattice Construction** | Module-MP12 Gadget Trapdoor + Dual-Regev FO-IBE | Ring $R_Q = \mathbb{Z}_Q[X]/(X^{256}+1)$, $Q = 2^{30}-2^{18}+1 < p_{\text{KB}}$ |
| **Dimensions & Bounds** | $(k, m_0, m_1) = (6, 12, 30)$, $b=64, \ell=5$ | $\mathbf{sk}_{\mathsf{id}} = 42$ polys (`26,880 B` 20-bit packed `PackedVetKdIdentityKeyV3` payload) · $\sigma_G = 150, \sigma_{\text{pre}} = 64{,}000, \beta_{\text{sk}} = 480{,}000$ (`sample_g_draws = 1` oblivious `SampleG`) |
| **Lattice Security (Core-SVP)** | `148.0b` / `134.4b` MPK & FO-IBE · `188.3b` / `170.9b` dense `tpk` | Master public key, FO-IBE ciphertext & dense ternary `RLWE-2048` transport blinding |
| **Offline encryption / decryption** | **51.64 / 59.36 µs** | 64-byte message, warm validated MPK, M1 Pro, repository test profile. Median of 15 batch means with 256 operations each. [Archived timings](research/pq-vetkd/README.md#published-measurements) |
| **Dispute Proof (`VetKdExtractShareAir`)** | `112 cols × 4,096 rows` (`KoalaBear` deg-5, `58` FRI queries) | `0` STARKs on optimistic happy path; **`131.70-bit` Proven Johnson-Bound** (`134.12-bit` conjectured) on dispute |
| **Extraction and usage** | Bounded per-order authorization quota on-chain. | Each master permits up to 2²⁰ authorizations. Local decryption consumes none. |

### 9-of-13 extraction benchmark

Four fresh processes each measured two local 9/13 orders, balancing the order of simulated RTTs. From preparation completion to client recovery, medians were **213.1 ms** at 2 ms RTT and **469.9 ms** at 10 ms RTT, both over 25 rounds. Including each order’s preparation, medians were 5.205 s and 5.692 s. The timer excludes actual network transport, storage and finality. [Archived stage timings](research/pq-vetkd/README.md#published-measurements)

A full repeat at the final CLI revision `34b18993a7bd` measured 51.94 / 59.69 µs for warm 64 B encryption/decryption and 372.6 / 648.7 ms through client recovery at 2 / 10 ms simulated RTT. [Archived repeat](research/pq-vetkd/README.md#published-measurements)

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

## 6. Hands-On CLI Walkthrough

You can test the entire offline-encrypt $\rightarrow$ blinded-derive $\rightarrow$ local-decrypt loop against a local `rta-core` simulator in under a minute:

```bash
# 1. Start a local development node in Terminal 1 (default HTTP port 18880)
cargo run --release -p rta-core -- --serve --dev-single-host-direct-sign --dev --data-dir /tmp/qtn-dev

# 2. Create and register a post-quantum ML-DSA-65 devnet account in Terminal 2
cargo run --release -p rta-cli -- keygen --alg mldsa65 --out /tmp/alice.json
cargo run --release -p rta-cli -- faucet --key /tmp/alice.json --liquid 50 --bond 20 --pq-lock --gas 200

# 3. Save the network's Master Public Key (MPK) once, then encrypt 100% OFFLINE!
ALICE_ID=$(python3 -c 'import json; print(json.load(open("/tmp/alice.json"))["account_id"])')
curl -s http://127.0.0.1:18880/pki/vetkd/mpk -o /tmp/mpk.json

cargo run --release -p rta-cli -- vetkd encrypt \
  --mpk /tmp/mpk.json \
  --scope-account "$ALICE_ID" \
  --suffix "vault/notes" \
  --message "Post-quantum offline secret!" \
  --out /tmp/cipher.json

# 4. Generate an ephemeral RLWE-2048 transport keypair & extract + self-verify sk_id once (pure JSON default; pass `--format cbor` with `.cbor` files for pure CBOR)
cargo run --release -p rta-cli -- vetkd keygen-tpk --out-tpk /tmp/tpk.json --out-tsk /tmp/tsk.json
cargo run --release -p rta-cli -- vetkd extract-key \
  --key /tmp/alice.json \
  --mpk /tmp/mpk.json \
  --scope-account "$ALICE_ID" \
  --suffix "vault/notes" \
  --tpk /tmp/tpk.json \
  --tsk /tmp/tsk.json \
  --out /tmp/sk_id.json

# 5. Decrypt locally using the verified identity key.
cargo run --release -p rta-cli -- vetkd decrypt \
  --mpk /tmp/mpk.json \
  --sk-id /tmp/sk_id.json \
  --ct /tmp/cipher.json

# 6. Post-Quantum UTC Public Timelock (pure CBOR `--format cbor` + `0x51` typed `--envelope` example)
curl -s -H "Accept: application/cbor" http://127.0.0.1:18880/pki/vetkd/mpk -o /tmp/mpk.cbor
cargo run --release -p rta-cli -- keygen --format cbor --alg mldsa65 --out /tmp/alice.cbor
cargo run --release -p rta-cli -- faucet --format cbor --key /tmp/alice.cbor --liquid 50 --bond 20 --pq-lock --gas 200
UNLOCK_UTC=$(($(date +%s) + 2))
cargo run --release -p rta-cli -- vetkd timelock-encrypt --format cbor \
  --mpk /tmp/mpk.cbor \
  --chain-id qtn-sovereign-devnet-5 \
  --unlock-utc "$UNLOCK_UTC" \
  --message "Embargoed post-quantum advisory!" \
  --envelope --out /tmp/timelock_ct.cbor
sleep 3
cargo run --release -p rta-cli -- vetkd extract-key --format cbor \
  --key /tmp/alice.cbor \
  --mpk /tmp/mpk.cbor \
  --scope-timelock-utc "$UNLOCK_UTC" \
  --public-tpk \
  --out /tmp/timelock_sk.cbor
cargo run --release -p rta-cli -- vetkd timelock-decrypt --format cbor \
  --mpk /tmp/mpk.cbor \
  --chain-id qtn-sovereign-devnet-5 --ct /tmp/timelock_ct.cbor
```

### Codebase Map

| Module | Role |
| :--- | :--- |
| [`crates/rta-core/src/pq_vetkd.rs`](../crates/rta-core/src/pq_vetkd.rs) | Module-MP12 Gadget Trapdoor, `CachedA0` shared `rho_A`, SIMD (`NEON`/`AVX2`) NTT/`CBD_4`/`6×7` Montgomery dot products, `VetKdIdentityScope`, Dual-Regev FO-IBE offline `encrypt` / `decrypt`, `RLWE-2048` transport blinding, and algebraic key verification |
| [`crates/rta-core/src/pq_vetkd/`](../crates/rta-core/src/pq_vetkd/) | Canonical `0x51` envelope codec (`envelope.rs`), multi-master lifecycle & 30-year tiered `UtcLong` budgets (`lifecycle.rs`), and pinned client key directory (`directory.rs`) |
| [`crates/rta-core/src/beacon_pke.rs`](../crates/rta-core/src/beacon_pke.rs) | Batch ephemeral threshold RLWE-PKE (`Q_MLDSA, k=6, CBD_4`, `4.7 KiB` CT, `208.2b/188.9b` Core-SVP, 0% DFR) decoupling `StrongBeacon` from MP12 trapdoor budgets |
| [`crates/rta-core/src/mp12_mpc.rs`](../crates/rta-core/src/mp12_mpc.rs) | Active-secure oblivious `SampleG` (`sample_g_draws = 1`) over `R_Q` with MAC-verified secret syndrome projection |
| [`crates/rta-mpc/src/vetkd_trapdoor_dkg.rs`](../crates/rta-mpc/src/vetkd_trapdoor_dkg.rs) | Distributed Schur-complement trapdoor generation, perturbation pool replenishment, and `MPK`-invariant dynamic `t-of-n` resharing |
| [`crates/rta-core/src/vetkd_protocol.rs`](../crates/rta-core/src/vetkd_protocol.rs) | Threshold extraction session state machine, `VetKdSelfTestAttestation`, and share aggregation |
| [`crates/rta-zk/src/vetkd_share.rs`](../crates/rta-zk/src/vetkd_share.rs) | `112 × 4,096` Plonky3 `KoalaBear` `VetKdExtractShareAir` (`58`-query Proven Johnson-Bound dispute proof) |

After a pool or epoch is finalized, a signer can activate it while deletion of an unreferenced slot chunk is pending. A checkpoint also expires legacy K0 records at the same height. A private dispute input has a separate durable deletion queue. If removal fails after the new epoch commits, the worker reports the pending cleanup and retries before confirming readiness. [Signer storage and recovery](storage-architecture-rfc.md#recovery-of-imported-vetkd-masters)

On an Apple M1 Pro at commit 9e2e1b1, a 4,096-frame WAL reopened in 16.37 ms. A three-master handover with one archived proof took 4.066 s. Both figures are single observations from the test profile. Seven additional WAL reopens in fresh processes had a median of 1.81 ms and a range of 1.59–11.43 ms. [Worker measurements](research/pq-vetkd/README.md#worker-maintenance-repeat)

---

## 7. Prototype Boundaries & Pre-Mainnet Security Gates

Rootance maintains strict transparency about pre-mainnet launch gates (internal wire-protocol, storage-schema, and vault-format version headers will reset to `1` when the public testnet launches):

1. **Single-Host Simulator vs. Multi-Host Signer Custody**: `rta-core --serve --dev-single-host-direct-sign --dev` derives all test keys deterministically from a local `genesis_seed` for rapid development simulation; non-simulation deployments must run isolated multi-host `rta-signer` nodes with `Argon2id`-encrypted vaults (`--passphrase-file`) and dealerless distributed trapdoor DKG (`rta_mpc::vetkd_trapdoor_dkg`).
2. **Soundness Regimes**: Both resharing STARKs (`ReshareDealAir` / `ReshareAccAir`, `>= 129.1 bits`) and dispute-only `VetKdExtractShareAir` (`131.70 bits` Proven Johnson-Bound, `134.12 bits` conjectured) run at `58` FRI queries (`log_blowup = 4`, `16`-bit query PoW).
3. **External Cryptographic Audit & Peak Memory Profiling**: Independent third-party cryptanalysis of the active-adversary multi-query oblivious `SampleG` distribution, decryption failure rate (`DFR`) across all valid short preimages, and `VetKdExtractShareAir` constraints — plus high-memory profiling of multi-slot offline DKG/perturbation batches — remain mandatory mainnet launch gates. The 27-bit ciphertext and 28/23-bit transport noise margins in `scripts/verify_lattice_security.py` use a model of independent, centered rounding errors. A bound for the actual deterministic modulus-switching error remains open.
