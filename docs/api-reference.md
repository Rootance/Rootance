# Rootance API & Wire Format Reference

[Whitepaper (EN)](whitepaper.md) · [白皮书 (中文)](whitepaper.zh-CN.md) · [Protocol Blueprint](blueprint.md) · [Threshold ML-DSA](threshold-mldsa65.md) · [PQ-TKD](pq-tkd.md) · [MTC Certificates](merkle-tree-certificates.md) · [Trusted Time & Beacon](trusted-time-and-randomness-beacon.md) · [Governance & Roles](governance-and-roles.md) · [User Guide (EN)](user-guide.md) · [用户指南 (中文)](user-guide.zh-CN.md) · [AccountId Spec](account-id-design.md)

Default base URL: `http://127.0.0.1:18880` (override externally with `--public-url`).
HTTP limits: max body **`4 MiB`** (`413 Payload Too Large` on `rta-core` ACME gateway; `512 KiB` default, `1 MiB` threshold order / beacon op, and `2 MiB` wire / `1 MiB` decoded canonical CBOR on `rta-validator` / `rta-gateway`), max **64** headers, max **8 KiB** header line, **10 s** I/O timeouts, **128** concurrent connections, **`10,000`** active FIFO `Replay-Nonce`s.

### Content Negotiation & Isomorphic JSON / CBOR Wire Contract

All native Rootance HTTP endpoints (excluding RFC 8555 ACME v2, static PEM/CRL certificates, C2SP `mtc-tlog` tiles/signed-notes, Prometheus `/metrics`, and the JSON/CBOR-only exceptions noted below) support **both** `application/json` and `application/cbor` symmetrically through `rta_core::wire_codec::WireFormat` while enforcing a strict **single-format-per-exchange** rule:

1. **Human-facing default (`application/json`)**: `GET` requests without an explicit `Accept` header (or with `Accept: */*`) default to `application/json`. Pass `Accept: application/cbor` or `?format=cbor` (`?format=json` also supported) to select CBOR. `/rpc/threshold/proofs/*` and `/rpc/threshold/finality/*` are the exception and default to CBOR. Negotiated responses include `Vary: Accept`.
2. **Exceptions**: `/pki/mtc/{track}/cosigners.json`, `POST /pki/mtc/{track}/{advance-landmark,rotate-log,prune-expired}`, `/health`, and `/gateway/status` are **JSON-only**. `POST /rpc/threshold/head` takes a raw 64-byte request and returns a **CBOR-only** `HeadReport`. `POST /chain/faucet` returns `403` in the negotiated format when disabled before checking `415`.
3. **No format mixing (`415` / `406`)**:
   - Non-JWS `POST` routes require `Content-Type: application/json` or `Content-Type: application/cbor` (returning `415 Unsupported Media Type` otherwise) and answer in the request format. `406 Not Acceptable` is returned when `Accept` does not allow the format chosen by the request body or by `?format=`, or when those two differ. An explicit `q=0` excludes the corresponding format even when a wildcard allows other formats. For example, `Accept: application/json;q=0, */*` selects CBOR on GET and rejects a JSON request body. A 406 reply uses the supported request body format when available and defaults to JSON otherwise.
   - ACME v2 routes (`/acme/*`) follow RFC 8555 (`Content-Type: application/jose+json`, errors as `application/problem+json`, certificates as `application/pem-certificate-chain(-with-properties)`). JWS-authenticated `/pki/{tkd/derive,tsa/timestamp,iccsa/*}` routes accept RFC 8555 `application/jose+json` requests and negotiate `application/json` (default) or `application/cbor` on `200`/`202` responses (returning `application/problem+json` on JWS/ACME `4xx`/`5xx` errors). On Simplex multi-host nodes, `POST /pki/tkd/derive` also accepts direct JSON or canonical CBOR `SignedPasskeyTx` submissions (`202 Accepted`), and honors `Idempotency-Key` / `X-Idempotency-Key`.
4. **1:1 Isomorphic Schemas (Zero `*CborHex` Russian-Doll Wrapping)**: Every native wire struct and light-client proof envelope (`StateProofEnvelope`, `AccountProofResponse`, `CertProofResponse`, `TkdKeysResponse`, `PublicTimelockKeyResponse`, `BeaconProofEnvelope`, `TimestampTokenEnvelope`, `ThresholdStatusResponse`, `AppProof`, `MtcDualTrackTreeHead`, `ChainAccountView`, `SignedPasskeyTx`, `AdmissionResponse`, `TxBatchResponse`) derives `cbor2::Cbor` with positive integer CBOR keys in `application/cbor` (`ByteBuf` / `ByteArray<N>` encoded as raw `bstr`) and field-name keys in `application/json` (`ByteBuf` / `ByteArray<N>` encoded as lowercase hexadecimal strings via `HexHumanSerializer` / `HexHumanDeserializer`).

---

## 1. Endpoint Summary (59 Standalone Table Rows / 62 Patterns + Multi-Host & 10 Simplex Threshold Routes)

### 1.1 RFC 8555 ACME v2 & RFC 9773 ARI (15 Routes)

| Method | Path | Auth | Description |
| :--- | :--- | :--- | :--- |
| `GET` | `/acme/directory` | Public | Directory discovery (`newNonce`, `newAccount`, `newOrder`, `revokeCert`, `keyChange`, `renewalInfo`, plus `meta`: `caaIdentities`, `profiles`, `supportedAccountJwsAlgs`, `supportedChallenges`, `externalAccountRequired`, `website`) |
| `HEAD` / `GET` | `/acme/new-nonce` | Public | Returns fresh anti-replay `Replay-Nonce` header (`200` for HEAD, `204` for GET) |
| `GET` | `/acme/renewal-info/{certID}` | Public | Dynamic RFC 9773 ARI (`b64url(DER_AKI_keyIdentifier).b64url(minimal_DER_serial_content)` extracted directly from the issued X.509/MTC certificate DER, or serial hex); includes `Retry-After: 21600`. Shifts immediately to `[now, now+1h]` when revoked |
| `POST` | `/acme/new-account` | JWS (`jwk`) | Create or fetch unified account (`ML-DSA-65` or `ES256`). Optional `accountNonce` (base-10 `u128` string, default `"0"`) & `accountId` assertion for vanity IDs; optional `externalAccountBinding` (`HS256`) for Web2 Sponsor billing. `Location: .../acme/acct/{22-b64url}` |
| `POST` | `/acme/key-change` | JWS (`kid`) + inner JWS (`jwk`) | Rotate account key (`ES256 → ML-DSA-65` supported). Optional inner `"pqLock": true` enables irreversible quantum ratchet; optional `"revokeOldChainKey": true` also removes previous credential from on-chain `AccountState` |
| `POST` | `/acme/acct/{id}` | JWS (`kid`) | Fetch account state (`{id}` is the 22-char canonical Base64URL `AccountId`), update `contact`, or set `"status": "deactivated"` (ACME-only; does not freeze on-chain `RTA`) |
| `POST` | `/acme/acct/{id}/orders` | JWS (`kid`) | List order URLs owned by `{id}` |
| `POST` | `/acme/new-order` | JWS (`kid`) | Create order with `identifiers` (`dns`, plus `uri` on `tls-client`/`mtls`/`mtcClient`/`mtc-track-b`, including pure authorized URI-SAN orders) and optional `profile` (`tls-server`, `shortlived`, `tls-client`, `mtls`, `mtc`, `mtcShortlived`, `mtcServer`, `mtc-track-a`, `mtcClient`, `mtc-track-b`) |
| `POST` | `/acme/authz/{id}` | JWS (`kid`, POST-as-GET) | Fetch authorization status and challenges (`http-01` + `dns-01`; wildcards `*.domain` expose `dns-01` only) |
| `POST` | `/acme/chall/{id}` | JWS (`kid`) | Trigger dACME validation (`http-01` or `dns-01`) of a **pending** authorization by the 13 devnet attestors; it turns `valid` once `dacme_quorum()` (`9`) of them confirm (the challenge moves to `processing`; network I/O runs outside the gateway lock). An RFC 8659 **CAA** check runs first (`issue` / `issuewild` must permit `rootance.org`, else `403 caa`). In `--loopback-http01` dev mode an optional `{"http01Port": <configured_port>}` is accepted; arbitrary ports return `403` |
| `POST` | `/acme/finalize/{id}` | JWS (`kid`) | Submit `{"csr": "<b64url DER CSR>"}` (**`ML-DSA-44`** `OID 2.16.840.1.101.3.4.3.17` for all MTC profiles; **`ML-DSA-65`** `OID 2.16.840.1.101.3.4.3.18` for classic X.509 profiles). Requires every CAA check to be at most **8 h** old (CA/B BR §3.2.2.8). Traditional X.509 profiles (`120 Gas`, `80 Gas` for 7-day `shortlived`) verify fee preflight → threshold `ML-DSA` signing → atomic block settlement; IETF PLANTS MTC profiles (`mtc` / `mtcShortlived` / `mtc-track-a` 7-day = **`2 Gas`**, `mtcServer` 45-day & `mtcClient` / `mtc-track-b` 90-day = **`5 Gas`**) settle `AppendMtcLogEntry` + ownership + identity bindings in ONE block, persist durable post-settlement progress (`pending_settled_mtc_orders`, idempotent across restarts without double-charging), and collect `CA + >= 2` external independent Mirror Cosigner signatures via per-track Singleflight coalescing (Track A fails closed if mirror quorum is unreachable). Validity is inclusive (`notAfter - notBefore + 1 s = days × 86,400`) |
| `POST` | `/acme/order/{id}` | JWS (`kid`, POST-as-GET) | Fetch order status (owner-only; cross-account returns `403`) |
| `POST` | `/acme/cert/{id}` | JWS (`kid`, POST-as-GET) | Download 3-cert `application/pem-certificate-chain` (or Standalone `id-alg-mtcProof` X.509 PEM + `Link: <.../acme/cert/{id}/landmark>; rel="acme-optional-alternate"` for MTC profiles; negotiates `Accept: application/pem-certificate-chain-with-properties` attaching `trust_anchor_id` and `trust_anchor_groups`; owner-only) |
| `GET` / `POST` | `/acme/cert/{id}/landmark` | Public `GET` or JWS | Poll for the 0-signature Landmark-Relative MTC (`draft-ietf-plants-merkle-tree-certs` §6.4.4): returns `202 Accepted` + `Retry-After` until a Landmark covers the entry index, then `200 OK` PEM (supports `Accept: application/pem-certificate-chain-with-properties`; unauthenticated `GET` does not allocate `Replay-Nonce`) |
| `POST` | `/acme/revoke-cert` | JWS (`kid` or cert `jwk`: `ML-DSA-44` for MTC, `ML-DSA-65` for X.509) | Revoke traditional X.509 or IETF PLANTS MTC certificate `{"certificate": "<b64url DER>", "reason": r}` with `r ∈ {0, 1, 3, 4, 5, 9}` (**`0 Gas`**, prepaid at issuance) |

### 1.2 Public PKI, IETF PLANTS MTC / `C2SP mtc-tlog` & Track B Primitives (25 Rows / 28 Route Patterns)

| Method | Path | Auth | Content-Type | Description |
| :--- | :--- | :--- | :--- | :--- |
| `GET` | `/pki/mtc/tree-head` | Public | JSON or CBOR (`Accept` / `?format=`) | Isomorphic `MtcDualTrackTreeHead` status (`mtc_window_id`, `ct_mmb_root`, `mirror_cosigners`, `track_a` `log_number=1..=32768`, `track_b` `log_number=32769..=65535`, tree sizes, root hashes, latest landmarks, and optional `MtcCheckpoint`s) |
| `GET` | `/pki/mtc/{track}/ca.pem` | Public | `application/x-pem-file` | RFC 9925 unsigned MTC CA trust-anchor certificate (`id-pe-mtcCertificationAuthority-SHA256 = 1.3.6.1.5.5.7.1.38`, plus non-critical C2SP log-prefix discovery extension `1.3.6.1.4.1.64829.2.2` encoded as ASN.1 `SEQUENCE OF IA5String` `{base_url}/mtc/{track}`) for `track-a` (`56555.1`) or `track-b` (`56555.2`) |
| `GET` | `/pki/mtc/{track}/cosigners.json` | Public | `application/json` | Trusted CA Cosigner, independent Mirror Cosigner public keys, active Landmark subtrees aggregated across live + draining generations, and **CA-signed revocation, retired-generation & active-landmark feed** (`revokedSerials`, `retiredSerialRanges`, `activeLandmarkSubtrees`, `statusIssuedAtUnix`, `statusExpiresAtUnix`, `statusSignatureHex` over `"RTA-MTC-REVOCATION-STATUS-V3\n\0"`) |
| `POST` | `/pki/mtc/{track}/advance-landmark` | Operator Bearer (`X-RTA-Operator-Token` / `Authorization: Bearer`) | `application/json` | Promotes the next Landmark strictly up to the latest policy-cosigned checkpoint (optional `?log=<log_number>` targets a draining generation; `403` when `--operator-token` is unset, `401` on missing token; periodic background scheduler runs automatically every `--mtc-landmark-interval-secs`) |
| `POST` | `/pki/mtc/{track}/rotate-log` | Operator Bearer | `application/json` | Seals a deterministic `SystemOp::RotateMtcLog` block advancing `current_log_number -> current_log_number + 1` and updating rolling MTC CA `[minSerial, maxSerial]` bounds |
| `POST` | `/pki/mtc/{track}/prune-expired` | Operator Bearer | `application/json` | Accepts optional `?cutoff_unix=<u64>`; seals a deterministic `SystemOp::PruneExpiredMtcLogs` block retiring draining generations whose last certificate expired more than 7 days before `cutoff_unix`, and sweeping retired tile directories post-commit |
| `GET` | `/pki/mtc/{track}/cert/{serial_hex}` | Public | PEM / `application/pem-certificate-chain-with-properties` | Retrieves assembled Standalone or `?landmark=1` Landmark-Relative MTC PEM by 8-byte hex serial (`?landmark=1` returns `202` + `X-MTC-Landmark-Number` before promotion) for ACME-issued and `RegisterMtcCert` (`spki_der`-carrying) on-chain certificates |
| `GET` | `/mtc/{track}/{log_no}/{checkpoint,landmarks,consistency,tile/*}` | Public | `text/plain` / `application/octet-stream` / `application/cbor` | Static cacheable `c2sp.org/signed-note` checkpoint (`?format=cbor` returns `MtcCheckpoint` CBOR), `landmarks`, `consistency?old=&new=` / `?start=&end=&new=`, and `C2SP tlog-tiles` (`8,192 B` immutable full tiles `Cache-Control: public, max-age=31536000, immutable`; partial `.p/<W>` tiles & mutable checkpoints/landmarks `Cache-Control: no-store`). RTA MTC cosigner profile uses C2SP **`0x06` `ML-DSA-44` (`2,420 B` signature)** with `SHA-256(name || "\n" || 0x06 || pk)[..4]` 4-byte `key_id` + per-mirror witness timestamps + Rootance IANA PEN (`56555`) `oid/1.3.6.1.4.1.56555...` origin/signer lines |
| `GET` | `/pki/root.pem` | Public | `application/x-pem-file` | Root CA X.509v3 PEM (`ML-DSA-65`) |
| `GET` | `/pki/ica.pem` | Public | `application/x-pem-file` | Issuing CA X.509v3 PEM (AIA `caIssuers` target) |
| `GET` | `/pki/crl.pem` | Public | `application/pkix-crl` | The issuing CA signs this seven-day CRL for X.509 leaves. ACME leaf revocation triggers re-signing. MTC revocations appear in the track status feed. |
| `GET` | `/pki/root-crl.pem` | Public | `application/pkix-crl` | Root-signed CRL for CA certificates (ICA distribution point `https://pki.rootance.org/root-crl.pem`). Fetching either CRL refreshes any list at least 3.5 days old. Each signature advances `cRLNumber`. |
| `GET` | `/pki/consensus-pk` | Public | JSON or CBOR | `43-of-64` 52-bit NTT consensus public key (`ConsensusPublicKey`) |
| `GET` | `/pki/tkd/keys` | Public | JSON or CBOR | Isomorphic `TkdKeysResponse`: finalized `primary_proof` (`StateProofEnvelope` over `GLOBAL`), `legacy_master_key_id`, and optional bounded multi-master `directory` + `directory_proof` (`SubStateProof` over `NS_TKD_KEY` `id = [0]`). Verify offline via `TkdKeysResponse::verify_directory` / `verify_tkd_directory_json`. |
| `GET` | `/pki/tkd/keys/{keyId}` | Public | JSON or CBOR | Isomorphic `TkdKeysResponse`: finalized `primary_proof` (`GLOBAL` for legacy K₀, or `NS_TKD_KEY` `id = [2, K]` `TkdMasterRecord` + optional `budget_proof` / `directory_proof` for registered multi-master keys) with structured `mpk` (`TkdIbeMasterPublicKeyV3`). Verify offline via `rta-cli tkd verify-key` (`verify_tkd_master_wire` / `verify_app_master_wire`). Unknown keys return `404`; unsealed state returns `409`. |
| `GET` | `/pki/tkd/mpk` | Public | JSON or CBOR | Module-MP12 true offline FO-IBE `PQ-TKD` master public key (`TkdIbeMasterPublicKeyV3`, `MPK = (rho_a, b_packed, mpk_digest)`) |
| `GET` | `/pki/iccsa/credential/{hex_uri}` | Public | JSON or CBOR | Fetch `PqIccsaCredential` (`hex_uri = hex(utf8(identity_uri))`) |
| `GET` | `/pki/status` | Public | JSON or CBOR | Cluster health, 13 P2P node states, WAL status, bundle queue depth, MTC window |
| `POST` | `/pki/iccsa/register` | JWS (`kid`) | `application/jose+json` | Register a Track B `identity_uri` in the on-chain identity registry (`5 Gas`). `scheme://<dns-name>/…` and `did:web:<dns-name>` need a current ACME authorization of the SAME account for that host (a fresh proof also transfers ownership); `rta://<own AccountId>/…` is account-scoped; `urn:` / other `did:` methods are first-come, owner-only; `dns:` is reserved. Re-binding supersedes (revokes, reason 4) the previous record in the same block |
| `POST` | `/pki/iccsa/rotate` | JWS (`kid`) | `application/jose+json` | Rotate `spki_sha256_hex` for an owned `identity_uri` (`5 Gas`; same rules, old record superseded) |
| `POST` | `/pki/iccsa/revoke` | JWS (`kid`) | `application/jose+json` | Revoke an owned `identity_uri` (**`0 Gas`**, prepaid at registration; rolls MTC head) |
| `POST` | `/pki/tkd/derive` | JWS (`kid`) | `application/jose+json` | One-round dense-ternary `Z_Q[Y]/(Y^2048 + 1)` Ring-LWE transport-blinded Module-MP12 identity-key extraction (`50 Gas`): each participating replica runs active-secure oblivious `SampleG` (`mp12_mpc.rs`, `sample_g_draws = 1`) and releases a blinded share (`0` STARKs on the optimistic happy path; `58`-query Proven Johnson-Bound `112 × 4,096` `KoalaBear` `TkdExtractShareAir` invoked strictly on dispute; `0` client ciphertext STARK; `ciphertext` is optional when extracting reusable `sk_id` across `AccountPrivate` / `VerifiedDomain` / `TimeLock` / `TimeLockUnixSec` scopes). For `"scope": "timelock-utc"` (`chain:<chain_id>\|timelock-utc:<secs>`, default sub-identity `"public"`; strictly gated on finalized `last_block_timestamp_ms < unlock_unix_secs * 1000` returning `425 Too Early` `TIMELOCK_LOCKED`), `"public_tpk": true` deduplicates concurrent requests and write-once archives the `26,880 B` 20-bit packed `PublicTimelockKeyRecord` into `NS_BEACON`. An optional `Idempotency-Key` header (1–128 visible ASCII bytes; without it the request fingerprint is the key) makes resubmission safe: a finished request returns its stored response with `X-Tkd-Idempotent-Replay: true`, and reusing a key with other parameters returns `409`. `Prefer: respond-async` or `?async=1` returns `202` with `Location: /pki/tkd/derive/{requestId}` (`429` while 32 asynchronous jobs are running) |
| `GET` | `/pki/tkd/derive/{requestId}` | Public | JSON or CBOR | Poll a derivation job: `200` with the encrypted aggregate (`AggregatedEncryptedTkdShare`), `202` (`TkdAsyncPendingResponse`) while it runs, the stored error if it failed (the next `POST` retries it), or `404` `UNKNOWN_TKD_REQUEST`. Jobs live in gateway memory and only the newest 256 finished entries are kept |
| `POST` | `/pki/tsa/timestamp` | JWS (`kid`) | Req: `application/jose+json` · Resp: JSON or CBOR | Post-Quantum Trusted Timestamp Authority (**`1 Gas`**, `GAS_COST_LIGHT_STATE`): anchors a 32-byte `digest` into `NS_BEACON` (`TimestampAnchorRecord` binding `anchored_height`, exact finalizing block `timestamp_unix_ms`, `fast_beacon`, `latest_strong_beacon`, and submitter `AccountId`) via `SystemOp::AnchorTimestampDigest`, returning an offline-verifiable `TimestampTokenEnvelope` (`Standalone(StandaloneTsaToken)`). Any authenticated retry returns `200 OK` with `already_anchored: true`, `idempotent_retry: true` and the original `submitter` without a second debit. Snapshot persistence errors return `503` |
| `GET` | `/pki/tsa/timestamp/{digestHex}` | Public | JSON or CBOR | Read-only lookup returning an offline-verifiable isomorphic `TimestampTokenEnvelope` (`Standalone` on `rta-core`, `Simplex` via `/rpc/tsa/{digestHex}` on `rta-gateway`/`rta-validator`) for any anchored 32-byte `SHA3-256` digest (`404` if not yet anchored) |

### 1.3 Sovereign PoS-BFT Chain Ledger RPC, Randomness Beacon & Metrics (19 Routes)

| Method | Path | Auth | Content-Type | Description |
| :--- | :--- | :--- | :--- | :--- |
| `GET` | `/chain/status` | Public | JSON or CBOR | `chainId`, `height`, `smtCtRootHex`, `totalSupplyUrta`, `cumulativeBurnedUrta`, `cumulativeSlashedUrta`, `totalActiveStakeUrta`, `gas` (`gasPriceUrta`, `nextBlockGasPriceUrta` and their aliases `mintRateUrta` / `nextBlockMintRateUrta`, `quotedAtSlot`, `currentVoteMedianUrta` (`null` below the vote quorum), `projectedNextGasPriceUrta`, `priceEpoch`, `priceStepBlocks`, `nextPriceEpochSlot`, `gasPriceVoteQuorumBps`, `eligibleVoteStakeUrta`, `participatingVoteStakeUrta`, `voteCount`, `windowIndex`, `nextWindowSlot`, `x509TargetGasPerWindow`, `maxMintPerWindow`, `remainingMintCapacity`, `windowGasMinted`, `windowX509GasConsumed`, `totalGasSupply`, `liquidGasSupply`, `lockedStorageGasSupply`, `lockedGovernanceGasSupply`, base `costs` plus the surge-inclusive `nextBlockThresholdX509` / `nextBlockThresholdX509Shortlived` quotes), `emission` (smooth exponential `baseBlockRewardUrta`, `activeL2WorkloadUnits`, `targetL2WorkloadUnits`, `poolSharesBps`, `treasuryMaxBps`, `treasuryCapBps`, `archiveCapBps`, `insuranceCapBps`), 5 reward `pools` (incl. `archivePoolCapUrta`, `treasuryPoolCapUrta`, `insurancePoolCapUrta`, `validatorPoolUrta`, `validatorRewardsPendingUrta` / `validatorRewardsCarryUrta`, `signerRewardsPendingUrta` / `signerRewardsCarryUrta`), `clock` (`mode`, `genesisUnixMs`, `slotMs = 2000`, `currentSlot`, `lastBlockTimestampMs`), `beacon` (`fastBeaconHex`, `latestStrongBeaconHex`, `latestStrongBeaconRound`, `beaconWindowBlocks`, `pendingBeaconSeedsInBuffer`), `consensusPkDigestHex` (pin it for light clients), config. A multi-host validator returns `ValidatorStatusResponse` instead, where CBOR key 25 `gas_quote` holds 1 `next_block_gas_price_urta`, 2 `next_block_threshold_x509` and 3 `next_block_threshold_x509_shortlived` |
| `GET` | `/chain/reserve-votes` | Public | JSON or CBOR | Mobile operator app endpoint: active `gasPriceUrta`, `priceEpoch`, `priceStepBlocks`, `nextPriceEpochSlot`, `nextPriceEpochHeight`, `gasPriceVoteQuorumBps`, `eligibleVoteStakeUrta`, `participatingVoteStakeUrta`, `currentVoteMedianUrta` (`null` below the quorum), `projectedNextGasPriceUrta`, `minMintRateUrta`, `maxMintRateUrta`, `voteCount`, and `votes: [{ validator, voteUrta, activeRosterEligible, effectiveStakeUrta }]` |
| `GET` | `/chain/account/{22-b64url}` | Public | JSON or CBOR | Isomorphic `ChainAccountView` (`account_id`, `is_system_reserved`, `system_id`, `liquid_urta`, `l1_self_bond_urta`, `l2_signer_bond_urta`, `outbound_delegated_urta`, `inbound_delegated_urta`, `unbonding_total_urta`, `l2_reward_active`, `spendable_liquid_urta`, `stake`, `vesting`, `guardian_account`, `guardian_policy_ref`, `pending_recovery`, `recovery_frozen_until_unix_ms`, `minted_gas`, `received_gas`, spendable `total_gas`, `locked_storage_gas`, `locked_governance_gas`, `key_epoch`, `tx_nonce`, `pq_lock`, `credential_count`, `credentials`). `spendable_liquid_urta` (CBOR key `31`) uses the finalized block timestamp. Standalone nodes also return `reserve_rate_vote_urta`, `delegations`, `pending_validator_rewards_urta` and `pending_signer_rewards_urta` when available. The account proof carries the nested `recovery` and `validator_consensus` extensions |
| `GET` | `/chain/account/{22-b64url}/proof` | Public | JSON or CBOR | Isomorphic `AccountProofResponse` (`account_id`, `exists`, optional `account: AccountState`, and `proof: StateProofEnvelope` — `Standalone(StandaloneStateProof)` or `Simplex(SimplexStateProofCbor)`; `409` on standalone while the account changed after the latest block). Verify with `verify_account_proof_wire` or `rta-cli verify account-proof` |
| `GET` | `/chain/app/collection/{ns_owner}/{collection}/proof` | Public | JSON or CBOR | Isomorphic `AppProof` for one finalized APPC inclusion or exclusion. See [Verifiable Records](#verifiable-records). |
| `GET` | `/chain/app/record/{ns_owner}/{collection}/{key_hex}/proof` | Public | JSON or CBOR | Isomorphic `AppProof` with one `AppAnchor` and ordered APPC, formal APPR and staged APPR `AppProofPath`s, including exclusions. |
| `GET` | `/chain/app/batch/{paths}` | Public | JSON or CBOR | Isomorphic `AppProof` for 1–17 comma-separated relative collection or record proof paths under one `AppAnchor`. |
| `GET` | `/chain/state/proof/{64-hex}` | Public | JSON or CBOR | Isomorphic `StateProofEnvelope` (`Standalone(StandaloneStateProof)` with `V8StateProof` + `StandaloneFinalityAnchor`, or `Simplex(SimplexStateProofCbor)` with `QmdbStateProof` + `SimplexHeader` + `SimplexProofAuthCbor`) |
| `GET` | `/chain/randomness/latest` | Public | JSON or CBOR | Latest PQ-`drand` randomness beacon `BeaconProofEnvelope` (`beacon_kind: "latest"`): `Standalone(StandaloneBeaconProof)` or `Simplex(SimplexBeaconProofCbor)` (`503` on archive outage). Verify with `verify_randomness_beacon_proof_wire` |
| `GET` | `/chain/randomness/{height}` | Public | JSON or CBOR | Historical per-block `FastBeacon` `BeaconProofEnvelope` (`beacon_kind: "height"`; `strong_beacon_included: false` on standalone heights `< tip` where no archived GLOBAL state proof exists — never returns an unauthenticated tip strong beacon) |
| `GET` | `/chain/randomness/round/{round}` | Public | JSON or CBOR | Resolved `StrongBeaconRecord` `BeaconProofEnvelope` (`beacon_kind: "round"`); per-round derivation uses immutable `derive_strong_beacon_round_randomness` and rejects `weak == true` |
| `GET` | `/chain/timelock/utc/{unlock_unix_secs}` | Public | JSON or CBOR | Public UTC timelock decryption key lookup (`PublicTimelockKeyResponse` for `chain:<chain_id>\|timelock-utc:<secs>`, default sub-identity `"public"`): returns `425 Too Early` + `Retry-After` strictly while finalized `last_block_timestamp_ms < unlock_unix_secs * 1000`, `404` when unlocked and awaiting first `public_tpk` extraction, `503` on archive failure, and `200 OK` once write-once archived (`Cache-Control: public, max-age=60` + `Vary: Accept` on standalone JSON, `Cache-Control: public, max-age=31536000, immutable` + `Vary: Accept` on CBOR and multi-host responses) |
| `GET` | `/chain/blocks?from=H&limit=N` | Public | JSON or CBOR | Isomorphic `ChainBlocksPage` (`limit <= 200`; `FinalizedBlockSummary` entries include `timestamp_unix_ms`, `emission_slots`, `gas_refunded`, `system_ops_root_hex`, `system_op_kinds`) |
| `GET` | `/chain/block/{height}` | Public | JSON or CBOR | Isomorphic `StandaloneBlockResponse` (`summary` + optional `body: { block_entropy, system_ops, gateway_fees, txs }` while retained in memory) or multi-host `SimplexBlockResponse` |
| `GET` | `/chain/receipt/{call_id}` | Public | JSON or CBOR | Async post-finality `ThresholdSyscallReceipt` (`TkdDerived` / `X509CertificateIssued` / `Expired`) |
| `GET` | `/chain/audit/smt` | Public | JSON or CBOR | Full SMT-CT leaf audit listing (status, expiry heights, historical revocation dates) |
| `POST` | `/chain/faucet` | Devnet flag | JSON or CBOR (single format) | **Disabled by default** (enable with `--enable-faucet` or `--dev`, local only). Accepts isomorphic `FaucetHttpRequest` (`public_key`, mandatory `COSE_Sign1` `pop`, `add_bond_urta`, `add_liquid_urta`, optional `add_gas`; `public_key_hex` / `pop_hex` aliases accepted in JSON) and returns `ChainAccountView` in the matching wire format |
| `POST` | `/chain/tx` | `COSE_Sign1` | JSON or CBOR (single format) | Atomically executes an isomorphic `SignedPasskeyTx` (or submits to Simplex mempool on `rta-gateway`/`rta-validator`) and returns `AdmissionResponse` in the exact same wire format (`406` if `Content-Type` and `Accept` mix JSON and CBOR) |
| `GET` | `/metrics` | Public | `text/plain; version=0.0.4` | Prometheus metrics exposition |

### 1.4 Multi-Host `rta-gateway`, `rta-validator` & `rta-signer` Additional Routes

| Service | Method & Path | Notes |
| :--- | :--- | :--- |
| `rta-gateway` | `GET /gateway/status` | JSON-only gateway health, upstream pool, and cache status (`501 ACME_UPSTREAM_NOT_CONFIGURED` when ACME routes are hit without `--acme-upstream`) |
| `rta-gateway` / `rta-validator` | `GET /chain/finalized` (`/rpc/finalized`), `GET /chain/validators` (`/rpc/validators`), `GET /chain/cert/{smt_key_hex}/proof` (`/rpc/cert/{smt_key_hex}/proof`) | Finalized tip metadata, sorted validator roster, and QMDB certificate status proofs |
| `rta-gateway` / `rta-validator` | `GET /chain/tsa/{digestHex}` (`/rpc/tsa/{digestHex}`), `GET /chain/timelock/utc/{secs}[?key_id=]` (`/rpc/timelock/utc/{secs}[?key_id=]`) | Anchored `SimplexTsaProofCbor` and BFT-clock-gated legacy/key-scoped public UTC timelock keys |
| `rta-gateway` / `rta-validator` | `POST /chain/tx/batch` (`/rpc/tx/batch`), `GET /chain/tlog/{checkpoint,landmarks,tile/*}` (`/rpc/tlog/*`) | Up to 64 batched transactions and RFC 9162 `L1HeaderTiledLog` checkpoints/landmarks/tiles |
| `rta-gateway` / `rta-validator` | `GET /chain/tx/{height}/{ordinal}/proof` (`/rpc/tx/{height}/{ordinal}/proof`), `GET /chain/mmb/block/{leaf_idx}/proof` (`/rpc/mmb/block/{leaf_idx}/proof`), `GET /chain/mmb/ct/{leaf_idx}/proof?track={track-a\|track-b}[&log={log_no}]` (`/rpc/mmb/ct/{leaf_idx}/proof?track=...`) | Transaction inclusion, `L1HeaderTiledLog` block-header proof, and `AnchoredMtcInclusionProof` (optional `?log=` targets draining generations) |
| `rta-gateway` / `rta-validator` | `GET /chain/app-list/{ns_owner}/{collection}[?slot=0\|1&limit=1..256&after_hex=<hex>]` (`/rpc/app-list/{ns_owner}/{collection}`) | Lexicographically paginated collection record listing (`CollectionListWireResponse` with per-item `QmdbStateProof` under one `AppAnchor`; requires `--enable-collection-index` on the backing `rta-validator`, returning `503 COLLECTION_INDEX_DISABLED` when disabled) |
| `rta-validator` | `POST /rpc/archive/retrievability-proof` | `ARCHIVE_POOL` Proof-of-Retrievability (`ArchiveRetrievabilityChallenge` -> `ArchiveRetrievabilityProof` in JSON or CBOR, proving challenged historical cold blocks and `StateDb` + `ExternalValueStore` predecessor full-value inclusion; requires `--archive-mode`, returning `503 ARCHIVE_POR_DISABLED` otherwise) |
| `rta-validator` | `GET /health`, `GET /rpc/tkd/keys[/{keyId}]`, `POST /rpc/mtc/{track}/publish-checkpoint[?landmark=1]` | JSON-only validator liveness, multi-master directory/record proofs, and JSON or CBOR `MtcCheckpoint` publication |
| `rta-signer` | `GET /`, `GET /health`, `GET /status` | HTTP status daemon endpoints reporting vault readiness (`signing_ready` reflects active share presence) |

---

## 2. Authentication Formats

### 2.1 ACME JWS (`application/jose+json`)

Flattened JSON Serialization:
```json
{
  "protected": "<base64url JSON>",
  "payload": "<base64url JSON or empty string for POST-as-GET>",
  "signature": "<base64url raw signature>"
}
```
Supported `protected.alg` values:
- **`"ML-DSA-65"`** (IETF **RFC 9964**): `3,309`-byte raw FIPS 204 signature (`ctx = b""`); JWK: `{"kty":"AKP","alg":"ML-DSA-65","pub":"<b64url 1952 B>"}`.
- **`"ES256"`** (RFC 7518): `64`-byte raw IEEE P1363 `(r || s)` NIST P-256 ECDSA signature; JWK: `{"kty":"EC","crv":"P-256","x":"<b64url 32 B>","y":"<b64url 32 B>"}`.

### 2.2 RFC 8555 §7.3.4 External Account Binding (`HS256`)

Inside `POST /acme/new-account` payload:
```json
{
  "termsOfServiceAgreed": true,
  "externalAccountBinding": {
    "protected": "<b64url {\"alg\":\"HS256\",\"kid\":\"<sponsor_kid>\",\"url\":\"<base>/acme/new-account\"}>",
    "payload": "<b64url outer account JWK JSON>",
    "signature": "<b64url HMAC-SHA256(secret, protected + '.' + payload)>"
  }
}
```

### 2.3 On-Chain Passkey `COSE_Sign1` (`cose2`, RFC 9052 / RFC 9964)

For unbound credentials, `SignedPasskeyTx.signature` is a tagged or untagged RFC 9052 `COSE_Sign1` byte string. RP-bound credentials use the [Q4 assertion](#pq-auth-authentication-and-recovery).
- **Protected header**: `alg = -49` (`ML-DSA-65`, `ctx = b"webauthn-cose-49-mldsa65-rfc9964"`) or `alg = -7` (`ES256`, 64-byte raw `r || s`, RFC 9053).
- **Unprotected/header `kid`**: UTF-8 bytes of `tx.cred_id`.
- **Payload**: 32-byte `SHA3-256` length-prefixed `SignedPasskeyTx::signing_digest()`.
- **External AAD**: `"RTA-COSE-TX-V5|" || u32be(len(chain_id)) || chain_id || sender[16] || u64be(nonce)`.
- **`RegisterAccount` PoP**: Mandatory `COSE_Sign1` signed by `initial_cred` over `SHA3-256("RTA-ACCOUNT-POP-V5|" || hash_str(chain_id) || new_account_id[16] || u128be(derivation_nonce) || hash_str(cred_id) || pq_lock_u8)` with AAD `"RTA-COSE-POP-V5|" || u32be(len(chain_id)) || chain_id || new_account_id[16] || u128be(derivation_nonce)`.

---

## 3. Selected Payload Examples

### `POST /chain/faucet` (`application/json` or `application/cbor`)
```json
{
  "account_id": "<22-char canonical Base64URL AccountId>",
  "derivation_nonce": "0",
  "cred_id": "pq-key-1",
  "alg": "ML-DSA-65",
  "public_key": "<3904-hex 1952B ML-DSA-65 PK>",
  "pq_lock": true,
  "pop": "<hex COSE_Sign1 PoP signed by the new key (mandatory for a new account)>",
  "add_bond_urta": 20000000,
  "add_liquid_urta": 50000000,
  "add_gas": 0
}
```

### `POST /acme/finalize/{order_id}` Response (excerpt)
```json
{
  "status": "valid",
  "profile": "tls-server",
  "certificate": "http://127.0.0.1:18880/acme/cert/cert-...",
  "rtaSerialHex": "0001000000000000",
  "rtaAriCertId": "<b64url AKI>.<b64url serial>",
  "rtaMtcWindowId": 2,
  "rtaFeeReceipt": {
    "payer_account": "<22-char canonical Base64URL AccountId>",
    "sponsored": false,
    "sponsor_id": null,
    "gas_consumed": 120,
    "gas_minted": 0,
    "gas_mint_rate_urta": 10000,
    "total_burned_urta": 0,
    "block_height": 3
  }
}
```

### `POST /pki/iccsa/register` / `rotate` & `revoke` (JWS inner payload)
```json
{ "identity_uri": "agent://planner.dmsg.net/core", "spki_sha256_hex": "<64-hex>" }
{ "identity_uri": "agent://planner.dmsg.net/core", "reason_code": 1 }
```
`agent://planner.dmsg.net/core` is a DNS-authority identity: the same ACME account must hold a valid
authorization for `planner.dmsg.net`. Opaque names such as `urn:dmsg:alice` need no DNS proof
but stay owned by their first registrant (revocation keeps ownership).

### Isomorphic Account, Certificate and State Proofs (`AccountProofResponse`, `CertProofResponse`, `StateProofEnvelope`)

On `rta-validator`, `GET /rpc/account/{id}/proof`, `/rpc/cert/{smt_key_hex}/proof` and `/rpc/state/proof/{state_key_hex}` authenticate the current QMDB value or its absence. Use the same paths under `/chain` on `rta-gateway`. Standalone `rta-core --serve` offers the account and state paths but no certificate path. Both deployments share the exact same outer types (`AccountProofResponse`, `CertProofResponse`, `StateProofEnvelope`) in `application/json` (default) and `application/cbor` (`Accept: application/cbor` or `?format=cbor`).

On Simplex multi-host nodes, a covering `?known_landmark=<id>` selects a locally verified landmark (`SimplexProofAuthCbor::Landmark`, 0 signatures, `< 1 KB`). Otherwise the node prefers a covering 47-query STARK (`SimplexProofAuthCbor::Stark`) and falls back to an `ML-DSA-65` quorum certificate (`SimplexProofAuthCbor::Mldsa65`). With `omit_pks=1`, supply the sorted validator roster locally. If the finalized header cannot be matched to the committed state, the server returns HTTP 503.

| `SimplexStateProofCbor` CBOR key | Structured type | JSON field name (1:1 isomorphic) |
| --- | --- | --- |
| 1 | `ByteArray<32>` (32-byte state key) | `state_key` (64-char lowercase hex) |
| 2 | `QmdbStateProof` (`Inclusion { encoded_value, proof_bytes }` or `Exclusion { proof_bytes }`) | `proof` |
| 3 | `SimplexHeader` | `target_header` |
| 4 | `SimplexProofAuthCbor` (`Landmark` / `Stark` / `Mldsa65`) | `auth` |

Decode either encoding with `WireFormat::decode` (`WireFormat::Json` or `WireFormat::Cbor`) and verify without `commonware-*` dependencies via `verify_account_proof_wire`, `StateProofEnvelope::verify_raw`, or `SimplexStateProofCbor::verify` in `rta_core::light_client`. The CLI command `verify account-proof` auto-detects JSON or CBOR and derives the account key from `--id`. Offline inclusion can also recover the ID from the authenticated account record.

For Simplex state proofs and for beacon and TSA verification, missing pins produce `SIMPLEX_PROOF_UNPINNED` (or `ACCOUNT_PROOF_UNPINNED` / `BEACON_PROOF_UNPINNED` / `TSA_TOKEN_UNPINNED`). Diagnostics may explicitly set `allow_unpinned`. This never overrides a mismatched pin. Transaction verification requires pinned trust.

### Beacon, Timestamp and UTC Key Proofs (`BeaconProofEnvelope`, `TimestampTokenEnvelope`, `PublicTimelockKeyResponse`)

Multi-host `/rpc/status` and its `/chain/status` proxy expose `clock_jump_events_total`, `last_clock_drift_ms` and `proposal_lag_warnings_total`. The first two describe host-wide clock jumps and the absolute size of the last one. The third counts live proposals more than 60 seconds late. The standalone `clock` object exposes `clockJumpEventsTotal` and `lastClockDriftMs`.

`/rpc/randomness/latest` and locked `425` replies use `Cache-Control: no-store`. Successful historical height, settled round, anchored digest and unlocked timelock replies use `Cache-Control: public, max-age=31536000, immutable` with `Vary: Accept`. The gateway preserves the policy for JSON and CBOR. A cached proof authenticates a finalized observation, so its proof height can precede the current tip.

`TimestampTokenEnvelope` wraps either `Standalone(StandaloneTsaToken)` or `Simplex(SimplexTsaProofCbor)`. `SimplexTsaProofCbor` uses keys 1 (`version`), 2 (`digest`), 3 (`submitter`), 4 (`target_header`), 5 (`tx_ordinal`), 7 (`tx_inclusion_proof`) and 8 (`auth`), with exactly one of key 6 (`tx_entry: CanonicalTxEntry`) or 9 (`sysop_entry: CanonicalSysOpEntry`) selecting the transaction or system-operation subtree — rendered identically as structured fields in JSON and integer-keyed fields in CBOR. `TimestampAnchorRecord` key 7 optionally records the source (`Tx` or `SysOp`, ordinal at key 1). The signed `AnchorTimestampDigest` transaction still rejects a second anchor.

A signed `SubmitBeaconSeed` costs 50 Gas. The signing digest feeds discriminator `0x24`, big-endian round and SHA3-256 of canonical ciphertext CBOR after the normal transaction prefix. The compact payload uses keys 83 and 84 for round and digest. The detached transaction witness carries the ciphertext at key 5. Proposer submissions are free. Their canonical system entry uses keys 5–7 for round, account and digest, and the `BeaconSeed` witness uses key 4. `ArchivePublicTimelockKey` stays in `CanonicalSysOpEntry::Standard`, including its packed key bytes. Its witness is `None`.

`StoredCanonicalBlock` uses optional key 9 for an array of `GatewayFeeRecord`. A standalone fee block has no user transactions. Each fee contributes one transaction leaf in charging order. An account can pay for multiple orders in a block. For sponsored fees, supply both `sponsor_account` (key 2) and `sponsor_id` (key 3). For self-paid fees, set both to `None`. Settlement and replay reject an incomplete pair.

`BBUF` records use keys 1–3 for round, contributor and committed height, key 5 for the ciphertext digest and optional key 4 for the live ciphertext in standalone snapshots. QMDB stores the commitment. `NS_BEACON` stores one `DacmeCheckpoint` per 32-height interval under `DACME|` followed by the big-endian 64-bit interval index `height / 32`. Variant field 4 holds the checkpoint with keys 1 (first finalized height), 2 (fast beacon), 3 (strong beacon) and 4 (sorted candidate IDs) and optional 5 (ordered pairs of effective height and replacement ID list inside this bucket). Use the latest change at or before issuance, retaining the bucket beacons. A later transaction at handover uses the replacement draw for a challenge at the parent tip. Nodes retain the entire interval containing the oldest still-valid height, up to 451 intervals for a 14,400-block lifetime. A sampled name must use one signed `issued_at_height`. Sample at most `max(13, bft_quorum(n) + 4)` IDs from its checkpoint roster of size `n`. Current keys and the full current roster determine valid signatures and the required quorum.

### MTC checkpoint publication and discovery

`POST /rpc/mtc/{track}/publish-checkpoint?landmark=1` accepts a JSON or CBOR `MtcCheckpoint` with signed-note metadata. The operator pins each track independently using `rta-validator --mtc-trust FILE`. The JSON file contains `track` (`track-a` or `track-b`), `caDerHex` and `mirrorCosigners`, plus optional `operatorToken` and `minLandmarkIntervalSecs`. Each mirror specifies `cosignerIdRelOidHex`, `operatorOrg`, `publicKeyHex` and `alg` (`ML-DSA-44` or `ML-DSA-65`). An unconfigured track returns `MTC_COSIGNERS_NOT_PINNED`. Landmark promotion (`?landmark=1`) additionally requires either the validator's configured operator bearer token or `X-RTA-MTC-Landmark-Sig` signed by the Track's CA Cosigner over `"RTA-MTC-LANDMARK-ALLOC-V1\n\0"`. External promotions wait at least `minLandmarkIntervalSecs` apart (default 0, no minimum). Publication and promotion require the CA and at least two distinct authenticated mirror organizations on Track A or one on Track B. The full checkpoint and each nonempty covering subtree meet this quorum independently, with strictly increasing signer IDs per group. Full-tree witness times must fall within 300 seconds of the CA timestamp. The coverage follows the previous and current tree sizes. Covering signatures use timestamp zero and empty ranges carry no signatures. Checkpoint reads negotiate signed-note text or CBOR through the edge. Only immutable sealed tiles receive long-lived caching. `GET /rpc/mmb/ct/{leaf_idx}/proof?track={track-a|track-b}[&log={log_no}]` (and `/chain/mmb/ct/{leaf_idx}/proof?track={track-a|track-b}[&log={log_no}]`) generates self-verifying `AnchoredMtcInclusionProof`s (carrying `historical_binding` into `historical_generations_digest`) for live and unretired draining generations.

### `GET /chain/account/{id}/proof` (`AccountProofResponse`, JSON excerpt)
```json
{
  "account_id": "<22-char AccountId>",
  "exists": true,
  "account": { "account_id": "<22-char AccountId>", "liquid_urta": 50000000, "tx_nonce": 1, "pq_lock": true, "..." : "..." },
  "proof": {
    "Standalone": {
      "state_key": "<64-hex Sha256(RTA-STATE-V8|ACCT| || id)>",
      "proof": { "Inclusion": { "key": "…", "value": "<hex>", "steps": [] } },
      "finality": {
        "header": {
          "chain_id": "rta-sovereign-devnet-5", "height": 1234, "timestamp_unix_ms": 1796000000000,
          "prev_block_hash": "…", "state_root": "…", "block_mmb_root": "…", "ct_mmb_root": "…",
          "tx_merkle_root": "…", "pending_syscalls_root": "…", "receipts_root": "…",
          "total_supply_urta": 0, "cumulative_burned_urta": 0, "total_gas_supply": 0,
          "gas_price_urta": 10000, "gas_refunded": 0, "emission_slots": 1,
          "system_ops_root": "…", "block_entropy": "…", "accounting_root": "…", "block_state_root": "…"
        },
        "consensus_public_key": { "..." : "..." },
        "finality_signature": { "..." : "..." },
        "consensus_pk_digest": "<64-hex>"
      }
    }
  }
}
```
Verification (`verify_account_proof_wire`): verify `V8StateProof` (or `QmdbStateProof` on `Simplex`) under `acct_state_key(&id)` against `state_root` → decode and check the authenticated `AccountState` → recompute `RTA-BLOCK-STATE-ROOT-V8|` (or verify `SimplexProofAuthCbor` over `SimplexHeader`) → verify finality against the pinned `consensus_pk_digest` / validator set / landmark.

---

## 4. CBOR / COSE Wire Format Schema (CDDL, RFC 8610)

```cddl
; Passkey COSE_Key (RFC 9052 / RFC 9964, encoded via cose2::Key)
rta-cose-key-mldsa65 = {
  1 => 7,               ; kty: AKP (Algorithm Key Pair, RFC 9964)
  2 => bstr,            ; kid: UTF-8 cred_id
  3 => -49,             ; alg: ML-DSA-65
  -1 => bstr .size 1952 ; pub: raw FIPS 204 public key
}

rta-cose-key-es256 = {
  1 => 2,               ; kty: EC2
  2 => bstr,            ; kid: UTF-8 cred_id
  3 => -7,              ; alg: ES256 (NIST P-256)
  -1 => 1,              ; crv: P-256
  -2 => bstr .size 32,  ; x coordinate
  -3 => bstr .size 32   ; y coordinate
}

; P2P Replica TCP RPC Frame (4-byte big-endian length prefix + RFC 8949 integer-keyed CBOR)
; ThresholdSigShare (WireSigShareBundle) and DisputedSlotMask (WireSlotMaskOpening) responses carry mandatory
; ML-DSA-65 COSE_Sign1 replica signatures bound to "RTA-SIG-SHARE-V1|" and "RTA-SLOT-MASK-V1|" AADs.
; WireSigShareBundle's signed digest also covers keys 6 (slots_w1_digest), 7 (slots_nonce_commitment),
; and 8 (slots_nonce_manifest_digest — quorum-wide offline {node_id -> Y_i} + w1 commitment);
; OpenSigningDispute only accepts the w1, per-signer Y_i, and offline manifest digest agreed by every disputed signer.
p2p-rpc-envelope = {
  1 => uint,            ; rpc_nonce
  2 => bstr             ; cose_sign1_bytes: COSE_Sign1(alg = -49, aad = "RTA-P2P-COSE-V3|" || u64be(rpc_nonce), payload = CBOR(P2pRpcRequest))
}

; SignedPasskeyTx (POST /chain/tx, Content-Type: application/cbor)
signed-passkey-tx = {
  1 => tstr,            ; chain_id
  2 => bstr .size 16,   ; sender (AccountId)
  3 => tstr,            ; cred_id
  4 => uint,            ; nonce
  5 => any,             ; payload (SystemPrimitivePayload, struct-variant fields use integer keys 1..=94, 100 (record-payload), 101..=104 (recovery-action), 105 (RedelegateStake new validator), 147 (app_read_deps), 148 (org_claim_ref), 149 (validity_days_override), 150 (from_recovery), 151 (periods), 152–154 (PQ-Auth anchors & batch registration), 155 (SetValidatorCommission commission_bps), 156 (DelegateStake / RedelegateStake max_commission_bps), 157 (RegisterL2Signer optional liveness_sig), 160..=164 (ActivateAccount act_cred, act_derivation_nonce, act_pq_lock, act_gas_amount, act_max_burn_urta), plus key 66 (max_gas on RequestThresholdX509Cert & AuthorizeThresholdFee): BurnRtaForGas 30..=32, TransferGas 12 & 33, SetReserveGasRateVote 34, shortlived 35, dacme_attestations 29, committee/reshare/dispute/protocol-21 keys 36..=73; DeriveTkdIdentityKey uses key 80 = TkdIdentityScope, key 81 = sub_identity, key 18 = PqTransportPublicKey, and key 29 = optional dacme_attestations with signing-preimage discriminator 0x23; CallAppVaultDerive uses keys 16..=18; CallTimelockDerive uses keys 17..=19; RegisterMtcCert uses key 82 = optional DER SubjectPublicKeyInfo spki_der; SystemPrimitivePayload::SubmitBeaconSeed uses keys 83 and 17 (50 Gas), while CanonicalTxPayload::SubmitBeaconSeed uses keys 83 and 84 with ciphertext at detached witness key 5; AnchorTimestampDigest uses key 91 = 32-byte digest (1 Gas, discriminator 0x29); ClaimUnbonded & ClaimStakingRewards are unit variants)
  6 => bstr,            ; signature (COSE_Sign1 or Q4 assertion bytes)
  ? 7 => record-witness   ; only for extra signers or device PoPs
}

record-payload = { "Records": { 100 => record-request } }
record-request = {
  1 => record-ref, 2 => record-action, 3 => record-projection,
  4 => [*4 record-ref],   ; one collection per formal read key in slot order
  5 => uint             ; max_debit_gas, fee plus net new lock from the sender
}
record-owner = { "Account": { 1 => account } } / { "SystemAuthority": { 2 => "ra" / "auth-portal" / "gov" } }
record-ref = { 1 => record-owner, 2 => tstr, 3 => uint, 4 => uint }
record-action = { "CreateAppCollection": { 1 => record-mode, 2 => "RecordCreatorPayer" / "CollectionVault", 3 => uint, ? 16 => org-template } }
            / { "ManageCollectionBond": { 4 => uint, 5 => bool } }
            / "DeleteAppCollection"
            / { "PutAppRecord": { 6 => record-input } }
            / { "StageAppRecord": { 6 => record-input } }
            / { "VetoStagedAppRecord": { 7 => bstr, 8 => uint } }
            / { "ActivateStagedAppRecord": { 7 => bstr, 8 => uint } }
            / { "SweepStagedAppRecord": { 7 => bstr, 8 => uint } }
            / { "ApplyAppBlueprint": { 9 => { 1 => [1*8 record-draft], 2 => [*16 { 1 => uint, 2 => record-input }] } } }
            / { "ReplaceSponsor": { 10 => account, 11 => account, 12 => uint } }
            / { "RevokeAppRecord": { 7 => bstr, 13 => uint, 14 => 0..255 } }
            / { "DeleteOrSweepAppRecord": { 7 => bstr, 13 => uint } }
            / { "UpdateAppPolicy": { 15 => record-policy } }
            / { "GovernanceV1": { 17 => gov-command } }
gov-command = { "CreateMemberCollection": { 150 => 0..7, 151 => uint } }
            / { "InstallAppModule": { 151 => uint, 152 => gov-config } }
            / { "SetGovernanceMember": { 153 => account, 154 => uint / null, 155 => uint } }
            / { "SubmitGovernanceProposal": { 156 => uint, 157 => gov-action, 158 => 0..9995 } }
            / { "CastGovernanceVote": { 159 => gov-ref, 160 => gov-role, 161 => gov-choice } }
            / { "ExecuteGovernanceProposal": { 159 => gov-ref } }
            / { "VetoOrCancelGovernanceProposal": { 159 => gov-ref } }
            / { "PruneGovernanceProposal": { 156 => uint, 162 => [*16 bstr .size 42] } }
            / { "SubmitTrackAComplianceReview": { 159 => gov-ref, 163 => bool } }
            / { "CompleteGovCredentialRotation": { 159 => gov-ref, 164 => [1*4 credential] } }
            / { "CompleteDacmeRosterUpdate": { 159 => gov-ref, 165 => {1*64 uint => bstr .size 1952} } }
            / { "EmergencyRestriction": { 166 => gov-restrict } }
            / { "SubmitSealedGovernanceProposal": { 156 => uint, 157 => gov-action, 158 => 1..9995, 167 => gov-reservation } }
            / { "CastSealedGovernanceVote": { 159 => gov-ref, 160 => gov-role, 168 => gov-ticket } }
            / { "RequestGovernancePulse": { 159 => gov-ref, 167 => gov-reservation } }
            / { "RevealGovernanceVote": { 159 => gov-ref, 169 => gov-opening } }
            / { "ReportGovernanceMirrorOutage": { 159 => gov-ref, 170 => bstr .size 32 } }
            / "UninstallAppModule"
gov-config = {
    2 => gov-source, 3 => 0..31, 4 => [*16 record-ref], 5 => uint,
    6 => record-guard, ? 7 => record-guard,
    8 => 1..10000, 9 => 1..10000, 10 => 1..10000,
    11 => 1..2592000000, 13 => uint, 14 => 1..9995, 15 => bool
}
gov-source = "NativeL1MatureStake"
           / { "AppMemberCollection": { 1 => record-ref, 2 => 0..7 } }
           / { "FixedAccountWeights": { 3 => { 1*64 account => uint } } }
gov-ref = { 1 => uint, 2 => bstr .size 32 }
gov-role = "L2Seat" / "Member" / "Validator" / { "Delegator": { 1 => account } }
gov-choice = "Yes" / "No" / "Abstain" / "NoWithVeto"
gov-action = { "Signaling": { 1 => bstr .size 32 } }
           / { "AppPutRecord": { 4 => record-ref, 5 => record-input } }
           / { "AppStageRecord": { 4 => record-ref, 5 => record-input } }
           / { "AppRevokeOrDeleteRecord": { 4 => record-ref, 6 => bstr, 7 => uint, 10 => bool, 11 => 0..255 } }
           / { "AppUpdateGuard": { 4 => record-ref, 12 => record-policy } }
           / { "AccountTreasurySpend": { 1 => bstr .size 32, 16 => account, 17 => uint } }
           / { "UpdateGovernanceModuleConfig": { 21 => gov-config } }
           / { "System": { 22 => gov-system } }
           / { "SignalingOrDecryptGrant": { 1 => bstr .size 32, 2 => account, 3 => tstr } }
           / { "AccountRotateCredentials": { 18 => bstr .size 32, 19 => bool, 20 => 86400000..604800000 } }
gov-system = { "UpdateProtocolParams": { 1 => uint / null, 2 => 32..1024 / null, 3 => 1..43200 / null,
                 ? 28 => 0..1000 / null, ? 29 => uint / null, ? 30 => 16..1600 / null, ? 31 => uint / null } }
           / { "DisburseSystemPool": { 4 => 1..3, 5 => account, 6 => uint, 7 => bstr .size 32 } }
           / { "AuthorizeCommitteeMandate": { 8 => "Root" / "Ica" / "Tkd", 9 => {+ uint => account},
                 10 => uint, 11 => 86400000..1209600000, 26 => uint } }
           / { "UpdateDacmeOrBeaconRoster": { 12 => bstr .size 32 / null, 13 => [1*64 account] / null, 24 => uint } }
           / { "UpdateAuthorityRecord": { 14 => record-ref, 15 => record-input } }
           / { "RotateSecurityCouncil": { 16 => [5 account] } }
           / { "ManageSystemCollection": { 14 => record-ref, 17 => record-policy / null } }
           / { "ScheduleProtocolUpgrade": { 20 => gov-upgrade, 21 => bool } }
           / { "ResumeDerivations": { 23 => bstr .size 32 } }
gov-restrict = { "PauseDerivations": { 1 => bstr .size 32 } }
             / { "RevokeAuthority": { 2 => tstr, 3 => uint } }
gov-upgrade = { 1 => uint, 2 => uint, 3 => uint, 4 => 0 / 1, 5 => tstr, 6 => tstr,
                7 => {1*12 tstr => bstr .size 32}, 8 => tstr, 9 => bstr .size 32,
                10 => [*16 tstr], 11 => uint }
gov-control = { 1 => "Pending" / "Endorsed" / "Vetoed", 2 => [*64 account],
                3 => uint, 4 => uint, 5 => uint, 6 => bool, 7 => uint, 8 => uint }
gov-schedule = { 1 => uint, 2 => uint, 3 => account, 4 => account, 5 => [5 account] }
gov-runtime = { 1 => bool, 2 => uint, 3 => bstr .size 32 / null, 4 => gov-boundary / null,
                5 => gov-boundary / null, 6 => uint, 7 => uint }
gov-boundary = { 1 => uint, 2 => uint, 3 => uint, 4 => uint, 5 => bool, 6 => bstr .size 32, 7 => bool }
gov-g3 = { 1 => uint, 2 => [3 account] }
gov-capacity = { 1 => 0..4096, 2 => 0..33554432, 3 => uint, 4 => 0..171, 5 => uint, ? 6 => uint }
gov-reservation = { 1 => bstr .size 32, 2 => uint, 3 => 1..4096, 4 => 86400000..172800000 }
gov-seal = { 1 => gov-reservation, 2 => tstr, 3 => bstr .size 32, 4 => [3 account],
             5 => uint, 6 => uint, 7 => bool, 8 => uint, 9 => uint, 10 => gov-failure / null }
gov-failure = "ArchiveTimeout" / "Capacity" / { "MirrorOutage": { 1 => bstr .size 32 } }
gov-opening = { 1 => account, 2 => gov-role, 3 => gov-choice, 4 => bstr .size 32 }
gov-ticket = { 1 => bstr .size 32, 2 => bstr .size 32, 3 => uint, 4 => [2 account], 5 => uint }
gov-binding = { 1 => tstr, 2 => uint, 3 => "Config" / "Proposals" / "Ballots" / "Members" }
gov-state = { 1 => gov-config, 2 => uint, 3 => [*16 record-ref], 4 => uint,
              5 => uint, 6 => uint, 7 => uint, 8 => uint, 9 => bool }
gov-tally = { 1 => uint, 2 => uint, 3 => uint, 4 => uint, 9 => uint, 10 => uint }
gov-proposal = {
    1 => uint, 2 => uint, 3 => uint, 4 => account, 5 => gov-action,
    6 => uint, 7 => uint, 8 => uint, 9 => uint, 10 => uint, 11 => uint,
    12 => uint, 13 => 1 / 2 / 3 / 4 / 5 / 6, 14 => gov-tally, 15 => uint, 16 => bool, 17 => bool, ? 18 => gov-control, ? 19 => gov-seal, ? 20 => record-guard
}
gov-ballot = { "Vote": { 1 => account, 2 => gov-role, 3 => gov-choice, 4 => uint } }
           / { "Sealed": { 1 => account, 2 => gov-role, 4 => uint, 7 => gov-ticket, 8 => gov-opening / null } }
           / { "Proxy": { 5 => account, 6 => { 1 => gov-choice / null, 2 => uint, 3 => uint, 4 => uint } } }
record-mode = "ImmutableOnce" / "MonotonicSeq" / "RevocableClaim" / { "TimelockStaged": { 1 => uint } }
record-draft = {
  1 => tstr, 2 => record-mode, 3 => "RecordCreatorPayer" / "CollectionVault",
  4 => uint, 5 => 1..4096, 6 => record-policy
}
record-policy = { 1 => record-guard, ? 2 => record-guard, ? 3 => record-guard, ? 4 => record-guard }
record-guard = { 1 => [1*32 record-node] }
record-app-scope = { "AppStateGuarded": {
    6 => record-owner, 7 => tstr, 8 => uint, 9 => uint
} }
record-app-deps = [1*4 bstr .size 32]
record-app-order = { "DeriveTkdByKey": {
    80 => record-app-scope, 81 => tstr, 93 => bstr .size 32,
    94 => { "Inline": { 1 => any } }, ? 147 => record-app-deps
} }
org-template = { 1 => tstr, 2 => record-ref }
org-tier = 1 / 2 / 4 / 8
org-grant-body = { 1 => [* bstr .size 2], 2 => tstr, 3 => bstr .size 32, 4 => bstr .size 32 }
org-dn = { 1 => tstr, 2 => bstr .size 2, ? 3 => tstr, ? 4 => tstr,
           ? 5 => tstr, ? 6 => tstr, ? 7 => bstr .size 2, ? 8 => tstr,
           ? 9 => tstr, ? 10 => bstr .size 20 }
org-input = { 1 => tstr, 2 => record-ref, 3 => record-ref, 4 => bstr, 5 => uint,
              6 => org-tier, 7 => bstr .size 32 }
org-order = { 1 => tstr, 2 => account, 3 => bstr, 4 => org-tier, 5 => uint,
              6 => org-dn, 7 => uint, 8 => uint, 9 => bstr .size 32,
              10 => record-ref, 11 => uint, 12 => bstr .size 32 }
record-source = "TargetCurrent" / "TargetNew" / { "ReadDep": { 1 => 0..3 } }
record-subject = "TxSender" / { "PinnedAccount": { 1 => account } }
             / { "RecordAttrAccount": { 2 => record-source, 3 => 0..7 } }
record-key = { "PinnedDigest": { 1 => bstr .size 32 } }
         / { "RecordAttrDigest": { 2 => record-source, 3 => 0..7 } }
record-operand = "CallerAccount" / "CurrentTimestampMs" / { "Literal": { 3 => record-attr } }
             / { "RecordAttr": { 1 => record-source, 2 => 0..7 } }
record-node = { "AllOf": { 1 => [1*31 0..30] } } / { "AnyOf": { 1 => [1*31 0..30] } }
          / { "ThresholdKOfN": { 1 => [1*31 0..30], 2 => 1..31 } }
          / { "Not": { 3 => 0..30 } } / "TargetExists"
          / { "AccountSigned": { 4 => record-subject, 5 => bool } }
          / { "RawKeySigned": { 6 => credential-alg, 7 => record-key, ? 8 => tstr } }
          / { "CallerMatches": { 4 => record-subject } }
          / { "OwnsVerifiedIdentity": { 4 => record-subject, 9 => tstr } }
          / { "DepRecordActive": { 10 => 0..3, ? 11 => record-owner,
                12 => tstr, ? 13 => bstr, ? 14 => bstr .size 32, 26 => uint, 27 => uint } }
          / { "AttrCompare": { 15 => record-operand, 16 => "Eq" / "Ne" / "Ge" / "Le" / "BitMaskAll" / "BitMaskAny", 17 => record-operand } }
          / { "TkdSubIdPrefixAttr": { 10 => 0..3, 18 => 0..7, 19 => uint } }
          / { "TkdSubIdPrefixKey": { 10 => 0..3, 19 => uint, 20 => uint } }
          / { "WallClockWindow": { ? 21 => uint, ? 22 => uint } }
          / { "MaxRecordTtlMs": { 23 => uint } }
          / { "EnforceSchema": { 24 => bstr .size 32, 25 => [*8 1..4] } }
record-input = {
  1 => bstr, 2 => uint, 3 => bstr .size 32, 4 => uint, 5 => [*8 record-attr], 6 => bstr
}                       ; key, expected sequence, schema, expiry (ms), attributes, body
record-attr = { "Uint64": { 1 => uint } } / { "Account": { 2 => account } }
          / { "Bytes32": { 3 => bstr .size 32 } } / { "ShortAscii": { 4 => tstr } }
record-projection = {
  ? 1 => [1*4 bstr .size 32],
  ? 2 => [1*8 { 1 => account, 2 => tstr }],
  ? 3 => [1*8 { 1 => credential-alg, 2 => bstr .size 32, ? 3 => bstr .size 32 }]
}
record-witness = {
  1 => [*8 bstr],
  2 => [*8 { 1 => bstr, 2 => bstr }],
  ? 3 => [1*4 bstr]
}

; TrustAnchorId, MtcCheckpoint & Dual-Track Tree Head (GET /pki/mtc/tree-head?format=cbor & /mtc/{track}/{log_no}/checkpoint?format=cbor)
trust-anchor-id = {
  1 => bstr             ; DER RELATIVE-OID content octets (1..=32 B, e.g. <PEN>.1 / <PEN>.2)
}
mtc-aligned-subtree = {
  1 => uint,            ; start
  2 => uint,            ; end
  3 => bstr .size 32    ; subtree_hash (RFC 9162 SHA-256 MTH)
}
mtc-cosignature = {
  1 => trust-anchor-id, ; cosigner_id
  2 => bstr             ; signature (raw ML-DSA-65 3,309 B or ML-DSA-44 2,420 B over CosignedSubtree "subtree/v1\n\0")
}
mtc-checkpoint = {
  1 => trust-anchor-id, ; ca_id
  2 => uint,            ; log_number (Track A: 1..=32768, Track B: 32769..=65535)
  3 => uint,            ; timestamp_unix
  4 => uint,            ; prev_tree_size
  5 => uint,            ; tree_size
  6 => bstr .size 32,   ; root_hash
  7 => mtc-aligned-subtree, ; left_covering
  8 => mtc-aligned-subtree, ; right_covering
  9 => [ * mtc-cosignature ],  ; checkpoint_signatures
  10 => [ * mtc-cosignature ], ; left_subtree_signatures
  11 => [ * mtc-cosignature ]  ; right_subtree_signatures
}
mtc-dual-track-tree-head = {
  1 => uint,            ; mtc_window_id
  2 => bstr .size 32,   ; ct_mmb_root (RTA-MTC-DUAL-TRACK-ROOT-V3|)
  3 => [ * mtc-mirror-cosigner ], ; mirror_cosigners
  4 => mtc-track-head,  ; track_a
  5 => mtc-track-head   ; track_b
}
mtc-mirror-cosigner = {
  1 => bstr,            ; cosigner_id_rel_oid
  2 => tstr,            ; operator_org
  3 => tstr,            ; alg
  4 => bstr             ; public_key
}
mtc-track-head = {
  1 => bstr,            ; ca_id_rel_oid
  2 => uint,            ; log_number
  3 => uint,            ; tree_size
  4 => bstr .size 32,   ; root_hash
  5 => uint,            ; latest_landmark
  ? 6 => mtc-checkpoint ; checkpoint (omitted when None)
}

; Persistent Devnet Keystore (<data-dir>/devnet_keys.cbor, DevnetKeystoreRepr, 0600, atomic write)
devnet-keys-file = {
  1 => uint,            ; schema_version (resets to 1 at public testnet genesis)
  2 => tstr,            ; warning
  3 => bstr .size 32,   ; genesis_seed (all genesis keys are derived from domain-separated sub-seeds)
  ? 4 => bstr,          ; root_cert_der (genesis Root CA certificate, persisted after the ceremony)
  ? 5 => bstr           ; ica_cert_der (genesis Issuing CA certificate)
}

; Unified state proof (GET /chain/account/{id}/proof & GET /chain/state/proof/{key_hex},
; V8StateProof in rta_core::state_tree). The tree is a binary Merkle tree over 256-bit
; keys in which every branch splits on the first bit where its keys differ (bit 0 = most significant):
;   leaf   = SHA-256(0x00 || "RTA-STATE-LEAF-V9|" || state_key || SHA-256(encoded_value))
;   branch = SHA-256(0x01 || "RTA-STATE-NODE-V9|" || bit (1 byte) || left || right)
;   root of an empty state = SHA-256("RTA-STATE-ROOT-V9-EMPTY|")
; Steps run from the leaf to the root, so `bit` must strictly decrease. A set key bit means the path
; is the right child. An exclusion proof shows the entry that a lookup of the queried key ends at:
; its key differs from the queried key but agrees with it on every step's bit.
state-merkle-step = {
  1 => bstr .size 32,   ; sibling
  2 => 0..255           ; bit
}
state-leaf-merkle-path = {
  1 => bstr .size 32,   ; state_key = Sha256("RTA-STATE-V8|<NS>|" || canonical_id)
  2 => bstr,            ; encoded_value (tagged preimage-checked CBOR)
  ? 3 => [ * state-merkle-step ] ; steps
}
state-exclusion-path = {
  1 => bstr .size 32,   ; key of the entry found instead
  2 => bstr .size 32,   ; SHA-256 of its encoded value
  ? 3 => [ * state-merkle-step ] ; steps
}
v8-state-proof = { "Inclusion": state-leaf-merkle-path }
               / { "Exclusion": { ? 1 => state-exclusion-path } } ; absent only for an empty state

; Gateway system operation (FinalizedPublicBlock.system_ops, ChainLedgerSnapshot key 27; 29 variants).
; Externally tagged by variant name; a key reused across variants always names the same field.
system-op = { "FaucetCredit": { 1 => account, ? 2 => faucet-opening, 3 => uint, 4 => uint, 5 => uint } }
          / { "RegisterAccount": { 1 => account, 3 => uint, 4 => uint, 6 => credential, 7 => bstr .size 16, 8 => bool } }
          / { "SeedSponsorAccount": { 1 => account, 3 => uint, 4 => uint, 6 => credential, 8 => bool } }
          / { "MintGasByBurn": { 9 => account, 10 => account, 11 => uint, 12 => uint } }
          / { "UpsertCertRecord": { 13 => bstr .size 32, 15 => uint, 14 => ct-cert-record } }
          / { "RevokeCertRecord": { 13 => bstr .size 32, 15 => uint, 16 => uint, 17 => tstr } }
          / { "SetCertOwner": { 18 => bstr, 19 => account } }
          / { "BindIdentity": { 13 => bstr .size 32, 15 => uint, 19 => account, 20 => tstr } }
          / { "SupersedeIdentity": { 15 => uint, 17 => tstr, 20 => tstr } }
          / { "RotateCredential": { 1 => account, 21 => int, 22 => bstr, 23 => bool, ? 24 => tstr } }
          / { "AppendMtcLogEntry": { 28 => mtc-track, 29 => uint, 30 => uint, 31 => bstr, 13 => bstr .size 32, 15 => uint, 14 => ct-cert-record, 19 => account } }
          / { "RotateMtcLog": { 28 => mtc-track, 62 => uint, 15 => uint } }
          / { "PruneExpiredMtcLogs": { 28 => mtc-track, 63 => uint, 64 => [* uint], 15 => uint } }
          / { "SlashValidator": { 1 => account, 25 => uint } }
          / { "Threshold": { 26 => threshold-command } }
          / { "EnqueueGatewayOrder": { 27 => gateway-order } }
          / { "SubmitBeaconSeed": { 32 => uint, 1 => account, 33 => tkd-ibe-ciphertext } }
          / { "AnchorTimestampDigest": { 34 => bstr .size 32, 15 => uint, 35 => uint, 19 => account } }
          / { "ArchivePublicTimelockKey": { 36 => uint, 15 => uint, 35 => uint, 37 => bstr, ? 38 => bstr .size 32 } }
          / { "RegisterBeaconPkBatch": { 39 => beacon-pk-batch } }
          / { "SubmitEphemeralBeaconSeed": { 32 => uint, 1 => account, 40 => beacon-pke-ct } }
          / { "SettleEphemeralBeaconRound": { 32 => uint, 15 => uint, 35 => uint, 41 => beacon-round-pk, 42 => beacon-merkle-proof, 43 => bstr, 44 => bstr } }
          / { "RegisterTkdMaster": { 45 => tkd-master-record, 46 => { * uint => bstr } } }
          / { "TransitionTkdMasterStatus": { 47 => bstr .size 32, 48 => master-status, 15 => uint, 46 => { * uint => bstr } } }
          / { "CompleteTkdBatchHandover": { 49 => uint, 50 => any, ? 51 => any, 54 => { * bstr .size 32 => uint }, 55 => { * uint => bstr }, ? 56 => { * bstr .size 32 => bstr }, 46 => { * uint => bstr } } }
          / { "ReplenishTkdMasterPool": { 47 => bstr .size 32, 49 => uint, 52 => uint, 53 => { * uint => bstr .size 32 }, 46 => { * uint => bstr } } }
          / { "PlanTkdMaster": { 57 => master-purpose, 58 => uint, 15 => uint, 46 => { * uint => bstr } } }
          / { "ReplenishLegacyTkdPool": { 49 => uint, 52 => uint, 53 => { * uint => bstr .size 32 }, 46 => { * uint => bstr } } }
          / { "SubmitTkdDisputeProof": { 59 => bstr .size 32, 60 => any, 61 => any } }
account = bstr .size 16
faucet-opening = { 1 => credential, 2 => bstr .size 16, 3 => bool, 4 => bstr }  ; 2 = u128 nonce, 4 = COSE_Sign1 PoP

; Persistent Devnet Snapshot (<data-dir>/state.cbor, GatewaySnapshotRepr in rta_core::stable_codec)
; Uses integer CBOR map keys (1..=24; keys 9 and 10 are retired since the identity registry moved
; on-chain; key 20 = last_crl_number, key 21 = crl_this_update_unix, key 22 = issued_mtc_certs,
; key 23 = mtc_last_landmark_unix, key 24 = pending_settled_mtc_orders), raw bstr (ByteBuf / ByteArray<N>)
; for all binary/hash/sig fields, leaf-only X.509 DER for issued certificates (key 16; single-cert PEM preserved for MTCs),
; Module-MP12 / KoalaBear schemas (schema_version resets to 1 at public testnet genesis), omitted zero/empty defaults,
; AccountStateRepr keys 1..=15 (1 = account_id, 2 = credentials, 3 = pq_lock, 4 = key_epoch, 5 = tx_nonce,
; 6 = inline_pq_auth_anchor, 7 = liquid_urta, 8 = minted_gas, 9 = received_gas, 10 = locked_storage_gas,
; 11 = locked_governance_gas, 12 = stake, 13 = vesting, 14 = recovery, 15 = validator_consensus), AcmeAuthzRepr key 12 = caa_checked_unix,
; GasRateStateRepr keys 1..=9 (window_index = 1, gas_price_urta = 2, x509_target_gas_per_window = 3, window_gas_minted = 4, price_epoch = 6, window_open_height = 8, window_x509_gas_consumed = 9),
; ServiceStakedPosSeal keys 1..=7 (randao_reveal = 6, next_randao_commit = 7),
; SimplexBlock keys 1..=23 (randao_reveal = 14, next_randao_commit = 15, latest_strong_beacon = 16, latest_strong_beacon_round = 17, settled_strong_beacon = 18, chain_id = 19, header = 20, canonical_sys_ops = 21, canonical_txs = 22, detached_witnesses = 23),
; TkdIdentityScope variants: AccountPrivate { 1 => account }, VerifiedDomain { 2 => tstr }, TimeLock { 3 => uint }, TimeLockUnixSec { 4 => uint }, BeaconRound { 5 => uint } (reserved for consensus StrongBeacon), AppStateGuarded (record-app-scope),
; FinalizedBlockSummaryRepr keys 1..=33 (key 5 = state_root, key 6 = block_mmb_root,
; key 7 = block_state_root, 28 = timestamp_unix_ms, 29 = gas_refunded, 30 = emission_slots,
; 31 = ct_mmb_root, 32 = system_ops_root, 33 = system_op_kinds), and ChainLedgerSnapshotRepr keys 1..=54
; (pending_syscalls = 15, total_gas_supply = 16, cumulative_gas_minted = 17,
; cumulative_gas_consumed = 18, gas_rate = 19, reserve_rate_votes = 21,
; cumulative_gas_refunded = 22, identity_registry = 23, clock_genesis_unix_ms = 24,
; last_block_timestamp_ms = 25, staking_rewards = 26, pending_system_ops = 27,
; used_dacme_attestations = 28, l2_signers = 29 (L2SignerRegistration keys 1..=7, key_lock_until_height = 7),
; committee_epochs = 30
; (CommitteeEpochState keys 1..=11: pairwise_seed_commitments = 8, active_signing_disputes = 9, transport_keys = 10, pair_versions = 11;
; SigningDisputeSession keys 1..=15, signer_accounts = 13, signer_auth_pks = 14, deadline_unix_ms = 15),
; processed_fraud_proofs = 31, threshold_accounting = 32, threshold_history = 33,
; genesis_unix_ms = 34, fast_beacon = 35, latest_strong_beacon = 36, latest_strong_beacon_round = 37,
; beacon_window_blocks = 38, beacon_buffer = 39, beacon_entries = 40,
; beacon_l1_validators = 41, beacon_window_slots = 42, active_beacon_round_start_height = 43, active_beacon_round_start_slot = 44, header_log_peaks = 45, header_log_tree_size = 46,
; active_beacon_batch_id = 47, tkd_masters = 48, tkd_directory = 49, records = 50, app_rows = 51, stake_rows = 53, governed_dacme = 54; key 7 and key 52 are retired).
; SystemPrimitivePayload keys 57..=64 cover online signing dispute transactions:
; OpenSigningDispute (57..=61), RespondSigningDispute (62..=64), FinalizeSigningDispute;
tkd-ibe-ciphertext = {
  1 => 5, 2 => tstr, 3 => tstr, 4 => bstr .size 36544,
  5 => bstr, 6 => bstr .size 16, ? 7 => bstr .size 32
}
; SubmitBeaconSeed uses keys 83 (beacon_round) and 17 (ciphertext); ReplenishTkdPerturbationPool uses 84..=87;
; ChallengeDeliveredTkd (88), SubmitTkdDisputeProof (88..=90), FinalizeTkdChallenge (88, optional 92 refund_proof), AnchorTimestampDigest (91).
; Multi-host rta-validator RPC exposes GET /health, GET /rpc/status, GET /rpc/finalized,
; GET /rpc/validators (/chain/validators), GET /rpc/tlog/{checkpoint,landmarks,tile/*} (/chain/tlog/*),
; GET /rpc/account/{id}, GET /rpc/account/{id}/proof, GET /rpc/cert/{smt_key_hex}/proof,
; GET /rpc/state/proof/{state_key_hex}, GET /rpc/randomness/{latest,{height},round/{round}},
; /chain/tlog/landmarks returns the most recent eight records by default, in ascending ID order.
; To page through history start with ?after=0 and repeat with the last ID until an empty page.
; Each page has at most eight records in either JSON or CBOR.
; GET /rpc/timelock/utc/{unlock_unix_secs}, GET /rpc/tsa/{digest_hex}, GET /rpc/tx/{height}/{ordinal}/proof,
; GET /rpc/threshold/pending, GET /rpc/beacon/status, POST /rpc/beacon/op, POST /rpc/mtc/{track}/publish-checkpoint, GET /rpc/mmb/block/{leaf_idx}/proof,
; GET /rpc/mmb/ct/{leaf_idx}/proof?track={track-a|track-b}[&log={log_no}] (AnchoredMtcInclusionProof), GET /rpc/mtc/{track}/{log_no}/*,
; GET /rpc/block/{height}, POST /rpc/tx, and POST /rpc/tx/batch (<= 64 txs, lock-free Rayon parallel auth)
; (account, certificate, state, randomness, TSA and transaction proofs support JSON
; and binary `Accept: application/cbor` (`?known_landmark=<id>`, `?omit_pks=1`), producing 3-tier offline proofs:
; 0-signature `< 1 KB` `SimplexProofAuthCbor::Landmark`, 47-query `SimplexProofAuthCbor::Stark`, or `SimplexProofAuthCbor::Mldsa65`,
; `rta_core::light_client` verifies QMDB inclusion and exclusion directly);
; stateless rta-gateway proxies /chain/{status,finalized,validators,tlog/*,account/*,cert/*,state/proof/*,randomness/*,timelock/*,tsa/*,tx/*/proof,mmb/*,block/*,tx,tx/batch},
; /pki/tsa/timestamp/{digest_hex}, and /mtc/{track}/{log_no}/* over a persistent HTTP/1.1 Keep-Alive connection pool
; (`UpstreamKeepAlivePool`) with sender-hashed `(primary, backup)` dual-delivery on `POST /chain/tx` & `POST /chain/tx/batch`
; (validator participant indices resolved via `/rpc/validators` + each upstream's `/rpc/status` `validator_pk`).
; GET /rpc/block/{height} serves any finalized height (up to 512 of the latest, at most 256 MiB, from memory, older ones
; from the validator's zstd-compressed ColdCanonicalArchive + PrunableAuthArchive); `certificate` finalizes `certified_digest`.
; Validator-to-validator P2P channels: CH_BACKFILL (3) carries AnnounceBlock, RequestBlock, RequestFinalized, FinalizedBatch
; (hot certified or cold LandmarkAnchored), and AnnounceCompactProposal (~1.35 KB slice-referenced proposal);
; blocks are unsigned, so a validator takes one only from the leader of its view (at most 2 per view) or while its own
; consensus waits for that digest, and asks the leader before other peers for a missing one;
; CH_MEMPOOL_BATCH (9) carries primary 50 ms / backup 250 ms silent-dedup MicroBatch dissemination, and batches of the
; transactions that a leader proposes before any batch carried them; a compact proposal has at most 1,024 slices and may
; not select a batch entry twice;
; CH_LANDMARK_WOTS (10) carries LandmarkWotsShare and 47-query FinalityAggregateAir StarkReady broadcasts.
; Optional signed PublicGenesis key 10 is [epoch: uint, validator_roots: [1* bstr .size 32]] in validator PK order.
; With key 10 the Genesis hash covers [original_body, landmark_wots]. Omitting it preserves the original hash.
; Optional PublicGenesis key 11 is {1: epoch uint, 2: height uint, 3: Simplex digest bstr .size 32}, the finalized block a
; later Simplex epoch continues from. It is outside the Genesis hash. With key 11 the validator votes sign the
; GenesisEpochStart hash of [Genesis hash, key 11]. Without it they sign the Genesis hash.
; A validator checks its local WOTS root before starting the actor. Quorum certificates cover other epochs.
; dACME attestations in a user transaction must be ordered strictly by (domain, validator_id) and all belong to the active roster.
```

<a id="g0-stake-accounting"></a>

### Native per-source stake, F1 rewards & vesting

[Per-source stake accounting and cliff/linear vesting](verifiable-records-reference.md#stake-accounting) are active natively from genesis block 0. Each staking action costs `1 Gas`. Amounts on the wire are positive `uRTA` (`1 RTA = 1_000_000 uRTA`). `BondL2SignerStake`, `InitiateL2Unbond`, and `RedelegateStake` continue the passkey signing prefix with `0x2f || amount_be64`, `0x30 || amount_be64`, and `0x31 || from16 || to16 || amount_be64 || max_commission_bps_be16`. The `DelegateStake` preimage ends with `0x0e || validator16 || amount_be64 || max_commission_bps_be16`. The `SetValidatorCommission` preimage ends with `0x36 || commission_bps_be16`.

In the following signing preimages, `str(s)` prefixes UTF-8 bytes with their four-byte big-endian length. `bytes(b)` prefixes a byte string with its eight-byte big-endian length.

- `ActivateAccount` uses `0x37 || str(cred_id) || alg_i32be || bytes(public_key_bytes) || derivation_nonce_be128 || pq_lock_u8 || gas_amount_be64 || max_burn_urta_be64`. Append the raw 32-byte WebAuthn RP ID hash only when present. Use nonce 1 for a prefunded account. The burn limit covers the requested Gas plus the activation fee.
- `RegisterL2Signer` uses `0x15 || auth_pk || bytes(kem_ek) || str(endpoint_hint)`, followed by a single zero byte for an absent heartbeat or `0x01 || bytes(liveness_sig)` for a present one. Clearing missed duties requires a heartbeat. The signer signs `SHA3-256("RTA-L2-LIVENESS-V1|" || str(chain_id) || account16 || round_be64 || output32)` with ML-DSA-65 context `rta-l2-liveness-v1` using the latest StrongBeacon round and output.

```cddl
stake-action = { "BondL2SignerStake": { 13 => uint } }
             / { "InitiateL2Unbond": { 13 => uint } }
             / { "RegisterL2Signer": { 36 => bstr .size 1952, 37 => bstr .size 1184, 38 => tstr, ? 157 => bstr .size 3309 } }
             / { "SetValidatorCommission": { 155 => 0..2000 } }
             / { "DelegateStake": { 13 => uint, 14 => account, 156 => 0..2000 } }
             / { "RedelegateStake": { 13 => uint, 14 => account, 105 => account, 156 => 0..2000 } }
warmup-ring = { ? 1 => [1*16 [uint, uint]] }
unbond-source = "L1ValidatorSelf" / "L2SignerSelf" / { "Delegated": { 1 => account } }
unbond-tranche = { 1 => unbond-source, 2 => uint, 3 => uint, 4 => uint }
reward-cursor = { 1 => [uint, uint], 2 => uint, 3 => uint }
stake-state = { ? 1 => uint, ? 2 => warmup-ring, ? 3 => uint, ? 4 => uint, ? 5 => uint,
                ? 6 => warmup-ring, ? 7 => [*8 unbond-tranche], ? 9 => 0..2000,
                ? 10 => reward-cursor, ? 11 => reward-cursor, ? 12 => { 1 => uint, 2 => uint },
                ? 13 => bool, ? 15 => uint, ? 16 => uint, ? 17 => 0..6, ? 18 => uint,
                ? 19 => uint, ? 20 => 0..65535, ? 21 => bool }
vesting-schedule = { 1 => uint, 2 => uint, 3 => uint, 4 => uint }
recovery-state = { ? 1 => account, ? 2 => any, ? 3 => any, ? 4 => uint }
validator-consensus = { ? 1 => uint, ? 2 => bstr .size 32 }
delegated-stake = { 1 => uint, ? 2 => warmup-ring, ? 3 => uint }
stake-window-id = { 1 => uint, 2 => uint }
stake-observation = { 1 => stake-window-id, 2 => uint, 3 => uint, 4 => 1..604800000 }
stake-object = "Global" / { "SelfBond": { 1 => account } } / { "Inbound": { 1 => account } }
             / { "Edge": { 2 => account, 3 => account } }
stake-row = { "Delegation": { 1 => account, 2 => account, 3 => delegated-stake } }
          / { "Checkpoint": { 4 => stake-window-id, 5 => stake-object, 6 => { 1 => uint, 2 => uint } } }
f1-pool = { 1 => [uint, uint], 2 => uint, 3 => uint, 4 => uint, 5 => uint }
stake-window = { 1 => stake-observation, 2 => uint, 3 => uint, 4 => uint, 5 => uint, 6 => uint }
stake-header = { 1 => { 1 => uint, 2 => warmup-ring }, 2 => f1-pool, 3 => f1-pool,
                 ? 4 => [*16 stake-window], ? 5 => uint }
```

| Record | Integer keys in order |
| --- | --- |
| `ACCT` key `12` (`stake`) | `1` L1 self-bond, `2` L1 daily warmup slots, `3` L2 signer bond, `4` outbound delegated, `5` inbound delegated, `6` inbound warmup slots, `7` cooling tranches, `9` `commission_bps`, `10` validator `Q64.64` reward cursor, `11` signer `Q64.64` reward cursor (each `[high, low]`, `fraction`, `earned_urta`), `12` transient journaled `pending_system`, `13` `l2_reward_active`, `15` `inbound_commission_weight_urta`, `16` `outbound_commission_deduction_urta`, `17` `l2_workload_units`, `18` `l2_reward_bond_cap_urta`, `19` `l2_key_lock_until_unix_ms`, `20` `l2_missed_duties`, `21` `l1_roster_inactive`. Omitted when collapsed to `None`. |
| `ACCT` key `13` (`vesting`) | `1` `initial_locked_urta`, `2` `start_unix_ms`, `3` `cliff_unix_ms`, `4` `end_unix_ms`. Enforces `post_tx_own_total >= unvested_floor(now_ms)` (`VESTING_LOCKED`) on outbound debits and auto-clears at `now >= end_unix_ms`. |
| `ACCT` keys `14–15` (`recovery`, `validator_consensus`) | `recovery`: `1` `guardian_account`, `2` `guardian_policy_ref`, `3` `pending_recovery`, `4` `recovery_frozen_until_unix_ms`. `validator_consensus`: `1` `randao_nonce`, `2` `randao_commit`. Both omitted when inactive. |
| Tranche | `1` source, `2` amount, `3` unlock milliseconds, `4` unlock height. Warmup pairs are strictly ascending `(utc_day, amount)`. |
| `GLOBAL` key `41` (`stake_header`) & reward ledger key `3` | `1` global L1 weight and warmup history, `2` validator `F1Pool`, `3` signer `F1Pool`, `4` active governance checkpoint windows, `5` `active_l2_workload_units`. Each `F1Pool` commits `index` `[high, low]`, `division_remainder`, `outstanding_urta`, `weight`, and `holders`. |
| `DELEG` (`0x17`) & `STKCP` (`0x18`) | `DELEG` hashes `delegator16 \|\| validator16` and stores a single `DelegatedStake` row `{ amount_urta, warmup, locked_commission_urta }` (deleted at zero). `STKCP` hashes canonical `[window-id, object]` and freezes `(principal, mature)`. Tagged rows are bounded to `4,096` bytes. |

`stake-state` field `12` (`pending_system`) exists only while journaled system stake changes await block sealing, recording `(parent_l1, new_bond)` so elapsed rewards settle against opening positions before weights switch. `AccountState::canonical_hash()` (`RTA-ACCT-V6|`) prefixes each extension with a presence byte. Present `stake`, `vesting` and `recovery` values use length-prefixed CBOR. A present `validator_consensus` contributes the big-endian 8-byte `randao_nonce` followed by the 32-byte `randao_commit`. Verify indexed reward entitlement with matching `ACCT` and `GLOBAL` proofs at one finalized height (`UNBOND_SLOTS_FULL` rolls back atomically).

### G1 transparent governance

[GovernanceV1](verifiable-records-reference.md#transparent-team-governance) uses the existing `Records` transaction, signed request, projection and detached witness. Its action uses key 17. The command field keys 150–162 live inside that action. For a `Signaling` action whose memo digest is 32 bytes of `04`, the canonical byte prefix is `a1695369676e616c696e67a1015820` and the full action digest is `bd1a9ad83c239606172c8c98d8d3760a7945072b4a7bd47ff47aa4d99296d36d`. The target is `self:<team>/<slug>-config` with the exact config instance and policy. Both are zero for installation. `CreateMemberCollection` instead targets a new permanent roster. The same namespace, derived slugs and consecutive IDs pin the internal roles. A business action also signs its own exact target and input sequence.

| Command | Gas | Additional input and accounting |
| --- | ---: | --- |
| `CreateMemberCollection` | 5 | Slot and free vault Gas. No initial records. |
| `InstallAppModule` | 10 | Initial ballot vault Gas and rules. Lock all three descriptors and the active config. |
| `SetGovernanceMember` | 1 | Member, positive weight or null for exit, and previous sequence (0 for a new member). |
| `SubmitGovernanceProposal` | 10 | Next proposal ID, full action and separate deposit. Charge the reserved proposal record. |
| `CastGovernanceVote` | 1 | Proposal reference, role and choice. Ballots and proxy slots use the ballot vault. |
| `ExecuteGovernanceProposal` | 5 | Finalize, enter the timelock, dispatch or close after expiry. A veto threshold forfeiture is additional consumption from escrow. |
| `VetoOrCancelGovernanceProposal` | 0 | Team veto guard before unlock. Urgent scheduling applies. |
| `PruneGovernanceProposal` | 0 | Terminal proposal and up to 16 distinct keys from its own ballot table after the voting deadline. |
| `UninstallAppModule` | 0 | Owner only. Both pruning and uninstall count as background maintenance. |

`gov-config` keys 2–7 are electorate, active permission bits, allowed exact references, spending limit in µRTA, proposer guard and optional veto guard. Keys 8–11 are quorum, approval and veto thresholds in basis points and voting duration in milliseconds. Keys 13–15 are delay in milliseconds, minimum proposal deposit and the team opt-in flag for G3 sealed ballots. Native voting is limited to 604,800,000 ms. Other sources require at least 3,600,000 ms. Key 12 is reserved. An installation copies the initial mask, targets, spending limit and minimum delay into immutable `gov-state` keys 2–5. Key 1 holds the current configuration. Keys 6–9 hold next ID, open count, roster freeze deadline and exclusive configuration-change flag.

APPC keys 15–17 hold `gov-binding`, member slot and total active weight. APPR key 13 marks a module-managed config, proposal or ballot. Its body is a byte string containing canonical `gov-state`, `gov-proposal` or `gov-ballot`. Schema IDs are the ASCII labels `RTA-GOV-CONFIG-V1`, `RTA-GOV-PROPOSAL-V1`, `RTA-GOV-BALLOT-V1` and `RTA-GOV-MEMBER-V1`, each right-padded with `.` to 32 bytes. A roster row uses a 16-byte member key, empty body, zero expiry and a positive unsigned weight in its selected attribute slot. Earlier slots are unsigned zeroes.

- Proposal keys 1–5 identify the proposal, config generation, config policy, proposer and action. Keys 6–11 commit creation height, accepted ordinal, start, deadline, unlock and exclusive expiry. Keys 12–17 commit deposit, status, tally, remaining ballot rows, forfeiture flag and native-source flag. Tally keys 1–4 hold yes, no, abstain and veto. Keys 9–10 hold denominator and snapshot UTC day.
- Proposal attributes are `Uint64(status)`, `Bytes32(SHA3-256(canonical_cbor(action)))`, `Account(recipient or proposer)`, `ShortAscii("")` and `Uint64(unlock_ms)`. Status codes 1, 3, 4, 5 and 6 mean voting, passed timelock, executed, rejected and cancelled. `gov-ref` binds the u64 ID and the same digest.
- Ballot keys concatenate `proposal_be64 ‖ 01 ‖ role_u8 ‖ voter16 ‖ validator16`. Roles 1–4 identify member, validator, delegator and proxy. Repeat the voter ID in the validator field except on a delegation, where the historical target is required. A validator vote records the full original self plus inbound weight. The proxy row records the optional choice, overridden edges’ sum, raw remainder and counted amount after capping.
- Get `/chain/app/record/self:<team>/dao-config/616374697665/proof` and `/chain/app/record/self:<team>/dao-proposals/0000000000000001/proof` for proposal 1. Use the equivalent `/rpc/app/` prefix on validator RPC. Verify both with independent pins at the same height, timestamp and state root. Check generation, role and digest before signing.

Account key 32 stores outstanding proposal escrow and is omitted at zero. Nonzero escrow enters the account digest as `RTA-GOV-LOCK-V1|` followed by a big-endian u64 before the stake-sheet extension. Ordinary closes return escrow to the proposer’s `received_gas`. A forfeiture reduces supply, increases the current Gas window and block consumption, and never debits the caller a second time. New locks and releases alone leave total Gas unchanged.

### G2 protocol governance

Use the same signed transaction, detached witness and proof endpoints as G1. Set the system namespace to `{"SystemAuthority":{2:"gov"}}` in diagnostic notation and use `sys:gov` in URLs. The [protocol governance reference](verifiable-records-reference.md#protocol-governance) defines voting terms, eligibility and activation. Sealed ballots additionally require G3. Team deposits remain positive. A council hotfix has zero deposit.

| Command | Gas | Signed fields and checks |
| --- | ---: | --- |
| `SubmitTrackAComplianceReview` | 1 | Key 159 references a proposal by ID and action digest. Key 163 records endorsement or veto. Only the scheduled reviewer can decide before unlock. |
| `CompleteGovCredentialRotation` | 2 | Keys 159 and 164 carry the reference and full credential list. Witness kind 4, field 3 carries one indexed Q4 PoP per credential. |
| `CompleteDacmeRosterUpdate` | 2 | Keys 159 and 165 carry the reference and full map of different public keys indexed by nonzero node IDs. |
| `EmergencyRestriction` | 0 | Key 166 carries a reason digest for a pause or an exact RA slug and sequence for revocation. Three distinct current PQ council signers including the sender are required. |
| `VetoOrCancelGovernanceProposal` | 0 | The same council threshold can cancel an unactivated plan. A team veto guard can cancel its own executed scoped grant. |

Commitments are SHA3-256 over canonical CBOR of the complete list or map. These payloads survive witness pruning. The optional governed dACME map is stored under `DACME` with an empty preimage (value tag `0x19`) and in snapshot field 54. `GLOBAL` commits only its digest. APPC key 22, APPR record key 14 and staged candidate key 12 pin bytes per Gas. Omission retains the original price. The proposal's optional key 18 holds review, frozen seats, yes/no counts, exclusive delivery deadline, delivery flag, source key epoch and roster revision. L2 ballot keys use chamber 2 and role 5 with the account repeated. For a scoped grant the third and fourth proposal attributes carry the approved subject and prefix. Proposal key 20 retains the submission-time veto guard. The grant lasts until explicit cancellation, across ballot pruning and policy changes. Use the current config reference and original action digest. The last storage refund requires cancellation and pruning.

For `GET /chain/app/record/sys:gov/upgrade-plan/616374697665/proof` verify the descriptor, formal record and staged absence at one finalized root. Its body keys 1–6 are the spec, proposal ID, execution height, execution timestamp, hotfix flag and cancellation flag. Spec keys 1–11 commit upgrade ID, protocol version, minimum height, mode, validator and signer versions, platform hashes, source commit, audit digest, flags and minimum BFT milliseconds. Fetch `committee-mandates/01`, `02` or `03` for Root, ICA or TKD. Mandate keys 1–9 commit generation, proposal ID, slot, epoch, target digest, expiry, rotation ID, consumption and endorsement. The target digest covers the canonical pair of member map and threshold. The all-zero rotation ID means unbound.

The schedule commits height, first instance, sponsor, reviewer and council. Runtime commits pause state, new-collection storage rate, roster digest, pending and active upgrade boundaries, last upgrade ID and roster revision. A boundary commits ID, version, height, BFT milliseconds, halt mode, spec digest and the exact-deposit flag. Council and auxiliary rows use `GOV_SYSTEM_SCHEMA`.

### G3 sealed voting

[Sealed voting](verifiable-records-reference.md#sealed-voting) uses the existing `GovernanceV1` action. The optional schedule and capacity ledger occupy records economics keys 12 and 13, embedded in GLOBAL key 40 and snapshot key 50. The schedule fixes activation height and three sorted mirror accounts. Capacity fields are outstanding slots, reserved bytes, UTC half-day number, saturated block count and two 64-bit service history words. Key 5 holds the newest intervals. Omit key 6 if the older word is zero. Reveal duration plus delay plus the seven-day execution window must fit within the 64-day history. A missing historical bit after expiry cannot prove capacity failure. The least significant bit represents the most recently completed interval. Inactive chains omit both fields.

| Command | Gas | Signed payload and effect |
| --- | ---: | --- |
| `SubmitSealedGovernanceProposal` | 10 | Keys 156–158 as for transparent submission. Key 167 selects the named UTC master, end second, reserved count and reveal duration. Lock a further 50 Gas from the proposer for the first public request. |
| `CastSealedGovernanceVote` | 1 | Reference 159, role 160 and ticket 168. Require exactly two independent PQ account co-signatures from the fixed mirror roster in projection order. No cleartext vote, raw keys or read dependencies. |
| `RequestGovernancePulse` | 50 from reserve | The proposer repeats 159 and 167. Enqueue a normal public named derivation only in the wait window, subject to the existing queue, pause, budget and duplicate checks. |
| `RevealGovernanceVote` | 0 | Reference 159 and opening 169. Any account can relay. The primary signature still covers the transaction. No auxiliary projection. At most 24 reveals per block within the shared 32 maintenance slots. |
| `ReportGovernanceMirrorOutage` | 0 | Reference 159 and nonzero evidence digest 170. Require a current council sender, two other council approvals and every mirror's signature. Emergency scheduling applies. |

The reservation fixes the mode. The proposal's optional key 19 contains reservation, chain, MPK digest, frozen mirrors, delay, retention deadline, spent flag, number committed, observed opening time or zero, and optional failure. Status 2 denotes reveal. A sealed ballot keeps the original key, recorded voting weight, immutable mirror ticket and a nullable opening. Its sequence is 1 before opening and 2 afterwards. A sealed validator's proxy slot uses `Abstain` as an internal presence marker only. The tally stays unchanged until the actual opening.

Compute the ticket commitment as SHA3-256 of the canonical CBOR array below. The owner is the typed namespace. The complete ballot key is a byte string of length 42. The opening contains voter, role, choice and 32 random salt bytes. Use an independent salt for every vote.

```cddl
commit-input = [ "RTA-GOV-BALLOT-V1", tstr, record-owner, uint, uint,
                 gov-ref, bstr .size 32, uint, bstr .size 42, gov-opening ]
```

The two integers after owner are the config instance and policy sequence. The next fields are proposal reference, master ID, cutoff second, full vote key and opening. Encrypt `u16be(len) || canonical_cbor(opening) || zero padding` as exactly 256 bytes under K, `TimeLockUnixSec` and `public`. Reject a different size or nonzero padding. The ticket contains the commitment, SHA3-256 of the canonical full envelope, exact wire length, two sorted mirror IDs and retention deadline. Each location is deterministically the account's store and the lowercase envelope digest plus `.cbor`. Both mirrors sign the same transaction digest under the existing record account signature context. The detached witness is kind 4, field 1.

Use the existing proof endpoints. The config, proposal and ballot require the matching APPC and both APPR slots. For public extraction use `GET /chain/state/proof/{hex(timelock_utc_key_scoped_state_key(K,end_secs))}` with `Accept: application/cbor`. Check the Simplex anchor, key, height, timestamp, state root and MPK digest against the proposal. Prove absence before requesting a pulse. Prove inclusion before opening. Never substitute an unscoped archive. A missing or corrupt local file has no automatic consensus effect.

`G3_REVEAL_CAPACITY` rejects overbooking at submission. `G3_REVEAL_LIMIT` rejects an excess or oversized reveal. Expiry, insufficient service or certified outage require explicit on-chain settlement. Other execution and pruning fees follow G1/G2.

### Verifiable Records

[Application guide](verifiable-records.md) · [Protocol reference](verifiable-records-reference.md) · [Rust example](../sdks/rust/examples/release_digest.rs)

For example, `GET /chain/app/batch/record/sys:gov/config/616374697665/proof,record/sys:gov/proposals/0000000000000001/proof` returns one ordinary `AppProof`. The validator prefix is `/rpc/app/`. Concatenate query keys in request order, retaining only the first occurrence of each key. Duplicate queries fail with HTTP 400. Use `AppProof::verify_batch` to verify the anchor once and authenticate every query against local trust. `AppProof::split_batch` reconstructs ordinary bundles without verifying them. Retry HTTP 503 as a group. The Rust SDK limits this to three attempts.

Static `access_set` declarations are supplemented by resolved keys before settlement. The combined read and write limits are respectively 192 and 32 distinct keys and 4 MiB and 1 MiB of encoded data including 32 bytes per key. Full APPC admission includes the widest reachable vault balance split and counters even though pricing excludes bond fields.

[Verifiable Records](verifiable-records.md) writes use the existing signed `POST /chain/tx` and require an activated genesis schedule. In standalone responses, `gas.liquidGasSupply + gas.lockedStorageGasSupply + gas.lockedGovernanceGasSupply = gas.totalGasSupply`. Account `total_gas` excludes `locked_storage_gas` and `locked_governance_gas`. The optional `GLOBAL` field 40 and ledger snapshot field 50 encode `{1: activation_height, 2: next_collection_instance_id, 3: locked_storage_gas_supply, ? 4: q1_activation_height, ? 5: {1: q2_activation_height, 2: allow_k0}, ? 6: {1: q3_activation_height, 2: sponsor, 3: five_sorted_revokers, 4: registry_digest}, ? 7: q4-schedule, ? 8: g1_activation_height, ? 9: locked_governance_gas_supply, ? 10: gov-schedule, ? 11: gov-runtime, ? 12: gov-g3, ? 13: gov-capacity}`. Snapshot field 51 holds tagged canonical rows as byte strings.

The reference fields are owner, slug, instance and policy sequence. Use zero for both numbers when creating a collection. Creation fixes mutation mode, payer mode and initial vault Gas. A positive management amount with `withdraw = true` debits the available vault. Veto and activation specify a key and candidate ID `(height << 16) | accepted_ordinal`, with a zero-based ordinal. Formal dependencies retain their declared order. Omit empty arrays inside the projection. Sort co-signers by account bytes and raw signers by SHA-256 public key digest, each strictly increasing.

The `Standard` canonical transaction retains the complete `record-request`. After the existing passkey prefix (chain, sender, credential and nonce), hash byte `0x2b`, the big-endian u64 byte length of the canonical request and its bytes with the existing SHA3-256 digest. The primary signature covers this transaction ID. Additional ML-DSA-65 signatures sign the same 32 bytes with contexts `RTA-RECORDS-ACCOUNT-V1` and `RTA-RECORDS-RAW-V1` respectively. The signature arrays must match their declared subjects in order. `TxWitnessEntry` field 4 stores this bundle as a canonical CBOR byte string, limited to 80 KiB. Missing, extra or malformed material fails validation. Only finalized, authenticated replay may omit signatures.

The blueprint manifest binds 1–8 drafts and 0–16 initial records, each addressed by a zero-based collection index. A draft specifies slug, mutation mode, payer mode, initial free vault, maximum tagged row size and policy. Policy fields are write, optional revoke/delete, optional veto and optional TKD read guard. For `DepRecordActive`, keys 26 and 27 carry instance and policy. See [reference resolution](verifiable-records-reference.md#collections-and-blueprints). `ReplaceSponsor` signs the old sponsor, incoming sponsor and total Gas. Field 13 is the expected formal sequence and field 14 the revocation reason.

**Guarded extraction.** With guarded extraction enabled, policy key 4 maps to `AppCollectionSpec` key 12. `AppStateGuarded` keys 6–9 pin the account namespace, canonical slug, positive instance ID and positive policy sequence. The scope is `chain:<chain_id>|app:self:<AccountId>:<slug>:<instance>:<policy>`. A read guard must pin exact versions. Prefix nodes compare whole first components using delimiter 19 and, for record keys, delimiter 20. Each delimiter is an ASCII byte from `._:/@+-`. See [guard semantics](verifiable-records-reference.md#evaluate-the-read-guard).

Use a signed Simplex `record-app-order` with the original identity master and an inline `PqTransportPublicKey`. Both `DeriveTkdByKey` and the explicitly enabled K0 `DeriveTkdIdentityKey` use optional key 147 for distinct formal state keys in slot order. Omit empty lists. Non-application scopes reject nonempty lists. The K0 application input carries no dACME witnesses. The standalone JWS handler returns HTTP 409 for application orders.

The named input remains `Standard`, with discriminator `0x2a` and the existing ordered tuple. The specialized K0 input retains `0x23` and hashes the actual chain in the application tag. Both append the length-prefixed CBOR array only for nonempty dependencies. The original master ID enters `OrderContext.key_id`. The queue carries `app_guard_deps` at domain key 13. The stable queue representation keeps execution at 13 and uses 14 for the keys. Neither witness pruning nor conversion to the local execution form removes these commitments. Old scopes with no dependencies retain their signing bytes.

**Organization orders.** The [organization test registry](verifiable-records-reference.md#organization-claims-and-issuance) reserves `sys:ra/accreditations` (instance 1) and `sys:ra/audit-access` (instance 2), both policy 1. Only the audit table is a system TKD target. The grant body carries sorted ISO2 codes, audit framework, CPS SHA-256 and audit seal SHA-256. The three indexed attributes are operator, mask and global flag. The claim body carries organization, country, state, locality, registration, category, registration country/state/locality and LEI. All use canonical CBOR.

`CreateAppCollection` key 16 accepts the RA slug and exact accreditation reference. APPC key 21 stores SHA3-256 over `RTA-ORG-CLAIMS-TEMPLATE-V1|` followed by canonical CBOR of the version, operator, template, slug `org-claims`, mutation mode, bond mode, policy and claim schema in one array. The genesis digest hashes `RTA-ORG-TEST-GENESIS-V1|` and the tagged rows in state-key order, each with its eight-byte big-endian length. The schema IDs are SHA3-256 of `RTA-OVEV-SCHEMA-RA-ACCRED-V1`, `RTA-OVEV-SCHEMA-AUDIT-ACCESS-V1` and `RTA-OVEV-SCHEMA-ORG-CLAIM-V1` respectively.

`RequestThresholdX509Cert` and its witness-stripped form require key 66 `max_gas` and accept optional keys 148 `org-input` and 149 unsigned days. Input values in key order are RA slug, exact claim collection, accreditation reference, claim key, sequence, tier and the SHA3-256 digest of `RTA-ORG-CLAIM-V1|` followed by canonical `AppStateRecord` bytes. The signing preimage always includes `max_gas_be64` immediately after the `shortlived` byte. If either optional field is present, append the length-prefixed ordered CBOR pair `[org_input, days_or_null]`. Overrides require a claim. Days must be 7, 45 or 90 and `shortlived` must equal `days <= 45`. With no override the flag selects 7 or 90. Base prices are 80, 80 and 120 Gas respectively. The hourly X.509 surcharge can raise the price to four times the base. An order above the signed limit fails with `X509_MAX_GAS_EXCEEDED` before any debit.

`AuthorizedOrderSpec` key 23 holds `org-order` in this order — RA slug, operator, claim key, tier, expiry milliseconds, verified DN, instance, policy, template ID, accreditation reference, sequence and claim digest. Holders require the accreditation and claim formal records plus the claim descriptor under the order’s certified root. There is no CSR-supplied organization fallback. The direct ACME simulator returns 409 `simplexOrderRequired` for an organization profile or `orgClaim`. Use signed Simplex `POST /chain/tx`.

Proofs accept `self:<AccountId>` and a canonical slug. System queries support the designated `sys:ra` and `sys:gov` tables and `sys:auth-portal/releases`. Record keys use lowercase hexadecimal (1–128 decoded bytes). Validators also accept `/rpc/app/…`. Request `?format=cbor` or `Accept: application/cbor` for the compact envelope.

```cddl
; Single collection, single record or batch (`AppProof`). Match paths to the exact ordered query keys.
record-proof = { 1 => record-anchor, 2 => [1*51 record-path] }
record-anchor = { "Simplex": { 1 => any, 2 => any } } ; SimplexHeader, SimplexProofAuthCbor
            / { "Standalone": { 3 => standalone-finality-anchor } } ; StandaloneFinalityAnchor
record-path = { "Qmdb": qmdb-state-proof } / { "V8": v8-state-proof }
qmdb-state-proof = { "Inclusion": { 1 => bstr, 2 => bstr } } ; encoded_value, proof_bytes
                 / { "Exclusion": { 2 => bstr } }            ; proof_bytes
standalone-finality-anchor = { 1 => any, 2 => any, 3 => any, 4 => bstr .size 32 }
  ; header, consensus_public_key, finality_signature, consensus_pk_digest
```

In JSON, `AppProof` uses the isomorphic structured fields `anchor` (`Simplex` or `Standalone`) and `paths` (`Vec<AppProofPath>`), without nested hex-CBOR blobs. The collection endpoint returns a single path. A single record response always contains three paths under one root. For batches, require exactly the distinct paths in first-use order. A batch of 17 records from one collection needs 35 paths. The maximum of 51 occurs when all 17 records belong to different collections. A proven absence returns HTTP 200. Invalid queries return 400. Retry a standalone 409 or validator 503 when a stable authenticated view is unavailable. Verify the pinned header, query, version and application body before use. A proof establishes no freshness beyond the verified height.

#### PQ-Auth authentication and recovery

The [PQ-Auth profile](verifiable-records-reference.md#pq-auth-device-login-and-recovery) adds no gateway login endpoint. Use signed `POST /chain/tx` for account operations. In account responses, `webauthn_rp_id_sha256` accompanies each RP-bound credential. `guardian_policy_ref`, `pending_recovery` and `recovery_frozen_until_unix_ms` describe recovery. Verify the account proof before acting on these fields.

`PasskeyCredentialRepr` key 2 is a signed i32 (`-7`, `-49` or private `-65570`). The transaction domain uses enum names as shown below. Key 4 is the RP ID SHA-256, required for hybrid and optional for ES256. The 2,017-byte hybrid public key is compressed P-256, ML-DSA-65 and the same RP digest. Legacy unbound credentials omit key 4. The optional digest follows the existing fields in the add and registration signing preimages. Account commitments conditionally add `RTA-RP-V1|` per RP binding and `RTA-ACCOUNT-RECOVERY-V1|` for the recovery extension. An account with an inline anchor also commits `RTA-INLINE-PQ-AUTH-V1|`, the big-endian u64 byte length, and the ordered CBOR anchor in its account digest. Read the anchor from the verified account proof.

```cddl
q4-schedule = { 1 => uint, 2 => bstr .size 32, 3 => bstr .size 32,
                4 => [5*5 account], 5 => account, 6 => uint, ? 7 => federated-origins }
federated-origins = { 1 => 1..8, 2 => [8*8 bstr .size 32] }
inline-anchor = { 1 => uint, 2 => bstr .size 32, 3 => bstr .size 32,
                  4 => uint, ? 5 => [1*2 tstr .size (1..96)] }
credential-alg = "Es256Classical" / "MlDsa65PostQuantum" / "HybridBiometricPq"
credential = { 1 => tstr, 2 => credential-alg, 3 => bstr, ? 4 => bstr .size 32 }
assertion = { 1 => bstr .size 37, 2 => bstr .size (1..1024), 3 => bstr,
              ? 4 => bstr .size 3309 }
guardian-ref = { 1 => bstr .size 32, 2 => uint, 3 => uint }
recovery-request = { 1 => account, 2 => uint, 3 => account / null, 4 => guardian-ref / null,
                     5 => [1*4 credential], 6 => bool, 7 => record-projection }
recovery-action = { "SetGuardianRecovery": { 4 => account / null, ? 101 => guardian-ref } }
                / { "StageAccountRecovery": { 102 => recovery-request } }
                / { "VetoAccountRecovery": { 103 => bstr .size 32 } }
                / { "ExecuteAccountRecovery": { 103 => bstr .size 32, 104 => account } }
pending-recovery = { 1 => [1*4 credential], 2 => uint, 3 => account, 4 => uint,
                     5 => uint, 6 => guardian-ref / null, 7 => account / null,
                     8 => bool, 9 => bstr .size 32 }
```

1. Schedule fields are activation height, RP digest, origin digest, sorted publishers, sponsor and portal instance. `assertion` is canonical CBOR inside a signature or PoP byte string. Its fields are authenticator data, unmodified client JSON, DER ES256 signature and, for hybrid only, ML-DSA-65 signature. Maximum total length is 5,120 bytes. Require `webauthn.get`, UP, UV, exact origin, RP hash and base64url challenge without padding. Unknown JSON extensions are accepted. Duplicate core keys fail.
2. The challenge is SHA-256 of `role || u8(index) || digest32 || canonical_cbor(credential)`. Primary and registration use `RTA-WEBAUTHN-TX-V1` and `RTA-WEBAUTHN-REGISTER-V1` with index zero. Registration uses the account PoP digest from §2.3. All other roles use the transaction ID. Auxiliary roles use `RTA-RECORDS-ACCOUNT-V1` and `RTA-RECORDS-RAW-V1`, indexed separately from zero. Raw-key credentials use ID `raw`. Q4 device addition and replacement use `RTA-CREDENTIAL-POP-V1` in credential order. The hybrid PQ component signs the challenge with the same role as FIPS 204 context. Recovery with unbound keys uses a raw ML-DSA-65 signature with the PoP context or a 64-byte ES256 signature over the challenge.
3. The account map uses optional keys 28 (policy), 29 (pending) and 30 (freeze end in ms). The request fixes target, key epoch, guardian or policy, credentials, enable-lock flag and projection. The pending entry stores credentials, deadline, proposer, staged time, target epoch, policy, guardian, lock flag and stage transaction ID. `0x0b` appends the optional length-prefixed reference. `0x2c` signs the length-prefixed request. `0x2d` signs the stage ID and `0x2e` signs the target's 16 bytes followed by that ID. Lengths are big-endian u64. Stage, veto and execution cost 2, 0 and 1 Gas. Detached witness key 3 holds replacement PoPs or the RP-bound add PoP. Registration uses its existing `initial_pop` slot.

4. Account key 33 carries an optional `inline-anchor` with the generation, ciphertext digest, master key ID, packed format/suite, and optional mirror hints. `SetInlinePqAuthAnchor` uses payload key 152. `BatchRegisterAccounts` uses key 153 for 1–32 registration items and key 154 for one PoP per item. The canonical archive keeps the items and moves their PoPs to detached witness key 6. The transaction fee is `1 + item count + anchor count` Gas. The sender funds all initial received Gas from its transferable balance.

#### PQ-Auth records and site sessions

Use `GET /chain/app/record/sys:auth-portal/releases/63757272656e74/proof` to read `current`. A release body contains the sequence and sorted array of `{1: path, 2: sha256}`. The pinned descriptor, formal key and staged key must share finality. See the release verifier (`rta_core::records::portal`) and [vault codec](../sdks/rust/src/pq_auth/vault.rs).

```cddl
vault-ref = { 1 => 81, 2 => 1, 3 => bstr .size 32, 4 => tstr,
              5 => { "AccountPrivate": { 1 => account } }, 6 => tstr }
mirror-hints = [1*2 tstr .size (1..128)]
vault-manifest = { 1 => uint, 2 => bstr .size 32, 3 => 0 / 1, 4 => 0 / 16,
                   ? 5 => mirror-hints, 6 => vault-ref }
site-anchor = { 1 => uint, 2 => bstr .size 32, ? 3 => mirror-hints, 4 => vault-ref }
delegation = { 1 => 1, 2 => tstr, 3 => tstr, 4 => bstr .size 1952,
               5 => -49 / -7, 6 => bstr, 7 => uint, 8 => uint,
               9 => bstr .size 32, 10 => tstr, 11 => uint, ? 12 => bstr .size 3309 }
signed-delegation = { 1 => delegation, 2 => bstr .size 3309 }
```

The vault reference pins format, suite, original master ID, chain, owner scope and suffix. The first two attributes on either anchor repeat generation and full-envelope SHA3-256. Mode and count must be `(0,0)` or `(1,16)`. Chunk keys are `chunk:g<generation>:<digest-hex>:<00..15>` with generation and index attributes. `RTA-PQAUTH-PORTAL-V1` is hashed with **`SHA-256`**, whereas `RTA-PQAUTH-MANIFEST-V1`, `RTA-PQAUTH-SITE-V1`, and `RTA-PQAUTH-CHUNK-V1` are hashed with **`SHA3-256`**.

The site key signs the canonical delegation under `RTA-PQAUTH-SESSION-V1`. Fields are version, chain, origin, site public key, session algorithm and public key, issuance and expiry in seconds, one-shot nonce, subject, generation and optional link. The old key signs the canonical array `[chain, origin, subject, old_generation, new_generation, new_site_key, nonce]` under `RTA-PQAUTH-GENERATION-LINK-V1`. Local Worker wrapping derives a non-extractable AES-GCM key from PRF output with HKDF-SHA-256, the authenticated metadata as salt and `RTA-PQAUTH-LOCAL-V1` as context. The metadata starts with `RTA-PQAUTH-CACHE-V1|` for root material and `RTA-PQAUTH-DEVICE-V1|` for the device key. A separate WebAuthn challenge obtains the PRF output. It never enters a transaction. See the [verifier](../sdks/rust/src/pq_auth/delegation.rs) and derivation domains in `rta_core::records::pq_auth`.

---

## 5. Standard Error Codes (`application/problem+json`)

| HTTP | `type` | Common Cause |
| :---: | :--- | :--- |
| `400` | `urn:ietf:params:acme:error:badNonce` | Missing, expired, or replayed `Replay-Nonce` |
| `400` | `urn:ietf:params:acme:error:badSignatureAlgorithm` | Unsupported `alg` or `alg`/JWK mismatch |
| `400` | `urn:ietf:params:acme:error:invalidProfile` | Profile not in `{tls-server, shortlived, tls-client, mtls, mtc, mtcShortlived, mtcServer, mtc-track-a, mtcClient, mtc-track-b}` |
| `400` | `urn:ietf:params:acme:error:rejectedIdentifier` | Invalid DNS/URI SAN, or wildcard requested without `--dns-resolver` |
| `400` | `urn:ietf:params:acme:error:badRevocationReason` | Non-integer, negative, or non-subscriber revocation reason (allowed: `{0, 1, 3, 4, 5, 9}`) |
| `400` | `urn:ietf:params:acme:error:alreadyRevoked` | Certificate or `PQ-ICCSA` URI already revoked |
| `403` | `urn:ietf:params:acme:error:badCSR` | Invalid `ML-DSA-44` (MTC) or `ML-DSA-65` (X.509) PoP, profile/CSR algorithm mismatch, mismatched SANs/CN, or forbidden email/URI SAN |
| `403` | `urn:ietf:params:acme:error:unauthorized` | Invalid signature, cross-account access, SSRF port override, `pq_lock` rejection, forged cert revocation, invalid EAB, `INSUFFICIENT_GAS`, `INSUFFICIENT_MINTED_GAS`, `GAS_WINDOW_MINT_CAP_EXCEEDED`, `INSUFFICIENT_LIQUID_RTA`, `INVALID_RESERVE_RATE_VOTE`, or `INSUFFICIENT_VALIDATOR_STAKE` |
| `403` | `urn:ietf:params:acme:error:caa` | RFC 8659 CAA forbids `rootance.org`, or the CAA check is older than 8 h at finalize |
| `403` | `urn:ietf:params:acme:error:unauthorized` | Identity registry: `IDENTITY_DNS_PROOF_REQUIRED`, `IDENTITY_OWNED_BY_ANOTHER_ACCOUNT`, `IDENTITY_ACCOUNT_SCOPE_MISMATCH`, `INVALID_IDENTITY_URI` |
| `409` | `urn:ietf:params:acme:error:conflict` | `keyChange` target key already belongs to another account |
| `425` | `urn:ietf:params:acme:error:rejectedIdentifier` | `TIMELOCK_LOCKED` (`unlock_unix_secs` has not yet been reached by finalized BFT wall-clock `last_block_timestamp_ms`; includes `Retry-After`) |
| `429` | `urn:ietf:params:acme:error:rateLimited` | `BLOCK_RATE_LIMITED` (block production > 300 slots ahead of the wall clock) or `SYSTEM_OP_BACKLOG` |
| `429` | *(JSON `{"error": …}`)* | `MEMPOOL_SENDER_FULL`: the pending transactions of this sender take about 1 MiB. Submit again after some are in a block. `POST /chain/tx/batch` also reports it per transaction |
| `429` | *(JSON `{"error": …}`)* | `MEMPOOL_ZERO_GAS_COOLDOWN`: a 0-Gas transaction of this sender failed within the last 5 blocks. Submit again once 5 blocks have passed. Certificate revocations, ballot reveals and paid transactions are not affected. `POST /chain/tx/batch` also reports it per transaction |
| `429` | *(JSON `{"error": …}`)* | `MEMPOOL_DUPLICATE_REVEAL`: another reveal of the same ballot by this sender is still pending. `POST /chain/tx/batch` also reports it per transaction |
| `413` | `urn:ietf:params:acme:error:malformed` | HTTP body exceeds `4 MiB` on `rta-core` ACME gateway (`2 MiB` wire / `1 MiB` CBOR on `rta-validator`) |
| `503` | *(empty body)* | Concurrency limit (`128` active connections) exceeded |
| `503` | *(JSON `{"error": …}`)* | `MEMPOOL_FULL`: the validator holds 16,384 pending transactions or 64 MiB of them. Submit again after some are in a block. `POST /chain/tx/batch` also reports it per transaction |
| `503` | *(JSON `{"error": …}`, `Retry-After: 1`)* | `VALIDATOR_STORAGE_RECOVERING`: `rta-validator` is still recovering its storage after a cold boot. Until it finishes, `GET /health` also answers `503`, with `"status": "recovering_storage"` |

For `POST /chain/tx/batch` and `POST /rpc/tx/batch`, check each item in `results`. Any acceptance yields `202`. If the validator rejects every transaction because of capacity limits or storage recovery, the response is `429` when at least one sender hit its limit and `503` otherwise. A batch with no acceptances and any invalid transaction returns `400`.

The gateway sends each transaction to the primary and backup validators of its sender. It tries other validators only if neither of them can answer. A single transaction also goes on to others after `MEMPOOL_FULL`, a batch does not.

When transactions arrive out of order and fill the sender's allowance, the validator can evict the highest pending nonces from that sender to admit the missing next nonce. Check inclusion and resubmit any displaced transactions in nonce order.

Chain transaction errors (`POST /chain/tx`) return an isomorphic `ApiError` in the negotiated format — JSON `{"error": …}` or CBOR `{ 1 => error, … }` — using stable prefixes, e.g.
`NO_STAKING_REWARDS`, `REWARD_POOL_INSOLVENT`, `QUANTUM_RATCHET_REJECTED`, `DACME_QUORUM_REQUIRED`,
`UNBOND_COOLDOWN_ACTIVE`, `TKD_HANDOVER_BOND_LOCKED`, `INVALID_REVOCATION_REASON`, `INVALID_REVOCATION_TIME`,
`BLOCK_RATE_LIMITED`, `ACCOUNT_ID_SYSTEM_RESERVED`, `INVALID_ML_KEM_768_EK`,
`INVALID_DEAL_PROOF`, `INVALID_ACC_PROOF`, `SELFTEST_SIG_REJECTED`,
`SIGNING_DISPUTE_REJECTED`, `INVALID_SIGN_DISPUTE_PROOF`, `FRAUD_EVIDENCE_REJECTED`,
`DUPLICATE_FRAUD_PROOF`, `L2_SIGNER_KEYS_LOCKED`,
`INVALID_RANDAO_REVEAL`, `TIMELOCK_LOCKED`, `TKD_RESERVED_BEACON_SCOPE`, `TSA_DIGEST_ALREADY_ANCHORED`,
`NO_BLIND_SIGN`, `VAULT_AUTH_FAILED`, `NONCE_REUSE_ABORT`.

## 6. Simplex Threshold Protocol

The routes below belong to `rta-gateway` and `rta-validator`. See [implementation status](threshold-protocol-21.md). The simulator has its own `/chain/receipt/{call_id}` endpoint.

| Method | Gateway | Validator | Result |
| --- | --- | --- | --- |
| POST | `/chain/threshold/order` | `/rpc/threshold/order` | JSON or canonical CBOR `GatewayOrder` with signed request and optional payer transaction |
| POST | `/chain/threshold` | `/rpc/threshold` | JSON or canonical CBOR `Command` with the current call ID and authenticated action |
| GET | `/chain/threshold/{call_id}` | `/rpc/threshold/{call_id}` | JSON or CBOR `ThresholdStatusResponse`: `call_id`, `type` equal to `receipt` or `pending`, and `proof`, a `StateProofEnvelope` with the anchored Current inclusion proof |
| GET | `/chain/threshold/finality/{height}` | `/rpc/threshold/finality/{height}` | `FinalityPacket` for a retained finalized block, in CBOR unless JSON is requested. Returns 404 outside the local window, which holds up to 512 blocks and at most 256 MiB |
| POST | Direct to validator | `/rpc/threshold/head` | Raw 32-byte challenge followed by a 32-byte action digest. Returns canonical CBOR `HeadReport` |
| GET | Direct to validator | `/rpc/threshold/proofs/{slot}/0/{anchor}` | Current proofs for the immutable batch and its historical roster. The anchor is a hex-encoded 32-byte history record ID |
| GET | Direct to validator | `/rpc/threshold/pending` | Finalized scheduler hints including height, `tkd_epoch`, `tkd_capacity`, `tkd_threshold`, `tkd_members` (full active roster), `tkd_epoch_remaining_slots` and `pending_orders` |
| GET | `/chain/beacon/status` | `/rpc/beacon/status` | Ephemeral `StrongBeacon` scheduler hints: `next_round`, `next_round_frozen`, `next_round_seeds`, `tkd_epoch`, `tkd_threshold`, the full `committee` and bonded `eligible_signers` as separate NodeId lists, `active_batch` (`batch_id`, `epoch`, `start_round`, `end_round`, `threshold`, `members`) and `pending_ops` |
| POST | `/chain/beacon/op` | `/rpc/beacon/op` | JSON or canonical CBOR `SystemOp`: `RegisterBeaconPkBatch`, `SettleEphemeralBeaconRound` (height and timestamp are stamped by the including proposer), `RegisterTkdMaster`, `TransitionTkdMasterStatus`, `CompleteTkdBatchHandover`, `ReplenishTkdMasterPool`, `PlanTkdMaster`, `ReplenishLegacyTkdPool` or `SubmitTkdDisputeProof` (at most one dispute proof per delivery anchor enters a block; the others wait in the pool). The gateway charges up to eight requests per second per IPv4 address or IPv6 /64 before decoding (4,096 buckets per process, 429 on overflow). It checks the encoding and the operation type before forwarding to up to eight validators. Admission verifies quorum signatures and cryptographic payloads outside the chain lock. Inclusion repeats the kernel checks. Up to 1 MiB per op (413 on gateway or validator overflow), 2 MiB cumulative pool budget, at most 16 pooled ops, dropped on permanent rejection or after 1,800 finalized blocks |
| GET | `/chain/threshold/proofs/{slot}/{call_id}` | `/rpc/threshold/proofs/{slot}/{call_id}` | `ProofBundle` at a single Current root, in canonical CBOR unless JSON is requested. Use ID 0 before a test grant. The TKD bundle for ID 0 includes the directory proof (inclusion or exclusion), its live records and any in-flight beacon batch. For retirement use `?masters=<hex>,<hex>` to include up to 17 additional key records at the same root. An empty value requests no additional records. Workers request retired keys in pages of 16 and keep only their independently authenticated, immutable public keys across pages. Missing material, excessive size or a path longer than 32 blocks returns 503 |

A successful `ClaimUnbonded` can leave a residual handover reserve. An active outgoing signer keeps only the amount needed to reach the minimum bond when its unbonding funds cover that shortfall. Each L2 tranche stops contributing to the reserve one day after its own unlock time. A later unbond cannot extend that deadline. If it covers the entire balance, `TKD_HANDOVER_BOND_LOCKED` is transient. [Handover policy](governance-and-roles.md)

Admission returns HTTP 202 with `accepted` and `deduplicated`. It supplies no execution authority. A malformed or ineligible submission returns 400 with an `ApiError` in the negotiated format. Raw threshold commands and orders are limited to 1 MiB. Transaction requests allow 2 MiB on the wire and 1 MiB of decoded CBOR. Oversized bodies return 413. Other validator requests default to 512 KiB. Status can return 404 for a call absent from Current, or 503 when a proof is unavailable. Absence gives no authority to retry with old signing material.

Check `call_id` and `type`, then verify `proof` for the derived `SYSCALL` or `RECEIPT` key with `ThresholdStatusResponse::verify` under a pinned validator set, WOTS root or landmark. Any ancestry the certificate needs is inside `auth`. An authenticated older result does not authorize a current signing step.

A caller may have one pending Simplex TKD request. On expiry or failure the payer receives `50 − max(5, 10 × finalized_attempts)` as `received_gas` for orders admitted under the reservation policy. Earlier orders and chains without the policy retain the original zero-attempt refund of 50. Successful derivation consumes 50 Gas. Master usage is irreversible.

Relay identity confers no authority. Each action carries its own signatures. All selected participants sign `LockSelection` over the batch, selected headers, ordered participant IDs and ready root. An eligible receipt may replace a queued close. State changes during admission require revalidation. Newer revocations remain effective immediately while the next signed list is prepared.

`RequestThresholdX509Cert` signs a length-prefixed canonical CBOR tuple of profile, URI list and email list after the `0x09` payload discriminator and before the original fields. Server-only TLS requires DNS and forbids URI SANs. For URI-only client TLS the first URI is the case-sensitive CN. The request CN can be empty or equal to that URI. DNS SANs accept a single leftmost wildcard label. Signed-genesis MTC registration checks the same eight-hour CAA window. Dual mTLS requires DNS except for a pinned Q3 agent claim with an authorized URI. Each distinct DNS name, including a URI authority, requires its own proof. Mailbox authorization is unavailable, so the email list must be empty. Signers require inclusion or exclusion proofs at each `IDENT` key.

Only `AuthorizeCommitteeSelfTest` may use command ID zero. The ledger assigns the test an ordinary positive call ID. Signed genesis blocks general use of each key slot until it has a successful receipt. The error is `COMMITTEE_SELF_TEST_REQUIRED`. A rotation test references the frozen target, and `ActivateResharedEpoch.test_msg_sig` carries the 32-byte receipt digest. A test consumes no user Gas. Each authorized TKD attempt, including tests, consumes one master use.

### 6.1 CBOR fields

```cddl
id32 = bstr .size 32
votes = {* uint => bstr}
headers = {* uint => id32}
order-context = {1 => 21, 2 => tstr, 3 => 1..3, 4 => id32, 5 => uint,
                 6 => uint, 7 => uint, 8 => id32}
attempt-context = {1 => order-context, 2 => uint, 3 => id32,
                   4 => uint, 5 => id32, 6 => 21}
batch-context = {1 => attempt-context, 2 => uint, 3 => id32, 4 => uint,
                 5 => [1*6 uint], 6 => id32}
manifest = {1 => uint, 2 => [+ uint], 3 => uint, 4 => id32,
            5 => id32, 6 => id32}
delivery-ready = {1 => headers, 2 => bstr}
signing-decision = {1 => batch-context, 2 => [+ uint], 3 => [+ uint],
                    4 => headers, 5 => id32, 6 => id32}
tkd-decision = {1 => attempt-context, 2 => uint, 3 => [9*9 uint],
                  4 => id32, 5 => uint}
signing-receipt = {1 => 0..15, 2 => id32, 3 => votes, 4 => bstr .size 3309,
                   5 => votes}
head-report = {1 => tstr, 2 => uint, 3 => id32, 4 => id32, 5 => id32,
               6 => bstr .size 1952, 7 => bstr .size 3309}
master-usage = {1 => id32, 2 => uint, 3 => 1048576, 4 => bool}
test-target = {1 => 1..3, 2 => uint, 3 => id32 / null, 4 => uint,
               5 => id32, 6 => id32, 7 => id32}
rotation-pass = {1 => test-target, 2 => id32}
ceremony-state = {1 => uint, 2 => uint, 3 => rotation-pass / null}
```

The integer keys below are local to the named type. Wire enums follow the Rust `cbor2::Cbor` representation in `rta_core::threshold`.

| Type | Fields in key order |
| --- | --- |
| `OrderContext` | 1 version, 2 chain, 3 slot (root 1, ICA 2, TKD 3), 4 key ID, 5 call ID, 6 enqueue height, 7 deadline, 8 request digest |
| `AttemptContext` | 1 order, 2 execution epoch, 3 roster root, 4 zero-based attempt, 5 authorization ID, 6 policy version |
| `BatchContext` | 1 attempt, 2 bundle, 3 manifest root, 4 batch index, 5 slots, 6 material root |
| `GatewayOrder` and `Command` | Order keys 1 request and 2 optional fee. Command keys 1 call ID and 2 action |
| `SystemOp` | `Threshold` uses 26 command. `EnqueueGatewayOrder` uses 27 order |
| `Action` | `BeginSigningAttempt` 1 manifest and 2 votes. `LockSigningBatch` 2 unanimous `LockSelection` votes, 3 headers and 4 ready rows. `RecordBatchRejection` 5 checks root and 2 votes. `AuthorizeTkdAttempt` 6 signers and 2 votes. `CloseThresholdAttempt` 2 votes. `DeliverSigningReceipt` 7 signing. `DeliverTkdReceipt` 8 derivation. `AuthorizeCommitteeSelfTest` 9 grant |
| `SigningDecision` | 1 batch, 2 senders, 3 participants, 4 headers, 5 ready root, 6 previous result digest |
| `TkdDecision` | 1 attempt, 2 session ID, 3 signers, 4 pair version root, 5 use index |
| `SigningReceipt` | 1 winner, 2 checks root, 3 unanimous opening votes, 4 signature, 5 release acknowledgments |
| `TkdAggregatedReceipt` | 1 contributions root, 2 aggregate (`AggregatedEncryptedTkdShare`: 1 `u_sum_packed` `8` MP12 28-bit polys (`7,168 B`; 30-bit `7,680 B` when `share_count == 1`), 2 `v_sum_packed` `84` MP12 23-bit polys (`61,824 B`; 30-bit `80,640 B` when `share_count == 1`), 3 `share_count`), 3 witness votes, 4 per-signer `output_digests` map (`u32 => id32`) |
| `FinalityPacket` | 1 version (resets to 1 at testnet genesis), 2 Simplex block, 3 state summary, 4 certified digest, 5 certificate, 6 proposer seal, 7 transaction root, 8 pending root, 9 receipt root, 10 compact receipts, 11 fast-plane fields. Capped at 8 MiB |
| `HeadReport` | 1 chain, 2 height, 3 digest, 4 challenge, 5 action, 6 validator public key, 7 signature |
| `DAcmeReplicaAttestation` | 11 CAA observation time in Unix seconds, included in the signed message. Signed-genesis issuance requires a positive, fresh time. The message and replay domains are `RTA-DACME-CHAIN-V21\|` and `RTA-DACME-DIGEST-V21\|` |
| `SystemPrimitivePayload` | `AuthorizeThresholdFee` uses 65 request signing digest, 66 maximum Gas and 67 valid-through height. `ReportThresholdFraud` uses 68 encoded `FraudEvidence`. `ProposeCommitteeRotation` uses 69 consent, required with signed genesis. `RequestThresholdX509Cert` also signs 70 leaf profile, 71 URI SANs and 72 email SANs. All six resharing actions after proposal require the exact 32-byte rotation ID at key 73 |
| `PendingSyscallEntry` | 1 context, 2 debited account, 3 paid Gas, 4 next attempt, 5 attempt deadline, 6 previous digest, 7 signing, 8 derivation, 9 valid-through height, 10 specification, 11 fee digest, 12 CRL metadata, 13 optional test target, 14 optional `StrongBeacon` round |
| `AuthorizedOrderSpec` | 1–4 issuer country, organization, CN and SKI, 5 entropy, 6 issue time, 7 days, 8 subject key, 9 CN, 10 DNS names, 11 registration, 12 reserved, 13 transaction index, 14 CDP, 15 AIA, 16 evidence digest, 17 TBS SHA-256, 18 CAA deadline in seconds, 19 profile, 20 URI SANs, 21 email SANs, 22 previous identity records (nullable, in URI order), optional 23 `org-order` |
| `Accounting` | 1 master usage, 2 spent interval maps by [slot, key ID, epoch], 3 retired master usage by key ID, 4 rotation sequences, 5 signed genesis, 6 latest CRLs by issuer, 7 ceremony states by slot, 8 epoch usage, 9 epoch capacity, 10 optional TKD policy. Slot keys are integers 1, 2 and 3 for root, ICA and TKD |
| `CeremonyState` | 1 active epoch (0 while inactive), 2 last test sequence, 3 optional rotation pass with target and receipt digest |
| `TestTarget` | 1 slot tag, 2 epoch, 3 optional rotation ID, 4 sequence, 5 roster root, 6 challenge, 7 key ID |
| `TestGrant` | 1 target, 2 optional test ciphertext for TKD, 3 member votes |
| `ProofBundle` | 1 height, 2 encoded finality packet, 3 ordered suffix, 4 state proofs keyed by 32-byte state key. Capped at 16 MiB |
| `Network` and `Peer` | Network keys 1 plan and 2 map by node ID. Peer keys 1 ML-DSA-65 public key, 2 ML-KEM-768 public key, 3 literal socket address |
| `Plan` | 1 chain, 2 key-slot enum, 3 ceremony ID or issuer key ID, 4 epoch, 5 monotone number, 6 hash of pinned peers, 7 ordered participants, 8 batch width (0 for DKG), 9 maximum concurrent provers (1 on loopback) |

### 6.2 State, evidence and transcripts

- The order execution entry is key 12 in the domain call and 13 in `QueuedThresholdSyscallRepr`. The receipt kind is 1 for TKD, 2 for leaf issuance, 3 for failure, 4 for CRL publication, 5 for expiry or 6 for a passed committee self-test. Kind 6 stores a 32-byte test digest at compact key 8 (domain key 15). Key 8 otherwise carries leaf DER or, for kind 4, canonical CBOR of the CRL metadata and signature. Keys 10–13 cover caller, error, refunded Gas and debited account in compact encoding. Both failure and expiry identify the account actually debited.
- The certificate record uses key 8 for the pending call. The SMT leaf discriminator is `0x03` followed by its big-endian u64 call ID. The `QTPR` registration extension, `QTCT` SMT proof and append-only CT MMB serve distinct purposes. Successful delivery activates the pending record. A cancellation keeps compact keys 7 (reason) and 8 (call ID), using SMT tag `0x04` followed by the big-endian call ID and one reason byte. Unissued serials stay reserved and never enter the public CRL. The CRL snapshot height is the signed request’s enqueue height.
- `GlobalEconomicsState` key 17 commits accounting. `THIST` uses a 32-byte record ID and value tag `0x0f`. `ReshareSession` keys 11–14 bind the rotation ID, transport keys, pair roots and versions. Pair versions use `CommitteeEpochState` key 11 and `RotationConsent` key 6. `PairVersions` commits the epoch and both maps. Evidence covers signed header conflicts, invalid share proofs, objectively disputed ciphertext openings and TKD pair commitments. A timeout alone cannot establish fraud. Allocation and locking create distinct batch history records. An MPC broadcast proof requires the finalized lock. The proof limit is 2 MiB. The evidence decoder reserves a further 384 KiB for inputs and signatures. Transaction limits also apply. An authenticated oversized proof within this envelope is a protocol violation. Incorrect ciphertext length is evidence of a failed opening only after verifying the signed commitment, path, complaint and response.
- Protocol hashing uses SHA3-256 over `RTA-THRESHOLD-21|`, a two-byte big-endian ASCII domain length, the domain and canonical CBOR. Relevant domains include `Request`, `X509Serial`, `IssuerKey`, `Authorization`, `BatchContext`, `SigningDecision`, `LockSelection`, `OpenWinner`, `ReleaseAck`, `TkdMaster`, `TkdDecision`, `TkdShareHeader`, `TkdShareInput`, `PairRoot`, `PairSession`, `TkdAggregatedReceipt` and `SlashEvent`. `COSE_Sign1` votes use context `rta-threshold-21` and external AAD derived from `IdentityVote` over version, node ID and purpose. Signed reports use `RTA-THRESHOLD-21-HEAD`. Validator peers negotiate the `RTA-P2P-VALIDATOR-V21` namespace. The local directory marker uses `ValidatorDirectory` and binds version, schema, genesis digest and validator key.
- `SignedHeader` keys 1–5 are sender, commitments, ciphertext root, proof bytes and signature. An empty byte string selects optimistic delivery. `HeaderCore` binds the batch, sender, commitments, slot root and FIPS 204 digest `μ`. A separate `SignAndShareDefense` signature covers the original header digest and proof bytes. `InvalidSigningDefense` carries keys 2 anchor, 8 signed header, 9 leaves, 10 Merkle paths and 15 defense (1 proof bytes, 2 signature).
- `MpcEquivocation` carries keys 2 locked batch anchor and 13–14 conflicting frames. Each `BroadcastFrame` uses keys 1 decision, 2 round, 3 sender, 4 payload digest and 5 signature. `SigningBroadcastPayload` hashes domain, phase and common payload. `SigningBroadcast` signs the first four frame fields. `SigningBroadcastSlash` deduplicates by chain, decision, member and account. The `MpcEvaluationKey` derivation binds both sessions and directional peer IDs.
- `TkdShareEquivocation` carries an anchor at key 2 and distinct signed claims at keys 3 and 4. Bad proofs, inconsistent masks and conflicting claims deduplicate against one `SlashEvent` for the same sender and decision.
- `InvalidTkdShareProof` uses keys 2 anchor, 11 input and 12 contribution. The derivation history record commits the `TkdShareInput` digest at key 8. Its preimage uses keys 1 session input hash, 2 scope, 3 identity, 4 ciphertext u and 5 transport key. Both invalid-share variants require an exact signed proof digest. Malformed bytes signed by the member can establish fraud. A reporter’s alteration, missing input or verifier fault cannot.
- Local vault domains `VaultNonce`, `VaultDelivery`, `RetireBundle` and `RTA-THRESHOLD-21-VAULT-MATERIAL|` separate encrypted nonce and complaint records. A response requires the recipient’s signed `CiphertextDoesNotOpen` claim and the retained ciphertext path.
- Validator channel IDs reserve 5 for resharing, 6 for signing, 7 for offline MPC and 8 for TKD. See `rta_node::signer_worker` for the steps requiring a new authorization.

Account authorities in `rta://` URIs retain their exact Base64URL spelling. The complete URI is the registry key and the TKD input.

The byte strings for the MPC handshake, echo permit, dispute frame and dispute attestation are `rta-mpc-aead-hs-v3`, `rta-mpc-echo-permit-v3`, `rta-mpc-dispute-frame-v3` and `rta-zk-dispute-attest-v4`, respectively. The signer-set digest prefix is `rta-signer-set-v3/`.

### 6.3 Local holder interface

For TKD, `active_authorization_id_hex` identifies the voting proposal. `active_decision_hex` hashes the full finalized `TkdDecision` and binds Begin, Step, Derive, Witness and Close. For `x509_sign`, `key_slot`, `issuer_threshold`, `signing_purpose` (leaf, crl or self_test) and `signing_batch` (bundle_id, batch, context_hex, lock_hex) select the next operation. Each worker independently verifies authorization.

The [issuer driver](threshold-protocol-21.md#issuer-driver) reads canonical CBOR `IssuerJob` files with keys 1 authorization ID, 2 manifest, 3 ordered slot leaves, 4 dACME evidence and 5 CRL tuples (serial bytes, UTC, reason). The encrypted stored key uses optional keys 8 for the confirmed threshold, 9 for share commitments and 10 for pair roots. The driver selects an ordered threshold subset from a sorted list of at least that many holders. The worker signs the exact directed-delivery relation. Issuer committees preserve the empty pair-root map required by signed genesis. The pair-seed dispute protocol belongs to TKD and the separate replica protocol. The [pool ceremony](threshold-protocol-21.md#pool-replenish) returns an unframed canonical `ReplenishTkdPerturbationPool` payload for `rta-cli tx replenish-tkd --cbor-file FILE --key KEY`. Its fields are epoch (84), new total capacity (85), member commitments (86) and votes (87).

`mtc-verify --save-evidence FILE` exports JSON with `serialNumber`, signed `revocationStatus`, `checkpoint` and `activeLandmarkSubtrees` for the target proof. Non-root subtrees include `consistencyProofHex`. Offline `--evidence FILE` requires local CA and cosigner pins and checks freshness. Standalone needs no checkpoint. The raw C2SP landmarks endpoint retains its text format.

Internal TKD worker jobs use positive integer CBOR keys. `PrepareSampleG` takes signers (3) and an optional batch size (7): absent or 0 prepares one slot, and values above 8 are capped at 8. Any threshold-size subset of those signers can consume a prepared slot. `WithProofBundle` wraps an inner job (13) with a driver-prefetched `ProofBundle` hint (63). Each worker still runs its own quorum head check and verifies the bundle before use, and nested wrappers are rejected. `RunTkdSampleG` takes the call (2), decision (4) and optional preparation digest (25). `Refill` takes target capacity (23) and finish flag (24). Replies use 37 for the pool payload, 38 for readiness and 39 for the optional preparation digest. For a batch, 39 names the batch: slot 0 uses that digest and slot `i > 0` uses `SHA3-256("RTA-SAMPLEG-BATCH-SLOT-V1|" ‖ digest ‖ u32_be(i))`. The sampled round field (2) is a checked u16, with big-endian cryptographic inputs. Recipient envelopes bind the ciphertext digest at key 5. The internal Mesh separates `tkd-sample-g`, `TkdPreparation`, `TkdPrepareSeed` and `RTA-MP12-PREPARE-BROADCAST|`. Pairwise fold masks use `FOLD-PRZS` under the MPC PRG domain. Epoch headers use 8 for the packed Schur share and 9 for detached storage. Derived bindings use 8 for inclusive retention height and 9 for the original Merkle path.

Worker replies include `Answer` (12 replay, 27 optional defense, 36 historical share commitments), `MpcFault` (28 anchor, 29 signed frame digests, 30 optional header and defense, 34 context, 35 optional peer error) and `Complaint` (28 anchor, 31 sender, 32 original header digest, 33 signature, 34 context). `DefenseContext` keys 1–3 carry the signing attempt, 64-byte FIPS 204 message representative and share commitments by member ID. The driver verifies both signatures with its own pinned key. Peer errors inform local scheduling only. No rejected response or low-bit opening leaves the worker.

Within one signing RPC, a verified head and its proofs can be reused for less than 600 ms while the challenge remains fresh and the durable checkpoint matches either the value at fetch or the certified head. A new action gets a new validator challenge.

`rta-signer --worker` reads a 4-byte unsigned big-endian length and a canonical CBOR `Job` from a private pipe. It replies with one framed `Reply`. Both frames have an 18 MiB payload limit. SampleG caps scalar payloads at 16 MiB across all participants per round. See `rta_node::worker_rpc` for the exact enum representation. Never publish the pipe on the network. `--mpc-peers` reads a local map of node IDs to `Peer` values. The worker rejects endpoints outside that map. Offline `--ceremony` returns a single unframed canonical `PublicOutput`. `--endorse-genesis` returns the raw member vote.

| Job | Required binding |
| --- | --- |
| `BeaconAcceptFinish` | Key 45 identifies the batch. A reconnecting driver supplies batch parameters in key 59. Key 47 carries the expected active batch ID or an explicit null if there is no active batch. The original canonical frame containing only key 45 can retry an in-memory stream, including a published batch waiting for cleanup. The worker checks the published roots, finishes cleanup and confirms the head before returning its first receipt. After a process restart, disk recovery requires key 59. |
| `ApproveTest` | Target and optional test ciphertext, with an empty votes map |
| `ApproveDerivation` | Positive call ID and exactly the epoch threshold of ordered signers |
| `Derive` / `Witness` | Call ID and `TkdDecision` digest. Witnesses also need all contributions from that exact signer set |
| `StageRotation` | Key 11 rotation ID, 12 encrypted successor vault payload. A zero ID is reserved for catching up to an already activated successor |
| `Candidate` | Key 11 staged ID, 13 canonical job bytes. Separate volatile session. Administrative jobs cannot nest |
| `ReconcileRotation` | Resolve promotion or abort from verified Current proofs. `ScopedMaintenance` carries the available epoch (key 18) and unavailable master IDs (key 87). An empty set requests a later cleanup pass |
| `BeaconIdentity` | Verify the worker epoch (key 18) before caching identity keys for this process |
| `BeaconAcceptDealer` | Dealer proof key 5 carries seven masked pad polynomials, each with `threshold` big-endian field words. The signed recipient hash includes an extra 28-byte check mask after the round pads |
| `CancelTkd` | Key 2 call ID and key 4 decision digest. Discards volatile state for this pair and preserves durable consumption |
| `CloseTkd` | Key 2 call ID, 4 exact `TkdDecision` digest. Vote to close, without deriving another share |
| `Prepare` | Held manifest, zero-based batch and ordered prospective MPC group. After reservation, only the next batch following a locally checked, finalized rejection can be prepared. The worker binds `PrepareNextBatch` to the successor `BatchContext` |
| `Signing` | Call ID, digest, dACME evidence and typed step. Allocate uses the `Authorization` digest. Evaluate and Release use `SigningDecision`. Answer uses the historical Batch record ID and the original signed complaint. Other steps including Close use `BatchContext` |
| `Discard` | Erase the process-local inventory, inbox and winner. Durable barriers survive |
| `Sweep` | Refresh finality, reclaim expired allocations and remove unassigned spare stock in certified spent ranges for the same issuer and epoch. Returns the status reply |
| `Status` | Report node, verified height and used TKD session count |

Use the signed `rotation_id` in `RTA-ZK-RESHARE-DEAL-FS-V3-KB|`, `RTA-ZK-RESHARE-ACC-FS-V3-KB|` and `RTA-RESHARE-SUBSHARE-AAD-V2|`. Disputed L2 `PQ-TKD` partial shares carry an on-demand `112 × 4,096` `KoalaBear` `TkdExtractShareAir` STARK proof envelope (`AIR_ID_TKD_EXTRACT_SHARE = 4`; `ReshareDealAir = 5`, `ReshareAccAir = 6`, `SignDisputeAir = 7`, `PairSeedDeriveAir = 8`, `FinalityAggregateAir = 9`, `BeaconShortnessAir = 10`, `TkdAnchorBatchAir = 11`).

The canonical STARK envelope uses integer CBOR keys 1 (version), 2 (AIR ID), 3 (32-byte public values digest), and 4 (FRI proof bytes). The digest is SHA3-256 of `RTA-ZK-STARK-V1-PV|`, the version and AIR ID as one byte each, the little-endian u64 public value count and the canonical little-endian u32 values. AIR IDs 4, 10 and 11 use Fast-LDE (58 queries). The other STARK AIRs use the compact profile (47 queries).

Offline encrypted delivery binds the recipient transport key and derives a key under `RTA-OFFLINE-AEAD-KEY-21|`. Fold fragments are signed and limited to 240 KiB of payload each. Slots are zero-based within a bundle of 16 (`rta_zk::threshold::SLOTS = 16`, indices `0..15`).

The bit-sliced PRSS bootstrap header retains its 36-byte length. Bytes 0–31 contain the coin commitment, 32–34 the little-endian commitment count and byte 35 the mandatory suite identifier `2`. The echo hash covers the suite. Each shared 32-byte seed keys AES-256 with counter blocks `BE128(0), BE128(1), ...`. Output lanes are little-endian. Each base-field sampling call draws 32 lanes at a time, takes five low-to-high 23-bit candidates per lane, discards values at least 8,380,417 and discards the unused tail of the last group. This internal KOS arithmetic dealing uses 32-byte seeds or explicit little-endian three-byte shares. The independent preparation streams retain ChaCha20. No suite negotiation or fallback is supported.

Active MPC encodes `Fq6` under authenticated packet domain `7`. Each `Fq6` element is exactly six big-endian three-byte coordinates in order, and canonical base-field `F_q` openings (`Prepare` PRSS shares, `deltas`, KOS sums, `delta_shares`, `mask.x`, and winning `z`) use one big-endian three-byte coordinate per value, each strictly less than 8,380,417. No other length or coordinate encoding is valid. `Prepare` uses honest-majority PRSS + Vandermonde extraction + multi-king DN07 with a batched RS degree-`<= f` check and a fixed-`alpha` MAC check (6 exchanges for the default committees and batch, also staging the release blind and degree-`2f` zero share). Winner release uses 4 exchanges with commit-and-reveal degree-`2f` verification. See the [security assumptions](research/threshold-mldsa65/paper.zh-CN.md) for the distinction between a binding commitment and faithful reconstruction. Each challenge coin's 32-byte commitment trails an earlier packet that every peer receives, and its reveal follows once the checked values are fixed: the first `Prepare` PRSS dealing packet, the last base-field opening packet of winner release, and the first KOS19 arithmetic dealing packet, where the first `f + 1` parties also put their 36-byte `(r_deg, z0_2d)` blind row ahead of it. The `Inventory` digest binds the codec domain, validated network digest, manifest and batch in that order. This change requires a coordinated peer upgrade. The format of `BindChecks` below remains independent of the MPC packet codec.

The issuer driver can request the first `Prepare` after verifying the selected allocation votes and receiving HTTP 2xx on submission. Only the masks may be prepared early. The worker still requires independent finality evidence before sending, consuming slots, locking, evaluating or opening. A failed preparation cannot be replayed against the same WAL position.

The committee domains include `CommitteeTestChallenge`, `TestTransport`, `AuthorizeCommitteeSelfTest`, `CommitteeSelfTest`, `TestPassed` and `CommitteeTestReceipt`. The signing context is `rta-committee-self-test-21` and the test scope is `sys:tkd::committee-self-test-21`. Each `BindChecks` map value is a `BindRow` digest over the node ID and a byte string of big-endian u64 coefficients in order. Offline domains include `OfflinePlan`, `OfflineRoster`, `OfflinePeer`, `OfflineDelivery`, `OfflineCiphertexts`, `PairCommit`, `PairAgreement`, `DkgSigningOutput`, `CommitteeKeys`, `CommitteeOutput`, `NoncePublic`, `Preprocessing`, `BundleStored`, `Inventory` and `InventoryDecision`. Peer traffic uses `MpcHandshake`, `MpcLink`, `MpcLinkProof`, `MpcLinkKey` and `MpcFrame`. These direct connections use the pinned roster independently of the validator channel numbers.

Current head reports are authenticated against the pinned validator, chain, challenge and action. The worker needs a distinct quorum between its durable checkpoint and a certified tip inclusive, including at least f + 1 exact tip matches. At 64 validators these counts are 43 and 22. Conflicting checkpoint digests, older reports and higher claims do not count. A verified higher certificate raises the floor even if its accompanying state proof is bad. Clients must check finality independently. Status queries read both namespaces in one archive turn.

`RotateEpoch` binds a frozen rotation ID to a proof of the replacement roster. A zero digest requests catch-up to the already active immediate successor only. `ResolveEpoch` verifies the current committee before retiring the encrypted backup or restoring it after an abort. The local resharing API accepts new private material from the holder, outside the public HTTP and supervisor message interfaces. `Allocation` is the vault AEAD associated data for per-bundle expiry records.

The CLI validates the complete `threshold order` argument list before `POST /chain/threshold/order`. It accepts one order file (`--file`, or `--cbor-file`, in JSON or CBOR) and an optional `--url`. Invalid arguments produce a local error and zero submissions. HTTP 202 acknowledges admission to the order pool.

For an anchored status check, run `rta-cli threshold status --url URL --call-id ID --chain-id CHAIN --validator-keys keys.json` with a trusted roster of 64 ML-DSA public keys. `rta-cli` verifies the finality proof, the QMDB proof and the decoded call ID in-process. A historical proof cannot attest that this is the newest status. Test committees with 4–63 keys require explicit `--dev`. Without pins, the result is marked unverified. The validator accepts `--key-seed` only with `--dev`.

## PQ-TKD explicit master compatibility

The MP12 expansion tags are `RTA-TKD-MP12-A0-SIMD-V1|`, `RTA-TKD-MP12-ABIND-SIMD-V1|` and `RTA-TKD-MP12-APAD-SIMD-V1|`. Each SHAKE256 input starts with the ASCII tag and one NUL byte, followed by the 32-byte `rho_a`, a little-endian u32 counter for ABIND only, then zero-based row and column bytes. The four FO sampling streams use `RTA-TKD-FO-CBD4-SIMD-V1|`, one NUL byte, the 32-byte coins and a lane byte from 0 through 3. Implementations must agree on these inputs even when running without SIMD.

The standalone directory returns a GLOBAL inclusion proof against the finalized state root. Verify it with `verify_tkd_legacy_key_json`, an independently pinned consensus key digest, the expected chain and K, and a minimum finalized height. Only immutable encryption material is bound by K. Resolve membership and thresholds through authenticated committee state. The direct simulator has no Protocol 21 budget. The validator summary at `/rpc/threshold/pending` includes per-order `key_id` and a nullable `tkd_budget` with counters and a state key. Verify the latter through the existing state proof endpoint.

The optional `Accounting` key 10 contains the activation height (1) and live holds (2, pending and maintenance at 1 and 2). Pending order key 16 freezes the applicable enqueue floor. StrongBeacon record key 12 carries K after activation (omitted when settled via ephemeral RLWE-PKE batch). Absence preserves the legacy encoding. `NS_TKD_KEY` (`"TKD"`) carries three disjoint sub-prefixes:
- `state_db_key("TKD", [0x00])` -> tag `0x14` + canonical CBOR `TkdDirectorySummary` (bounded `<= 16` live masters sharing genesis `rho_a`, `version`, `active_identity_key`, sorted `entries[]`);
- `state_db_key("TKD", 0x01 || K)` -> tag `0x12` + canonical CBOR `MasterBudget` (keys 1–9 for K, U, S, T, P, M, R, used-new, pending-new, plus optional key 10 `retry_pool` for pooled long-horizon UTC holds and optional key 11 `targeted_recovery` for the `ExtractOnly` recovery-sourced share of `targeted`; free capacity is derived);
- `state_db_key("TKD", 0x02 || K)` -> tag `0x13` + canonical CBOR `TkdMasterRecord` (`master_key_id`, `generation`, `purpose` incl. `Purpose::UtcLong`, `status` `Active | ExtractOnly | Retired`, `mpk`, `budget`, `activated_epoch`, `activated_height`, `anchor_commitments`, `epoch_slots_used`, `epoch_pool_capacity` (key 12, map from epoch to exclusive slot bound), `plan_id`, `authority` (key 16, L1-installed threshold and map from node ID to account and SHA3-256 auth key digest)).

`NS_BEACON` (`0x11`) additionally stores:
- `"TL2|" || K || unlock_unix_secs_be8`: key-scoped write-once `PublicTimelockKeyRecord` (`master_key_id: Some(K)`) archived via `SystemOp::ArchivePublicTimelockKey` (key 38), coexisting without collision alongside legacy `"TL|" || unlock_unix_secs_be8`;
- `"EBATCH|" || batch_id_be8`: committee-signed `BeaconPkBatchRecord` (keys 1 `manifest`, 2 `committee_signatures`, 3 `round_pks`: one packed `4,416 B` public key per round, at most `128` rounds, hashing to `manifest.batch_pk_root`) registered via `SystemOp::RegisterBeaconPkBatch` (key 39), paired with compact `4,720 B` `SystemOp::SubmitEphemeralBeaconSeed` (keys 32, 1, 40) and 1-round `SystemOp::SettleEphemeralBeaconRound` (keys 32, 15, 35, 41–44) consuming `0` MP12 master key derivations.

Multi-master lifecycle transitions use quorum-signed `SystemOp::RegisterTkdMaster` (keys 45, 46), `SystemOp::TransitionTkdMasterStatus` (keys 47, 48, 15, 46), and `SystemOp::CompleteTkdBatchHandover` (keys 49, 50, 51, 54, 55, 56 and 46). The handover digest includes the target roster root, the next epoch, the complete maps of member anchors, pair commitments and target slot counts (key 54, one positive bound per live master). Each live record advances exactly one epoch and the target must already be the active TKD committee. A lifecycle transition’s height must equal the executing block height. In wire order the handover SHA3-256 input is `RTA-TKD-BATCH-HANDOVER-V3|`, the 32-byte roster root, the four-byte big-endian chain-ID length, the chain-ID bytes, the eight-byte big-endian target epoch and the canonical CBOR tuple `(master_anchors, master_pairs, master_capacities)`. The incoming ML-DSA readiness signatures (46) use context `RTA-TKD-BATCH-HANDOVER-SIG-V2` over SHA3-256 of `RTA-TKD-HANDOVER-READINESS-V1|`, the handover digest and the canonical CBOR test-key map (56), in that order. This attests to the exact outputs. The provenance of those outputs still depends on the ceremony. The outgoing committee remains liable for its locked and unbonding stake until replacement or retirement. A member cannot claim unbonding stake during a pending handover or if a live key still names it as authority and its remaining bond falls below the signer minimum. The same authority pin prevents replacement of the registered authentication and transport keys. The outgoing committee signs the original handover digest under `RTA-TKD-HANDOVER-OUTGOING-V1` (55). `RegisterTkdMaster` and `CompleteTkdBatchHandover` need readiness signatures from every member of the target roster. Key 56 maps every live key ID that still has maintenance budget (the others may be omitted) to a `PackedTkdIdentityKeyV3` for scope `chain:<chain_id>|tkd-handover:<target_epoch>` and identity equal to the lower-case hexadecimal digest. A successful handover consumes one maintenance use per tested key. Omit `authority` on registration. L1 installs it from the committee.

A new batch covers the full roster at the committee threshold (minimum two). Manifest key 8 is the dealer transcript root. Key 9 maps every node ID to a round-ordered vector of 32-byte SHA3-256 digests of `RTA-BEACON-SHARE-IMAGE-V1| || pack(A S_i + E_i)`. The streamed worker finish reply carries the receipt signature (83) and packed images (84). The receipt signs SHA3-256 over `RTA-BEACON-ACCEPT-V1|`, the chain-bound parameter digest, big-endian node ID, batch PK root, transcript root, member share root and ordered image digests under `RTA-BEACON-ACCEPT-SIG-V1`. Each dealer appends seven independent degree-`t-1` mask evaluations per round to the sealed recipient payload. Each field element occupies four big-endian bytes. The member commits to `S || E || pad` in the existing share tree. The challenge is SHA3-256 of `RTA-BEACON-MASKED-CHECK-V1|` and the chain-bound manifest signing digest with key 10 omitted. Workers pin it in encrypted header key 14 before returning a signed check row. The sign request carries image rows (43) and pairs of fixed-length acceptance and check signatures (60). The signers verify every receipt, the degree of the check rows and the public images. The encrypted header pins the final manifest digest at key 13.

Manifest key 10 maps each member to a byte string of seven masked field elements per round in ascending round order. SHAKE256 absorbs the challenge and eight-byte big-endian round, then samples the weights using the beacon uniform polynomial sampler in S, E order for each lane. Each scalar adds the corresponding mask to the dot product modulo Q. The worker returns the row (85) and its ML-DSA signature (86) under `RTA-BEACON-CHECK-RECEIPT-V1` over SHA3-256 of the same context bytes, challenge, four-byte big-endian node ID and row. Reveal key 8 supplies the round's 28-byte pad. It enters the reveal digest after E and before the Merkle path. Incomplete batches cannot be registered. Coordinate the upgrade across validators, drivers and workers and start with fresh partitions.

The perturbation opening field `v_off_packed` concatenates the common masked syndrome and the member’s masked linear image, each six packed 30-bit polynomials. Dispute proofs use `RTA-TKD-EXTRACT-FS1-V5|` (and `RTA-TKD-EXTRACT-FS2-V3|`). The resharing envelope authenticates the common public polynomial digest under `RTA-TKD-RESHARE-DEALER-V1|` through `RTA-TKD-RESHARE-AAD-V4|`.

`DeriveTkdByKey` is an additional Simplex passkey transaction enabled only under the activated policy. Integer keys 93, 80, 81 and 94 carry K, typed scope, suffix and `TransportKeyRef`. The signing discriminator is `0x2a`, followed by the length-prefixed CBOR tuple in that order. It has no dACME witness vector. Domain callers needing fresh attestations use the legacy witness-bearing input. A public UTC or height lock with identity `public` may use `PublicDeterministic`. `Inline` carries a client TPK at key 1. `Registered` (handle at key 2) names a transport key stored on chain by `RegisterTkdTransportKey`; an unknown handle fails with `UNKNOWN_TRANSPORT_KEY`.

Two further passkey transactions serve this path with bounded state and automatic per-block expiry (`30 d = 2,592,000,000 ms` on clocked chains, or `1,296,000` blocks on clockless test snapshots). `RegisterTkdTransportKey` (key 18 `tpk`, key 151 `periods` in `1..=12`, costing `50 Gas × periods`; invalid `periods` fails with `INVALID_TKD_TPK_PERIODS`) stores or renews the key under the handle SHA3-256 over `RTA-TKD-TPK-ID-V1|`, `rho`, the big-endian u64 length of the packed polynomial and its bytes (record key 15 `expires_at_unix_ms`). Its signing discriminator is `0x32`, followed by `rho`, the length-prefixed packed polynomial and one `periods` byte. Active handles are capped at `1,024` chain-wide (`TKD_TPK_REGISTRY_FULL`) and `16` per account (`ACCOUNT_TKD_TPK_LIMIT_REACHED`); any account may renew a live handle up to `now + 12` periods (`TKD_TPK_RENEWAL_EXCEEDS_MAX_HORIZON`), transferring quota ownership to the renewing payer, and expired handles fail with `UNKNOWN_TRANSPORT_KEY`. `ReserveTkdUse` (key 93 `master_key_id`, key 150 `from_recovery` for an `ExtractOnly` master, key 151 `periods` in `1..=36`, costing `10 Gas × periods`; invalid `periods` fails with `INVALID_TKD_RESERVATION_PERIODS`) allocates one 5-attempt slot (`0..8` per `(K, sender)`, record key 16 `slots`, failing at `8` with `ACCOUNT_TKD_RESERVATION_SLOTS_FULL`). Its signing discriminator is `0x33`, followed by K, one boolean byte and one `periods` byte. After reserving, the source pool's remaining unreserved balance must stay at least its targeted total (`free >= targeted - targeted_recovery` or `recovery >= targeted_recovery`, otherwise `TKD_RESERVATION_POOL_CAP_EXCEEDED`). The sender's next private `DeriveTkdByKey` for K claims the earliest-expiring idle slot (`RegisteredHold::Targeted { slot, from_recovery }`); an order with at least one attempt deletes the slot and returns unused retries to `Recovery` (when `from_recovery` or non-`Active` `Identity`) or `Free`, while a zero-attempt order restores the slot to idle if still unexpired or deletes it and returns all five attempts to that live source pool if expired. Retiring K purges any remaining idle reservation slots in the retirement block. K₀ retains its original public transport seed and archive namespace.

For registered K, the finalized master record carries optional key 12 (epoch slot count, legacy default 64) and key 13 (pair roots under K, epoch and version 1). Offline-only records without pair roots need a certified handover before they can serve online orders. Pending entry key 17 records the immutable reservation source. A settled registered UTC delivery writes `TL2|K|secs`. If a scheduled order fails after an authorization, a `VPS|K|secs` marker charges later requests for that pulse to free capacity until archival. Each marker uses the raw 32-byte K and eight big-endian seconds after its four-byte prefix. K₀, including its legacy archive, retains its original usage and slot cursors.

Use `rta-cli tkd request-key` to send a signed asynchronous CBOR transaction to `POST /pki/tkd/derive` on the multi-host gateway. The gateway also accepts that transaction on its general `POST /chain/tx` endpoint. The local direct-sign JWS simulator serves its provisioned genesis key. For a registered key it returns HTTP 409 with `simplexOrderRequired`. The immutable roster, user authorization and new per-key pair roots appear together in the signer's finalized proof bundle. GLOBAL's optional key 38 (`frozen_beacon`) contains the active ephemeral batch, round and frozen seed-set root `(batch_id, round, seed_set_root)`, and optional key 39 (`seeded_beacon_round`) contains `(batch_id, round)` as soon as the first ephemeral seed for `latest_strong_beacon_round + 1` is buffered (open or frozen). While key 39 or key 38 points to a batch belonging to a worker's current epoch, the validator proof bundle attaches that `EBATCH|` record and outgoing-epoch members defer retirement/rotation (across startup, `Sweep`, and `ReconcileRotation`) until L1 settles or times out the round; L1 also rejects opening a brand-new unseeded round (`round_count == 0`) under a stale-epoch batch. Before releasing a share (`BeaconReveal`), a worker still authenticates key 38 and the batch member commitment. The signer worker’s `ProveRetainedDelivery` request binds an open challenge, its original derivation and its old committee at a single finalized root. A second fresh head is checked before returning the proof.

New Simplex `TkdDerived` receipts carry an optional `delivery_epoch` map at CBOR key 16 in the domain and stable receipt encodings. Keys 1–5 hold K (32-byte string), execution epoch (uint), threshold (uint), roster size (uint) and roster root (32-byte string). The digest appends K, the eight-byte big-endian epoch, single-byte threshold and roster size, and the roster root. Historical and single-host receipts omit it and keep their old digest. New receipt commitments require a coordinated pre-testnet validator upgrade. On signed Simplex with a new genesis budget policy (`TkdPolicy` key 3 set to true), StrongBeacon selects an ephemeral batch first, then an active registered MP12 Beacon master covering the round, then K₀ in a gap. `/rpc/beacon/status` reports `mp12_master_key_id` in hex or null for the ephemeral route. Registration and lifecycle changes that would switch a round after seed admission or enqueue return `BEACON_MASTER_ROUND_IN_PROGRESS`. Dedicated seeds include K at optional ciphertext key 7. Genesis seeds omit it. A live mismatch returns `BEACON_SEED_MASTER_MISMATCH`.

`threshold status --delivery-out delivery.json` exports the verified `ThresholdStatusResponse`. `tkd recover-key --delivery delivery.json` re-verifies these offline. Both require `--validator-keys`, `--chain-id` and `--call-id` supplied independently. The file does not supply validator keys or development settings. The CLI also checks K, scope, identity and the exact execution threshold. `--master-record` selects typed UTC encryption and validates status, K, purpose and final second with or without `--public-pulse`. The direct gateway accepts inline transport via the keyed JWS. Public UTC archive construction and fee settlement must both succeed.

The CLI allows up to 240 seconds for a paid derivation, including the replica exchange and settlement. It sends an `Idempotency-Key` derived from the payload and resubmits once with the same key after a connection error or `502`–`504`. `--async` submits with `Prefer: respond-async` and polls `GET /pki/tkd/derive/{requestId}`.

The CLI can export a delivered encrypted aggregate from `threshold status --call-id N --aggregate-out agg.cbor`. Verification with pinned validator keys precedes export when `--validator-keys` is supplied. The decoder checks the receipt tag, call ID and aggregate structure. Use `tkd recover-key` with the original transport secret and scope.

The external variant names in signed `TransportKeyRef` values are fixed. These canonical CBOR vectors use hexadecimal octets. Concatenate each row from left to right, repeating the octet in parentheses the indicated number of times. They cover serialization only. The zero polynomial vector is a codec fixture.

| Input | Canonical CBOR |
| --- | --- |
| PublicDeterministic | `735075626c696344657465726d696e6973746963` |
| Registered, 32 bytes of ab | `a16a52656769737465726564a1025820` (ab) × 32 |
| Inline, 32 bytes of cd and 84,480 zero bytes | `a166496e6c696e65a101a2015820` (cd) × 32 `025a00014a00` (00) × 84,480 |

The JWS payload for `POST /pki/tkd/derive` accepts the separate `KeyedTkdDeriveHttpRequest` with `master_key_id` (64 lowercase hex digits), `scope`, `identity_suffix` and `transport`, using the Rust serde representation. It cannot be mixed with legacy `transport_public_key` or `ciphertext` fields. Missing or unknown key IDs in keyed requests never select another key. The optional `?key_id=` query parameter on `/chain/timelock/utc/{secs}` and `/rpc/timelock/utc/{secs}` accepts both legacy K₀ and any registered multi-master key ID in `NS_TKD_KEY` (reading key-scoped `"TL2|"` archives). Unknown keys return 404, future instants return 425 and elapsed, unarchived instants return 404.

```cddl
tkd-envelope = {
  1 => 81,                   ; format 0x51
  2 => 1,                    ; 27-bit c + 8-bit c_v
  3 => tstr,                 ; chain_id
  4 => bstr .size 32,        ; master_key_id
  5 => any,                  ; TkdIdentityScope as in the signed request
  6 => tstr .size (1..128),  ; canonical identity
  7 => bstr .size 36544,
  8 => bstr,
  9 => bstr .size 16
}
```

Canonical CBOR starts with `a9 01 18 51`. Reject invalid scope and suffix pairs during parsing. Verified domain URIs follow the identity registry rules, including lowercase host names and case-sensitive paths. A UTC suffix may be custom. Normalize an empty UTC input to `public` before sealing and reject an empty encoded identity. Only `public` is eligible for automatic archive lookup. The time-lock CLI checks its pinned MPK, expected chain and UTC scope before reading `/chain/timelock/utc/{secs}?key_id={K}`. A failed envelope cannot be retried as a legacy ciphertext.

Hash the first six values as a canonical tuple under the Protocol 21 `TkdEnvelope` domain. Use the result in place of the MPK digest for FO coins and AEAD binding only. The identity syndrome uses the original digest. The opt-in dealerless DKG binds the authenticated plan, genesis matrix seed, epoch, threshold, pool size and ordered roster via `TkdDkgPlan`. The 17-bit suite remains disabled. See the [acceptance matrix](research/pq-tkd/README.md).
