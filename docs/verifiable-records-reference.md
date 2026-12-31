# Verifiable Records protocol reference

[简体中文](verifiable-records-reference.zh-CN.md) · [Build an application](verifiable-records.md) · [Wire format](api-reference.md#verifiable-records) · [Rust client](../sdks/rust/README.md) · [Storage architecture](storage-architecture-rfc.md)

Use this page to check a contract between writers and readers, implement a codec or configure an isolated network. For a runnable application and proof checks, start with the [developer guide](verifiable-records.md).

| Task | Reference |
|---|---|
| Define records | [Collections and blueprints](#collections-and-blueprints) · [Guards](#bounded-policies) · [Signatures](#signatures-and-replay) · [Fees](#lifecycle-fees-and-storage-bonds) · [Storage](#storage-and-reconciliation) |
| Integrate a service | [Key extraction](#guarded-key-extraction) · [Organization claims](#organization-claims-and-issuance) · [Login and recovery](#pq-auth-device-login-and-recovery) |
| Configure voting | [Stake](#stake-accounting) · [Team decisions](#transparent-team-governance) · [Protocol decisions](#protocol-governance) · [Sealed votes](#sealed-voting) |
| Operate or test | [Activation](#activation-and-compatibility) · [Interoperability](#interoperability-vector) · [Local measurements](#local-measurements) · [Verification commands](#bounded-verification) |

## Collections and blueprints

The namespace `self:<AccountId>` belongs to an account. Credential rotation keeps its namespace. The protocol reserves `sys:`. The organization registry uses two `sys:ra` tables, the identity portal uses `sys:auth-portal/releases` and protocol governance uses the fixed `sys:gov` instance. Creation uses instance and policy sequence zero. The chain allocates a nonzero, monotonically increasing instance and starts the policy sequence at 1. Every later target must match both. Recreating a deleted name invalidates the old references.

`ApplyAppBlueprint` creates 1–8 collections with up to 16 initial records. The target names the first collection. Sign the ordered manifest. Inside a draft dependency, instance zero and an absent explicit owner select a local reference. The sequence field then carries the zero-based collection index. The signed slug must match that index. Execution resolves the concrete instance and policy before persisting anything. Duplicate names, repeated initial keys, invalid references, failed guards or insufficient funds abort the entire transaction. Initial records undergo normal write or staging checks. Explicit read dependencies refer to the pre-transaction state.

The 24-object blueprint limit counts new application objects. The execution budget (`rta_core::records::execution::budget`) combines signed dependencies and actual overlay lookups, including sponsors, independent refund recipients, member and proxy rows, payments and credentials. It counts distinct keys separately in each direction. An application request can read up to 192 keys and 4 MiB and write up to 32 keys and 1 MiB. Each key costs 32 bytes in addition to the encoded value. Mutable account counters and the stake accounting header have conservative growth allowances. An over-budget plan fails before settlement.

The namespace owner controls installation and deletion of empty collections. `UpdateAppPolicy` requires an owner-funded collection (`MonotonicSeq` and `RevocableClaim` collections may update guards while non-empty, whereas `ImmutableOnce` and `TimelockStaged` collections must be empty) and increments the policy sequence. Replacing a vault sponsor leaves authority, instance and policy sequence unchanged.

### Bounded policies

A `VerifyGuard` (`rta_core::records::guard`) has 1–32 nodes in topological order. Children are distinct earlier nodes. Every node must reach the final output. Execution evaluates each once against the sequential overlay and block timestamp. Write, revoke/delete and veto have separate policies.

| Predicate family | Rule |
|---|---|
| `AllOf`, `AnyOf`, `ThresholdKOfN` | A threshold counts distinct accounts or distinct raw key digests. Its children must be direct signatures of a single family. |
| `AccountSigned`, `RawKeySigned` | Bind a pinned subject or an attribute of the current, proposed or declared record. A PQ requirement checks the actual credential. |
| `TargetExists`, `DepRecordActive`, `Not` | Physical existence includes expired records and tombstones. Negation is limited to target existence or an exact, pinned dependency. Missing declarations, wrong keys, mismatched versions and wrong schemas cannot satisfy negation. |
| `CallerMatches`, `OwnsVerifiedIdentity` | Check the sender or an active, unexpired registry binding. At most two identity checks per graph. |
| `AttrCompare` | Compare typed values. Order and bit masks require unsigned integers. A dependency attribute must be guarded by its active-record check on every successful branch that uses it. |
| `WallClockWindow`, `MaxRecordTtlMs`, `EnforceSchema` | Check an inclusive BFT time window, lifetime, schema ID and ordered attribute kinds. A zero maximum TTL requires a permanent write. |

Declare at most four distinct formal state keys in slot order with matching collection references. Each dependency slot has at most one binding node in a graph. Only a positive dependency may follow the policy of a fixed instance by explicitly setting the guard’s expected policy sequence to zero. The signed read reference still contains the exact current sequence. An undeclared positive branch evaluates false. An absent record requires a pinned key to prove which slot was read.

### Signatures and replay

The sender signs the full request using the normal passkey transaction. The projection includes the read keys and up to eight account and eight raw-key claims, each signer list strictly increasing. Auxiliary signatures use ML-DSA-65. Networks with PQ-Auth enabled also support RP-bound ES256 and hybrid assertions for account credentials. Execution rechecks credential bindings after earlier same-block rotations. `RecordRequest::access_set` describes the keys known from the request. Policies can additionally resolve identity and certificate keys, and settlement resolves refund accounts from touched rows.

The canonical transaction commits all state inputs, including bodies, claims, the fee limit and version checks. Only transient signature material and raw witness keys move into the [detached witness](merkle-tree-blocks.md). Finality-authenticated replay may skip those cryptographic operations. It repeats the guards, accounting and state transitions.

### dMsg example

The [Rust example](../sdks/rust/src/dmsg.rs) installs two generic vault-backed collections. A permanent `handles` row uses a lowercase ASCII key, owner account and padded Xid. Creation requires application and owner signatures. Case changes and transfers require current and proposed owners. One signature suffices for a single subject. No direct deletion guard is supplied.

A `devices` key concatenates the 12-byte Xid and 32-byte device ID. A new device requires the application, the account owner and a raw ML-DSA-65 proof of possession. The full public key stays in the canonical body. The device witness can be pruned. Only the current owner can revoke a device. The client regenerates the record from the body and checks the key, owner, role, capabilities, Xid prefix and SHA-256 signing-key digest. Revocation cannot erase already delivered secrets.

## Lifecycle, fees and storage bonds

`ImmutableOnce` forbids overwriting an occupied formal slot. `MonotonicSeq` checks the current sequence, with zero for a first write. `RevocableClaim` reserves space and Gas for a tombstone (include a per-device or per-claim suffix in the key so a 30+7 day tombstone does not freeze a bare `AccountId`). `TimelockStaged` keeps a single candidate slot separate from the formal record; its ID is `(height << 16) | accepted_ordinal`, bound to the record key, base sequence, instance and policy, and a candidate cannot overwrite another candidate (restrict `write_guard` on shared keys or namespace keys per submitter).

| Action | Execution fee in Gas | Effect |
|---|---:|---|
| `CreateAppCollection` or `ApplyAppBlueprint` | 5 per collection plus initial writes | Lock descriptors and requested vault funds |
| `PutAppRecord` or `StageAppRecord` | 2 + rounded-up payload KiB + declared dependency count | Write a formal record or stage a candidate |
| `ManageCollectionBond`, `ReplaceSponsor`, `UpdateAppPolicy` | 1 | Change free balance, replace sponsor or update an empty collection |
| `ActivateStagedAppRecord` | 1 | Check time, ID and base, then atomically replace the formal slot |
| `RevokeAppRecord`, `VetoStagedAppRecord` | 0 | Revoke a live claim or veto a named candidate before activation |
| `DeleteOrSweepAppRecord`, `SweepStagedAppRecord`, `DeleteAppCollection` | 0 | Remove an eligible record or an empty collection with zero vault balance |

The signed `max_debit_gas` bounds execution fees plus the sender’s net new lock. A later release cannot pay that transaction’s fee. Invalid transactions consume no nonce, fee, sequence or instance. The vault sponsor alone can deposit or withdraw free funds. A replacement requires the namespace owner and the incoming sponsor to authorize the exact old sponsor and total liability. The incoming account pays from transferable minted Gas. The outgoing account receives the full amount in received Gas. No records are scanned or rewritten.

Revocation clears the body, retains attributes and releases excess collateral. An occupied tombstone cannot be overwritten. Earliest cleanup is the later of expiry and 30 days after revocation. An ordinary expired row becomes eligible one millisecond after expiry. For seven days only the payer or an authorized administrator may sweep it. Afterwards anyone may trigger cleanup. Refunds always return to their original payer or vault. Direct deletion of a live non-revocable record requires an explicit guard. A pending candidate prevents deletion. Expired candidates use a separate background sweep with the exact candidate ID.

The proposer reserves room for 32 urgent transactions, including necessary nonce prefixes and witness bytes, before filling ordinary capacity. Unused capacity is reusable. More than 32 urgent transactions may fit. The separate limit of 32 background maintenance transactions is enforced during block execution. Certificate revocation stays prepaid and free. These rules provide no guaranteed time to inclusion.

## Storage and reconciliation

`APPC` has value tag `0x15`. Both `APPR` slots use `0x16`. The key prefix is the encoded owner and a big-endian u16 length followed by the slug bytes. Append the slot byte and a big-endian u16 length followed by the record key for APPR. An account owner is byte 1 followed by its 16 bytes. The system owner key codec reserves byte 2 followed by a length-prefixed authority slug. Slugs match `[a-z0-9][a-z0-9_-]{0,31}`. Keys contain 1–128 bytes. Hash under the standard state domain. Each record carries its own preimage and instance. The complete tagged value is limited to 4,096 bytes. The attributes occupy at most eight slots and 512 encoded bytes.

The price calculation omits bond fields. A separate size check includes the full descriptor with the widest counters and the largest encoding of any split of available and allocated vault Gas. Creation, policy changes and top-ups must pass that check so that a zero balance becoming positive cannot prevent a free revocation, veto or refund. This prototype pins the price per collection, including subsequent writes at that instance.

The state registry now has **22 namespaces and 25 value tags** (`0x01..=0x19`; `TPK` shares `0x11`, and the governed `DACME` roster uses `0x19`). `TKD` still uses `0x12`, `0x13` and `0x14`. A collection wrapper has a single field, `1 = spec`. The two record wrappers use keys 1–6 for owner, slug, slot, record key, the matching payload below and instance ID. The slot byte must agree with the payload and hashed key.

| Payload | Canonical map keys |
|---|---|
| `AppCollectionSpec` | 1 version, 2 owner, 3 slug, 4 mutation mode, 5 bond mode, 6 available vault, 7 sponsor, 8 max bytes, 9 write guard, 10 revoke/delete guard, 11 veto guard, 12 optional derivation read guard, 13 descriptor bond, 14 occupied slots, 15 module binding, 16 member slot, 17 active weight, 18 instance, 19 policy sequence, 20 allocated vault, 21 fixed organization template digest, 22 pinned bytes per Gas |
| `AppStateRecord` | 1 schema, 2 sequence, 3 status (`Active` or `Revoked`), 4 timestamp, 5 height, 6 accepted ordinal, 7 expiry, 8 attributes, 9 body, 10 bond, 11 payer, 12 revocable flag (omit false), 13 optional module role, 14 pinned bytes per Gas |
| `StagedRecordCandidate` | 1 candidate ID, 2 base sequence, 3 schema, 4 expiry, 5 attributes, 6 body, 7 earliest execution time, 8 proposer, 9 bond, 10 payer, 11 base policy sequence, 12 pinned bytes per Gas |

Omit the default storage rate, zero vault balances, zero bonds and a zero formal ordinal. Omit the payer for vault-backed rows. Count each occupied slot, even after expiry. Timestamps use BFT milliseconds. An expiry of zero is permanent. A positive expiry includes its last millisecond. An expired row cannot satisfy a dependency.

For each object, charge `ceil((B + 128) / R)`, doubled for permanent live records and permanent candidates. R defaults to 128 bytes per Gas and is fixed at collection creation, even when protocol governance changes the rate for new collections. B counts the tag and canonical wrapper after omitting the bond fields. The descriptor reserves the widest record count. A candidate also covers the maximum activated size. A vault moves Gas between available and allocated balances. Independent records charge their writer directly. Self-funded fees and locks consume received Gas first. Refunds enter received Gas. Locks never count as consumption. Only liquid supply contributes to overhang pressure.

On recovery, check key preimages, canonical bytes, instances, both slot counts, the candidate base and per-vault allocations before publishing state. Reconcile each payer and verify that the sum of spendable and locked balances equals total Gas. A verified canonical block retains all state inputs when the detached signatures are pruned. Replaying it recomputes the original state and header commitments.

## Guarded key extraction

An application can keep encrypted documents off chain and grant access through public records. For example, a membership row has an account in attribute 0 and the team name `team` in attribute 1. An `AllOf` guard checks `DepRecordActive`, `CallerMatches` against attribute 0 and `TkdSubIdPrefixAttr` against attribute 1. With `/` as delimiter, that member may request `team/report`. Neither `teams/report` nor `team` matches. Revocation stops future releases that require the grant. **Anyone who already recovered the identity key can still open ciphertexts under that identity.** Use a new identity and re-encrypt when changing access to future data.

### Pin the application and master

1. Install `tkd_read_guard` in a blueprint or update the policy of an empty owner-funded collection. A missing guard denies extraction. Pin the complete reference in `AppStateGuarded`. The scope is `chain:<chain_id>|app:self:<AccountId>:<slug>:<instance>:<policy>`. Both numbers are positive decimal integers without leading zeros. Recreating a collection or changing its policy changes the scope. Plan data migration before replacing either reference.
2. For new writes, authenticate the registered `Purpose::Identity` master and the directory selecting it as active under the same finalized root. Set a minimum acceptable height. Keep the complete `TkdEnvelope`, including format, suite, chain, master ID, scope and sub-identity. During rotation, use the original key for extraction. An `ExtractOnly` master accepts extraction strictly before its sunset height. A retired master rejects new orders. Rewrap and verify recovery before sunset.
3. Sign `DeriveTkdByKey` with the original master, a private `Inline` transport public key and up to four distinct formal APPR state keys in slot order. Retain the transport secret locally. Use the signed Simplex endpoint. Synchronous gateway JWS extraction, registered transport references and public transport mode are unavailable for this scope. A missing directory never selects the genesis key automatically.

The [Rust client](../sdks/rust/README.md) provides `seal_app` and `app_order`. The [wire contract](api-reference.md#verifiable-records) specifies the signing inputs. With the CLI, authenticate a master via `tkd verify-key --app-use encrypt`, saving both `--out` and `--record-out`. Supply these pinned files to `tkd encrypt --envelope --scope-app self:<AccountId>:<slug>:<instance>:<policy>`. For extraction, verify the original key with `--app-use extract` and pass `--app-envelope` and any `--app-read-deps` to `tkd request-key`.

### Evaluate the read guard

The shared evaluator (`rta_core::records::derivation`) uses the original caller, sub-identity, BFT timestamp and authenticated state. A read guard has at most 32 nodes and two identity lookups. Each declared slot needs an exact instance, policy and collection. Every branch that reads an attribute or key component must establish that the corresponding formal record is active. Signed-account predicates, raw signatures, signature thresholds, target records, TTL constraints and write schemas are excluded. `CallerMatches` compares the caller with a subject. `OwnsVerifiedIdentity` additionally checks the bound registration and certificate.

`TkdSubIdPrefixKey` compares the first component of the sub-identity with the first component of a delimited, printable ASCII record key. The attribute variant compares with the entire `ShortAscii` value. Separators are single bytes from `._:/@+-`. Both sides of a split must be nonempty. A verified exclusion can establish absence of a pinned record. An omitted proof cannot.

### Follow a paid order

| Stage | Required evidence |
|---|---|
| Release | Admission and each attempt check the sequential block state. Workers check a fresh certified head for approval, sampling and share generation. The order, master, collection descriptors, records, identities and certificates must verify at one root. Revocation, expiry or a stale version can stop release after admission. |
| Receipt | Before returning its share, a holder persists its session binding and private dispute inputs. `Witness` uses the current order and the holder’s durable binding for the same decision, epoch, session, slot, output and opening. After restart it reloads that binding. Deleting the collection cannot invalidate a bound output. Settlement still requires a finalized quorum receipt. |
| Dispute | `ProveRetainedDelivery` and `ProveRetainedDeliveryAuto` use `NS_THRESHOLD_HISTORY` delivery and derivation anchors, original inputs, roster and retained evidence. A deleted application table need not be restored. The pending-order `ProveDisputedDerivation` path cannot substitute for a historical anchor. |

A private order prepays 50 Gas. Success consumes the prepayment. At expiry the actual payer recovers the remainder after retaining the larger of the enqueue fee (normally 5 Gas) and 10 Gas per authorized attempt. A single holder’s WAL record cannot settle an order. Retries use fresh sessions. A challenge follows the separate adjudication rules. Holders retain evidence through the last possible response, including the 1,800-block challenge window and 300-block response window. [Threshold protocol](threshold-protocol-21.md) and [PQ-TKD](pq-tkd.md) describe the underlying delivery protocol.

## Organization claims and issuance

Organization issuance is an opt-in Simplex test profile. A registration authority (RA) checks documents off chain and co-signs a time-limited public claim with the subscriber. Each certificate request still requires a current grant, subscriber authorization and separate domain validation. Keep the dossier and private transport keys off chain. Publish only the intended subject fields and the SHA3-256 digest of the complete encrypted envelope.

### Genesis registry and fixed template

On an unsealed height-zero snapshot, enable records, policies and guarded extraction in [that order](#activation-and-compatibility) and call `snapshot.schedule_records_q3(height, sponsor, revokers, &authorities, &auditors)?`. The height must be at or after activation of guarded extraction. Before signing genesis, fund the sponsor and enable PQ lock for five distinct revokers, the RA operators and auditors. Genesis locks the sponsor’s existing Gas for both descriptors and all initial records. Genesis has no default authorities. Subsequent admissions require protocol governance.

| Genesis collection | Fixed reference | Authorization |
|---|---|---|
| `sys:ra/accreditations` | Instance 1, policy 1 | The RA slug identifies its operator, tier mask, global flag, authorized countries and audit references. A restricted grant must cover both the organization and registration countries. |
| `sys:ra/audit-access` | Instance 2, policy 1 | Keyed by `<ra_slug>:<auditor>`. A named identity master may release `<ra_slug>/<dossier_id>` to that auditor under `chain:<chain_id>|app:sys:ra:audit-access:2:1`. |

Without protocol governance these tables allow only free revocation signed by three of the five designated accounts. Protocol governance adds sponsor deposits, reviewed RA admission and council revocation. The two grants are independent. Revoking issuance authority leaves historical dossiers and independent auditor access intact.

An RA selects `OrgTemplate` at `CreateAppCollection` for an empty `org-claims` table under its own account. The kernel fixes `RevocableClaim`, `CollectionVault`, the accreditation reference, both guards and their template digest. An ordinary collection with the same name cannot acquire that marker via a blueprint or policy update. To replace the template, clear eligible records and tombstones, withdraw the remaining vault balance, recreate the table and collect new signatures.

A write requires the RA’s ML-DSA-65 signature and consent from a distinct subscriber. Read slot 0 pins the RA grant. Attributes hold the subscriber, one tier bit, two uppercase country bytes and the dossier digest. The body is canonical CBOR for `VerifiedOrgSubjectDn`. Reuse lasts at most 397 days. Either party can revoke the claim for zero Gas. Existing certificates still require separate `RevokeCert` and CRL processing.

### From claim to threshold signature

1. Use [`rta-cli`](user-guide.md#8-advanced-governance-organization--multi-host-workflows) to prepare and co-sign on separate machines. Once finalized, fetch the public accreditation and claim proofs. Verify chain, trust anchor, minimum height and a common block header. Sign the RA identity, both exact collection references, key, claim sequence, tier and record digest. The digest distinguishes a replacement after sweeping a key even if the sequence restarts.
2. `organization_request_from_csr` verifies PKCS#10 proof of possession, extracts the key and SANs and checks the CN. Only the verified claim supplies organization fields. Each DNS name, including a URI’s DNS authority, needs an independent dACME quorum and current CAA evidence. DNS-free code signing and agent orders must bind a subscriber-owned `rta://` URI or an exact claimed `urn:lei:` URI. An empty CN selects the first canonical SAN. The caller sets the signed `max_gas`. `rta-cli` and `LocalClient::organization_order` use the live next-block quote, so a price that rises before inclusion is refused.
3. Admission reads the sequential block overlay. Holders verify three inclusions under one current certified root, covering the accreditation APPR, fixed-template APPC and claim APPR. Signed genesis pins the system collection versions. Each holder checks scope, authority, price and registration and independently rebuilds the TBS. Missing or mixed proofs, stale versions, expiry or revocation prevent signing. Pending orders that lose authorization refund the actual payer.

| Tier bit | Test profile | Usage and constraints |
|---|---|---|
| 1 | `ov-tls-7d`, `ov-tls-45d`, `ov-tls-90d` | TLS server. The ledger also accepts OV dual TLS with DNS. |
| 2 | `ev-tls-7d`, `ev-tls-45d` | Only `serverAuth`. Registration number, business category and registration country are mandatory. |
| 4 | `ov-code-signing` | 90 days, only `codeSigning`. |
| 8 | `vlei-agent-mtls` | 45 days, dual TLS. The ledger also supports client TLS. Genesis must grant this bit and specify `GLEIF-QVI-2.0`. An LEI is mandatory. |

Orders prepay 80 Gas for 7 or 45 days and 120 Gas for 90 days. Backdate `notBefore` by 300 seconds. Set `notAfter` to the earlier of `notBefore + days × 86400 − 1` and the claim expiry in whole seconds. Reject less than one remaining hour from issue time. Clamping preserves the price of the requested tier.

Submit signed transactions to `POST /chain/tx`. The standalone ACME direct issuer omits these profiles and returns 409 for organization requests. Public Track A MTC issuance stays independent. Policy OIDs and LEI checks in these fixtures do not confer public trust, accreditation or external audit status.

**ACME compatibility.** Use the signed Simplex flow above. ACME Profiles discovery remains off. Before advertising any of the seven names, the adapter must bind the authenticated account to an exact claim revision, validate every domain, accept the CSR, recheck the authorities at signing, expose order and certificate status, and settle or refund the same payer. The [ACME regression](../scripts/e2e_acme_client.py) checks all names and `orgClaim` for explicit refusal without creating a fallback TLS order.

## PQ-Auth device login and recovery

PQ-Auth is an opt-in test profile. It requires guarded key extraction and works with or without the organization registry. Before sealing height zero call `snapshot.schedule_records_q4(first, sponsor, publishers, "https://id.example.test")?` after the other schedules. Use five distinct PQ-locked accounts. The sponsor locks the priced descriptor plus 128 existing Gas for the release vault. Clients must obtain the schedule and a fresh consensus pin independently of the portal.

### Authenticate a device

The assertion verifier (`rta_core::records::webauthn`) implements a narrow [WebAuthn assertion profile](https://www.w3.org/TR/webauthn-3/#sctn-verifying-assertion). Genesis commits SHA-256 of the canonical primary HTTPS origin and its exact DNS hostname as RP ID (`schedule_records_q4`), or a federated multi-origin allowlist via `schedule_records_q4_federated` supporting up to `8` (`MAX_FEDERATED_PORTAL_ORIGINS`) combined additional WebAuthn Related Origins (`https://...`) and native mobile Passkey origins (`android:apk-key-hash:<base64url-32B>` and `ios:bundle-id:<reverse-dns>`). Protocol governance (`G2` `SystemGovAction::UpdatePortalOrigins`, 72-hour timelock) can update or clear the extra federated allowlist post-genesis while the primary HTTPS origin remains pinned. Origin matching includes any non-default port; cross-origin frames and authenticator extension data remain unsupported. The client signs a transaction-specific challenge with user presence and verification. Account nonces and role-specific challenges prevent reuse. UV alone does not establish that a biometric was used.

- Existing unbound ES256 and ML-DSA-65 credentials keep their COSE signing path. An RP-bound ES256 credential requires an assertion. A locked account cannot use classical credentials.
- Private algorithm `-65570` binds a compressed 33-byte P-256 key, 1,952-byte ML-DSA-65 key and 32-byte RP digest in that order. Registration, addition, replacement and use require both signatures. No account may repeat a component. The hybrid credential can remain as the last PQ key. Standard ACME cannot use these device assertions.
- A user with a working device can add a new one. A roaming authenticator must satisfy the full policy. If a required capability such as PRF is unavailable, choose another enrolled device or recover explicitly.

### Lose every device

| Signed action | Gas | Effect |
| --- | ---: | --- |
| `SetGuardianRecovery` | 1 | Select a different registered account, pin a policy, or clear both. Reconfiguration cancels pending work, clears the freeze and advances the key epoch when PQ-Auth is active. |
| `StageAccountRecovery` | 2 | The guardian or policy signers authorize a single replacement set of 1–4 keys with proofs of possession. The block timestamp starts a 48-hour delay. |
| `VetoAccountRecovery` | 0 | The owner cancels the exact request before maturity. A new request must wait seven days unless the owner reconfigures. |
| `ExecuteAccountRecovery` | 1 | Any funded sender can settle the named request at or after maturity. The ledger rechecks the target epoch, guardian, policy and PQ lock, replaces all keys and increments the epoch. |

A policy reference (`rta_core::records::recovery`) pins the owner's APPC key, instance and policy sequence. Recovery uses the write guard restricted to pinned accounts or raw digests and positive signature combinations. The target cannot count as a guardian. Neither transaction sender predicates nor record-dependent conditions are available. Policy changes and collection recreation invalidate the pin. Rebind explicitly. Rotation or revocation invalidates a pending replacement. Later transactions in the same block resolve primary and auxiliary credentials against the new state, including during pruned replay.

### Synchronize and price a vault

For billion-user deployments (`RFC-005`), accounts default to the **zero-table inline anchor path**: `BatchRegisterAccounts` (`1..=32` accounts per transaction, item key `8` for optional `inline_pq_auth_anchor`, detached `batch_initial_pops`, optional 1-hop `initial_received_gas` funded from the sender's `minted_gas`, costing `1 + N + anchor_count` Gas) and `SetInlinePqAuthAnchor` (key `152`, `1 Gas`) commit a compact `InlinePqAuthAnchor` (`~78–110 B` without hints, up to `2` printable ASCII hints `<= 96 B` each) directly on `AccountState` (key `6` in `NS_ACCT`) with zero `APPC`/`APPR` descriptors and zero storage bond locks (`Vault::resolve_root_prefer_inline`). When per-site Level 2 anchors or legacy collection layouts are needed, create `self:<owner>/pq-auth-vault` with `MonotonicSeq`, `RecordCreatorPayer` and the owner guard, and pin the instance returned by a finalized proof. Use the [Rust SDK](../sdks/rust/src/pq_auth/vault.rs) to seal a fresh 96-byte root containing a master seed, blind salt and subject secret. A Level 2 site uses an independent random 32-byte seed. Its anchor is `site:g<generation>:<blind-tag-hex>`. The root contains no site list. Preserve the site configuration, persona and epoch separately.

1. Select an authenticated Active identity master (`Purpose::Identity` or consistent-prefix `Purpose::IdentitySharded` routed by the leading `1..=10` bits of `AccountId`) and seal with `AccountPrivate { owner }`. Use suffix `pq-auth/vault-v1/g<generation>` or `pq-auth/site/g<generation>/<blind-tag-hex>`. Preserve the original header and SHA3-256 of the whole canonical envelope.
2. Mode 0 keeps the envelope off chain with up to two opaque hints of 128 UTF-8 bytes each (or up to two `<= 96 B` printable ASCII hints on `InlinePqAuthAnchor`) and an independent backup, and is required on public networks. For custom isolated development networks use `Vault::publish_local_chunks` to select Mode 1 explicitly. Its 16 on-chain chunks and manifest bind the generation, full digest and zero-based index, requiring sequence 1, one instance and a common finalized head across reads.
3. **Zero-chain proximity sync (`PQ-CTAP-Sync`) and sharded `PQ-TKD` fallback**: When a logged-in device is nearby, the new device generates a one-time `ML-KEM-768` (`rta-pqsync://v1/...`) QR/BLE pairing request (`sdks/{rust,ts,swift}`), and the existing device encapsulates and seals the 96-byte root payload under `HKDF-SHA512` (salt `"RTA-PQAUTH-SYNC-SALT-V1|..."`, info `"RTA-PQAUTH-SYNC-V1"`, AAD `"RTA-PQAUTH-SYNC-AAD-V1|..."`) + `ChaCha20-Poly1305` with **`0 Gas` and `0` L2 MPC calls** (followed by an optional `1-Gas` `RotateOrAddPasskey`). Only when all enrolled devices are unavailable does the client verify the anchor and submit `DeriveTkdByKey` (`50 Gas`) to the matching identity shard (cross-shard requests fail with `TKD_SHARD_ROUTE_MISMATCH`; integrations can select low-RTT same-region replicas via `TkdShardAffinityPolicy`). When an identity master enters `ExtractOnly`, any already-unlocked device calls `Vault::reseal_if_extract_only` to re-seal locally offline (`0` L2 extractions) and commit `SetInlinePqAuthAnchor` (`1 Gas`) before sunset. Old K0 ciphertext requires the explicit legacy reader and migration. Never infer a master from a digest.
4. **Dual-bucket block isolation & sharded onboarding**: All transactions share the 32,000 Gas block limit. Threshold orders also share a ceiling of 256 admissions per block, with up to 64 X.509 orders and 16 extractions per identity shard across active and previous generations. A portal can distribute onboarding across up to 256 ordinary accounts using `ShardedOnboardingPool`. As batches finalize, the SDK keeps Gas and RTA reserved for outstanding nonces. Use `Vault { chain, owner, instance, generation }.quote(records, height, now, liquid, register, extractions)` (or `quote_at_rate(..., bytes_per_gas)`) when estimating collection-backed storage. Single `RegisterAccount` adds 1 Gas and a successful ordinary extraction costs 50 Gas. The owner can burn RTA or receive an explicit transfer. No welcome credit is assumed.

Derive with UTF-8 text, fixed-width big-endian integers and the raw 16-byte account ID. Encode blind tags in lowercase hex. The HKDF arguments are input material, salt, context and output length. Feed the selected 32-byte output to deterministic ML-DSA-65 key generation.

```text
P = origin || "|" || u32be(persona)
S = P || "|" || u64be(site_epoch)
blind = HMAC-SHA256(blind_salt, "RTA-PQAUTH-BLIND-V1|" || S)
sub = base64url_no_pad(HMAC-SHA256(subject_secret, "RTA-PQAUTH-SUB-V2|" || P))
salt1 = "RTA-PQAUTH-L1-SALT-V1|" || chain || "|" || account[16] || u64be(generation)
seed1 = HKDF-SHA512(master_seed, salt1, "RTA-PQAUTH-SITE-L1-V1|" || S, 32)
salt2 = "RTA-PQAUTH-L2-SALT-V1|" || chain
seed2 = HKDF-SHA512(independent_site_seed, salt2, "RTA-PQAUTH-SITE-L2-V1|" || origin, 32)
```

### Verify the portal and the site

Read `sys:auth-portal/releases/current` with the [dual-slot proof](verifiable-records.md#independent-verification). The fixed instance is 1 without the organization registry and 3 with it, always policy 1. Three publishers stage an ordered asset manifest. One publisher may veto during the 24-hour window. Activation is a separate transaction. `Q4Schedule::verify_release` requires a fresh, pinned Active formal row, minimum release sequence, exact asset paths and SHA-256 hashes. A candidate never replaces the last formal release by itself. First installation and verifier updates still depend on trusted distribution.

The [site verifier](../sdks/rust/src/pq_auth/delegation.rs) checks the signed origin, chain, subject, generation, independent session key and a five-minute one-shot challenge. Delegations last at most eight hours. Keeping the subject secret stabilizes `sub` across generations. A new public key needs an old-key link or a previously enabled independent review. Resetting the subject secret changes the subject. A manifest proof cannot establish site ownership. A site that implements account-linked recovery needs prior binding, explicit consent and fresh authorization. Revealing an AccountId can link sites. Already-issued tokens remain the site's responsibility.

[Browser login](../sdks/ts/README.md) defaults to a full-page [authorization code flow](https://openid.net/specs/openid-connect-core-1_0.html#AuthRequest) with [S256 PKCE](https://www.rfc-editor.org/rfc/rfc7636). The RP server retains state, nonce and verifier, matches the entire registered callback, exchanges a one-time code and validates a verified token's issuer and audience. A popup is optional. [COOP](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Cross-Origin-Opener-Policy#opening_with_window.open) can sever the opener. Only a matching origin, window and state may deliver a code. The SDK falls back to full-page navigation without changing isolation headers.

Run `rta-cli pq-auth vectors` against the [public fixture](../sdks/pq-auth-vectors.json). Rust, UniFFI and the browser worker derive both ML-DSA public key digests. [Swift](../sdks/swift/README.md) independently verifies the blind tag, subject and both HKDF outputs. JS buffer clearing is best effort. The test worker and local OIDC components require trusted application code and independent authentication in a deployment.

## Stake accounting

Per-source stake accounting, lazy `Q64.64` F1 reward indices, active-committee `SIGNER_POOL` gating, and cliff/linear vesting lockups are active natively from genesis block 0 across all chains, preparing historical mature balances for stake-weighted voting while keeping application records, guarded key extraction, organization claims, and device login opt-in.

### Ownership, timing & vesting

[Account key `12` (`stake`)](api-reference.md#g0-stake-accounting) holds the authoritative `AccountStakeState` (`None` whenever an account holds zero active/cooling stake, zero inbound/outbound delegations, zero active L2 committee status, and zero unclaimed whole-unit rewards). Inbound delegations are never double-counted in supply and delegated principal is never slashed. Active L1 validator roster members (`beacon_l1_validators`) participate in `Gas` price voting using `l1_self_bond_urta + min(inbound_delegated_urta, 20 × l1_self_bond_urta)` (requiring a `>= 66.67%` eligible-stake quorum), and L2 signer eligibility uses `l2_signer_bond_urta`. Bonding L2 stake does not register a signer.

Optional [account key `13` (`vesting`)](api-reference.md#g0-stake-accounting) holds `VestingSchedule { initial_locked_urta, start_unix_ms, cliff_unix_ms, end_unix_ms }`. Locked principal can freely stake, delegate, redelegate, and unbond, and newly claimed staking rewards sit above `unvested_floor(now_ms)` and are spendable immediately. Every outbound debit (`TransferRta`, `BurnRtaForGas`, account-registration funding, gateway/EAB burns, governance `AccountTreasurySpend`) enforces `post_tx_own_total >= unvested_floor(now_ms)` (`VESTING_LOCKED`). Consensus slashing clamps `initial_locked_urta` down to remaining `own_total_urta`, and any outbound debit at `now >= end_unix_ms` auto-clears `vesting = None`.

System bonds and signed bonds enter the warmup ring on the executing block’s UTC day. While a gateway journal awaits sealing, `pending_system` records the opening validator weight and remaining new bond after slashes so both fee and transaction blocks settle elapsed rewards against opening positions before switching weights.

| Signed action | Effect |
| --- | --- |
| `BondStake` / `InitiateUnbond` | Add L1 self-bond or start its 14-day cooldown (active L1 validators retain at least `min(governed minimum, current bond)` and must satisfy `20 × self_bond >= inbound_delegated` after unbonding and on roster reentry). |
| `BondL2SignerStake` / `InitiateL2Unbond` | Add L2 signer collateral (rejected while jailed) or start its 28-day cooldown (active committee/reshare/master signers maintain `>= min(gov_min_l2_bond, current_bond)` until rotated out). |
| `DelegateStake` / `UndelegateStake` | Deposit into the single delegation row for an active L1 roster validator (enforcing signed `max_commission_bps` and blended `locked_commission_urta`), or start a 14-day cooldown. |
| `RedelegateStake` | Move delegated stake instantly to another active L1 roster validator (enforcing signed `max_commission_bps`) while preserving original deposit dates in `WarmupRing16`. |
| `ClaimUnbonded` | Collect released tranches, respecting outstanding beacon obligations and the L2 handover reserve. |

Each staking action costs `1 Gas`. `AccountStakeState` holds up to eight cooling tranches (`MAX_UNBOND_TRANCHES = 8`). Same-source tranches merge strictly within the same UTC day bucket (or 1-day block bucket on clockless test fixtures), taking the later deadline on each axis. Unbonds on subsequent days leave earlier deadlines unchanged. Each L2 tranche can cover a handover shortfall for up to one day after its own deadline. Full slots reject a distinct tranche atomically (`UNBOND_SLOTS_FULL`). Each live delegation edge is a single `DelegatedStake` row (`{ amount_urta, warmup, locked_commission_urta }`): existing `locked_commission_urta` is immune to validator commission hikes and ratchets down whenever the delegator tops up after a commission cut. Round the new deposit’s commission down. Round the whole position’s ceiling and the commission retained after a partial withdrawal up to the nearest `uRTA`, subject to the protocol cap. Physical BFT wall-clock milliseconds govern release (`unlock_height` is used only on clockless test snapshots). L1 penalties debit `l1_self_bond_urta` and `L1ValidatorSelf` cooling tranches; threshold L2 penalties debit `l2_signer_bond_urta` and `L2SignerSelf` cooling tranches (latest-unlocking tranches slashed first).

### Reward reconciliation, active L1 roster binding & workload-capped `SIGNER_POOL`

The 35% `VALIDATOR_POOL` weights active L1 roster validators (`!l1_roster_inactive`) by `l1_self_bond_urta + inbound_commission_weight_urta`, while delegators always earn `outbound_delegated_urta - outbound_commission_deduction_urta` (non-roster accounts earn `0` on self-bond and inbound commission). The `SIGNER_POOL` mints `floor((raw_40%) × min(active_l2_workload_units, target_l2_workload_units) / target_l2_workload_units)` per slot (default `target_l2_workload_units = 160`) and weights each active, unjailed, non-suspended committee member (`l2_missed_duties < 2`) by `min(l2_signer_bond_urta, 5 × min_l2_bond) × l2_workload_units` (`Root = 1`, `Ica = 2`, `Tkd = 3`). Clearing missed-duty strikes via `RegisterL2Signer` requires a beacon-bound `ML-DSA-65` `liveness_sig` under `auth_pk`. Valid responses clear strikes on submission. Closing a dispute records only missed responses. After a change to the L2 minimum bond, all serving seats use the new weight cap from the next block. Catch-up blocks update supply and apply the archive (`2%`), treasury (`10%`), and insurance (`5%`) watermark caps one slot at a time.

Each pool maintains an independent `Q64.64` index (`F1Pool`). For inflow `r`, release `min(carry, max(r, holders))`. With zero weight, add all inflow to `carry` and leave the index unchanged. Otherwise divide `((r + release) × 2^64 + division_remainder)` by total weight, add the quotient to `index`, and retain the remainder (for example, `1 uRTA` over weight `3` advances `index` by `6,148,914,691,236,517,205` and retains `1` scaled unit).

Old weights are settled before changing positions: elapsed emissions credit opening weights, and mutated accounts resume from the new index while retaining sub-micro fractional credits across position changes and claims. Only `ClaimStakingRewards` transfers whole `uRTA` out of the pools. When an account's active stake, cooling tranches, delegations, active committee status, and whole-unit earned rewards all reach zero, any sub-micro fractional dust is recycled back into `F1Pool.division_remainder` (carrying whole units into `carry_urta`) and `AccountState.stake` collapses cleanly back to `None`. Snapshot restore verifies exact `Q64.64` scaled reserves across all accounts and pool remainders.

### Historical balances

Accepted stake-weighted proposals open observation windows. A window starts immediately before the specified accepted transaction (zero-based index). A filtered transaction consumes no ordinal. At UTC day `d = floor(timestamp_ms / 86,400,000)`, principal deposited on day `s` matures at `s + 8`. Each source retains 16 daily slots. Removing principal consumes the source dates newest first and applies those exact dates to its aggregates.

Before the first change or day rotation, save principal and mature weight for the affected self, edge, inbound and global objects. A new edge has a frozen zero. Deletion leaves its checkpoint until expiry. `stake_at` falls back to the live object only when it has not changed. For example, a mature edge of 100 reduced by 30 still contributes 100 to the earlier window and 70 to the next one. The global mature denominator is fixed on opening.

At most 16 windows including cleanup backlog are retained (with four windows and 16,384 checkpoint rows reserved exclusively for `sys:gov`, and at most two concurrent windows per team governance instance), each lasting at most seven days. Teams cannot open windows once 49,152 rows are indexed. For `sys:gov` the limit is 65,536, and even then it can open windows while its own hold fewer than 16,384 rows. Existing windows keep recording withdrawals and slashes. Expired rows are inaccessible immediately and drained by window ID, up to 64 per block. The QMDB test (`rta_node::storage_engine::tests::g0`) verifies both the updated edge and its checkpoint after restart. These bounded fixtures do not establish network-wide voting capacity.

The encoding and cleanup fixture (`rta_core::stake::tests`) uses 16 wide day and amount pairs on a single `DelegatedStake` row (`<= 4,096` bytes). Sixteen windows over 11 objects yield 176 checkpoints totaling 9,376 tagged value bytes, excluding keys and database overhead. Three blocks remove 64, 64 and 48 rows after expiry.

## Transparent team governance

A team can authorize votes over its own namespace. To enable voting, call `snapshot.schedule_records_g1(first)?` after enabling collection policies and before sealing genesis. Fixed committees and permanent member tables work without stake accounting. Native voting uses the [stake ledger](#stake-accounting) available from genesis. System governance, sealed ballots, credential handovers and decryption grants require additional configuration. Liquid-token voting locks are unavailable.

### Installation and authority

The namespace owner signs `InstallAppModule`. An installation named `dao` creates three [application collections](#storage-and-reconciliation) in the same transaction. All derived names must fit 32 bytes, so the instance slug can use up to 22 bytes. The config APPC instance identifies the installation. Proposal and ballot descriptors use the next two consecutive IDs. Reinstallation allocates new IDs.

| Table | Keys and funding |
| --- | --- |
| `dao-config` | `active` stores rules, original grant and counters. The owner funds the descriptor and the configuration row. Its policy sequence identifies the rules in force. |
| `dao-proposals` | A big-endian u64 starting at 1. Each proposer pays for the reserved record and separately escrows a proposal deposit. |
| `dao-ballots` | Immutable public votes plus one module-maintained proxy aggregate per participating validator and proposal. The installation’s `vault_bond_gas` funds this table. |

Ordinary record writes and policy changes cannot alter these tables. Use `ManageCollectionBond` to replenish free vault Gas. The sponsor can withdraw free config and ballot funds once all open proposals have closed. Budget enough for concurrent ballots. A depleted vault must be replenished before it can accept further votes. The owner’s installation fixes the maximum permission mask, allowed target instances (up to 16), per-proposal spending ceiling and minimum delay. An update requires a vote, exclusive access while outstanding and a new policy sequence when executed. Fixed weights can change between votes. Switching source types or replacing a bound roster requires a new installation.

| Permission | Authorized effect |
| ---: | --- |
| 1 | Record a signal with a memo digest. The scope string stays empty. |
| 2 | Put, stage, revoke or delete on an explicitly listed business collection. Preserve sequence, mode, delay, size and tombstone retention checks. |
| 4 | Replace guards on an allowed collection (`MonotonicSeq` and `RevocableClaim` may be non-empty; other modes must be empty), advancing its policy sequence. A derivation guard requires guarded extraction to be active. |
| 8 | Pay a non-reserved recipient from the team’s liquid RTA up to the authorized limit, after at least 48 hours. |

Both proposal submission and dispatch check the action and the target’s current instance and policy. Only owner-funded descriptors in the same namespace qualify. Fixed templates, voting rosters and module tables are excluded. A policy change invalidates a pending business operation. An explicit config vote can refresh the policy reference within the original grant. Fund the config vault before proposing a larger configuration. An executor who creates a creator-funded business record pays its storage lock under the signed debit limit.

### Electorates and votes

A window starts immediately before the accepted submission at `(height, zero-based ordinal)` and ends at the exclusive BFT millisecond deadline. The proposer guard and optional team veto guard use the signed request projection. At submission `TargetNew` contains the proposed record. At veto `TargetCurrent` is the live proposal and `TargetNew` is its cancelled form. Each ballot binds the config generation, proposal ID and canonical action digest. Public votes use `Yes`, `No`, `Abstain` or `NoWithVeto`. Each voter can exercise each eligible role and snapshot edge once.

- **Fixed committee.** Assign positive integer weights to 1–64 registered non-reserved accounts. Sum once at submission.
- **Permanent roster.** Create a dedicated `MonotonicSeq` table with a weight slot 0–7. Bind it while empty to a single module. Only the team owner may add, change or remove a member through a versioned module command. Keys are raw 16-byte account IDs. Weights are positive u64 values. No TTL, staged rows or revocations are permitted. Changes update the descriptor total atomically and are forbidden until the last concurrent ballot window closes. The member’s update must strictly precede proposal creation, including within one block. Keep service access on a separate table.
- **Mature L1 stake.** Open a stake checkpoint window in the submission overlay. Pin global mature weight and the original self, inbound and delegation objects. The validator’s counted weight is `min(self + inbound − overrides, floor(global × 15 / 100))`. An independent delegator uses the old validator’s edge, including after a withdrawal or move. If the validator already voted, debit its bucket by the **difference of the capped amounts**. Credit the delegator’s choice with the full old edge. With global weight 260, self 20 and inbound 100, a validator initially counts 39. An override of 100 reduces that vote to 20 and adds 100 to the independent choice. The reverse order yields the same tally. A later proposal after withdrawal of 30 sees 70 on that edge.

Fixed and roster voting lasts one hour to 30 days. Native voting requires a positive duration of at most seven days. Turnout includes abstentions. Approval and veto use non-abstaining weight. All three thresholds are inclusive integer basis-point tests evaluated by cross multiplication. Zero decisive weight fails. Reaching both quorum and the veto threshold rejects the proposal and forfeits its deposit; early cancellation via `VetoOrCancelGovernanceProposal` before voting (or sealed reveal) closes refunds the deposit without forfeiture.

### Closing and reconciliation

```text
ActiveVoting (1) ── failed quorum, approval or veto threshold ──> Rejected (5)
       │
       ├── passed, delay remains ──> PassedTimelock (3) ──> Executed (4)
       └── team veto or expired execution window ──────────> Cancelled (6)
```

Each transition requires a signed transaction. Anyone may close after voting ends. A passing proposal can execute directly at unlock. Before unlock the veto guard can cancel it for zero Gas. Execution expires seven days after unlock. A stale action can then be closed without dispatch. A vote that updates the configuration blocks other submissions until closed.

`SubmitGovernanceProposal` reserves the widest legal encodings for subsequent voting and closure. The 4,096-byte limit includes the outer APPR, five indexed attributes, action, counters, timestamps and bond. A body that fits the target by itself can exceed the proposal limit. Ballots reserve growth of the proxy slot. In the `dao-proposals` signaling fixture, widening the sequence, counters, tally buckets and update coordinates produces a 480-byte tagged row. The reserved storage bond stays at 10 Gas for this example. Fees, storage locks and proposal escrow are distinct. The signed debit limit covers the sender’s fee and new locks. A normal close refunds the original deposit in `received_gas`. Forfeiture counts as Gas consumed exactly once. Total Gas equals spendable balances plus storage locks plus governance locks.

After the voting deadline, prune terminal ballots in batches of up to 16 exact keys. Removing the last row normally removes the proposal and refunds its storage payer. A live decrypt grant retains its proposal and storage bond even with no ballots. An empty batch removes a terminal proposal with no ballots. If execution staged a business candidate, activate, veto or sweep that candidate before pruning the proposal. Release free module vault funds, remove roster members and prune all outstanding rows before uninstall. Uninstall detaches the empty roster and refunds module descriptors and the final configuration atomically. The roster remains independently funded.

Use the [wire contract](api-reference.md#g1-transparent-governance) and [CLI guide](user-guide.md#g1-team-voting) for commands and proof inputs. The execution tests (`rta_core::tests::records::g1`) cover replay, rejection and escrow. The QMDB test (`rta_node::storage_engine::tests::g0`) verifies the proposal, ballot and historical edge against the same finalized state after restart.

## Protocol governance

Protocol governance is an opt-in test profile. Configure collection policies and team voting on an unsealed genesis. Schedule guarded extraction, organization claims and PQ-Auth as needed, then call `snapshot.schedule_records_g2(height, sponsor, reviewer, council, ballot_vault)?`. Use PQ-locked accounts for the sponsor, five distinct council members and an independent reviewer outside that council. The sponsor may be a council member. The sponsor funds descriptors, the active config, the initial council and operator index, the ballot budget and 96 Gas of free capacity in each auxiliary vault. Insufficient funds fail the operation.

The protocol instance `sys:gov/core` has six consecutive collection IDs. Read `config/active`, `proposals/<id_be64>`, `ballots/<key>`, `committee-mandates/<slot>`, `upgrade-plan/active` and `security-council/active` through the [application proof API](api-reference.md#g2-protocol-governance). The first three reuse team vote accounting and transparent ballots. Submit a `GovernanceAction::System` against the precise config generation. A team permission mask cannot select a protocol action. A proposer funds the proposal row separately from its deposit. The sponsor can top up the ballot vault. Governance cannot overwrite counters, sponsors or arbitrary descriptors.

| Decision | Deposit in Gas | L1 quorum | Yes | Veto must be below | Voting and delay |
| --- | ---: | ---: | ---: | ---: | --- |
| Parameters, disbursement, resume | 200 | 33.4% | >50% | 33.4% | 5 days + 48 hours |
| Authorities, rosters, mandates | 1,000 | 40% | ≥66.7% | 33.4% | 7 days + 72 hours |
| Upgrade | 2,000 | 50% | ≥66.7% | 25% | 7 days, then both activation conditions |
| Council hotfix | 0 | 40% | ≥66.7% | 33.4% | 24 hours, then ≥24 hours of preparation |

L1 uses mature stake and the same proxy cap as team votes. Abstentions count for participation only. L2 votes on ordinary upgrades in a separate chamber. Each distinct eligible active signer in the serving committees gets one frozen seat. At least 66.7% of **all** frozen seats must vote yes. Two of three fall short. A protocol proposal has a seven-day execution window after unlock. Anyone can request settlement. A veto threshold burns the deposit once. Other outcomes return it once to the proposer's received Gas. Sealed voting requires separate activation.

**Controls and handovers**

- Gas target adjustments are bounded to `[50%, 200%]` (at most halved or doubled) per execution, and unsealed genesis snapshots may configure the initial target via `set_target_gas_per_window` and pin both minimum bonds via `set_genesis_min_bonds`. An active validator or signer can unbond down to `min(governed minimum, current bond)`, and new roster or committee members must meet the minimum. Governed storage rates (`32..=1,024` bytes per Gas, initial `128`) apply live to all subsequent writes and staged records across existing and new user collections (tombstones preserve the row's original rate so emergency revocations are never blocked). `UpdateProtocolParams` can also adjust `treasury_pool_bps` (`0..=1,000`), `min_l1_validator_bond_urta` (`10..=1,000,000 RTA`), `min_l2_signer_bond_urta` (`100..=1,000,000 RTA`), and `target_l2_workload_units` (`16..=1,600`, default `160`). Use `quote_owner_inserts_at_rate` or the Rust vault's `quote_at_rate` and set a signed debit cap. Beacon window or L1 roster changes require an idle round. Treasury, insurance, and archive pool disbursements require a funded source, a registered non-system recipient and a report digest.
- Root, ICA and RA admission require an explicit positive review **before** unlock. The reviewer records one decision. For a new RA accreditation, fund the existing RA vault and use the exact descriptor, a new operator and slug, valid attributes, canonical body and future expiry. Each operator has a permanent index. The allowlisted collection-management action is limited to an empty `sys:gov/bulletins` table. Its write and deletion guards govern publication through signed record writes. The six protocol tables remain protected. PQ-Auth portal publishing stays under its own guards.
- Mandates last from one to fourteen days. A mandate binds the proposal, config generation, slot, source epoch, target members and threshold. Starting resharing requires the existing old and joining votes and binds one rotation ID. Signers verify the descriptor and formal row against the same certified root during rotation and self-test. Activation rechecks the mandate and existing self-test evidence and consumes the mandate in the epoch transition. Ordinary certificate issuance needs no mandate proof.
- Propose the digest of a canonical dACME public-key map. After execution, deliver the entire map within the approved one-to-seven-day interval. Each DNS name requires a quorum under the new distinct keys, for example nine of thirteen. A roster change starts a new draw at the effective height even inside a 32-block bucket. Earlier sampled challenges retain their original draw and still require current keys and quorum. Old cached signature checks become unusable immediately. The complete map enters the permanent transaction and the global state commitment.
- A team may opt into bit 16 at installation with PQ-Auth enabled and at least 72 hours of delay. Approve a digest of one to four fresh credentials, then deliver the exact list within one to seven days. Each key proves possession over the signed transaction and its index. The list survives witness pruning. The credential epoch, PQ lock and subkeys are checked again. In both handovers the next transaction in the same block sees the replacement. Failed delivery preserves the original state. Close expired tickets explicitly with `ExecuteGovernanceProposal`.
- A scoped `SignalingOrDecryptGrant` requires a team veto guard and guarded key extraction. A guarded read on another collection of that team must name the formal proposals table and proposal schema, an active named master, the approved caller and a suffix of the form `prefix/item`. The signer checks the executed proposal again before release. A zero-Gas cancellation can prevent a future release. Previously delivered keys cannot be recalled. Execution creates a standing grant until explicit cancellation. The original veto guard is recorded on submission. Even after a config change, submit cancellation against the current config reference and original proposal digest, satisfying the saved guard. After cancellation prune any remaining ballots or submit an empty prune to refund the row exactly once before uninstall.

**Upgrades and emergencies**

Three of five current council members can revoke an RA, pause new derivations, cancel a pending upgrade before its activation block or propose a hotfix. Resuming requires a Class 1 decision. The council cannot transfer funds or change prices by emergency signature.

Submission checks the earliest possible execution height, at least one block after submission. Execution checks the actual height and time again. Faster production can exhaust the margin. An ordinary plan needs at least 302,400 further heights **and** seven days of BFT time after execution. A hotfix needs a later height and at least a day. Verify the platform binary with pinned finality and a recent minimum height before deployment. The hash check provides no independent audit or assurance of build reproducibility.

Mode 0 switches on the first block satisfying both bounds. The supported optional flag `exact-team-deposit` requires future team proposals to deposit exactly the configured minimum. Mode 1 rejects incompatible candidates with `G2_UPGRADE_REQUIRED`. A speculative timestamp alone never stops a process. When even the earliest possible child of the durable parent must halt, the validator syncs HeadMeta and exits with code 75. Restart checks that same boundary. If a candidate jumps across the time bound while an earlier timestamp is still admissible, the old validator refuses that candidate and may require operator intervention. Install the verified compatible software separately.

## Sealed voting

Sealed voting delays publication of vote choices. The voter, role, weight, delegations, proposal and mirror locations remain public. Anyone who obtains the envelope and the public timelock key can read its contents, even if nobody submits an opening. A voter can disclose their own choice earlier. The scheme provides neither anonymity nor receipt-freeness.

On an isolated clocked chain, call `snapshot.schedule_records_g3(first, mirrors)?` after configuring protocol governance and before sealing genesis. Keep it off unless the operators have tested independent storage, readback, outage reporting, public extraction and the shared reveal budget. The three distinct PQ-locked mirror accounts must be separate from the reviewer and the council. Account IDs alone cannot establish operational independence. These are prototype defaults. No existing chain or module opts in automatically.

Choose a mode **per proposal**. Class 2 and ordinary Class 3 proposals can use sealed voting. Teams must enable `allow_sealed_ballots` at installation. Transparent proposals still work. Class 1 and emergency hotfixes remain transparent. The mode cannot change in flight.

### Submission and custody

1. Submit a reservation with an active, directory-listed UTC master K, its exact cutoff second, a maximum number of ballots and a 24–48 hour reveal period. Select the last authorized pulse at or before the nominal deadline. It must be on the 600-second grid and satisfy the master's own pulse rules. The resulting interval must still meet the voting duration limits. In particular, never round a native proposal past seven days. For an upgrade include archive wait and reveal time when choosing its activation bounds.
2. The proposer locks the ordinary deposit plus **50 Gas** for one public extraction. The proposal pins chain, namespace and generation, policy, action, master ID and MPK digest, cutoff, payer, mirror roster, capacity and maximum retention. The retained-until time includes the full archive wait, reveal period, timelock and seven-day execution window.
3. During `[start, end)` encrypt the canonical ballot opening using the named `TkdEnvelope` for `TimeLockUnixSec(end/1000)` and `public`. Use a fresh 32-byte random salt. The commitment binds the full vote key including voter, chamber, role and snapshot validator. The [wire reference](api-reference.md#g3-sealed-voting) defines the exact encoding.
4. Two different registered mirrors other than the voter must co-sign the same transaction. Each stores and checks the complete envelope at `<mirror account>/<lowercase SHA3-256>.cbor` before signing. The ticket commits its digest, byte length, operators and retention deadline. The detached receipt signatures use the record account signature context. The ticket and subsequent opening survive witness pruning. The envelope stays off chain. Periodically run [mirror readback](user-guide.md#g3-sealed-voting) on each host. A receipt cannot guarantee future availability or a valid plaintext.

### Extraction, reveal and settlement

At the cutoff, look up exactly `timelock_utc_key_scoped_state_key(K, end_secs)`. The proposer can redeem the reservation with `RequestGovernancePulse` after proving absence. The ordinary named public derivation consumes the reserved Gas in the same savepoint. Failed admission leaves the reserve intact. The chain reuses the usual in-flight checks and retry budget. Anyone may also submit a self-funded named public request. The proposer receives unused extraction Gas back at closure. No automatic pulse is generated. Neither a K0 archive nor a different K at the same second qualifies.

| Event | Deterministic outcome |
| --- | --- |
| No valid archive before `end + 24h` | An explicit execute transaction cancels and refunds the proposal. A later archive cannot reopen it. |
| Timely archive at A | Open at `max(end, A)`. The first reveal or explicit opening transition records status 2. The reveal interval excludes its end. |
| Valid opening by any account | Check the pending ballot, choice and salt against the commitment in the finalized admission view and again in execution order. Credit once at zero Gas. An invalid or missing envelope leaves just that ballot unopened. |
| Reveal end | Reuse the frozen quorum denominator, original chamber rules and team voting proxy cap. Only opened votes count. A committed delegation stays subtracted even when unopened. Start the delay at reveal end. Explicit execution settles the deposit once. |
| Proposal-wide mirror loss | Before the applicable deadline all three mirrors and three of the five current council members attest the same nonzero evidence digest and proposal reference. This urgent transaction cancels and refunds. Local fetch errors have no automatic ledger effect. |

For example, a cutoff at 10:00 UTC with an archive at 11:15 and a 24-hour reveal period closes at 11:15 the following day. A 72-hour timelock starts then. A validator with 30 units and an independently committed delegation of 10 can reveal at most `min(20, cap)`, even when that delegator never opens.

### Shared capacity

All namespaces together can reserve 4,096 votes and 32 MiB of reveal transactions (with 1,024 slots reserved for `sys:gov`, and each team governance instance limited to one concurrent capacity-reserving sealed proposal of at most 512 votes and a seven-day voting window), charged at 8,192 bytes per slot until explicit closure or cancellation. The proposer selects emergency nonce prefixes first. Reveals take at most 24 of the 32 maintenance slots per block, leaving eight available to other maintenance. A reservation cannot force inclusion or prevent censorship.

The ledger measures the first full UTC half-day starting strictly after opening. It must contain at least `ceil(4096/24) = 171` finalized blocks. The ledger retains 128 completed half-days. Submission requires the reveal period, timelock and seven-day execution window to fit within 64 days. This permits a 40-day timelock. An observed shortfall cancels and refunds. Evidence expiry alone never establishes a shortfall. The 171-block floor measures nominal block availability only. Measure inclusion, refunds, queue depth and latency separately before deployment. If a mirror cannot sign an outage report, normal archive, reveal and expiry rules continue to apply.

For a sealed business write the earliest possible dispatch starts at the aligned UTC pulse plus the reveal duration and delay. A staged candidate adds its own delay. A finite TTL must end strictly later. Execution rechecks the actual time.

## Activation and compatibility

Application features are off by default. On an isolated chain, configure the initial `ChainLedgerSnapshot` before committing genesis. All replicas must agree on every activation height. The standalone registry may already have Root and ICA certificate heights. The following calls enable owner-only records, custom policies and guarded extraction at the first block after the initial height.

```rust
let first = snapshot.height.checked_add(1).ok_or("height overflow")?;
snapshot.schedule_records(first)?;
snapshot.schedule_records_q1(first)?;
snapshot.schedule_records_q2(first, false)?;
```

The [release digest example](../sdks/rust/examples/release_digest.rs) only needs the first call. The second enables policies, blueprints, transfers and lifecycle rules. The third enables guarded extraction. Each activation height must be at least that of its prerequisite. Omit the trailing calls for features you do not need. Passing `false` restricts application orders to registered masters. K0 compatibility requires both an explicit `true` and an active genesis `TkdPolicy`. The schedule is immutable after genesis. With protocol governance disabled, Track A issuance, staking, rewards and committee selection remain independent of application rows.

An unextended snapshot decodes with zero locked Gas, the entire existing supply liquid and no application rows. Zero account locks, missing schedules, empty row lists, collapsed extensions (`stake`, `vesting`, `recovery`, `validator_consensus`), and absent auxiliary signatures are omitted on encoding. The development gateway enforces the current storage schema on its outer files. To exercise a new schema, use a fresh isolated data directory and retain any older directory's keys, WAL, and snapshot together as a set.

## Interoperability vector

Use chain ID `q0`, sender `2^64` encoded in 16 big-endian bytes, credential `k` and nonce 1. Create collection `a` with `MonotonicSeq`, `RecordCreatorPayer`, no initial vault, no dependencies or extra signers and an 8 Gas limit. The 104-byte canonical request yields transaction ID `adcd497763b7453a9b7a446752564eeba7e56f539948347afdff1e6eed9e7425`. The descriptor uses 159 bytes. Its 165-byte pricing projection costs 3 Gas in addition to the 5 Gas fee. The test vectors (`rta_core::tests::records`) include the exact bytes and a `TransferGas` transaction (`88b11f6c23e36253cfd4c7a681531c9c9cc0be592651b449221479796120b72c`).

For a second vector use the same sender, credential and nonce on chain `q2`. Compare `AccountPrivate` for that sender with `chain:q2|app:self:AAAAAAAAAAEAAAAAAAAAAA:docs:2:1`. Use sub-identity `team/doc` and the codec-only transport fixture with 32 bytes of `cd` followed by 84,480 zero bytes. The named master ID is 32 bytes of `55`. The sole application dependency is 32 bytes of `44`. The private scope has no dependencies. The transaction IDs below exercise both signing formats.

| Scope | Input | Transaction ID |
|---|---|---|
| `AccountPrivate` | K0 | `4c9ad99abed12ec6717a8f3d478c0a514fad47a80e9a4fbc47d683e18213f6a2` |
| `AccountPrivate` | `ByKey` | `293889ce82ece52064ff079d46f2bb0e7a9cb3a76a9147c838f5a7697dca1d6d` |
| `AppStateGuarded` | K0 | `ff6c0e872e1c9b9d7889829c5a9e047646f71bb1eea6551859a6c74b2ed1ea50` |
| `AppStateGuarded` | `ByKey` | `e72b322eeddac4490ee5f0e6c66471a28f5f970051233ea5af425f384e138013` |

For these vectors the canonical transaction entry, excluding detached witnesses, grows from 84,626 to 84,685 bytes on K0 and from 84,676 to 84,735 bytes on a named key. The application reference and one dependency add 59 bytes in this example. The inline transport key dominates the payload. Capacity planning should account for both transaction bytes and the remaining attempts per master.

## Local measurements

The [local HTTP test](../sdks/rust/tests/dmsg.rs) published a manifest and 16 real ciphertext chunks. One run completed all four batches without a retry. The first read established a baseline and a producer then sealed up to 24 empty blocks. The verified responses spanned heights 4–6. The separate validator and gateway test (`rta_node::validator_rpc`) checked the 35 distinct QMDB paths for one descriptor and 17 dual-slot queries. These are functional checks on loopback, with no throughput guarantee.

The genesis-key fixture (`rta_core::tests::records`) and registered-key fixture (`bft_clock_and_beacon`) use private transport and hold at most one pending order per scenario. Requests include pre-admission rejections. The two named-key rows branch from the same authorized snapshot. They test different outcomes and cannot be summed to estimate throughput.

| Master and scenario | Requests | Queued | Delivered | Refunds | Gas returned |
|---|---:|---:|---:|---:|---:|
| K0 direct, expiry after revocation | 8 | 1 | 0 | 1 | 45 |
| K0 sponsored, expiry before authorization | 2 | 1 | 0 | 1 | 45 |
| Named identity, delivery after deletion | 1 | 1 | 1 | 0 | 0 |
| Named identity, interrupted after one authorization | 1 | 1 | 0 | 1 | 40 |

One [isolated gateway exercise](../sdks/rust/tests/dmsg.rs) on an Apple M1 Pro with 16 GiB of RAM used the test profile and two Rayon threads. The process included the client, gateway and simulated replicas. Manual block production advanced 11 blocks over 4,410 ms of anchored time after account funding, with no fixed block interval. Peak process RSS was 76.8 MiB (macOS `/usr/bin/time -l`). This single functional sample does not establish production throughput.

Each row samples one standalone proof. B denotes bytes. Path bytes include values or exclusion evidence. Response bodies include the shared finality material and exclude HTTP headers. Time covers two loopback HTTP reads, decoding, comparison and one offline verification.

| Case | Collection B | Formal B | Staged B | CBOR B | JSON B | Time ms |
|---|---:|---:|---:|---:|---:|---:|
| Unregistered handle | 664 | 314 | 200 | 71770 | 143563 | 5.97 |
| Active device | 714 | 4000 | 390 | 75689 | 151399 | 6.48 |
| Revoked device | 713 | 540 | 390 | 72236 | 144493 | 6.35 |
| Candidate only | 453 | 200 | 383 | 71629 | 143281 | 6.36 |
| Formal and candidate | 453 | 367 | 375 | 71781 | 143583 | 5.98 |

The complete tagged device value used 3,757 B and its tombstone used 297 B. One successful submission each for registration, transfer, device enrollment and revocation took 165.2, 169.3, 185.4, 175.1 ms respectively. Replaying 11 pruned blocks took 5.93 ms. Rebuilding from exported entries took 7.21 ms. Both include the full state root recomputation that the test profile checks the incremental root against. The rebuild time excludes database open and disk reads.

### PQ-Auth fixture

The [SDK test](../sdks/rust/tests/pq_auth.rs) starts with no subsidy. The mode 0 fixture uses two one-byte hints, instance 2, generation 7 and the chain `rta-test`. Its APPC and manifest APPR occupy 171 and 361 bytes. The pricing projections are 177 and 359 bytes. The corresponding locks are 3 and 8 Gas. With 8 Gas in fees, an existing account needs **19 Gas**.

Mode 1 with two 128-byte hints requires 88 Gas for execution and 687 for locks. Registration and one extraction bring the sample total to 826 Gas. Adding 100 independently anchored sites and pricing 101 extractions without registration gives 7,525 Gas. The largest tagged record is 2,532 bytes. These are fixture values. Use the planner for each publication.

On local HTTPS, Chromium, Firefox and WebKit each completed nine full-page and nine popup-requested sessions. With the portal at `unsafe-none`, the RP at `unsafe-none` or `same-origin-allow-popups` received a message. Seven other combinations per browser fell back to full-page. The tests use local tokens and synthetic PRF input. They do not establish physical authenticator or mobile browser support.

## Bounded verification

Run each command separately. The storage fixture uses an in-process deterministic test runtime with a small committee.

```bash
CARGO_BUILD_JOBS=2 RAYON_NUM_THREADS=2 cargo check --locked --workspace --all-targets
CARGO_BUILD_JOBS=2 RAYON_NUM_THREADS=2 cargo nextest run --locked -p rta-core -p rta-cli -p rta-node --lib --bin rta-cli --test-threads=1 -E 'test(g0_) | test(g1_)'
CARGO_BUILD_JOBS=2 RAYON_NUM_THREADS=2 cargo nextest run --locked -p rta-core --lib --test bft_clock_and_beacon -E 'test(records) | test(multi_master_directory_lifecycle)'
CARGO_BUILD_JOBS=2 RAYON_NUM_THREADS=2 cargo nextest run --locked -p rta-cli records
CARGO_BUILD_JOBS=2 RAYON_NUM_THREADS=2 cargo nextest run --locked -p rta-node --lib -E 'test(records) | test(validator_rpc_serves_verifiable_state_and_mmb_proofs)'
CARGO_BUILD_JOBS=2 RAYON_NUM_THREADS=2 cargo nextest run --locked -p rta-records --test dmsg --success-output=immediate
CARGO_BUILD_JOBS=2 RAYON_NUM_THREADS=2 cargo nextest run --locked -p rta-records --features mobile --lib --test pq_auth --test-threads=1 -E 'test(records_q4)'
RTA_Q3_CERT_DIR="$(mktemp -d)"
export RTA_Q3_CERT_DIR
CARGO_BUILD_JOBS=2 RAYON_NUM_THREADS=2 cargo nextest run --locked -p rta-core --lib records_q3_signed_orders
python3 -B scripts/verify_openssl.py --records-dir "$RTA_Q3_CERT_DIR"
```

The external check signs actual queued TBS bytes with fixture keys and checks the chain, DER string types, SANs, EKUs, policy OIDs, LEI and validity. It does not run a production signing committee.
