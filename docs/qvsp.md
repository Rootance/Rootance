# QVSP · Verifiable application state and policy primitives

[简体中文](qvsp.zh-CN.md) · [Wire format](api-reference.md#qvsp) · [Rust client](../sdks/rust/README.md) · [Storage](storage-architecture-rfc.md)

QVSP lets applications agree on a small set of public facts. A collection defines who may change a record. A signed transaction supplies an exact version, the proposed data and the evidence the policy requires. A reader can verify the resulting record against a finalized block without trusting the HTTP server.

Consider a username transfer. The current owner authorizes the change and the new owner accepts it. The application signs only first registrations. The ledger checks both owners’ credentials, sequence and attributes. A client verifies finality and the record, then checks that the displayed name and the 12-byte user identifier match the authenticated key and attributes. Messages, files and provider credentials stay off chain. **Record contents are public**, including historical canonical transactions after the current record is deleted.

## From a request to a verified read

```mermaid
flowchart LR
    A["Client signs request"] --> B["Verify sender and declared signers"]
    B --> C["Read exact versions and evaluate policy"]
    C --> D["Settle fee, bonds and rows atomically"]
    D --> E["Commit one state root"]
    E --> F["Prove collection and both slots"]
    F --> G["Verify finality, state and application body"]
```

### Collections and references

The namespace `self:<AccountId>` belongs to an account. Credential rotation keeps its namespace. The system prefix `sys:` is reserved. Creation uses instance and policy sequence zero. The chain allocates a nonzero, monotonically increasing instance and starts the policy sequence at 1. Every later target must match both. Recreating a deleted name invalidates the old references.

`ApplyAppBlueprint` creates 1–8 collections with up to 16 initial records. The target names the first collection. Sign the ordered manifest. Inside a draft dependency, instance zero and an absent explicit owner select a local reference. The sequence field then carries the zero-based collection index. The signed slug must match that index. Execution resolves the concrete instance and policy before persisting anything. Duplicate names, repeated initial keys, invalid references, failed guards or insufficient funds abort the entire transaction. Initial records undergo normal write or staging checks. Explicit read dependencies refer to the pre-transaction state.

The namespace owner controls installation and deletion of empty collections. For this implementation, `UpdateAppPolicy` requires an empty collection funded by that owner. It increments the policy sequence. Replacing a vault sponsor leaves authority, instance and policy sequence unchanged.

### Bounded policies

A [VerifyGuard](../crates/qtn-core/src/qvsp/guard.rs) has 1–32 nodes in topological order. Children are distinct earlier nodes. Every node must reach the final output. Execution evaluates each once against the sequential overlay and block timestamp. Write, revoke/delete and veto have separate policies.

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

The sender signs the full request using the normal passkey transaction. The projection includes the read keys and up to eight account and eight raw-key claims, each signer list strictly increasing. The current extra-signature profile uses ML-DSA-65. Execution rechecks credential bindings after earlier same-block rotations. `QvspRequest::access_set` describes the keys known from the request. Policies can additionally resolve identity and certificate keys, and settlement resolves refund accounts from touched rows.

The canonical transaction commits all state inputs, including bodies, claims, the fee limit and version checks. Only transient signature material and raw witness keys move into the [detached witness](merkle-tree-blocks.md). Finality-authenticated replay may skip those cryptographic operations. It repeats the guards, accounting and state transitions.

## Lifecycle, fees and storage bonds

`ImmutableOnce` forbids overwriting an occupied formal slot. `MonotonicSeq` checks the current sequence, with zero for a first write. `RevocableClaim` reserves space and Gas for a tombstone. `TimelockStaged` keeps a candidate separate from the formal record. Its ID is `(height << 16) | accepted_ordinal`, bound to the record key, base sequence, instance and policy. A candidate cannot overwrite another candidate.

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

The state registry now has 20 namespaces and 22 tags. `VK` still uses `0x12`, `0x13` and `0x14`. A collection wrapper has a single field, `1 = spec`. The two record wrappers use keys 1–6 for owner, slug, slot, record key, the matching payload below and instance ID. The slot byte must agree with the payload and hashed key.

| Payload | Canonical map keys |
|---|---|
| `AppCollectionSpec` | 1 version, 2 owner, 3 slug, 4 mutation mode, 5 bond mode, 6 available vault, 7 sponsor, 8 max bytes, 9 write guard, 10 revoke/delete guard, 11 veto guard, 13 descriptor bond, 14 occupied slots, 18 instance, 19 policy sequence, 20 allocated vault |
| `AppStateRecord` | 1 schema, 2 sequence, 3 status (`Active` or `Revoked`), 4 timestamp, 5 height, 6 accepted ordinal, 7 expiry, 8 attributes, 9 body, 10 bond, 11 payer, 12 revocable flag (omit false) |
| `StagedRecordCandidate` | 1 candidate ID, 2 base sequence, 3 schema, 4 expiry, 5 attributes, 6 body, 7 earliest execution time, 8 proposer, 9 bond, 10 payer, 11 base policy sequence |

Omit zero vault balances, zero bonds and a zero formal ordinal. Omit the payer for vault-backed rows. Count each occupied slot, even after expiry. Timestamps use BFT milliseconds. An expiry of zero is permanent. A positive expiry includes its last millisecond. An expired row cannot satisfy a dependency.

For each object, charge `ceil((B + 128) / 128)`, doubled for permanent live records and permanent candidates. B counts the tag and canonical wrapper after omitting the bond fields. The descriptor reserves the widest record count. A candidate also covers the maximum activated size. A vault moves Gas between available and allocated balances. Independent records charge their writer directly. Self-funded fees and locks consume received Gas first, refunds enter received Gas. Locks never count as consumption. Only liquid supply contributes to overhang pressure.

On recovery, check key preimages, canonical bytes, instances, both slot counts, the candidate base and per-vault allocations before publishing state. Reconcile each payer and verify that the sum of spendable and locked balances equals total Gas. A verified canonical block retains all state inputs when the detached signatures are pruned. Replaying it recomputes the original state and header commitments.

## Independent verification

Fetch `GET /chain/app/collection/{ns_owner}/{collection}/proof` for a descriptor or `GET /chain/app/record/{ns_owner}/{collection}/{key_hex}/proof` for a record. The latter returns three paths even if both slots are empty. Use the [portable verifier](../crates/qtn-core/src/qvsp/proof.rs) with the expected chain ID, local trust pins and a locally constructed query. Reject stale heights according to the application’s synchronization policy.

1. Authenticate the shared finalized header and its timestamp. Derive the keys from the expected namespace, slug and binary key.
2. Check each inclusion or exclusion against the signed state root. Reject missing paths, invalid preimages, noncanonical values, orphan slots, mismatched instances and stale candidate bases.
3. Match the verified collection instance and policy against the application’s reference. Read the formal state below. A separate candidate may coexist with a formal record.
4. Decode the body and check its schema, key, attributes and application constraints. Ignore unverified display fields.

| State | Evidence at the anchored height |
|---|---|
| `AbsentAtHeight` | Both slots excluded. No inference about earlier heights. |
| `StagedOnly` | Candidate present, formal slot excluded. |
| `Active` | Live formal record, no expiry or time at or before expiry. |
| `Expired` | Active status on disk, nonzero expiry earlier than the anchor. |
| `Revoked` | Formal tombstone, even after its original expiry. |

### dMsg example

The [Rust example](../sdks/rust/src/dmsg.rs) installs two generic vault-backed collections. A permanent `handles` row uses a lowercase ASCII key, owner account and padded Xid. Creation requires application and owner signatures. Case changes and transfers require current and proposed owners. One signature suffices for a single subject. No direct deletion guard is supplied.

A `devices` key concatenates the 12-byte Xid and 32-byte device ID. A new device requires the application, the account owner and a raw ML-DSA-65 proof of possession. The full public key stays in the canonical body. The device witness can be pruned. Only the current owner can revoke a device. The client regenerates the record from the body and checks the key, owner, role, capabilities, Xid prefix and SHA-256 signing-key digest. Revocation cannot erase already delivered secrets.

## Activation and compatibility

Both profiles are off by default. On an isolated chain, configure the initial `ChainLedgerSnapshot` before committing genesis. All replicas must agree on both heights. The standalone registry may already have Root and ICA certificate heights. To enable the complete profile at the first block after this initial height, use

```rust
let first = snapshot.height.checked_add(1).ok_or("height overflow")?;
snapshot.schedule_qvsp(first)?;
snapshot.schedule_qvsp_q1(first)?;
```

The first call schedules Q0 owner-only execution. The second enables Q1 guards, blueprints, transfers and lifecycle rules, at the same or a later height. Omitting the second preserves the owner-only profile. The schedule is immutable after genesis. Track A issuance, staking, rewards and committee selection are independent of application rows. No production dMsg migration, guarded key extraction, hybrid credential or governance module is activated here.

An unextended snapshot decodes with zero locked Gas, the entire existing supply liquid and no rows. Zero account locks, missing schedule, empty row list and absent auxiliary signatures are omitted on encoding. The original payload discriminators and the ordinary account digest at zero lock remain unchanged. The development gateway enforces the current storage schema on its outer files. To exercise the new schema, use a fresh isolated data directory. An old directory must retain its original keys, WAL and snapshot as a set. There is no automatic in-place migration of an existing network.

## Interoperability vector

Use chain ID `q0`, sender `2^64` encoded in 16 big-endian bytes, credential `k` and nonce 1. Create collection `a` with `MonotonicSeq`, `RecordCreatorPayer`, no initial vault, no dependencies or extra signers and an 8 Gas limit. The 104-byte canonical request yields transaction ID `8e55a116789b68bd65885f08ddfe606545178f4bd3e56e057270b925827f38e7`. The descriptor uses 159 bytes. Its 165-byte pricing projection costs 3 Gas in addition to the 5 Gas fee. The [test vectors](../crates/qtn-core/src/tests/qvsp.rs) include the exact bytes and a legacy transaction.

## Local measurements

One [isolated gateway exercise](../sdks/rust/tests/dmsg.rs) on an Apple M1 Pro with 16 GiB of RAM used the test profile and two Rayon threads. The process included the client, gateway and simulated replicas. Manual block production advanced 11 blocks over 4,410 ms of anchored time after account funding, with no fixed block interval. Peak process RSS was 76.8 MiB (macOS `/usr/bin/time -l`). This single functional sample does not establish production throughput.

Each row samples one standalone proof. B denotes bytes. Path bytes include values or exclusion evidence. Response bodies include the shared finality material and exclude HTTP headers. Time covers two loopback HTTP reads, decoding, comparison and one offline verification.

| Case | Collection B | Formal B | Staged B | CBOR B | JSON B | Time ms |
|---|---:|---:|---:|---:|---:|---:|
| Unregistered handle | 630 | 2481 | 456 | 74144 | 148309 | 5.79 |
| Active device | 718 | 4004 | 2552 | 77867 | 155755 | 5.97 |
| Revoked device | 717 | 544 | 2552 | 74402 | 148825 | 6.19 |
| Candidate only | 419 | 896 | 349 | 72258 | 144537 | 6.57 |
| Formal and candidate | 419 | 409 | 303 | 71721 | 143463 | 6.27 |

The complete tagged device value used 3,757 B and its tombstone used 297 B. One successful submission each for registration, transfer, device enrollment and revocation took 165.2, 169.3, 185.4, 175.1 ms respectively. Replaying 11 pruned blocks took 3.35 ms. Rebuilding from exported entries took 3.87 ms, excluding database open and disk reads.

## Bounded verification

Run each command separately. The storage fixture uses an in-process deterministic test runtime with a small committee.

```bash
CARGO_BUILD_JOBS=2 RAYON_NUM_THREADS=2 cargo check --locked --workspace --all-targets
CARGO_BUILD_JOBS=2 RAYON_NUM_THREADS=2 cargo nextest run --locked -p qtn-core --lib qvsp
CARGO_BUILD_JOBS=2 RAYON_NUM_THREADS=2 cargo nextest run --locked -p qtn-node --lib -E 'test(qvsp) | test(validator_rpc_serves_verifiable_state_and_mmb_proofs)'
CARGO_BUILD_JOBS=2 RAYON_NUM_THREADS=2 cargo nextest run --locked -p qtn-qvsp-client --test dmsg --success-output=immediate
```
