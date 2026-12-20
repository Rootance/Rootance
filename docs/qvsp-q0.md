# QVSP Wave Q0 · application state foundations

[简体中文](qvsp-q0.zh-CN.md) · [Storage](storage-architecture-rfc.md) · [Wire reference](api-reference.md)

Q0 provides a small owner-only execution profile to exercise commitments, storage accounting, rollback and replay. **Disabled by default.** No public app-specific HTTP route, general policy interpreter, blueprint installer, sponsor replacement, new credential algorithm or governance module is enabled. Track A issuance, staking, rewards and committee selection do not read app rows.

## Opt-in and compatibility

For a new isolated test chain, call `snapshot.schedule_qvsp(H)?` on the initial `ChainLedgerSnapshot` at height zero **before** agreeing on the same genesis snapshot and state root on all replicas. Choose a positive height H. The committed schedule permits Q0 starting at H. Before H there must be no rows or locks and the next instance must be 1. Missing metadata disables Q0 indefinitely. Never edit the live database to activate the feature.

An unextended snapshot decodes with zero locked Gas, the entire existing supply liquid and no rows. Zero account locks, missing schedule, empty row list and absent auxiliary signatures are omitted on encoding. The original payload discriminators and the ordinary account digest at zero lock remain unchanged. The development gateway enforces the current storage schema on its outer files. To exercise the new schema, use a fresh isolated data directory. An old directory must retain its original keys, WAL and snapshot as a set. There is no automatic in-place migration of an existing network.

## Signed requests

The sender must own `self:<AccountId>`. The profile fixes an owner-only `AccountSigned` guard, policy sequence 1 and no system namespaces. A creation target uses instance and sequence zero. Later actions require the exact nonzero instance and policy. Recreating a deleted collection allocates a fresh instance. All charges below are Gas.

| Action | Execution fee | Effect |
|---|---:|---|
| `CreateAppCollection` | 5 | Locks the descriptor and any initial vault balance |
| `ManageCollectionBond` | 1 | Owner funds or withdraws available vault Gas |
| `DeleteAppCollection` | 0 | Requires zero rows, allocations and free vault balance |
| `PutAppRecord` | 2 + started KiB + declared dependencies | Writes a new immutable record or a sequence-checked revision |
| `StageAppRecord` | Same as Put | Adds a candidate for a time-locked collection. The first write has base sequence zero |
| `VetoStagedAppRecord` | 0 | Removes the specified candidate during the veto window or cleans an expired candidate |
| `ActivateStagedAppRecord` | 1 | Checks the time, base and candidate ID, then replaces the formal row and releases excess escrow |

The signed `max_debit_gas` limits the fee plus any net increase in the account’s locked balance. A release after fee collection cannot fund the same transaction. The accepted transaction ordinal determines the candidate ID with the block height. A failed transaction cannot consume a nonce, fee, sequence number or instance. Ordinary record expiry changes dependency eligibility. General removal, revocation and sweeping are deferred. Do not use Q0 to lock production funds.

The permanent request holds the action, target, signer claims, and up to four ordered, distinct formal keys with their exact collection references. `QvspRequest::access_set` covers the global header, fee account, co-signers, referenced collections, target and relevant slots. It describes app access before block-level settlement. The profile verifies every declared extra signer against the transaction ID. Account co-signers use an existing ML-DSA-65 credential, raw signers supply a digest-bound public key. Both lists are optional, strictly ordered, and bounded at eight each. They confer no additional authority. Recheck the current credentials in transaction order.

## Storage and reconciliation

`APPC` has value tag `0x15`. Both `APPR` slots use `0x16`. The key prefix is the encoded owner and a big-endian u16 length followed by the slug bytes. Append the slot byte and a big-endian u16 length followed by the record key for APPR. An account owner is byte 1 followed by its 16 bytes. The system owner key codec reserves byte 2 followed by a length-prefixed authority slug. Slugs match `[a-z0-9][a-z0-9_-]{0,31}`. Keys contain 1–128 bytes. Hash under the standard state domain. Each record carries its own preimage and instance. The complete tagged value is limited to 4,096 bytes. The attributes occupy at most eight slots and 512 encoded bytes.

The state registry now has 20 namespaces and 22 tags. `VK` still uses `0x12`, `0x13` and `0x14`. A collection wrapper has a single field, `1 = spec`. The two record wrappers use keys 1–6 for owner, slug, slot, record key, the matching payload below and instance ID. The slot byte must agree with the payload and hashed key.

| Payload | Canonical map keys |
|---|---|
| `AppCollectionSpec` | 1 version, 2 owner, 3 slug, 4 mutation mode, 5 bond mode, 6 available vault, 7 sponsor, 8 max bytes, 9 owner guard, 13 descriptor bond, 14 occupied slots, 18 instance, 19 policy sequence, 20 allocated vault |
| `AppStateRecord` | 1 schema, 2 sequence, 3 status (`Active`), 4 timestamp, 5 height, 6 accepted ordinal, 7 expiry, 8 attributes, 9 body, 10 bond, 11 payer |
| `StagedRecordCandidate` | 1 candidate ID, 2 base sequence, 3 schema, 4 expiry, 5 attributes, 6 body, 7 earliest execution time, 8 proposer, 9 bond, 10 payer, 11 base policy sequence |

Omit zero vault balances, zero bonds and a zero formal ordinal. Omit the payer for vault-backed rows. Count each occupied slot, even after expiry. Timestamps use BFT milliseconds. An expiry of zero is permanent. A positive expiry includes its last millisecond. An expired row cannot satisfy a dependency.

For each object, charge `ceil((B + 128) / 128)`, doubled for permanent records. B counts the tag and canonical wrapper after omitting the bond fields. The descriptor reserves the widest record count. A candidate also covers the maximum activated size. A vault moves Gas between available and allocated balances. Independent records charge the owner directly. Fees and locks consume received Gas first, refunds enter received Gas. Locks never count as consumption. Only liquid supply contributes to overhang pressure.

On recovery, check key preimages, canonical bytes, instances, both slot counts, the candidate base and per-vault allocations before publishing state. Reconcile each payer and verify that the sum of spendable and locked balances equals total Gas. A verified canonical block retains all state inputs when the detached signatures are pruned. Replaying it recomputes the original state and header commitments.

## Interoperability vector

Use chain ID `q0`, sender `2^64` encoded in 16 big-endian bytes, credential `k` and nonce 1. Create collection `a` with `MonotonicSeq`, `RecordCreatorPayer`, no initial vault, no dependencies or extra signers and an 8 Gas limit. The 104-byte canonical request yields transaction ID `8e55a116789b68bd65885f08ddfe606545178f4bd3e56e057270b925827f38e7`. The descriptor uses 159 bytes. Its 165-byte pricing projection costs 3 Gas in addition to the 5 Gas fee. The [test vectors](../crates/qtn-core/src/tests/qvsp.rs) include the exact bytes and a legacy transaction.

## Bounded verification

Run each command separately. The storage fixture uses an in-process deterministic test runtime with a small committee.

```bash
CARGO_BUILD_JOBS=2 RAYON_NUM_THREADS=2 cargo check --workspace --all-targets
CARGO_BUILD_JOBS=2 RAYON_NUM_THREADS=2 cargo nextest run -p qtn-core --lib qvsp
CARGO_BUILD_JOBS=2 RAYON_NUM_THREADS=2 cargo nextest run -p qtn-node --lib qvsp_qmdb
```
