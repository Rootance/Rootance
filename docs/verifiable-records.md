# Build an application on Rootance with Verifiable Records

[简体中文](verifiable-records.zh-CN.md) · [Run the example](#run-the-example) · [Rust client](../sdks/rust/README.md) · [HTTP and CBOR](api-reference.md#verifiable-records) · [Protocol reference](verifiable-records-reference.md)

How can an updater check a download when the file and its checksum came from the same mirror? Publish the checksum under the publisher’s Rootance account. The updater can then verify the publisher’s record against a finalized block and hash the bytes it actually downloaded.

This guide builds the publishing and verification steps of that updater. You will create a collection, sign two releases, handle a write conflict and reject an old file. The same pattern works for a public name directory, a device registry or a configuration service.

**Verifiable Records** is Rootance’s interface for **verifiable application records and policies**. It lets you publish records and define who can change them. Your application chooses the keys, defines the byte format and decides what a verified record means. Rootance checks signatures, versions and collection rules, then commits the result. Anyone can read the data. Deleting a record leaves its historical transaction visible. Keep binaries, private messages, personal documents and secrets off chain.

## Run the example

With Rust and Cargo installed, run this command from the root of the Rootance checkout.

```sh
CARGO_BUILD_JOBS=2 RAYON_NUM_THREADS=2 cargo run --locked --profile ci -p rta-records --example release_digest
```

[`release_digest.rs`](../sdks/rust/examples/release_digest.rs) starts a loopback gateway, enables application records in a disposable ledger and funds a temporary publisher. No external endpoint, account or key is needed. The gateway exits with the example. The first run builds the node dependencies and prepares a test genesis.

| Operation | Account nonce | Expected record sequence | Outcome |
|---|---:|---:|---|
| Create `releases` | 1 | — | Read and save the collection reference |
| Publish `release one` to `stable` | 2 | 0 | Verify sequence 1 |
| Try to insert `stable` as if it were empty | 3 | 0 | Reject the conflict and keep sequence 1 |
| Publish `release two` to `stable` | 3 | 1 | Verify sequence 2 and reject the first file |

The account and heights vary. Look for `Rejected stale write` and `Rejected old file`. The first check protects the publisher from overwriting another release. The second shows how the **new record** lets the reader detect an old file. A reader also needs a freshness rule to reject an old record paired with an old file.

To experiment, change `second` in `main` or publish to a different key by changing `KEY`. For a real file, pass its bytes to `publish` and `verify_download`. Keep the publisher’s private key out of the updater.

## Collections and references

A collection is a named set of key-value records under an account. Its descriptor specifies who can write, how records change and who locks Gas for storage. Credential rotation preserves the account’s namespace. The `sys:` prefix belongs to the protocol.

| Part | Release example | Contract with the reader |
|---|---|---|
| Namespace | `self:<AccountId>` | Distribute the publisher’s [account ID](account-id-design.md) through a trusted channel. |
| Collection slug | `releases` | Match `[a-z0-9][a-z0-9_-]{0,31}`. |
| Record key | ASCII `stable` | Use 1–128 bytes. Encode as lowercase hex `737461626c65` only in the URL. |
| `schema_id` | SHA-256 of the ASCII string `example.org/release-sha256/v1` | Agree on a 32-byte identifier for the exact format. |
| `body` | SHA-256 of the file | Store 32 raw bytes. Hash the original file, without adding a newline. |
| `attrs` | Empty | Expose up to eight typed values, at most 512 encoded bytes in total, for policy checks. |
| `expires_at_unix_ms` | `0` | Keep the record indefinitely. A positive value includes the specified millisecond of finalized chain time. |

The **entire encoded value**, including its tag, key, metadata and body, must fit in 4,096 bytes or the collection’s smaller limit. For a large object, agree on a digest and an off-chain retrieval scheme. If you change how the body is encoded, assign a new schema ID and update readers explicitly.

Design keys around the reads your app needs. With `stable` as the key, a reader can always ask for the current stable build. To verify individual builds later, store a separate immutable record per build ID. If you offer search, use an off-chain index to find keys, then verify each result by key.

Each key has two slots. The **formal** slot holds the published value or its revocation marker. A collection with delayed updates can also store a proposed replacement in the **staged** slot. The release example only uses the formal slot.

### Create and pin the collection

The example uses `reference` and `request` from `rta_records`. The following snippets use the [example’s imports and helpers](../sdks/rust/examples/release_digest.rs).

```rust
let install = request(
    reference(owner, TABLE, 0, 0),
    RecordAction::CreateAppCollection {
        mutation_mode: MutationMode::MonotonicSeq,
        bond_mode: BondAccountingMode::RecordCreatorPayer,
        vault_bond_gas: 0,
        org_template: None,
    },
    20,
);
```

[Sign and submit](#sign-and-submit) the request. Then create an `AppQuery` with the same owner, `slug: TABLE.into()` and `key: None`. Verify the returned descriptor. The example’s `checked_ref` checks the owner-only write rule, mutation and funding modes, and initial policy. Save the resulting `CollectionRef` and distribute it with your client configuration.

The two zero arguments in `reference(owner, TABLE, 0, 0)` request creation. Rootance allocates a nonzero `instance_id` and starts `policy_seq` at 1. Every subsequent write pins both numbers. A name can be deleted and recreated with a different instance. A policy update advances its sequence. If either changes, review the new rules before migrating clients. Never silently adopt the gateway’s latest reference.

### Publish with a version check

```rust
let value = RecordInput {
    record_key: KEY.to_vec().into(),
    expected_seq_no: seq,
    schema_id: digest(SCHEMA).into(),
    expires_at_unix_ms: 0,
    attrs: vec![],
    body: digest(file).to_vec().into(),
};
let update = request(target.clone(), RecordAction::PutAppRecord { value }, 20);
```

Use `seq = 0` for a first write when both slots are empty. For an update, use the **current** verified `row.seq_no`. The chain increments it on success. Two writers using the same sequence cannot both replace that row. If another writer wins, fetch the new state and decide whether your proposed change still makes sense before signing again.

Keep these counters separate.

| Value | What it protects | Source |
|---|---|---|
| `nonce` | All signed transactions from one sender | Next account nonce, coordinated across the sender’s writers |
| `expected_instance_id` and `expected_policy_seq` | The installation and its authorization rules | Verified collection descriptor |
| `expected_seq_no` | One formal record | Verified row, or zero for initial insertion |
| `min_height` | How far back a reader will accept evidence | A trusted checkpoint and the reader’s last accepted height |

### Sign and submit

```rust
request.access_set(owner)?;
let tx = sign_passkey_tx_for_chain(
    &chain_id,
    owner,
    CREDENTIAL,
    nonce,
    SystemPrimitivePayload::Records { request: Box::new(request) },
    Some(&sk),
    None,
);
let response = client.submit(&tx)?;
```

Here `request` is the create or update request, `CREDENTIAL` identifies the registered ML-DSA-65 credential and `sk` stays with the publisher. `access_set` checks the request structure locally. The chain evaluates authorization and balances at execution. The last argument to the `request(...)` builder is a signed **maximum debit in Gas**. The example uses 20 per transaction.

The standalone example waits for `status = "finalized"`. A Simplex gateway can return **HTTP 202** for a queued or duplicate submission. Save `tx.signing_digest()`, keep the transaction pending and confirm the intended state with a finalized proof. A timeout can also leave the outcome unknown. Only a definite rejection of the isolated write lets this example safely reuse nonce 3.

## Independent verification

Construct the query from your own configuration. Only the publisher needs an account key. Anyone with the expected chain ID, consensus trust anchor, publisher reference and file can run the reader.

```rust
let query = AppQuery {
    owner: target.ns_owner.clone(),
    slug: target.collection_slug.clone(),
    key: Some(KEY.to_vec().into()),
};
let view = client.read(&query, min_height)?;
```

`LocalClient::read` verifies the finalized header and the descriptor, formal slot and staged slot against **one state root**. It rejects heights below `min_height`. Then apply the rules in `verify_download`.

1. Compare the verified descriptor with the pinned reference and expected permissions. Reject a missing collection.
2. Require `view.state == Some(AppRecordState::Active)`. Read `view.formal`. This release collection also forbids staged data.
3. Check the minimum release sequence, schema ID, permanent expiry, empty attributes and 32-byte body. Compare the body with SHA-256 of the downloaded bytes before installation.
4. Persist the accepted height and sequence. On first use, supply a recent trusted checkpoint. Refresh it independently if the application needs a maximum age. A valid old proof can still describe an obsolete release.

| Verified record state | What a client may conclude at this height |
|---|---|
| `AbsentAtHeight` | Both slots are empty. The key may have existed earlier. |
| `StagedOnly` | A candidate exists. There is no published value yet. |
| `Active` | The formal value is live. A staged successor may coexist in a collection that supports it. |
| `Expired` | The finalized timestamp is past the formal expiry. Stop using the record even if its bytes remain. |
| `Revoked` | A tombstone records revocation. Do not interpret it as a fresh registration. |

A descriptor-only query has `state: None`. A verified absence can arrive with HTTP 200. A failed proof or a network error gives no evidence of absence.

## Connect your own application

This is a testnet prototype. Confirm that the target network has activated the capabilities you need. Application records are opt-in at [network setup](verifiable-records-reference.md#activation-and-compatibility). Starting a development gateway alone does not enable them. Replace the example’s simulator setup and test funding with your own registered credential, spendable Gas and account nonce tracking.

For a Rust project checked out next to `rootance/`, use both crates from the same revision. The SDK is a workspace crate. These dependencies cover the client, protocol types and the example’s encoding and hashing helpers.

```toml
[dependencies]
rta-core = { path = "../rootance/crates/rta-core", default-features = false }
rta-records = { path = "../rootance/sdks/rust" }
cbor2 = "1"
fips204 = "0.5"
sha2 = "0.11"
```

Use `GET /chain/account/{id}` to look up the spendable balance and nonce. Both deployments return `total_gas` and `tx_nonce`. Verify the [account proof](api-reference.md#isomorphic-account-certificate-and-state-proofs-accountproofresponse-certproofresponse-stateproofenvelope) at `GET /chain/account/{id}/proof` before relying on the values. With no outstanding transactions, the next nonce is the verified account nonce plus one.

Keep your signing implementation separate. The example uses `fips204` for a temporary key. Use your account’s registered signer and require approval for the precise chain, target, action and spending cap.

### Set trust before contacting a gateway

Obtain the expected chain ID, a recent verified height and the appropriate consensus trust anchor through an independent channel. For Simplex validator signatures, pass the trusted sorted validator public keys to `compute_simplex_validator_set_digest`. In the standalone simulator, use the consensus public key digest. Both go in `SimplexVerifierTrust::pinned_validator_set_digest`. Other proof types can require additional pins, such as a trusted landmark. See the [API Reference](api-reference.md#isomorphic-account-certificate-and-state-proofs-accountproofresponse-certproofresponse-stateproofenvelope).

```rust
let trust = SimplexVerifierTrust {
    pinned_validator_set_digest: Some(&pin),
    ..Default::default()
};
```

Keep the trust anchor separate from the proof response. Distribute the expected namespace, slug, instance, policy and supported schemas with your application. The example obtains its initial descriptor immediately after creating the collection on an isolated ledger.

### Use the HTTP interface

`LocalClient` only connects to loopback. For a remote gateway, use an authenticated HTTPS client, limit response sizes and set timeouts. Build paths with `AppQuery::path`. Replace `<AccountId>` below with the actual publisher ID.

```http
POST /chain/tx
GET /chain/app/collection/self:<AccountId>/releases/proof
GET /chain/app/record/self:<AccountId>/releases/737461626c65/proof
```

Send `WireFormat::Cbor.encode(&tx)` with `Content-Type: application/cbor` (or `WireFormat::Json.encode(&tx)` with `Content-Type: application/json`, from `rta_core::wire_codec::WireFormat`). Keep each HTTP exchange strictly single-format: combining `?format=cbor` or `Content-Type: application/cbor` with `Accept: application/json` returns `406 Not Acceptable`. Verify the response bytes against your own query and trust settings.

```rust
let proof: AppProof = WireFormat::Cbor.decode(&bytes)?;
let view = proof.verify(&query, chain_id, &trust)?;
if view.height < min_height {
    return Err("stale release proof".into());
}
```

Import `AppProof` from `rta_core::records`. With JSON, decode via `WireFormat::Json.decode(&bytes)?` (or `AppProof::from_json(&value)?`) and perform the same verification and application checks. Other languages can use the [wire contract](api-reference.md#verifiable-records) and [interoperability vectors](verifiable-records-reference.md#interoperability-vector).

When a decision depends on **several records**, such as a manifest and its chunks, call `read_many(&queries, min_height)` with 1–17 distinct queries. For remote reads use `AppQuery::batch_path` and `AppProof::verify_batch`. The batch verifies a common finalized header. `split_batch` only separates the paths. If a first read identified the chunks, include the manifest again and restart if it changed.

A newer release may supersede yours before you read it. When you need **a receipt for a specific transaction**, obtain its block height and zero-based ordinal on Simplex. Fetch `GET /chain/tx/{height}/{ordinal}/proof?format=cbor`. Use `verify_tx_proof_wire` (or `verify_tx_proof_cbor`) from `rta_core::light_client`, compare the chain, height and ordinal, and require `entry.tx_id() == tx.signing_digest()`. Use a record proof for the current value.

## Design your own collection

Choose a mutation rule before publishing the first record.

| Use case | Mode | Implementation detail |
|---|---|---|
| A digest per build ID | `ImmutableOnce` | An occupied formal slot cannot be overwritten. Use a permanent record and omit a live deletion guard for a lasting binding. |
| A channel pointing to the latest build | `MonotonicSeq` | Read the sequence before each `PutAppRecord`. After physical cleanup a new insertion starts over. |
| A device enrollment or membership | `RevocableClaim` | `RevokeAppRecord` clears the body and leaves a tombstone that reserves the key for at least 30 days (plus a 7-day payer sweep grace period). Include a distinct device or claim suffix in the key rather than a bare `AccountId`, and check status on every use. |
| A configuration change with a review period | `TimelockStaged` | Each key has a single staged slot (`StageAppRecord`). Restrict `write_guard` on shared keys or derive per-submitter keys so an unauthorized party cannot occupy the candidate slot. Configure a veto guard if needed, and send `ActivateStagedAppRecord` with the exact candidate ID after the delay. |

### Require more than the owner’s signature

For example, a name service can require the app and user to approve registration, then require the old and new owners to approve a transfer. Put the owner in a typed attribute so the chain can check it. Have readers derive the key and attributes from the decoded body and reject inconsistencies.

1. Install custom `VerifyGuard` rules with `ApplyAppBlueprint`. A blueprint creates 1–8 collections and up to 16 initial records atomically. Write, revoke or delete, and veto rules are independent. `UpdateAppPolicy` requires an owner-funded collection; non-empty updates are supported on `MonotonicSeq` and `RevocableClaim` collections (`ImmutableOnce` and `TimelockStaged` collections must be empty).
2. If a rule reads a membership record, add its `reference.record_key(FORMAL_SLOT, key)?` to `projection.read_deps` and its exact collection reference to `read_collections` at the same position. Declare at most four distinct formal keys in guard order.
3. Declare `projection.co_signers` and `projection.raw_signers` before signing. Each list supports up to eight distinct entries. Sort by account bytes and raw public-key digest respectively. Each participant checks the application intent and signs the same transaction ID in the appropriate context. Attach witnesses in declaration order.

Follow the [dMsg handle and device implementation](../sdks/rust/src/dmsg.rs), its [signing and verification tests](../sdks/rust/tests/dmsg.rs) and the [guard rules](verifiable-records-reference.md#bounded-policies).

### Budget for fees and storage

Creation costs 5 Gas per collection plus storage. A put or stage costs `2 + ceil(B / 1024) + dependency_count` Gas. Here `B` is the priced encoding including the wrapper and excluding bond fields. With a 256-byte priced value and no dependencies, the write fee is 3 Gas. At the default rate of 128 bytes per Gas, a new permanent ordinary record locks another `2 × ceil((256 + 128) / 128) = 6` Gas. A self-funded writer needs 9 Gas for that insert.

`RecordCreatorPayer` charges the writer for the record bond (for team governance business writes, prefer `CollectionVault` so an executor does not personally lock and own the record bond). `CollectionVault` draws it from a prefunded collection balance. When storage is freed, the bond returns to the payer as received Gas or to the vault. The sender’s `max_debit_gas` covers execution plus their net new lock. Estimate initial owner-funded writes with `quote_owner_inserts_at_rate` and the network’s storage rate. See [fees and cleanup](verifiable-records-reference.md#lifecycle-fees-and-storage-bonds) for candidate and revocation reserves.

## Troubleshooting

| Symptom | Next step |
|---|---|
| Application action unavailable | Check the network’s activation schedule and the action supported by the gateway. |
| `record write conflict` | Verify both slots again. Check sequence, immutability, revocation and pending candidates. |
| Wrong instance or policy | Stop signing. Confirm any migration with the application publisher. |
| Write denied | Match credentials, consent, required attributes, expiry and ordered dependencies against the verified rules. |
| Value too large or debit limit exceeded | Measure the encoded row, check spendable Gas and vault funds, and recompute the quote before asking for approval. |
| HTTP 202, timeout or interrupted submission | Reconcile the transaction ID, sender nonce and finalized state before building a replacement. |
| Stale or unverifiable proof | Keep the last trusted checkpoint. Try a current gateway with the same trust settings. For HTTP 503 retry the entire read batch. The Rust client tries it at most three times. |

## Further examples

- [Control access to encrypted files](verifiable-records-reference.md#guarded-key-extraction) using a membership record and a guarded key request. Revocation cannot recall a key already delivered.
- [Verify an organization claim](verifiable-records-reference.md#organization-claims-and-issuance) before requesting a certificate on a supported test network.
- [Add device login and account recovery](verifiable-records-reference.md#pq-auth-device-login-and-recovery) using the Rust, browser and mobile examples.
- [Let a team vote on changes](verifiable-records-reference.md#transparent-team-governance) or [delay public disclosure of votes](verifiable-records-reference.md#sealed-voting). Network-wide decisions use [protocol governance](verifiable-records-reference.md#protocol-governance).
