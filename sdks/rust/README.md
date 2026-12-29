# Verifiable Records Rust client (`rta-records`)

[Build an application](../../docs/verifiable-records.md) · [中文开发指南](../../docs/verifiable-records.zh-CN.md) · [Wire format](../../docs/api-reference.md#verifiable-records)

Use this crate to build requests and verify application records. `LocalClient` uses loopback HTTP. For remote deployments use an authenticated transport and the same `AppQuery`, `AppProof` and pinned `SimplexVerifierTrust` types from `rta-core`. Keep keys and user authorization outside the transport.

## Publish a release digest

Run the [example](examples/release_digest.rs) from the Rootance workspace root. It creates a disposable local publisher, writes two versions of a digest and verifies the download. It also checks that a stale write fails and an old file no longer matches the latest verified record.

```sh
CARGO_BUILD_JOBS=2 RAYON_NUM_THREADS=2 cargo run --locked --profile ci -p rta-records --example release_digest
```

## Register handles and devices with dMsg

1. Install `dmsg::blueprint(app, handle_gas, device_gas, max_debit_gas)` from a PQ-locked application account. Obtain and pin the two collection references from finalized collection proofs.
2. Build a `Handle` or `Device` input. For registration, run `dmsg::check_for_cosign` against the expected reference and perform application-specific eligibility checks before signing. A device registration must declare its `raw_claim()`.
3. Sign the request with `sign_passkey_tx_for_chain`. Each extra signer signs the same transaction ID using the appropriate record signature context. Attach signatures in projection order. See the [complete signing example](tests/dmsg.rs).
4. Use `LocalClient::submit`. Treat a queued transaction as pending until a finalized proof confirms the expected write. Read using `dmsg::read` with the expected collection and a minimum height, then compare the returned identity with the intended user.

During shadow reads, pass an independently authenticated legacy reader to `dmsg::compare_with_legacy`. The adapter compares normalized entries and returns an error on mismatch or either backend failing. The test supplies local fixtures for the legacy side and keeps both matching and diverging cases.

The example uses ASCII alphanumerics, hyphens and underscores in handles. It lowercases the key and pads the 12-byte Xid with trailing zeros to 32 bytes. Device keys are the original Xid followed by 32 device ID bytes. The prefix attribute is lowercase hex of the first six Xid bytes. Schema IDs are SHA-256 of the ASCII strings `HANDLE_V1` and `DEVICE_V1`. The schema and normalization rules are local to this exercise. The client checks lengths, record keys, public-key digest, owner, role and permissions. Checking the provenance of imported identities is the application operator’s responsibility.

Run the isolated exercise from the repository root.

```bash
CARGO_BUILD_JOBS=2 RAYON_NUM_THREADS=2 cargo nextest run --locked -p rta-records --test dmsg --success-output=immediate
```

It provisions test accounts on a local development gateway and checks signed writes, both proof encodings, rejected updates, revocation, expiry, witness-free replay and state reconstruction. The fixture prints actual response-body lengths and timings. It does not contact ICP or migrate users.

## Guarded encryption and extraction

On a Simplex network with guarded extraction enabled, configure pinned trust and a minimum finalized height. `LocalClient::seal_app` verifies a candidate identity key against the same-root directory and seals a typed envelope. Keep its canonical CBOR. `LocalClient::app_order` verifies the envelope’s original master for extraction and builds a payload with an inline transport public key and up to four formal APPR keys in guard order. Sign it for the same chain, then use `submit`. Keep the transport secret for local recovery after finality. See [guarded extraction](../../docs/verifiable-records-reference.md#guarded-key-extraction).

## Organization test orders

Supply a pinned `SimplexVerifierTrust`, a minimum acceptable height, the expected subscriber and an exact `OrgClaimInputRef`. `LocalClient::organization_order` fetches the RA and claim record proofs and checks one certified head. The pair uses a single archive request. `read_many` accepts up to 17 queries and `read_many_with_attempts` also reports complete HTTP attempts, capped at three for HTTP 503. Mode 1 re-reads the manifest in the batch with all 16 chunks. It verifies CSR proof of possession and the requested [profile](../../docs/verifiable-records-reference.md#organization-claims-and-issuance), then returns a payload for passkey signing. Its `max_gas` is the live `LocalClient::gas_quote`, so check it before signing. Supply fresh bound attestor evidence for every required domain. Use `submit` and wait for a finalized threshold receipt.

## PQ-Auth

[Vault and relying party](src/pq_auth/mod.rs) · [End-to-end fixtures](tests/pq_auth.rs) · [Browser](../ts/README.md) · [Swift](../swift/README.md)

1. Set up a funded account with an explicitly configured recovery guardian or policy. Use `PasskeyCredential::challenge` for a registered WebAuthn device. Sign each role separately and submit the signed transaction with `LocalClient::submit`.
2. Use `fresh_root(None)` for first enrollment. Use `fresh_root(Some(&old))` to keep the subject secret when rotating. For high-assurance sites generate an independent `fresh_site()` and keep its own encrypted backup.
3. `LocalClient::seal_vault` checks the identity directory before encryption. `Vault::publish` builds the records. Use `Vault::quote` on the initial inserts with an expected instance and realistic header widths. Set a finite debit limit on each `create` and `put`. After creation confirm the instance and policy from a finalized proof. Publish the manifest only after its chunks are confirmed.
4. On another device use `LocalClient::read_vault` with a minimum height and sequence. A mirror hint is an application-defined identifier. The empty hint requests the independent backup. Supply an allowlisted resolver. The lower-level `Vault::resolve` requires an authenticated reader for the exact query. A changed manifest restarts the batch. Ordinary advances in block height do not invalidate an unchanged manifest.
5. `vault_order` verifies the original master and produces a payload, secret transport handle and validated master. Retain the handle, sign with the current account credential and verify the threshold delivery before `VerifiedEnvelope::open`. Do not reuse the transport key. For an old K0 backup supply both trusted pins to `Vault::legacy_import`. Only `legacy_vault_order` selects the legacy payload after checking K0 retirement. Open that copy, re-seal under the authenticated Active key and verify it before switching anchors.
6. For each site use `SiteContext` and `SiteMaterial`. At the relying party register explicitly with `enroll`, issue a new challenge per login and verify the signed delegation. `link_from` needs the old site key. `reviewed_login` requires prior enrollment of independent review and a trusted RP-side approval. Persist bindings and consumed challenges atomically. Never auto-enroll a changed subject.

### Mobile bridge

The optional `mobile` feature enables [UniFFI](src/mobile.rs). `pq_auth_site_identity` accepts fixed-width input bytes and returns only the site public key, subject and blind tag. Level 2 requires a separate 32-byte seed. `pq_auth_public_vectors` has no private inputs. Compare its output with `rta-cli pq-auth vectors` and [the shared fixture](../pq-auth-vectors.json). The fixture uses root bytes 0 through 95, independent bytes 96 through 127, account bytes 0 through 15, chain `rta-test`, generation 7, origin `https://app.example.test`, persona `0x01020304` and epoch `0x0102030405060708`.

Run from the workspace root.

```sh
CARGO_BUILD_JOBS=2 RAYON_NUM_THREADS=2 cargo nextest run --locked -p rta-records --features mobile --lib --test pq_auth --test-threads=1 -E 'test(records_q4)'
```
