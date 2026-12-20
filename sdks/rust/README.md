# QVSP Rust client

[QVSP](../../docs/qvsp.md) · [中文技术文档](../../docs/qvsp.zh-CN.md) · [Wire format](../../docs/api-reference.md#qvsp)

This workspace crate builds signed-request inputs and checks application bodies for the isolated dMsg two-table exercise. `LocalClient` uses loopback HTTP. For remote deployments use an authenticated transport and the same `AppQuery`, `AppProof` and pinned `SimplexVerifierTrust` types from `qtn-core`. Keep keys and user authorization outside the transport.

1. Install `dmsg::blueprint(app, handle_gas, device_gas, max_debit_gas)` from a PQ-locked application account. Obtain and pin the two collection references from finalized collection proofs.
2. Build a `Handle` or `Device` input. For registration, run `dmsg::check_for_cosign` against the expected reference and perform application-specific eligibility checks before signing. A device registration must declare its `raw_claim()`.
3. Sign the request with `sign_passkey_tx_for_chain`. Each extra signer signs the same transaction ID using the appropriate QVSP signature context. Attach signatures in projection order. See the [complete signing example](tests/dmsg.rs).
4. Use `LocalClient::submit`. Treat a queued transaction as pending until a finalized proof confirms the expected write. Read using `dmsg::read` with the expected collection and a minimum height, then compare the returned identity with the intended user.

During shadow reads, pass an independently authenticated legacy reader to `dmsg::compare_with_legacy`. The adapter compares normalized entries and returns an error on mismatch or either backend failing. The test supplies local fixtures for the legacy side and keeps both matching and diverging cases.

The example uses ASCII alphanumerics, hyphens and underscores in handles. It lowercases the key and pads the 12-byte Xid with trailing zeros to 32 bytes. Device keys are the original Xid followed by 32 device ID bytes. The prefix attribute is lowercase hex of the first six Xid bytes. Schema IDs are SHA-256 of the ASCII strings `HANDLE_V1` and `DEVICE_V1`. The schema and normalization rules are local to this exercise. The client checks lengths, record keys, public-key digest, owner, role and permissions. Checking the provenance of imported identities is the application operator’s responsibility.

Run the isolated exercise from the repository root.

```bash
CARGO_BUILD_JOBS=2 RAYON_NUM_THREADS=2 cargo nextest run --locked -p qtn-qvsp-client --test dmsg --success-output=immediate
```

It provisions test accounts on a local development gateway and checks signed writes, both proof encodings, rejected updates, revocation, expiry, witness-free replay and state reconstruction. The fixture prints actual response-body lengths and timings. It does not contact ICP or migrate users.

## Guarded encryption and extraction

On a Q2-enabled Simplex network, configure pinned trust and a minimum finalized height. `LocalClient::seal_app` verifies a candidate identity key against the same-root directory and seals a typed envelope. Keep its canonical CBOR. `LocalClient::app_order` verifies the envelope’s original master for extraction and builds a payload with an inline transport public key and up to four formal APPR keys in guard order. Sign it for the same chain, then use `submit`. Keep the transport secret for local recovery after finality. See [guarded extraction](../../docs/qvsp.md#guarded-key-extraction).

## Organization test orders

Supply a pinned `SimplexVerifierTrust`, a minimum acceptable height, the expected subscriber and an exact `OrgClaimInputRef`. `LocalClient::organization_order` fetches the RA and claim record proofs and checks one certified head. If the head changes between reads, retry the pair. It verifies CSR proof of possession and the requested [profile](../../docs/qvsp.md#organization-claims-and-issuance), then returns a payload for passkey signing. Supply fresh bound attestor evidence for every required domain. Use `submit` and wait for a finalized threshold receipt.
