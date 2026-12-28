# PQ-Auth browser and back-channel SDK

[Protocol](../../docs/verifiable-records-reference.md#pq-auth-device-login-and-recovery) · [中文](../../docs/verifiable-records-reference.zh-CN.md#pq-auth-设备登录与恢复) · [Shared public fixture](../pq-auth-vectors.json)

The SDK uses ES modules. Run these commands from `sdks/ts` with Node 22.12 or newer. Browser tests require OpenSSL on PATH. They use a short-lived test certificate and two loopback HTTPS origins. Certificate exceptions apply only to the test contexts.

```sh
npm ci
npm test
npm run worker
npx playwright install chromium firefox webkit
npm run test:browsers
```

Set `ENGINE` to `chromium`, `firefox` or `webkit` to isolate a run. The test iterates `unsafe-none`, `same-origin` and `same-origin-allow-popups` over the RP and the portal independently. Each pair runs a full-page and a popup-requested exchange. The harness uses a locally signed ES256 ID Token and a synthetic 32-byte PRF result. It checks wrapping, unwrapping, origin-specific derivation, required capabilities and session signing. It does not exercise physical biometrics.

## Integration

1. Pin your issuer, client ID and complete HTTPS callback path on both backends. This profile accepts callbacks without query strings or fragments. Keep one `AuthorizationClient` per secure browser session and one `AuthorizationServer` per registration. Use authenticated server-side storage and atomic code consumption for multi-process deployments.
2. Pass the URL from `client.start()` to `authorize`. Full-page navigation is the default. Optional popup mode checks the sending origin, window and pending state. The site always constructs its own registered callback. Existing COOP headers stay in place.
3. At the portal call `server.validate` before displaying consent. Authenticate the user and authorize the site independently before `server.issue`. Pass the response URL and exact registered callback to `deliver`. The callback transports only `code`, `state` and `iss`.
4. At the site call `client.finish(callback, exchange, verifyIdToken)`. Implement exchange over the authenticated back channel. At the token endpoint use `server.redeem`, then sign the returned claims with the issuer key. Verify the expected signature algorithm and pinned issuer keys before returning claims from `verifyIdToken`. The SDK checks issuer, audience, authorized party, nonce and time. Request expiry uses callback arrival time. ID Token validity uses a fresh clock sample after exchange and signature verification. Tests may pass a millisecond clock function as the fourth argument to `finish`. Pending requests last five minutes. Codes last one minute. Do not log callback URLs or token responses.

## Local keys

Bundle `vault-worker.mjs` and verify the resulting assets against the pinned formal release before loading a dedicated module worker. The worker uses WebCrypto for PRF-derived AES-GCM wrapping, HMAC and HKDF. `@noble/post-quantum` supplies seeded ML-DSA-65 key generation and signing. The only operation that returns seed bytes is `vectors`, which ignores caller inputs and uses the fixed public fixture.

- `assertion` requires user verification. Pass the transaction challenge derived from the exact credential, role and transaction ID. Use `localPrf` with a separate random challenge and credential-specific salt for wrapping. Never include the PRF result in a transaction. If PRF is missing, select another enrolled device or recover explicitly.
- After enrolling an ES256 authenticator, send `device-new` with the compressed public point `sec1`, exact `rpId`, ledger credential name `credId` and `prf`. Persist the wrapped PQ seed with the local credential. Send `device-sign` with that wrapper, the same metadata, a fresh PRF output, role, index and signed-operation digest. Request a UV assertion over the returned challenge and combine it with the PQ signature using `assertionBytes`. These software keys have no hardware non-exportability guarantee.
- Send `{ id, action: "wrap", ctx, prf, secret }` with a 96-byte root and store the returned IV and ciphertext locally. Use typed arrays and transfer their buffers to the worker. Specify `ctx.chain`, 16-byte `ctx.account`, positive `ctx.generation`, registered `ctx.origin`, `ctx.persona`, `ctx.siteEpoch` and `ctx.level`. Use BigInt for u64 values.
- Send `{ id, action: "site", ctx, prf, wrapped, independent, delegation }`. For level 2, use the matching site from a wrapped sync bundle or supply its independent 32-byte seed. To request a signature, obtain `sessionAlg` and `sessionPublicKey` from `sessionKey()` and supply the issuance and expiry seconds, server nonce and optional old-key link. Keep the non-extractable private session key local. The worker constructs the canonical delegation from the site identity and returns the signed CBOR. The RP checks it with the Rust SDK.
- For proximity sync, keep the receiving worker alive from `ctap-sync-init` through `ctap-sync-finish`. The page receives an opaque session ID, QR URI and public key. The worker retains the one-time decapsulation key. Starting a new pairing replaces its previous session. Persist the returned `wrapped` value to restore the root and the transferred level 2 sites under the new device PRF.
- The worker clears temporary byte arrays on exit. JavaScript may retain other copies. The portal, its update channel and application consent logic remain trust boundaries. This package does not host an identity provider or supply production custody.
