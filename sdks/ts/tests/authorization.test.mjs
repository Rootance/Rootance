import { readFileSync } from "node:fs";
import test from "node:test";
import assert from "node:assert/strict";
import { AuthorizationServer, AuthorizationClient } from "../authorization.mjs";
import { vectors } from "../vault-worker.mjs";
import { prfOutput } from "../browser.mjs";

const config = {
  issuer: "https://id.example.test",
  clientId: "app",
  redirectUri: "https://app.example.test/full/callback",
};
const fixture = () => {
  const client = new AuthorizationClient(config);
  const server = new AuthorizationServer(config);
  const request = client.start(0);
  const callback = server.issue(request, "subject", 0);
  return { client, server, request, callback };
};
test("PQ-Auth public vectors, including ML-DSA public keys", async () => {
  assert.deepEqual(
    await vectors(),
    JSON.parse(readFileSync(new URL("../../pq-auth-vectors.json", import.meta.url))),
  );
  assert.throws(() => prfOutput({ getClientExtensionResults: () => ({}) }), /PRF unavailable/);
});
test("complete registered callback, PKCE and one-shot exchange", async () => {
  const { client, server, request, callback } = fixture();
  for (const [k, v] of [
    ["redirect_uri", config.redirectUri + "2"],
    ["code_challenge_method", "plain"],
    ["client_id", "other"],
  ]) {
    const u = new URL(request);
    u.searchParams.set(k, v);
    assert.throws(() => server.issue(u.href, "x", 0));
  }
  const wrong = new URL(callback);
  wrong.searchParams.set("state", "wrong");
  await assert.rejects(
    client.finish(
      wrong.href,
      () => assert.fail(),
      () => assert.fail(),
      1,
    ),
  );
  let captured;
  const exchange = (body) => {
    captured = body;
    assert.throws(() => server.redeem({ ...body, verifier: "A".repeat(43) }, 1));
    return { id_token: server.redeem(body, 1) };
  };
  assert.equal(await client.finish(callback, exchange, (x) => x, 1), "subject");
  assert.throws(() => server.redeem(captured, 2));
  await assert.rejects(client.finish(callback, exchange, (x) => x, 2));
});
test("reject mismatched verified claims, duplicate and late callbacks", async () => {
  for (const bad of [
    { iss: "other" },
    { nonce: "other" },
    { aud: "other" },
    { aud: ["app", "other"] },
    { azp: "other" },
    { exp: 0 },
  ]) {
    const { client, server, callback } = fixture();
    await assert.rejects(
      client.finish(
        callback,
        (b) => ({ id_token: server.redeem(b, 1) }),
        (c) => ({ ...c, ...bad }),
        1,
      ),
    );
  }
  for (const now of [60000, 300000]) {
    const { client, server, callback } = fixture();
    await assert.rejects(
      client.finish(
        callback,
        (b) => ({ id_token: server.redeem(b, now) }),
        (x) => x,
        now,
      ),
    );
  }
  const { client, callback } = fixture();
  await assert.rejects(
    client.finish(
      callback + "&state=another",
      () => assert.fail(),
      () => assert.fail(),
      1,
    ),
  );
});

test("canonical delegation matches Rust", async () => {
  const { ml_dsa65 } = await import("@noble/post-quantum/ml-dsa.js");
  const { delegation, hybridCredential } = await import("../delegation.mjs");
  const { createHash } = await import("node:crypto");
  const fixture = await vectors();
  const pk = (name) => ml_dsa65.keygen(Buffer.from(fixture[name], "hex")).publicKey;
  const ctx = { generation: 7, origin: "https://app.example.test", chain: "rta-test" };
  const site = { publicKey: pk("l1"), sub: fixture.sub };
  const rp = createHash("sha256").update("id.example.test").digest();
  const sec1 = Buffer.from(
    "036b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296",
    "hex",
  );
  const cred = hybridCredential("k", Buffer.concat([sec1, site.publicKey, rp]), rp);
  assert.equal(
    createHash("sha256")
      .update("RTA-WEBAUTHN-TX-V1")
      .update(new Uint8Array(33))
      .update(cred)
      .digest("hex"),
    "48f5e12df0c15535e975fe43648c3470dea6f42bd5521144827d59f18c33130d",
  );
  const req = {
    sessionAlg: -49,
    sessionPublicKey: pk("l2"),
    issued: 10,
    expires: 28810,
    nonce: Uint8Array.from({ length: 32 }, (_, i) => i),
  };
  assert.equal(
    createHash("sha256")
      .update(delegation(ctx, site, req))
      .digest("hex"),
    "77918c59c69f25410c84ab6d24a19720d091f6e353f540f72e5ed35ba73bdf28",
  );
  assert.throws(() => delegation(ctx, site, { ...req, expires: 28811 }));
  assert.throws(() => delegation(ctx, site, { ...req, sessionPublicKey: site.publicKey }));
});

test("callback and verified token use separate clock samples", async () => {
  for (const [delay, valid] of [[0, true], [299949, true], [299950, false]]) {
    let now = 2950;
    const { client, server, callback } = fixture();
    const finish = () => client.finish(
      callback,
      async (body) => ({ id_token: server.redeem(body, (now = 3050)) }),
      async (token) => {
        now += delay;
        return token;
      },
      () => now,
    );
    if (valid) assert.equal(await finish(), "subject");
    else await assert.rejects(finish());
    await assert.rejects(finish());
  }
});

test("authorization server bounds pending code table capacity", async () => {
  const server = new AuthorizationServer({ ...config, maxPendingCodes: 2 });
  const c1 = new AuthorizationClient(config);
  const c2 = new AuthorizationClient(config);
  const c3 = new AuthorizationClient(config);
  const cb1 = server.issue(c1.start(0), "s1", 0);
  const cb2 = server.issue(c2.start(1), "s2", 1);
  const cb3 = server.issue(c3.start(2), "s3", 2);
  await assert.rejects(
    c1.finish(
      cb1,
      (b) => ({ id_token: server.redeem(b, 3) }),
      (x) => x,
      3,
    ),
  );
  assert.equal(
    await c2.finish(
      cb2,
      (b) => ({ id_token: server.redeem(b, 3) }),
      (x) => x,
      3,
    ),
    "s2",
  );
  assert.equal(
    await c3.finish(
      cb3,
      (b) => ({ id_token: server.redeem(b, 3) }),
      (x) => x,
      3,
    ),
    "s3",
  );
});

test("RFC-005 Wave S2 PQ-CTAP-Sync cross-language vectors and ML-KEM-768 near-field roundtrip", async () => {
  const {
    createSyncInitiator,
    deriveSyncKeyAndNonce,
    finishSyncInitiator,
    formatSyncQrUri,
    openSyncAead,
    respondSyncBundle,
    sealSyncAead,
  } = await import("../sync.mjs");

  const seq = (n, s) => Uint8Array.from({ length: n }, (_, i) => s + i);
  const hex = (b) => Buffer.from(b).toString("hex");
  const sessionId = seq(16, 0x10);
  const ekSha256 = seq(32, 0x30);
  const qrSecret = seq(32, 0x50);
  const kemSs = seq(32, 0x70);
  const ctSha256 = seq(32, 0x90);
  const qrUri = formatSyncQrUri({ sessionId, ekSha256, qrSecret });
  assert.equal(
    qrUri,
    "rta-pqsync://v1/ARAREhMUFRYXGBkaGxwdHh8wMTIzNDU2Nzg5Ojs8PT4_QEFCQ0RFRkdISUpLTE1OT1BRUlNUVVZXWFlaW1xdXl9gYWJjZGVmZ2hpamtsbW5v",
  );
  const { key, nonce } = await deriveSyncKeyAndNonce(kemSs, qrSecret, sessionId, ekSha256, ctSha256);
  assert.equal(hex(key), "e8be37c2b70ddf9af3f7088b66c5d275121c6b741cce5f910fbb9730e93a7c5f");
  assert.equal(hex(nonce), "c3c30da3c23f48f923adc1e0");
  const bundle = {
    chain: "rta-test",
    account: seq(16, 1),
    activeGen: 7n,
    rootSecret: seq(96, 0),
    level2Sites: [{ blindTag: seq(32, 0xa0), siteSeed: seq(32, 0xc0) }],
  };
  const aead = await sealSyncAead(kemSs, qrSecret, sessionId, ekSha256, ctSha256, bundle);
  assert.equal(
    hex(aead),
    "31c52bc02493d2c43acc793b97766237e6cf00eb216bb4785e9a9ed554e92a2a9833cd4ae9a3ce18462889ad4ee1994d0a9e816b2337e50fa0b570fd31afcb6e5096ac5f60be8afc5edc5ef66648e273854d3aab10b185aa998721b4f1c743a6854711f8cdb6839ea624fdccc4d98f4321ebfbf6016abb45a49e9e8ffeccfb0f79d4fa9e85d3e45bbbc838e4111f975f2a7b56d9b7080bdde650d7ad018c0437cc7eb8ed990d61a9a65fa5e8e720f46aef11b1c128d3e7ae7f74ffaf732ddc769ce8825145efa1c4a9ed5c06006e6b9a2c7020b8",
  );
  const openedVec = await openSyncAead(kemSs, qrSecret, sessionId, ekSha256, ctSha256, aead);
  assert.deepEqual(openedVec.rootSecret, seq(96, 0));

  // Full end-to-end ML-KEM-768 + QR proximity secret roundtrip & MITM rejection:
  const init = await createSyncInitiator();
  const attacker = await createSyncInitiator();
  await assert.rejects(
    respondSyncBundle(init.qrUri, attacker.encapsulationKey, bundle),
    /PQ_CTAP_SYNC_EK_HASH_MISMATCH/,
  );
  const wire = await respondSyncBundle(init.qrUri, init.encapsulationKey, bundle);
  assert.ok(wire.length < 4096);
  const recovered = await finishSyncInitiator(init, wire);
  assert.equal(recovered.chain, "rta-test");
  assert.equal(recovered.activeGen, 7n);
  assert.deepEqual(recovered.rootSecret, seq(96, 0));
  assert.equal(recovered.level2Sites.length, 1);
  assert.deepEqual(recovered.level2Sites[0].siteSeed, seq(32, 0xc0));
});
