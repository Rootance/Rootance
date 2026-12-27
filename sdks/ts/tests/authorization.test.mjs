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
  const ctx = { generation: 7, origin: "https://app.example.test", chain: "qtn-test" };
  const site = { publicKey: pk("l1"), sub: fixture.sub };
  const rp = createHash("sha256").update("id.example.test").digest();
  const sec1 = Buffer.from(
    "036b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296",
    "hex",
  );
  const cred = hybridCredential("k", Buffer.concat([sec1, site.publicKey, rp]), rp);
  assert.equal(
    createHash("sha256")
      .update("QTN-WEBAUTHN-TX-V1")
      .update(new Uint8Array(33))
      .update(cred)
      .digest("hex"),
    "37231b5c87d9b55e40c3d16e9c2cd29b4a60b6e9a176a5b818cf57e69088d17a",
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
    "175ac735d02a779ff9fdf099d6e66042f72e39a36e93ce360cc60ea7d29215dd",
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
