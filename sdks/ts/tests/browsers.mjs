// Local HTTPS integration test. No external provider, user data or trust store.
import { chromium, firefox, webkit } from "playwright";
import { build } from "esbuild";
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { createServer } from "node:https";
import { generateKeyPairSync, sign, verify } from "node:crypto";
import { once } from "node:events";
import assert from "node:assert/strict";
import { AuthorizationServer, AuthorizationClient } from "../authorization.mjs";

const pem = execFileSync(
  "openssl",
  [
    "req",
    "-x509",
    "-newkey",
    "ec",
    "-pkeyopt",
    "ec_paramgen_curve:P-256",
    "-nodes",
    "-days",
    "1",
    "-subj",
    "/CN=localhost",
    "-keyout",
    "-",
    "-out",
    "-",
  ],
  { stdio: ["ignore", "pipe", "ignore"] },
);
const browserJs = readFileSync(new URL("../browser.mjs", import.meta.url));
const fixture = JSON.parse(readFileSync(new URL("../../pq-auth-vectors.json", import.meta.url)));
const worker = (
  await build({ entryPoints: ["vault-worker.mjs"], write: false, bundle: true, format: "esm" })
).outputFiles[0].contents;
const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
const jwt = (claims) => {
  const data =
    Buffer.from('{"alg":"ES256","typ":"JWT"}').toString("base64url") +
    "." +
    Buffer.from(JSON.stringify(claims)).toString("base64url");
  return (
    data +
    "." +
    sign("sha256", Buffer.from(data), { key: privateKey, dsaEncoding: "ieee-p1363" }).toString(
      "base64url",
    )
  );
};
function verifyJwt(token) {
  const [h, p, s] = token.split(".");
  assert.ok(
    verify(
      "sha256",
      Buffer.from(h + "." + p),
      { key: publicKey, dsaEncoding: "ieee-p1363" },
      Buffer.from(s, "base64url"),
    ),
  );
  return JSON.parse(Buffer.from(p, "base64url"));
}

let rp, issuer, config, client, authority, sitePolicy, portalPolicy, popup, flows;
function handler(portal) {
  return async (req, res) => {
    try {
      const url = new URL(req.url, portal ? issuer : rp);
      res.setHeader("Cache-Control", "no-store");
      res.setHeader("Referrer-Policy", "no-referrer");
      res.setHeader("Cross-Origin-Opener-Policy", portal ? portalPolicy : sitePolicy);
      if (url.pathname === "/browser.mjs" || url.pathname === "/worker.mjs") {
        res.setHeader("Content-Type", "application/javascript");
        return res.end(url.pathname === "/worker.mjs" ? worker : browserJs);
      }
      res.setHeader("Content-Type", "text/html");
      if (!portal && url.pathname === "/") {
        const request = client.start();
        return res.end(
          `<button id=start>Login</button><script type=module>
          import { authorize } from "/browser.mjs";
          document.querySelector("#start").onclick=()=>authorize(` +
            JSON.stringify(request) +
            `,{popup:` +
            popup +
            `,timeoutMs:2200});
          </script>`,
        );
      }
      if (portal && url.pathname === "/authorize") {
        const isPopup = url.searchParams.get("display") === "popup";
        authority.validate(url);
        flows.push(isPopup ? "popup" : "redirect");
        // The test user has already approved the local RP.
        const callback = authority.issue(url, "fixture");
        return res.end(
          `<script type=module>
          import { deliver } from "/browser.mjs";
          deliver(` +
            JSON.stringify(callback) +
            "," +
            JSON.stringify(config.redirectUri) +
            `);
          </script>`,
        );
      }
      if (!portal && url.pathname === "/full/callback") {
        const who = await client.finish(
          url.href,
          (b) => ({ id_token: jwt(authority.redeem(b)) }),
          verifyJwt,
        );
        assert.equal(who, "fixture");
        return res.end("<main>complete</main>");
      }
      res.writeHead(404).end();
    } catch (e) {
      console.error(e);
      res.writeHead(400).end("rejected");
    }
  };
}

const servers = [];
async function listen(portal) {
  const s = createServer({ key: pem, cert: pem }, handler(portal));
  s.listen(0, "127.0.0.1");
  servers.push(s);
  await once(s, "listening");
  return "https://127.0.0.1:" + s.address().port;
}

async function checkWorker(page) {
  const results = await page.evaluate(async () => {
    const { prfOutput, sessionKey } = await import("/browser.mjs");
    let denied = false;
    try {
      prfOutput({ getClientExtensionResults: () => ({ prf: { enabled: false } }) });
    } catch {
      denied = true;
    }
    const w = new Worker("/worker.mjs", { type: "module" });
    const call = (data) =>
      new Promise((resolve, reject) => {
        const t = setTimeout(() => reject(new Error("worker timeout")), 8000);
        w.onmessage = (e) => {
          clearTimeout(t);
          resolve(e.data);
        };
        w.onerror = (e) => {
          clearTimeout(t);
          reject(new Error(e.message));
        };
        w.postMessage(data);
      });
    const { result } = await call({ action: "vectors" });
    const ctx = {
      chain: "qtn-test",
      account: Uint8Array.from({ length: 16 }, (_, i) => i),
      generation: 7n,
      origin: "https://app.example.test",
      persona: 0x01020304,
      siteEpoch: 0x0102030405060708n,
      level: 1,
    };
    const secret = Uint8Array.from({ length: 96 }, (_, i) => i);
    const prf = crypto.getRandomValues(new Uint8Array(32));
    const { result: wrapped } = await call({ action: "wrap", secret, ctx, prf });
    const { privateKey, sessionPublicKey, sessionAlg } = await sessionKey();
    const device = { rpId: "id.example.test", credId: "k", sec1: sessionPublicKey, prf };
    const { result: enrolled } = await call({ ...device, action: "device-new" });
    const signed = {
      ...device,
      action: "device-sign",
      wrapped: enrolled.wrapped,
      role: "QTN-WEBAUTHN-TX-V1",
      digest: new Uint8Array(32),
    };
    const { result: auth } = await call(signed);
    const wrongRp = await call({ ...signed, rpId: "wrong.example.test" });
    const dual =
      auth.challenge.length === 32 &&
      auth.pqSignature.length === 3309 &&
      enrolled.publicKey.length === 2017 &&
      !("secretKey" in enrolled) &&
      !!wrongRp.error;
    const issued = Math.floor(Date.now() / 1000);
    const delegation = {
      sessionPublicKey,
      sessionAlg,
      issued,
      expires: issued + 300,
      nonce: crypto.getRandomValues(new Uint8Array(32)),
    };
    const { result: site } = await call({ action: "site", wrapped, ctx, prf, delegation });
    const opaque = await call({ action: "site", wrapped, ctx, prf, delegation: new Uint8Array(4) });
    const wrong = await call({ action: "site", wrapped, ctx: { ...ctx, generation: 8n }, prf });
    const noL2 = await call({ action: "site", wrapped, ctx: { ...ctx, level: 2 }, prf });
    const independent = crypto.getRandomValues(new Uint8Array(32));
    const l2 = { ...ctx, level: 2 };
    const { result: original } = await call({ action: "site", wrapped, ctx: l2, prf, independent });
    const blindTag = Uint8Array.from(original.blind.match(/../g), (s) => parseInt(s, 16));
    const { result: init } = await call({ action: "ctap-sync-init" });
    const { result: response } = await call({
      action: "ctap-sync-respond", wrapped, ctx, prf,
      qrUri: init.qrUri, encapsulationKey: init.encapsulationKey,
      level2Sites: [{ blindTag, siteSeed: independent }],
    });
    const newPrf = crypto.getRandomValues(new Uint8Array(32));
    const { result: synced } = await call({
      action: "ctap-sync-finish", ctx, prf: newPrf,
      sessionState: init.sessionState, wireResponse: response.wireResponse,
    });
    const restored = { action: "site", wrapped: synced.wrapped, ctx: l2, prf: newPrf };
    const { result: recovered } = await call(restored);
    const other = await call({ ...restored, ctx: { ...l2, origin: "https://other.example.test" } });
    const missing = await call({ action: "wrap", secret, ctx });
    w.terminate();
    return {
      result,
      denied,
      ok:
        dual &&
        Object.keys(init.sessionState).join() === "sessionId" &&
        synced.level2SiteCount === 1 &&
        recovered.publicKey.every((v, i) => v === original.publicKey[i]) &&
        !!other.error &&
        site?.sub === result.sub &&
        site.publicKey.length === 1952 &&
        site.signed.length > 5000 &&
        !privateKey.extractable &&
        !!opaque.error &&
        !!wrong.error &&
        !!noL2.error &&
        !!missing.error,
    };
  });
  assert.deepEqual(results, { result: fixture, denied: true, ok: true });
}

const policies = ["unsafe-none", "same-origin", "same-origin-allow-popups"];
try {
  rp = await listen(false);
  issuer = await listen(true);
  config = { issuer, clientId: "local", redirectUri: rp + "/full/callback" };
  for (const engine of [chromium, firefox, webkit]) {
    const name = engine.name();
    if (process.env.ENGINE && process.env.ENGINE !== name) continue;
    console.log("Launching", name);
    const browser = await engine.launch({
      timeout: 20000,
      headless: true,
      executablePath: process.env[name.toUpperCase() + "_BIN"],
    });
    try {
      const context = await browser.newContext({ ignoreHTTPSErrors: true });
      const page = await context.newPage();
      page.setDefaultTimeout(10000);
      const matrix = [];
      let first = true;
      for (sitePolicy of policies)
        for (portalPolicy of policies)
          for (popup of [false, true]) {
            if (process.env.TRACE_FLOWS) console.log(name, sitePolicy, portalPolicy, popup);
            client = new AuthorizationClient(config);
            authority = new AuthorizationServer(config);
            flows = [];
            await page.goto(rp);
            if (first) {
              await checkWorker(page);
              first = false;
            }
            await page.click("#start");
            await page.locator("main").waitFor();
            assert.equal(await page.textContent("main"), "complete");
            const mode = flows.join(",");
            if (popup) {
              assert.ok(["popup", "popup,redirect", "redirect"].includes(mode));
              matrix.push(mode === "popup" ? "message" : "fallback");
            } else assert.equal(mode, "redirect");
          }
      console.log(
        name,
        browser.version(),
        "18/18. Popup paths in row-major order",
        matrix.join(" "),
      );
    } finally {
      await browser.close();
    }
  }
} finally {
  for (const server of servers) {
    server.closeAllConnections();
    server.close();
  }
}
