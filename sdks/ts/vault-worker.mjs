import { delegation, signedDelegation, hybridCredential } from "./delegation.mjs";
import {
  createSyncInitiator, respondSyncBundle, finishSyncInitiator, encodeSyncBundle, decodeSyncBundle,
} from "./sync.mjs";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";

const utf8 = (v) => new TextEncoder().encode(v);
const hex = (bytes) => Array.from(bytes, (x) => x.toString(16).padStart(2, "0")).join("");
const base64 = (bytes) =>
  btoa(String.fromCharCode(...bytes))
    .replaceAll("+", "-")
    .replaceAll("/", "_")
    .replace(/=+$/, "");
const sha = async (data) => new Uint8Array(await crypto.subtle.digest("SHA-256", data));
function bytes(...parts) {
  const list = parts.map((p) => (typeof p === "string" ? utf8(p) : p));
  const out = new Uint8Array(list.reduce((n, p) => n + p.length, 0));
  let pos = 0;
  for (const p of list) {
    out.set(p, pos);
    pos += p.length;
  }
  return out;
}
function be(n, width) {
  if (typeof n === "number" && !Number.isSafeInteger(n)) throw new Error("unsafe integer");
  const v = BigInt(n);
  if (v < 0n || BigInt.asUintN(width * 8, v) !== v) throw new Error("integer out of range");
  const out = new Uint8Array(width);
  if (width === 4) new DataView(out.buffer).setUint32(0, Number(v));
  else new DataView(out.buffer).setBigUint64(0, v);
  return out;
}
function checked(c) {
  const url = new URL(c.origin);
  if (
    url.protocol !== "https:" ||
    url.origin !== c.origin ||
    !url.hostname.includes(".") ||
    !/^[a-z0-9.-]+$/.test(url.hostname) ||
    !/[a-z]/.test(url.hostname.split(".").at(-1)) ||
    !c.chain ||
    utf8(c.chain).length > 128 ||
    c.chain.includes("|") ||
    !(c.account instanceof Uint8Array) ||
    c.account.length !== 16 ||
    !c.account.slice(0, 12).some(Boolean) ||
    BigInt(c.generation) === 0n
  )
    throw new Error("invalid site context");
  return bytes(c.chain, "|", c.account, be(c.generation, 8));
}
async function hmac(key, msg) {
  const h = await crypto.subtle.importKey("raw", key, { name: "HMAC", hash: "SHA-256" }, false, [
    "sign",
  ]);
  return new Uint8Array(await crypto.subtle.sign("HMAC", h, msg));
}
async function derive(input, salt, info) {
  const key = await crypto.subtle.importKey("raw", input, "HKDF", false, ["deriveBits"]);
  return new Uint8Array(
    await crypto.subtle.deriveBits({ name: "HKDF", hash: "SHA-512", salt, info }, key, 256),
  );
}
async function material(root, c, independent, level2Sites = []) {
  if (root.byteLength !== 96 || (independent && independent.byteLength !== 32))
    throw new Error("wrong material length");
  const site = checked(c);
  const short = bytes(c.origin, "|", be(c.persona, 4));
  const long = bytes(short, "|", be(c.siteEpoch, 8));
  const blind = await hmac(root.subarray(32, 64), bytes("QTN-PQAUTH-BLIND-V1|", long));
  if (c.level === 2 && !independent) {
    const tag = hex(blind);
    independent = level2Sites.find((s) => hex(s.blindTag) === tag)?.siteSeed;
    if (!independent) throw new Error("missing required site material");
  }
  const sub = await hmac(root.subarray(64), bytes("QTN-PQAUTH-SUB-V2|", short));
  const seed = independent
    ? await derive(
        independent,
        bytes("QTN-PQAUTH-L2-SALT-V1|", c.chain),
        bytes("QTN-PQAUTH-SITE-L2-V1|", c.origin),
      )
    : await derive(
        root.subarray(0, 32),
        bytes("QTN-PQAUTH-L1-SALT-V1|", site),
        bytes("QTN-PQAUTH-SITE-L1-V1|", long),
      );
  return { blind: hex(blind), sub: base64(sub), seed };
}
async function wrappingKey(prf, aad) {
  if (!(prf instanceof Uint8Array) || prf.length !== 32) throw new Error("PRF required");
  const base = await crypto.subtle.importKey("raw", prf, "HKDF", false, ["deriveKey"]);
  return crypto.subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt: aad, info: utf8("QTN-PQAUTH-LOCAL-V1") },
    base,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

// This fixed public fixture is the only operation which returns a seed.
export async function vectors() {
  const sequence = (n, start = 0) => Uint8Array.from({ length: n }, (_, i) => start + i);
  const c = {
    chain: "qtn-test",
    account: sequence(16),
    generation: 7,
    origin: "https://app.example.test",
    persona: 0x01020304,
    siteEpoch: 0x0102030405060708n,
  };
  const { blind, sub, seed: l1 } = await material(sequence(96), c);
  const { seed: l2 } = await material(sequence(96), c, sequence(32, 96));
  const pkHash = async (seed) => {
    const kp = ml_dsa65.keygen(seed);
    kp.secretKey.fill(0);
    return hex(await sha(kp.publicKey));
  };
  return {
    blind,
    sub,
    l1: hex(l1),
    l2: hex(l2),
    pk1_sha256: await pkHash(l1),
    pk2_sha256: await pkHash(l2),
  };
}

const roles = new Set([
  "QTN-WEBAUTHN-TX-V1",
  "QTN-WEBAUTHN-REGISTER-V1",
  "QTN-CREDENTIAL-POP-V1",
  "QTN-RECORDS-ACCOUNT-V1",
  "QTN-RECORDS-RAW-V1",
]);
async function device(data) {
  const { action, rpId, credId, sec1, prf, wrapped, role, digest, index = 0 } = data;
  if (
    typeof rpId !== "string" ||
    !/^[a-z0-9.-]+$/.test(rpId) ||
    typeof credId !== "string" ||
    !(sec1 instanceof Uint8Array) ||
    sec1.length !== 33 ||
    ![2, 3].includes(sec1[0])
  )
    throw new Error("invalid device");
  const rp = await sha(utf8(rpId));
  const aad = bytes("QTN-PQAUTH-DEVICE-V1|", rp, sec1, credId);
  const key = await wrappingKey(prf, aad);
  const creating = action === "device-new";
  const iv = creating ? crypto.getRandomValues(new Uint8Array(12)) : wrapped.iv;
  const aead = { name: "AES-GCM", iv, additionalData: aad };
  const seed = creating
    ? crypto.getRandomValues(new Uint8Array(32))
    : new Uint8Array(await crypto.subtle.decrypt(aead, key, wrapped.ciphertext));
  let kp;
  try {
    kp = ml_dsa65.keygen(seed);
    const publicKey = bytes(sec1, kp.publicKey, rp);
    const credential = hybridCredential(credId, publicKey, rp);
    if (creating)
      return {
        publicKey,
        credential,
        wrapped: { iv, ciphertext: await crypto.subtle.encrypt(aead, key, seed) },
      };
    if (
      !roles.has(role) ||
      !(digest instanceof Uint8Array) ||
      digest.length !== 32 ||
      !Number.isInteger(index) ||
      index < 0 ||
      index >= 8
    )
      throw new Error("invalid role or digest");
    const context = utf8(role);
    const challenge = await sha(bytes(context, Uint8Array.of(index), digest, credential));
    const pqSignature = ml_dsa65.sign(challenge, kp.secretKey, { context });
    return { challenge, pqSignature };
  } finally {
    seed.fill(0);
    kp?.secretKey.fill(0);
  }
}

function clearBundle(bundle) {
  bundle?.rootSecret?.fill(0);
  for (const s of bundle?.level2Sites ?? []) s.siteSeed.fill(0);
}

// Legacy caches hold the 96-byte root. A sync with independent sites keeps the
// complete bundle under the new device PRF so no site seed leaves the worker.
async function openCache(wrapped, key, additionalData) {
  const raw = new Uint8Array(await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: wrapped.iv, additionalData }, key, wrapped.ciphertext,
  ));
  if (raw.length === 96) return { rootSecret: raw, level2Sites: [] };
  try {
    return decodeSyncBundle(raw);
  } finally {
    raw.fill(0);
  }
}

let pendingSync;

async function handle(data) {
  if (data.action === "vectors") return vectors();
  if (data.action === "ctap-sync-init") {
    const s = await createSyncInitiator();
    pendingSync?.decapsulationKey.fill(0);
    pendingSync?.qrSecret.fill(0);
    pendingSync = s;
    return {
      qrUri: s.qrUri,
      encapsulationKey: s.encapsulationKey,
      sessionState: { sessionId: s.sessionId },
    };
  }
  if (data.action === "ctap-sync-respond") {
    const { ctx, prf, wrapped, qrUri, encapsulationKey, level2Sites } = data;
    let cached;
    try {
      const additionalData = bytes("QTN-PQAUTH-CACHE-V1|", checked(ctx));
      const key = await wrappingKey(prf, additionalData);
      cached = await openCache(wrapped, key, additionalData);
      return {
        wireResponse: await respondSyncBundle(qrUri, encapsulationKey, {
          chain: ctx.chain,
          account: ctx.account,
          activeGen: ctx.generation,
          rootSecret: cached.rootSecret,
          level2Sites: level2Sites ?? cached.level2Sites,
        }),
      };
    } finally {
      prf?.fill?.(0);
      clearBundle(cached);
      for (const s of level2Sites ?? []) s?.siteSeed?.fill?.(0);
    }
  }
  if (data.action === "ctap-sync-finish") {
    const { ctx, prf, sessionState, wireResponse } = data;
    let opened, plaintext;
    try {
      if (!pendingSync || !(sessionState?.sessionId instanceof Uint8Array) ||
          hex(sessionState.sessionId) !== hex(pendingSync.sessionId))
        throw new Error("unknown sync session");
      const session = pendingSync;
      pendingSync = undefined;
      opened = await finishSyncInitiator(session, wireResponse);
      const syncedCtx = {
        ...ctx,
        chain: opened.chain,
        account: opened.account,
        generation: opened.activeGen,
      };
      const additionalData = bytes("QTN-PQAUTH-CACHE-V1|", checked(syncedCtx));
      const key = await wrappingKey(prf, additionalData);
      const iv = crypto.getRandomValues(new Uint8Array(12));
      plaintext = opened.level2Sites.length ? encodeSyncBundle(opened) : opened.rootSecret;
      const ciphertext = await crypto.subtle.encrypt(
        { name: "AES-GCM", iv, additionalData },
        key,
        plaintext,
      );
      return {
        chain: opened.chain,
        account: opened.account,
        activeGen: opened.activeGen,
        wrapped: { iv, ciphertext },
        level2SiteCount: opened.level2Sites.length,
      };
    } finally {
      prf?.fill?.(0);
      plaintext?.fill(0);
      clearBundle(opened);
    }
  }
  const { action, ctx, prf, secret, wrapped, independent } = data;
  let cached, seed, keys;
  try {
    if (action === "device-new" || action === "device-sign") return await device(data);
    const additionalData = bytes("QTN-PQAUTH-CACHE-V1|", checked(ctx));
    const key = await wrappingKey(prf, additionalData);
    if (action === "wrap") {
      if (!(secret instanceof Uint8Array) || secret.length !== 96) throw new Error("expected root");
      const iv = crypto.getRandomValues(new Uint8Array(12));
      const ciphertext = await crypto.subtle.encrypt(
        { name: "AES-GCM", iv, additionalData },
        key,
        secret,
      );
      return { iv, ciphertext };
    }
    if (
      action !== "site" ||
      (ctx.level !== 1 && ctx.level !== 2) ||
      (ctx.level === 1 && independent)
    )
      throw new Error("missing required site material");
    cached = await openCache(wrapped, key, additionalData);
    const m = await material(cached.rootSecret, ctx, independent, cached.level2Sites);
    seed = m.seed;
    keys = ml_dsa65.keygen(seed);
    const result = { blind: m.blind, sub: m.sub, publicKey: keys.publicKey };
    if (data.delegation) {
      const body = delegation(ctx, result, data.delegation);
      const signature = ml_dsa65.sign(body, keys.secretKey, {
        context: utf8("QTN-PQAUTH-SESSION-V1"),
      });
      result.signed = signedDelegation(body, signature);
    }
    return result;
  } finally {
    clearBundle(cached);
    for (const buf of [prf, secret, independent, seed, keys?.secretKey])
      if (buf instanceof Uint8Array) buf.fill(0);
  }
}
if (
  typeof DedicatedWorkerGlobalScope !== "undefined" &&
  self instanceof DedicatedWorkerGlobalScope
) {
  self.onmessage = async ({ data }) => {
    try {
      self.postMessage({ id: data.id, result: await handle(data) });
    } catch {
      self.postMessage({ id: data.id, error: "PQ-Auth operation failed" });
    }
  };
}
