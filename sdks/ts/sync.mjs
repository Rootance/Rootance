// RFC-005 §6.1: PQ-CTAP-Sync near-field device-to-device root & Level-2 site sync.
// Uses FIPS 203 ML-KEM-768 + 256-bit QR proximity secret + HKDF-SHA512 + ChaCha20-Poly1305.
import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";

export const PQ_CTAP_SYNC_URI_PREFIX = "rta-pqsync://v1/";
export const PQ_CTAP_SYNC_QR_BYTES = 81;
export const PQ_CTAP_SYNC_EK_BYTES = 1184;
export const PQ_CTAP_SYNC_DK_BYTES = 2400;
export const PQ_CTAP_SYNC_CT_BYTES = 1088;
export const MAX_PQ_CTAP_SYNC_L2_SITES = 256;

const utf8 = (s) => new TextEncoder().encode(s);
const concat = (...parts) => {
  const list = parts.map((p) => (typeof p === "string" ? utf8(p) : p));
  const out = new Uint8Array(list.reduce((n, p) => n + p.length, 0));
  let pos = 0;
  for (const p of list) {
    out.set(p, pos);
    pos += p.length;
  }
  return out;
};
const sha256 = async (data) => new Uint8Array(await crypto.subtle.digest("SHA-256", data));
const b64uEncode = (bytes) =>
  btoa(String.fromCharCode(...bytes))
    .replaceAll("+", "-")
    .replaceAll("/", "_")
    .replace(/=+$/, "");
function b64uDecode(str) {
  if (!/^[A-Za-z0-9_-]+$/.test(str)) throw new Error("invalid base64url");
  const padded = str.replaceAll("-", "+").replaceAll("_", "/") + "===".slice((str.length + 3) % 4);
  const bin = atob(padded);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  if (b64uEncode(out) !== str) throw new Error("noncanonical base64url");
  return out;
}
function ctEq(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

// Pure-JS RFC 8439 ChaCha20-Poly1305 (works identically in WebKit/Firefox/Chromium Workers & Node).
const rotl32 = (v, n) => ((v << n) | (v >>> (32 - n))) >>> 0;
function chacha20Block(key, counter, nonce) {
  const kv = new DataView(key.buffer, key.byteOffset, 32);
  const nv = new DataView(nonce.buffer, nonce.byteOffset, 12);
  const init = new Uint32Array([
    0x61707865,
    0x3320646e,
    0x79622d32,
    0x6b206574,
    kv.getUint32(0, true),
    kv.getUint32(4, true),
    kv.getUint32(8, true),
    kv.getUint32(12, true),
    kv.getUint32(16, true),
    kv.getUint32(20, true),
    kv.getUint32(24, true),
    kv.getUint32(28, true),
    counter >>> 0,
    nv.getUint32(0, true),
    nv.getUint32(4, true),
    nv.getUint32(8, true),
  ]);
  const s = new Uint32Array(init);
  const qr = (a, b, c, d) => {
    s[a] = (s[a] + s[b]) >>> 0;
    s[d] = rotl32(s[d] ^ s[a], 16);
    s[c] = (s[c] + s[d]) >>> 0;
    s[b] = rotl32(s[b] ^ s[c], 12);
    s[a] = (s[a] + s[b]) >>> 0;
    s[d] = rotl32(s[d] ^ s[a], 8);
    s[c] = (s[c] + s[d]) >>> 0;
    s[b] = rotl32(s[b] ^ s[c], 7);
  };
  for (let i = 0; i < 10; i++) {
    qr(0, 4, 8, 12);
    qr(1, 5, 9, 13);
    qr(2, 6, 10, 14);
    qr(3, 7, 11, 15);
    qr(0, 5, 10, 15);
    qr(1, 6, 11, 12);
    qr(2, 7, 8, 13);
    qr(3, 4, 9, 14);
  }
  const out = new Uint8Array(64);
  const ov = new DataView(out.buffer);
  for (let i = 0; i < 16; i++) ov.setUint32(i * 4, (s[i] + init[i]) >>> 0, true);
  s.fill(0);
  init.fill(0);
  return out;
}
function chacha20Xor(key, counter, nonce, input) {
  const out = new Uint8Array(input.length);
  for (let off = 0, b = 0; off < input.length; off += 64, b++) {
    const ks = chacha20Block(key, counter + b, nonce);
    const end = Math.min(64, input.length - off);
    for (let i = 0; i < end; i++) out[off + i] = input[off + i] ^ ks[i];
    ks.fill(0);
  }
  return out;
}
function leBytesToBigInt(buf, off, len) {
  let v = 0n;
  for (let i = len - 1; i >= 0; i--) v = (v << 8n) | BigInt(buf[off + i]);
  return v;
}
function poly1305Tag(otk, aad, ct) {
  const r = leBytesToBigInt(otk, 0, 16) & 0x0ffffffc0ffffffc0ffffffc0fffffffn;
  const s = leBytesToBigInt(otk, 16, 16);
  const P = (1n << 130n) - 5n;
  const pad16 = (n) => (16 - (n % 16)) % 16;
  const lens = new Uint8Array(16);
  const lv = new DataView(lens.buffer);
  lv.setBigUint64(0, BigInt(aad.length), true);
  lv.setBigUint64(8, BigInt(ct.length), true);
  const macInput = concat(aad, new Uint8Array(pad16(aad.length)), ct, new Uint8Array(pad16(ct.length)), lens);
  let acc = 0n;
  for (let off = 0; off < macInput.length; off += 16) {
    const n = leBytesToBigInt(macInput, off, 16) + (1n << 128n);
    acc = ((acc + n) * r) % P;
  }
  let tagVal = (acc + s) & ((1n << 128n) - 1n);
  const tag = new Uint8Array(16);
  for (let i = 0; i < 16; i++) {
    tag[i] = Number(tagVal & 0xffn);
    tagVal >>= 8n;
  }
  return tag;
}
function chacha20Poly1305Seal(key, nonce, plaintext, aad) {
  const blk0 = chacha20Block(key, 0, nonce);
  const otk = blk0.subarray(0, 32);
  const ct = chacha20Xor(key, 1, nonce, plaintext);
  const tag = poly1305Tag(otk, aad, ct);
  blk0.fill(0);
  return concat(ct, tag);
}
function chacha20Poly1305Open(key, nonce, ctAndTag, aad) {
  if (ctAndTag.length < 16) throw new Error("PQ_CTAP_SYNC_AEAD_SHORT");
  const ct = ctAndTag.subarray(0, ctAndTag.length - 16);
  const tag = ctAndTag.subarray(ctAndTag.length - 16);
  const blk0 = chacha20Block(key, 0, nonce);
  const expected = poly1305Tag(blk0.subarray(0, 32), aad, ct);
  blk0.fill(0);
  if (!ctEq(tag, expected)) throw new Error("PQ_CTAP_SYNC_AEAD_AUTH_FAILED");
  return chacha20Xor(key, 1, nonce, ct);
}

export function syncAad(sessionId, ekSha256) {
  return concat("RTA-PQAUTH-SYNC-AAD-V1|", sessionId, ekSha256);
}

export async function deriveSyncKeyAndNonce(kemSs, qrSecret, sessionId, ekSha256, ctSha256) {
  const ikm = concat(kemSs, qrSecret);
  const salt = concat("RTA-PQAUTH-SYNC-SALT-V1|", sessionId, ekSha256, ctSha256);
  try {
    const base = await crypto.subtle.importKey("raw", ikm, "HKDF", false, ["deriveBits"]);
    const okm = new Uint8Array(
      await crypto.subtle.deriveBits(
        { name: "HKDF", hash: "SHA-512", salt, info: utf8("RTA-PQAUTH-SYNC-V1") },
        base,
        44 * 8,
      ),
    );
    const key = okm.slice(0, 32);
    const nonce = okm.slice(32, 44);
    okm.fill(0);
    return { key, nonce };
  } finally {
    ikm.fill(0);
  }
}

export function formatSyncQrUri({ sessionId, ekSha256, qrSecret }) {
  if (
    !(sessionId instanceof Uint8Array) ||
    sessionId.length !== 16 ||
    !sessionId.some(Boolean) ||
    !(ekSha256 instanceof Uint8Array) ||
    ekSha256.length !== 32 ||
    !ekSha256.some(Boolean) ||
    !(qrSecret instanceof Uint8Array) ||
    qrSecret.length !== 32 ||
    !qrSecret.some(Boolean)
  )
    throw new Error("invalid QR payload fields");
  const raw = concat(Uint8Array.of(1), sessionId, ekSha256, qrSecret);
  try {
    return PQ_CTAP_SYNC_URI_PREFIX + b64uEncode(raw);
  } finally {
    raw.fill(0);
  }
}

export function parseSyncQrUri(uri) {
  if (typeof uri !== "string" || !uri.startsWith(PQ_CTAP_SYNC_URI_PREFIX))
    throw new Error("PQ_CTAP_SYNC_INVALID_URI_SCHEME");
  const raw = b64uDecode(uri.slice(PQ_CTAP_SYNC_URI_PREFIX.length));
  try {
    if (raw.length !== PQ_CTAP_SYNC_QR_BYTES || raw[0] !== 1)
      throw new Error("PQ_CTAP_SYNC_INVALID_QR");
    const sessionId = raw.slice(1, 17);
    const ekSha256 = raw.slice(17, 49);
    const qrSecret = raw.slice(49, 81);
    if (!sessionId.some(Boolean) || !ekSha256.some(Boolean) || !qrSecret.some(Boolean))
      throw new Error("PQ_CTAP_SYNC_ZERO_QR_FIELD");
    return { sessionId, ekSha256, qrSecret };
  } finally {
    raw.fill(0);
  }
}

export function encodeSyncBundle({ chain, account, activeGen, rootSecret, level2Sites = [] }) {
  const chainBytes = utf8(chain);
  const gen = BigInt(activeGen);
  if (
    !chainBytes.length ||
    chainBytes.length > 128 ||
    chain.includes("|") ||
    !(account instanceof Uint8Array) ||
    account.length !== 16 ||
    !account.slice(0, 12).some(Boolean) ||
    gen <= 0n ||
    gen > 0xffffffffffffffffn ||
    !(rootSecret instanceof Uint8Array) ||
    rootSecret.length !== 96 ||
    level2Sites.length > MAX_PQ_CTAP_SYNC_L2_SITES
  )
    throw new Error("PQ_CTAP_SYNC_INVALID_BUNDLE");
  const genBuf = new Uint8Array(8);
  new DataView(genBuf.buffer).setBigUint64(0, gen, false);
  const cntBuf = new Uint8Array(2);
  new DataView(cntBuf.buffer).setUint16(0, level2Sites.length, false);
  const l2Parts = [];
  for (const e of level2Sites) {
    if (
      !(e.blindTag instanceof Uint8Array) ||
      e.blindTag.length !== 32 ||
      !(e.siteSeed instanceof Uint8Array) ||
      e.siteSeed.length !== 32
    )
      throw new Error("PQ_CTAP_SYNC_INVALID_L2_ENTRY");
    l2Parts.push(e.blindTag, e.siteSeed);
  }
  return concat(Uint8Array.of(1, chainBytes.length), chainBytes, account, genBuf, rootSecret, cntBuf, ...l2Parts);
}

export function decodeSyncBundle(raw) {
  if (!(raw instanceof Uint8Array) || raw.length < 124 || raw[0] !== 1)
    throw new Error("PQ_CTAP_SYNC_TRUNCATED_OR_UNSUPPORTED_BUNDLE");
  const chainLen = raw[1];
  if (chainLen < 1 || chainLen > 128 || raw.length < 2 + chainLen + 16 + 8 + 96 + 2)
    throw new Error("PQ_CTAP_SYNC_INVALID_CHAIN_LEN");
  const chain = new TextDecoder("utf-8", { fatal: true }).decode(raw.subarray(2, 2 + chainLen));
  let pos = 2 + chainLen;
  const account = raw.slice(pos, pos + 16);
  pos += 16;
  const activeGen = new DataView(raw.buffer, raw.byteOffset + pos, 8).getBigUint64(0, false);
  pos += 8;
  const rootSecret = raw.slice(pos, pos + 96);
  pos += 96;
  const l2Count = new DataView(raw.buffer, raw.byteOffset + pos, 2).getUint16(0, false);
  pos += 2;
  if (
    !chain ||
    chain.includes("|") ||
    !account.slice(0, 12).some(Boolean) ||
    activeGen <= 0n ||
    l2Count > MAX_PQ_CTAP_SYNC_L2_SITES ||
    raw.length !== pos + l2Count * 64
  )
    throw new Error("PQ_CTAP_SYNC_BUNDLE_LENGTH_MISMATCH");
  const level2Sites = [];
  for (let i = 0; i < l2Count; i++) {
    level2Sites.push({
      blindTag: raw.slice(pos, pos + 32),
      siteSeed: raw.slice(pos + 32, pos + 64),
    });
    pos += 64;
  }
  return { chain, account, activeGen, rootSecret, level2Sites };
}

export async function sealSyncAead(kemSs, qrSecret, sessionId, ekSha256, ctSha256, bundle) {
  const pt = encodeSyncBundle(bundle);
  const { key, nonce } = await deriveSyncKeyAndNonce(kemSs, qrSecret, sessionId, ekSha256, ctSha256);
  try {
    return chacha20Poly1305Seal(key, nonce, pt, syncAad(sessionId, ekSha256));
  } finally {
    pt.fill(0);
    key.fill(0);
  }
}

export async function openSyncAead(kemSs, qrSecret, sessionId, ekSha256, ctSha256, ciphertextAndTag) {
  const { key, nonce } = await deriveSyncKeyAndNonce(kemSs, qrSecret, sessionId, ekSha256, ctSha256);
  let pt;
  try {
    pt = chacha20Poly1305Open(key, nonce, ciphertextAndTag, syncAad(sessionId, ekSha256));
    return decodeSyncBundle(pt);
  } finally {
    key.fill(0);
    pt?.fill(0);
  }
}

export async function createSyncInitiator() {
  const kemSeed = crypto.getRandomValues(new Uint8Array(64));
  const sessionId = crypto.getRandomValues(new Uint8Array(16));
  if (!sessionId.some(Boolean)) sessionId[0] = 1;
  const qrSecret = crypto.getRandomValues(new Uint8Array(32));
  if (!qrSecret.some(Boolean)) qrSecret[0] = 1;
  try {
    const { publicKey, secretKey } = ml_kem768.keygen(kemSeed);
    const ekSha256 = await sha256(publicKey);
    const qrUri = formatSyncQrUri({ sessionId, ekSha256, qrSecret });
    return {
      sessionId,
      encapsulationKey: publicKey,
      ekSha256,
      decapsulationKey: secretKey,
      qrSecret,
      qrUri,
    };
  } finally {
    kemSeed.fill(0);
  }
}

export async function respondSyncBundle(qrUri, receivedEk, bundle) {
  if (!(receivedEk instanceof Uint8Array) || receivedEk.length !== PQ_CTAP_SYNC_EK_BYTES)
    throw new Error("PQ_CTAP_SYNC_INVALID_EK_LEN");
  const qr = parseSyncQrUri(qrUri);
  let sharedSecret;
  try {
    const actualHash = await sha256(receivedEk);
    if (!ctEq(actualHash, qr.ekSha256)) throw new Error("PQ_CTAP_SYNC_EK_HASH_MISMATCH");
    const enc = ml_kem768.encapsulate(receivedEk);
    sharedSecret = enc.sharedSecret;
    const ctSha256 = await sha256(enc.cipherText);
    const aead = await sealSyncAead(
      sharedSecret,
      qr.qrSecret,
      qr.sessionId,
      qr.ekSha256,
      ctSha256,
      bundle,
    );
    return concat(enc.cipherText, aead);
  } finally {
    qr.qrSecret.fill(0);
    sharedSecret?.fill(0);
  }
}

export async function finishSyncInitiator(initiator, wireResponse) {
  let sharedSecret;
  try {
    if (!(wireResponse instanceof Uint8Array) || wireResponse.length < PQ_CTAP_SYNC_CT_BYTES + 140)
      throw new Error("PQ_CTAP_SYNC_RESPONSE_TOO_SHORT");
    const ct = wireResponse.subarray(0, PQ_CTAP_SYNC_CT_BYTES);
    const aead = wireResponse.subarray(PQ_CTAP_SYNC_CT_BYTES);
    sharedSecret = ml_kem768.decapsulate(ct, initiator.decapsulationKey);
    const ctSha256 = await sha256(ct);
    return await openSyncAead(
      sharedSecret,
      initiator.qrSecret,
      initiator.sessionId,
      initiator.ekSha256,
      ctSha256,
      aead,
    );
  } finally {
    sharedSecret?.fill(0);
    initiator.decapsulationKey.fill(0);
    initiator.qrSecret.fill(0);
  }
}
