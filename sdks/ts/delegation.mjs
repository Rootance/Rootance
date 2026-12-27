// The PQ-Auth session wire only needs fixed-order integer keys, text, byte
// strings and integer values. Produce shortest-width canonical CBOR.
const pack = (...parts) => {
  const out = new Uint8Array(parts.reduce((n, v) => n + v.length, 0));
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
};
function header(major, n) {
  if (typeof n === "number" && !Number.isSafeInteger(n)) throw new Error("unsafe integer");
  let v = BigInt(n);
  if (v < 0n || v > 0xffffffffffffffffn) throw new Error("out of range");
  if (v < 24n) return Uint8Array.of(major * 32 + Number(v));
  const width = v <= 255n ? 1 : v <= 65535n ? 2 : v <= 4294967295n ? 4 : 8;
  const out = new Uint8Array(1 + width);
  out[0] = major * 32 + 24 + Math.log2(width);
  for (let i = width; i > 0; i--) {
    out[i] = Number(v & 255n);
    v >>= 8n;
  }
  return out;
}
function encode(value) {
  if (typeof value === "string") {
    const data = new TextEncoder().encode(value);
    return pack(header(3, data.length), data);
  }
  if (value instanceof Uint8Array) return pack(header(2, value.length), value);
  if (typeof value !== "number" && typeof value !== "bigint") throw new Error("wrong CBOR type");
  return value < 0 ? header(1, -1n - BigInt(value)) : header(0, value);
}
function record(fields) {
  return pack(
    header(5, fields.length),
    ...fields.flatMap((value, i) => [encode(i + 1), encode(value)]),
  );
}
const binary = (v, len) => v instanceof Uint8Array && v.length === len;

export function delegation(ctx, site, request) {
  const { sessionAlg, sessionPublicKey, issued, expires, nonce, previousLink } = request;
  const classical =
    sessionAlg === -7 && binary(sessionPublicKey, 33) && [2, 3].includes(sessionPublicKey[0]);
  const pq =
    sessionAlg === -49 &&
    binary(sessionPublicKey, 1952) &&
    !site.publicKey.every((v, i) => v === sessionPublicKey[i]);
  if (
    !(pq || classical) ||
    !binary(nonce, 32) ||
    !Number.isSafeInteger(issued) ||
    !Number.isSafeInteger(expires) ||
    issued < 0 ||
    expires <= issued ||
    expires - issued > 28800 ||
    (previousLink !== undefined && !binary(previousLink, 3309))
  )
    throw new Error("invalid session request");
  const fields = [
    1,
    ctx.chain,
    ctx.origin,
    site.publicKey,
    sessionAlg,
    sessionPublicKey,
    issued,
    expires,
    nonce,
    site.sub,
    ctx.generation,
  ];
  if (previousLink !== undefined) fields.push(previousLink);
  return record(fields);
}

export function signedDelegation(body, signature) {
  return pack(header(5, 2), encode(1), body, encode(2), encode(signature));
}

// Domain credential encoding uses the enum name. The compact persistent map
// uses a numeric algorithm instead and cannot serve as a signing preimage.
export function hybridCredential(credId, publicKey, rpHash) {
  if (
    !/^[!-~]{1,128}$/.test(credId) ||
    !binary(publicKey, 2017) ||
    !binary(rpHash, 32) ||
    !rpHash.every((v, i) => publicKey[1985 + i] === v)
  )
    throw new Error("invalid credential");
  return record([credId, "HybridBiometricPq", publicKey, rpHash]);
}
export function assertionBytes({ authenticatorData, clientDataJSON, signature }, pqSignature) {
  const fields = [authenticatorData, clientDataJSON, signature].map((x) => new Uint8Array(x));
  if (
    fields[0].length !== 37 ||
    fields[1].length > 1024 ||
    fields[2].length > 72 ||
    (pqSignature !== undefined && !binary(pqSignature, 3309))
  )
    throw new Error("invalid assertion");
  if (pqSignature !== undefined) fields.push(pqSignature);
  return record(fields);
}
