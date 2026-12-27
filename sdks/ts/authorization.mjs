// Back-channel components. Keep verifier, tokens and approval state on the
// server. Supply a pinned ID Token verifier and an authenticated user approval.
import { createHash, randomBytes, timingSafeEqual } from "node:crypto";

const random = () => randomBytes(32).toString("base64url");
const s256 = (value) => createHash("sha256").update(value).digest("base64url");
const opaque = (s) => typeof s === "string" && /^[A-Za-z0-9_-]{43}$/.test(s);
export const MAX_PENDING_CODES = 16_384;
function requireValue(ok) {
  if (!ok) throw new Error("invalid PQ-Auth authorization");
}
function one(url, name) {
  const values = url.searchParams.getAll(name);
  requireValue(values.length === 1 && values[0] !== "");
  return values[0];
}
function registered({ issuer, clientId, redirectUri }) {
  const cb = new URL(redirectUri);
  requireValue(
    new URL(issuer).origin === issuer &&
      issuer.startsWith("https://") &&
      cb.protocol === "https:" &&
      !cb.hash &&
      !cb.search &&
      !cb.username &&
      !cb.password &&
      cb.href === redirectUri &&
      !!clientId,
  );
}

// One configured client per instance. Mount on the issuer's server.
// Call issue only after authenticating the user and obtaining RP consent.
export class AuthorizationServer {
  #codes = new Map();
  #config;
  constructor(config) {
    registered(config);
    this.#config = { ...config };
  }
  validate(request) {
    const { issuer, clientId, redirectUri } = this.#config;
    const u = new URL(request);
    requireValue(
      u.origin === issuer &&
        u.pathname === "/authorize" &&
        !u.hash &&
        one(u, "response_type") === "code" &&
        one(u, "scope") === "openid" &&
        one(u, "client_id") === clientId &&
        one(u, "redirect_uri") === redirectUri &&
        one(u, "code_challenge_method") === "S256",
    );
    const state = one(u, "state"),
      nonce = one(u, "nonce"),
      challenge = one(u, "code_challenge");
    requireValue([state, nonce, challenge].every(opaque));
    return { state, nonce, challenge };
  }
  issue(request, verifiedSubject, now = Date.now()) {
    const { state, nonce, challenge } = this.validate(request);
    requireValue(typeof verifiedSubject === "string" && verifiedSubject.length > 0);
    const { issuer, redirectUri, maxPendingCodes = MAX_PENDING_CODES } = this.#config;
    const cap = Math.max(1, maxPendingCodes);
    for (const [key, v] of this.#codes) if (v.expires <= now) this.#codes.delete(key);
    while (this.#codes.size >= cap) {
      const oldest = this.#codes.keys().next().value;
      if (oldest === undefined) break;
      this.#codes.delete(oldest);
    }
    const code = random();
    this.#codes.set(code, { challenge, nonce, sub: verifiedSubject, expires: now + 60000 });
    const cb = new URL(redirectUri);
    cb.search = new URLSearchParams({ code, state, iss: issuer });
    return cb.href;
  }
  // Call from the authenticated token endpoint, then sign the returned claims.
  redeem({ code, verifier, clientId, redirectUri }, now = Date.now()) {
    const v = this.#codes.get(code);
    requireValue(
      v &&
        v.expires > now &&
        clientId === this.#config.clientId &&
        redirectUri === this.#config.redirectUri &&
        opaque(verifier) &&
        timingSafeEqual(Buffer.from(s256(verifier)), Buffer.from(v.challenge)),
    );
    this.#codes.delete(code);
    const iat = Math.floor(now / 1000);
    return {
      iss: this.#config.issuer,
      aud: clientId,
      nonce: v.nonce,
      sub: v.sub,
      iat,
      exp: iat + 300,
    };
  }
}

// One instance per RP browser session. Bind it to the site's secure session
// cookie. Only the authorization URL leaves the server before exchange.
export class AuthorizationClient {
  #config;
  #pending;
  constructor(config) {
    registered(config);
    this.#config = { ...config };
  }
  start(now = Date.now()) {
    const { issuer, redirectUri, clientId } = this.#config;
    const state = random(),
      nonce = random(),
      verifier = random();
    this.#pending = { state, nonce, verifier, expires: now + 300000 };
    const u = new URL("/authorize", issuer);
    u.search = new URLSearchParams({
      client_id: clientId,
      redirect_uri: redirectUri,
      response_type: "code",
      scope: "openid",
      state,
      nonce,
      code_challenge: s256(verifier),
      code_challenge_method: "S256",
    });
    return u.href;
  }
  async finish(callback, exchange, verifyIdToken, clock = Date.now) {
    // A numeric argument retains the deterministic fixed-time test API.
    const readTime = typeof clock === "function" ? clock : () => clock;
    const arrival = readTime();
    const { issuer, redirectUri, clientId } = this.#config;
    const u = new URL(callback);
    const p = this.#pending;
    const code = one(u, "code");
    requireValue(
      u.origin + u.pathname === redirectUri &&
        !u.hash &&
        !u.username &&
        !u.password &&
        u.searchParams.size === 3 &&
        opaque(code) &&
        one(u, "iss") === issuer &&
        p &&
        p.expires > arrival &&
        one(u, "state") === p.state,
    );
    this.#pending = undefined;
    const response = await exchange({ code, verifier: p.verifier, clientId, redirectUri });
    const claims = await verifyIdToken(response.id_token);
    const now = readTime();
    const aud = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
    requireValue(
      claims.iss === issuer &&
        aud.includes(clientId) &&
        (aud.length === 1 || claims.azp === clientId) &&
        (claims.azp === undefined || claims.azp === clientId) &&
        claims.nonce === p.nonce &&
        Number.isSafeInteger(claims.exp) &&
        claims.exp * 1000 > now &&
        Number.isSafeInteger(claims.iat) &&
        claims.iat * 1000 <= now &&
        typeof claims.sub === "string" &&
        claims.sub,
    );
    return claims.sub;
  }
}
