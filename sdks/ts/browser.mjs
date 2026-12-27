// Use from a user gesture. Preserve the site's COOP isolation policy.
export function authorize(request, { popup = false, timeoutMs = 300000 } = {}) {
  const u = new URL(request);
  const state = u.searchParams.get("state");
  const redirect = u.searchParams.get("redirect_uri");
  if (!state || u.protocol !== "https:" || new URL(redirect).origin !== location.origin)
    throw new Error("invalid authorization request");
  const full = () => location.assign(request);
  if (!popup) return full();
  const popupURL = new URL(request);
  popupURL.searchParams.set("display", "popup");
  const child = window.open(popupURL, "_blank", "popup,width=480,height=720");
  if (!child) return full();
  const until = Date.now() + timeoutMs;
  const done = () => {
    removeEventListener("message", onMessage);
    clearInterval(timer);
    if (!child.closed) child.close();
  };
  function onMessage(e) {
    if (
      e.origin !== u.origin ||
      e.source !== child ||
      e.data?.kind !== "pq-auth-code" ||
      e.data.state !== state ||
      typeof e.data.code !== "string" ||
      !/^[\w-]{43}$/.test(e.data.code)
    )
      return;
    done();
    const url = new URL(redirect);
    url.search = new URLSearchParams({ state, code: e.data.code, iss: u.origin });
    location.assign(url);
  }
  addEventListener("message", onMessage);
  const timer = setInterval(() => {
    if (child.closed || Date.now() >= until) {
      done();
      full();
    }
  }, 100);
}

// Portal only. The backend validated the exact registered redirect URI before
// issuing the code. The RP closes the popup after receiving the message.
export function deliver(callback, registeredRedirect) {
  const u = new URL(callback);
  if (u.origin + u.pathname !== registeredRedirect || u.searchParams.get("iss") !== location.origin)
    throw new Error("wrong callback");
  if (new URL(location.href).searchParams.get("display") !== "popup")
    return location.replace(callback);
  if (!window.opener || window.opener.closed) return window.close();
  window.opener.postMessage(
    { kind: "pq-auth-code", state: u.searchParams.get("state"), code: u.searchParams.get("code") },
    u.origin,
  );
}

// PRF is optional in WebAuthn. A missing extension must never silently
// produce a weaker wrapping key.
export function prfOutput(credential) {
  const first = credential?.getClientExtensionResults()?.prf?.results?.first;
  if (!(first instanceof ArrayBuffer) || first.byteLength !== 32)
    throw new Error("PRF unavailable. Use another device or the recovery flow.");
  return first;
}
// Never include a PRF result or encrypted authenticator extension in a ledger
// assertion. Derive the local wrapping key with a separate fresh challenge.
export async function localPrf({ credentialId, rpId, prfSalt }) {
  if (!(prfSalt instanceof Uint8Array) || prfSalt.length !== 32)
    throw new Error("local PRF salt required");
  return prfOutput(
    await navigator.credentials.get({
      publicKey: {
        allowCredentials: [{ type: "public-key", id: credentialId }],
        rpId,
        userVerification: "required",
        challenge: crypto.getRandomValues(new Uint8Array(32)),
        extensions: { prf: { eval: { first: prfSalt } } },
      },
    }),
  );
}
export async function assertion({ challenge, credentialId, rpId }) {
  const publicKey = {
    challenge,
    rpId,
    userVerification: "required",
    allowCredentials: [{ type: "public-key", id: credentialId }],
  };
  const credential = await navigator.credentials.get({ publicKey });
  if (!credential) throw new Error("WebAuthn unavailable");
  const { authenticatorData, clientDataJSON, signature } = credential.response;
  if (authenticatorData.byteLength !== 37) throw new Error("unsupported authenticator extensions");
  return { authenticatorData, clientDataJSON, signature };
}

// WebCrypto keeps the temporary session signing key non-extractable. Only
// the compressed SEC1 public point crosses the worker boundary.
export async function sessionKey() {
  const pair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, [
    "sign",
    "verify",
  ]);
  const raw = new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey));
  const compressed = raw.slice(0, 33);
  compressed[0] = 2 + (raw[64] & 1);
  return { privateKey: pair.privateKey, sessionAlg: -7, sessionPublicKey: compressed };
}
