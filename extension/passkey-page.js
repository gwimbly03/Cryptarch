// Runs in the page itself, where sites look for passkeys. Everything here can be
// seen and changed by the page, so it holds nothing secret and decides nothing:
// the app checks the site's address, asks the user and does the signing.
(() => {
  "use strict";
  const C = globalThis.CredentialsContainer?.prototype;
  if (!C || !globalThis.PublicKeyCredential || !isSecureContext) return;
  const native = { get: C.get, create: C.create };
  const PK = PublicKeyCredential;

  const bytes = (b) => (ArrayBuffer.isView(b) ? new Uint8Array(b.buffer, b.byteOffset, b.byteLength) : new Uint8Array(b));
  const text = (b) => {
    let s = "";
    for (const x of bytes(b)) s += String.fromCharCode(x);
    return btoa(s).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
  };
  const buffer = (t) => Uint8Array.from(atob(t.replaceAll("-", "+").replaceAll("_", "/")), (c) => c.charCodeAt(0)).buffer;

  // ---- asking the extension ----
  const waiting = new Map();
  addEventListener("cryptarch-passkey-answer", (e) => {
    let m;
    try { m = JSON.parse(e.detail); } catch { return; }
    waiting.get(m.ask)?.(m);
    waiting.delete(m.ask);
  });
  const tell = (m) => dispatchEvent(new CustomEvent("cryptarch-passkey", { detail: JSON.stringify(m) }));
  function call(m, signal) {
    const ask = crypto.randomUUID?.() ?? text(crypto.getRandomValues(new Uint8Array(16)));
    return new Promise((resolve, reject) => {
      const stop = () => {
        waiting.delete(ask);
        tell({ ask, kind: "cancel" });
        reject(signal.reason);
      };
      waiting.set(ask, (r) => {
        signal?.removeEventListener("abort", stop);
        resolve(r);
      });
      signal?.addEventListener("abort", stop, { once: true });
      tell({ ...m, ask });
    });
  }
  const fail = (name) => new DOMException(
    name === "InvalidStateError" ? "The authenticator already has a passkey for this account." : "The operation either timed out or was not allowed.", name);

  // ---- answers in the shape sites expect ----
  const dress = (proto, values) => Object.defineProperties(Object.create(proto),
    Object.fromEntries(Object.entries(values).map(([k, value]) => [k, { value, enumerable: true }])));
  function credential(p, response, extensions, json) {
    return dress(PK.prototype, {
      id: p.id, rawId: buffer(p.id), type: "public-key", authenticatorAttachment: "platform", response,
      getClientExtensionResults: () => extensions,
      toJSON: () => ({ id: p.id, rawId: p.id, type: "public-key", authenticatorAttachment: "platform", clientExtensionResults: extensions, response: json }),
    });
  }
  const signedIn = (p) => credential(p, dress(AuthenticatorAssertionResponse.prototype, {
    clientDataJSON: buffer(p.client), authenticatorData: buffer(p.auth), signature: buffer(p.signature), userHandle: p.user ? buffer(p.user) : null,
  }), {}, { clientDataJSON: p.client, authenticatorData: p.auth, signature: p.signature, userHandle: p.user || undefined });
  const made = (p, extensions) => credential(p, dress(AuthenticatorAttestationResponse.prototype, {
    clientDataJSON: buffer(p.client), attestationObject: buffer(p.attestation),
    getAuthenticatorData: () => buffer(p.auth), getPublicKey: () => buffer(p.public), getPublicKeyAlgorithm: () => -7, getTransports: () => ["hybrid", "internal"],
  }), extensions, {
    clientDataJSON: p.client, attestationObject: p.attestation, authenticatorData: p.auth, publicKey: p.public, publicKeyAlgorithm: -7, transports: ["hybrid", "internal"],
  });

  // ---- what sites call ----
  C.get = async function get(options) {
    const pk = options?.publicKey;
    if (!pk?.challenge || options.signal?.aborted) return native.get.call(this, options);
    let m;
    try {
      m = { rp: pk.rpId ?? "", challenge: text(pk.challenge), verify: pk.userVerification ?? "preferred", ids: (pk.allowCredentials ?? []).map((c) => text(c.id)) };
    } catch {
      return native.get.call(this, options);
    }
    if (options.mediation === "conditional") {
      // The site is waiting for a passkey to be picked under its login box. The
      // browser's own list and Cryptarch's both stay open; the first pick wins.
      const mine = new AbortController();
      const other = new AbortController();
      options.signal?.addEventListener("abort", () => { mine.abort(options.signal.reason); other.abort(options.signal.reason); }, { once: true });
      return new Promise((resolve, reject) => {
        native.get.call(this, { ...options, signal: other.signal }).then((c) => { mine.abort(); resolve(c); }, (e) => { mine.abort(); reject(e); });
        call({ kind: "wait", ...m }, mine.signal).then((r) => {
          if (!r.passkey) return;
          resolve(signedIn(r.passkey));
          other.abort();
        }, () => {});
      });
    }
    const r = await call({ kind: "get", ...m }, options.signal);
    if (r.passkey) return signedIn(r.passkey);
    if (r.error) throw fail(r.error);
    return native.get.call(this, options);
  };

  C.create = async function create(options) {
    const pk = options?.publicKey;
    const algorithms = pk?.pubKeyCredParams ?? [];
    if (!pk?.challenge || !pk.user?.id || options.signal?.aborted || options.mediation === "conditional" ||
      (algorithms.length && !algorithms.some((a) => a.alg === -7)) || pk.authenticatorSelection?.authenticatorAttachment === "cross-platform") {
      return native.create.call(this, options);
    }
    let m;
    try {
      m = {
        rp: pk.rp?.id ?? "", rp_name: String(pk.rp?.name ?? ""), challenge: text(pk.challenge), verify: pk.authenticatorSelection?.userVerification ?? "preferred",
        ids: (pk.excludeCredentials ?? []).map((c) => text(c.id)), user: text(pk.user.id), user_name: String(pk.user.name ?? ""), user_display: String(pk.user.displayName ?? ""),
      };
    } catch {
      return native.create.call(this, options);
    }
    const r = await call({ kind: "create", ...m }, options.signal);
    if (r.passkey) return made(r.passkey, pk.extensions?.credProps ? { credProps: { rk: true } } : {});
    if (r.error) throw fail(r.error);
    return native.create.call(this, options);
  };

  // Sites hide their passkey buttons when the computer has no Windows Hello or
  // similar. Cryptarch can do the job when it is there.
  for (const name of ["isUserVerifyingPlatformAuthenticatorAvailable", "isConditionalMediationAvailable"]) {
    const old = PK[name]?.bind(PK);
    if (!old) continue;
    PK[name] = async () => (await old()) || !!(await call({ kind: "on" })).on;
  }
})();
