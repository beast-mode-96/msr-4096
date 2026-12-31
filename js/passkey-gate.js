// Shared, same-origin approval-gate client. Bootstrap and short-lived
// proofs live in memory only; never put them in URLs or browser storage.
(function (global) {
  "use strict";
  const base = "/api/fingerprint";
  function decode(s) {
    const b64 = s.replace(/-/g, "+").replace(/_/g, "/") +
      "=".repeat((4 - s.length % 4) % 4);
    return Uint8Array.from(atob(b64), c => c.charCodeAt(0));
  }
  function encode(value) {
    let binary = "";
    new Uint8Array(value).forEach(b => { binary += String.fromCharCode(b); });
    return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }
  async function post(path, body) {
    const r = await fetch(path, { method:"POST", cache:"no-store",
      headers:{"Content-Type":"application/json"}, body:JSON.stringify(body) });
    const result = await r.json().catch(() => ({}));
    if (!r.ok || result.ok === false) throw new Error(result.error || "Request refused");
    return result;
  }
  function available() {
    if (!global.PublicKeyCredential || !navigator.credentials)
      throw new Error("Passkeys are not available in this browser");
  }
  function normalizeUsername(input) {
    const value = input.trim().toLowerCase().replace(/\s+/g, "");
    if (!/^[a-z0-9._@-]{3,64}$/.test(value))
      throw new Error("Enter a valid 3–64 character username");
    return value;
  }
  async function authenticate(username, action) {
    available();
    const opts = await post(base + "/auth/options", {username, action});
    const credential = await navigator.credentials.get({publicKey:{
      challenge:decode(opts.challenge),rpId:opts.rpId,userVerification:"required",
      timeout:opts.timeout,allowCredentials:opts.allowCredentials.map(c=>({
        type:c.type,id:decode(c.id),transports:c.transports}))
    }});
    if (!credential) throw new Error("Passkey prompt cancelled");
    const result = await post(base + "/auth/verify", {username,action,
      credentialIdB64:encode(credential.rawId),
      authenticatorDataB64:encode(credential.response.authenticatorData),
      clientDataJSONB64:encode(credential.response.clientDataJSON),
      signatureB64:encode(credential.response.signature)});
    if (result.verified !== true || result.deviceBound !== true ||
        typeof result.gateToken !== "string" || !result.gateToken)
      throw new Error("A verified device-bound passkey is required");
    return result;
  }
  async function enroll(username, bootstrap, confirmReplacement) {
    available();
    const action = "enroll";
    const opts = await post(base + "/register/options", {username,action});
    // Never guess initial vs replacement on an older incompatible server.
    if (typeof opts.existingCredential !== "boolean")
      throw new Error("Enrollment service is not ready");
    let authorization;
    if (opts.existingCredential) {
      if (!confirmReplacement()) return null;
      const proof = await authenticate(username, action);
      authorization = {gateToken:proof.gateToken};
    } else {
      if (typeof bootstrap !== "string" || bootstrap.length < 32)
        throw new Error("Enter your one-time owner bootstrap secret");
      authorization = {bootstrapToken:bootstrap};
    }
    const credential = await navigator.credentials.create({publicKey:{
      challenge:decode(opts.challenge),rp:opts.rp,
      user:{id:decode(opts.user.id),name:opts.user.name,displayName:opts.user.displayName},
      pubKeyCredParams:opts.pubKeyCredParams,authenticatorSelection:opts.authenticatorSelection,
      attestation:opts.attestation,timeout:opts.timeout,
      excludeCredentials:(opts.excludeCredentials||[]).map(c=>({
        type:c.type,id:decode(c.id),transports:c.transports}))
    }});
    if (!credential) throw new Error("Passkey prompt cancelled");
    const result = await post(base + "/register/verify", {username,action,...authorization,
      attestationObjectB64:encode(credential.response.attestationObject),
      clientDataJSONB64:encode(credential.response.clientDataJSON)});
    if (result.registered !== true || result.deviceBound !== true)
      throw new Error("Device-bound passkey registration was not confirmed");
    return result;
  }
  global.MsrPasskeyGate = Object.freeze({normalizeUsername,authenticate,enroll,post});
})(window);
