// Passkeys (ADR-0014): runs the WebAuthn ceremony for the form on this page, then posts the form. The browser and the
// key do the cryptography; this only converts between base64url and bytes. The server checks everything it is sent.
"use strict";
(() => {
  const form = document.getElementById("webauthn");
  const status = document.getElementById("webauthn-status");
  if (!form || !status) return;
  if (!window.PublicKeyCredential) {
    status.textContent = "This browser does not support passkeys.";
    return;
  }
  const b64 = (buf) =>
    btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  const bytes = (s) => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));
  const set = (name, value) => { form.elements.namedItem(name).value = value; };
  const button = form.querySelector("button[type=submit]");
  const passkey = form.elements.namedItem("passkey_id");
  const statementHash = document.getElementById("webauthn-statement-hash");
  const options = () => {
    const { mode, publicKey, optionsByCredential } = JSON.parse(form.dataset.options);
    const selected = optionsByCredential ? optionsByCredential[passkey?.value] : publicKey;
    if (!selected) throw new Error("Select an eligible passkey.");
    return { mode, selected };
  };
  if (passkey && statementHash) {
    const showStatementHash = () => {
      try {
        const challenge = bytes(options().selected.challenge);
        if (challenge.length !== 32) throw new Error("Unexpected approval statement size.");
        const hex = Array.from(challenge, (byte) => byte.toString(16).padStart(2, "0")).join("");
        statementHash.textContent = `sha256:${hex}`;
      } catch {
        statementHash.textContent = "Unavailable";
      }
    };
    passkey.addEventListener("change", showStatementHash);
    showStatementHash();
  }
  let busy = false;
  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    if (busy || !form.reportValidity()) return;
    busy = true;
    button.disabled = true;
    if (passkey) passkey.disabled = true;
    try {
      const { mode, selected } = options();
      selected.challenge = bytes(selected.challenge);
      if (selected.user) selected.user.id = bytes(selected.user.id);
      for (const c of selected.excludeCredentials || []) c.id = bytes(c.id);
      for (const c of selected.allowCredentials || []) c.id = bytes(c.id);
      status.textContent = "Waiting for your passkey…";
      const cred = mode === "create"
        ? await navigator.credentials.create({ publicKey: selected })
        : await navigator.credentials.get({ publicKey: selected });
      const r = cred.response;
      set("client_data_json", b64(r.clientDataJSON));
      if (mode === "create") {
        set("attestation_object", b64(r.attestationObject));
      } else {
        set("credential_id", b64(cred.rawId));
        set("authenticator_data", b64(r.authenticatorData));
        set("signature", b64(r.signature));
      }
      status.textContent = "Checking…";
      if (passkey) passkey.disabled = false;
      form.submit();
    } catch (err) {
      busy = false;
      button.disabled = false;
      if (passkey) passkey.disabled = false;
      status.textContent = err && err.name === "NotAllowedError"
        ? "Cancelled, or no passkey was allowed. Try again."
        : `That did not work: ${err && err.message}`;
    }
  });
  // Ready: the button starts disabled so that the form cannot be posted without the ceremony.
  button.disabled = false;
})();
