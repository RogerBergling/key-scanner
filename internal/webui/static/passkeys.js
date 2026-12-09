/* WebAuthn helpers for the admin login and security pages. */
(() => {
  "use strict";

  const b64urlToBuf = (value) => {
    const s = String(value).replace(/-/g, "+").replace(/_/g, "/");
    const pad = s.length % 4 ? "=".repeat(4 - (s.length % 4)) : "";
    const raw = atob(s + pad);
    const bytes = new Uint8Array(raw.length);
    for (let i = 0; i < raw.length; i++) bytes[i] = raw.charCodeAt(i);
    return bytes.buffer;
  };

  const bufToB64url = (value) => {
    const bytes = new Uint8Array(value);
    let raw = "";
    for (const b of bytes) raw += String.fromCharCode(b);
    return btoa(raw).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  };

  const csrf = () => {
    const meta = document.querySelector('meta[name="csrf-token"]');
    return meta ? meta.content : "";
  };

  async function postJSON(url, body, withCSRF) {
    const headers = { "Content-Type": "application/json", "X-Requested-With": "key-scanner" };
    if (withCSRF) headers["X-CSRF-Token"] = csrf();
    const res = await fetch(url, { method: "POST", headers, body: JSON.stringify(body || {}) });
    let data = null;
    try { data = await res.json(); } catch { /* ignore */ }
    if (!res.ok) throw new Error((data && data.error) || ("HTTP " + res.status));
    return data;
  }

  function message(el, text) {
    if (!el) return;
    el.textContent = text;
    el.classList.toggle("hidden", !text);
    el.classList.toggle("err-flash", Boolean(text));
  }

  function decodeCreationOptions(data) {
    const pk = data.publicKey || data;
    pk.challenge = b64urlToBuf(pk.challenge);
    if (pk.user && pk.user.id) pk.user.id = b64urlToBuf(pk.user.id);
    if (Array.isArray(pk.excludeCredentials)) {
      for (const c of pk.excludeCredentials) c.id = b64urlToBuf(c.id);
    }
    return pk;
  }

  function decodeRequestOptions(data) {
    const pk = data.publicKey || data;
    pk.challenge = b64urlToBuf(pk.challenge);
    if (Array.isArray(pk.allowCredentials)) {
      for (const c of pk.allowCredentials) c.id = b64urlToBuf(c.id);
    }
    return pk;
  }

  function serializeCredential(cred) {
    const response = cred.response;
    const out = {
      id: cred.id,
      rawId: bufToB64url(cred.rawId),
      type: cred.type,
      clientExtensionResults: cred.getClientExtensionResults ? cred.getClientExtensionResults() : {},
      authenticatorAttachment: cred.authenticatorAttachment || undefined,
      response: {},
    };
    if (response.clientDataJSON) out.response.clientDataJSON = bufToB64url(response.clientDataJSON);
    if (response.attestationObject) out.response.attestationObject = bufToB64url(response.attestationObject);
    if (response.authenticatorData) out.response.authenticatorData = bufToB64url(response.authenticatorData);
    if (response.signature) out.response.signature = bufToB64url(response.signature);
    if (response.userHandle) out.response.userHandle = bufToB64url(response.userHandle);
    if (response.getTransports) {
      try { out.response.transports = response.getTransports(); } catch { /* optional */ }
    }
    return out;
  }

  const supported = window.PublicKeyCredential !== undefined && window.isSecureContext;

  /* Login page ------------------------------------------------------- */
  const loginBtn = document.getElementById("passkey-login");
  if (loginBtn) {
    if (!supported) {
      loginBtn.disabled = true;
      message(document.getElementById("passkey-message"), "This browser or origin does not support WebAuthn. Use HTTPS or localhost and a current browser.");
    } else {
      loginBtn.addEventListener("click", async () => {
        const msg = document.getElementById("passkey-message");
        message(msg, "");
        loginBtn.disabled = true;
        const old = loginBtn.textContent;
        loginBtn.textContent = "Waiting for authenticator…";
        try {
          const begin = await postJSON("/passkey/login/begin", {}, false);
          const cred = await navigator.credentials.get({ publicKey: decodeRequestOptions(begin) });
          const finish = await postJSON("/passkey/login/finish", serializeCredential(cred), false);
          window.location.assign((finish && finish.redirect) || "/");
        } catch (err) {
          message(msg, "Passkey sign-in failed: " + err.message);
          loginBtn.disabled = false;
          loginBtn.textContent = old;
        }
      });
    }
  }

  /* Security page ---------------------------------------------------- */
  const addBtn = document.getElementById("passkey-add");
  if (addBtn) {
    if (!supported) {
      addBtn.disabled = true;
      message(document.getElementById("passkey-message"), "This browser or origin does not support WebAuthn. Use the configured HTTPS admin hostname.");
    } else {
      addBtn.addEventListener("click", async () => {
        const msg = document.getElementById("passkey-message");
        const nameInput = document.getElementById("passkey-name");
        message(msg, "");
        addBtn.disabled = true;
        const old = addBtn.textContent;
        addBtn.textContent = "Waiting for authenticator…";
        try {
          const name = (nameInput && nameInput.value.trim()) || "passkey";
          const begin = await postJSON("/passkey/register/begin", { name }, true);
          const cred = await navigator.credentials.create({ publicKey: decodeCreationOptions(begin) });
          await postJSON("/passkey/register/finish", serializeCredential(cred), true);
          window.location.assign("/security?msg=passkey-added");
        } catch (err) {
          message(msg, "Could not add passkey: " + err.message);
          addBtn.disabled = false;
          addBtn.textContent = old;
        }
      });
    }
  }
})();
