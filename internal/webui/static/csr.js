(() => {
  "use strict";

  const form = document.getElementById("csr-create-form");
  if (!form) return;

  const resultBox = document.getElementById("csr-create-result");
  const errorBox = document.getElementById("csr-create-error");
  const encoder = new TextEncoder();

  function concat(parts) {
    let total = 0;
    for (const part of parts) total += part.length;
    const out = new Uint8Array(total);
    let offset = 0;
    for (const part of parts) {
      out.set(part, offset);
      offset += part.length;
    }
    return out;
  }

  function derLength(n) {
    if (n < 128) return new Uint8Array([n]);
    const bytes = [];
    while (n > 0) {
      bytes.unshift(n & 0xff);
      n = Math.floor(n / 256);
    }
    return new Uint8Array([0x80 | bytes.length, ...bytes]);
  }

  function der(tag, ...parts) {
    const body = concat(parts);
    return concat([new Uint8Array([tag]), derLength(body.length), body]);
  }

  const seq = (...parts) => der(0x30, ...parts);
  const setOf = (...parts) => der(0x31, ...parts);
  const context = (n, ...parts) => der(0xa0 + n, ...parts);
  const utf8 = (s) => der(0x0c, encoder.encode(s));
  const printable = (s) => der(0x13, encoder.encode(s));
  const ia5 = (s) => der(0x16, encoder.encode(s));
  const integerZero = () => new Uint8Array([0x02, 0x01, 0x00]);
  const nullValue = () => new Uint8Array([0x05, 0x00]);
  const octet = (b) => der(0x04, b);
  const bitString = (b, unused = 0) => der(0x03, new Uint8Array([unused]), b);
  const boolean = (v) => der(0x01, new Uint8Array([v ? 0xff : 0]));

  function oid(value) {
    const parts = value.split(".").map(Number);
    if (parts.length < 2 || parts.some((n) => !Number.isInteger(n) || n < 0)) {
      throw new Error("invalid OID");
    }
    const bytes = [40 * parts[0] + parts[1]];
    for (let i = 2; i < parts.length; i++) {
      let n = parts[i];
      const stack = [];
      do {
        stack.unshift(n & 0x7f);
        n = Math.floor(n / 128);
      } while (n > 0);
      for (let j = 0; j < stack.length - 1; j++) stack[j] |= 0x80;
      bytes.push(...stack);
    }
    return der(0x06, new Uint8Array(bytes));
  }

  function integerFromBytes(bytes) {
    let i = 0;
    while (i < bytes.length - 1 && bytes[i] === 0) i++;
    let value = bytes.slice(i);
    if (value[0] & 0x80) value = concat([new Uint8Array([0]), value]);
    return der(0x02, value);
  }

  function ecdsaSignature(raw) {
    const half = raw.length / 2;
    return seq(integerFromBytes(raw.slice(0, half)), integerFromBytes(raw.slice(half)));
  }

  function ipv4Bytes(value) {
    const parts = value.split(".");
    if (parts.length !== 4) return null;
    const out = new Uint8Array(4);
    for (let i = 0; i < 4; i++) {
      if (!/^\d{1,3}$/.test(parts[i])) return null;
      const n = Number(parts[i]);
      if (n < 0 || n > 255) return null;
      out[i] = n;
    }
    return out;
  }

  function ipv6Bytes(value) {
    if (!value.includes(":")) return null;
    let text = value;
    let tail4 = null;
    const lastColon = text.lastIndexOf(":");
    const last = text.slice(lastColon + 1);
    if (last.includes(".")) {
      tail4 = ipv4Bytes(last);
      if (!tail4) return null;
      text = text.slice(0, lastColon + 1) + "0:0";
    }
    const [head, tail] = text.split("::");
    const left = head ? head.split(":") : [];
    const right = tail ? tail.split(":") : [];
    if (!text.includes("::") && left.length !== 8) return null;
    const fill = 8 - left.length - right.length;
    if (fill < 0) return null;
    const groups = [...left, ...Array(fill).fill("0"), ...right];
    if (groups.length !== 8) return null;
    const out = new Uint8Array(16);
    for (let i = 0; i < 8; i++) {
      const group = groups[i] === "" ? "0" : groups[i];
      const n = parseInt(group, 16);
      if (!/^[0-9a-f]{1,4}$/i.test(group) || Number.isNaN(n) || n < 0 || n > 0xffff) return null;
      out[i * 2] = n >> 8;
      out[i * 2 + 1] = n & 0xff;
    }
    if (tail4) out.set(tail4, 12);
    return out;
  }

  function ipBytes(value) {
    return ipv4Bytes(value) || ipv6Bytes(value);
  }

  function generalNames(names) {
    const items = [];
    for (const name of names) {
      const ip = ipBytes(name);
      if (ip) {
        items.push(der(0x87, ip));
      } else if (name.includes("@")) {
        items.push(der(0x81, encoder.encode(name)));
      } else if (/^[a-z][a-z0-9+.-]*:\/\//i.test(name)) {
        items.push(der(0x86, encoder.encode(name)));
      } else {
        items.push(der(0x82, encoder.encode(name)));
      }
    }
    return seq(...items);
  }

  function extension(oidValue, critical, value) {
    return seq(oid(oidValue), ...(critical ? [boolean(true)] : []), octet(value));
  }

  function requestedExtensions(names, keyType, sanCritical) {
    const rsa = keyType.startsWith("rsa");
    const keyUsage = rsa ? new Uint8Array([0xa0]) : new Uint8Array([0x80]);
    return seq(
      extension("2.5.29.17", sanCritical, generalNames(names)),
      extension("2.5.29.15", true, bitString(keyUsage, rsa ? 5 : 7)),
      extension("2.5.29.37", false, seq(oid("1.3.6.1.5.5.7.3.1"))),
      extension("2.5.29.19", true, seq()),
    );
  }

  function subjectName(values) {
    const fields = [
      ["2.5.4.6", values.country, "printable"],
      ["2.5.4.8", values.state, "utf8"],
      ["2.5.4.7", values.locality, "utf8"],
      ["2.5.4.10", values.organization, "utf8"],
      ["2.5.4.11", values.unit, "utf8"],
      ["2.5.4.3", values.commonName, "utf8"],
    ];
    const rdns = [];
    for (const [oidValue, value, type] of fields) {
      if (!value) continue;
      const encoded = type === "printable" ? printable(value) : utf8(value);
      rdns.push(setOf(seq(oid(oidValue), encoded)));
    }
    return seq(...rdns);
  }

  function pem(label, bytes) {
    let binary = "";
    for (let i = 0; i < bytes.length; i += 0x8000) {
      binary += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
    }
    const lines = btoa(binary).match(/.{1,64}/g) || [];
    return `-----BEGIN ${label}-----\n${lines.join("\n")}\n-----END ${label}-----\n`;
  }

  async function fingerprint(bytes) {
    const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
    return Array.from(digest, (b) => b.toString(16).padStart(2, "0")).join(":").toUpperCase();
  }

  function download(name, text) {
    const blob = new Blob([text], { type: "application/octet-stream" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = name;
    link.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  function field(id) {
    return document.getElementById(id).value.trim();
  }

  function splitNames(value) {
    const seen = new Set();
    const names = [];
    for (const raw of value.split(/[\s,;]+/)) {
      const name = raw.trim();
      if (!name) continue;
      const key = name.toLowerCase();
      if (seen.has(key)) continue;
      seen.add(key);
      names.push(name);
    }
    return names;
  }

  function validDNSName(name) {
    if (!/^[a-z0-9*._-]+$/i.test(name)) return false;
    if (name.includes("..") || name.startsWith(".") || name.endsWith(".")) return false;
    return true;
  }

  function validate(names) {
    if (names.length === 0) throw new Error("Enter a common name or at least one SAN.");
    for (const name of names) {
      if (ipBytes(name)) continue;
      if (name.includes("@")) {
        if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(name)) throw new Error(`Invalid email SAN: ${name}`);
        continue;
      }
      if (/^[a-z][a-z0-9+.-]*:\/\//i.test(name)) {
        try { new URL(name); } catch { throw new Error(`Invalid URI SAN: ${name}`); }
        continue;
      }
      if (!validDNSName(name)) throw new Error(`Invalid DNS SAN: ${name}. Use ASCII/punycode, not spaces or paths.`);
    }
  }

  function keyLabel(type) {
    if (type === "ecdsa-p256") return "ECDSA P-256";
    if (type === "ed25519") return "Ed25519";
    return "RSA " + type.split("-")[1];
  }

  async function generateKeyPair(type) {
    if (type === "ecdsa-p256") {
      return crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
    }
    if (type === "ed25519") {
      return crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
    }
    const bits = Number(type.split("-")[1]);
    return crypto.subtle.generateKey(
      { name: "RSASSA-PKCS1-v1_5", modulusLength: bits, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
      true,
      ["sign", "verify"],
    );
  }

  async function buildCSR(values, names, keyType) {
    if (!crypto || !crypto.subtle) {
      throw new Error("WebCrypto is not available. Use HTTPS or localhost in a current browser.");
    }
    const pair = await generateKeyPair(keyType);
    const spki = new Uint8Array(await crypto.subtle.exportKey("spki", pair.publicKey));
    const pkcs8 = new Uint8Array(await crypto.subtle.exportKey("pkcs8", pair.privateKey));

    const subjectEmpty = !values.commonName && !values.organization && !values.unit && !values.country && !values.state && !values.locality;
    const attributes = context(0, seq(
      oid("1.2.840.113549.1.9.14"),
      setOf(requestedExtensions(names, keyType, subjectEmpty)),
    ));
    const cri = seq(integerZero(), subjectName(values), spki, attributes);

    let signature;
    let algorithm;
    if (keyType === "ecdsa-p256") {
      const raw = new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, pair.privateKey, cri));
      signature = ecdsaSignature(raw);
      algorithm = seq(oid("1.2.840.10045.4.3.2"));
    } else if (keyType === "ed25519") {
      signature = new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, pair.privateKey, cri));
      algorithm = seq(oid("1.3.101.112"));
    } else {
      signature = new Uint8Array(await crypto.subtle.sign({ name: "RSASSA-PKCS1-v1_5" }, pair.privateKey, cri));
      algorithm = seq(oid("1.2.840.113549.1.1.11"), nullValue());
    }

    const request = seq(cri, algorithm, bitString(signature));
    return {
      csrPEM: pem("CERTIFICATE REQUEST", request),
      keyPEM: pem("PRIVATE KEY", pkcs8),
      spkiPEM: pem("PUBLIC KEY", spki),
      fingerprint: await fingerprint(spki),
      keyType,
    };
  }

  function add(parent, ...children) {
    for (const child of children) if (child) parent.appendChild(child);
  }

  function node(tag, cls, text) {
    const el = document.createElement(tag);
    if (cls) el.className = cls;
    if (text !== undefined) el.textContent = text;
    return el;
  }

  function stat(label, value) {
    const card = node("div", "stat-card");
    add(card, node("div", "label", label), node("div", "value", value));
    return card;
  }

  function copyButton(text) {
    const button = node("button", "btn ghost small", "Copy CSR");
    button.type = "button";
    button.addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText(text);
        button.textContent = "Copied";
        setTimeout(() => { button.textContent = "Copy CSR"; }, 1500);
      } catch {
        button.textContent = "Copy failed";
      }
    });
    return button;
  }

  function renderGenerated(generated, names, subject) {
    resultBox.replaceChildren();
    const section = node("section", "result-section");
    section.appendChild(node("h3", null, "CSR generated locally"));
    const stats = node("div", "stat-grid");
    add(stats,
      stat("Key", keyLabel(generated.keyType)),
      stat("Signature", generated.keyType === "ecdsa-p256" ? "ECDSA-SHA256" : generated.keyType === "ed25519" ? "Ed25519" : "RSA-SHA256"),
      stat("SANs", String(names.length)),
      stat("SPKI SHA-256", generated.fingerprint),
    );
    section.appendChild(stats);

    const actions = node("div", "result-actions");
    const csrButton = node("button", "btn primary small", "Download CSR");
    csrButton.type = "button";
    csrButton.addEventListener("click", () => download("request.csr", generated.csrPEM));
    const keyButton = node("button", "btn small", "Download private key");
    keyButton.type = "button";
    keyButton.addEventListener("click", () => download("request.key", generated.keyPEM));
    const validate = node("button", "btn ghost small", "Validate CSR on server");
    validate.type = "button";
    add(actions, csrButton, keyButton, copyButton(generated.csrPEM), validate);
    section.appendChild(actions);

    section.appendChild(node("p", "notice", "The private key was generated in this browser and is never sent to the server. Download it now; it is not stored. Set permissions to 600 and keep it off shared machines."));
    section.appendChild(node("p", "fine", "Subject: " + (subject || "(empty)")));
    if (names.length) section.appendChild(node("p", "fine", "Requested names: " + names.join(", ")));
    section.appendChild(node("h4", null, "Certificate signing request (public)"));
    section.appendChild(node("pre", "mono-block", generated.csrPEM));

    const validationBox = node("div");
    validationBox.id = "csr-create-validation";
    section.appendChild(validationBox);

    validate.addEventListener("click", async () => {
      validate.disabled = true;
      validationBox.replaceChildren();
      try {
        const res = await fetch("/api/csr", {
          method: "POST",
          headers: { "Content-Type": "application/json", "X-Requested-With": "key-scanner" },
          body: JSON.stringify({ csr: generated.csrPEM }),
        });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
        if (typeof window.keyScannerRenderCSR === "function") {
          validationBox.appendChild(window.keyScannerRenderCSR(data));
        } else {
          validationBox.appendChild(node("pre", "mono-block", JSON.stringify(data, null, 2)));
        }
      } catch (err) {
        validationBox.appendChild(node("p", "alert", err.message));
      } finally {
        validate.disabled = false;
      }
    });

    resultBox.appendChild(section);
    resultBox.classList.remove("hidden");
    resultBox.scrollIntoView({ behavior: "smooth", block: "start" });
  }

  form.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    errorBox.textContent = "";
    errorBox.classList.add("hidden");
    resultBox.classList.add("hidden");
    resultBox.replaceChildren();

    const keyType = document.getElementById("csr-create-key").value;
    const values = {
      commonName: field("csr-create-cn"),
      organization: field("csr-create-o"),
      unit: field("csr-create-ou"),
      country: field("csr-create-c").toUpperCase(),
      state: field("csr-create-st"),
      locality: field("csr-create-l"),
    };
    if (values.country && !/^[A-Z]{2}$/.test(values.country)) {
      errorBox.textContent = "Country must be a two-letter code, for example SE.";
      errorBox.classList.remove("hidden");
      return;
    }
    const names = splitNames(field("csr-create-sans"));
    if (values.commonName && !names.some((n) => n.toLowerCase() === values.commonName.toLowerCase())) {
      names.unshift(values.commonName);
    }
    try {
      validate(names);
    } catch (err) {
      errorBox.textContent = err.message;
      errorBox.classList.remove("hidden");
      return;
    }

    const button = form.querySelector('button[type="submit"]');
    const original = button.textContent;
    button.disabled = true;
    button.textContent = keyType.startsWith("rsa") ? "Generating RSA key…" : "Generating key…";
    try {
      const generated = await buildCSR(values, names, keyType);
      renderGenerated(generated, names, values.commonName);
    } catch (err) {
      errorBox.textContent = err.message.includes("Ed25519")
        ? "This browser does not support Ed25519 WebCrypto keys. Choose ECDSA P-256 instead."
        : err.message;
      errorBox.classList.remove("hidden");
    } finally {
      button.disabled = false;
      button.textContent = original;
    }
  });

  window.addEventListener("pagehide", () => {
  });
})();
