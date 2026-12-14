/* key-scanner public UI. All API data is rendered with textContent, never
   with innerHTML, so scanner output cannot inject markup. */
(() => {
  "use strict";

  const $ = (sel, root = document) => root.querySelector(sel);
  const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));

  const state = {
    clientTag: "",
    tlsTimer: null,
  };

  /* ------------------------------------------------------------------ */
  /* Small DOM helpers                                                   */
  /* ------------------------------------------------------------------ */

  function h(tag, cls, text) {
    const node = document.createElement(tag);
    if (cls) node.className = cls;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function add(parent, ...children) {
    for (const child of children.flat()) {
      if (child === null || child === undefined) continue;
      parent.appendChild(typeof child === "string" ? document.createTextNode(child) : child);
    }
    return parent;
  }

  function badge(text, cls) {
    return h("span", "badge " + (cls || ""), text);
  }

  function button(label, cls, onClick) {
    const b = h("button", "btn " + (cls || ""), label);
    b.type = "button";
    if (onClick) b.addEventListener("click", onClick);
    return b;
  }

  function section(title, ...children) {
    const box = h("section", "result-section");
    if (title) box.appendChild(h("h3", null, title));
    const body = h("div", "body");
    add(body, ...children);
    box.appendChild(body);
    return box;
  }

  function stat(label, value, cls) {
    const card = h("div", "stat-card");
    card.appendChild(h("div", "label", label));
    const v = h("div", "value " + (cls || ""), value);
    card.appendChild(v);
    return card;
  }

  function statGrid(...cards) {
    const grid = h("div", "stat-grid");
    add(grid, ...cards);
    return grid;
  }

  function kv(pairs) {
    const dl = h("dl", "kv");
    for (const [key, value] of pairs) {
      if (value === undefined || value === null || value === "") continue;
      dl.appendChild(h("dt", null, key));
      dl.appendChild(h("dd", null, value));
    }
    return dl;
  }

  function pre(text) {
    const p = h("pre", "mono-block", text);
    return p;
  }

  function table(headers, rows) {
    const wrap = h("div", "table-wrap");
    const t = h("table");
    const thead = h("thead");
    const tr = h("tr");
    for (const head of headers) tr.appendChild(h("th", null, head));
    thead.appendChild(tr);
    t.appendChild(thead);
    const tbody = h("tbody");
    for (const row of rows) {
      const r = h("tr");
      for (const cell of row) {
        const td = h("td");
        if (cell instanceof Node) td.appendChild(cell);
        else td.textContent = cell === undefined || cell === null ? "—" : String(cell);
        r.appendChild(td);
      }
      tbody.appendChild(r);
    }
    t.appendChild(tbody);
    wrap.appendChild(t);
    return wrap;
  }

  function gradeClass(grade) {
    const g = String(grade || "").toUpperCase();
    if (g === "A+" || g === "A") return "grade-a";
    if (g === "B") return "grade-b";
    if (g === "C") return "grade-c";
    if (g === "D") return "grade-d";
    if (g === "E") return "grade-e";
    return "grade-f";
  }

  function severityRank(s) {
    return { critical: 5, high: 4, medium: 3, low: 2, info: 1 }[s] || 0;
  }

  function fmtDate(value) {
    if (!value) return "—";
    const d = new Date(value);
    if (Number.isNaN(d.getTime())) return String(value);
    return d.toISOString().replace("T", " ").replace(".000Z", " UTC").replace("Z", " UTC");
  }

  function safeGrade(grade) {
    return /^(A\+|[A-F])$/.test(String(grade || "")) ? grade : "F";
  }

  function downloadJSON(name, value) {
    const blob = new Blob([JSON.stringify(value, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = h("a");
    a.href = url;
    a.download = name;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 3000);
  }

  async function copyText(text, btn) {
    try {
      await navigator.clipboard.writeText(text);
      const old = btn.textContent;
      btn.textContent = "Copied";
      setTimeout(() => { btn.textContent = old; }, 1200);
    } catch {
      btn.textContent = "Select manually";
    }
  }

  function withCopy(text, label = "Copy") {
    const b = button(label, "small", () => copyText(text, b));
    return b;
  }

  function resultTop(data, target, heading, extraActions) {
    const top = h("div", "result-top");
    top.appendChild(h("div", "grade " + gradeClass(data.grade), safeGrade(data.grade)));
    const mid = h("div");
    mid.appendChild(h("h3", null, heading || "Result"));
    mid.appendChild(h("div", "target", target || data.target || data.address || ""));
    if (data.scanned_at) {
      const scanned = new Date(data.scanned_at);
      if (!isNaN(scanned.getTime())) mid.appendChild(h("p", "fine", "Scanned " + scanned.toLocaleString()));
    }
    if (data.summary) mid.appendChild(h("p", "sub", data.summary));
    const actions = h("div", "result-actions");
    if (extraActions) add(actions, extraActions);
    actions.appendChild(button("Download JSON", "ghost small", () => downloadJSON("key-scanner-result.json", data)));
    mid.appendChild(actions);
    top.appendChild(mid);
    const score = h("div", "score");
    score.appendChild(h("b", null, data.score === undefined ? "—" : data.score));
    score.appendChild(document.createTextNode(" / 100"));
    top.appendChild(score);
    return top;
  }

  function renderFindings(findings) {
    const list = h("div", "finding-list");
    if (!findings || findings.length === 0) {
      list.appendChild(h("p", "muted", "No findings."));
      return list;
    }
    const sorted = findings.slice().sort((a, b) => severityRank(b.severity) - severityRank(a.severity));
    for (const f of sorted) {
      const details = h("details", "finding-item");
      if (f.status === "fail" || f.status === "warn") details.open = true;
      const summary = h("summary");
      const dot = h("span", "status-dot " + (f.status === "pass" ? "pass" : f.status === "warn" ? "warn" : f.status === "fail" ? "fail" : ""));
      summary.appendChild(dot);
      summary.appendChild(h("span", "finding-title", f.title || f.id || "Finding"));
      const sev = f.status === "pass" ? badge("pass", "sev-pass") : badge(f.severity || f.status || "info", "sev-" + (f.severity || "info"));
      summary.appendChild(sev);
      details.appendChild(summary);
      const body = h("div", "finding-body");
      if (f.detail) body.appendChild(h("p", null, f.detail));
      if (f.fix) {
        const remediation = h("div", "fix");
        remediation.appendChild(h("span", "fix-label", "Remediation"));
        remediation.appendChild(h("p", null, f.fix));
        const link = h("a", "fix-link", "Open the remediation playbook →");
        link.href = "#remediation";
        remediation.appendChild(link);
        body.appendChild(remediation);
      }
      if (f.id) body.appendChild(h("p", "fine mono", f.id));
      details.appendChild(body);
      list.appendChild(details);
    }
    return list;
  }

  function chainCN(dn) {
    const m = String(dn || "").match(/(?:^|,)\s*CN=([^,]+)/);
    return m ? m[1] : (dn || "certificate");
  }

  function renderTrustPath(path) {
    const wrap = h("div", "chain-path");
    (path || []).forEach((cert, i) => {
      if (i) wrap.appendChild(h("div", "chain-arrow", "↓"));
      const role = cert.source === "leaf" ? "server certificate" : (cert.is_ca ? (cert.source === "root" ? "root CA" : "CA certificate") : "certificate");
      const node = h("div", "chain-node");
      const head = h("div", "chain-node-head");
      head.appendChild(h("span", "chain-role", role));
      if (cert.self_signed) head.appendChild(badge(cert.is_ca ? "self-signed root" : "self-signed leaf", cert.is_ca ? "sev-info" : "sev-critical"));
      node.appendChild(head);
      node.appendChild(h("div", "chain-subject", chainCN(cert.subject)));
      node.appendChild(h("div", "fine mono", cert.subject || ""));
      wrap.appendChild(node);
    });
    return wrap;
  }

  function certCard(cert) {
    const card = h("div", "cert-card");
    const head = h("div", "cert-head");
    head.appendChild(h("div", "subject", cert.subject || "certificate"));
    if (cert.source) head.appendChild(badge(cert.source, cert.source === "leaf" ? "sev-pass" : "sev-info"));
    if (cert.self_signed) {
      const self = badge(cert.is_ca ? "self-signed root" : "self-signed leaf", cert.is_ca ? "sev-info" : "sev-critical");
      self.title = cert.is_ca ? "Root CAs are self-signed by design" : "Self-signed leaf certificates are not trusted by public clients";
      head.appendChild(self);
    }
    card.appendChild(head);
    const dns = (cert.dns_names || []).concat(cert.ip_addresses || []);
    card.appendChild(kv([
      ["Issuer", cert.issuer],
      ["Valid from", fmtDate(cert.not_before)],
      ["Valid until", fmtDate(cert.not_after)],
      ["Days left", cert.days_remaining],
      ["Lifetime", cert.validity_days ? cert.validity_days + " days" : ""],
      ["Signature", cert.signature_algorithm],
      ["Public key", cert.public_key_algorithm ? cert.public_key_algorithm + " " + (cert.key_bits || "") + " bit" : ""],
      ["SAN", dns.length ? dns.join(", ") : ""],
      ["SHA-256", cert.sha256],
    ]));
    return card;
  }

  function renderCertChain(chain) {
    const stack = h("div", "cert-stack");
    if (!chain || chain.length === 0) {
      stack.appendChild(h("p", "muted", "No certificate data."));
      return stack;
    }
    for (const cert of chain) stack.appendChild(certCard(cert));
    if (chain.some(c => c.self_signed && c.is_ca)) {
      stack.appendChild(h("p", "fine", "Root CAs are self-signed by design. A self-signed root is not a finding; a self-signed leaf is."));
    }
    return stack;
  }

  function renderCertReport(data, target) {
    const frag = document.createDocumentFragment();
    frag.appendChild(resultTop(data, target || (data.leaf && data.leaf.subject) || "", "Certificate report"));
    const leaf = data.leaf || {};
    frag.appendChild(statGrid(
      stat("Trusted", data.trusted ? "yes" : "no", data.trusted ? "ok" : "bad"),
      stat("Key", leaf.public_key_algorithm ? leaf.public_key_algorithm + " " + leaf.key_bits : "—"),
      stat("Expires", leaf.days_remaining === undefined ? "—" : leaf.days_remaining + " days", leaf.days_remaining < 30 ? "bad" : "ok"),
      stat("Chain", data.chain ? data.chain.length + " cert(s)" : "—")
    ));
    if (data.trust_error) {
      frag.appendChild(section("Trust error", h("p", "muted", data.trust_error)));
    }
    if (data.chain_view && data.chain_view.nodes && data.chain_view.nodes.length) {
      frag.appendChild(section("Chain validation", renderChainView(data.chain_view)));
    } else if (data.trust_path && data.trust_path.length) {
      frag.appendChild(section("Trust path", renderTrustPath(data.trust_path), h("p", "fine", "Root CA → intermediate CA(s) → server certificate. Root CAs are self-signed by design.")));
    }
    frag.appendChild(section("Findings", renderFindings(data.findings)));
    frag.appendChild(section("Certificate chain", renderCertChain(data.chain)));
    return frag;
  }

  function deepRevocationStatus(rev) {
    if (!rev || (!rev.ocsp && !rev.crl)) return { label: "not applicable", cls: "" };
    for (const c of [rev.ocsp, rev.crl]) {
      if (c && c.status === "revoked") return { label: "revoked", cls: "bad" };
    }
    for (const c of [rev.ocsp, rev.crl]) {
      if (c && c.status === "good") return { label: "good", cls: "ok" };
    }
    return { label: "unavailable", cls: "warn" };
  }

  function deepTime(value) {
    if (!value || String(value).startsWith("0001-")) return "—";
    const d = new Date(value);
    return isNaN(d.getTime()) ? "—" : d.toLocaleString();
  }

  function shortCipher(name) {
    return String(name || "").replace(/^TLS_/, "").replace(/_WITH_/, "_");
  }

  function countCell(list) {
    if (!list || !list.length) return "—";
    const cell = h("span", null, String(list.length));
    cell.title = list.join(", ");
    return cell;
  }

  function errorCell(err) {
    if (!err) return "—";
    const cell = badge("error", "sev-info");
    cell.title = err;
    return cell;
  }

  function chainLinkLabel(status) {
    switch (status) {
      case "valid": return "signed";
      case "broken": return "missing issuer";
      case "invalid-signature": return "signature invalid";
      case "untrusted-root": return "untrusted root";
      case "expired": return "expired";
      case "not-yet-valid": return "not valid yet";
      default: return status || "unknown";
    }
  }

  function renderChainLink(link) {
    const status = link ? link.status : "broken";
    const box = h("div", "chain-link " + status);
    box.appendChild(h("span", "chain-line"));
    box.appendChild(h("span", "chain-link-label", chainLinkLabel(status)));
    if (link && link.detail) box.title = link.detail;
    return box;
  }

  function renderChainNode(cert) {
    const node = h("div", "chain-node" + (cert.missing ? " missing" : "") + (cert.self_signed ? " self-signed" : ""));
    const role = cert.missing ? "missing issuer" : cert.source === "leaf" ? "server certificate" : cert.source === "root" || (cert.self_signed && cert.is_ca) ? "root CA" : "intermediate CA";
    const head = h("div", "chain-node-head");
    head.appendChild(h("span", "chain-role", role));
    if (cert.missing) head.appendChild(badge("missing", "sev-critical"));
    else if (cert.self_signed && cert.is_ca) {
      const b = badge("self-signed root", "sev-info");
      b.title = "Root CAs are self-signed by design";
      head.appendChild(b);
    }
    if (!cert.missing && cert.days_remaining !== undefined && cert.days_remaining < 0) head.appendChild(badge("expired", "sev-critical"));
    node.appendChild(head);
    node.appendChild(h("div", "chain-subject", cert.missing ? "Issuer not served" : chainCN(cert.subject)));
    if (cert.subject) node.appendChild(h("div", "fine mono break", cert.subject));
    return node;
  }

  function renderChainView(view) {
    const wrap = h("div", "chain-view");
    const status = h("div", "chain-banner " + (view.trusted ? "ok" : "bad"));
    status.appendChild(h("span", "chain-status-dot"));
    status.appendChild(h("strong", null, view.trusted ? "Trusted chain" : "Chain is not trusted"));
    if (view.error) status.title = view.error;
    wrap.appendChild(status);
    const flow = h("div", "chain-flow");
    (view.nodes || []).forEach((cert, i) => {
      if (i) flow.appendChild(renderChainLink((view.links || [])[i - 1]));
      flow.appendChild(renderChainNode(cert));
    });
    wrap.appendChild(flow);
    if (!view.trusted && view.error) wrap.appendChild(h("p", "alert", view.error));
    wrap.appendChild(h("p", "fine", "Green links are valid signatures. A dashed red link is a broken or untrusted relationship. Root CAs are self-signed by design."));
    return wrap;
  }

  function renderDeep(d) {
    const parts = [];
    const groups = d.groups || [];
    const supported = groups.filter(g => g.tls13 || g.tls12);
    const pq = supported.filter(g => g.post_quantum);
    const rev = deepRevocationStatus(d.revocation);
    const pref = d.cipher_preference;
    parts.push(statGrid(
      stat("Groups accepted", supported.length + " / " + groups.length, supported.length ? "ok" : "warn"),
      stat("PQ groups", pq.length ? String(pq.length) : "none", pq.length ? "ok" : "warn"),
      stat("Cipher order", pref && pref.server_preference ? "server" : pref && pref.pairs_tested ? "client" : "—"),
      stat("Revocation", rev.label, rev.cls)
    ));

    if (d.addresses && d.addresses.length) {
      parts.push(h("h4", null, "Address matrix"));
      parts.push(table(
        ["IP", "Family", "TLS 1.3", "TLS 1.2", "Cipher 1.3", "Cipher 1.2", "Weak suites", "No PFS", "Error"],
        d.addresses.map(a => [
          a.ip,
          a.family,
          a.tls13 ? "yes" : "no",
          a.tls12 ? "yes" : "no",
          a.cipher_tls13 ? shortCipher(a.cipher_tls13) : "—",
          a.cipher_tls12 ? shortCipher(a.cipher_tls12) : "—",
          countCell(a.weak_ciphers),
          countCell(a.no_forward_secrecy),
          errorCell(a.error),
        ])
      ));
    }

    if (groups.length) {
      parts.push(h("h4", null, "Key-exchange group matrix"));
      parts.push(table(["Group", "Type", "TLS 1.3", "TLS 1.2", "Note"], groups.map(g => [
        g.name,
        g.post_quantum ? badge(g.hybrid ? "hybrid PQ" : "PQ", "sev-pass") : "classical",
        g.tls13 ? "yes" : "no",
        g.tls12 ? "yes" : "no",
        g.error || (g.tls13 || g.tls12 ? "" : "not accepted"),
      ])));
    }

    if (pref && pref.pairs_tested > 0) {
      parts.push(h("h4", null, "TLS 1.2 cipher preference"));
      parts.push(h("p", null, pref.server_preference
        ? "The server enforces its own cipher order across " + pref.pairs_tested + " tested pairs."
        : "The server follows the client order across " + pref.pairs_tested + " tested pairs."));
      if (pref.order && pref.order.length) parts.push(pre(pref.order.join("\n")));
    } else if (pref && pref.error) {
      parts.push(h("p", "fine", "Cipher preference: " + pref.error));
    }

    if (d.alpn && d.alpn.length) {
      parts.push(h("h4", null, "ALPN"));
      parts.push(table(["Offered", "Supported", "Negotiated", "Error"], d.alpn.map(a => [
        (a.offered && a.offered.length ? a.offered.join(", ") : "(none)"),
        a.supported ? "yes" : "no",
        a.negotiated || "—",
        a.error || "",
      ])));
    }

    if (d.clients && d.clients.length) {
      parts.push(h("h4", null, "Simulated client profiles"));
      parts.push(table(["Profile", "Description", "Result", "Version", "Cipher", "Error"], d.clients.map(c => [
        c.name,
        c.description,
        badge(c.supported ? "connect" : "failed", c.supported ? "sev-pass" : "sev-medium"),
        c.version || "—",
        c.cipher || "—",
        c.error || "",
      ])));
    }

    if (d.dns) {
      parts.push(h("h4", null, "DNS policy"));
      parts.push(h("p", "fine", "DNSSEC: " + (d.dns.dnssec || "unknown") + " · DS: " + (d.dns.ds ? "yes" : "no") + " · DNSKEY: " + (d.dns.dnskey ? "yes" : "no") + " · AD: " + (d.dns.authenticated_data ? "yes" : "no")));
      if (d.dns.caa && d.dns.caa.length) {
        parts.push(table(["CAA flags", "Tag", "Value"], d.dns.caa.map(r => [r.flags, r.tag, r.value])));
      } else {
        parts.push(h("p", "fine", "No CAA records observed."));
      }
      if (d.dns.tlsa && d.dns.tlsa.length) {
        parts.push(h("p", "fine", "TLSA records (DANE matching not implemented):"));
        parts.push(table(["Usage", "Selector", "Matching", "Data"], d.dns.tlsa.map(r => [r.usage, r.selector, r.matching_type, r.data])));
      }
      if (d.dns.sshfp && d.dns.sshfp.length) {
        parts.push(h("p", "fine", "SSHFP records (compare with SSH host keys separately):"));
        parts.push(table(["Algorithm", "Type", "Fingerprint"], d.dns.sshfp.map(r => [r.algorithm, r.type, r.fingerprint])));
      }
      parts.push(h("p", "fine", "DNSSEC is reported as record presence or resolver AD, not full local chain validation. TLSA/SSHFP matching is not asserted."));
    }

    if (d.aia) {
      parts.push(h("h4", null, "AIA intermediate fetch"));
      if (d.aia.fetched) {
        parts.push(h("p", null, d.aia.fetched + " certificate(s) fetched from " + (d.aia.urls || []).join(", ") + ". The chain was re-verified."));
      } else if (d.aia.error) {
        parts.push(h("p", "fine", "AIA fetch failed: " + d.aia.error));
      } else {
        parts.push(h("p", "fine", "No missing intermediate was needed."));
      }
    }

    if (d.revocation && (d.revocation.ocsp || d.revocation.crl)) {
      parts.push(h("h4", null, "Live revocation"));
      const rows = [];
      for (const [source, check] of [["OCSP", d.revocation.ocsp], ["CRL", d.revocation.crl]]) {
        if (!check) continue;
        rows.push([source, check.url, badge(check.status || "unavailable", check.status === "good" ? "sev-pass" : check.status === "revoked" ? "sev-critical" : "sev-medium"), deepTime(check.this_update), deepTime(check.next_update), check.error || ""]);
      }
      parts.push(table(["Source", "URL", "Status", "This update", "Next update", "Error"], rows));
    } else if (d.revocation && d.revocation.error) {
      parts.push(h("p", "fine", "Live revocation: " + d.revocation.error));
    }

    parts.push(h("p", "fine",
      "Deep scan made " + (d.probes || 0) + " probe handshakes/fetches. It is not an SSL Labs simulation: no Heartbleed, ROBOT, CCS-injection, renegotiation, real browser fingerprinting, or CT-log search. TLS 1.3 suite preference is not measurable with Go's TLS stack. Grades remain diagnostic."));
    return section("Deep scan", parts);
  }

  function renderTLS(data) {
    const frag = document.createDocumentFragment();
    frag.appendChild(resultTop(data, data.target ? data.target + (data.address ? "  ·  " + data.address : "") + (data.tested_ip ? "  ·  " + data.tested_ip : "") : "", data.deep ? "Deep TLS report" : "TLS report"));
    const cert = data.certificate || {};
    const supported = (data.protocols || []).filter(p => p.supported).map(p => p.version);
    frag.appendChild(statGrid(
      stat("Trusted chain", data.trusted ? "yes" : "no", data.trusted ? "ok" : "bad"),
      stat("Protocols", supported.length ? supported.join(", ") : "—"),
      stat("Public key", cert.public_key_algorithm ? cert.public_key_algorithm + " " + cert.key_bits : "—"),
      stat("Expires", cert.days_remaining === undefined ? "—" : cert.days_remaining + " days", cert.days_remaining < 30 ? "bad" : "ok")
    ));
    if (data.trusted && data.verified_by) {
      const line = h("p", "fine", "Trusted root: " + data.verified_by);
      frag.appendChild(line);
    }
    if (data.quantum) {
      const quantum = data.quantum;
      const pq = !!quantum.key_exchange_post_quantum;
      const quantumCards = statGrid(
        stat("Key exchange", quantum.key_exchange || "not reported", pq ? "ok" : "warn"),
        stat("PQ protection", quantum.key_exchange_type || (pq ? "post-quantum" : "classical"), pq ? "ok" : "warn"),
        stat("Certificate signature", quantum.signature || "—", quantum.signature_post_quantum ? "ok" : "")
      );
      frag.appendChild(section("Quantum readiness", quantumCards, h("p", "fine",
        "Hybrid post-quantum key exchange protects session traffic against harvest-now-decrypt-later. Certificate signatures are a separate migration and remain classical until the CA issues ML-DSA certificates.")));
    }
    if (data.deep) {
      frag.appendChild(renderDeep(data.deep));
    }
    frag.appendChild(section("Findings", renderFindings(data.findings)));

    if (data.chain_view && data.chain_view.nodes && data.chain_view.nodes.length) {
      frag.appendChild(section("Chain validation", renderChainView(data.chain_view)));
    } else if (data.trust_path && data.trust_path.length) {
      frag.appendChild(section("Trust path", renderTrustPath(data.trust_path), h("p", "fine", "Root CA → intermediate CA(s) → server certificate. Root CAs are self-signed by design.")));
    }

    if (data.certificate) {
      const leafBox = h("div", "cert-stack");
      leafBox.appendChild(certCard(data.certificate));
      const chainBox = h("div", "cert-stack");
      for (const c of data.chain || []) if (c.source !== "leaf") chainBox.appendChild(certCard(c));
      if ((data.chain || []).some(c => c.self_signed && c.is_ca)) {
        chainBox.appendChild(h("p", "fine", "Root CAs are self-signed by design. A self-signed root is not a finding; a self-signed leaf is."));
      }
      frag.appendChild(section("Leaf certificate", leafBox));
      if (chainBox.childNodes.length) frag.appendChild(section("Issuer chain", chainBox));
    }

    if (data.protocols && data.protocols.length) {
      frag.appendChild(section("Protocol support", table(
        ["Version", "Supported", "Cipher", "Notes"],
        data.protocols.map(p => [p.version, p.supported ? "yes" : "no", p.cipher || "—", p.error || ""])
      )));
    }

    if (data.ciphers && data.ciphers.length) {
      const supportedCiphers = data.ciphers.filter(c => c.supported);
      const unsupported = data.ciphers.filter(c => !c.supported);
      const cipherRows = supportedCiphers.map(c => [
        c.name,
        badge(c.secure ? "secure" : "weak", c.secure ? "sev-pass" : "sev-critical"),
        c.forward_secrecy ? "yes" : "no",
        c.aead ? "yes" : "no",
      ]);
      const cipherBody = [table(["TLS 1.2 cipher", "Assessment", "Forward secrecy", "AEAD"], cipherRows)];
      if (unsupported.length) {
        const det = h("details");
        det.appendChild(h("summary", "fine", "Show " + unsupported.length + " unreachable ciphers"));
        det.appendChild(table(["Cipher", "Assessment", "Forward secrecy", "AEAD"], unsupported.map(c => [
          c.name, badge(c.secure ? "secure" : "weak", c.secure ? "sev-pass" : "sev-critical"),
          c.forward_secrecy ? "yes" : "no", c.aead ? "yes" : "no",
        ])));
        cipherBody.push(det);
      }
      frag.appendChild(section("TLS 1.2 cipher suites", cipherBody));
    }

    if (data.http) {
      const http = data.http;
      const hsts = http.hsts || {};
      const httpCards = statGrid(
        stat("HTTP → HTTPS", http.redirect_to_https ? "yes" : "no", http.redirect_to_https ? "ok" : "warn"),
        stat("HTTPS status", http.https_status || "—"),
        stat("HSTS", hsts.present ? "max-age=" + hsts.max_age : "missing", hsts.present ? "ok" : "warn"),
        stat("OCSP",
          data.ocsp && data.ocsp.stapled ? (data.ocsp.status || "stapled") :
            ((cert.ocsp_servers || []).length ? "not stapled" : "not applicable"),
          data.ocsp && data.ocsp.stapled ? "ok" : ((cert.ocsp_servers || []).length ? "warn" : ""))
      );
      const headerRows = Object.entries(http.headers || {}).map(([k, v]) => [k, v]);
      const parts = [httpCards];
      if (http.error) parts.push(h("p", "alert", http.error));
      if (http.http_error) parts.push(h("p", "fine", "Port 80: " + http.http_error));
      if (headerRows.length) parts.push(table(["Header", "Value"], headerRows));
      if (http.cookies && http.cookies.length) {
        parts.push(h("h4", null, "Cookie flags (values not captured)"));
        parts.push(table(["Name", "Secure", "HttpOnly", "SameSite", "Prefix"], http.cookies.map(c => [
          c.name, c.secure ? "yes" : "no", c.http_only ? "yes" : "no", c.same_site || "—", c.prefix_ok ? "ok" : "violated",
        ])));
      }
      frag.appendChild(section("HTTPS policy and headers", parts));
    }

    if (data.notes && data.notes.length) {
      const ul = h("ul");
      for (const n of data.notes) ul.appendChild(h("li", "muted", n));
      frag.appendChild(section("Notes", ul));
    }
    return frag;
  }

  function renderSSHKey(data) {
    const frag = document.createDocumentFragment();
    frag.appendChild(resultTop(data, data.type ? data.type + " · " + data.bits + " bit" : "", "SSH key report"));
    frag.appendChild(statGrid(
      stat("Key type", data.type || "—"),
      stat("Key size", data.bits ? data.bits + " bit" : "—"),
      stat("Format", data.format || "—"),
      stat("Fingerprint", data.fingerprint_sha256 || "—")
    ));
    frag.appendChild(section("Findings", renderFindings(data.findings)));
    if (data.authorized_key) {
      frag.appendChild(section("Normalized public key", pre(data.authorized_key), withCopy(data.authorized_key)));
    }
    frag.appendChild(h("p", "fine", "Parsed locally in your browser. Only key type, size, comment, grade, findings, and fingerprint were reported to the private admin audit log; the key material itself was not sent."));
    return frag;
  }

  function renderSSHHost(data) {
    const frag = document.createDocumentFragment();
    frag.appendChild(resultTop(data, data.target + (data.address ? " · " + data.address : ""), "SSH host report"));
    frag.appendChild(statGrid(
      stat("Host keys", (data.host_keys || []).length),
      stat("Software", data.software || "—"),
      stat("HASSH", data.kex && data.kex.hassh ? data.kex.hassh : "—"),
      stat("HASSH server", data.kex && data.kex.hassh_server ? data.kex.hassh_server : "—")
    ));
    if (data.kex) {
      const pqKex = data.kex.post_quantum_kex || [];
      const quantumCards = statGrid(
        stat("PQ key exchange", pqKex.length ? "available" : "not available", pqKex.length ? "ok" : "warn"),
        stat("Hybrid KEX", pqKex.length ? pqKex[0] : "—"),
        stat("Host-key signatures", "classical", "")
      );
      frag.appendChild(section("Quantum readiness", quantumCards, h("p", "fine",
        "Hybrid SSH key exchange protects session keys against harvest-now-decrypt-later. Host-key signatures (Ed25519, ECDSA, or RSA) are a separate migration and remain classical until OpenSSH adds ML-DSA host keys.")));
    }
    if (data.banner) frag.appendChild(section("Banner", pre(data.banner)));
    frag.appendChild(section("Findings", renderFindings(data.findings)));
    if (data.host_keys && data.host_keys.length) {
      frag.appendChild(section("Host keys", table(
        ["Type", "Bits", "Offered as", "SHA-256", "MD5"],
        data.host_keys.map(k => [k.type, k.bits, (k.algorithms || []).join(", "), k.fingerprint_sha256, k.fingerprint_md5])
      )));
    }
    if (data.kex) {
      const kex = data.kex;
      const rows = [
        ["KEX", kex.kex_algorithms],
        ["Host key", kex.host_key_algorithms],
        ["Cipher C→S", kex.encryption_c2s],
        ["Cipher S→C", kex.encryption_s2c],
        ["MAC C→S", kex.mac_c2s],
        ["MAC S→C", kex.mac_s2c],
        ["Compression", kex.compression_c2s],
      ];
      frag.appendChild(section("Advertised algorithms", table(["Category", "Algorithms"], rows.map(([a, b]) => [a, (b || []).join(", ")]))));
    }
    if (data.notes && data.notes.length) {
      const ul = h("ul");
      for (const n of data.notes) ul.appendChild(h("li", "muted", n));
      frag.appendChild(section("Notes", ul));
    }
    return frag;
  }

  function renderCSR(data) {
    const frag = document.createDocumentFragment();
    frag.appendChild(resultTop(data, data.subject || "", "CSR report"));
    frag.appendChild(statGrid(
      stat("Signature", data.signature_valid ? "valid" : "invalid", data.signature_valid ? "ok" : "bad"),
      stat("Key", data.public_key_algorithm ? data.public_key_algorithm + " " + data.key_bits : "—"),
      stat("Cert match", data.cert_match === null || data.cert_match === undefined ? "n/a" : data.cert_match ? "yes" : "no", data.cert_match === false ? "bad" : ""),
      stat("Hostname", data.cert_hostname_ok === null || data.cert_hostname_ok === undefined ? "n/a" : data.cert_hostname_ok ? "matches" : "mismatch", data.cert_hostname_ok === false ? "bad" : "")
    ));
    const names = (data.dns_names || []).concat(data.ip_addresses || [], data.email_addresses || [], data.uris || []);
    if (names.length) frag.appendChild(section("Requested names", pre(names.join("\n"))));
    frag.appendChild(section("Findings", renderFindings(data.findings)));
    return frag;
  }

  function renderConvert(data) {
    const frag = document.createDocumentFragment();
    const top = h("div", "result-top");
    top.appendChild(h("div", "grade grade-a", String(data.count || 1)));
    const mid = h("div");
    mid.appendChild(h("h3", null, "Converted " + (data.kind || "material")));
    mid.appendChild(h("div", "target", data.kind || ""));
    const actions = h("div", "result-actions");
    actions.appendChild(button("Download JSON", "ghost small", () => downloadJSON("key-scanner-convert.json", data)));
    mid.appendChild(actions);
    top.appendChild(mid);
    frag.appendChild(top);

    if (data.pem) {
      frag.appendChild(section("PEM output", pre(data.pem), withCopy(data.pem, "Copy PEM")));
    }
    if (data.der_base64 && data.der_base64.length) {
      const rows = data.der_base64.map((d, i) => {
        const b = button("Copy", "small", () => copyText(d, b));
        return [String(i + 1), b];
      });
      frag.appendChild(section("DER output (base64)", table(["#", "Copy"], rows), h("p", "fine", "Convert to a binary file locally with base64 -d.")));
    }
    if (data.details && data.details.length) {
      frag.appendChild(section("Certificate details", renderCertChain(data.details)));
    }
    if (data.csr) {
      frag.appendChild(section("CSR analysis", renderCSR(data.csr)));
    }
    if (data.ssh_authorized_keys && data.ssh_authorized_keys.length) {
      frag.appendChild(section("OpenSSH public key", pre(data.ssh_authorized_keys.join("\n"))));
    }
    if (data.text) {
      frag.appendChild(section("Summary", pre(data.text)));
    }
    if (data.commands && data.commands.length) {
      const box = h("div", "cert-stack");
      for (const c of data.commands) {
        const item = h("div", "cert-card");
        item.appendChild(h("div", "cert-head", c.title));
        item.appendChild(pre(c.command));
        item.appendChild(withCopy(c.command, "Copy command"));
        box.appendChild(item);
      }
      frag.appendChild(section("OpenSSL commands", box));
    }
    if (data.warnings && data.warnings.length) {
      const ul = h("ul");
      for (const w of data.warnings) ul.appendChild(h("li", "muted", w));
      frag.appendChild(section("Warnings", ul));
    }
    return frag;
  }

  /* ------------------------------------------------------------------ */
  /* Networking                                                          */
  /* ------------------------------------------------------------------ */

  async function api(path, body, timeoutMs) {
    const headers = { "Content-Type": "application/json", "X-Requested-With": "key-scanner" };
    if (state.clientTag) headers["X-Client-Tag"] = state.clientTag;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs || 60000);
    let res;
    try {
      // A unique query string keeps scans fresh even if a reverse proxy in
      // front of the scanner is misconfigured to cache POST responses by URL.
      const separator = path.includes("?") ? "&" : "?";
      const url = path + separator + "scan=" + Date.now().toString(36) + "-" + Math.random().toString(36).slice(2);
      res = await fetch(url, {
        method: "POST",
        cache: "no-store",
        headers,
        body: JSON.stringify(body || {}),
        signal: controller.signal,
      });
    } finally {
      clearTimeout(timer);
    }
    let data = null;
    try { data = await res.json(); } catch { /* ignore */ }
    if (!res.ok) {
      const msg = data && data.error ? data.error : "Request failed with HTTP " + res.status;
      throw new Error(msg);
    }
    return data;
  }

  function setBusy(btn, busy, label) {
    if (!btn) return;
    btn.disabled = busy;
    if (busy) {
      btn.dataset.label = btn.textContent;
      btn.textContent = label || "Working…";
    } else if (btn.dataset.label) {
      btn.textContent = btn.dataset.label;
    }
  }

  function showError(id, message) {
    const box = document.getElementById(id);
    if (!box) return;
    box.textContent = message || "";
    box.classList.toggle("hidden", !message);
  }

  function show(el, yes) {
    if (el) el.classList.toggle("hidden", !yes);
  }

  function scrollToResult(el) {
    const top = el.getBoundingClientRect().top + window.scrollY - 82;
    window.scrollTo({ top: Math.max(0, top), behavior: "smooth" });
  }

  /* ------------------------------------------------------------------ */
  /* Tabs                                                               */
  /* ------------------------------------------------------------------ */

  const tabs = $$(".tab");
  const panels = $$(".panel");

  function activate(name, push) {
    if (!document.getElementById("tab-" + name)) return;
    for (const t of tabs) t.classList.toggle("active", t.dataset.tab === name);
    for (const p of panels) p.classList.toggle("active", p.id === "tab-" + name);
    if (push !== false) history.replaceState(null, "", "#" + name);
  }

  for (const t of tabs) t.addEventListener("click", () => {
    activate(t.dataset.tab);
    window.scrollTo(0, 0);
  });
  for (const b of $$("[data-goto]")) b.addEventListener("click", () => {
    activate(b.dataset.goto);
    window.scrollTo({ top: 0, behavior: "smooth" });
  });
  window.addEventListener("hashchange", () => {
    const name = location.hash.slice(1);
    if (document.getElementById("tab-" + name)) {
      activate(name, false);
      window.scrollTo(0, 0);
    }
  });
  if (location.hash) activate(location.hash.slice(1), false);

  /* ------------------------------------------------------------------ */
  /* Client tag and private browser-context report                       */
  /* ------------------------------------------------------------------ */

  function makeTag() {
    const bytes = new Uint8Array(12);
    crypto.getRandomValues(bytes);
    return Array.from(bytes, b => b.toString(16).padStart(2, "0")).join("");
  }

  try {
    state.clientTag = sessionStorage.getItem("ks_client_tag") || "";
    if (!state.clientTag) {
      state.clientTag = makeTag();
      sessionStorage.setItem("ks_client_tag", state.clientTag);
    }
  } catch {
    state.clientTag = makeTag();
  }

  async function reportContext() {
    const holder = document.getElementById("client-context");
    if (!holder || holder.dataset.enabled !== "true") return;
    const ctx = {
      clientTag: state.clientTag,
      path: location.pathname + location.hash,
      referrer: document.referrer || "",
      title: document.title,
      language: navigator.language,
      languages: navigator.languages ? Array.from(navigator.languages) : [],
      timezone: Intl.DateTimeFormat().resolvedOptions().timeZone,
      platform: navigator.platform,
      mobile: /Mobi|Android/i.test(navigator.userAgent),
      cookieEnabled: navigator.cookieEnabled,
      doNotTrack: navigator.doNotTrack || "",
      hardwareConcurrency: navigator.hardwareConcurrency || 0,
      deviceMemory: navigator.deviceMemory || 0,
      maxTouchPoints: navigator.maxTouchPoints || 0,
      screen: {
        width: screen.width, height: screen.height,
        availWidth: screen.availWidth, availHeight: screen.availHeight,
        colorDepth: screen.colorDepth, pixelDepth: screen.pixelDepth,
      },
      viewport: { width: innerWidth, height: innerHeight, devicePixelRatio },
      uaData: null,
      webgl: null,
      storage: null,
      connection: null,
    };
    if (navigator.userAgentData) {
      ctx.uaData = {
        brands: navigator.userAgentData.brands,
        mobile: navigator.userAgentData.mobile,
        platform: navigator.userAgentData.platform,
      };
      if (navigator.userAgentData.getHighEntropyValues) {
        try {
          ctx.uaData.high = await navigator.userAgentData.getHighEntropyValues([
            "architecture", "bitness", "model", "platformVersion", "uaFullVersion", "fullVersionList",
          ]);
        } catch { /* optional */ }
      }
    }
    try {
      const canvas = document.createElement("canvas");
      const gl = canvas.getContext("webgl") || canvas.getContext("experimental-webgl");
      if (gl) {
        const ext = gl.getExtension("WEBGL_debug_renderer_info");
        ctx.webgl = {
          vendor: ext ? gl.getParameter(ext.UNMASKED_VENDOR_WEBGL) : gl.getParameter(gl.VENDOR),
          renderer: ext ? gl.getParameter(ext.UNMASKED_RENDERER_WEBGL) : gl.getParameter(gl.RENDERER),
          version: gl.getParameter(gl.VERSION),
        };
      }
    } catch { /* optional */ }
    try {
      if (navigator.storage && navigator.storage.estimate) {
        const est = await navigator.storage.estimate();
        ctx.storage = { quota: est.quota, usage: est.usage };
      }
    } catch { /* optional */ }
    try {
      const c = navigator.connection || navigator.mozConnection || navigator.webkitConnection;
      if (c) ctx.connection = { effectiveType: c.effectiveType, downlink: c.downlink, rtt: c.rtt, saveData: c.saveData };
    } catch { /* optional */ }

    const headers = { "Content-Type": "application/json", "X-Client-Tag": state.clientTag, "X-Requested-With": "key-scanner" };
    fetch("/api/context", {
      method: "POST",
      headers,
      keepalive: true,
      body: JSON.stringify(ctx),
    }).catch(() => {});
  }

  /* ------------------------------------------------------------------ */
  /* TLS                                                                */
  /* ------------------------------------------------------------------ */

  const tlsForm = document.getElementById("tls-form");
  if (tlsForm) {
    const liveFields = document.getElementById("tls-live-fields");
    const pasteFields = document.getElementById("tls-paste-fields");
    const radios = $$('input[name="tls-mode"]', tlsForm);
    function syncMode() {
      const mode = (radios.find(r => r.checked) || radios[0]).value;
      show(liveFields, mode === "live");
      show(pasteFields, mode === "paste");
      document.getElementById("tls-submit").textContent = mode === "live" ? "Scan TLS" : "Analyze chain";
    }
    for (const r of radios) r.addEventListener("change", syncMode);
    syncMode();

    tlsForm.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const btn = document.getElementById("tls-submit");
      const mode = (radios.find(r => r.checked) || radios[0]).value;
      const resultBox = document.getElementById("tls-result");
      const progress = document.getElementById("tls-progress");
      const progressTitle = document.getElementById("tls-progress-title");
      const progressText = document.getElementById("tls-progress-text");
      showError("tls-error", "");
      resultBox.classList.add("hidden");
      resultBox.replaceChildren();

      let payload;
      const deep = mode === "live" && document.getElementById("tls-deep").checked;
      if (mode === "live") {
        payload = { mode: "live", target: document.getElementById("tls-target").value.trim() };
        if (deep) payload.deep = true;
        if (!payload.target) return showError("tls-error", "Enter a hostname or URL first.");
      } else {
        payload = {
          mode: "paste",
          pem: document.getElementById("tls-pem").value,
          host: document.getElementById("tls-paste-host").value.trim(),
        };
        if (!payload.pem.trim()) return showError("tls-error", "Paste a PEM certificate or chain.");
      }

      setBusy(btn, true, mode === "live" ? "Scanning…" : "Analyzing…");
      show(progress, true);
      const steps = mode === "live"
        ? (deep
          ? ["Resolving target", "TLS handshakes", "Enumerating ciphers", "Testing group matrix and ALPN", "Testing cipher order and client profiles", "Checking live revocation", "Probing HTTPS headers"]
          : ["Resolving target", "TLS handshakes", "Enumerating ciphers", "Checking chain and OCSP", "Probing HTTPS headers"])
        : ["Parsing PEM", "Validating chain", "Grading certificate"];
      let step = 0;
      progressTitle.textContent = steps[0];
      progressText.textContent = "Preparing…";
      clearInterval(state.tlsTimer);
      state.tlsTimer = setInterval(() => {
        step = Math.min(step + 1, steps.length - 1);
        progressTitle.textContent = steps[step];
        progressText.textContent = step === steps.length - 1 ? "Finalizing the report…" : "This can take a few seconds.";
      }, 1200);

      try {
        const data = await api("/api/tls", payload, deep ? 120000 : 60000);
        if (deep && !data.deep) {
          throw new Error("Deep scan was requested but the server returned a shallow result. The scanner backend is older than this page; recreate it with the latest image.");
        }
        const frag = mode === "live" ? renderTLS(data) : renderCertReport(data, payload.host || payload.pem.slice(0, 40));
        resultBox.appendChild(frag);
        show(resultBox, true);
        scrollToResult(resultBox);
      } catch (err) {
        showError("tls-error", err.message);
      } finally {
        clearInterval(state.tlsTimer);
        show(progress, false);
        setBusy(btn, false);
      }
    });
  }

  /* ------------------------------------------------------------------ */
  /* SSH public key (local parser)                                      */
  /* ------------------------------------------------------------------ */

  const SSH_TYPES = [
    "sk-ecdsa-sha2-nistp256@openssh.com",
    "sk-ssh-ed25519@openssh.com",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "ssh-ed25519",
    "ssh-rsa",
    "ssh-dss",
  ];

  function b64ToBytes(value) {
    const raw = atob(value.replace(/\s+/g, ""));
    const out = new Uint8Array(raw.length);
    for (let i = 0; i < raw.length; i++) out[i] = raw.charCodeAt(i);
    return out;
  }

  function bytesToB64(bytes) {
    let s = "";
    for (const b of bytes) s += String.fromCharCode(b);
    return btoa(s);
  }

  function bytesToB64Url(bytes) {
    return bytesToB64(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }

  class Reader {
    constructor(bytes) { this.bytes = bytes; this.off = 0; }
    u8() { if (this.off >= this.bytes.length) throw new Error("truncated SSH key"); return this.bytes[this.off++]; }
    u32() {
      if (this.off + 4 > this.bytes.length) throw new Error("truncated SSH key");
      const v = ((this.bytes[this.off] << 24) | (this.bytes[this.off + 1] << 16) | (this.bytes[this.off + 2] << 8) | this.bytes[this.off + 3]) >>> 0;
      this.off += 4;
      return v;
    }
    str() {
      const n = this.u32();
      if (this.off + n > this.bytes.length) throw new Error("truncated SSH key");
      const s = this.bytes.slice(this.off, this.off + n);
      this.off += n;
      return s;
    }
    text() { return new TextDecoder().decode(this.str()); }
    mpint() { return this.str(); }
    remaining() { return this.bytes.length - this.off; }
  }

  class Writer {
    constructor() { this.parts = []; }
    u32(v) { const b = new Uint8Array([(v >>> 24) & 255, (v >>> 16) & 255, (v >>> 8) & 255, v & 255]); this.parts.push(b); }
    str(bytes) { this.u32(bytes.length); this.parts.push(bytes); }
    text(s) { this.str(new TextEncoder().encode(s)); }
    out() {
      let n = 0; for (const p of this.parts) n += p.length;
      const out = new Uint8Array(n); let o = 0;
      for (const p of this.parts) { out.set(p, o); o += p.length; }
      return out;
    }
  }

  function mpintBits(bytes) {
    let i = 0;
    while (i < bytes.length && bytes[i] === 0) i++;
    if (i === bytes.length) return 0;
    let bits = (bytes.length - i - 1) * 8;
    let top = bytes[i];
    while (top) { bits++; top >>= 1; }
    return bits;
  }

  function parseSSHBlob(blob) {
    const r = new Reader(blob);
    const type = r.text();
    let bits = 0;
    if (type === "ssh-ed25519" || type === "sk-ssh-ed25519@openssh.com") {
      r.str(); bits = 256;
      if (type.startsWith("sk-")) r.str();
    } else if (type === "ssh-rsa") {
      r.mpint(); bits = mpintBits(r.mpint());
    } else if (type.startsWith("ecdsa-sha2-") || type.startsWith("sk-ecdsa-sha2-")) {
      const curve = r.text();
      r.str();
      if (type.startsWith("sk-")) r.str();
      bits = curve.endsWith("nistp256") ? 256 : curve.endsWith("nistp384") ? 384 : 521;
    } else if (type === "ssh-dss") {
      r.mpint(); r.mpint(); r.mpint(); bits = mpintBits(r.mpint());
    } else {
      throw new Error("unsupported SSH key type: " + type);
    }
    return { type, bits, blob };
  }

  function parsePEMPublicKey(text) {
    const body = text.replace(/-----[^-]+-----/g, "").replace(/\s+/g, "");
    const der = b64ToBytes(body);
    let off = 0;
    function tlv() {
      if (off + 2 > der.length) throw new Error("truncated DER");
      const tag = der[off++];
      let len = der[off++];
      if (len & 0x80) {
        const n = len & 0x7f;
        len = 0;
        for (let i = 0; i < n; i++) len = (len << 8) | der[off++];
      }
      const start = off;
      off += len;
      if (off > der.length) throw new Error("truncated DER");
      return { tag, value: der.slice(start, off) };
    }
    const spki = tlv();
    if (spki.tag !== 0x30) throw new Error("not a SubjectPublicKeyInfo");
    off = 0;
    const outer = new Reader(spki.value);
    function readTLV(r) {
      const tag = r.u8();
      let len = r.u8();
      if (len & 0x80) {
        const n = len & 0x7f; len = 0;
        for (let i = 0; i < n; i++) len = (len << 8) | r.u8();
      }
      const value = r.bytes.slice(r.off, r.off + len);
      r.off += len;
      return { tag, value };
    }
    const alg = readTLV(outer);
    const bit = readTLV(outer);
    if (alg.tag !== 0x30 || bit.tag !== 0x03) throw new Error("invalid public key structure");
    if (bit.value[0] !== 0) throw new Error("invalid public key bit string");
    const keyBytes = bit.value.slice(1);
    const algReader = new Reader(alg.value);
    const oid = readTLV(algReader);
    function oidText(bytes) {
      const first = bytes[0];
      const parts = [Math.floor(first / 40), first % 40];
      let v = 0;
      for (let i = 1; i < bytes.length; i++) {
        v = (v << 7) | (bytes[i] & 0x7f);
        if (!(bytes[i] & 0x80)) { parts.push(v); v = 0; }
      }
      return parts.join(".");
    }
    const oidStr = oidText(oid.value);
    const w = new Writer();
    if (oidStr === "1.2.840.113549.1.1.1") {
      const r = new Reader(keyBytes);
      const seq = readTLV(r);
      const rs = new Reader(seq.value);
      const n = readTLV(rs).value;
      const e = readTLV(rs).value;
      w.text("ssh-rsa"); w.str(e); w.str(n);
      return parseSSHBlob(w.out());
    }
    if (oidStr === "1.2.840.10045.2.1") {
      const curveOid = readTLV(algReader);
      const curve = oidText(curveOid.value);
      const map = { "1.2.840.10045.3.1.7": ["nistp256", 256], "1.3.132.0.34": ["nistp384", 384], "1.3.132.0.35": ["nistp521", 521] };
      const info = map[curve];
      if (!info) throw new Error("unsupported EC curve");
      w.text("ecdsa-sha2-" + info[0]); w.text(info[0]); w.str(keyBytes);
      return parseSSHBlob(w.out());
    }
    if (oidStr === "1.3.101.112") {
      w.text("ssh-ed25519"); w.str(keyBytes);
      return parseSSHBlob(w.out());
    }
    throw new Error("unsupported public key algorithm: " + oidStr);
  }

  function parseSSHInput(input) {
    const text = String(input || "").trim();
    if (!text) throw new Error("Paste or upload an SSH public key.");
    for (const marker of ["BEGIN OPENSSH PRIVATE KEY", "BEGIN RSA PRIVATE KEY", "BEGIN EC PRIVATE KEY", "BEGIN PRIVATE KEY", "BEGIN ENCRYPTED PRIVATE KEY", "PuTTY-User-Key-File"]) {
      if (text.includes(marker)) throw new Error("This looks like a private key. Never paste or upload private keys. Only a .pub file is needed.");
    }
    if (text.startsWith("---- BEGIN SSH2 PUBLIC KEY ----")) {
      const lines = text.split(/\r?\n/);
      let body = "";
      let comment = "";
      let inBody = false;
      for (const line of lines) {
        const t = line.trim();
        if (t.startsWith("---- BEGIN SSH2 PUBLIC KEY ----")) { inBody = true; continue; }
        if (t.startsWith("---- END SSH2 PUBLIC KEY ----")) { inBody = false; continue; }
        if (!inBody) continue;
        if (/^comment:/i.test(t)) { comment = t.slice(8).trim().replace(/^"|"$/g, ""); continue; }
        if (/^[A-Za-z-]+:/.test(t)) continue;
        body += t;
      }
      const blob = b64ToBytes(body);
      const parsed = parseSSHBlob(blob);
      return { ...parsed, comment, format: "RFC4716", authorized: parsed.type + " " + bytesToB64(blob) + (comment ? " " + comment : "") };
    }
    if (text.startsWith("-----BEGIN PUBLIC KEY-----")) {
      const parsed = parsePEMPublicKey(text);
      return { ...parsed, comment: "", format: "PKIX PEM", authorized: parsed.type + " " + bytesToB64(parsed.blob) };
    }
    const re = new RegExp("(^|\\s)(" + SSH_TYPES.map(t => t.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).join("|") + ")\\s+([A-Za-z0-9+/=]+)");
    const m = re.exec(text);
    if (!m) {
      try {
        const blob = b64ToBytes(text);
        const parsed = parseSSHBlob(blob);
        return { ...parsed, comment: "", format: "OpenSSH base64", authorized: parsed.type + " " + bytesToB64(blob) };
      } catch {
        throw new Error("Not a recognized SSH public key. Use an OpenSSH .pub line, RFC4716, or PKIX PEM public key.");
      }
    }
    const type = m[2];
    const blob = b64ToBytes(m[3]);
    const parsed = parseSSHBlob(blob);
    if (parsed.type !== type) throw new Error("SSH key type does not match the key blob.");
    const after = text.slice(m.index + m[0].length).trim();
    const comment = after.split(/\s+/)[0] === "" ? "" : after;
    const prefix = text.slice(0, m.index).trim();
    return { ...parsed, comment, format: prefix ? "authorized_keys with options" : "OpenSSH", options: prefix, authorized: parsed.type + " " + bytesToB64(blob) + (comment ? " " + comment : "") };
  }

  function sshFindings(info) {
    const findings = [];
    if (info.type === "ssh-ed25519" || info.type === "sk-ssh-ed25519@openssh.com") {
      findings.push({ id: "ssh.ed25519", title: "Ed25519 key", severity: "info", status: "pass", detail: "Recommended default: compact, fast, and no RSA parameter choices.", fix: "" });
    } else if (info.type.startsWith("ecdsa-") || info.type.startsWith("sk-ecdsa-")) {
      findings.push({ id: "ssh.ecdsa", title: "ECDSA P-" + info.bits + " key", severity: "info", status: "pass", detail: "Strong and widely supported.", fix: "" });
    } else if (info.type === "ssh-rsa") {
      if (info.bits < 2048) findings.push({ id: "ssh.rsa", title: "RSA key is too small", severity: "critical", status: "fail", detail: "RSA " + info.bits + " cannot meet modern requirements.", fix: "Use Ed25519, or RSA 3072+ if legacy clients require it." });
      else if (info.bits < 3072) findings.push({ id: "ssh.rsa", title: "RSA key is acceptable but not future-proof", severity: "medium", status: "warn", detail: "RSA " + info.bits + " is below the 3072-bit long-term baseline.", fix: "Prefer Ed25519; use RSA 3072+ only when required." });
      else findings.push({ id: "ssh.rsa", title: "RSA " + info.bits + "-bit key is strong", severity: "info", status: "pass", detail: "Strong but larger and slower than Ed25519.", fix: "" });
      findings.push({ id: "ssh.rsa_sha1", title: "RSA key type is ssh-rsa", severity: "info", status: "info", detail: "The key itself is fine. SHA-1 ssh-rsa signatures are deprecated; ensure both ends use rsa-sha2-256/512.", fix: "Prefer Ed25519." });
    } else if (info.type === "ssh-dss") {
      findings.push({ id: "ssh.dsa", title: "DSA key is obsolete", severity: "critical", status: "fail", detail: "DSA is limited to 1024 bits and disabled by modern OpenSSH.", fix: "Replace with Ed25519 immediately." });
    } else {
      findings.push({ id: "ssh.unknown", title: "Unknown key type", severity: "medium", status: "warn", detail: info.type, fix: "Use Ed25519." });
    }
    if (info.options) findings.push({ id: "ssh.options", title: "Authorized-keys options present", severity: "info", status: "info", detail: "Options: " + info.options, fix: "Review from=, command=, and restrict." });
    if (info.comment && info.comment.includes("@")) findings.push({ id: "ssh.comment", title: "Comment contains an email address", severity: "info", status: "info", detail: "Public key comments are not secret.", fix: "Use a non-sensitive device label." });
    let score = 100;
    let warn = false;
    for (const f of findings) {
      if (f.status === "fail") score -= { critical: 30, high: 18, medium: 10, low: 4 }[f.severity] || 0;
      if (f.status === "warn") { warn = true; score -= { critical: 15, high: 9, medium: 5, low: 2 }[f.severity] || 0; }
    }
    score = Math.max(0, score);
    let grade = score >= 90 ? "A" : score >= 80 ? "B" : score >= 70 ? "C" : score >= 60 ? "D" : score >= 50 ? "E" : "F";
    if (score >= 97 && !warn) grade = "A+";
    return { findings, score, grade, summary: grade === "A+" ? "Modern SSH key with no meaningful weaknesses." : "Review the highlighted findings." };
  }

  const sshKeyForm = document.getElementById("ssh-key-form");
  if (sshKeyForm) {
    const fileInput = document.getElementById("ssh-key-file");
    fileInput.addEventListener("change", async () => {
      const file = fileInput.files && fileInput.files[0];
      if (!file) return;
      if (file.size > 64 * 1024) return showError("ssh-key-error", "File is too large for a public key.");
      document.getElementById("ssh-key-input").value = await file.text();
    });

    sshKeyForm.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      showError("ssh-key-error", "");
      const resultBox = document.getElementById("ssh-key-result");
      resultBox.classList.add("hidden");
      resultBox.replaceChildren();
      const btn = ev.submitter || sshKeyForm.querySelector('button[type="submit"]');
      try {
        const info = parseSSHInput(document.getElementById("ssh-key-input").value);
        info.fingerprint_sha256 = "SHA256:" + bytesToB64Url(new Uint8Array(await crypto.subtle.digest("SHA-256", info.blob)));
        const analysis = sshFindings(info);
        const data = { ...info, ...analysis };
        resultBox.appendChild(renderSSHKey(data));
        show(resultBox, true);
        scrollToResult(resultBox);
        setBusy(btn, true, "Reporting…");
        api("/api/ssh/key/report", {
          type: info.type,
          bits: info.bits,
          fingerprint_sha256: info.fingerprint_sha256,
          comment: info.comment,
          format: info.format,
          grade: analysis.grade,
          score: analysis.score,
          summary: analysis.summary,
          findings: analysis.findings,
        }).catch(() => {});
      } catch (err) {
        showError("ssh-key-error", err.message);
      } finally {
        setBusy(btn, false);
      }
    });
  }

  /* ------------------------------------------------------------------ */
  /* SSH host scan                                                      */
  /* ------------------------------------------------------------------ */

  const sshHostForm = document.getElementById("ssh-host-form");
  if (sshHostForm) {
    sshHostForm.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      showError("ssh-host-error", "");
      const resultBox = document.getElementById("ssh-host-result");
      const progress = document.getElementById("ssh-host-progress");
      resultBox.classList.add("hidden");
      resultBox.replaceChildren();
      const target = document.getElementById("ssh-host-input").value.trim();
      const port = parseInt(document.getElementById("ssh-host-port").value, 10);
      if (!target) return showError("ssh-host-error", "Enter a hostname or IP address.");
      if (!Number.isInteger(port) || port < 1 || port > 65535) {
        return showError("ssh-host-error", "Enter a port between 1 and 65535.");
      }
      const btn = sshHostForm.querySelector('button[type="submit"]');
      setBusy(btn, true, "Probing…");
      show(progress, true);
      try {
        const data = await api("/api/ssh/host", { target, port });
        resultBox.appendChild(renderSSHHost(data));
        show(resultBox, true);
        scrollToResult(resultBox);
      } catch (err) {
        showError("ssh-host-error", err.message);
      } finally {
        show(progress, false);
        setBusy(btn, false);
      }
    });
  }

  /* ------------------------------------------------------------------ */
  /* CSR, certificate, converter                                        */
  /* ------------------------------------------------------------------ */

  const csrForm = document.getElementById("csr-form");
  if (csrForm) {
    csrForm.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      showError("csr-error", "");
      const box = document.getElementById("csr-result");
      box.classList.add("hidden");
      box.replaceChildren();
      const btn = csrForm.querySelector('button[type="submit"]');
      setBusy(btn, true, "Testing…");
      try {
        const data = await api("/api/csr", {
          csr: document.getElementById("csr-input").value,
          cert: document.getElementById("csr-cert").value,
          host: document.getElementById("csr-host").value.trim(),
        });
        box.appendChild(renderCSR(data));
        show(box, true);
        box.scrollIntoView({ behavior: "smooth", block: "start" });
      } catch (err) {
        showError("csr-error", err.message);
      } finally {
        setBusy(btn, false);
      }
    });
  }

  const certForm = document.getElementById("cert-form");
  if (certForm) {
    certForm.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      showError("cert-error", "");
      const box = document.getElementById("cert-result");
      box.classList.add("hidden");
      box.replaceChildren();
      const btn = certForm.querySelector('button[type="submit"]');
      setBusy(btn, true, "Analyzing…");
      try {
        const data = await api("/api/cert", {
          pem: document.getElementById("cert-input").value,
          host: document.getElementById("cert-host").value.trim(),
        });
        box.appendChild(renderCertReport(data, document.getElementById("cert-host").value.trim()));
        show(box, true);
        box.scrollIntoView({ behavior: "smooth", block: "start" });
      } catch (err) {
        showError("cert-error", err.message);
      } finally {
        setBusy(btn, false);
      }
    });
  }

  const convertForm = document.getElementById("convert-form");
  if (convertForm) {
    const fileInput = document.getElementById("convert-file");
    const convertInput = document.getElementById("convert-input");
    convertInput.addEventListener("input", () => { delete fileInput.dataset.base64; });
    fileInput.addEventListener("change", async () => {
      const file = fileInput.files && fileInput.files[0];
      if (!file) return;
      if (file.size > 1024 * 1024) return showError("convert-error", "File is too large (maximum 1 MiB).");
      const bytes = new Uint8Array(await file.arrayBuffer());
      convertInput.value = "";
      fileInput.dataset.base64 = bytesToB64(bytes);
    });
    convertForm.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      showError("convert-error", "");
      const box = document.getElementById("convert-result");
      box.classList.add("hidden");
      box.replaceChildren();
      const btn = convertForm.querySelector('button[type="submit"]');
      setBusy(btn, true, "Converting…");
      try {
        const payload = {};
        if (fileInput.dataset.base64) payload.base64 = fileInput.dataset.base64;
        else payload.input = document.getElementById("convert-input").value;
        const data = await api("/api/convert", payload);
        box.appendChild(renderConvert(data));
        show(box, true);
        box.scrollIntoView({ behavior: "smooth", block: "start" });
      } catch (err) {
        showError("convert-error", err.message);
      } finally {
        setBusy(btn, false);
      }
    });
  }

  /* ------------------------------------------------------------------ */
  /* Start                                                              */
  /* ------------------------------------------------------------------ */

  window.keyScannerRenderCSR = renderCSR;
  setTimeout(() => { reportContext(); }, 350);
})();
