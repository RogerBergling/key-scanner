# key-scanner

**Check whether your TLS certificate and SSH keys are actually future-proof — then learn how to fix them.**

`key-scanner` is a self-hosted public scanner with a separate, private admin app.
It performs SSL Labs-style live TLS inspection, grades certificate chains and
CSRs offline, checks SSH host keys and public keys, verifies hybrid post-quantum
key exchange on TLS and SSH, and documents the OpenSSL and OpenSSH commands
needed to create and convert safe material.

The public page returns results to the visitor's browser. The collected request
metadata and stored scans are **never exposed on a public URL**; they are only
visible on the authenticated admin listener, which binds to loopback by default.

[![ci](https://github.com/RogerBergling/key-scanner/actions/workflows/ci.yml/badge.svg)](https://github.com/RogerBergling/key-scanner/actions/workflows/ci.yml)
[![container](https://github.com/RogerBergling/key-scanner/actions/workflows/container.yml/badge.svg)](https://github.com/RogerBergling/key-scanner/actions/workflows/container.yml)

<img src="docs/key-scanner.svg" alt="key-scanner icon" width="96" height="96">

[![blog.bergling.net](https://img.shields.io/badge/blog-blog.bergling.net-21759b?logo=wordpress&logoColor=white)](https://blog.bergling.net)

## Screenshots

![Public key-scanner page](docs/screenshots/public-home.png)

| Public TLS scan | Public SSH key analysis |
| --- | --- |
| ![TLS scan](docs/screenshots/public-tls.png) | ![SSH key scan](docs/screenshots/public-ssh.png) |

| Valid certificate chain | Broken chain |
| --- | --- |
| ![Valid chain](docs/screenshots/public-chain.png) | ![Broken chain](docs/screenshots/public-chain-broken.png) |

| Create CSR (client-side) | Generated CSR |
| --- | --- |
| ![CSR form](docs/screenshots/public-create-csr.png) | ![CSR result](docs/screenshots/public-create-csr-result.png) |

| Convert: certificate inspection |
| --- |
| ![Convert certificate guide](docs/screenshots/public-convert.png) |

| Public deep TLS scan | Admin deep scan |
| --- | --- |
| ![Deep TLS scan](docs/screenshots/public-deep.png) | ![Admin deep scan](docs/screenshots/admin-deep.png) |

| YubiKey / FIDO2 SSH guide | Public SSH host check |
| --- | --- |
| ![YubiKey SSH guide](docs/screenshots/public-ssh-yubikey.png) | ![SSH host scan](docs/screenshots/public-ssh-host.png) |

| Private dashboard | Scan detail |
| --- | --- |
| ![Admin dashboard](docs/screenshots/admin-dashboard.png) | ![Scan detail](docs/screenshots/admin-scan-detail.png) |

| Admin chain view |
| --- |
| ![Admin chain view](docs/screenshots/admin-chain.png) |

| Login | Security and passkeys |
| --- | --- |
| ![Admin login](docs/screenshots/admin-login.png) | ![Admin security](docs/screenshots/admin-security.png) |

| Domain exclusions | Bulk scan actions |
| --- | --- |
| ![Admin domain exclusions](docs/screenshots/admin-exclusions.png) | ![Admin bulk scan actions](docs/screenshots/admin-scans.png) |

| Remediation playbook | Admin-only internal scan |
| --- | --- |
| ![Public remediation playbook](docs/screenshots/public-remediation.png) | ![Admin internal scan](docs/screenshots/admin-scan.png) |

### Client telemetry (admin only)

![Admin traffic detail](docs/screenshots/admin-traffic-detail.png)

### Built-in field guide

![Public guides](docs/screenshots/public-guides.png)

Screenshots use a local demo instance, a self-signed test certificate, a
disposable SSH public key, and Chromium's virtual authenticator. No private keys
are used.

## What it does

### Website TLS (live or pasted)

- Resolves every address first, refuses private/loopback/link-local/CGNAT and
  documentation ranges, then dials the exact vetted IP with a strict port
  allowlist. This is an intentional SSRF boundary.
- Tests TLS 1.0, 1.1, 1.2, and 1.3; enumerates the accepted TLS 1.2 cipher
  suites; identifies forward secrecy and AEAD support.
- Validates the leaf and chain against the host trust store, checks hostname
  coverage, expiry, path length, CA flags, key usage, EKU, and signature
  algorithm.
- Shows a **visual certificate chain** root CA → intermediate CA(s) → server
  certificate. Green links are valid signatures; dashed red links mark a missing
  issuer, invalid signature, expired certificate, or untrusted root. Root CAs
  are self-signed by design.
- Flags RSA below 2048 (critical), RSA below 3072 (not future-proof), weak
  ECDSA curves, DSA, SHA-1/MD5, oversized validity, missing SANs, broad
  wildcards, missing SCTs, and broken chains.
- Understands the current CA/Browser Forum lifetime schedule: **200 days** from
  15 March 2026, **100 days** from 15 March 2027, and **47 days** from 15 March
  2029. 90 days or less is treated as best practice.
- Parses stapled OCSP, must-staple, and embedded Certificate Transparency SCTs.
- Reports the negotiated TLS 1.3 key-exchange group and flags hybrid
  post-quantum groups (X25519MLKEM768 and related) separately from classical
  ECDHE groups. Certificate signatures are reported as a separate migration.
- **Optional deep scan:** isolated key-exchange group matrix, ALPN offers,
  server TLS 1.2 cipher preference, simulated client profiles, and live
  OCSP/CRL revocation checks. This is still not a full SSL Labs simulation.
- Probes HTTP→HTTPS redirect, HSTS, CSP, frame protection, nosniff, referrer
  policy, permissions policy, server banners, and cookie flags (names and flags
  only; values are not stored).
- Grades A+ through F with hard caps for untrusted/expired chains, weak keys,
  deprecated TLS versions, and weak ciphers. This is a diagnostic grade, not an
  SSL Labs certification.

Paste mode grades a PEM/DER chain without any outbound connection.

### SSH (hybrid, private keys never accepted)

- **Public key analysis in the browser.** Paste/upload a `.pub` file; the key
  is parsed locally. Only type, size, comment, grade, summary, findings, and
  SHA-256 fingerprint are sent to the private admin audit log; the key material
  itself is not. These browser-reported results are marked **client-reported**
  in the admin and are not a server-side verification.
- Supports OpenSSH authorized_keys, RFC4716, PKIX PEM, raw SSH key blobs, and
  FIDO2 `sk-ssh-ed25519@openssh.com` / `sk-ecdsa-sha2-nistp256@openssh.com`
  public keys.
- Flags DSA, RSA below 2048, RSA below 3072, `ssh-rsa`/SHA-1 guidance, comments
  containing email addresses, and authorized_keys options.
- **Live host-key check.** The server performs SSH key exchange only and aborts
  immediately after receiving the host key, before user authentication. It
  does not send a username, password, or key. It collects offered host keys,
  fingerprints, the SSH banner, KEX/cipher/MAC lists, and HASSH-style
  fingerprints. Private/loopback targets and non-allowed ports are refused.
- Detects hybrid post-quantum SSH KEX advertised by the server, including
  `mlkem768x25519-sha256` (OpenSSH 9.9+) and
  `sntrup761x25519-sha512@openssh.com` (OpenSSH 9.0+). Host-key signatures are
  still classical and the report says so explicitly.

### Certificate tools

- **CSR builder:** generate an ECDSA P-256, RSA, or Ed25519 key pair and CSR
  with WebCrypto in the browser. The private key never leaves the device.
- **CSR test online:** verify the signature, inspect subject/SAN/key/signature
  algorithm, check that an issued certificate matches the CSR, and check the
  certificate hostname.
- **Certificate/chain analysis:** paste a chain and grade it offline.
- **Format converter:** PEM, DER, PKCS#7/.p7b, PKIX public keys, OpenSSH public
  keys, and CSRs. **Private keys and PKCS#12/.pfx are deliberately rejected**;
  the page gives local OpenSSL commands instead. An online converter that asks
  for a private key can steal it.

### Private admin

- Dashboard with scan/request counts, 24-hour activity, top targets/clients,
  storage, and passkey count.
- Scan history with filters, full structured result, certificate chain,
  protocol/cipher tables, findings, notes, tags, stars, delete, and JSON export.
- Traffic log with client IP, remote address, headers (sensitive values
  redacted), user agent, referer, language, forwarded chain, TLS/proxy metadata,
  browser fingerprint report, scan link, and one-click block.
- Clients aggregation by IP, blocklist, audit log, retention/purge controls,
  Prometheus metrics.
- **Domain exclusions:** admin-editable exact and wildcard patterns, checked
  before DNS resolution. IP-based abuse blocking remains separate.
- **Bulk scan actions:** select individual scans or all scans on the page, then
  export JSON, generate a printable report, or delete in bulk.
- **Remediation playbook:** concrete OpenSSH and HAProxy fixes linked from the
  findings, including a full [remediation guide](docs/remediation.md).
- **Email notifications:** optional SMTP delivery for public scans, including
  findings and a full `scan.json` attachment. See [Email notifications](#email-notifications).
- Password login plus optional WebAuthn passkeys. **Multiple RP domains are
  supported**: each hostname can have its own RP ID and origins, and passkeys
  are scoped to the RP ID where they were enrolled.

### Domain exclusions

The admin **Domains** page lets you block live scan targets by hostname without
reaching DNS:

| Pattern | Matches |
| --- | --- |
| `bergling.internal` | `bergling.internal`, `kali.bergling.internal`, deeper subdomains |
| `*.bergling.internal` | subdomains only, not the apex |
| `ssh.bergling.net` | the exact host and its subdomains |

Matching is case-insensitive and IDNA-aware. The check runs **before DNS
resolution**, so an excluded hostname cannot be used to discover or scan the
address behind it. The public error is deliberately generic:
`target is not permitted by the scanner policy`.

Domain exclusions apply to **live website TLS and SSH host-key scans**. Offline
certificate/CSR analysis and conversion are not affected because they make no
outbound connection. IP addresses belong in the separate **Blocklist**, not the
domain list.

Domain exclusions are stored in SQLite and edited at runtime; there is no
`.env` list to keep in sync.

### Bulk scan actions

On **Admin → Scans**, every row has a checkbox and the table header has a
select-all control for the current page. The bulk bar can:

- **Export JSON** — selected scans, including findings and parsed results.
- **Report** — a printable standalone HTML report with findings and remediation.
- **Delete selected** — permanent deletion with an audit entry and confirmation.

The scan detail page has the same **Export JSON** and **Report** actions for one
scan.

### Admin-only internal scans

**Admin → New scan** runs TLS or SSH host-key scans from the authenticated
private listener. Unlike the public page, this form allows RFC1918, ULA, and
loopback targets so you can audit internal services.

- Link-local/metadata ranges, multicast, unspecified addresses, and ports
  outside `TLS_SCAN_PORTS` / `SSH_SCAN_PORTS` remain blocked.
- Admin scans bypass the public domain exclusion list intentionally.
- Results are stored in **Scans** with client tag `admin` and an audit entry.
- The public scanner continues to reject every non-public address.

Keep the admin listener on loopback/VPN and treat this as a privileged action.

### Email notifications

Set `EMAIL_ENABLED=true` to email every successful **public** scan. Admin scans
are not emailed. The message includes target, kind, grade, summary, findings,
and remediation, with the full result attached as `scan.json` by default.

```dotenv
EMAIL_ENABLED=true
SMTP_HOST=smtp.example.com
SMTP_PORT=587
SMTP_TLS=starttls
SMTP_USERNAME=key-scanner@example.com
SMTP_PASSWORD=app-password
SMTP_FROM=key-scanner@example.com
SMTP_TO=security@example.com
EMAIL_INCLUDE_JSON=true
EMAIL_INCLUDE_CLIENT=false
EMAIL_ADMIN_BASE_URL=https://admin.example.com
```

- STARTTLS is the default. `SMTP_TLS=tls` uses implicit TLS (usually port 465).
  `SMTP_TLS=none` is only for a trusted local relay and is refused when SMTP
  credentials are set.
- Sending is asynchronous; a slow relay never delays the scan response. Failures
  are logged and do not change the scan result.
- `EMAIL_INCLUDE_CLIENT=true` copies the client IP/tag into the mail. The default
  is off; the admin still has the full record.
- `EMAIL_ON_ERROR=true` also emails scans that failed before producing a result.
- `EMAIL_ADMIN_BASE_URL` adds a link to the private admin scan detail. It must be
  an `http://` or `https://` URL.

See [`docs/email.md`](docs/email.md) for Gmail, implicit TLS, local relay, and
Mailpit examples. SMTP credentials are environment secrets and are never logged.

### OCSP and Let's Encrypt

If a certificate has no OCSP responder URL, key-scanner reports **OCSP stapling is
not applicable** as a passing informational finding rather than warning about a
missing staple. Let's Encrypt shut down its OCSP service on 6 August 2025 and
publishes revocation only through CRLs; see the
[official announcement](https://letsencrypt.org/2025/08/06/ocsp-service-has-reached-end-of-life).

Verify a certificate's OCSP URL locally:

```bash
openssl s_client -connect example.com:443 -servername example.com </dev/null 2>/dev/null |
  openssl x509 -noout -ocsp_uri
```

An empty result means stapling is not applicable.

### Post-quantum readiness (TLS and SSH)

The scanner checks the transport key exchange, not just certificate strength.
These are separate migrations:

| Layer | What is checked | What the result means |
| --- | --- | --- |
| TLS key exchange | Negotiated TLS 1.3 group | Hybrid groups such as `X25519MLKEM768` combine X25519 with ML-KEM-768. A pass means the observed handshake used one. |
| TLS signatures | Leaf signature/public-key algorithm | Certificates are still ECDSA, RSA, or Ed25519. Hybrid key exchange does **not** make signatures quantum-safe. |
| SSH key exchange | Advertised `KexAlgorithms` | A pass means a hybrid KEX such as `mlkem768x25519-sha256` or `sntrup761x25519-sha512@openssh.com` is offered. |
| SSH host keys | Host-key type | Ed25519, ECDSA, and RSA host-key signatures remain classical; OpenSSH has not shipped ML-DSA host keys. |

Findings:

- `tls.pq_kex` and `ssh.pq_kex` are informational passes. Hybrid key exchange
  protects recorded session traffic from harvest-now-decrypt-later attacks.
- `tls.pq_kex_classical` and `ssh.pq_kex_missing` are low warnings. Classical
  ECDHE is not broken today; this is a forward-looking readiness signal.
- The report never calls an endpoint "quantum safe" from key exchange alone.
  Certificate and host-key signatures, trust anchors, and client support are a
  separate migration.

Enable hybrid key exchange:

```haproxy
# HAProxy built against OpenSSL 3.5+
ssl-default-bind-curves X25519MLKEM768:X25519:P-256
```

```text
# /etc/ssh/sshd_config (OpenSSH 9.9+)
KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256
```

Verify after reload:

```bash
openssl s_client -groups X25519MLKEM768 -connect example.com:443 2>/dev/null |
  grep -i "Negotiated TLS1.3 group"
ssh -Q kex | grep -E 'mlkem|sntrup'
```

Older OpenSSL builds reject unknown curve names, so run `haproxy -c` before
reloading. OpenSSH 9.0–9.8 supports `sntrup761x25519-sha512@openssh.com` but not
the ML-KEM name; omit `mlkem768x25519-sha256` there or `sshd -t` will fail. See
the [OpenSSH post-quantum page](https://www.openssh.com/pq.html).

### Remediation

Findings include a remediation field, and the public **Remediation** tab gives
copy-paste OpenSSH and HAProxy examples. The same playbook is in
[`docs/remediation.md`](docs/remediation.md), including:

- `ssh-rsa` removal, RSA 2048 rotation, and modern SSH KEX/cipher/MAC settings.
- HAProxy TLS 1.2+ configuration, cipher lists, full-chain `crt` files, HSTS,
  redirects, security headers, and OCSP guidance.
- Hybrid post-quantum key exchange for TLS (HAProxy + OpenSSL 3.5+) and SSH
  (OpenSSH 9.9+), with explicit signature caveats.
- Verification commands for both TLS and SSH.

## Quick start

Requirements: Docker with Compose, or Go 1.27.5+ for local development.

```bash
git clone git@github.com:RogerBergling/key-scanner.git
cd key-scanner

cp .env.example .env
openssl rand -base64 32
# Put the value in ADMIN_PASSWORD in .env

docker compose up -d --build
```

By default:

- public scanner: `http://<server>:8080`
- admin: `http://127.0.0.1:9090` on the host (loopback only)
- data: Docker volume `key-scanner_key-scanner-data`

The admin listener is intentionally not linked from the public page. Reach it
through an SSH tunnel or VPN:

```bash
ssh -L 9090:127.0.0.1:9090 user@your-server
# then open http://127.0.0.1:9090
```

If the GHCR image is already published:

```bash
docker compose pull
docker compose up -d
```

The first build can take a minute; the image is a static Go binary on Alpine.

### Public URL and TLS termination

Terminate TLS at HAProxy, Caddy, nginx, or Traefik and forward to the public
listener. Set `TRUST_PROXY=true` only when the proxy is the immediate peer, and
list its addresses in `TRUSTED_PROXY_CIDRS`. The public app then honors
`X-Forwarded-For` and `X-Forwarded-Proto` for display and HSTS.

Example nginx:

```nginx
location / {
    proxy_pass http://127.0.0.1:8080;
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_set_header X-Forwarded-Host $host;
    client_max_body_size 1m;
}
```

If you want client TLS fingerprints (JA3/JA4) in the admin, configure your proxy
to send `X-TLS-JA3`, `X-TLS-JA4`, `X-TLS-Version`, and `X-TLS-Cipher` to the
public listener. They are recorded only from trusted proxies.

Do **not** cache `/` or `/api/*` in a reverse proxy. Scan requests are POSTs whose
target is in the body. A cache keyed only by URL can return the same result for
every target. key-scanner sends `Cache-Control: no-store`, CDN and surrogate
no-store headers, and a unique query string on scan requests, but fixing the
proxy cache rule is still required. If you see identical results, test
`https://github.com` and `https://cloudflare.com` and check the target, address,
scan time, and certificate shown at the top of each result.

## Using the scanner

### TLS live scan

Enter `example.com`, `https://example.com`, or `example.com:8443`. Ports are
restricted by `TLS_SCAN_PORTS` (default `443,8443`). The live scan makes several
outbound connections: one per protocol version, one per TLS 1.2 cipher probe,
and one HTTPS header request. No page content is stored.

Only scan systems you own or have written permission to test.

### Deep TLS scan

Tick **Deep scan** on the public form or the admin **New scan** page for more
evidence. It adds:

- An **address matrix** for every resolved IPv4/IPv6 address: TLS 1.3/1.2,
  negotiated cipher, weak suites, and non-PFS suites. This prevents a modern
  IPv6 endpoint and a legacy IPv4 endpoint from being mistaken for one score.
  The grade applies to the `tested_ip` shown in the result.
- An isolated **key-exchange group matrix** for TLS 1.3 and TLS 1.2, including
  hybrid `X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, and
  classical X25519/P-256/P-384/P-521.
- **ALPN** offers: `h2 + http/1.1`, `http/1.1`, `h2`, and no ALPN.
- **TLS 1.2 server cipher preference**: each accepted pair is offered in both
  orders to determine whether the server enforces its own order. TLS 1.3 server
  suite preference is not measurable with Go's `crypto/tls`; the negotiated
  suite is reported instead.
- **Simulated client profiles**: modern TLS 1.3, modern TLS 1.2, legacy
  TLS 1.2 CBC, RSA-only TLS 1.2, TLS 1.0, and hybrid-PQ-only. These are Go TLS
  profiles, not real browser fingerprints.
- **AIA intermediate fetch**: if the served chain is incomplete and the leaf
  advertises an issuing-certificate URL, fetch it through the public-only guard
  and re-verify the chain.
- **DNS policy lookups**: CAA, DS, DNSKEY, TLSA (`_PORT._tcp`), and SSHFP. DNSSEC
  status is reported as DS/DNSKEY presence or resolver `AD`; it is not a full
  local chain validation. TLSA/SSHFP matching is not asserted.
- **Live revocation**: fetch the certificate's CRL and, if present, OCSP
  responder. Fetches use a public-only SSRF guard, ports 80/443, same-host
  redirects only, and size/time caps.

It still does **not** test Heartbleed, ROBOT, CCS injection, renegotiation,
TLS compression, real browser fingerprints, CT-log inclusion, or DANE/TLSA
matching. Raw record-level exploit probes are deliberately left to SSL Labs or
`testssl.sh`. Deep scans make roughly 20–120 extra probes and usually finish in
a few seconds; a slow or filtered target may take longer. The public request
timeout is raised to 120 seconds for deep mode.

In the admin scan detail, the **Deep scan** card appears after the certificate,
TLS-version, and TLS 1.2 cipher cards. A `deep scan · N probes` badge next to the
scan metadata confirms it ran. The public result places the deep card between
Quantum readiness and Findings.

### TLS paste mode

Paste the leaf and any intermediates (and optionally the root) as PEM. The
analysis is offline and reports public trust separately from internal chain
consistency. A private CA chain is still graded F for public use, which is
correct: public clients do not trust it unless you installed the root.

### SSH host key

Enter the hostname or IP address and an explicit port. The form defaults to
port `22`; change it to any port listed in `SSH_SCAN_PORTS` (the default
allowlist is `22,2222`). Add your custom SSH port to that environment value and
restart the service to allow it. The scanner
performs key exchange only and aborts after the host key.

### SSH public key

Paste an authorized_keys line or upload a `.pub` file. Parsing happens in the
browser. If the text looks like a private key, the page rejects it before any
network request. The live host check is an SSH keyscan with a strict public-IP
and port policy; it does not authenticate.

### CSR test

Paste the CSR and, optionally, the issued certificate and hostname. The tool
verifies the CSR signature and whether the certificate public key matches. It
does not and cannot prove that a CA will issue the certificate.

### CSR builder (client-side)

The **Create CSR** tab generates a key pair and PKCS#10 request with WebCrypto.
The private key is created in the browser, is never uploaded, logged, or stored
by the scanner, and is not rendered in the page. Only the public CSR is sent if
you press **Validate CSR on server**.

Supported keys: ECDSA P-256 (recommended), RSA 2048/3072/4096, and Ed25519 where
the browser implements it. Requested extensions include SANs, key usage,
serverAuth EKU, and `CA:FALSE`. A CA may ignore or override requested
extensions.

- Download the private key immediately and `chmod 600` it.
- A CSR is public; the private key is not. Never send the private key to a CA or
  checker.
- WebCrypto requires HTTPS or localhost.
- A browser cannot prove the device is uncompromised. For high-value keys, use
  an offline machine or a hardware token.

Verify a downloaded request locally:

```bash
openssl req -in request.csr -noout -verify -text
openssl pkey -in request.key -noout -check
diff <(openssl req -in request.csr -noout -pubkey) \
     <(openssl pkey -in request.key -pubout)
```

### Converter

Accepts public certificates/chains, CSRs, PKCS#7, PKIX PEM, and OpenSSH public
keys. It returns normalized PEM, DER base64, parsed details, SSH authorized_keys
lines, and local OpenSSL commands. It refuses private keys and PKCS#12.

### Certificate and chain inspection

The **Convert** tab also carries a detailed local OpenSSL guide. The long-form
reference is [`docs/certificate-inspection.md`](docs/certificate-inspection.md).

```bash
# Live endpoint: SNI, served chain, verification
timeout 10 openssl s_client -connect example.com:443 \
  -servername example.com -showcerts -verify_return_error </dev/null

# Explicit root + served intermediates + hostname + built chain
openssl verify -CAfile root.pem -untrusted intermediates.pem \
  -purpose sslserver -verify_hostname example.com \
  -show_chain leaf.pem

# Inspect a certificate file
openssl x509 -in leaf.pem -noout -text
openssl x509 -in leaf.pem -noout -dates -fingerprint -sha256 \
  -ext subjectAltName,basicConstraints,keyUsage,extendedKeyUsage
openssl x509 -in leaf.pem -noout -checkhost example.com
openssl x509 -in leaf.pem -noout -checkend 2592000

# PKCS#12: inspect without printing the key, then extract only if needed
openssl pkcs12 -in bundle.p12 -info -noout
(umask 077; openssl pkcs12 -in bundle.p12 -nocerts -noenc -out leaf.key)
chmod 600 leaf.key
```

- `s_client -showcerts` shows what the server sent; it does not prove trust.
- `verify -show_chain` shows the path built by OpenSSL and exposes missing
  intermediates.
- `x509 -ocsp_uri` empty means stapling is not applicable (for example,
  Let's Encrypt after its 2025 OCSP shutdown), not a missing setting.
- A self-signed root is normal; a self-signed leaf is not.
- `-noenc` is the OpenSSL 3 spelling; `-nodes` is the older equivalent.
- PKCS#12 normally contains a private key. Never upload it to this converter or
  any website.
- Options shown were checked with OpenSSL 3.5; older 1.1.x builds may lack some
  flags (`-verify_hostname`, `-checkhost`, `-noenc`). Check `openssl ... -help`.
- Man pages: `man openssl-s_client`, `man openssl-x509`, `man x509v3_config`,
  `man openssl-verify`, `man openssl-pkcs12`, `man openssl-pkey`.

## Future-proof TLS: the rules

### 1. Use a modern key

| Key | Verdict |
| --- | --- |
| Ed25519 | Excellent; compact and modern. |
| ECDSA P-256 | Excellent default when compatibility matters. |
| ECDSA P-384/P-521 | Strong; larger than needed for most sites. |
| RSA 3072/4096 | Good long-term baseline; larger and slower. |
| RSA 2048 | Still accepted, but not the long-term baseline. |
| RSA < 2048 / DSA | Do not use. |

### 2. Use SHA-256 or stronger

SHA-1 and MD5 certificate signatures are broken and rejected by browsers. Use
SHA-256, SHA-384, Ed25519, or RSA-PSS.

### 3. Keep lifetimes short

The CA/Browser Forum public TLS maximum is:

- **200 days** from 15 March 2026
- **100 days** from 15 March 2027
- **47 days** from 15 March 2029

Use 90 days or less and automate renewal with ACME/Certbot, Caddy, Traefik, or
cert-manager. A certificate that has to be renewed by hand is an outage waiting
to happen.

### 4. Serve the complete chain

The server must send the leaf and every required intermediate. Desktops often
cache intermediates and hide the problem; Android and CLI clients do not. Verify:

```bash
openssl verify -CAfile root.pem -untrusted chain.pem leaf.pem
```

Or use the **TLS → Paste PEM** or **CSR & certs** tab.

### 5. Prefer TLS 1.3, require TLS 1.2, remove 1.0/1.1

TLS 1.0 and 1.1 are deprecated by RFC 8996. Disable them unless a documented,
isolated client requires them. Prefer AEAD suites (AES-GCM, ChaCha20-Poly1305)
with forward secrecy (ECDHE/DHE). Avoid RSA key exchange, CBC-only suites, RC4,
3DES, and NULL/EXPORT ciphers.

### 6. Staple OCSP and monitor it

OCSP stapling improves privacy and latency. Check it after every renewal. Use
must-staple only when stapling is reliable; a must-staple certificate with a
broken staple is an outage.

### 7. Add transport and browser policy

- Redirect HTTP to HTTPS with 301/308.
- `Strict-Transport-Security: max-age=31536000; includeSubDomains; preload`
  once every subdomain is HTTPS-ready.
- CSP, `X-Content-Type-Options: nosniff`, frame protection, referrer policy, and
  a restrictive permissions policy.
- `Secure; HttpOnly; SameSite=Lax/Strict` on cookies.

## Create a safe certificate and CSR

### ECDSA P-256 (recommended default)

```bash
cat > csr.cnf <<'EOF'
[req]
prompt = no
distinguished_name = dn
req_extensions = ext
[dn]
CN = www.example.com
O = Example AB
C = SE
[ext]
subjectAltName = @alt
keyUsage = critical, digitalSignature
extendedKeyUsage = serverAuth
[alt]
DNS.1 = www.example.com
DNS.2 = example.com
EOF

openssl ecparam -name prime256v1 -genkey -noout -out example.key
chmod 600 example.key
openssl req -new -key example.key -out example.csr -config csr.cnf

# Verify locally before sending anything to the CA
openssl req -in example.csr -noout -verify
openssl req -in example.csr -noout -text
```

Send only `example.csr` to the CA. Never send `example.key`.

### Ed25519

```bash
openssl genpkey -algorithm ED25519 -out example.key
chmod 600 example.key
openssl req -new -key example.key -out example.csr -config csr.cnf
openssl req -in example.csr -noout -verify
```

Ed25519 support varies by CA and load balancer. If yours does not support it,
ECDSA P-256 is the next best choice.

### RSA (legacy compatibility only)

```bash
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:4096 -out example.key
chmod 600 example.key
openssl req -new -key example.key -out example.csr -config csr.cnf
```

RSA 3072 is the minimum long-term baseline; 2048 is still accepted but no
longer future-proof.

### Self-signed certificate for a lab

```bash
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
  -keyout lab.key -out lab.crt -days 90 -nodes \
  -subj "/CN=lab.internal" \
  -addext "subjectAltName=DNS:lab.internal,IP:127.0.0.1" \
  -addext "keyUsage=critical,digitalSignature" \
  -addext "extendedKeyUsage=serverAuth"

# Trust it only on the machine that needs it.
# Debian/Ubuntu: copy lab.crt to /usr/local/share/ca-certificates/ then
#                run update-ca-certificates
# macOS:         security add-trusted-cert -d -r trustRoot \
#                -k ~/Library/Keychains/login.keychain lab.crt
```

A self-signed certificate is correctly graded F for public use. Do not ask
visitors to click through warnings for a production service.

A self-signed **root CA** is normal: root certificates are trust anchors and are
self-signed by design. The critical `chain.selfsigned` finding is only for a
self-signed **leaf** certificate. The scanner labels a root as a self-signed
root, not as a vulnerable leaf.

### CSR test online

Use the **CSR & certs** tab. It verifies the signature locally on the server and
returns a grade, SAN list, key type, and certificate/CSR match. For a purely
local check:

```bash
openssl req -in request.csr -noout -verify
openssl req -in request.csr -noout -text
```

## OpenSSL conversion cheat sheet

| From → to | Command |
| --- | --- |
| PEM → DER | `openssl x509 -in cert.pem -outform DER -out cert.der` |
| DER → PEM | `openssl x509 -inform DER -in cert.der -out cert.pem` |
| PEM chain → PKCS#7 | `openssl crl2pkcs7 -nocrl -certfile chain.pem -out chain.p7b -outform DER` |
| PKCS#7 → PEM | `openssl pkcs7 -in chain.p7b -print_certs -out chain.pem` |
| PFX/P12 → PEM (local only) | `openssl pkcs12 -in bundle.p12 -nodes -out bundle.pem` |
| PEM → PFX/P12 (local only) | `openssl pkcs12 -export -out bundle.p12 -inkey key.pem -in cert.pem -certfile chain.pem` |
| CSR → DER | `openssl req -in request.csr -outform DER -out request.der` |
| DER → CSR | `openssl req -inform DER -in request.der -out request.csr` |
| PKIX public key → OpenSSH | `ssh-keygen -i -m PKCS8 -f public.pem > public.pub` |
| OpenSSH → PKIX PEM | `ssh-keygen -e -m PKCS8 -f public.pub > public.pem` |
| Inspect a certificate | `openssl x509 -in cert.pem -noout -text` |
| Inspect a CSR | `openssl req -in request.csr -noout -text` |
| Verify a chain | `openssl verify -CAfile root.pem -untrusted chain.pem leaf.pem` |
| Check expiry | `openssl x509 -in cert.pem -noout -dates` |
| Live endpoint | `openssl s_client -connect example.com:443 -servername example.com -showcerts` |

Check that a certificate and key match:

```bash
# RSA
openssl x509 -in cert.pem -noout -modulus | openssl sha256
openssl rsa -in key.pem -noout -modulus | openssl sha256

# ECDSA / Ed25519
openssl x509 -in cert.pem -noout -pubkey | openssl pkey -pubin -outform DER | openssl sha256
openssl pkey -in key.pem -pubout -outform DER | openssl sha256
```

### Online converters and checkers

The built-in converter handles public certificate formats. For formats that
require a private key (PFX/P12, PKCS#8 with encryption, Java keystores), use
OpenSSL locally. Never upload a private key to a website.

Useful independent references:

- [Qualys SSL Labs Server Test](https://www.ssllabs.com/ssltest/)
- [DigiCert SSL Checker](https://www.digicert.com/ssl-checker)
- [Mozilla SSL Configuration Generator](https://ssl-config.mozilla.org/)
- [OpenSSL documentation](https://www.openssl.org/docs/)
- [RFC 8996 — deprecating TLS 1.0/1.1](https://www.rfc-editor.org/rfc/rfc8996)

They may retain your hostname, scan timestamps, and client IP. Scan only hosts
you are authorized to test.

## Safe SSH keys

### Recommended key

```bash
ssh-keygen -t ed25519 -a 100 -C "roger@laptop"
chmod 700 ~/.ssh
chmod 600 ~/.ssh/id_ed25519
chmod 644 ~/.ssh/id_ed25519.pub
```

- Use Ed25519 unless a documented compatibility requirement forces RSA.
- Protect interactive private keys with a passphrase and `ssh-agent`.
- One key per device/role. Keep an offline recovery key.
- Rotate and revoke old keys; remove stale authorized_keys entries.
- Never commit private keys. Only `.pub` files belong in Git.
- Use `from=`, `command=`, `restrict`, and dedicated tunnel accounts where
  possible.
- For fleets, use an SSH CA with short-lived user/host certificates instead of
  long-lived authorized_keys entries.

### YubiKey / FIDO2 SSH keys

OpenSSH 8.2+ can use a FIDO2 security key as an SSH key. The private key stays on
the YubiKey; the file in `~/.ssh` is only a key handle. Prefer `ed25519-sk` with
PIN and touch:

```bash
# OpenSSH 8.4+; YubiKey 5 firmware 5.2.3+ for ed25519-sk
ssh-keygen -t ed25519-sk -O verify-required -C "yubikey@laptop" \
  -f ~/.ssh/id_ed25519_sk
ssh-copy-id -i ~/.ssh/id_ed25519_sk.pub user@server
ssh-keygen -lf ~/.ssh/id_ed25519_sk.pub
```

For a **resident** credential that can be recovered on another machine
(OpenSSH 8.4+ with `verify-required`, one limited FIDO2 slot per key):

```bash
ssh-keygen -t ed25519-sk -O resident -O verify-required \
  -O application=ssh:key-scanner -C "yubikey-resident@laptop" \
  -f ~/.ssh/id_ed25519_sk_rk

# On a new machine, insert the YubiKey and recover it:
mkdir -m 700 ~/yubikey-keys && cd ~/yubikey-keys
ssh-keygen -K
```

Older FIDO2 keys that do not support Ed25519 can use `ecdsa-sk`:

```bash
ssh-keygen -t ecdsa-sk -O verify-required -C "yubikey-ecdsa@laptop" \
  -f ~/.ssh/id_ecdsa_sk
```

- Enroll at least **two** YubiKeys plus an offline recovery key. Test from a
  second session before closing the current one.
- `verify-required` needs the FIDO2 PIN and a touch for each authentication.
  If the key has no PIN yet, set one first with `ykman fido access change-pin`
  (or Yubico Authenticator). Git/IDE operations can prompt repeatedly; that is
  the security trade-off.
- Server-side, allow `sk-ssh-ed25519@openssh.com` (or
  `sk-ecdsa-sha2-nistp256@openssh.com`) in `PubkeyAcceptedAlgorithms`. On
  OpenSSH 8.4+ you can enforce `PubkeyAuthOptions verify-required`.
- On Linux, install `libfido2` and the Yubico udev rules (often shipped by
  `ykman` or `libu2f-udev`), then reopen the session.
- FIDO2 protects the user key. It does **not** make the SSH signature
  post-quantum, and it cannot protect a compromised host while the key is
  inserted and touched.

### RSA compatibility

```bash
ssh-keygen -t rsa -b 4096 -a 100 -C "roger@laptop"
```

RSA 3072+ is the long-term baseline. The weak part is the SHA-1 `ssh-rsa`
signature algorithm, disabled by default in OpenSSH 8.8+. Keep both ends on
`rsa-sha2-256`/`rsa-sha2-512`; Ed25519 is still preferable.

### Inspect and verify

```bash
ssh-keygen -lf ~/.ssh/id_ed25519.pub          # SHA-256 fingerprint
ssh-keygen -E md5 -lf ~/.ssh/id_ed25519.pub   # legacy MD5, for comparison
ssh-keyscan -t ed25519,ecdsa,rsa server.example.com
ssh-keygen -lf ~/.ssh/authorized_keys         # find weak/old keys
```

### Restrict an authorized key

```text
from="203.0.113.10",command="/usr/bin/backup",restrict ssh-ed25519 AAAA... backup
```

Verify host-key fingerprints out of band and use SSHFP/DNSSEC where possible.
Modern servers should offer Ed25519 and ECDSA and disable ssh-rsa/SHA-1 and DSA.

## Architecture

```text
                         TLS / reverse proxy
   internet / LAN                │
                                 ▼
                  :8080 public scanner (stateless page)
                  ├─ live TLS / SSH scans (SSRF-guarded)
                  ├─ pasted cert / CSR / converter
                  └─ client metadata ──┐
                                       │ SQLite (WAL)
                  :9090 admin ─────────┘
                  ├─ password + optional passkeys
                  ├─ loopback / CIDR allowlist
                  ├─ CSRF, strict CSP, no-store
                  └─ scans, traffic, clients, blocklist, audit, purge
```

The two listeners are separate `http.Server` instances in one process. The
public listener has no login, no cookies, no third-party scripts, and no public
result IDs. The admin listener is bound to loopback by default and is never
linked from the public page.

Project layout:

```text
main.go                     startup, listeners, retention janitor
internal/config             environment parsing and validation
internal/store              SQLite schema and queries
internal/netguard           target parsing, public-IP policy, dialing
internal/tlsscan            live TLS, certificate/chain grading, HTTP probe
internal/sshscan            SSH public-key and host-key analysis
internal/certtool           CSR and format analysis/conversion
internal/clientinfo         request metadata and browser-context capture
internal/public             public HTTP handlers and API
internal/admin              admin auth, sessions, passkeys, pages, actions
internal/webui              embedded templates and static assets
```

## Configuration

All settings are environment variables; see [`.env.example`](.env.example) for
the annotated set. Important values:

| Variable | Default | Description |
| --- | --- | --- |
| `ADMIN_PASSWORD` | **required** | Admin password, minimum 12 characters. `ADMIN_PASSWORD_FILE` is also supported. |
| `ADMIN_USER` | `admin` | Admin username. |
| `ADMIN_SESSION_TTL` | `12h` | Browser session lifetime. |
| `ADMIN_COOKIE_SECURE` | `auto` | `auto`, `true`, or `false` for the session cookie `Secure` flag. |
| `ADMIN_LOGIN_MAX_FAILURES` | `10` | Failed attempts per socket peer before throttling. |
| `ADMIN_LOGIN_WINDOW` | `15m` | Failure window. |
| `ADMIN_ALLOWED_CIDRS` | loopback + private | Socket-peer allowlist for the admin listener. Empty means allow all. |
| `WEBAUTHN_RPIDS` | empty | Comma-separated bare RP hostnames. Empty disables passkeys. |
| `WEBAUTHN_ORIGINS` | empty | Comma-separated exact origins belonging to the RP IDs. |
| `WEBAUTHN_RP_NAME` | `key-scanner admin` | Name shown by authenticators. |
| `PUBLIC_ADDR` | `:8080` | Public listener inside the container. |
| `ADMIN_ADDR` | `127.0.0.1:9090` | Admin listener; Compose publishes it on loopback by default. |
| `DB_PATH` | `./data/key-scanner.db` | SQLite path. Compose sets `/data/key-scanner.db`. |
| `TLS_SCAN_PORTS` | `443,8443` | Allowed live TLS ports. |
| `SSH_SCAN_PORTS` | `22,2222` | Allowed live SSH ports; the SSH form has an explicit port field checked against this list. |
| `SSH_LIVE_ENABLED` | `true` | Enable the outbound SSH host probe. |
| `SCAN_TIMEOUT` | `30s` | Overall live scan budget; deep scans use at least `90s`. |
| `SCAN_RATE_PER_HOUR` | `20` | Per-client-IP live scan limit. |
| `SCAN_MAX_CONCURRENT` | `4` | Global concurrent live scans. |
| `PUBLIC_RATE_PER_MINUTE` | `240` | Public page/API requests per client IP per minute. |
| `EMAIL_ENABLED` | `false` | Email successful public scans. Admin scans are not emailed. |
| `SMTP_HOST` / `SMTP_PORT` | empty / `587` | SMTP relay. Use port 465 with `SMTP_TLS=tls`. |
| `SMTP_TLS` | `starttls` | `starttls`, `tls` (implicit), or `none` (local relay, no credentials). |
| `SMTP_FROM` / `SMTP_TO` | empty | Envelope sender and comma-separated recipients. |
| `SMTP_USERNAME` / `SMTP_PASSWORD` | empty | SMTP auth. Use an app password. |
| `EMAIL_INCLUDE_JSON` | `true` | Attach the full scan result as `scan.json`. |
| `EMAIL_INCLUDE_CLIENT` | `false` | Include client IP/tag in the email. |
| `EMAIL_ON_ERROR` | `false` | Also email failed scans. |
| `EMAIL_ADMIN_BASE_URL` | empty | Optional private admin URL for a scan link. |
| `EMAIL_TIMEOUT` | `15s` | SMTP connection/message timeout. |


Domain exclusions are not an environment variable. Add and remove them in the
admin **Domains** page; they are stored in SQLite and applied before DNS.
| `MAX_BODY_BYTES` | `2097152` | Public API body limit (2 MiB; certificates are small). |
| `MAX_ADMIN_BODY_BYTES` | `1048576` | Admin form body limit. |
| `CLIENT_CAPTURE_HEADERS` | `true` | Store request headers for abuse investigation. |
| `CLIENT_CAPTURE_COOKIES` | `false` | Store Cookie header values (redacted by default). |
| `CLIENT_CONTEXT_ENABLED` | `true` | Accept browser fingerprint reports. |
| `TRUST_PROXY` | `false` | Honor forwarding headers only from trusted peers. |
| `TRUSTED_PROXY_CIDRS` | loopback + private | Peers allowed to supply forwarding headers. |
| `RETENTION_DAYS` | `30` | Age retention; `0` disables. |
| `MAX_DB_MB` | `1024` | Live database cap; `0` disables. |
| `RETENTION_INTERVAL` | `10m` | Janitor cadence. |
| `READ_HEADER_TIMEOUT` | `10s` | Slowloris protection. |
| `READ_TIMEOUT` | `120s` | Full request deadline. |
| `WRITE_TIMEOUT` | `120s` | Response deadline. |
| `IDLE_TIMEOUT` | `120s` | Keep-alive idle deadline. |
| `LOG_LEVEL` | `info` | `debug`, `info`, `warn`, or `error`. |

Compose-only host mappings: `PUBLIC_PORT`, `ADMIN_BIND_IP`, `ADMIN_PORT`.

### Multiple passkey domains

Passkeys are bound to one RP ID (hostname). To use several admin hostnames,
configure each one and enroll a passkey through each origin:

```dotenv
WEBAUTHN_RPIDS=admin.example.com,admin.example.org
WEBAUTHN_ORIGINS=https://admin.example.com,https://admin.example.org:8443
```

The login page selects the RP ID matching the hostname you opened. A credential
enrolled on `admin.example.com` will not appear on `admin.example.org`; that is
WebAuthn's security model, not a bug. Password login remains available as a
fallback. Passkeys require HTTPS (or localhost).

## Security model

### Public scanner

- **SSRF boundary.** The target hostname is resolved once. Every resolved
  address must be public. The connection is then dialed by literal IP, so DNS
  rebinding cannot redirect it. Private, loopback, link-local, CGNAT, multicast,
  documentation, benchmark, and unspecified ranges are rejected.
- **Port allowlist.** Only ports in `TLS_SCAN_PORTS` / `SSH_SCAN_PORTS` are
  reachable. Arbitrary port scanning is not possible.
- **Domain exclusions.** Admin-managed exact/wildcard patterns are checked
  before DNS resolution. Excluded hostnames cannot be used to discover or scan
  their resolved addresses, and the public error does not disclose the address.
- **Timeouts and concurrency.** Every outbound connection has a deadline;
  the overall scan is capped by `SCAN_TIMEOUT` (deep scans use at least 90s); live scans are limited globally
  and per client IP. All public page/API requests are also limited per client IP
  (`PUBLIC_RATE_PER_MINUTE`), and rejected requests are sampled at most once per
  minute to avoid turning a flood into a database flood.
- **Redirects.** The header probe follows at most three redirects, only to the
  same hostname and only to allowed ports; cross-host redirects are not followed.
- **No private keys.** Public key parsing happens in the browser; private key
  markers are rejected by the browser, the SSH API, the CSR parser, and the
  converter. PKCS#12 is refused.
- **No SSH user authentication.** The live host-key probe aborts after key
  exchange. It does not send a username, password, or key, so OpenSSH should not
  log `Invalid user key-scanner` for new scans.
- **No public result URLs.** Results are returned in the response and rendered
  in the browser. The persisted copy is only accessible on the admin listener.
- **Browser hardening.** Strict CSP, no inline scripts/styles, no third-party
  resources, `frame-ancestors 'none'`, `nosniff`, no-referrer, COOP/CORP,
  `Cache-Control: no-store`. The public page sets no application cookies.
- **API friction.** JSON API calls require `Content-Type: application/json` and
  `X-Requested-With: key-scanner`; CORS is not enabled.

### Admin

- Socket-peer CIDR allowlist; forwarding headers are never trusted for this
  decision.
- Loopback bind by default, published only on `127.0.0.1` by Compose.
- Password login with constant-time comparison, a per-IP failure limiter, and a
  per-peer admin request limiter.
- Opaque 256-bit session token; only its SHA-256 hash is stored.
- `HttpOnly`, `SameSite=Lax` session cookie; `Secure` when served over HTTPS.
- Per-session CSRF token on every mutation.
- Optional discoverable WebAuthn passkeys with per-RP credential storage.
- Strict CSP, no-store, frame denial, no referrer, permissions policy.
- Redacted `Cookie` and `Authorization` headers by default.
- Audit log for login, scan deletion, notes, blocking, passkey changes, and purge.
- Retention and purge controls; SQLite file mode `0600` in a `0700` directory.

### Client metadata

For abuse investigation, the public listener records technical request metadata:
IP, remote port, method, path, host, protocol, headers (sensitive values
redacted), user agent, referer, language, forwarded chain from trusted proxies,
proxy TLS metadata, and an optional browser report containing screen, timezone,
languages, CPU/memory hints, WebGL renderer, and storage estimate. If a trusted
proxy supplies `CF-IPCountry`, `CF-ASN`, or `X-Geo-*`, those values are stored
too. A random
`X-Client-Tag` stored in `sessionStorage` correlates requests without a cookie.
This data is never shown publicly. Retention defaults to 30 days and can be
purged from the admin.

The browser context is a privacy-sensitive feature. If you operate this service,
publish your own notice and adjust `CLIENT_CONTEXT_ENABLED`, retention, and
access controls to your policy.

See [`SECURITY.md`](SECURITY.md) for the full threat model and deployment
checklist.

## API

The public JSON API is same-origin and intended for the bundled UI. All POSTs
need `Content-Type: application/json` and `X-Requested-With: key-scanner`.

| Endpoint | Body | Result |
| --- | --- | --- |
| `POST /api/tls` | `{"mode":"live","target":"example.com"}` | TLS result |
| `POST /api/tls` | `{"mode":"live","target":"example.com","deep":true}` | deep TLS result |
| `POST /api/tls` | `{"mode":"paste","pem":"...","host":"example.com"}` | chain report |
| `POST /api/ssh/host` | `{"target":"server:22"}` | host-key result |
| `POST /api/ssh/key` | `{"key":"ssh-ed25519 AAAA..."}` | public-key result |
| `POST /api/ssh/key/report` | metadata from browser parser | `{"ok":true}` |
| `POST /api/cert` | `{"pem":"...","host":"..."}` | chain report |
| `POST /api/csr` | `{"csr":"...","cert":"...","host":"..."}` | CSR report |
| `POST /api/convert` | `{"input":"..."}` or `{"base64":"..."}` | conversion |
| `POST /api/context` | browser report JSON | `{"ok":true}` |
| `GET /api/config` | — | allowed ports and limits |

The admin listener also exposes `/metrics` (authenticated) for Prometheus.

## Image builds (GHCR)

`.github/workflows/container.yml` builds multi-architecture images
(`linux/amd64`, `linux/arm64`) and pushes:

- `latest` on `main`
- `sha-<short>` on every main push
- semver tags for `v*` tags
- build provenance and SBOM

Image: `ghcr.io/rogerbergling/key-scanner`.

GitHub Container Registry packages from a new repository may default to
**private**. Change the package visibility in the repository package settings
if you want anonymous pulls. Pulling a private image requires
`docker login ghcr.io -u <user> --password-stdin`.

## Development

Requires Go 1.27.5+.

```bash
make test          # go test ./...
make race          # go test -race ./...
make vet           # go vet ./...
make build         # bin/key-scanner
```

Run locally:

```bash
export ADMIN_PASSWORD='local-dev-password-123'
export DB_PATH=/tmp/key-scanner.db
export ADMIN_ALLOWED_CIDRS=127.0.0.0/8
go run .
# public:  http://localhost:8080
# admin:   http://127.0.0.1:9090  (admin / local-dev-password-123)
```

The tests cover SSRF policy, ratelimiters, certificate grading, CSR parsing,
SSH key parsing, SQLite persistence, admin login/CSRF/allowlist, and public API
behavior. Live scans are deliberately not part of the test suite; test them
against hosts you control.

## Comparison with SSL Labs and DigiCert

This tool is deliberately focused on certificate/key future-proofing and the
private client audit trail. It is **not** a full SSL Labs simulation, even in
deep mode:

- No Heartbleed, ROBOT, CCS-injection, renegotiation, TLS-compression, or real
  browser/client fingerprint tests.
- The deep client matrix uses Go TLS profiles, not browser handshake
  fingerprints.
- No Certificate Transparency log search (only embedded SCT presence). CAA,
  DS/DNSKEY, TLSA, and SSHFP records are looked up, but there is no full DNSSEC
  validation or DANE/TLSA matching.
- AIA intermediate fetching is best-effort for DER/PEM certificates. It does
  not parse PKCS#7 AIA responses.
- No HSTS preload-list lookup; the header is parsed.
- SSH host-key checks do not compare against a known_hosts trust store.

Use SSL Labs for a final external audit, DigiCert's checker for a quick chain
lookup, and this service for repeatable key/chain/CSR/SSH policy checks plus the
private request telemetry that public checkers do not give you.

## Limitations

- The live scanner is a TLS client with its own protocol/cipher support. It can
  measure what its Go `crypto/tls` stack can offer; a legacy protocol or cipher
  unsupported by that stack is reported as a scanner limitation, not silently
  as a pass.
- Post-quantum TLS results describe the group negotiated with the scanner
  (Go 1.27), not every browser or client. Post-quantum SSH results are the
  server's advertised KEX list; no session key is derived or captured.
- Dual-stack endpoints can serve different TLS configurations on IPv4 and IPv6.
  The scanner pins to the first reachable address and reports it as `tested_ip`;
  target a specific IP or run from the other address family to compare them.
- Cipher enumeration uses one connection per TLS 1.2 suite. Some servers rate-limit
  or behave differently under many handshakes.
- Deep scans add more connections and can trigger rate limits or WAF rules on
  heavily protected endpoints. Revocation and AIA fetches are public-only, even
  for admin deep scans.
- Certificate Transparency log searches are not performed; embedded SCT
  presence and stapled OCSP are checked. Deep mode fetches the CRL/OCSP and AIA
  URLs explicitly advertised by the leaf certificate.
- The SSH host probe performs key exchange only and aborts after the host key;
  it does not send a username or credentials, enumerate users, run commands, or
  transfer files.
- The browser SSH parser is intentionally limited to common public-key formats.
  It does not parse OpenSSH certificates; use `ssh-keygen -L` locally for those.
- This is a single-admin application, not a multi-tenant account system.
- No automatic redaction of notes/tags you write; treat them as sensitive.
- The browser fingerprint report is what the browser exposes to this origin.
  It is not a full device fingerprint and can be spoofed.

## Brand assets

| SVG | PNG |
| --- | --- |
| <img src="docs/key-scanner.svg" width="96" alt="key-scanner app icon (SVG)"> | <img src="docs/key-scanner.png" width="96" alt="key-scanner app icon (PNG)"> |

The full-resolution 1024px app icon is embedded at
`internal/webui/static/app-icon.png` and served at `/static/app-icon.png`.
The vector source is `internal/webui/static/app-icon.svg`.

## License

No license has been declared for this repository. Treat it as private unless a
license is added.
