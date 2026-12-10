# Security policy

## Reporting a vulnerability

Do not open a public issue for a vulnerability that exposes captured client
data, enables admin access, bypasses the SSRF boundary, or allows remote code
execution.

Use GitHub's private vulnerability reporting for this repository
(**Security → Report a vulnerability**) with:

- affected version/commit,
- a minimal reproduction,
- impact and required preconditions,
- whether the public or admin listener is involved.

You will get an acknowledgement as soon as practical. Please allow time for a
fix before public disclosure.

## Supported versions

Only the latest `main` build is supported. Container images are published from
`main`; older `sha-*` images are not maintained.

## Threat model

### Assets

- Admin availability and integrity.
- Stored scans, notes, tags, blocklist, audit log.
- Client metadata: IP addresses, headers, user agents, browser fingerprints,
  and request timing.
- Admin password and passkey credential records.
- The host's network position: the scanner makes outbound connections.

### Adversaries

- Anonymous internet users abusing the public scanner.
- A malicious website trying to use a visitor's browser to trigger scans,
  exfiltrate admin data, or CSRF the admin.
- A blocked/abusive client trying to evade rate limits or the blocklist.
- An attacker who obtains the admin password or a passkey-authenticated session.
- An attacker with local filesystem or container access.

### Public listener

The public listener is intentionally unauthenticated. It is designed to be
safe to expose through a TLS reverse proxy.

- **SSRF.** Every target is resolved once; all resolved addresses must be public;
  the connection is dialed by literal IP so DNS rebinding cannot redirect it.
  Loopback, RFC1918, link-local, CGNAT, multicast, documentation, benchmark, and
  unspecified ranges are rejected. Only allowlisted ports are reachable.
- **Domain exclusions.** Admin-managed exact/wildcard domain patterns are
  checked after hostname normalization and before DNS resolution. Excluded
  hostnames cannot be used to discover or scan their resolved addresses. The
  public error is generic and never includes the resolved IP. IP blocking is a
  separate control and does not replace this policy.
- **Redirects.** The HTTPS header probe follows at most three redirects, only to
  the same hostname, only to allowlisted ports. Cross-host redirects stop.
- **Resource abuse.** Live scans are rate-limited per client IP and globally
  concurrent; outbound and overall deadlines apply. The scanner is not a
  general-purpose proxy or port scanner.
- **Input handling.** JSON APIs require a same-origin custom header and JSON
  content type, enforce body limits, and return generic errors. No captured data
  is included in public responses beyond the scan result itself.
- **Private material.** Private key markers are rejected in the browser, SSH API,
  CSR parser, and converter. PKCS#12 is refused. Do not weaken these checks.
- **CSR builder.** Key pairs are generated locally with WebCrypto. The private
  key is never sent to the server or stored; only the public CSR is submitted
  when the user explicitly validates it. The private key is downloadable only by
  the user and is not rendered into the DOM. This requires a secure browser
  context (HTTPS or localhost). A compromised client remains out of scope.
- **SSH host probe.** The live host-key check performs key exchange only and
  aborts immediately after the host key, before user authentication. It does not
  send a username or credentials. A firewall may still log a pre-auth TCP close;
  that is not a login attempt.
- **Email notifications.** Public scan notifications are asynchronous and
  disabled by default. SMTP credentials are environment secrets and are never
  logged. STARTTLS or implicit TLS is required; `SMTP_TLS=none` is refused when
  credentials are configured. Headers are sanitized against newline injection
  and HTML is escaped. The email and `scan.json` attachment contain scan
  findings and may contain certificate/public-key data; treat the mailbox as
  private operational data. Private key material from the CSR builder is never
  sent to the server.
- **Deep scan fetches.** Deep TLS scans fetch the CRL, OCSP (when present), and
  AIA issuing-certificate URLs advertised by the leaf certificate. They use a
  public-only guard even for admin scans, allow only ports 80/443, same-host
  redirects, 15-second timeouts, and 1 MB/8 MB response caps. Private, loopback,
  link-local, and metadata URLs are refused. AIA parsing is DER/PEM only.
  CAA/DS/DNSKEY/TLSA/SSHFP lookups use the host's configured DNS resolver; they
  do not perform full DNSSEC validation or DANE matching.
- **Browser security.** Strict CSP without inline script/style, no third-party
  requests, no application cookies, frame denial, no-referrer, nosniff,
  COOP/CORP, and no-store.
- **Result confidentiality.** Scan results are returned to the requester. The
  persisted copy is only reachable on the authenticated admin listener. There is
  no public report ID endpoint.

### Admin listener

- **Privileged internal scans.** The authenticated **New scan** page may target
  RFC1918, ULA, and loopback addresses. This is deliberately different from the
  public listener. Link-local/metadata ranges, multicast, unspecified addresses,
  and non-allowlisted ports stay blocked. Protect the admin session accordingly;
  a compromised admin session has internal network reach equivalent to the
  scanner host.
- **Network boundary.** The listener is bound to `127.0.0.1` by default and
  published on host loopback by Compose. It also enforces a socket-peer CIDR
  allowlist. `X-Forwarded-For` is never trusted for this decision.
- **Authentication.** Password login uses constant-time comparison and a
  per-socket-peer failure limiter, plus a general per-peer request limiter.
  Optional WebAuthn passkeys are discoverable, RP-bound credentials. Multiple RP
  domains are supported; a credential enrolled for one RP ID does not
  authenticate another.
- **Sessions.** Opaque 256-bit tokens; only SHA-256 hashes are stored. Cookie is
  HttpOnly and SameSite=Lax, Secure when HTTPS is used. Logout deletes the row.
  A new token is issued on login.
- **CSRF.** Every mutation requires a per-session token in a form field or
  `X-CSRF-Token` header. Login uses a double-submit token cookie.
- **Rendering.** All captured values are untrusted and HTML-escaped by
  `html/template`. No captured script executes in the admin UI. The admin CSP
  forbids inline script.
- **Audit.** Login, logout, failed login, scan metadata/deletion, bulk deletion,
  IP blocks, domain exclusions, passkeys, and purge operations are recorded.
  Audit entries are not tamper-proof against a local root attacker; ship them
  off-host if that matters.
- **Exports and reports.** Bulk JSON exports and HTML reports contain client
  metadata, notes, tags, findings, and scan results. Download them only to
  trusted systems and apply the same retention policy as the database.
- **Data at rest.** SQLite file mode `0600`, directory `0700`. Disk encryption,
  volume permissions, and backups are the operator's responsibility.

### Quantum posture

- Live TLS reports the key-exchange group negotiated by the scanner's Go TLS
  stack. Hybrid groups such as `X25519MLKEM768` receive a pass; classical-only
  ECDHE receives a low readiness warning.
- Live SSH reports the server's advertised hybrid KEX algorithms
  (`mlkem768x25519-sha256`, `sntrup761x25519-sha512@openssh.com`). The handshake
  still aborts immediately after the host key.
- Hybrid key exchange protects session traffic from harvest-now-decrypt-later.
  It does **not** make TLS certificate signatures or SSH host-key signatures
  quantum-safe. The report shows those separately and never labels an endpoint
  "quantum safe" from KEX alone.
- No session key, private key, or derived secret is captured or stored.

### Out of scope

- A user with root/container access can read the database, the admin password
  environment variable, and passkey-encrypted credential records.
- The scanner's own Go TLS stack may not support a legacy protocol/cipher; this
  is reported as a limitation, not a vulnerability.
- Deep scan is not a vulnerability scanner. It does not test Heartbleed, ROBOT,
  CCS injection, renegotiation, TLS compression, or real browser handshake
  fingerprints, and it does not fetch missing intermediates via AIA.
- Browser fingerprint data is inherently spoofable.
- Availability under a volumetric DDoS requires upstream protection.
- The accuracy of third-party CA, DNS, and hosting infrastructure.

## Operator deployment checklist

1. **Keep the admin private.** Bind to loopback, use a VPN or SSH tunnel, and
   keep `ADMIN_ALLOWED_CIDRS` as narrow as possible.
2. **Use TLS for the public page.** Terminate TLS at a reverse proxy, keep it
   patched, and set `TRUST_PROXY` only for the proxy's addresses.
3. **Set a strong admin password.** At least 16 random characters; use
   `ADMIN_PASSWORD_FILE` for container secrets. Rotate it after any exposure.
4. **Add passkeys.** Use a hardware key or platform authenticator. Register a
   backup credential. Keep the password fallback strong.
5. **Restrict outbound egress.** The container only needs outbound 443/8443 and
   optionally 22 to the public internet. Block RFC1918/metadata ranges at the
   network layer as defense in depth; the app already does.
6. **Set conservative retention.** The default is 30 days and 1 GiB. Reduce it
   if you do not need history. Purge test data.
7. **Protect the database volume.** Encrypt the disk/volume. Backups contain the
   same client metadata and scan history.
8. **Monitor.** Ship logs and admin audit events off-host. Watch for 429s,
   blocked clients, repeated invalid targets, and login failures.
9. **Patch.** Rebuild from `main` or pull the latest GHCR image regularly. Run
   `go test`, `go vet`, and `govulncheck` in CI (already configured).
10. **Scan with authorization.** The public scanner makes real outbound
    connections. Only scan systems you own or have written permission to test.

## Hardening notes

- The container runs as UID `10001`, with all capabilities dropped,
  `no-new-privileges`, a read-only root filesystem, and a persistent `/data`
  volume.
- The admin and public listeners are separate `http.Server` instances with
  timeouts and header limits. Do not merge them.
- Prefer hardware-backed FIDO2 SSH keys (`ed25519-sk`, or `ecdsa-sk` on older
  authenticators) for interactive administrative access. Require PIN and touch,
  enroll at least two keys, and keep an offline recovery key. FIDO2 protects the
  user private key; it does not make SSH signatures post-quantum or protect a
  compromised host while the key is inserted and touched.
- The public API intentionally has no CORS headers. Do not add `*` CORS.
- Do not enable `CLIENT_CAPTURE_COOKIES` unless you have a documented need and a
  retention/consent policy. Cookies can contain live session tokens.
- Do not expose the SQLite file over HTTP, a network share, or an unauthenticated
  volume.
- Do not add AIA/CRL/OCSP fetching to the live scanner without the same SSRF
  guard; CA-provided URLs are attacker-influenced.
- If you add background jobs that process captured data, treat every field as
  untrusted and never execute or render it without escaping.

## Data handling

The public page stores no application cookies and loads no third-party
resources. The server records technical metadata for abuse investigation and
capacity planning. The browser context report is optional at runtime via
`CLIENT_CONTEXT_ENABLED`. If you operate this service for others, publish a
privacy notice covering purpose, retention, access, and deletion, and honor the
legal requirements that apply to you (for example GDPR).
