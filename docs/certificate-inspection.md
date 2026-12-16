# Certificate and chain inspection with OpenSSL

This is the long-form companion to the **Convert** tab. It covers inspecting a
live TLS endpoint, reading certificate files, verifying a trust chain, and safely
handling PKCS#12 bundles. Commands were checked against OpenSSL 3.5.

## 1. How a certificate chain works

```text
Server certificate (leaf)
        ↑ signed by
Intermediate CA(s)
        ↑ signed by
Root CA — trust anchor, self-signed
```

- A server should send the **leaf plus all intermediate CA certificates**. The
  root is normally in the client trust store and is not sent by the server.
- A self-signed **root** is normal. A self-signed **leaf** is the problem for a
  public service.
- `s_client -showcerts` shows the certificates sent by the server. It does not
  prove that the chain is trusted or that the hostname matches.
- Trust requires a path to a trusted root, valid signatures and dates, an
  allowed purpose (`serverAuth`), and a matching SAN/hostname.
- A chain can verify cryptographically and still fail because an intermediate is
  missing, a certificate expired, the root is untrusted, or the hostname is not
  in the certificate.

The scanner's **Chain validation** view shows this path visually. Green links
are valid signatures; dashed red links mark a missing issuer, invalid signature,
expired/not-yet-valid certificate, or untrusted root.

## 2. `openssl s_client` — inspect a live endpoint

`-servername` sends SNI and selects the virtual host. Always use it for HTTPS;
otherwise you can inspect the default vhost or the wrong certificate.

```bash
# SNI + served chain + verification errors
timeout 10 openssl s_client -connect example.com:443 \
  -servername example.com -showcerts -verify_return_error \
  </dev/null

# Explicit trust anchor and hostname check
timeout 10 openssl s_client -connect example.com:443 \
  -servername example.com -CAfile root.pem \
  -verify_hostname example.com -verify_return_error \
  </dev/null

# OCSP stapling and ALPN offer
timeout 10 openssl s_client -connect example.com:443 \
  -servername example.com -status -alpn h2,http/1.1 \
  </dev/null

# Inspect the leaf served by the endpoint
timeout 10 openssl s_client -connect example.com:443 \
  -servername example.com </dev/null 2>/dev/null \
  | openssl x509 -noout -subject -issuer -dates -fingerprint -sha256
```

Notes:

- Inspect the `Verify return code` line. `-verify_hostname` checks the SAN;
  `-verify_return_error` stops the handshake on verification failure. Use
  `openssl verify` when you need a clear script exit status.
- `-showcerts` lists the served chain. It does not replace trust verification.
- `-status` shows whether an OCSP response was stapled. “No response sent” is
  not automatically a problem: check `x509 -ocsp_uri` first. Certificates with no
  OCSP URL (for example, Let's Encrypt after its 2025 OCSP shutdown) are “not
  applicable”, not missing.
- `-brief` prints a concise handshake summary but hides chain details.
- `-groups X25519MLKEM768` with `-tls1_3` tests hybrid post-quantum key
  exchange support. It does not make certificate signatures post-quantum.
- `-starttls smtp` (or `imap`, `pop3`, `ftp`, `xmpp`, etc.) negotiates STARTTLS
  on mail and other protocols.
- `timeout` is GNU coreutils. On macOS use `gtimeout` from coreutils or omit it.

See `man openssl-s_client`.

## 3. `openssl x509` / `openssl-x509` — read a certificate file

```bash
# Full human-readable certificate
openssl x509 -in leaf.pem -noout -text

# Focused fields
openssl x509 -in leaf.pem -noout -subject -issuer -serial \
  -dates -fingerprint -sha256 -nameopt RFC2253

# SAN, CA flag, key usage, and extended key usage
openssl x509 -in leaf.pem -noout \
  -ext subjectAltName,basicConstraints,keyUsage,extendedKeyUsage

# Hostname, IP, and expiry checks (exit status matters)
openssl x509 -in leaf.pem -noout -checkhost example.com
openssl x509 -in leaf.pem -noout -checkip 203.0.113.10
openssl x509 -in leaf.pem -noout -checkend 2592000

# OCSP responder URL and public key
openssl x509 -in leaf.pem -noout -ocsp_uri
openssl x509 -in leaf.pem -noout -pubkey
```

- `-checkend 2592000` exits 0 only when the certificate is valid for at least
  30 more days. Use `-checkend 0` to test whether it has already expired.
- DER input uses `-inform DER`; PEM output uses `-outform PEM`.
- `-ocsp_uri` prints nothing when the CA has no OCSP responder. That means
  stapling is not applicable, not that the server forgot a setting.
- Compare the certificate public key with the private key:

```bash
diff <(openssl x509 -in leaf.pem -noout -pubkey) \
     <(openssl pkey -in leaf.key -pubout)
```

- `man openssl-x509` documents the command. `man x509v3_config` covers the
  X.509 extension configuration and rules.
- Certificates, CSRs, and public keys are public material. Private keys are not:
  do not paste them into this page or any online checker.

## 4. `openssl verify` — verify a chain and hostname

```bash
# Use the system trust store and served intermediates
openssl verify -purpose sslserver -verify_hostname example.com \
  -untrusted intermediates.pem -show_chain leaf.pem

# Explicit private/test trust anchor
openssl verify -CAfile root.pem -untrusted intermediates.pem \
  -purpose sslserver -verify_hostname example.com \
  -show_chain leaf.pem
```

- `-CAfile` / `-trusted` are trust anchors (usually the root).
- `-untrusted` supplies intermediate certificates; the positional file is the
  leaf.
- `-show_chain` prints the path OpenSSL built, which is the fastest way to see
  whether an intermediate is missing.
- `-purpose sslserver` enforces serverAuth EKU; `-verify_hostname` checks the
  SAN.

Common errors:

| Error | Meaning |
| --- | --- |
| `unable to get local issuer certificate` | Missing intermediate or untrusted root. |
| `certificate has expired` | The leaf or a CA certificate is outside its validity window. |
| `self-signed certificate` | A self-signed certificate is not trusted as a root anchor; only a trust anchor should be self-signed. |
| Hostname mismatch | The requested name is not in the certificate SAN (modern clients do not use CN fallback). |

See `man openssl-verify`.

## 5. `openssl pkcs12` — inspect and extract `.p12` / `.pfx`

```bash
# Prompt for the password; show structure without printing the key
openssl pkcs12 -in bundle.p12 -info -noout

# Extract only the leaf certificate and CA certificates
openssl pkcs12 -in bundle.p12 -nokeys -clcerts -out leaf.pem
openssl pkcs12 -in bundle.p12 -nokeys -cacerts -out chain.pem

# Extract a private key only when needed; protect the output
(umask 077; openssl pkcs12 -in bundle.p12 -nocerts -noenc -out leaf.key)
chmod 600 leaf.key

# Modern export with the certificate chain attached
openssl pkcs12 -export -out bundle.p12 \
  -inkey leaf.key -in leaf.pem -certfile chain.pem \
  -name "example.com"
```

- A PKCS#12 file normally contains a private key. Never upload it to this
  converter or any website. Work in a disposable directory, keep extracted keys
  at mode 600, and delete them when finished.
- `-noenc` is the OpenSSL 3 spelling; `-nodes` is the older/deprecated
  equivalent.
- Prefer the interactive password prompt, or `-passin env:P12_PASSWORD`, so the
  password does not end up in shell history or process arguments.
- `-legacy` enables old RC2/3DES bundles for compatibility only. It does not
  create modern encryption and should not be the default for new bundles.

See `man openssl-pkcs12`.

## 6. Quick reference

| Task | Command |
| --- | --- |
| Live TLS chain | `s_client -connect host:443 -servername host -showcerts` |
| Trust + hostname | `verify -CAfile root.pem -untrusted chain.pem -verify_hostname host leaf.pem` |
| Cert fields / SAN | `x509 -in cert.pem -noout -text -ext subjectAltName` |
| Expiry check | `x509 -in cert.pem -noout -checkend 2592000` |
| Cert/key match | `diff <(x509 -in cert.pem -noout -pubkey) <(pkey -in key.pem -pubout)` |
| OCSP stapling | `s_client -status` and `x509 -ocsp_uri` |
| P12 structure | `pkcs12 -info -noout` |
| Hybrid PQ group offer | `s_client -tls1_3 -groups X25519MLKEM768` |

Options shown were checked with OpenSSL 3.5. Older 1.1.x builds may lack
`-verify_hostname`, `-checkhost`, or `-noenc`; check `openssl ... -help` on your
system.

Man pages: `man openssl-s_client`, `man openssl-x509`, `man x509v3_config`,
`man openssl-verify`, `man openssl-pkcs12`, `man openssl-pkey`.

Safety: certificates, CSRs, and public keys are public material. Private keys
and PKCS#12 bundles are secret. Do not paste private keys into this page or any
online checker; only run live commands against systems you are authorized to
test.
