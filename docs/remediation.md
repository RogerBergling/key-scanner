# Remediation guide

This guide explains what to change when key-scanner reports a TLS or SSH
finding. Apply changes on a test endpoint first and keep a rollback path.

## SSH

### `ssh-rsa` / SHA-1 host-key algorithm

`ssh-rsa` is the legacy SHA-1 host-key **signature algorithm**, not the RSA key
type itself. An RSA host key can stay if it is used with `rsa-sha2-512` or
`rsa-sha2-256`.

```bash
# Generate a modern Ed25519 host key.
sudo ssh-keygen -t ed25519 -f /etc/ssh/ssh_host_ed25519_key -N ""

# /etc/ssh/sshd_config
HostKey /etc/ssh/ssh_host_ed25519_key
HostKey /etc/ssh/ssh_host_ecdsa_key
HostKeyAlgorithms ssh-ed25519,ecdsa-sha2-nistp256,rsa-sha2-512,rsa-sha2-256

# Validate and reload.
sudo sshd -t
sudo systemctl reload sshd
```

Update clients after rotating a host key:

```bash
ssh-keygen -R ssh.example.com
ssh-keyscan -t ed25519,ecdsa,rsa ssh.example.com >> ~/.ssh/known_hosts
```

On UDM/UniFi OS, `sshd_config` and host keys may be firmware-managed. Use
supported device configuration or vendor guidance; firmware may regenerate
keys or re-enable legacy algorithms.

### RSA 2048 host key

- Replace it with Ed25519 or ECDSA, or
- generate RSA 3072/4096:

```bash
sudo ssh-keygen -t rsa -b 4096 -f /etc/ssh/ssh_host_rsa_key -N ""
```

Keep only RSA signatures that use SHA-2:

```text
HostKeyAlgorithms ssh-ed25519,ecdsa-sha2-nistp256,rsa-sha2-512,rsa-sha2-256
```

Remove the old RSA 2048 key from `HostKey` after clients have updated trust.
Rotate the key before its expiry or after suspected compromise.

### DSA host key

DSA is obsolete. Remove the DSA `HostKey` entry and delete the old key. Generate
Ed25519 instead.

### Weak KEX, ciphers, or MACs

```text
# /etc/ssh/sshd_config
KexAlgorithms curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256,ecdh-sha2-nistp384,ecdh-sha2-nistp521,diffie-hellman-group16-sha512,diffie-hellman-group18-sha512
Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-gcm@openssh.com
MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com
PasswordAuthentication no
PubkeyAuthentication yes
PermitRootLogin prohibit-password
```

Remove SHA-1 KEX, group1, 3DES, RC4, Blowfish, CAST, CBC-only suites, MD5 MACs,
and truncated SHA-1 MACs. Keep at least one modern algorithm every required
client supports.

### Post-quantum SSH key exchange

`ssh.pq_kex_missing` means the server advertises no hybrid key exchange. This is
a readiness finding, not a break: classical ECDHE is still safe against current
computers. It matters for **harvest-now-decrypt-later**, where recorded sessions
are decrypted after a future quantum computer becomes available.

Upgrade to OpenSSH 9.9+ for `mlkem768x25519-sha256`, or 9.0+ for
`sntrup761x25519-sha512@openssh.com`, then prefer the hybrid:

```text
# /etc/ssh/sshd_config
KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256
```

```bash
sshd -t
systemctl reload sshd
ssh -Q kex | grep -E 'mlkem|sntrup'
```

On OpenSSH 9.0–9.8, omit `mlkem768x25519-sha256` because the name does not exist
there and `sshd -t` will fail. Keep `curve25519-sha256` as a fallback for older
clients.

Hybrid KEX protects the SSH session key. **Host-key signatures remain
classical**: Ed25519, ECDSA, and RSA host keys are not post-quantum, and
OpenSSH has not shipped ML-DSA host keys. The proof of server identity is a
separate migration from the session encryption.

### YubiKey / FIDO2 SSH keys

OpenSSH 8.2+ supports FIDO2 security keys as SSH user keys. The private key stays
on the YubiKey; the private-key file on disk is a handle. Require PIN and touch
with `verify-required` (OpenSSH 8.4+):

```bash
# ed25519-sk needs YubiKey 5 firmware 5.2.3+; otherwise use ecdsa-sk.
ssh-keygen -t ed25519-sk -O verify-required -C "yubikey@laptop" \
  -f ~/.ssh/id_ed25519_sk
ssh-copy-id -i ~/.ssh/id_ed25519_sk.pub user@server
ssh-keygen -lf ~/.ssh/id_ed25519_sk.pub
```

The public key is an `sk-ssh-ed25519@openssh.com` key. It works in normal
`authorized_keys` entries. Keep the current session open, then test the new key
from a second terminal:

```bash
ssh -i ~/.ssh/id_ed25519_sk user@server
```

Resident credentials can be recovered on another machine (OpenSSH 8.4+ with `verify-required`; one
limited FIDO2 slot per key):

```bash
ssh-keygen -t ed25519-sk -O resident -O verify-required \
  -O application=ssh:key-scanner -C "yubikey-resident@laptop" \
  -f ~/.ssh/id_ed25519_sk_rk

# On the new machine, insert the YubiKey:
mkdir -m 700 ~/yubikey-keys
cd ~/yubikey-keys
ssh-keygen -K
```

Older FIDO2 keys that do not support Ed25519 use `ecdsa-sk`:

```bash
ssh-keygen -t ecdsa-sk -O verify-required -C "yubikey-ecdsa@laptop" \
  -f ~/.ssh/id_ecdsa_sk
```

Server policy:

```text
# /etc/ssh/sshd_config
PubkeyAuthentication yes
PubkeyAcceptedAlgorithms +sk-ssh-ed25519@openssh.com,sk-ecdsa-sha2-nistp256@openssh.com
# OpenSSH 8.4+: require user verification for all FIDO keys
PubkeyAuthOptions verify-required
```

On older releases the algorithm option is `PubkeyAcceptedKeyTypes`. Validate
with `sshd -t` and reload. Test from a second session before closing the first.

Operational notes:

- Enroll at least two YubiKeys plus a passphrase-protected offline recovery key.
  Do not rely on a single hardware token.
- `verify-required` prompts for the FIDO2 PIN and a touch for each
  authentication. If the key has no PIN yet, set one first with
  `ykman fido access change-pin` (or Yubico Authenticator). Git/IDE background
  operations may prompt repeatedly.
- On Linux, install `libfido2` and the Yubico udev rules (often shipped by
  `ykman` or `libu2f-udev`), then reopen the session. `ykman fido credentials
  list` shows resident credentials.
- FIDO2 protects the user private key. It does **not** make the SSH signature
  post-quantum, and it cannot protect a compromised client while the key is
  inserted and touched.

### `Invalid user key-scanner` in firewall logs

The live SSH host-key check performs **key exchange only**. It now aborts the
handshake immediately after receiving the host key, before user authentication.
It does not send a username, password, key, command, or session request.

If an older build produced `Invalid user key-scanner` lines, upgrade the image.
If a firewall still logs a TCP pre-auth close, that is expected for a KEX-only
probe and is not a login attempt.

## TLS / HTTPS

### TLS 1.0 or 1.1 enabled

Require TLS 1.2 or newer:

```haproxy
global
  ssl-default-bind-options ssl-min-ver TLSv1.2 no-tls-tickets
```

Remove protocol exceptions and legacy clients. Ideally enable TLS 1.3 as well.

### Weak TLS 1.2 ciphers or no forward secrecy

Use ECDHE and AEAD only:

```haproxy
global
  ssl-default-bind-ciphers ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256
  ssl-default-bind-ciphersuites TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256
```

Remove RSA key exchange, CBC-only suites, RC4, 3DES, NULL, EXPORT, and
non-forward-secret suites.

### Untrusted or incomplete chain

Serve the leaf certificate and every required intermediate. With HAProxy, the
`crt` file must contain the leaf first, then intermediates (do not include the
root unless your proxy requires it), then the private key:

```bash
cat fullchain.pem privkey.pem > /etc/haproxy/certs/site.pem
chmod 600 /etc/haproxy/certs/site.pem
```

Verify before reloading:

```bash
openssl verify -CAfile root.pem -untrusted chain.pem leaf.pem
haproxy -c -f /etc/haproxy/haproxy.cfg
sudo systemctl reload haproxy
```

### Weak key, SHA-1 signature, expiry, or long lifetime

- Use ECDSA P-256, Ed25519, or RSA 3072+.
- Use SHA-256 or stronger.
- Use 90-day certificates or less and automate renewal.
- Reload HAProxy after renewal.
- Verify the new certificate is the one being served:

```bash
openssl s_client -connect example.com:443 -servername example.com -showcerts
```

### HTTP → HTTPS redirect

```haproxy
frontend fe_http
  bind *:80
  http-request redirect scheme https code 308
```

### HSTS and browser security headers

```haproxy
frontend fe_https
  bind *:443 ssl crt /etc/haproxy/certs/site.pem alpn h2,http/1.1
  http-response set-header Strict-Transport-Security "max-age=31536000; includeSubDomains; preload"
  http-response set-header X-Content-Type-Options nosniff
  http-response set-header X-Frame-Options DENY
  http-response set-header Referrer-Policy strict-origin-when-cross-origin
  http-response set-header Permissions-Policy "camera=(), microphone=(), geolocation=()"
  # Tailor this CSP to the application.
  http-response set-header Content-Security-Policy "default-src 'self'; frame-ancestors 'none'; object-src 'none'; base-uri 'none'"
  default_backend be_web
```

Add `preload` only when every subdomain is HTTPS-ready. A CSP that breaks the
application is worse than a missing CSP; test in report-only mode first if your
stack supports it.

### Post-quantum TLS key exchange

`tls.pq_kex_classical` means the observed TLS 1.3 handshake used a classical
group such as X25519 or P-256. It is not a current break, but recorded traffic
could be decrypted after a future quantum computer arrives.

Hybrid key exchange requires a TLS library with ML-KEM support. OpenSSL 3.5+
supports `X25519MLKEM768` natively; HAProxy passes the group list to that
library:

```haproxy
global
  # Requires OpenSSL 3.5+ (HAProxy 3.x recommended). Test first: older builds
  # reject unknown group names and refuse to start.
  ssl-default-bind-curves X25519MLKEM768:X25519:P-256
```

Or scope it to one listener:

```haproxy
bind :443 ssl crt /etc/haproxy/certs/site.pem curves X25519MLKEM768:X25519:P-256
```

```bash
haproxy -c -f /etc/haproxy/haproxy.cfg
systemctl reload haproxy
openssl s_client -groups X25519MLKEM768 -connect example.com:443 2>/dev/null |
  grep -i "Negotiated TLS1.3 group"
```

The scanner emits `tls.pq_kex` when it negotiates a hybrid group. This protects
the **session key** only. TLS certificate signatures remain ECDSA, RSA, or
Ed25519 until the CA issues ML-DSA certificates; do not describe the endpoint as
fully quantum-safe based on key exchange alone.

### Live CRL/OCSP revocation (deep scan)

Deep scans fetch the CRL and, when present, OCSP URLs advertised by the leaf
certificate. The fetch is public-only and limited to ports 80/443, same-host
redirects, 15-second timeouts, and bounded response sizes. `revocation.good`
means a live CRL or OCSP check returned good. `revocation.revoked` is critical:
stop serving the certificate immediately. `revocation.unavailable` is a low
warning; check that the CA endpoint is reachable and, for private CAs, perform
the revocation check internally because deep revocation does not dial private
addresses.

### OCSP stapling / Let's Encrypt

If the certificate contains **no OCSP responder URL**, stapling is not
applicable. Let's Encrypt ended its OCSP service on 6 August 2025 and now
publishes revocation only through CRLs; this is not a missing server setting.
The scanner marks this case as an informational pass. Verify an empty OCSP URI:

```bash
openssl s_client -connect example.com:443 -servername example.com </dev/null 2>/dev/null |
  openssl x509 -noout -ocsp_uri
```

For certificate authorities that still provide OCSP, HAProxy cannot enable OCSP
update on a `bind` line. On HAProxy 2.8+, use a
`crt-list` entry:
```text
# /etc/haproxy/certs/site.list
/etc/haproxy/certs/site.pem [ocsp-update on] example.com
```
Then bind with `crt-list /etc/haproxy/certs/site.list`. On HAProxy 3.0+ you can
set `ocsp-update.mode on` globally instead. On older versions, fetch the OCSP
response with a deploy hook and reload after renewal. Verify:

```bash
openssl s_client -connect example.com:443 -servername example.com -status
```

### Certificate Transparency

If the scanner reports missing embedded SCTs, ask the CA to include SCTs or use
a CA that does. Monitor Certificate Transparency for unexpected issuance.

## Verify the result

After any change, rescan the target in key-scanner. For TLS:

```bash
openssl s_client -connect example.com:443 -servername example.com -showcerts
openssl verify -CAfile root.pem -untrusted chain.pem leaf.pem
```

For SSH:

```bash
ssh-keyscan -t ed25519,ecdsa,rsa example.com
ssh -Q HostKeyAlgorithms
ssh -Q KexAlgorithms
```

Confirm that the specific finding is gone, not just that the service still
starts.
