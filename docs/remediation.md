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
