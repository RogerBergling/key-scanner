# Email notifications

key-scanner can email a summary of every **successful public scan**. Admin scans
are not emailed. The message includes:

- target and scan kind
- grade and score
- summary and error (if any)
- findings with remediation text
- scan ID and timestamp
- optional client IP/tag (`EMAIL_INCLUDE_CLIENT=true`)
- the full result as `scan.json` when `EMAIL_INCLUDE_JSON=true`

Sending is asynchronous: a slow SMTP server never delays the scan response. A
failed notification is logged and does not change the scan result.

## Recommended: STARTTLS with an app password

```dotenv
EMAIL_ENABLED=true
SMTP_HOST=smtp.example.com
SMTP_PORT=587
SMTP_TLS=starttls
SMTP_USERNAME=key-scanner@example.com
SMTP_PASSWORD=replace-with-an-app-password
SMTP_FROM=key-scanner@example.com
SMTP_TO=security@example.com
SMTP_HELO=scanner.example.com
EMAIL_SUBJECT_PREFIX=[key-scanner]
EMAIL_INCLUDE_JSON=true
EMAIL_INCLUDE_CLIENT=false
EMAIL_ON_ERROR=false
EMAIL_ADMIN_BASE_URL=https://admin.example.com
EMAIL_TIMEOUT=15s
```

`SMTP_FROM` must be an address the relay is allowed to send as. `SMTP_TO` is a
comma-separated list. For Gmail, create an app password and use
`smtp.gmail.com:587` with STARTTLS; do not use your account password.

## Implicit TLS

Use port `465` and `SMTP_TLS=tls`:

```dotenv
SMTP_HOST=smtp.example.com
SMTP_PORT=465
SMTP_TLS=tls
```

## Local relay

A trusted local relay may use plaintext SMTP without credentials:

```dotenv
EMAIL_ENABLED=true
SMTP_HOST=127.0.0.1
SMTP_PORT=25
SMTP_TLS=none
SMTP_FROM=key-scanner@localhost
SMTP_TO=admin@example.com
```

`SMTP_TLS=none` is refused when `SMTP_USERNAME` or `SMTP_PASSWORD` is set, so
credentials are never sent in plaintext. If the relay is in another container,
use its Compose service name (for example `SMTP_HOST=postfix`) instead of
`127.0.0.1`.

## Mailpit / local testing

A disposable local SMTP server lets you inspect messages without sending mail:

```yaml
services:
  mailpit:
    image: axllent/mailpit:latest
    ports:
      - "8025:8025"
      - "1025:1025"
```

Point key-scanner at it:

```dotenv
EMAIL_ENABLED=true
SMTP_HOST=mailpit
SMTP_PORT=1025
SMTP_TLS=none
SMTP_FROM=key-scanner@example.test
SMTP_TO=security@example.test
EMAIL_INCLUDE_JSON=true
```

Open `http://localhost:8025` to inspect the message and the `scan.json`
attachment.

## Security notes

- SMTP credentials are environment secrets. Do not commit `.env`; the image
  never logs the password.
- Prefer STARTTLS or implicit TLS. Plaintext is only for a trusted local relay.
- Headers are sanitized against newline injection; HTML is escaped.
- The email contains scan findings and may contain certificate/public-key data.
  Treat the mailbox and the `scan.json` attachment as private operational data.
- Private key material from the CSR builder is never sent to the server, so it
  cannot appear in an email.
- Set `EMAIL_INCLUDE_CLIENT=false` if you do not want scanner client IP/tag
  copied into mail. The admin still has the full client record.
