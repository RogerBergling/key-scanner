// Package mailer sends asynchronous public-scan notifications over SMTP.
// Messages contain scan summaries and findings; the private key material from
// the browser CSR builder is never sent to this service.
package mailer

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"html/template"
	"log/slog"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"net/smtp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/RogerBergling/key-scanner/internal/model"
)

const maxAttachmentBytes = 2 << 20

// Config is the SMTP notification configuration.
type Config struct {
	Enabled       bool
	Host          string
	Port          int
	Username      string
	Password      string
	From          string
	To            []string
	TLS           string // starttls, tls, none
	Helo          string
	SubjectPrefix string
	AdminBaseURL  string
	IncludeJSON   bool
	IncludeClient bool
	OnError       bool
	Timeout       time.Duration
}

// Mailer queues scan notifications and sends them from a background worker.
type Mailer struct {
	cfg   Config
	log   *slog.Logger
	from  *mail.Address
	to    []*mail.Address
	queue chan job
	done  chan struct{}

	mu     sync.Mutex
	closed bool
}

type job struct {
	scan       model.Scan
	resultJSON []byte
	findings   []model.Finding
}

// New creates a mailer. A disabled configuration returns (nil, nil).
func New(cfg Config, log *slog.Logger) (*Mailer, error) {
	if !cfg.Enabled {
		return nil, nil
	}
	if strings.TrimSpace(cfg.Host) == "" {
		return nil, errors.New("SMTP_HOST is required when EMAIL_ENABLED=true")
	}
	if cfg.Port < 1 || cfg.Port > 65535 {
		return nil, errors.New("SMTP_PORT must be between 1 and 65535")
	}
	cfg.TLS = strings.ToLower(strings.TrimSpace(cfg.TLS))
	if cfg.TLS == "" {
		cfg.TLS = "starttls"
	}
	switch cfg.TLS {
	case "starttls", "tls", "none":
	default:
		return nil, errors.New("SMTP_TLS must be starttls, tls, or none")
	}
	if cfg.TLS == "none" && (cfg.Username != "" || cfg.Password != "") {
		return nil, errors.New("SMTP_TLS=none cannot be used with SMTP credentials")
	}
	from, err := mail.ParseAddress(strings.TrimSpace(cfg.From))
	if err != nil {
		return nil, fmt.Errorf("SMTP_FROM: %w", err)
	}
	if len(cfg.To) == 0 {
		return nil, errors.New("SMTP_TO must contain at least one address")
	}
	to := make([]*mail.Address, 0, len(cfg.To))
	for _, raw := range cfg.To {
		addr, err := mail.ParseAddress(strings.TrimSpace(raw))
		if err != nil {
			return nil, fmt.Errorf("SMTP_TO entry %q: %w", raw, err)
		}
		to = append(to, addr)
	}
	if cfg.Helo == "" {
		cfg.Helo = "localhost"
	}
	cfg.Helo = headerSafe(cfg.Helo)
	if cfg.SubjectPrefix == "" {
		cfg.SubjectPrefix = "[key-scanner]"
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 15 * time.Second
	}
	m := &Mailer{
		cfg:   cfg,
		log:   log,
		from:  from,
		to:    to,
		queue: make(chan job, 64),
		done:  make(chan struct{}),
	}
	go m.worker()
	return m, nil
}

// Enqueue queues a successful public scan. Error scans are skipped unless
// EMAIL_ON_ERROR is enabled. Conversion helpers are never emailed.
func (m *Mailer) Enqueue(scan model.Scan, resultJSON []byte, findings []model.Finding) {
	if m == nil || scan.Kind == "convert" {
		return
	}
	if scan.Status != "ok" && !m.cfg.OnError {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return
	}
	select {
	case m.queue <- job{scan: scan, resultJSON: append([]byte(nil), resultJSON...), findings: findings}:
	default:
		m.log.Warn("scan email queue full; dropping notification", "scan", scan.ID, "target", scan.Target)
	}
}

// Close stops accepting notifications and waits for the queue to drain or the
// context to expire.
func (m *Mailer) Close(ctx context.Context) {
	if m == nil {
		return
	}
	m.mu.Lock()
	if !m.closed {
		m.closed = true
		close(m.queue)
	}
	m.mu.Unlock()
	select {
	case <-m.done:
	case <-ctx.Done():
	}
}

func (m *Mailer) worker() {
	defer close(m.done)
	for j := range m.queue {
		ctx, cancel := context.WithTimeout(context.Background(), m.cfg.Timeout)
		err := m.send(ctx, j)
		cancel()
		if err != nil {
			m.log.Error("send scan email", "scan", j.scan.ID, "target", j.scan.Target, "error", err)
			continue
		}
		m.log.Info("scan email sent", "scan", j.scan.ID, "target", j.scan.Target, "recipients", len(m.to))
	}
}

func (m *Mailer) send(ctx context.Context, j job) error {
	msg, err := m.buildMessage(j)
	if err != nil {
		return err
	}
	addr := net.JoinHostPort(m.cfg.Host, strconv.Itoa(m.cfg.Port))
	dialer := &net.Dialer{Timeout: m.cfg.Timeout}
	raw, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return err
	}
	defer raw.Close()
	if deadline, ok := ctx.Deadline(); ok {
		_ = raw.SetDeadline(deadline)
	}
	var conn net.Conn = raw
	if m.cfg.TLS == "tls" {
		tlsConn := tls.Client(raw, &tls.Config{ServerName: m.cfg.Host, MinVersion: tls.VersionTLS12})
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			return err
		}
		conn = tlsConn
	}
	client, err := smtp.NewClient(conn, m.cfg.Host)
	if err != nil {
		return err
	}
	defer client.Close()
	if err := client.Hello(m.cfg.Helo); err != nil {
		return err
	}
	if m.cfg.TLS == "starttls" {
		if ok, _ := client.Extension("STARTTLS"); !ok {
			return errors.New("SMTP server does not advertise STARTTLS; refusing to send in plaintext")
		}
		if err := client.StartTLS(&tls.Config{ServerName: m.cfg.Host, MinVersion: tls.VersionTLS12}); err != nil {
			return err
		}
	}
	if m.cfg.Username != "" {
		if err := client.Auth(smtp.PlainAuth("", m.cfg.Username, m.cfg.Password, m.cfg.Host)); err != nil {
			return err
		}
	}
	if err := client.Mail(m.from.Address); err != nil {
		return err
	}
	for _, to := range m.to {
		if err := client.Rcpt(to.Address); err != nil {
			return err
		}
	}
	w, err := client.Data()
	if err != nil {
		return err
	}
	if _, err := w.Write(msg); err != nil {
		_ = w.Close()
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	return client.Quit()
}

type messageData struct {
	Scan           model.Scan
	Findings       []model.Finding
	Kind           string
	AdminURL       string
	Client         string
	ClientReported bool
	AttachJSON     bool
}

func (m *Mailer) buildMessage(j job) ([]byte, error) {
	attach := m.cfg.IncludeJSON && len(j.resultJSON) > 0 && string(j.resultJSON) != "null" && len(j.resultJSON) <= maxAttachmentBytes
	data := messageData{
		Scan:           j.scan,
		Findings:       j.findings,
		Kind:           kindLabel(j.scan.Kind),
		ClientReported: j.scan.Kind == "ssh-key" && bytes.Contains(j.resultJSON, []byte(`"client_reported":true`)),
		AttachJSON:     attach,
	}
	if m.cfg.IncludeClient {
		data.Client = j.scan.ClientIP
		if j.scan.ClientTag != "" {
			data.Client += " · " + j.scan.ClientTag
		}
	}
	if m.cfg.AdminBaseURL != "" && j.scan.ID != "" {
		data.AdminURL = strings.TrimRight(m.cfg.AdminBaseURL, "/") + "/scans/" + j.scan.ID
	}
	textBody, err := renderText(data)
	if err != nil {
		return nil, err
	}
	htmlBody, err := renderHTML(data)
	if err != nil {
		return nil, err
	}
	subject := headerSafe(fmt.Sprintf("%s %s scan: %s", m.cfg.SubjectPrefix, data.Kind, j.scan.Target))
	if j.scan.Grade != "" {
		subject += " — " + j.scan.Grade
	}
	boundary := randomBoundary()
	altBoundary := randomBoundary()

	var buf bytes.Buffer
	writeHeader(&buf, "From", m.from.String())
	to := make([]string, 0, len(m.to))
	for _, addr := range m.to {
		to = append(to, addr.String())
	}
	writeHeader(&buf, "To", strings.Join(to, ", "))
	writeHeader(&buf, "Subject", mime.QEncoding.Encode("utf-8", subject))
	writeHeader(&buf, "Date", time.Now().Format(time.RFC1123Z))
	writeHeader(&buf, "Message-ID", "<"+j.scan.ID+"@"+m.cfg.Host+">")
	writeHeader(&buf, "MIME-Version", "1.0")
	if attach {
		writeHeader(&buf, "Content-Type", `multipart/mixed; boundary="`+boundary+`"`)
		buf.WriteString("\r\n")
		writeBoundary(&buf, boundary)
		writeHeader(&buf, "Content-Type", `multipart/alternative; boundary="`+altBoundary+`"`)
		buf.WriteString("\r\n")
		writeTextPart(&buf, altBoundary, textBody)
		writeHTMLPart(&buf, altBoundary, htmlBody)
		buf.WriteString("--" + altBoundary + "--\r\n")
		writeAttachment(&buf, boundary, j.resultJSON)
		buf.WriteString("--" + boundary + "--\r\n")
	} else {
		writeHeader(&buf, "Content-Type", `multipart/alternative; boundary="`+altBoundary+`"`)
		buf.WriteString("\r\n")
		writeTextPart(&buf, altBoundary, textBody)
		writeHTMLPart(&buf, altBoundary, htmlBody)
		buf.WriteString("--" + altBoundary + "--\r\n")
	}
	return buf.Bytes(), nil
}

func renderText(data messageData) (string, error) {
	var b strings.Builder
	fmt.Fprintf(&b, "key-scanner public scan\n\n")
	fmt.Fprintf(&b, "Target: %s\n", data.Scan.Target)
	fmt.Fprintf(&b, "Kind: %s\n", data.Kind)
	fmt.Fprintf(&b, "Status: %s\n", data.Scan.Status)
	if data.Scan.Grade != "" {
		fmt.Fprintf(&b, "Grade: %s (%d/100)\n", data.Scan.Grade, data.Scan.Score)
	}
	if data.Scan.Summary != "" {
		fmt.Fprintf(&b, "Summary: %s\n", data.Scan.Summary)
	}
	if data.Scan.Error != "" {
		fmt.Fprintf(&b, "Error: %s\n", data.Scan.Error)
	}
	fmt.Fprintf(&b, "Scan ID: %s\n", data.Scan.ID)
	fmt.Fprintf(&b, "Time: %s\n", data.Scan.CreatedAt.UTC().Format(time.RFC3339))
	if data.Client != "" {
		fmt.Fprintf(&b, "Client: %s\n", data.Client)
	}
	if data.ClientReported {
		fmt.Fprintf(&b, "Note: client-reported SSH key result; not server-verified.\n")
	}
	if data.AdminURL != "" {
		fmt.Fprintf(&b, "Admin: %s\n", data.AdminURL)
	}
	fmt.Fprintf(&b, "\nFindings:\n")
	if len(data.Findings) == 0 {
		fmt.Fprintf(&b, "No findings recorded.\n")
	}
	for _, f := range data.Findings {
		fmt.Fprintf(&b, "\n[%s/%s] %s\n", strings.ToUpper(f.Status), f.Severity, f.Title)
		if f.Detail != "" {
			fmt.Fprintf(&b, "  %s\n", f.Detail)
		}
		if f.Fix != "" {
			fmt.Fprintf(&b, "  Remediation: %s\n", f.Fix)
		}
	}
	if data.AttachJSON {
		fmt.Fprintf(&b, "\nThe full result is attached as scan.json.\n")
	}
	return b.String(), nil
}

var htmlTemplate = template.Must(template.New("email").Parse(`<!doctype html>
<html><body style="margin:0;padding:24px;background:#f4f8f6;color:#14211d;font:14px/1.55 system-ui,-apple-system,Segoe UI,sans-serif">
<main style="max-width:760px;margin:0 auto;background:#fff;border:1px solid #d8e4df;border-radius:10px;padding:22px">
<p style="margin:0 0 4px;color:#087a5b;font:11px ui-monospace,monospace;letter-spacing:.16em;text-transform:uppercase">key-scanner public scan</p>
<h1 style="margin:0 0 16px;font-size:24px;letter-spacing:-.03em">{{.Scan.Target}}</h1>
<table style="width:100%;border-collapse:collapse;margin-bottom:16px">
<tr><td style="padding:5px 0;color:#52645e;width:130px">Kind</td><td>{{.Kind}}</td></tr>
<tr><td style="padding:5px 0;color:#52645e">Status</td><td>{{.Scan.Status}}</td></tr>
{{if .Scan.Grade}}<tr><td style="padding:5px 0;color:#52645e">Grade</td><td><strong>{{.Scan.Grade}}</strong> · {{.Scan.Score}}/100</td></tr>{{end}}
{{if .Scan.Summary}}<tr><td style="padding:5px 0;color:#52645e">Summary</td><td>{{.Scan.Summary}}</td></tr>{{end}}
{{if .Scan.Error}}<tr><td style="padding:5px 0;color:#52645e">Error</td><td>{{.Scan.Error}}</td></tr>{{end}}
<tr><td style="padding:5px 0;color:#52645e">Scan ID</td><td style="font-family:ui-monospace,monospace">{{.Scan.ID}}</td></tr>
<tr><td style="padding:5px 0;color:#52645e">Time</td><td>{{.Scan.CreatedAt.UTC.Format "2006-01-02 15:04:05 UTC"}}</td></tr>
{{if .Client}}<tr><td style="padding:5px 0;color:#52645e">Client</td><td>{{.Client}}</td></tr>{{end}}
</table>
{{if .ClientReported}}<p style="border-left:3px solid #8a5a00;padding-left:10px;color:#8a5a00">Client-reported SSH key result; not server-verified.</p>{{end}}
<h2 style="font-size:17px;margin:20px 0 8px">Findings</h2>
{{if .Findings}}{{range .Findings}}<div style="border:1px solid #d8e4df;border-radius:7px;padding:10px 12px;margin:8px 0">
<strong>{{.Title}}</strong> <span style="color:#52645e;font:10px ui-monospace,monospace;text-transform:uppercase">{{.Status}} · {{.Severity}}</span>
{{if .Detail}}<p style="margin:5px 0 0;color:#52645e;font-size:12px">{{.Detail}}</p>{{end}}
{{if .Fix}}<p style="margin:7px 0 0;border-left:3px solid #087a5b;padding-left:9px;font-size:12px"><strong>Remediation:</strong> {{.Fix}}</p>{{end}}
</div>{{end}}{{else}}<p style="color:#52645e">No findings recorded.</p>{{end}}
{{if .AttachJSON}}<p style="color:#52645e;font-size:12px">The full result is attached as <code>scan.json</code>.</p>{{end}}
{{if .AdminURL}}<p><a href="{{.AdminURL}}" style="color:#087a5b">Open the private admin scan</a></p>{{end}}
<p style="color:#52645e;font-size:11px;margin-top:20px">Generated by key-scanner. Public scans are returned to the requester; this notification is sent only to the configured private recipients.</p>
</main></body></html>`))

func renderHTML(data messageData) (string, error) {
	var b strings.Builder
	if err := htmlTemplate.Execute(&b, data); err != nil {
		return "", err
	}
	return b.String(), nil
}

func writeHeader(buf *bytes.Buffer, key, value string) {
	fmt.Fprintf(buf, "%s: %s\r\n", key, headerSafe(value))
}

func writeBoundary(buf *bytes.Buffer, boundary string) {
	fmt.Fprintf(buf, "--%s\r\n", boundary)
}

func writeTextPart(buf *bytes.Buffer, boundary, body string) {
	writeBoundary(buf, boundary)
	writeHeader(buf, "Content-Type", "text/plain; charset=utf-8")
	writeHeader(buf, "Content-Transfer-Encoding", "quoted-printable")
	buf.WriteString("\r\n")
	writeQuotedPrintable(buf, body)
}

func writeHTMLPart(buf *bytes.Buffer, boundary, body string) {
	writeBoundary(buf, boundary)
	writeHeader(buf, "Content-Type", "text/html; charset=utf-8")
	writeHeader(buf, "Content-Transfer-Encoding", "quoted-printable")
	buf.WriteString("\r\n")
	writeQuotedPrintable(buf, body)
}

func writeQuotedPrintable(buf *bytes.Buffer, body string) {
	var part bytes.Buffer
	w := quotedprintable.NewWriter(&part)
	_, _ = w.Write([]byte(crlf(body)))
	_ = w.Close()
	buf.Write(part.Bytes())
	buf.WriteString("\r\n")
}

func writeAttachment(buf *bytes.Buffer, boundary string, data []byte) {
	writeBoundary(buf, boundary)
	writeHeader(buf, "Content-Type", `application/json; name="scan.json"`)
	writeHeader(buf, "Content-Disposition", `attachment; filename="scan.json"`)
	writeHeader(buf, "Content-Transfer-Encoding", "base64")
	buf.WriteString("\r\n")
	encoded := base64.StdEncoding.EncodeToString(data)
	for len(encoded) > 76 {
		buf.WriteString(encoded[:76])
		buf.WriteString("\r\n")
		encoded = encoded[76:]
	}
	if encoded != "" {
		buf.WriteString(encoded)
		buf.WriteString("\r\n")
	}
}

func crlf(s string) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	return strings.ReplaceAll(s, "\n", "\r\n")
}

func headerSafe(s string) string {
	return strings.NewReplacer("\r", " ", "\n", " ").Replace(s)
}

func randomBoundary() string {
	b := make([]byte, 12)
	if _, err := rand.Read(b); err != nil {
		return "key-scanner-" + strconv.FormatInt(time.Now().UnixNano(), 36)
	}
	return "key-scanner-" + hex.EncodeToString(b)
}

func kindLabel(kind string) string {
	switch kind {
	case "tls":
		return "TLS live"
	case "tls-paste":
		return "TLS paste"
	case "ssh-host":
		return "SSH host"
	case "ssh-key":
		return "SSH key"
	case "cert":
		return "Certificate"
	case "csr":
		return "CSR"
	default:
		return kind
	}
}
