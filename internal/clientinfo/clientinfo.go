// Package clientinfo captures the request metadata visible to the public
// listener. Values are stored for abuse investigation and are only rendered on
// the authenticated admin listener.
package clientinfo

import (
	"crypto/tls"
	"encoding/json"
	"net"
	"net/http"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/RogerBergling/key-scanner/internal/id"
	"github.com/RogerBergling/key-scanner/internal/model"
)

// Collector builds request records according to proxy trust settings.
type Collector struct {
	TrustProxy      bool
	TrustedProxy    []netip.Prefix
	CaptureHeaders  bool
	CaptureCookies  bool
	MaxBrowserBytes int
}

// New returns a collector with sane limits.
func New(trustProxy bool, trusted []netip.Prefix, captureHeaders, captureCookies bool) *Collector {
	return &Collector{
		TrustProxy:      trustProxy,
		TrustedProxy:    trusted,
		CaptureHeaders:  captureHeaders,
		CaptureCookies:  captureCookies,
		MaxBrowserBytes: 32 * 1024,
	}
}

// NewRequest creates the base request record, binding the raw socket peer and
// the resolved client IP.
func (c *Collector) NewRequest(r *http.Request, kind string) *model.Request {
	now := time.Now().UTC()
	peer := parseAddr(r.RemoteAddr)
	client := c.ClientIP(r, peer)
	rec := &model.Request{
		ID:             id.New("req_"),
		CreatedAt:      now,
		Kind:           kind,
		ClientIP:       addrString(client),
		RemoteAddr:     addrString(peer),
		RemotePort:     portOf(r.RemoteAddr),
		ClientTag:      sanitizeTag(r.Header.Get("X-Client-Tag")),
		Method:         r.Method,
		Scheme:         c.scheme(r),
		Host:           c.host(r),
		Path:           truncate(r.URL.Path, 2048),
		Query:          truncate(r.URL.RawQuery, 4096),
		Proto:          r.Proto,
		UserAgent:      truncate(r.UserAgent(), 1024),
		Referer:        truncate(r.Referer(), 2048),
		AcceptLanguage: truncate(r.Header.Get("Accept-Language"), 512),
		HeadersJSON:    "[]",
		BrowserJSON:    "{}",
		TLSJSON:        "{}",
	}
	if c.TrustProxy && c.isTrusted(peer) {
		rec.ForwardedFor = truncate(r.Header.Get("X-Forwarded-For"), 2048)
		rec.Country = firstHeader(r, "CF-IPCountry", "X-Geo-Country", "X-Country-Code")
		rec.ASN = firstHeader(r, "CF-ASN", "X-ASN", "X-Geo-ASN")
	}
	if c.CaptureHeaders {
		rec.HeadersJSON = c.headersJSON(r, peer)
	}
	rec.TLSJSON = c.tlsJSON(r, peer)
	return rec
}

// BrowserContext stores a validated, size-limited browser report.
func (c *Collector) BrowserContext(r *http.Request, body []byte) string {
	if len(body) == 0 || len(body) > c.MaxBrowserBytes {
		return "{}"
	}
	var v map[string]any
	if err := json.Unmarshal(body, &v); err != nil {
		return "{}"
	}
	b, err := json.Marshal(v)
	if err != nil {
		return "{}"
	}
	return string(b)
}

// ClientIP resolves the client address. Forwarding headers are only honored
// when the immediate socket peer is in the trusted proxy list.
func (c *Collector) ClientIP(r *http.Request, peer netip.Addr) netip.Addr {
	if !c.TrustProxy || !c.isTrusted(peer) {
		return peer
	}
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		parts := strings.Split(xff, ",")
		for i := len(parts) - 1; i >= 0; i-- {
			addr, err := netip.ParseAddr(strings.TrimSpace(parts[i]))
			if err != nil {
				continue
			}
			addr = addr.Unmap()
			if !c.isTrusted(addr) {
				return addr
			}
		}
		if addr, err := netip.ParseAddr(strings.TrimSpace(parts[0])); err == nil {
			return addr.Unmap()
		}
	}
	for _, h := range []string{"X-Real-IP", "CF-Connecting-IP", "True-Client-IP"} {
		if v := r.Header.Get(h); v != "" {
			if addr, err := netip.ParseAddr(strings.TrimSpace(v)); err == nil {
				return addr.Unmap()
			}
		}
	}
	return peer
}

func (c *Collector) scheme(r *http.Request) string {
	if r.TLS != nil {
		return "https"
	}
	if c.TrustProxy && c.isTrusted(parseAddr(r.RemoteAddr)) {
		if proto := firstHeader(r, "X-Forwarded-Proto", "X-Forwarded-Scheme"); proto != "" {
			proto = strings.ToLower(strings.TrimSpace(strings.Split(proto, ",")[0]))
			if proto == "https" || proto == "http" {
				return proto
			}
		}
	}
	return "http"
}

func (c *Collector) host(r *http.Request) string {
	if c.TrustProxy && c.isTrusted(parseAddr(r.RemoteAddr)) {
		if h := firstHeader(r, "X-Forwarded-Host"); h != "" {
			return truncate(h, 255)
		}
	}
	return truncate(r.Host, 255)
}

func (c *Collector) isTrusted(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	for _, p := range c.TrustedProxy {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

type headerEntry struct {
	Name     string `json:"name"`
	Value    string `json:"value"`
	Redacted bool   `json:"redacted,omitempty"`
}

func (c *Collector) headersJSON(r *http.Request, peer netip.Addr) string {
	entries := make([]headerEntry, 0, len(r.Header))
	names := make([]string, 0, len(r.Header))
	for name := range r.Header {
		names = append(names, name)
	}
	sort.Strings(names)
	const maxCaptureBytes = 64 * 1024
	total := 0
	totalBytes := 0
	truncated := false
	for _, name := range names {
		if total >= 100 {
			truncated = true
			break
		}
		for _, v := range r.Header.Values(name) {
			redacted := sensitiveHeader(name)
			if strings.EqualFold(name, "Cookie") && c.CaptureCookies {
				redacted = false
				v = redactAdminSessionCookie(v)
			}
			value := v
			if redacted {
				value = "[redacted]"
			}
			if len(value) > 4096 {
				value = value[:4096] + "…"
			}
			entryBytes := len(name) + len(value) + 64
			if totalBytes+entryBytes > maxCaptureBytes {
				truncated = true
				break
			}
			entries = append(entries, headerEntry{Name: name, Value: value, Redacted: redacted})
			total++
			totalBytes += entryBytes
		}
		if truncated {
			break
		}
	}
	if truncated {
		entries = append(entries, headerEntry{Name: "X-Key-Scanner-Truncated", Value: "header capture limit reached"})
	}
	b, err := json.Marshal(entries)
	if err != nil {
		return "[]"
	}
	if len(b) > 96*1024 {
		// JSON escaping can expand a 64 KiB header budget. Keep a valid,
		// bounded record rather than letting one request bloat the database.
		b, _ = json.Marshal([]headerEntry{{Name: "X-Key-Scanner-Truncated", Value: "header capture limit reached"}})
	}
	return string(b)
}

func redactAdminSessionCookie(cookieHeader string) string {
	parts := strings.Split(cookieHeader, ";")
	for i, part := range parts {
		name, _, ok := strings.Cut(strings.TrimSpace(part), "=")
		lower := strings.ToLower(name)
		if ok && (strings.HasPrefix(lower, "ks_") || strings.HasPrefix(lower, "__host-ks_")) {
			parts[i] = name + "=[redacted-admin-session]"
		}
	}
	return strings.Join(parts, "; ")
}

func sensitiveHeader(name string) bool {
	switch strings.ToLower(name) {
	case "authorization", "proxy-authorization", "cookie", "set-cookie", "x-api-key",
		"x-csrf-token", "x-xsrf-token", "x-auth-token", "x-access-token":
		return true
	}
	return false
}

func (c *Collector) tlsJSON(r *http.Request, peer netip.Addr) string {
	m := map[string]any{}
	if r.TLS != nil {
		m["version"] = tlsVersionName(r.TLS.Version)
		m["cipher"] = tls.CipherSuiteName(r.TLS.CipherSuite)
		m["server_name"] = r.TLS.ServerName
		m["alpn"] = r.TLS.NegotiatedProtocol
	}
	if c.TrustProxy && c.isTrusted(peer) {
		for _, h := range []string{"X-TLS-JA3", "X-TLS-JA4", "X-TLS-Version", "X-TLS-Cipher", "X-SSL-Protocol", "X-SSL-Cipher"} {
			if v := r.Header.Get(h); v != "" {
				m[strings.ToLower(strings.ReplaceAll(h, "X-", "proxy_"))] = truncate(v, 256)
			}
		}
	}
	if len(m) == 0 {
		return "{}"
	}
	b, err := json.Marshal(m)
	if err != nil {
		return "{}"
	}
	return string(b)
}

func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS10:
		return "TLS 1.0"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS13:
		return "TLS 1.3"
	default:
		return "unknown"
	}
}

func parseAddr(remote string) netip.Addr {
	host, _, err := net.SplitHostPort(remote)
	if err != nil {
		host = remote
	}
	addr, err := netip.ParseAddr(strings.Trim(host, "[]"))
	if err != nil {
		return netip.Addr{}
	}
	return addr.Unmap()
}

func portOf(remote string) string {
	_, port, err := net.SplitHostPort(remote)
	if err != nil {
		return ""
	}
	return port
}

func addrString(a netip.Addr) string {
	if !a.IsValid() {
		return ""
	}
	return a.String()
}

func firstHeader(r *http.Request, names ...string) string {
	for _, n := range names {
		if v := r.Header.Get(n); v != "" {
			if i := strings.IndexByte(v, ','); i >= 0 {
				v = v[:i]
			}
			return truncate(strings.TrimSpace(v), 128)
		}
	}
	return ""
}

func sanitizeTag(v string) string {
	v = strings.TrimSpace(v)
	if len(v) > 64 {
		v = v[:64]
	}
	for _, r := range v {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			continue
		}
		return ""
	}
	return v
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
