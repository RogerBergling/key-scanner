package clientinfo

import (
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"testing"
)

func TestClientIPTrust(t *testing.T) {
	c := New(true, []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}, true, false)

	r := httptest.NewRequest("GET", "http://example.test/", nil)
	r.RemoteAddr = "10.1.2.3:4444"
	r.Header.Set("X-Forwarded-For", "203.0.113.9, 10.1.2.3")
	if got := c.ClientIP(r, netip.MustParseAddr("10.1.2.3")); got.String() != "203.0.113.9" {
		t.Fatalf("trusted proxy client IP = %s", got)
	}

	r.RemoteAddr = "192.0.2.5:4444"
	r.Header.Set("X-Forwarded-For", "203.0.113.9")
	if got := c.ClientIP(r, netip.MustParseAddr("192.0.2.5")); got.String() != "192.0.2.5" {
		t.Fatalf("untrusted peer must not use XFF, got %s", got)
	}
}

func TestAdminCookieRedactedEvenWhenCookiesCaptured(t *testing.T) {
	c := New(false, nil, true, true)
	r := httptest.NewRequest("GET", "http://example.test/", nil)
	r.RemoteAddr = "203.0.113.5:4444"
	r.Header.Set("Cookie", "ks_admin=super-secret-session; theme=dark")
	rec := c.NewRequest(r, "page")
	if strings.Contains(rec.HeadersJSON, "super-secret-session") {
		t.Fatal("admin session cookie must never be captured")
	}
	if !strings.Contains(rec.HeadersJSON, "[redacted-admin-session]") {
		t.Fatalf("expected redaction marker: %s", rec.HeadersJSON)
	}
	if !strings.Contains(rec.HeadersJSON, "theme=dark") {
		t.Fatalf("non-admin cookies should remain visible when enabled: %s", rec.HeadersJSON)
	}
}

func TestSensitiveHeadersRedacted(t *testing.T) {
	c := New(false, nil, true, false)
	r := httptest.NewRequest("GET", "http://example.test/", nil)
	r.RemoteAddr = "203.0.113.5:4444"
	r.Header.Set("Authorization", "Bearer secret")
	r.Header.Set("X-Api-Key", "secret-key")
	rec := c.NewRequest(r, "page")
	if strings.Contains(rec.HeadersJSON, "secret") {
		t.Fatalf("sensitive header leaked: %s", rec.HeadersJSON)
	}
}

func TestBrowserContextLimit(t *testing.T) {
	c := New(false, nil, true, false)
	r := httptest.NewRequest("POST", "http://example.test/api/context", nil)
	if got := c.BrowserContext(r, []byte(`{"a":1}`)); got != `{"a":1}` {
		t.Fatalf("valid context changed: %s", got)
	}
	if got := c.BrowserContext(r, []byte(`not json`)); got != "{}" {
		t.Fatalf("invalid context accepted: %s", got)
	}
	big := make([]byte, c.MaxBrowserBytes+1)
	if got := c.BrowserContext(r, big); got != "{}" {
		t.Fatal("oversized context accepted")
	}
}

func TestCaptureSizeCaps(t *testing.T) {
	c := New(false, nil, true, true)
	r := httptest.NewRequest("GET", "http://example.test/", nil)
	r.RemoteAddr = "203.0.113.5:4444"
	r.URL.Path = "/" + strings.Repeat("a", 5000)
	r.URL.RawQuery = strings.Repeat("q", 9000)
	for i := 0; i < 80; i++ {
		r.Header.Set("X-Fuzz-"+strconv.Itoa(i), strings.Repeat("v", 4096))
	}
	r.Header.Set("Cookie", "ks_login=secret-login; theme=dark")
	rec := c.NewRequest(r, "page")
	if len(rec.Path) > 2060 || len(rec.Query) > 4110 {
		t.Fatalf("path/query not capped: path=%d query=%d", len(rec.Path), len(rec.Query))
	}
	if len(rec.HeadersJSON) > 70*1024 {
		t.Fatalf("headers too large: %d", len(rec.HeadersJSON))
	}
	if !strings.Contains(rec.HeadersJSON, "X-Key-Scanner-Truncated") {
		t.Fatal("expected truncation marker")
	}
	if strings.Contains(rec.HeadersJSON, "secret-login") {
		t.Fatal("login cookie must be redacted")
	}
}
