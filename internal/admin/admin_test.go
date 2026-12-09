package admin

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/RogerBergling/key-scanner/internal/config"
	"github.com/RogerBergling/key-scanner/internal/store"
)

func testConfig() *config.Config {
	return &config.Config{
		PublicAddr:          "127.0.0.1:0",
		AdminAddr:           "127.0.0.1:0",
		AdminUser:           "admin",
		AdminPassword:       "test-password-123",
		AdminSessionTTL:     time.Hour,
		AdminCookieSecure:   "false",
		AdminLoginMaxFailed: 5,
		AdminLoginWindow:    time.Minute,
		AdminAllowedCIDRs:   []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")},
		TrustedProxyCIDRs:   []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")},
	}
}

func testServer(t *testing.T) (*Server, *store.Store) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "admin.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	srv, err := New(testConfig(), st, slog.New(slog.NewTextHandler(io.Discard, nil)), "test")
	if err != nil {
		t.Fatal(err)
	}
	return srv, st
}

var csrfRe = regexp.MustCompile(`name="csrf" value="([^"]+)"`)
var csrfMetaRe = regexp.MustCompile(`name="csrf-token" content="([^"]+)"`)

func TestLoginAndSession(t *testing.T) {
	srv, _ := testServer(t)
	ts := httptest.NewServer(srv)
	defer ts.Close()

	jar, _ := cookiejar.New(nil)
	client := &http.Client{
		Jar: jar,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	res, err := client.Get(ts.URL + "/login")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != 200 {
		t.Fatalf("login page status %d", res.StatusCode)
	}
	m := csrfRe.FindSubmatch(body)
	if len(m) != 2 {
		t.Fatal("login CSRF field not found")
	}
	form := url.Values{"csrf": {string(m[1])}, "username": {"admin"}, "password": {"test-password-123"}, "next": {"/"}}
	res, err = client.PostForm(ts.URL+"/login", form)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("expected 303 after login, got %d", res.StatusCode)
	}

	res, err = client.Get(ts.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != 200 || !strings.Contains(string(body), "Everything the public") {
		t.Fatalf("dashboard failed: %d", res.StatusCode)
	}
	meta := csrfMetaRe.FindSubmatch(body)
	if len(meta) != 2 {
		t.Fatal("dashboard CSRF meta not found")
	}

	// Mutation without CSRF must be rejected.
	res, err = client.PostForm(ts.URL+"/purge", url.Values{"mode": {"older"}, "days": {"30"}})
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusForbidden {
		t.Fatalf("expected CSRF rejection, got %d", res.StatusCode)
	}

	// Mutation with CSRF succeeds.
	res, err = client.PostForm(ts.URL+"/purge", url.Values{"csrf": {string(meta[1])}, "mode": {"older"}, "days": {"30"}})
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("expected purge redirect, got %d", res.StatusCode)
	}
}

func TestLoginFailureAndPasskeyDisabled(t *testing.T) {
	srv, _ := testServer(t)
	ts := httptest.NewServer(srv)
	defer ts.Close()
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar, CheckRedirect: func(req *http.Request, via []*http.Request) error { return http.ErrUseLastResponse }}
	res, _ := client.Get(ts.URL + "/login")
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	m := csrfRe.FindSubmatch(body)
	form := url.Values{"csrf": {string(m[1])}, "username": {"admin"}, "password": {"wrong-password"}}
	res, _ = client.PostForm(ts.URL+"/login", form)
	res.Body.Close()
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("wrong password should redirect, got %d", res.StatusCode)
	}
	res, _ = client.Get(ts.URL + "/")
	res.Body.Close()
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("unauthenticated dashboard should redirect, got %d", res.StatusCode)
	}

	req, _ := http.NewRequest("POST", ts.URL+"/passkey/login/begin", strings.NewReader("{}"))
	req.Header.Set("Content-Type", "application/json")
	res, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusBadRequest {
		t.Fatalf("passkeys should be disabled, got %d", res.StatusCode)
	}
}

func TestAdminAllowlist(t *testing.T) {
	srv, _ := testServer(t)
	srv.cfg.AdminAllowedCIDRs = []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}
	req := httptest.NewRequest("GET", "http://admin.example/healthz", nil)
	req.RemoteAddr = "203.0.113.5:1234"
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected allowlist rejection, got %d", rec.Code)
	}
	req.RemoteAddr = "192.0.2.10:1234"
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("allowed peer should reach health, got %d", rec.Code)
	}
}

var _ = context.Background

func TestSafeNextRejectsRedirectBypasses(t *testing.T) {
	cases := map[string]string{
		"/":                      "/",
		"/scans?q=x":             "/scans?q=x",
		"/ok?x=1#frag":           "/ok?x=1",
		"//evil.example":         "/",
		"https://evil.example":   "/",
		"http://evil.example":    "/",
		"/\\evil.example":        "/",
		"/%5Cevil.example":       "/",
		"/%2f%2fevil.example":    "/",
		"/%2F%2Fevil.example":    "/",
		"/ok%00":                 "/",
		"/ok\r\nLocation: https": "/",
	}
	for input, want := range cases {
		if got := safeNext(input); got != want {
			t.Errorf("safeNext(%q) = %q, want %q", input, got, want)
		}
	}
}
