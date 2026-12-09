package public

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/RogerBergling/key-scanner/internal/config"
	"github.com/RogerBergling/key-scanner/internal/ratelimit"
	"github.com/RogerBergling/key-scanner/internal/store"
)

func publicConfig() *config.Config {
	return &config.Config{
		PublicAddr:        "127.0.0.1:0",
		AdminAddr:         "127.0.0.1:0",
		TLSPorts:          []int{443},
		SSHPorts:          []int{22, 2222},
		SSHLiveEnabled:    true,
		ScanTimeout:       5 * time.Second,
		ScanRatePerHour:   2,
		ScanMaxConcurrent: 1,
		MaxBodyBytes:      262144,
		CaptureHeaders:    true,
		CaptureCookies:    false,
		ClientContext:     true,
		TrustProxy:        false,
		TrustedProxyCIDRs: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")},
		RetentionDays:     30,
		RetentionInterval: time.Hour,
	}
}

func publicServer(t *testing.T) (*Server, *store.Store, *httptest.Server) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "public.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	srv, err := New(publicConfig(), st, slog.New(slog.NewTextHandler(io.Discard, nil)), "test")
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv)
	t.Cleanup(ts.Close)
	return srv, st, ts
}

func postJSON(t *testing.T, ts *httptest.Server, path string, body any, withHeaders bool) (*http.Response, []byte) {
	t.Helper()
	b, _ := json.Marshal(body)
	req, err := http.NewRequest("POST", ts.URL+path, bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	if withHeaders {
		req.Header.Set("X-Requested-With", "key-scanner")
		req.Header.Set("X-Client-Tag", "testtag1234")
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	data, _ := io.ReadAll(res.Body)
	return res, data
}

func testCert(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(7),
		Subject:      pkix.Name{CommonName: "test.example"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(90 * 24 * time.Hour),
		DNSNames:     []string{"test.example"},
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestPublicIndexAndOfflineTools(t *testing.T) {
	_, st, ts := publicServer(t)

	res, err := http.Get(ts.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != 200 || !strings.Contains(string(body), "future proof") {
		t.Fatalf("index failed: %d", res.StatusCode)
	}
	if !strings.Contains(res.Header.Get("Content-Security-Policy"), "default-src 'self'") {
		t.Fatal("missing CSP")
	}

	certPEM := testCert(t)
	res, data := postJSON(t, ts, "/api/cert", map[string]string{"pem": string(certPEM), "host": "test.example"}, true)
	if res.StatusCode != 200 {
		t.Fatalf("cert API status %d: %s", res.StatusCode, data)
	}
	var report map[string]any
	_ = json.Unmarshal(data, &report)
	if report["grade"] != "F" {
		t.Fatalf("self-signed cert should be F: %v", report["grade"])
	}

	res, data = postJSON(t, ts, "/api/stuff", map[string]string{}, true)
	if res.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown API status %d: %s", res.StatusCode, data)
	}

	res, _ = postJSON(t, ts, "/api/context", map[string]any{"clientTag": "testtag1234", "timezone": "Europe/Stockholm"}, true)
	if res.StatusCode != 200 {
		t.Fatalf("context status %d", res.StatusCode)
	}
	reqs, _, err := st.ListRequests(t.Context(), store.RequestFilter{Kind: "browser-context"})
	if err != nil || len(reqs) != 1 {
		t.Fatalf("browser context not stored: %v %v", reqs, err)
	}
	if reqs[0].BrowserJSON == "{}" {
		t.Fatal("browser context was empty")
	}

	scans, _, _ := st.ListScans(t.Context(), store.ScanFilter{Kind: "cert"})
	if len(scans) != 1 {
		t.Fatalf("expected cert scan, got %d", len(scans))
	}
}

func TestPublicRejectsMissingHeadersAndPrivateTargets(t *testing.T) {
	_, st, ts := publicServer(t)

	res, _ := postJSON(t, ts, "/api/cert", map[string]string{"pem": "x"}, false)
	if res.StatusCode != http.StatusForbidden {
		t.Fatalf("missing same-origin headers should be 403, got %d", res.StatusCode)
	}

	for i := 0; i < 2; i++ {
		res, data := postJSON(t, ts, "/api/tls", map[string]string{"mode": "live", "target": "127.0.0.1"}, true)
		if res.StatusCode != http.StatusUnprocessableEntity {
			t.Fatalf("private target should be rejected, got %d: %s", res.StatusCode, data)
		}
		if !strings.Contains(strings.ToLower(string(data)), "not permitted") {
			t.Fatalf("expected generic target refusal, got %s", data)
		}
	}
	res, _ = postJSON(t, ts, "/api/tls", map[string]string{"mode": "live", "target": "127.0.0.1"}, true)
	if res.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("expected rate limit, got %d", res.StatusCode)
	}
	scans, _, _ := st.ListScans(t.Context(), store.ScanFilter{Kind: "tls"})
	if len(scans) != 2 {
		t.Fatalf("expected two stored error scans, got %d", len(scans))
	}

	res, data := postJSON(t, ts, "/api/convert", map[string]string{"input": "-----BEGIN RSA PRIVATE KEY-----\nabc\n-----END RSA PRIVATE KEY-----"}, true)
	if res.StatusCode != http.StatusBadRequest || !strings.Contains(strings.ToLower(string(data)), "private") {
		t.Fatalf("private key should be rejected, got %d: %s", res.StatusCode, data)
	}
}

func TestPublicRequestRateLimit(t *testing.T) {
	srv, st, ts := publicServer(t)
	srv.requestLimit = ratelimit.New(2, time.Minute)
	srv.rateLog = ratelimit.New(1, time.Minute)
	for i := 0; i < 2; i++ {
		res, err := http.Get(ts.URL + "/")
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != 200 {
			t.Fatalf("request %d status %d", i, res.StatusCode)
		}
	}
	res, err := http.Get(ts.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("expected 429, got %d", res.StatusCode)
	}
	reqs, _, _ := st.ListRequests(t.Context(), store.RequestFilter{Kind: "rate-limited"})
	if len(reqs) != 1 {
		t.Fatalf("expected one sampled rate-limit record, got %d", len(reqs))
	}
}

func TestPublicDomainExclusion(t *testing.T) {
	_, st, ts := publicServer(t)
	if err := st.AddDomainExclusion(t.Context(), "dom_test", "example.com", "policy"); err != nil {
		t.Fatal(err)
	}
	res, data := postJSON(t, ts, "/api/tls", map[string]string{"mode": "live", "target": "www.example.com"}, true)
	if res.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("excluded target status %d: %s", res.StatusCode, data)
	}
	if !strings.Contains(strings.ToLower(string(data)), "not permitted") {
		t.Fatalf("expected generic exclusion error, got %s", data)
	}
	scans, _, _ := st.ListScans(t.Context(), store.ScanFilter{Kind: "tls"})
	if len(scans) != 1 || scans[0].Error == "" {
		t.Fatalf("expected one stored exclusion error, got %+v", scans)
	}
}

func TestPublicBlocklist(t *testing.T) {
	_, st, ts := publicServer(t)
	if err := st.AddBlock(t.Context(), "blk_test", "127.0.0.1/32", "test"); err != nil {
		t.Fatal(err)
	}
	res, err := http.Get(ts.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != http.StatusForbidden || !strings.Contains(string(body), "Access blocked") {
		t.Fatalf("expected blocked page, got %d", res.StatusCode)
	}
	reqs, _, _ := st.ListRequests(t.Context(), store.RequestFilter{Blocked: true})
	if len(reqs) != 1 || !reqs[0].Blocked {
		t.Fatalf("blocked request not stored: %+v", reqs)
	}
}

func TestSSHHostPortValidation(t *testing.T) {
	_, st, ts := publicServer(t)
	res, data := postJSON(t, ts, "/api/ssh/host", map[string]any{"target": "example.com", "port": 70000}, true)
	if res.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid port status %d: %s", res.StatusCode, data)
	}
	res, data = postJSON(t, ts, "/api/ssh/host", map[string]any{"target": "127.0.0.1", "port": 2222}, true)
	if res.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("private target status %d: %s", res.StatusCode, data)
	}
	scans, _, _ := st.ListScans(t.Context(), store.ScanFilter{Kind: "ssh-host"})
	if len(scans) != 1 || scans[0].Target != "127.0.0.1:2222" {
		t.Fatalf("expected port-qualified scan target, got %+v", scans)
	}
}
