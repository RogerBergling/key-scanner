package admin

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/RogerBergling/key-scanner/internal/config"
	"github.com/RogerBergling/key-scanner/internal/store"
)

func passkeyConfig() *config.Config {
	cfg := testConfig()
	cfg.WebAuthnRPIDs = []string{"localhost"}
	cfg.WebAuthnOrigins = []string{"http://localhost:9999"}
	cfg.WebAuthnRPName = "test admin"
	return cfg
}

func TestPasskeyBeginFlows(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "passkey.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	srv, err := New(passkeyConfig(), st, slog.New(slog.NewTextHandler(io.Discard, nil)), "test")
	if err != nil {
		t.Fatal(err)
	}

	// Discoverable login does not need an existing credential to produce
	// options; the authenticator simply returns "no credential" in the UI.
	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/passkey/login/begin", strings.NewReader("{}"))
	req.Host = "localhost"
	req.RemoteAddr = "127.0.0.1:32123"
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	srv.passkeyLoginBegin(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("login begin status %d: %s", rec.Code, rec.Body.String())
	}
	var options map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &options); err != nil {
		t.Fatal(err)
	}
	if options["publicKey"] == nil {
		t.Fatalf("missing publicKey options: %v", options)
	}

	// Registration requires an authenticated session; call the handler with a
	// synthetic session to test the WebAuthn library configuration.
	sess := &store.AdminSession{Username: "admin", CSRF: "csrf-test-token", ClientIP: "127.0.0.1"}
	body := bytes.NewBufferString(`{"name":"test laptop"}`)
	req = httptest.NewRequest(http.MethodPost, "http://127.0.0.1/passkey/register/begin", body)
	req.Host = "localhost"
	req.RemoteAddr = "127.0.0.1:32123"
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	srv.passkeyRegisterBegin(rec, req, sess)
	if rec.Code != http.StatusOK {
		t.Fatalf("register begin status %d: %s", rec.Code, rec.Body.String())
	}
	options = nil
	if err := json.Unmarshal(rec.Body.Bytes(), &options); err != nil {
		t.Fatal(err)
	}
	if options["publicKey"] == nil {
		t.Fatalf("missing registration publicKey: %v", options)
	}
}
