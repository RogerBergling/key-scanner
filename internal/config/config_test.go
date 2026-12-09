package config

import (
	"strings"
	"testing"
)

func TestLoadDefaultsAndValidation(t *testing.T) {
	t.Setenv("ADMIN_PASSWORD", "correct-horse-battery")
	t.Setenv("ADMIN_PASSWORD_FILE", "")
	t.Setenv("ADMIN_USER", "admin")
	t.Setenv("PUBLIC_ADDR", ":8080")
	t.Setenv("ADMIN_ADDR", "127.0.0.1:9090")
	t.Setenv("DB_PATH", "/tmp/key-scanner-test.db")
	t.Setenv("ADMIN_ALLOWED_CIDRS", "127.0.0.0/8,10.0.0.0/8")
	t.Setenv("TRUSTED_PROXY_CIDRS", "127.0.0.0/8")
	t.Setenv("TLS_SCAN_PORTS", "443,8443")
	t.Setenv("SSH_SCAN_PORTS", "22")
	t.Setenv("SCAN_RATE_PER_HOUR", "20")
	t.Setenv("SCAN_MAX_CONCURRENT", "4")
	t.Setenv("WEBAUTHN_RPIDS", "")
	t.Setenv("WEBAUTHN_ORIGINS", "")

	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.AdminAddr != "127.0.0.1:9090" || cfg.PublicAddr != ":8080" {
		t.Fatalf("unexpected listeners: public=%s admin=%s", cfg.PublicAddr, cfg.AdminAddr)
	}
	if len(cfg.AdminAllowedCIDRs) != 2 || len(cfg.TLSPorts) != 2 {
		t.Fatalf("unexpected lists: %+v %+v", cfg.AdminAllowedCIDRs, cfg.TLSPorts)
	}
	if cfg.AdminPassword != "correct-horse-battery" {
		t.Fatal("password not loaded")
	}
	if cfg.ScanMaxConcurrent != 4 || cfg.ScanRatePerHour != 20 {
		t.Fatalf("unexpected scan limits: %d %d", cfg.ScanMaxConcurrent, cfg.ScanRatePerHour)
	}
}

func TestLoadRejectsShortPassword(t *testing.T) {
	t.Setenv("ADMIN_PASSWORD", "short")
	t.Setenv("ADMIN_PASSWORD_FILE", "")
	t.Setenv("WEBAUTHN_RPIDS", "")
	t.Setenv("WEBAUTHN_ORIGINS", "")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "ADMIN_PASSWORD") {
		t.Fatalf("expected password error, got %v", err)
	}
}

func TestLoadRejectsBadWebAuthnMapping(t *testing.T) {
	t.Setenv("ADMIN_PASSWORD", "correct-horse-battery")
	t.Setenv("ADMIN_PASSWORD_FILE", "")
	t.Setenv("ADMIN_ALLOWED_CIDRS", "127.0.0.0/8")
	t.Setenv("TRUSTED_PROXY_CIDRS", "127.0.0.0/8")
	t.Setenv("WEBAUTHN_RPIDS", "admin.example.com")
	t.Setenv("WEBAUTHN_ORIGINS", "https://other.example.com")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "does not belong") {
		t.Fatalf("expected WebAuthn mapping error, got %v", err)
	}
}

func TestLoadRejectsInvalidCIDR(t *testing.T) {
	t.Setenv("ADMIN_PASSWORD", "correct-horse-battery")
	t.Setenv("ADMIN_PASSWORD_FILE", "")
	t.Setenv("ADMIN_ALLOWED_CIDRS", "not-a-cidr")
	t.Setenv("TRUSTED_PROXY_CIDRS", "127.0.0.0/8")
	t.Setenv("WEBAUTHN_RPIDS", "")
	t.Setenv("WEBAUTHN_ORIGINS", "")
	if _, err := Load(); err == nil || !strings.Contains(strings.ToLower(err.Error()), "admin_allowed_cidrs") {
		t.Fatalf("expected CIDR error, got %v", err)
	}
}
