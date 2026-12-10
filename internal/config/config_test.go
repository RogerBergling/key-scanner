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

func emailEnv(t *testing.T) {
	t.Helper()
	t.Setenv("ADMIN_PASSWORD", "correct-horse-battery")
	t.Setenv("ADMIN_PASSWORD_FILE", "")
	t.Setenv("ADMIN_ALLOWED_CIDRS", "127.0.0.0/8")
	t.Setenv("TRUSTED_PROXY_CIDRS", "127.0.0.0/8")
	t.Setenv("WEBAUTHN_RPIDS", "")
	t.Setenv("WEBAUTHN_ORIGINS", "")
}

func TestLoadEmailConfig(t *testing.T) {
	emailEnv(t)
	t.Setenv("EMAIL_ENABLED", "true")
	t.Setenv("SMTP_HOST", "smtp.example.com")
	t.Setenv("SMTP_PORT", "587")
	t.Setenv("SMTP_FROM", "key-scanner@example.com")
	t.Setenv("SMTP_TO", "security@example.com,ops@example.com")
	t.Setenv("SMTP_TLS", "starttls")
	t.Setenv("EMAIL_INCLUDE_JSON", "true")
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.EmailEnabled || cfg.SMTPHost != "smtp.example.com" || len(cfg.SMTPTo) != 2 {
		t.Fatalf("unexpected email config: %+v", cfg)
	}
	if !cfg.EmailIncludeJSON {
		t.Fatal("EMAIL_INCLUDE_JSON should default to true")
	}
}

func TestLoadRejectsEmailWithoutTLSWithCredentials(t *testing.T) {
	emailEnv(t)
	t.Setenv("EMAIL_ENABLED", "true")
	t.Setenv("SMTP_HOST", "smtp.example.com")
	t.Setenv("SMTP_FROM", "key-scanner@example.com")
	t.Setenv("SMTP_TO", "security@example.com")
	t.Setenv("SMTP_TLS", "none")
	t.Setenv("SMTP_USERNAME", "user")
	t.Setenv("SMTP_PASSWORD", "secret")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "SMTP_TLS=none") {
		t.Fatalf("expected insecure SMTP credentials rejection, got %v", err)
	}
}

func TestLoadRejectsBadEmailRecipient(t *testing.T) {
	emailEnv(t)
	t.Setenv("EMAIL_ENABLED", "true")
	t.Setenv("SMTP_HOST", "smtp.example.com")
	t.Setenv("SMTP_FROM", "key-scanner@example.com")
	t.Setenv("SMTP_TO", "not-an-address")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "SMTP_TO") {
		t.Fatalf("expected recipient validation error, got %v", err)
	}
}
