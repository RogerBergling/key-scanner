// Package config loads and validates key-scanner's runtime configuration from
// the environment. Every setting has a safe default except the admin password.
package config

import (
	"fmt"
	"log/slog"
	"net/mail"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"
)

const defaultAllowedCIDRs = "127.0.0.0/8,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,::1/128,fc00::/7,fe80::/10"

// Config is the complete runtime configuration.
type Config struct {
	PublicAddr string
	AdminAddr  string
	DBPath     string

	AdminUser           string
	AdminPassword       string
	AdminAllowedCIDRs   []netip.Prefix
	AdminSessionTTL     time.Duration
	AdminCookieSecure   string
	AdminLoginMaxFailed int
	AdminLoginWindow    time.Duration

	WebAuthnRPIDs   []string
	WebAuthnRPName  string
	WebAuthnOrigins []string

	TrustProxy        bool
	TrustedProxyCIDRs []netip.Prefix

	TLSPorts             []int
	SSHPorts             []int
	SSHLiveEnabled       bool
	ScanTimeout          time.Duration
	ScanRatePerHour      int
	ScanMaxConcurrent    int
	RequestRatePerMinute int
	MaxBodyBytes         int64
	MaxAdminBody         int64

	CaptureHeaders bool
	CaptureCookies bool
	ClientContext  bool

	EmailEnabled       bool
	SMTPHost           string
	SMTPPort           int
	SMTPUsername       string
	SMTPPassword       string
	SMTPFrom           string
	SMTPTo             []string
	SMTPTLS            string
	SMTPHelo           string
	EmailSubjectPrefix string
	EmailIncludeJSON   bool
	EmailIncludeClient bool
	EmailOnError       bool
	EmailAdminBaseURL  string
	EmailTimeout       time.Duration

	RetentionDays     int
	MaxDBBytes        int64
	RetentionInterval time.Duration

	ReadHeaderTimeout time.Duration
	ReadTimeout       time.Duration
	WriteTimeout      time.Duration
	IdleTimeout       time.Duration
	ShutdownTimeout   time.Duration

	LogLevel slog.Level
}

// Load reads the environment, applies defaults, and validates the result.
func Load() (*Config, error) {
	c := &Config{
		PublicAddr: env("PUBLIC_ADDR", ":8080"),
		AdminAddr:  env("ADMIN_ADDR", "127.0.0.1:9090"),
		DBPath:     env("DB_PATH", "./data/key-scanner.db"),

		AdminUser:           env("ADMIN_USER", "admin"),
		AdminPassword:       env("ADMIN_PASSWORD", ""),
		AdminSessionTTL:     duration("ADMIN_SESSION_TTL", 12*time.Hour),
		AdminCookieSecure:   strings.ToLower(env("ADMIN_COOKIE_SECURE", "auto")),
		AdminLoginMaxFailed: integer("ADMIN_LOGIN_MAX_FAILURES", 10),
		AdminLoginWindow:    duration("ADMIN_LOGIN_WINDOW", 15*time.Minute),

		WebAuthnRPIDs:   csv(env("WEBAUTHN_RPIDS", "")),
		WebAuthnRPName:  env("WEBAUTHN_RP_NAME", "key-scanner admin"),
		WebAuthnOrigins: csv(env("WEBAUTHN_ORIGINS", "")),

		TrustProxy: boolean("TRUST_PROXY", false),

		TLSPorts:             intCSV(env("TLS_SCAN_PORTS", "443,8443")),
		SSHPorts:             intCSV(env("SSH_SCAN_PORTS", "22,2222")),
		SSHLiveEnabled:       boolean("SSH_LIVE_ENABLED", true),
		ScanTimeout:          duration("SCAN_TIMEOUT", 30*time.Second),
		ScanRatePerHour:      integer("SCAN_RATE_PER_HOUR", 20),
		ScanMaxConcurrent:    integer("SCAN_MAX_CONCURRENT", 4),
		RequestRatePerMinute: integer("PUBLIC_RATE_PER_MINUTE", 240),
		MaxBodyBytes:         int64(integer("MAX_BODY_BYTES", 2097152)),
		MaxAdminBody:         int64(integer("MAX_ADMIN_BODY_BYTES", 1048576)),

		CaptureHeaders: boolean("CLIENT_CAPTURE_HEADERS", true),
		CaptureCookies: boolean("CLIENT_CAPTURE_COOKIES", false),
		ClientContext:  boolean("CLIENT_CONTEXT_ENABLED", true),

		EmailEnabled:       boolean("EMAIL_ENABLED", false),
		SMTPHost:           env("SMTP_HOST", ""),
		SMTPPort:           integer("SMTP_PORT", 587),
		SMTPUsername:       env("SMTP_USERNAME", ""),
		SMTPPassword:       env("SMTP_PASSWORD", ""),
		SMTPFrom:           env("SMTP_FROM", ""),
		SMTPTo:             csv(env("SMTP_TO", "")),
		SMTPTLS:            strings.ToLower(env("SMTP_TLS", "starttls")),
		SMTPHelo:           env("SMTP_HELO", "localhost"),
		EmailSubjectPrefix: env("EMAIL_SUBJECT_PREFIX", "[key-scanner]"),
		EmailIncludeJSON:   boolean("EMAIL_INCLUDE_JSON", true),
		EmailIncludeClient: boolean("EMAIL_INCLUDE_CLIENT", false),
		EmailOnError:       boolean("EMAIL_ON_ERROR", false),
		EmailAdminBaseURL:  strings.TrimRight(env("EMAIL_ADMIN_BASE_URL", ""), "/"),
		EmailTimeout:       duration("EMAIL_TIMEOUT", 15*time.Second),

		RetentionDays:     integer("RETENTION_DAYS", 30),
		MaxDBBytes:        int64(integer("MAX_DB_MB", 1024)) * 1024 * 1024,
		RetentionInterval: duration("RETENTION_INTERVAL", 10*time.Minute),

		ReadHeaderTimeout: duration("READ_HEADER_TIMEOUT", 10*time.Second),
		ReadTimeout:       duration("READ_TIMEOUT", 120*time.Second),
		WriteTimeout:      duration("WRITE_TIMEOUT", 120*time.Second),
		IdleTimeout:       duration("IDLE_TIMEOUT", 120*time.Second),
		ShutdownTimeout:   duration("SHUTDOWN_TIMEOUT", 20*time.Second),

		LogLevel: logLevel(env("LOG_LEVEL", "info")),
	}

	if file := os.Getenv("ADMIN_PASSWORD_FILE"); file != "" && c.AdminPassword == "" {
		// #nosec G304 G703 -- operator-controlled secret path, not request input.
		b, err := os.ReadFile(file)
		if err != nil {
			return nil, fmt.Errorf("read ADMIN_PASSWORD_FILE: %w", err)
		}
		c.AdminPassword = strings.TrimSpace(string(b))
	}
	if len(c.AdminPassword) < 12 {
		return nil, fmt.Errorf("ADMIN_PASSWORD is required and must be at least 12 characters")
	}
	if c.AdminUser == "" {
		return nil, fmt.Errorf("ADMIN_USER must not be empty")
	}
	if c.PublicAddr == c.AdminAddr {
		return nil, fmt.Errorf("PUBLIC_ADDR and ADMIN_ADDR must be different listeners")
	}
	if c.AdminCookieSecure != "auto" && c.AdminCookieSecure != "true" && c.AdminCookieSecure != "false" {
		return nil, fmt.Errorf("ADMIN_COOKIE_SECURE must be auto, true, or false")
	}
	if len(c.TLSPorts) == 0 {
		return nil, fmt.Errorf("TLS_SCAN_PORTS must contain at least one port")
	}
	if len(c.SSHPorts) == 0 {
		return nil, fmt.Errorf("SSH_SCAN_PORTS must contain at least one port")
	}
	for _, p := range append(append([]int{}, c.TLSPorts...), c.SSHPorts...) {
		if p < 1 || p > 65535 {
			return nil, fmt.Errorf("scan port %d is outside 1-65535", p)
		}
	}
	if c.ScanRatePerHour < 1 || c.ScanRatePerHour > 10000 {
		return nil, fmt.Errorf("SCAN_RATE_PER_HOUR must be between 1 and 10000")
	}
	if c.ScanMaxConcurrent < 1 || c.ScanMaxConcurrent > 64 {
		return nil, fmt.Errorf("SCAN_MAX_CONCURRENT must be between 1 and 64")
	}
	if c.RequestRatePerMinute < 1 || c.RequestRatePerMinute > 10000 {
		return nil, fmt.Errorf("PUBLIC_RATE_PER_MINUTE must be between 1 and 10000")
	}
	if c.RetentionDays < 0 || c.MaxDBBytes < 0 {
		return nil, fmt.Errorf("retention limits must not be negative")
	}

	var err error
	c.AdminAllowedCIDRs, err = cidrs(env("ADMIN_ALLOWED_CIDRS", defaultAllowedCIDRs))
	if err != nil {
		return nil, fmt.Errorf("ADMIN_ALLOWED_CIDRS: %w", err)
	}
	c.TrustedProxyCIDRs, err = cidrs(env("TRUSTED_PROXY_CIDRS", defaultAllowedCIDRs))
	if err != nil {
		return nil, fmt.Errorf("TRUSTED_PROXY_CIDRS: %w", err)
	}

	if c.EmailEnabled {
		if strings.TrimSpace(c.SMTPHost) == "" {
			return nil, fmt.Errorf("SMTP_HOST is required when EMAIL_ENABLED=true")
		}
		if c.SMTPPort < 1 || c.SMTPPort > 65535 {
			return nil, fmt.Errorf("SMTP_PORT must be between 1 and 65535")
		}
		switch c.SMTPTLS {
		case "starttls", "tls", "none":
		default:
			return nil, fmt.Errorf("SMTP_TLS must be starttls, tls, or none")
		}
		if c.SMTPTLS == "none" && (c.SMTPUsername != "" || c.SMTPPassword != "") {
			return nil, fmt.Errorf("SMTP_TLS=none cannot be used with SMTP credentials")
		}
		if _, err := mail.ParseAddress(strings.TrimSpace(c.SMTPFrom)); err != nil {
			return nil, fmt.Errorf("SMTP_FROM: %w", err)
		}
		if len(c.SMTPTo) == 0 {
			return nil, fmt.Errorf("SMTP_TO must contain at least one address")
		}
		for _, raw := range c.SMTPTo {
			if _, err := mail.ParseAddress(strings.TrimSpace(raw)); err != nil {
				return nil, fmt.Errorf("SMTP_TO entry %q: %w", raw, err)
			}
		}
		if c.EmailTimeout <= 0 {
			return nil, fmt.Errorf("EMAIL_TIMEOUT must be positive")
		}
		if c.EmailAdminBaseURL != "" && !strings.HasPrefix(c.EmailAdminBaseURL, "http://") && !strings.HasPrefix(c.EmailAdminBaseURL, "https://") {
			return nil, fmt.Errorf("EMAIL_ADMIN_BASE_URL must start with http:// or https://")
		}
	}
	if len(c.WebAuthnRPIDs) != 0 || len(c.WebAuthnOrigins) != 0 {
		if len(c.WebAuthnRPIDs) == 0 || len(c.WebAuthnOrigins) == 0 {
			return nil, fmt.Errorf("WEBAUTHN_RPIDS and WEBAUTHN_ORIGINS must be set together")
		}
		for _, rp := range c.WebAuthnRPIDs {
			if strings.ContainsAny(rp, ":/ ") {
				return nil, fmt.Errorf("WEBAUTHN_RPIDS entry %q must be a bare hostname", rp)
			}
			if _, err := netip.ParseAddr(rp); err == nil {
				return nil, fmt.Errorf("WEBAUTHN_RPIDS entry %q must be a domain name, not an IP address", rp)
			}
		}
		for _, origin := range c.WebAuthnOrigins {
			if !strings.HasPrefix(origin, "https://") && !strings.HasPrefix(origin, "http://localhost") && !strings.HasPrefix(origin, "http://127.0.0.1") {
				return nil, fmt.Errorf("WEBAUTHN_ORIGINS entry %q must be an https origin (localhost may use http)", origin)
			}
			matched := false
			for _, rp := range c.WebAuthnRPIDs {
				if originMatchesRP(origin, rp) {
					matched = true
					break
				}
			}
			if !matched {
				return nil, fmt.Errorf("WEBAUTHN_ORIGINS entry %q does not belong to any WEBAUTHN_RPIDS entry", origin)
			}
		}
	}

	return c, nil
}

func originMatchesRP(origin, rp string) bool {
	rest := strings.TrimPrefix(strings.TrimPrefix(origin, "https://"), "http://")
	host := rest
	if i := strings.IndexByte(host, '/'); i >= 0 {
		host = host[:i]
	}
	if h, _, ok := strings.Cut(host, ":"); ok {
		host = h
	}
	host = strings.TrimPrefix(host, "[")
	host = strings.TrimSuffix(host, "]")
	return strings.EqualFold(host, rp)
}

func env(key, def string) string {
	if v, ok := os.LookupEnv(key); ok {
		return strings.TrimSpace(v)
	}
	return def
}

func csv(v string) []string {
	if strings.TrimSpace(v) == "" {
		return nil
	}
	parts := strings.Split(v, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func intCSV(v string) []int {
	parts := csv(v)
	out := make([]int, 0, len(parts))
	for _, p := range parts {
		n, err := strconv.Atoi(p)
		if err == nil {
			out = append(out, n)
		}
	}
	return out
}

func boolean(key string, def bool) bool {
	v := strings.ToLower(env(key, ""))
	if v == "" {
		return def
	}
	return v == "1" || v == "true" || v == "yes" || v == "on"
}

func integer(key string, def int) int {
	v := env(key, "")
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return def
	}
	return n
}

func duration(key string, def time.Duration) time.Duration {
	v := env(key, "")
	if v == "" {
		return def
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		return def
	}
	return d
}

func cidrs(v string) ([]netip.Prefix, error) {
	parts := csv(v)
	out := make([]netip.Prefix, 0, len(parts))
	for _, p := range parts {
		if !strings.Contains(p, "/") {
			addr, err := netip.ParseAddr(p)
			if err != nil {
				return nil, fmt.Errorf("invalid address %q: %w", p, err)
			}
			out = append(out, netip.PrefixFrom(addr, addr.BitLen()))
			continue
		}
		prefix, err := netip.ParsePrefix(p)
		if err != nil {
			return nil, fmt.Errorf("invalid prefix %q: %w", p, err)
		}
		out = append(out, prefix.Masked())
	}
	return out, nil
}

func logLevel(v string) slog.Level {
	switch strings.ToLower(v) {
	case "debug":
		return slog.LevelDebug
	case "warn":
		return slog.LevelWarn
	case "error":
		return slog.LevelError
	default:
		return slog.LevelInfo
	}
}
