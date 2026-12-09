// Package domainfilter normalizes and matches admin-managed domain exclusions.
// Patterns are hostnames, not URLs or IP addresses. Exact patterns match the
// domain and every subdomain; "*.example.com" matches subdomains only.
package domainfilter

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"

	"golang.org/x/net/idna"
)

// NormalizePattern canonicalizes a user-entered domain exclusion.
func NormalizePattern(input string) (string, error) {
	raw := strings.ToLower(strings.TrimSpace(input))
	if raw == "" {
		return "", errors.New("enter a domain or *.domain pattern")
	}
	wildcard := false
	switch {
	case strings.HasPrefix(raw, "*."):
		wildcard = true
		raw = raw[2:]
	case strings.HasPrefix(raw, "."):
		raw = raw[1:]
	}
	raw = strings.TrimSuffix(raw, ".")
	if raw == "" {
		return "", errors.New("domain is empty")
	}
	if strings.ContainsAny(raw, " /\\:@?#[]*") {
		return "", errors.New("use a bare hostname such as example.com or *.example.com")
	}
	if _, err := netip.ParseAddr(raw); err == nil {
		return "", errors.New("IP addresses belong in the IP blocklist, not the domain list")
	}
	ascii, err := idna.Lookup.ToASCII(raw)
	if err != nil {
		return "", fmt.Errorf("invalid domain: %w", err)
	}
	if !validDomain(ascii) {
		return "", errors.New("domain contains invalid labels")
	}
	if wildcard {
		return "*." + ascii, nil
	}
	return ascii, nil
}

// NormalizeHost canonicalizes a scan target hostname for matching.
func NormalizeHost(host string) (string, error) {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if host == "" {
		return "", errors.New("hostname is empty")
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return "", errors.New("IP addresses are not domain names")
	}
	ascii, err := idna.Lookup.ToASCII(host)
	if err != nil {
		return "", fmt.Errorf("invalid hostname: %w", err)
	}
	if !validDomain(ascii) {
		return "", errors.New("hostname contains invalid labels")
	}
	return ascii, nil
}

// Matches reports whether a normalized host matches a normalized pattern.
func Matches(pattern, host string) bool {
	pattern = strings.ToLower(strings.TrimSuffix(pattern, "."))
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if pattern == "" || host == "" {
		return false
	}
	if strings.HasPrefix(pattern, "*.") {
		suffix := strings.TrimPrefix(pattern, "*.")
		return suffix != "" && host != suffix && strings.HasSuffix(host, "."+suffix)
	}
	return host == pattern || strings.HasSuffix(host, "."+pattern)
}

func validDomain(host string) bool {
	if host == "" || len(host) > 253 {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" || len(label) > 63 {
			return false
		}
		for i, r := range label {
			switch {
			case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			case r == '-' && i != 0 && i != len(label)-1:
			default:
				return false
			}
		}
	}
	return true
}
