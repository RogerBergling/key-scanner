package netguard

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestPublicAddressPolicy(t *testing.T) {
	tests := []struct {
		addr string
		want bool
	}{
		{"8.8.8.8", true},
		{"1.1.1.1", true},
		{"2606:4700:4700::1111", true},
		{"127.0.0.1", false},
		{"10.0.0.1", false},
		{"172.16.0.1", false},
		{"192.168.1.1", false},
		{"169.254.169.254", false},
		{"100.64.0.1", false},
		{"192.0.2.1", false},
		{"198.51.100.1", false},
		{"203.0.113.1", false},
		{"0.0.0.0", false},
		{"224.0.0.1", false},
		{"::1", false},
		{"fc00::1", false},
		{"fe80::1", false},
		{"2001:db8::1", false},
		{"::ffff:127.0.0.1", false},
	}
	for _, tc := range tests {
		addr, err := netip.ParseAddr(tc.addr)
		if err != nil {
			t.Fatalf("parse %s: %v", tc.addr, err)
		}
		if got := Public(addr); got != tc.want {
			t.Errorf("Public(%s) = %v, want %v", tc.addr, got, tc.want)
		}
	}
}

func TestParseTargetRejectsPrivateAndBadPorts(t *testing.T) {
	g := New([]int{443, 8443}, 5*time.Second)
	ctx := context.Background()

	for _, raw := range []string{
		"127.0.0.1",
		"http://127.0.0.1/",
		"http://[::1]/",
		"169.254.169.254",
		"http://user:pass@example.com/",
		"http://example.com:22/",
		"https://example.com:9999/",
		"",
	} {
		if _, err := g.ParseTarget(ctx, raw, 443); err == nil {
			t.Errorf("ParseTarget(%q) unexpectedly succeeded", raw)
		}
	}

	target, err := g.ParseTarget(ctx, "8.8.8.8", 443)
	if err != nil {
		t.Fatalf("public IP should parse: %v", err)
	}
	if target.Port != 443 || !target.IsIP || target.Host != "8.8.8.8" {
		t.Fatalf("unexpected target: %+v", target)
	}

	target, err = g.ParseTarget(ctx, "https://8.8.8.8:8443/path", 443)
	if err != nil {
		t.Fatalf("public URL should parse: %v", err)
	}
	if target.Port != 8443 || !target.IsIP {
		t.Fatalf("unexpected target: %+v", target)
	}
}

func TestDialIPRejectsPrivate(t *testing.T) {
	g := New([]int{443}, time.Second)
	addr, _ := netip.ParseAddr("127.0.0.1")
	_, err := g.DialIP(context.Background(), addr, 443)
	if !errors.Is(err, ErrTargetNotPermitted) {
		t.Fatalf("expected generic target refusal, got %v", err)
	}
}

func TestPrivateTargetErrorDoesNotLeakAddress(t *testing.T) {
	g := New([]int{443}, 5*time.Second)
	for _, raw := range []string{"192.168.10.11", "http://192.168.10.11/", "127.0.0.1"} {
		_, err := g.ParseTarget(context.Background(), raw, 443)
		if err == nil {
			t.Fatalf("ParseTarget(%q) unexpectedly succeeded", raw)
		}
		if strings.Contains(err.Error(), "192.168") || strings.Contains(err.Error(), "127.0.0.1") {
			t.Fatalf("private address leaked in error for %q: %v", raw, err)
		}
		if !errors.Is(err, ErrTargetNotPermitted) {
			t.Fatalf("expected ErrTargetNotPermitted for %q, got %v", raw, err)
		}
	}
}

func TestParseCIDRList(t *testing.T) {
	prefixes, err := ParseCIDRList("203.0.113.9", "10.0.0.0/8")
	if err != nil {
		t.Fatal(err)
	}
	if len(prefixes) != 2 || prefixes[0].String() != "203.0.113.9/32" || prefixes[1].String() != "10.0.0.0/8" {
		t.Fatalf("unexpected prefixes: %v", prefixes)
	}
	if _, err := ParseCIDRList("not-an-ip"); err == nil {
		t.Fatal("expected invalid input error")
	}
}

func TestWithPort(t *testing.T) {
	cases := []struct {
		raw  string
		port int
		want string
	}{
		{"example.com", 2222, "example.com:2222"},
		{"https://example.com/path", 8443, "example.com:8443"},
		{"example.com:22", 2222, "example.com:2222"},
		{"2001:db8::1", 22, "[2001:db8::1]:22"},
		{"[2001:db8::1]:22", 2222, "[2001:db8::1]:2222"},
	}
	for _, tc := range cases {
		got, err := WithPort(tc.raw, tc.port)
		if err != nil || got != tc.want {
			t.Errorf("WithPort(%q,%d) = %q, %v; want %q", tc.raw, tc.port, got, err, tc.want)
		}
	}
	for _, tc := range []struct {
		raw  string
		port int
	}{
		{"example.com", 0},
		{"example.com", 70000},
		{"https://user@example.com", 22},
		{"example.com:bad", 22},
		{"", 22},
	} {
		if got, err := WithPort(tc.raw, tc.port); err == nil {
			t.Errorf("WithPort(%q,%d) unexpectedly succeeded: %q", tc.raw, tc.port, got)
		}
	}
}

func TestAllowPrivateOnlyWhenExplicitlyEnabled(t *testing.T) {
	g := New([]int{443}, 5*time.Second)
	for _, raw := range []string{"127.0.0.1", "192.168.10.11", "10.0.0.5", "::1"} {
		if _, err := g.ParseTarget(context.Background(), raw, 443); err == nil {
			t.Fatalf("public guard unexpectedly allowed %s", raw)
		}
	}
	g.AllowPrivate = true
	for _, raw := range []string{"127.0.0.1", "192.168.10.11", "10.0.0.5", "::1"} {
		target, err := g.ParseTarget(context.Background(), raw, 443)
		if err != nil {
			t.Fatalf("admin guard should allow %s: %v", raw, err)
		}
		if len(target.IPs) != 1 {
			t.Fatalf("unexpected target for %s: %+v", raw, target)
		}
	}
	// Metadata/link-local ranges stay blocked even for the admin guard.
	if _, err := g.ParseTarget(context.Background(), "169.254.169.254", 443); err == nil {
		t.Fatal("admin guard must not allow link-local metadata")
	}
}
