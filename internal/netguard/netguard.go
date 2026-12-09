// Package netguard provides SSRF-safe target parsing and outbound dialing for
// the public scanners. Every address a scan can reach is resolved once, checked
// against non-public ranges, and then dialed by literal IP so DNS rebinding
// cannot redirect the connection.
package netguard

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/idna"
)

// ErrTargetNotPermitted is intentionally generic. A public scan must never
// reveal whether a hostname resolved to a private address or which address it
// resolved to; that is internal network information.
var ErrTargetNotPermitted = errors.New("target is not permitted by the scanner policy")

var blockedPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("224.0.0.0/4"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("::/128"),
	netip.MustParsePrefix("::1/128"),
	netip.MustParsePrefix("64:ff9b::/96"),
	netip.MustParsePrefix("100::/64"),
	netip.MustParsePrefix("2001::/32"),
	netip.MustParsePrefix("2001:10::/28"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("3fff::/20"),
	netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("fc00::/7"),
	netip.MustParsePrefix("fec0::/10"),
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("ff00::/8"),
}

// Target is a parsed scan destination. Host is the verified hostname used for
// SNI and certificate validation; IPs are the exact public addresses that may
// be dialed.
type Target struct {
	Host     string
	Port     int
	IPs      []netip.Addr
	IsIP     bool
	Original string
}

// Address returns the host:port form used in reports.
func (t Target) Address() string {
	return net.JoinHostPort(t.Host, strconv.Itoa(t.Port))
}

// Guard enforces target and port policy for outbound scans.
type Guard struct {
	AllowedPorts map[int]struct{}
	Resolver     *net.Resolver
	Dialer       net.Dialer
	// CheckHost runs after hostname normalization and before DNS resolution.
	// It is used for the admin-managed domain exclusion list.
	CheckHost func(context.Context, string) error
	// AllowPrivate is only set by the authenticated admin scanner. It permits
	// RFC1918, ULA, and loopback addresses, while still rejecting link-local
	// metadata ranges, multicast, and other non-routable addresses.
	AllowPrivate bool
}

// New creates a guard. The timeout applies to each outbound connection.
func New(ports []int, timeout time.Duration) *Guard {
	m := make(map[int]struct{}, len(ports))
	for _, p := range ports {
		m[p] = struct{}{}
	}
	return &Guard{
		AllowedPorts: m,
		Resolver:     net.DefaultResolver,
		Dialer:       net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second},
	}
}

// WithPort returns a host:port target with the requested port, accepting a
// bare host, URL, host:port, or IPv6 literal. The port allowlist is still
// enforced later by ParseTarget.
func WithPort(raw string, port int) (string, error) {
	if port < 1 || port > 65535 {
		return "", errors.New("port must be between 1 and 65535")
	}
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", errors.New("enter a hostname or IP")
	}
	host, _, err := splitTarget(raw, port)
	if err != nil {
		return "", err
	}
	host = strings.TrimSuffix(host, ".")
	if host == "" {
		return "", errors.New("target hostname is empty")
	}
	if strings.ContainsAny(host, " \t\r\n/\\@?#") {
		return "", errors.New("target contains invalid characters")
	}
	if strings.Contains(host, "%") {
		return "", errors.New("IPv6 zone identifiers are not allowed")
	}
	if addr, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
		return net.JoinHostPort(addr.String(), strconv.Itoa(port)), nil
	}
	if strings.Contains(host, ":") {
		return "", errors.New("invalid hostname")
	}
	return net.JoinHostPort(host, strconv.Itoa(port)), nil
}

// ParseTarget validates raw input and resolves every address. The target is
// rejected if any resolved address is not global unicast outside the reserved
// ranges above, if the port is not allowed, or if userinfo/paths are abused.
func (g *Guard) ParseTarget(ctx context.Context, raw string, defaultPort int) (Target, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return Target{}, errors.New("enter a hostname or URL")
	}
	if len(raw) > 2048 {
		return Target{}, errors.New("target is too long")
	}

	host, port, err := splitTarget(raw, defaultPort)
	if err != nil {
		return Target{}, err
	}
	if _, ok := g.AllowedPorts[port]; !ok {
		return Target{}, fmt.Errorf("port %d is not allowed; allowed ports: %s", port, g.allowedList())
	}

	host = strings.TrimSuffix(host, ".")
	if host == "" {
		return Target{}, errors.New("target hostname is empty")
	}
	if strings.ContainsAny(host, " \t\r\n/%\\@?#") {
		return Target{}, errors.New("target contains invalid characters")
	}

	// Normalize IPv6 zone identifiers away: they are interface-local only and
	// must never be used for an outbound scan.
	if i := strings.IndexByte(host, '%'); i >= 0 {
		return Target{}, errors.New("IPv6 zone identifiers are not allowed")
	}

	t := Target{Host: host, Port: port, Original: raw}
	if addr, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
		if !g.allowedAddr(addr) {
			return Target{}, ErrTargetNotPermitted
		}
		t.Host = addr.String()
		t.IsIP = true
		t.IPs = []netip.Addr{addr.Unmap()}
		return t, nil
	}

	ascii, err := idna.Lookup.ToASCII(host)
	if err != nil {
		return Target{}, fmt.Errorf("invalid hostname: %w", err)
	}
	if len(ascii) > 253 {
		return Target{}, errors.New("hostname is too long")
	}
	if !validHostname(ascii) {
		return Target{}, errors.New("hostname contains invalid characters")
	}
	t.Host = ascii
	if g.CheckHost != nil {
		if err := g.CheckHost(ctx, ascii); err != nil {
			return Target{}, err
		}
	}

	lookupCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	addrs, err := g.Resolver.LookupNetIP(lookupCtx, "ip", ascii)
	if err != nil {
		return Target{}, fmt.Errorf("DNS lookup failed: %w", err)
	}
	seen := make(map[netip.Addr]struct{}, len(addrs))
	for _, addr := range addrs {
		addr = addr.Unmap()
		if !g.allowedAddr(addr) {
			return Target{}, ErrTargetNotPermitted
		}
		if _, ok := seen[addr]; ok {
			continue
		}
		seen[addr] = struct{}{}
		t.IPs = append(t.IPs, addr)
	}
	if len(t.IPs) == 0 {
		return Target{}, errors.New("hostname did not resolve to any address")
	}
	return t, nil
}

// DialIP dials one of the exact addresses that ParseTarget already vetted.
func (g *Guard) DialIP(ctx context.Context, ip netip.Addr, port int) (net.Conn, error) {
	if !g.allowedAddr(ip) {
		return nil, ErrTargetNotPermitted
	}
	return g.Dialer.DialContext(ctx, "tcp", net.JoinHostPort(ip.Unmap().String(), strconv.Itoa(port)))
}

// DialContext implements the net.Dialer signature for HTTP transports. It
// re-validates the hostname and dials a literal resolved address.
func (g *Guard) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if network != "tcp" && network != "tcp4" && network != "tcp6" {
		return nil, fmt.Errorf("network %q is not supported", network)
	}
	host, portText, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		return nil, err
	}
	if _, ok := g.AllowedPorts[port]; !ok {
		return nil, fmt.Errorf("port %d is not allowed", port)
	}

	var addrs []netip.Addr
	if addr, err := netip.ParseAddr(host); err == nil {
		if !g.allowedAddr(addr) {
			return nil, ErrTargetNotPermitted
		}
		addrs = []netip.Addr{addr.Unmap()}
	} else {
		lookupCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
		defer cancel()
		resolved, err := g.Resolver.LookupNetIP(lookupCtx, "ip", host)
		if err != nil {
			return nil, err
		}
		for _, addr := range resolved {
			addr = addr.Unmap()
			if !g.allowedAddr(addr) {
				return nil, ErrTargetNotPermitted
			}
			addrs = append(addrs, addr)
		}
	}
	if len(addrs) == 0 {
		return nil, errors.New("no addresses to dial")
	}
	var last error
	for _, addr := range addrs {
		conn, err := g.Dialer.DialContext(ctx, network, net.JoinHostPort(addr.String(), portText))
		if err == nil {
			return conn, nil
		}
		last = err
	}
	return nil, last
}

func (g *Guard) allowedAddr(addr netip.Addr) bool {
	addr = addr.Unmap()
	if g.AllowPrivate && (addr.IsPrivate() || addr.IsLoopback()) {
		return true
	}
	return Public(addr)
}

// Public reports whether an address is a globally routable unicast address
// outside the reserved and documentation ranges this service refuses to scan.
func Public(addr netip.Addr) bool {
	addr = addr.Unmap()
	if !addr.IsValid() || addr.IsUnspecified() || addr.IsLoopback() || addr.IsPrivate() ||
		addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() ||
		addr.IsInterfaceLocalMulticast() || addr.IsMulticast() {
		return false
	}
	if !addr.IsGlobalUnicast() {
		return false
	}
	for _, p := range blockedPrefixes {
		if p.Contains(addr) {
			return false
		}
	}
	return true
}

// ParseCIDRList parses admin blocklist entries. A bare IP becomes a host
// prefix.
func ParseCIDRList(values ...string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, v := range values {
		v = strings.TrimSpace(v)
		if v == "" {
			continue
		}
		if strings.Contains(v, "/") {
			p, err := netip.ParsePrefix(v)
			if err != nil {
				return nil, err
			}
			out = append(out, p.Masked())
			continue
		}
		a, err := netip.ParseAddr(v)
		if err != nil {
			return nil, err
		}
		out = append(out, netip.PrefixFrom(a, a.BitLen()))
	}
	return out, nil
}

func splitTarget(raw string, defaultPort int) (string, int, error) {
	if strings.Contains(raw, "://") {
		u, err := url.Parse(raw)
		if err != nil {
			return "", 0, fmt.Errorf("invalid URL: %w", err)
		}
		switch strings.ToLower(u.Scheme) {
		case "http", "https", "ssh":
		default:
			return "", 0, fmt.Errorf("unsupported scheme %q", u.Scheme)
		}
		if u.User != nil {
			return "", 0, errors.New("credentials in the target URL are not allowed")
		}
		if u.Hostname() == "" {
			return "", 0, errors.New("URL has no hostname")
		}
		port := defaultPort
		if p := u.Port(); p != "" {
			n, err := strconv.Atoi(p)
			if err != nil {
				return "", 0, errors.New("invalid port")
			}
			port = n
		}
		return u.Hostname(), port, nil
	}

	// Bare host, host:port, or [v6]:port.
	if strings.HasPrefix(raw, "[") {
		if host, portText, err := net.SplitHostPort(raw); err == nil {
			n, err := strconv.Atoi(portText)
			if err != nil {
				return "", 0, errors.New("invalid port")
			}
			return host, n, nil
		}
		return strings.Trim(raw, "[]"), defaultPort, nil
	}
	if strings.Count(raw, ":") == 1 {
		host, portText, _ := strings.Cut(raw, ":")
		if n, err := strconv.Atoi(portText); err == nil {
			return host, n, nil
		}
	}
	return raw, defaultPort, nil
}

func validHostname(host string) bool {
	if host == "" {
		return false
	}
	for _, label := range strings.Split(strings.TrimSuffix(host, "."), ".") {
		if label == "" || len(label) > 63 {
			return false
		}
		for i, r := range label {
			switch {
			case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
			case r == '-' && i != 0 && i != len(label)-1:
			default:
				return false
			}
		}
	}
	return true
}

func (g *Guard) allowedList() string {
	parts := make([]string, 0, len(g.AllowedPorts))
	for p := range g.AllowedPorts {
		parts = append(parts, strconv.Itoa(p))
	}
	return strings.Join(parts, ", ")
}
