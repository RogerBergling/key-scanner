package tlsscan

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/RogerBergling/key-scanner/internal/netguard"
)

// ProbeHTTP checks HTTP→HTTPS redirects, HSTS, security headers, and cookie
// flags. It never follows redirects off the requested host.
func ProbeHTTP(ctx context.Context, guard *netguard.Guard, target netguard.Target) *HTTPInfo {
	info := &HTTPInfo{Headers: map[string]string{}}

	// Port 80 is only meaningful for the default HTTPS port. For custom ports,
	// probe HTTPS directly.
	if target.Port == 443 {
		httpGuard := netguard.New([]int{80, 443}, 8*time.Second)
		httpGuard.Resolver = guard.Resolver
		httpGuard.AllowPrivate = guard.AllowPrivate
		httpResult, err := fetch(ctx, httpGuard, "http", target.Host, 80, target.Host, 8*time.Second)
		if err != nil {
			info.HTTPError = err.Error()
		} else {
			info.HTTPStatus = httpResult.status
			info.HTTPLocation = httpResult.header.Get("Location")
			if isHTTPSRedirect(httpResult.status, info.HTTPLocation, target.Host) {
				info.RedirectToHTTPS = true
			}
		}
	}

	httpsGuard := netguard.New([]int{target.Port}, 10*time.Second)
	httpsGuard.Resolver = guard.Resolver
	httpsGuard.AllowPrivate = guard.AllowPrivate
	httpsResult, err := fetch(ctx, httpsGuard, "https", target.Host, target.Port, target.Host, 10*time.Second)
	if err != nil {
		info.Error = err.Error()
		return info
	}
	info.HTTPSStatus = httpsResult.status
	info.FinalURL = httpsResult.finalURL
	if httpsResult.tlsState != nil {
		info.FinalURL = httpsResult.finalURL
	}
	if strings.HasPrefix(httpsResult.finalURL, "https://") && target.Port == 443 {
		info.RedirectToHTTPS = true
	}
	info.Server = httpsResult.header.Get("Server")
	info.PoweredBy = httpsResult.header.Get("X-Powered-By")
	info.HSTS = parseHSTS(httpsResult.header.Get("Strict-Transport-Security"))
	info.Cookies = parseCookies(httpsResult.header.Values("Set-Cookie"))

	selected := []string{
		"Strict-Transport-Security", "Content-Security-Policy", "Content-Security-Policy-Report-Only",
		"X-Frame-Options", "X-Content-Type-Options", "Referrer-Policy", "Permissions-Policy",
		"Cross-Origin-Opener-Policy", "Cross-Origin-Embedder-Policy", "Cross-Origin-Resource-Policy",
		"Server", "X-Powered-By", "Alt-Svc",
	}
	for _, h := range selected {
		if v := httpsResult.header.Get(h); v != "" {
			if len(v) > 2048 {
				v = v[:2048] + "…"
			}
			info.Headers[h] = v
		}
	}
	return info
}

type fetchResult struct {
	status   int
	header   http.Header
	finalURL string
	tlsState *tls.ConnectionState
}

func fetch(ctx context.Context, guard *netguard.Guard, scheme, host string, port int, sni string, timeout time.Duration) (*fetchResult, error) {
	tr := &http.Transport{
		Proxy:                  nil,
		DialContext:            guard.DialContext,
		ForceAttemptHTTP2:      true,
		MaxIdleConns:           1,
		MaxConnsPerHost:        1,
		MaxResponseHeaderBytes: 64 << 10,
		IdleConnTimeout:        5 * time.Second,
		TLSHandshakeTimeout:    8 * time.Second,
		ResponseHeaderTimeout:  8 * time.Second,
		// #nosec G402 -- this request only collects headers; certificates are
		// graded separately and no credentials or cookies are sent.
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: true, // certificates are graded separately
			ServerName:         sni,
			MinVersion:         tls.VersionTLS12,
			NextProtos:         []string{"h2", "http/1.1"},
		},
	}
	defer tr.CloseIdleConnections()

	client := &http.Client{
		Transport: tr,
		Timeout:   timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 3 {
				return fmt.Errorf("too many redirects")
			}
			if req.URL.Scheme != "http" && req.URL.Scheme != "https" {
				return fmt.Errorf("redirect to unsupported scheme")
			}
			if !strings.EqualFold(req.URL.Hostname(), host) {
				return fmt.Errorf("cross-host redirect to %s not followed", req.URL.Hostname())
			}
			return nil
		},
	}

	u := &url.URL{Scheme: scheme, Host: net.JoinHostPort(host, strconv.Itoa(port)), Path: "/"}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "key-scanner/1.0 (authorized TLS diagnostic)")
	req.Header.Set("Accept", "text/html,application/xhtml+xml;q=0.9,*/*;q=0.1")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64*1024))
	return &fetchResult{
		status:   resp.StatusCode,
		header:   resp.Header.Clone(),
		finalURL: resp.Request.URL.String(),
		tlsState: resp.TLS,
	}, nil
}

func parseHSTS(raw string) HSTSInfo {
	h := HSTSInfo{Present: strings.TrimSpace(raw) != "", Raw: raw}
	if !h.Present {
		return h
	}
	for _, part := range strings.Split(raw, ";") {
		part = strings.TrimSpace(part)
		lower := strings.ToLower(part)
		switch {
		case strings.HasPrefix(lower, "max-age="):
			if v, err := strconv.ParseInt(strings.TrimSpace(part[len("max-age="):]), 10, 64); err == nil && v >= 0 {
				h.MaxAge = v
			}
		case lower == "includesubdomains":
			h.IncludeSubDomain = true
		case lower == "preload":
			h.Preload = true
		}
	}
	return h
}

func parseCookies(lines []string) []CookieInfo {
	var out []CookieInfo
	for _, line := range lines {
		if line == "" {
			continue
		}
		parts := strings.Split(line, ";")
		name := strings.TrimSpace(strings.SplitN(parts[0], "=", 2)[0])
		if name == "" {
			continue
		}
		c := CookieInfo{Name: name}
		pathRoot := false
		domainSet := false
		for _, p := range parts[1:] {
			p = strings.TrimSpace(p)
			lower := strings.ToLower(p)
			switch {
			case strings.EqualFold(p, "secure"):
				c.Secure = true
			case strings.EqualFold(p, "httponly"):
				c.HTTPOnly = true
			case strings.HasPrefix(lower, "samesite="):
				c.SameSite = strings.TrimSpace(p[len("samesite="):])
			case strings.HasPrefix(lower, "path="):
				pathRoot = strings.TrimSpace(p[len("path="):]) == "/"
			case strings.HasPrefix(lower, "domain="):
				domainSet = true
			}
		}
		c.PrefixOK = true
		if strings.HasPrefix(name, "__Host-") {
			c.PrefixOK = c.Secure && pathRoot && !domainSet
		} else if strings.HasPrefix(name, "__Secure-") {
			c.PrefixOK = c.Secure
		}
		out = append(out, c)
	}
	return out
}

func isHTTPSRedirect(status int, location, host string) bool {
	switch status {
	case http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther, http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
	default:
		return false
	}
	u, err := url.Parse(location)
	if err != nil {
		return false
	}
	return u.Scheme == "https" && strings.EqualFold(u.Hostname(), host)
}
