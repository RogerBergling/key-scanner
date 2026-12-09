package tlsscan

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/RogerBergling/key-scanner/internal/model"
	"github.com/RogerBergling/key-scanner/internal/netguard"
	"golang.org/x/crypto/ocsp"
)

// deepGroups is deliberately explicit so the report can distinguish classical
// curves from the hybrid ML-KEM groups.
var deepGroups = []tls.CurveID{
	tls.X25519MLKEM768,
	tls.SecP256r1MLKEM768,
	tls.SecP384r1MLKEM1024,
	tls.MLKEM1024,
	tls.X25519,
	tls.CurveP256,
	tls.CurveP384,
	tls.CurveP521,
}

func deepScan(ctx context.Context, guard *netguard.Guard, target netguard.Target, ip netip.Addr, base *tls.ConnectionState, ciphers []CipherInfo, certs []*x509.Certificate) *DeepInfo {
	start := time.Now()
	d := &DeepInfo{}
	scanTarget := target
	if ip.IsValid() {
		// Stay on the address that produced the base handshake so every deep
		// probe measures the same endpoint.
		scanTarget.IPs = []netip.Addr{ip}
	}

	var n int
	d.Groups, n = probeGroups(ctx, guard, scanTarget)
	d.Probes += n

	d.ALPN, n = probeALPN(ctx, guard, scanTarget, base.Version)
	d.Probes += n

	d.CipherPreference, n = probeCipherPreference(ctx, guard, scanTarget, ciphers)
	d.Probes += n

	d.Clients, n = probeClients(ctx, guard, scanTarget)
	d.Probes += n

	d.Revocation, n = checkRevocation(ctx, guard, certs)
	d.Probes += n

	d.DurationMS = time.Since(start).Milliseconds()
	return d
}

type groupProbe struct {
	group      tls.CurveID
	version    uint16
	ok         bool
	negotiated string
	err        string
}

func probeGroups(ctx context.Context, guard *netguard.Guard, target netguard.Target) ([]GroupInfo, int) {
	type job struct {
		group   tls.CurveID
		version uint16
	}
	jobs := make(chan job)
	out := make(chan groupProbe, len(deepGroups)*2)
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobs {
				cfg := &tls.Config{
					InsecureSkipVerify: true, // chain is verified separately
					MinVersion:         j.version,
					MaxVersion:         j.version,
					CurvePreferences:   []tls.CurveID{j.group},
					NextProtos:         []string{"h2", "http/1.1"},
				}
				probeCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
				state, _, err := handshakeConfigAny(probeCtx, guard, target, cfg)
				cancel()
				p := groupProbe{group: j.group, version: j.version}
				if err != nil {
					p.err = cleanTLSError(err)
				} else if state.CurveID != j.group {
					p.err = "server negotiated " + state.CurveID.String()
				} else {
					p.ok = true
					p.negotiated = state.CurveID.String()
				}
				out <- p
			}
		}()
	}
	count := len(deepGroups)
	for _, g := range deepGroups {
		if pq, _ := groupMeta(g); !pq {
			count++
		}
	}
	go func() {
		for _, g := range deepGroups {
			jobs <- job{group: g, version: tls.VersionTLS13}
			if pq, _ := groupMeta(g); !pq {
				jobs <- job{group: g, version: tls.VersionTLS12}
			}
		}
		close(jobs)
		wg.Wait()
		close(out)
	}()

	results := map[string]groupProbe{}
	for p := range out {
		results[fmt.Sprintf("%d/%d", p.group, p.version)] = p
	}

	list := make([]GroupInfo, 0, len(deepGroups))
	for _, g := range deepGroups {
		pq, hybrid := groupMeta(g)
		info := GroupInfo{Name: g.String(), PostQuantum: pq, Hybrid: hybrid}
		p13 := results[fmt.Sprintf("%d/%d", g, uint16(tls.VersionTLS13))]
		if p13.ok {
			info.TLS13 = true
			info.Negotiated13 = p13.negotiated
		}
		p12 := results[fmt.Sprintf("%d/%d", g, uint16(tls.VersionTLS12))]
		if p12.ok {
			info.TLS12 = true
			info.Negotiated12 = p12.negotiated
		}
		if !info.TLS13 && !info.TLS12 {
			switch {
			case p13.err != "":
				info.Error = p13.err
			case p12.err != "":
				info.Error = p12.err
			}
		}
		list = append(list, info)
	}
	sort.SliceStable(list, func(i, j int) bool {
		if list[i].PostQuantum != list[j].PostQuantum {
			return list[i].PostQuantum
		}
		if list[i].Hybrid != list[j].Hybrid {
			return list[i].Hybrid
		}
		return list[i].Name < list[j].Name
	})
	return list, count
}

func groupMeta(id tls.CurveID) (postQuantum, hybrid bool) {
	switch id {
	case tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024:
		return true, true
	case tls.MLKEM1024:
		return true, false
	default:
		return false, false
	}
}

func probeALPN(ctx context.Context, guard *netguard.Guard, target netguard.Target, version uint16) ([]ALPNInfo, int) {
	if version == 0 {
		version = tls.VersionTLS12
	}
	offers := [][]string{
		{"h2", "http/1.1"},
		{"http/1.1"},
		{"h2"},
		{},
	}
	out := make([]ALPNInfo, 0, len(offers))
	for _, offer := range offers {
		info := ALPNInfo{Offered: append([]string(nil), offer...)}
		cfg := &tls.Config{
			InsecureSkipVerify: true,
			MinVersion:         version,
			MaxVersion:         version,
			NextProtos:         offer,
		}
		probeCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
		state, _, err := handshakeConfigAny(probeCtx, guard, target, cfg)
		cancel()
		if err != nil {
			info.Error = cleanTLSError(err)
		} else {
			info.Negotiated = state.NegotiatedProtocol
			info.Supported = info.Negotiated != "" || len(offer) == 0
			if len(offer) > 0 && info.Negotiated == "" {
				info.Error = "server completed the handshake without selecting an offered protocol"
			}
		}
		out = append(out, info)
	}
	return out, len(offers)
}

func probeCipherPreference(ctx context.Context, guard *netguard.Guard, target netguard.Target, ciphers []CipherInfo) (*CipherPreferenceInfo, int) {
	var supported []CipherInfo
	for _, c := range ciphers {
		if c.Supported {
			supported = append(supported, c)
		}
	}
	info := &CipherPreferenceInfo{}
	if len(supported) < 2 {
		info.Error = "fewer than two TLS 1.2 cipher suites were accepted"
		return info, 0
	}
	if len(supported) > 8 {
		supported = supported[:8]
	}

	type pair struct {
		a CipherInfo
		b CipherInfo
	}
	var pairs []pair
	for i := 0; i < len(supported); i++ {
		for j := i + 1; j < len(supported); j++ {
			pairs = append(pairs, pair{a: supported[i], b: supported[j]})
		}
	}

	type result struct {
		first  string
		second string
		err    error
	}
	jobs := make(chan pair)
	results := make(chan result, len(pairs))
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for p := range jobs {
				first, second, err := probeCipherOrderPair(ctx, guard, target, p.a.ID, p.b.ID)
				results <- result{first: first, second: second, err: err}
			}
		}()
	}
	go func() {
		for _, p := range pairs {
			jobs <- p
		}
		close(jobs)
		wg.Wait()
		close(results)
	}()

	wins := map[string]int{}
	clientOrder := 0
	tested := 0
	var firstErr error
	for r := range results {
		if r.err != nil {
			if firstErr == nil {
				firstErr = r.err
			}
			continue
		}
		tested++
		if r.first == r.second {
			wins[r.first]++
		} else {
			clientOrder++
		}
	}
	info.PairsTested = tested
	info.ServerPreference = tested > 0 && clientOrder == 0
	if tested == 0 && firstErr != nil {
		info.Error = cleanTLSError(firstErr)
	}
	if info.ServerPreference {
		names := make([]string, 0, len(supported))
		for _, c := range supported {
			names = append(names, c.Name)
		}
		sort.SliceStable(names, func(i, j int) bool {
			if wins[names[i]] != wins[names[j]] {
				return wins[names[i]] > wins[names[j]]
			}
			return names[i] < names[j]
		})
		info.Order = names
	}
	return info, len(pairs) * 2
}

func probeCipherOrderPair(ctx context.Context, guard *netguard.Guard, target netguard.Target, a, b uint16) (string, string, error) {
	probe := func(suites []uint16) (string, error) {
		cfg := &tls.Config{
			InsecureSkipVerify: true,
			MinVersion:         tls.VersionTLS12,
			MaxVersion:         tls.VersionTLS12,
			CipherSuites:       suites,
			NextProtos:         []string{"h2", "http/1.1"},
		}
		probeCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
		state, _, err := handshakeConfigAny(probeCtx, guard, target, cfg)
		cancel()
		if err != nil {
			return "", err
		}
		return tls.CipherSuiteName(state.CipherSuite), nil
	}
	first, err := probe([]uint16{a, b})
	if err != nil {
		return "", "", err
	}
	second, err := probe([]uint16{b, a})
	if err != nil {
		return "", "", err
	}
	return first, second, nil
}

type clientProfile struct {
	name        string
	description string
	minVersion  uint16
	maxVersion  uint16
	suites      []uint16
	curves      []tls.CurveID
}

func probeClients(ctx context.Context, guard *netguard.Guard, target netguard.Target) ([]ClientProfileInfo, int) {
	profiles := deepClientProfiles()
	out := make([]ClientProfileInfo, 0, len(profiles))
	for _, p := range profiles {
		info := ClientProfileInfo{Name: p.name, Description: p.description}
		cfg := &tls.Config{
			InsecureSkipVerify: true,
			MinVersion:         p.minVersion,
			MaxVersion:         p.maxVersion,
			CipherSuites:       p.suites,
			CurvePreferences:   p.curves,
			NextProtos:         []string{"h2", "http/1.1"},
		}
		probeCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
		state, _, err := handshakeConfigAny(probeCtx, guard, target, cfg)
		cancel()
		if err != nil {
			info.Error = cleanTLSError(err)
		} else {
			info.Supported = true
			info.Version = tlsVersionName(state.Version)
			info.Cipher = tls.CipherSuiteName(state.CipherSuite)
		}
		out = append(out, info)
	}
	return out, len(profiles)
}

func deepClientProfiles() []clientProfile {
	return []clientProfile{
		{
			name:        "modern-tls13",
			description: "Modern TLS 1.3 client with hybrid key exchange when available",
			minVersion:  tls.VersionTLS13,
			maxVersion:  tls.VersionTLS13,
		},
		{
			name:        "modern-tls12",
			description: "TLS 1.2 ECDHE + AES-GCM/ChaCha20 client",
			minVersion:  tls.VersionTLS12,
			maxVersion:  tls.VersionTLS12,
			suites: cipherIDs(
				"TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
				"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
				"TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
				"TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
				"TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
				"TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
			),
			curves: []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384},
		},
		{
			name:        "compat-tls12",
			description: "TLS 1.2 ECDHE + CBC client for older appliances",
			minVersion:  tls.VersionTLS12,
			maxVersion:  tls.VersionTLS12,
			suites: cipherIDs(
				"TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA",
				"TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
				"TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA",
				"TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
			),
			curves: []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384},
		},
		{
			name:        "legacy-rsa",
			description: "TLS 1.2 RSA key exchange client with no ECDHE",
			minVersion:  tls.VersionTLS12,
			maxVersion:  tls.VersionTLS12,
			suites: cipherIDs(
				"TLS_RSA_WITH_AES_128_GCM_SHA256",
				"TLS_RSA_WITH_AES_256_GCM_SHA384",
				"TLS_RSA_WITH_AES_128_CBC_SHA",
				"TLS_RSA_WITH_AES_256_CBC_SHA",
			),
		},
		{
			name:        "legacy-tls10",
			description: "TLS 1.0 legacy client",
			minVersion:  tls.VersionTLS10,
			maxVersion:  tls.VersionTLS10,
			suites: cipherIDs(
				"TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
				"TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA",
				"TLS_RSA_WITH_AES_128_CBC_SHA",
				"TLS_RSA_WITH_AES_256_CBC_SHA",
			),
		},
		{
			name:        "hybrid-pq-only",
			description: "TLS 1.3 client restricted to hybrid post-quantum groups",
			minVersion:  tls.VersionTLS13,
			maxVersion:  tls.VersionTLS13,
			curves:      []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024},
		},
	}
}

func cipherIDs(names ...string) []uint16 {
	known := map[string]uint16{}
	for _, s := range append(tls.CipherSuites(), tls.InsecureCipherSuites()...) {
		known[s.Name] = s.ID
	}
	out := make([]uint16, 0, len(names))
	for _, name := range names {
		if id, ok := known[name]; ok {
			out = append(out, id)
		}
	}
	return out
}

func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS13:
		return "TLS 1.3"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS10:
		return "TLS 1.0"
	default:
		return fmt.Sprintf("0x%04x", v)
	}
}

func checkRevocation(ctx context.Context, guard *netguard.Guard, certs []*x509.Certificate) (*RevocationInfo, int) {
	if len(certs) == 0 {
		return nil, 0
	}
	leaf := certs[0]
	var issuer *x509.Certificate
	if len(certs) > 1 {
		issuer = certs[1]
	}
	info := &RevocationInfo{}
	revGuard := netguard.New([]int{80, 443}, 12*time.Second)
	if guard != nil {
		revGuard.Resolver = guard.Resolver
		revGuard.CheckHost = guard.CheckHost
	}
	probes := 0
	if len(leaf.OCSPServer) > 0 {
		probes++
		info.OCSP = checkOCSP(ctx, revGuard, leaf, issuer)
		info.Checked = true
	}
	if len(leaf.CRLDistributionPoints) > 0 {
		probes++
		info.CRL = checkCRL(ctx, revGuard, leaf, issuer)
		info.Checked = true
	}
	if !info.Checked {
		info.Error = "certificate has no OCSP or CRL distribution points"
	}
	return info, probes
}

func checkOCSP(ctx context.Context, guard *netguard.Guard, leaf, issuer *x509.Certificate) *RevocationCheck {
	out := &RevocationCheck{Status: "unavailable"}
	if issuer == nil {
		out.Error = "issuer certificate is not served; OCSP request cannot be built"
		return out
	}
	reqBody, err := ocsp.CreateRequest(leaf, issuer, nil)
	if err != nil {
		out.Error = err.Error()
		return out
	}
	var lastErr error
	for _, raw := range leaf.OCSPServer {
		out.URL = raw
		body, _, err := fetchURL(ctx, guard, raw, http.MethodPost, map[string]string{
			"Content-Type": "application/ocsp-request",
			"Accept":       "application/ocsp-response",
		}, reqBody, 1<<20)
		if err != nil {
			lastErr = err
			continue
		}
		resp, err := ocsp.ParseResponseForCert(body, leaf, issuer)
		if err != nil {
			lastErr = err
			continue
		}
		out.ThisUpdate = resp.ThisUpdate
		out.NextUpdate = resp.NextUpdate
		switch resp.Status {
		case ocsp.Good:
			out.Status = "good"
		case ocsp.Revoked:
			out.Status = "revoked"
		case ocsp.Unknown:
			out.Status = "unknown"
		default:
			out.Status = fmt.Sprintf("status(%d)", resp.Status)
		}
		if !resp.NextUpdate.IsZero() && time.Now().After(resp.NextUpdate) {
			out.Status = "expired"
			out.Error = "OCSP response is past nextUpdate"
		}
		return out
	}
	if lastErr != nil {
		out.Error = lastErr.Error()
	}
	return out
}

func checkCRL(ctx context.Context, guard *netguard.Guard, leaf, issuer *x509.Certificate) *RevocationCheck {
	out := &RevocationCheck{Status: "unavailable"}
	if issuer == nil {
		out.Error = "issuer certificate is not served; CRL signature cannot be verified"
		return out
	}
	var lastErr error
	for _, raw := range leaf.CRLDistributionPoints {
		out.URL = raw
		body, _, err := fetchURL(ctx, guard, raw, http.MethodGet, map[string]string{
			"Accept": "application/pkix-crl, application/x-pkcs7-crl",
		}, nil, 8<<20)
		if err != nil {
			lastErr = err
			continue
		}
		crl, err := x509.ParseRevocationList(body)
		if err != nil {
			if block, _ := pem.Decode(body); block != nil {
				crl, err = x509.ParseRevocationList(block.Bytes)
			}
		}
		if err != nil {
			lastErr = err
			continue
		}
		if err := crl.CheckSignatureFrom(issuer); err != nil {
			lastErr = fmt.Errorf("CRL signature: %w", err)
			continue
		}
		out.ThisUpdate = crl.ThisUpdate
		out.NextUpdate = crl.NextUpdate
		out.Status = "good"
		for _, entry := range crl.RevokedCertificateEntries {
			if entry.SerialNumber != nil && entry.SerialNumber.Cmp(leaf.SerialNumber) == 0 {
				out.Status = "revoked"
				break
			}
		}
		if !crl.NextUpdate.IsZero() && time.Now().After(crl.NextUpdate) {
			out.Status = "expired"
			out.Error = "CRL is past nextUpdate"
		}
		return out
	}
	if lastErr != nil {
		out.Error = lastErr.Error()
	}
	return out
}

func fetchURL(ctx context.Context, guard *netguard.Guard, raw, method string, headers map[string]string, body []byte, max int64) ([]byte, string, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, "", err
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, "", fmt.Errorf("unsupported URL scheme %q", u.Scheme)
	}
	if u.User != nil || u.Hostname() == "" {
		return nil, "", errors.New("invalid revocation URL")
	}
	if guard.CheckHost != nil {
		if err := guard.CheckHost(ctx, strings.ToLower(u.Hostname())); err != nil {
			return nil, "", err
		}
	}
	if _, ok := guard.AllowedPorts[urlPort(u)]; !ok {
		return nil, "", fmt.Errorf("port %d is not allowed for revocation checks", urlPort(u))
	}
	reqCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()

	transport := &http.Transport{
		Proxy:                  nil,
		DialContext:            guard.DialContext,
		ForceAttemptHTTP2:      true,
		DisableKeepAlives:      true,
		MaxIdleConns:           1,
		TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12},
		ResponseHeaderTimeout:  10 * time.Second,
		MaxResponseHeaderBytes: 1 << 20,
	}
	client := &http.Client{
		Transport: transport,
		Timeout:   15 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 3 {
				return errors.New("too many redirects")
			}
			if !strings.EqualFold(req.URL.Hostname(), via[0].URL.Hostname()) {
				return errors.New("cross-host revocation redirect refused")
			}
			if req.Method != via[0].Method {
				return errors.New("revocation redirect changed the request method")
			}
			return nil
		},
	}
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(reqCtx, method, raw, reader)
	if err != nil {
		return nil, "", err
	}
	req.Header.Set("User-Agent", "key-scanner/1.0 (deep revocation check)")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return nil, "", fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, max+1))
	if err != nil {
		return nil, "", err
	}
	if int64(len(data)) > max {
		return nil, "", errors.New("revocation response is too large")
	}
	return data, resp.Header.Get("Content-Type"), nil
}

func urlPort(u *url.URL) int {
	if p := u.Port(); p != "" {
		var port int
		_, _ = fmt.Sscanf(p, "%d", &port)
		return port
	}
	if u.Scheme == "https" {
		return 443
	}
	return 80
}

func deepFindings(d *DeepInfo) []model.Finding {
	if d == nil {
		return nil
	}
	var out []model.Finding
	var supportedGroups, pqGroups []string
	for _, g := range d.Groups {
		if g.TLS13 || g.TLS12 {
			supportedGroups = append(supportedGroups, g.Name)
		}
		if g.PostQuantum && (g.TLS13 || g.TLS12) {
			pqGroups = append(pqGroups, g.Name)
		}
	}
	if len(supportedGroups) > 0 {
		out = append(out, finding("deep.groups", "Deep", "TLS group matrix completed", "info", "pass",
			fmt.Sprintf("%d of %d groups accepted: %s.", len(supportedGroups), len(d.Groups), strings.Join(supportedGroups, ", ")), ""))
	}
	if len(pqGroups) > 0 {
		out = append(out, finding("deep.pq_groups", "Deep", "Post-quantum groups are supported", "info", "pass",
			"Accepted PQ groups: "+strings.Join(pqGroups, ", ")+". Post-quantum KEX protects session traffic; certificate signatures remain classical.", ""))
	}
	if d.CipherPreference != nil {
		if d.CipherPreference.ServerPreference && len(d.CipherPreference.Order) > 0 {
			out = append(out, finding("deep.cipher_order", "Deep", "Server enforces its TLS 1.2 cipher preference", "info", "pass",
				"Observed order: "+strings.Join(d.CipherPreference.Order, ", ")+".", ""))
		} else if d.CipherPreference.PairsTested > 0 {
			out = append(out, finding("deep.cipher_order", "Deep", "Server follows the client's TLS 1.2 cipher order", "info", "info",
				fmt.Sprintf("%d cipher pairs were tested in both orders.", d.CipherPreference.PairsTested), ""))
		}
	}
	h2 := false
	for _, a := range d.ALPN {
		if a.Supported && strings.EqualFold(a.Negotiated, "h2") {
			h2 = true
			break
		}
	}
	if h2 {
		out = append(out, finding("deep.alpn", "Deep", "HTTP/2 is supported via ALPN", "info", "pass", "The server negotiated h2 when offered.", ""))
	} else if len(d.ALPN) > 0 {
		out = append(out, finding("deep.alpn", "Deep", "HTTP/2 was not negotiated", "info", "info",
			"No h2 ALPN offer succeeded. HTTP/1.1 may still work.", ""))
	}
	modernFailures := []string{}
	modernOK := 0
	for _, c := range d.Clients {
		if c.Name == "modern-tls13" || c.Name == "modern-tls12" {
			if c.Supported {
				modernOK++
			} else {
				modernFailures = append(modernFailures, c.Name)
			}
		}
	}
	if len(modernFailures) > 0 {
		out = append(out, finding("deep.clients", "Deep", "A modern client profile failed", "medium", "warn",
			"Failed profiles: "+strings.Join(modernFailures, ", ")+".", "Review protocol and cipher compatibility for current clients; some failures may be intentional hardening."))
	} else if modernOK > 0 {
		out = append(out, finding("deep.clients", "Deep", "Modern client profiles negotiated successfully", "info", "pass",
			fmt.Sprintf("%d modern profile(s) connected.", modernOK), ""))
	}
	if d.Revocation != nil {
		revoked := false
		checkedGood := false
		for _, check := range []*RevocationCheck{d.Revocation.OCSP, d.Revocation.CRL} {
			if check == nil {
				continue
			}
			if check.Status == "revoked" {
				revoked = true
			}
			if check.Status == "good" {
				checkedGood = true
			}
		}
		switch {
		case revoked:
			out = append(out, finding("revocation.revoked", "Revocation", "Certificate is revoked", "critical", "fail",
				"A live OCSP or CRL check says this certificate is revoked.", "Stop serving it immediately and reissue."))
		case checkedGood:
			out = append(out, finding("revocation.good", "Revocation", "Certificate is not revoked", "info", "pass",
				"A live OCSP or CRL check returned good.", ""))
		default:
			errText := d.Revocation.Error
			if errText == "" {
				for _, check := range []*RevocationCheck{d.Revocation.OCSP, d.Revocation.CRL} {
					if check != nil && check.Error != "" {
						errText = check.Error
						break
					}
				}
			}
			if errText == "" {
				errText = "the CA endpoint did not return a usable status"
			}
			out = append(out, finding("revocation.unavailable", "Revocation", "Live revocation check was unavailable", "low", "warn",
				errText, "Keep stapled OCSP where the CA supports it and ensure CA CRL/OCSP endpoints are reachable."))
		}
	}
	return out
}
