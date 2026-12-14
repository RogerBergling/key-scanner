package tlsscan

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/RogerBergling/key-scanner/internal/model"
	"github.com/RogerBergling/key-scanner/internal/netguard"
	"golang.org/x/crypto/ocsp"
)

// Live scans a public TLS endpoint. The caller must pass a configured
// netguard.Guard; this function never resolves or dials anything itself.
func Live(ctx context.Context, guard *netguard.Guard, raw string, timeout time.Duration) (*Result, error) {
	return LiveWithOptions(ctx, guard, raw, timeout, ScanOptions{})
}

// ScanOptions selects optional scan depth.
type ScanOptions struct {
	Deep bool
}

// LiveWithOptions scans a public TLS endpoint with optional deep probes.
func LiveWithOptions(ctx context.Context, guard *netguard.Guard, raw string, timeout time.Duration, opts ScanOptions) (*Result, error) {
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	if opts.Deep && timeout < 90*time.Second {
		timeout = 90 * time.Second
	}
	scanCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	start := time.Now()

	target, err := guard.ParseTarget(scanCtx, raw, 443)
	if err != nil {
		return nil, err
	}
	result := &Result{
		Target:    target.Host,
		Address:   target.Address(),
		ScannedAt: time.Now().UTC(),
	}
	for _, ip := range target.IPs {
		result.IPs = append(result.IPs, ip.String())
	}

	versions := []struct {
		name string
		ver  uint16
	}{
		{"TLS 1.3", tls.VersionTLS13},
		{"TLS 1.2", tls.VersionTLS12},
		{"TLS 1.1", tls.VersionTLS11},
		{"TLS 1.0", tls.VersionTLS10},
	}
	var base *tls.ConnectionState
	var baseIP netip.Addr
	for _, v := range versions {
		state, ip, hsErr := handshakeAny(scanCtx, guard, target, v.ver, nil)
		info := ProtocolInfo{Version: v.name, Supported: hsErr == nil}
		if hsErr == nil && state != nil {
			info.Cipher = tls.CipherSuiteName(state.CipherSuite)
			if base == nil {
				copyState := *state
				base = &copyState
				baseIP = ip
			}
		} else if hsErr != nil {
			info.Error = cleanTLSError(hsErr)
			if strings.Contains(strings.ToLower(hsErr.Error()), "unsupported versions") {
				result.Notes = append(result.Notes, "The scanner's TLS library refused to negotiate "+v.name+"; support for that legacy version could not be measured.")
				info.Error = "scanner cannot test this legacy protocol version"
			}
		}
		result.Protocols = append(result.Protocols, info)
	}
	if base == nil {
		return nil, fmt.Errorf("TLS handshake failed for TLS 1.2 and 1.3: %s", lastProtocolError(result.Protocols))
	}
	if baseIP.IsValid() {
		result.TestedIP = baseIP.String()
	}
	result.ALPN = base.NegotiatedProtocol

	// Certificate and chain analysis. Deep scans may fetch a missing
	// intermediate from the leaf's AIA URL and re-verify the chain.
	var aia *AIAInfo
	report := AnalyzeCertificates(base.PeerCertificates, target.Host)
	if opts.Deep && !report.Trusted && len(base.PeerCertificates) > 0 && len(base.PeerCertificates[0].IssuingCertificateURL) > 0 {
		fetched, info := fetchAIA(scanCtx, guard, base.PeerCertificates[0])
		aia = info
		if len(fetched) > 0 {
			certs := append([]*x509.Certificate{}, base.PeerCertificates...)
			certs = append(certs, fetched...)
			report = AnalyzeCertificates(certs, target.Host)
		}
	}
	result.Certificate = report.Leaf
	result.Chain = report.Chain
	result.TrustPath = report.TrustPath
	result.ChainView = report.ChainView
	result.Trusted = report.Trusted
	result.TrustError = report.TrustError
	result.VerifiedBy = report.VerifiedBy
	result.Findings = append(result.Findings, report.Findings...)

	// Post-quantum posture of the negotiated TLS 1.3 key exchange. The
	// certificate signature is reported separately because hybrid key exchange
	// does not make the certificate itself quantum-safe.
	result.Quantum = inspectQuantum(base, report.Leaf)
	result.Findings = append(result.Findings, quantumFindings(result.Quantum)...)

	hostnameOK := true
	if len(base.PeerCertificates) > 0 {
		if err := base.PeerCertificates[0].VerifyHostname(target.Host); err != nil {
			hostnameOK = false
		}
	}

	// OCSP stapling.
	result.OCSP = inspectOCSP(base, base.PeerCertificates)
	result.Findings = append(result.Findings, ocspFindings(result.OCSP, report.Leaf)...)

	// Protocol findings.
	result.Findings = append(result.Findings, protocolFindings(result.Protocols)...)

	// Cipher enumeration (TLS 1.2 only; TLS 1.3 suites are not configurable).
	if protocolSupported(result.Protocols, "TLS 1.2") {
		result.Ciphers = enumerateCiphers(scanCtx, guard, target, baseIP)
		result.Findings = append(result.Findings, cipherFindings(result.Ciphers)...)
	}
	for _, p := range result.Protocols {
		if p.Version == "TLS 1.3" && p.Supported && p.Cipher != "" {
			result.Findings = append(result.Findings, finding("tls.tls13cipher", "TLS", "TLS 1.3 cipher negotiated", "info", "pass", p.Cipher+" is an AEAD cipher with forward secrecy.", ""))
			break
		}
	}
	if !protocolSupported(result.Protocols, "TLS 1.3") {
		result.Findings = append(result.Findings, finding("tls.no13", "TLS", "TLS 1.3 is not offered", "medium", "warn",
			"TLS 1.3 removes legacy cryptography, reduces handshake latency, and is supported by every current browser.",
			"Enable TLS 1.3 on the reverse proxy or server if the software supports it."))
	} else {
		result.Findings = append(result.Findings, finding("tls.tls13", "TLS", "TLS 1.3 is supported", "info", "pass", "Modern protocol with a reduced attack surface.", ""))
	}

	// Optional deep probes: isolated group matrix, ALPN, server cipher
	// preference, simulated client profiles, and live revocation data.
	if opts.Deep {
		result.Deep = deepScan(scanCtx, guard, target, baseIP, base, result.Ciphers, base.PeerCertificates)
		result.Deep.AIA = aia
		result.Findings = append(result.Findings, deepFindings(result.Deep)...)
	}

	// HTTP, HSTS, and header probe.
	result.HTTP = ProbeHTTP(scanCtx, guard, target)
	result.Findings = append(result.Findings, httpFindings(result.HTTP, target.Port)...)

	if !hostnameOK {
		// AnalyzeCertificates already emits cert.hostname; keep the flag for
		// grade capping without duplicating the finding.
	} else {
		if report.Leaf != nil {
			result.Findings = append(result.Findings, finding("cert.hostname_ok", "Certificate", "Certificate matches the hostname", "info", "pass", target.Host+" is covered by the leaf certificate.", ""))
		}
	}

	result.Grade, result.Score, result.Summary = Grade(result.Findings, report.Trusted, hostnameOK)
	result.DurationMS = time.Since(start).Milliseconds()
	result.Findings = sortFindings(result.Findings)
	return result, nil
}

func handshakeAny(ctx context.Context, guard *netguard.Guard, target netguard.Target, version uint16, suites []uint16) (*tls.ConnectionState, netip.Addr, error) {
	cfg := &tls.Config{
		InsecureSkipVerify: true, // chain is verified and graded manually
		MinVersion:         version,
		MaxVersion:         version,
		CipherSuites:       suites,
		NextProtos:         []string{"h2", "http/1.1"},
	}
	return handshakeConfigAny(ctx, guard, target, cfg)
}

func handshakeConfigAny(ctx context.Context, guard *netguard.Guard, target netguard.Target, cfg *tls.Config) (*tls.ConnectionState, netip.Addr, error) {
	var last error
	for _, ip := range target.IPs {
		attemptCtx, cancel := context.WithTimeout(ctx, 6*time.Second)
		state, err := handshakeConfig(attemptCtx, guard, ip, target.Port, target.Host, target.IsIP, cfg)
		cancel()
		if err == nil {
			return state, ip, nil
		}
		last = err
	}
	if last == nil {
		last = errors.New("no address available")
	}
	return nil, netip.Addr{}, last
}

func handshake(ctx context.Context, guard *netguard.Guard, ip netip.Addr, port int, host string, isIP bool, version uint16, suites []uint16) (*tls.ConnectionState, error) {
	cfg := &tls.Config{
		InsecureSkipVerify: true, // chain is verified and graded manually
		MinVersion:         version,
		MaxVersion:         version,
		CipherSuites:       suites,
		NextProtos:         []string{"h2", "http/1.1"},
	}
	return handshakeConfig(ctx, guard, ip, port, host, isIP, cfg)
}

func handshakeConfig(ctx context.Context, guard *netguard.Guard, ip netip.Addr, port int, host string, isIP bool, cfg *tls.Config) (*tls.ConnectionState, error) {
	conn, err := guard.DialIP(ctx, ip, port)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	// #nosec G402 -- the chain is verified and graded manually in
	// AnalyzeCertificates; the handshake must complete to inspect bad chains.
	clientCfg := cfg.Clone()
	if !isIP && clientCfg.ServerName == "" {
		clientCfg.ServerName = host
	}
	client := tls.Client(conn, clientCfg)
	if err := client.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	state := client.ConnectionState()
	return &state, nil
}

func enumerateCiphers(ctx context.Context, guard *netguard.Guard, target netguard.Target, ip netip.Addr) []CipherInfo {
	type suite struct {
		id     uint16
		name   string
		secure bool
	}
	insecure := map[uint16]bool{}
	for _, s := range tls.InsecureCipherSuites() {
		insecure[s.ID] = true
	}
	var suites []suite
	seen := map[uint16]bool{}
	for _, s := range append(tls.CipherSuites(), tls.InsecureCipherSuites()...) {
		if seen[s.ID] || !supportsTLS12(s.SupportedVersions) {
			continue
		}
		seen[s.ID] = true
		suites = append(suites, suite{id: s.ID, name: s.Name, secure: !insecure[s.ID] && !weakCipherName(s.Name)})
	}
	if len(suites) == 0 {
		return nil
	}

	jobs := make(chan suite)
	out := make(chan CipherInfo, len(suites))
	var wg sync.WaitGroup
	workers := 4
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for s := range jobs {
				probeCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
				_, err := handshake(probeCtx, guard, ip, target.Port, target.Host, target.IsIP, tls.VersionTLS12, []uint16{s.id})
				cancel()
				out <- CipherInfo{
					Name:      s.name,
					ID:        s.id,
					Supported: err == nil,
					Secure:    s.secure,
					Forward:   strings.Contains(s.name, "ECDHE") || strings.Contains(s.name, "DHE"),
					AEAD:      strings.Contains(s.name, "GCM") || strings.Contains(s.name, "CHACHA20") || strings.Contains(s.name, "POLY1305") || strings.Contains(s.name, "CCM"),
				}
			}
		}()
	}
	go func() {
		for _, s := range suites {
			jobs <- s
		}
		close(jobs)
		wg.Wait()
		close(out)
	}()
	var list []CipherInfo
	for c := range out {
		list = append(list, c)
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].Supported != list[j].Supported {
			return list[i].Supported
		}
		return list[i].Name < list[j].Name
	})
	return list
}

func inspectOCSP(state *tls.ConnectionState, certs []*x509.Certificate) OCSPInfo {
	info := OCSPInfo{Stapled: len(state.OCSPResponse) > 0}
	if !info.Stapled {
		return info
	}
	var issuer *x509.Certificate
	if len(certs) > 1 {
		issuer = certs[1]
	}
	resp, err := ocsp.ParseResponse(state.OCSPResponse, issuer)
	if err != nil {
		info.Error = err.Error()
		return info
	}
	info.Status = ocspStatus(resp.Status)
	info.ThisUpdate = resp.ThisUpdate
	info.NextUpdate = resp.NextUpdate
	if !resp.NextUpdate.IsZero() && time.Now().After(resp.NextUpdate) {
		info.Error = "stapled OCSP response is expired"
	}
	return info
}

func ocspStatus(s int) string {
	switch s {
	case ocsp.Good:
		return "good"
	case ocsp.Revoked:
		return "revoked"
	case ocsp.Unknown:
		return "unknown"
	default:
		return fmt.Sprintf("status(%d)", s)
	}
}

func ocspFindings(info OCSPInfo, leaf *CertInfo) []model.Finding {
	var out []model.Finding
	if leaf != nil && len(leaf.OCSPServers) == 0 {
		out = append(out, finding("ocsp.not_applicable", "OCSP", "OCSP stapling is not applicable", "info", "pass",
			"The certificate contains no OCSP responder URL. Let's Encrypt ended its OCSP service on 6 August 2025 and now publishes revocation information only through CRLs, so stapling is not possible or required for these certificates. This is a CA policy change, not a missing server header.",
			"No action required. Keep certificate lifetimes short and monitor Certificate Transparency and the CA's CRL; rescan after renewal. Reference: https://letsencrypt.org/2025/08/06/ocsp-service-has-reached-end-of-life"))
		if leaf.MustStaple && !info.Stapled {
			out = append(out, finding("ocsp.must_staple", "OCSP", "Certificate requires must-staple but has no OCSP URL", "high", "fail",
				"The certificate has the TLS Feature must-staple extension but no OCSP responder URL, so clients cannot receive a staple.", "Reissue without must-staple or from a CA that provides OCSP."))
		}
		return out
	}
	if info.Stapled {
		switch info.Status {
		case "good":
			out = append(out, finding("ocsp.stapled", "OCSP", "OCSP response is stapled and good", "info", "pass", "Clients can check revocation without contacting the CA.", ""))
		case "revoked":
			out = append(out, finding("ocsp.revoked", "OCSP", "Stapled OCSP response says the certificate is revoked", "critical", "fail", "The CA has revoked this certificate.", "Stop using it immediately and reissue."))
		default:
			out = append(out, finding("ocsp.status", "OCSP", "Stapled OCSP response is not good", "medium", "warn", "Status: "+info.Status+".", "Investigate the CA status and reissue if needed."))
		}
		if info.Error != "" {
			out = append(out, finding("ocsp.invalid", "OCSP", "Stapled OCSP response could not be validated", "medium", "warn", info.Error, "Check the server's OCSP stapling configuration and clock."))
		}
	} else {
		out = append(out, finding("ocsp.missing", "OCSP", "No OCSP response is stapled", "low", "warn",
			"Stapling improves privacy and latency. Browsers fall back to fetching revocation data from the CA.",
			"HAProxy 2.8+: add `[ocsp-update on]` to a crt-list entry (not a bind option); HAProxy 3.0+ can use `ocsp-update.mode on` globally. Older versions need a deploy hook. Verify with `openssl s_client -status` after renewal."))
	}
	if leaf != nil && leaf.MustStaple && !info.Stapled {
		out = append(out, finding("ocsp.must_staple", "OCSP", "Certificate requires must-staple but no response is stapled", "high", "fail",
			"The TLS Feature extension commits the certificate to OCSP stapling.", "Fix stapling or reissue without must-staple."))
	}
	return out
}

func inspectQuantum(state *tls.ConnectionState, leaf *CertInfo) QuantumInfo {
	var info QuantumInfo
	if state != nil {
		switch state.CurveID {
		case tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024:
			info.KeyExchange = state.CurveID.String()
			info.KeyExchangeType = "hybrid post-quantum"
			info.KeyExchangePQ = true
		case tls.MLKEM1024:
			info.KeyExchange = state.CurveID.String()
			info.KeyExchangeType = "post-quantum"
			info.KeyExchangePQ = true
		case 0:
			// TLS 1.2 RSA key exchange has no negotiated ECDHE group, and older
			// peers may not report one. Leave the group empty rather than
			// claiming a classical curve that was not used.
		default:
			info.KeyExchange = state.CurveID.String()
			info.KeyExchangeType = "classical"
		}
	}
	if leaf != nil {
		info.Signature = leaf.SignatureAlg
		info.SignaturePQ = isPQSignature(leaf.SignatureAlg) || isPQSignature(leaf.PublicKeyAlg)
	}
	return info
}

func isPQSignature(name string) bool {
	upper := strings.ToUpper(name)
	return strings.Contains(upper, "ML-DSA") || strings.Contains(upper, "SLH-DSA")
}

func quantumFindings(q QuantumInfo) []model.Finding {
	var out []model.Finding
	switch {
	case q.KeyExchangePQ:
		detail := q.KeyExchange + " is a post-quantum key agreement. Session keys resist harvest-now-decrypt-later attacks. Certificate signatures remain classical until the CA issues ML-DSA certificates."
		if q.KeyExchangeType == "hybrid post-quantum" {
			detail = q.KeyExchange + " is a hybrid key agreement: a classical curve combined with ML-KEM. Session keys resist harvest-now-decrypt-later attacks. Certificate signatures remain classical until the CA issues ML-DSA certificates."
		}
		out = append(out, finding("tls.pq_kex", "Quantum", "Post-quantum TLS key exchange negotiated", "info", "pass",
			detail, ""))
	case q.KeyExchange != "":
		out = append(out, finding("tls.pq_kex_classical", "Quantum", "TLS key exchange is classical", "low", "warn",
			"Negotiated group: "+q.KeyExchange+". No hybrid post-quantum group was negotiated, so recorded TLS traffic could be decrypted by a future quantum computer. Certificate signatures are a separate migration and also remain classical.",
			"HAProxy built against OpenSSL 3.5+: add `ssl-default-bind-curves X25519MLKEM768:X25519:P-256` to the global section (or `curves X25519MLKEM768:X25519:P-256` on the bind line), run `haproxy -c -f /etc/haproxy/haproxy.cfg`, then reload. Verify with `openssl s_client -groups X25519MLKEM768 -connect example.com:443` and look for the negotiated group."))
	default:
		out = append(out, finding("tls.pq_kex_classical", "Quantum", "No post-quantum key exchange was negotiated", "low", "warn",
			"The handshake did not report a hybrid post-quantum group. This usually means the endpoint does not offer TLS 1.3 hybrid key exchange, or the connection used a legacy TLS 1.2 key exchange.",
			"Enable TLS 1.3 and a hybrid group on the TLS terminator. HAProxy built against OpenSSL 3.5+: `ssl-default-bind-curves X25519MLKEM768:X25519:P-256`. Rescan after reload."))
	}
	return out
}

func protocolFindings(protocols []ProtocolInfo) []model.Finding {
	var out []model.Finding
	old := false
	for _, p := range protocols {
		if (p.Version == "TLS 1.0" || p.Version == "TLS 1.1") && p.Supported {
			old = true
		}
	}
	if old {
		out = append(out, finding("tls.old", "TLS", "Deprecated TLS 1.0/1.1 is enabled", "high", "fail",
			"TLS 1.0 and 1.1 are deprecated (RFC 8996), lack modern AEAD constructions, and fail PCI DSS and many security baselines.",
			"HAProxy: set `ssl-default-bind-options ssl-min-ver TLSv1.2 no-tls-tickets`. Remove protocol exceptions and keep TLS 1.3 enabled."))
	} else {
		out = append(out, finding("tls.versions", "TLS", "No deprecated TLS versions were negotiated", "info", "pass", "TLS 1.2 and 1.3 only.", ""))
	}
	if !protocolSupported(protocols, "TLS 1.2") {
		out = append(out, finding("tls.no12", "TLS", "TLS 1.2 is not available", "medium", "warn",
			"Some clients and middleboxes still require TLS 1.2 even when TLS 1.3 works.", "Enable TLS 1.2 alongside TLS 1.3 unless you intentionally target a closed client population."))
	}
	return out
}

func cipherFindings(ciphers []CipherInfo) []model.Finding {
	var out []model.Finding
	var supported int
	var weak, noAEAD, noForward []string
	for _, c := range ciphers {
		if !c.Supported {
			continue
		}
		supported++
		if !c.Secure {
			weak = append(weak, c.Name)
		}
		if !c.AEAD {
			noAEAD = append(noAEAD, c.Name)
		}
		if !c.Forward {
			noForward = append(noForward, c.Name)
		}
	}
	if supported == 0 {
		return out
	}
	if len(weak) > 0 {
		out = append(out, finding("tls.weak_cipher", "TLS", "Weak TLS 1.2 cipher suites are enabled", "critical", "fail",
			"Supported weak suites: "+strings.Join(weak, ", ")+".", "HAProxy: set `ssl-default-bind-ciphers` to ECDHE + AES-GCM/ChaCha20 suites; remove RC4, 3DES, CBC-only, NULL, EXPORT, and non-PFS suites."))
	} else {
		out = append(out, finding("tls.no_weak_cipher", "TLS", "No weak TLS 1.2 cipher suites accepted", "info", "pass", fmt.Sprintf("%d modern suites accepted.", supported), ""))
	}
	if len(noForward) > 0 {
		out = append(out, finding("cipher.forward", "TLS", "TLS 1.2 without forward secrecy is enabled", "high", "fail",
			"Supported non-PFS suites: "+strings.Join(noForward, ", ")+". A stolen private key can decrypt past traffic.",
			"HAProxy: use only ECDHE+AEAD suites in `ssl-default-bind-ciphers` and enable TLS 1.3. Remove RSA key-exchange suites."))
	} else {
		out = append(out, finding("cipher.forward_ok", "TLS", "All observed TLS 1.2 ciphers use forward secrecy", "info", "pass", "ECDHE/DHE only.", ""))
	}
	if len(noAEAD) > 0 {
		out = append(out, finding("cipher.cbc", "TLS", "CBC-mode cipher suites are enabled", "medium", "warn",
			"Supported non-AEAD suites: "+strings.Join(noAEAD, ", ")+". CBC has a long history of padding-oracle bugs.",
			"HAProxy: restrict `ssl-default-bind-ciphers` to AES-GCM and ChaCha20-Poly1305; remove CBC suites where clients allow it."))
	}
	return out
}

func httpFindings(info *HTTPInfo, port int) []model.Finding {
	if info == nil {
		return nil
	}
	var out []model.Finding
	if info.Error != "" && info.HTTPSStatus == 0 {
		out = append(out, finding("http.probe", "HTTP", "HTTPS header probe failed", "low", "warn", info.Error, "Verify the server responds on the scanned port."))
		return out
	}
	if port == 443 {
		if info.HTTPError != "" {
			out = append(out, finding("http.plain", "HTTP", "Plain HTTP port 80 did not respond", "info", "info", info.HTTPError, "This is fine if the host intentionally serves no HTTP."))
		} else if info.RedirectToHTTPS {
			out = append(out, finding("http.redirect", "HTTP", "HTTP redirects to HTTPS", "info", "pass", "Plain HTTP traffic is redirected to the encrypted origin.", ""))
		} else {
			out = append(out, finding("http.redirect", "HTTP", "Plain HTTP does not redirect to HTTPS", "medium", "fail",
				fmt.Sprintf("http:// returned status %d.", info.HTTPStatus), "HAProxy: add a port-80 frontend with `http-request redirect scheme https code 308`."))
		}
	}
	if info.HSTS.Present {
		switch {
		case info.HSTS.MaxAge < 15552000:
			out = append(out, finding("hsts", "HTTP", "HSTS max-age is too short", "medium", "warn",
				fmt.Sprintf("Strict-Transport-Security max-age is %d seconds; use at least 15552000 (180 days), ideally 31536000.", info.HSTS.MaxAge),
				"HAProxy: `http-response set-header Strict-Transport-Security \"max-age=31536000; includeSubDomains; preload\"` once every subdomain is HTTPS-ready."))
		case !info.HSTS.IncludeSubDomain:
			out = append(out, finding("hsts", "HTTP", "HSTS is present but does not include subdomains", "low", "warn",
				"Without includeSubDomains, a subdomain can still downgrade or set cookies for the parent domain.", "HAProxy: add `includeSubDomains` after confirming every subdomain supports HTTPS; then rescan."))
		default:
			out = append(out, finding("hsts", "HTTP", "HSTS is enforced", "info", "pass",
				fmt.Sprintf("max-age=%d%s%s.", info.HSTS.MaxAge, boolSuffix(info.HSTS.IncludeSubDomain, "; includeSubDomains"), boolSuffix(info.HSTS.Preload, "; preload")), ""))
		}
	} else {
		out = append(out, finding("hsts", "HTTP", "HSTS is missing", "medium", "fail",
			"Without Strict-Transport-Security, the first request can be downgraded or SSL-stripped.",
			"HAProxy: `http-response set-header Strict-Transport-Security \"max-age=31536000; includeSubDomains; preload\"` over HTTPS; preload only when all subdomains are ready."))
	}
	if info.HSTS.Present && info.HSTS.Preload && info.HSTS.MaxAge >= 31536000 && info.HSTS.IncludeSubDomain {
		out = append(out, finding("hsts.preload", "HTTP", "HSTS is preload-ready", "info", "pass", "Long max-age, subdomains, and preload are set. Submit the domain at hstspreload.org if desired.", ""))
	}

	csp := info.Headers["Content-Security-Policy"]
	if csp == "" {
		out = append(out, finding("headers.csp", "Headers", "Content-Security-Policy is missing", "medium", "warn",
			"CSP is the primary browser mitigation for cross-site scripting and injected third-party scripts.", "Set CSP in HAProxy with `http-response set-header Content-Security-Policy ...`; tailor it to the app and test in report-only mode first."))
	} else if strings.Contains(strings.ToLower(csp), "unsafe-inline") || strings.Contains(strings.ToLower(csp), "unsafe-eval") {
		out = append(out, finding("headers.csp", "Headers", "Content-Security-Policy allows unsafe inline/eval", "low", "warn",
			"unsafe-inline or unsafe-eval significantly weakens XSS protection.", "Remove `unsafe-inline`/`unsafe-eval`; use nonces or hashes. Deploy the header in HAProxy after testing."))
	} else {
		out = append(out, finding("headers.csp", "Headers", "Content-Security-Policy is present", "info", "pass", truncate(csp, 160), ""))
	}

	frame := info.Headers["X-Frame-Options"]
	frameCSP := strings.Contains(strings.ToLower(csp), "frame-ancestors")
	if frame == "" && !frameCSP {
		out = append(out, finding("headers.frame", "Headers", "Clickjacking protection is missing", "medium", "warn",
			"Neither X-Frame-Options nor CSP frame-ancestors is set.", "HAProxy: `http-response set-header X-Frame-Options DENY` plus `frame-ancestors 'none'` in the CSP."))
	} else {
		out = append(out, finding("headers.frame", "Headers", "Clickjacking protection is present", "info", "pass", frame+boolSuffix(frameCSP, " CSP frame-ancestors"), ""))
	}

	if !strings.EqualFold(info.Headers["X-Content-Type-Options"], "nosniff") {
		out = append(out, finding("headers.nosniff", "Headers", "X-Content-Type-Options: nosniff is missing", "low", "warn",
			"Without nosniff, some browsers may MIME-sniff responses and execute unexpected content.", "HAProxy: `http-response set-header X-Content-Type-Options nosniff`."))
	} else {
		out = append(out, finding("headers.nosniff", "Headers", "MIME sniffing is disabled", "info", "pass", "nosniff is set.", ""))
	}
	ref := strings.ToLower(info.Headers["Referrer-Policy"])
	if ref == "" {
		out = append(out, finding("headers.referrer", "Headers", "Referrer-Policy is missing", "low", "warn",
			"The default policy can leak full URLs to third parties.", "HAProxy: `http-response set-header Referrer-Policy strict-origin-when-cross-origin`."))
	} else if ref == "unsafe-url" || ref == "no-referrer-when-downgrade" {
		out = append(out, finding("headers.referrer", "Headers", "Referrer-Policy is weak", "low", "warn", ref, "HAProxy: `http-response set-header Referrer-Policy strict-origin-when-cross-origin`."))
	} else {
		out = append(out, finding("headers.referrer", "Headers", "Referrer-Policy is set", "info", "pass", ref, ""))
	}
	if info.Headers["Permissions-Policy"] == "" {
		out = append(out, finding("headers.permissions", "Headers", "Permissions-Policy is missing", "low", "warn",
			"Powerful browser features remain available to embedded content and scripts.", "HAProxy: `http-response set-header Permissions-Policy \"camera=(), microphone=(), geolocation=()\"` and deny unused features."))
	}
	if bannerLeaks(info.Server, info.PoweredBy) {
		out = append(out, finding("server.banner", "Headers", "Server banner exposes software details", "low", "warn",
			"Server: "+info.Server+" X-Powered-By: "+info.PoweredBy, "Remove version numbers and X-Powered-By to reduce fingerprinting."))
	}
	for _, c := range info.Cookies {
		if !c.Secure || !c.HTTPOnly || strings.EqualFold(c.SameSite, "none") || c.SameSite == "" || !c.PrefixOK {
			var details []string
			if !c.Secure {
				details = append(details, "missing Secure")
			}
			if !c.HTTPOnly {
				details = append(details, "missing HttpOnly")
			}
			if c.SameSite == "" {
				details = append(details, "missing SameSite")
			} else if strings.EqualFold(c.SameSite, "none") && !c.Secure {
				details = append(details, "SameSite=None without Secure")
			}
			if !c.PrefixOK {
				details = append(details, "cookie prefix rules violated")
			}
			out = append(out, finding("cookie."+c.Name, "Cookies", "Cookie flags need attention: "+c.Name, "medium", "warn",
				strings.Join(details, ", ")+". Value not captured.", "Set Secure; HttpOnly; SameSite=Lax or Strict unless cross-site use is required."))
		}
	}
	return out
}

func bannerLeaks(server, poweredBy string) bool {
	for _, s := range []string{server, poweredBy} {
		if s == "" {
			continue
		}
		for _, r := range s {
			if r >= '0' && r <= '9' {
				return true
			}
		}
	}
	return false
}

func sortFindings(in []model.Finding) []model.Finding {
	out := append([]model.Finding(nil), in...)
	sort.SliceStable(out, func(i, j int) bool {
		ri, rj := severityRank(out[i].Severity), severityRank(out[j].Severity)
		if ri != rj {
			return ri > rj
		}
		return out[i].ID < out[j].ID
	})
	return out
}

func protocolSupported(protocols []ProtocolInfo, version string) bool {
	for _, p := range protocols {
		if p.Version == version {
			return p.Supported
		}
	}
	return false
}

func lastProtocolError(protocols []ProtocolInfo) string {
	for _, p := range protocols {
		if p.Error != "" {
			return p.Version + ": " + p.Error
		}
	}
	return "unknown error"
}

func cleanTLSError(err error) string {
	s := err.Error()
	if len(s) > 300 {
		s = s[:300] + "…"
	}
	return s
}

func supportsTLS12(versions []uint16) bool {
	if len(versions) == 0 {
		return true
	}
	for _, v := range versions {
		if v == tls.VersionTLS12 {
			return true
		}
	}
	return false
}

func weakCipherName(name string) bool {
	upper := strings.ToUpper(name)
	for _, bad := range []string{"RC4", "3DES", "DES_", "_DES_", "NULL", "EXPORT"} {
		if strings.Contains(upper, bad) {
			return true
		}
	}
	return false
}

func boolSuffix(v bool, text string) string {
	if v {
		return text
	}
	return ""
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
