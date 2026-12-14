package tlsscan

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/RogerBergling/key-scanner/internal/model"
	"github.com/miekg/dns"
)

func makeCert(t *testing.T, key any, isCA bool, notBefore, notAfter time.Time, dns ...string) *x509.Certificate {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: "test.example"},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		DNSNames:              dns,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  isCA,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, publicKey(key), key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func publicKey(key any) any {
	switch k := key.(type) {
	case *ecdsa.PrivateKey:
		return &k.PublicKey
	case *rsa.PrivateKey:
		return &k.PublicKey
	default:
		return key
	}
}

func TestAnalyzeSelfSigned(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := makeCert(t, key, false, time.Now().Add(-time.Hour), time.Now().Add(90*24*time.Hour), "test.example")
	report := AnalyzeCertificates([]*x509.Certificate{cert}, "test.example")
	if report.Trusted {
		t.Fatal("self-signed certificate must not be publicly trusted")
	}
	if report.Grade != "F" {
		t.Fatalf("expected grade F, got %s", report.Grade)
	}
	if report.Leaf == nil || !report.Leaf.SelfSigned {
		t.Fatalf("expected self-signed leaf, got %+v", report.Leaf)
	}
	if !hasFinding(report.Findings, "chain.trusted") {
		t.Fatal("expected chain.trusted finding")
	}
	if !hasFinding(report.Findings, "chain.selfsigned") {
		t.Fatal("expected chain.selfsigned finding")
	}
}

func TestExpiredAndHostnameMismatch(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	cert := makeCert(t, key, false, time.Now().Add(-48*time.Hour), time.Now().Add(-24*time.Hour), "other.example")
	report := AnalyzeCertificates([]*x509.Certificate{cert}, "test.example")
	if !hasFinding(report.Findings, "cert.expired") {
		t.Fatal("expected cert.expired")
	}
	if !hasFinding(report.Findings, "cert.hostname") {
		t.Fatal("expected cert.hostname mismatch")
	}
}

func TestWeakRSAAndLongValidity(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	cert := makeCert(t, key, false, time.Now().Add(-time.Hour), time.Now().Add(365*24*time.Hour), "test.example")
	report := AnalyzeCertificates([]*x509.Certificate{cert}, "")
	if !hasFinding(report.Findings, "cert.key.weak") {
		t.Fatal("expected weak RSA finding")
	}
	if !hasFinding(report.Findings, "cert.validity") {
		t.Fatal("expected validity warning")
	}
}

func TestParsePEMRejectsPrivateKeys(t *testing.T) {
	privatePEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("not-real")})
	_, err := ParsePEMCertificates(privatePEM)
	if err == nil || !strings.Contains(err.Error(), "private keys") {
		t.Fatalf("expected private key rejection, got %v", err)
	}
}

func TestGradeCaps(t *testing.T) {
	findings := []model.Finding{{
		ID: "chain.trusted", Severity: "critical", Status: "fail", Title: "untrusted",
	}}
	grade, score, _ := Grade(findings, false, true)
	if grade != "F" || score > 45 {
		t.Fatalf("expected F with capped score, got %s %d", grade, score)
	}
	if _, _, summary := Grade(findings, true, true); summary == "" {
		t.Fatal("expected summary")
	}
}

func hasFinding(findings []model.Finding, id string) bool {
	for _, f := range findings {
		if f.ID == id {
			return true
		}
	}
	return false
}

func TestOCSPNotApplicableWithoutResponderURL(t *testing.T) {
	f := ocspFindings(OCSPInfo{}, &CertInfo{})
	if !hasFinding(f, "ocsp.not_applicable") {
		t.Fatal("expected ocsp.not_applicable when the certificate has no OCSP URL")
	}
	if hasFinding(f, "ocsp.missing") {
		t.Fatal("must not warn about missing stapling when OCSP is not applicable")
	}
	f = ocspFindings(OCSPInfo{}, &CertInfo{OCSPServers: []string{"http://ocsp.example.test"}})
	if !hasFinding(f, "ocsp.missing") {
		t.Fatal("expected ocsp.missing when an OCSP URL exists but no staple was sent")
	}
}

func TestQuantumTLSClassification(t *testing.T) {
	cases := []struct {
		curve tls.CurveID
		pq    bool
		kind  string
	}{
		{tls.X25519MLKEM768, true, "hybrid post-quantum"},
		{tls.SecP256r1MLKEM768, true, "hybrid post-quantum"},
		{tls.SecP384r1MLKEM1024, true, "hybrid post-quantum"},
		{tls.MLKEM1024, true, "post-quantum"},
		{tls.X25519, false, "classical"},
		{tls.CurveP256, false, "classical"},
	}
	for _, tc := range cases {
		q := inspectQuantum(&tls.ConnectionState{CurveID: tc.curve}, nil)
		if q.KeyExchange != tc.curve.String() {
			t.Fatalf("curve %s: KeyExchange = %q", tc.curve, q.KeyExchange)
		}
		if q.KeyExchangePQ != tc.pq || q.KeyExchangeType != tc.kind {
			t.Fatalf("curve %s: got pq=%v kind=%q", tc.curve, q.KeyExchangePQ, q.KeyExchangeType)
		}
	}

	pq := inspectQuantum(&tls.ConnectionState{CurveID: tls.X25519MLKEM768},
		&CertInfo{SignatureAlg: "ECDSA-SHA256", PublicKeyAlg: "ECDSA"})
	if !hasFinding(quantumFindings(pq), "tls.pq_kex") {
		t.Fatal("expected tls.pq_kex pass for a hybrid group")
	}
	if pq.SignaturePQ {
		t.Fatal("classical ECDSA certificate must not be reported as post-quantum")
	}
	if !isPQSignature("ML-DSA-65") || isPQSignature("Ed25519") {
		t.Fatal("post-quantum signature classification is wrong")
	}

	classical := inspectQuantum(&tls.ConnectionState{CurveID: tls.X25519}, nil)
	f := quantumFindings(classical)
	if !hasFinding(f, "tls.pq_kex_classical") {
		t.Fatal("expected tls.pq_kex_classical warning for a classical group")
	}
	if hasFinding(f, "tls.pq_kex") {
		t.Fatal("must not report a PQ pass for a classical group")
	}
}

func TestDeepGroupMetadata(t *testing.T) {
	cases := []struct {
		group  tls.CurveID
		pq     bool
		hybrid bool
	}{
		{tls.X25519MLKEM768, true, true},
		{tls.SecP256r1MLKEM768, true, true},
		{tls.SecP384r1MLKEM1024, true, true},
		{tls.MLKEM1024, true, false},
		{tls.X25519, false, false},
		{tls.CurveP256, false, false},
	}
	for _, tc := range cases {
		pq, hybrid := groupMeta(tc.group)
		if pq != tc.pq || hybrid != tc.hybrid {
			t.Fatalf("%s: got pq=%v hybrid=%v", tc.group, pq, hybrid)
		}
	}
}

func TestDeepClientProfilesAreUsable(t *testing.T) {
	profiles := deepClientProfiles()
	if len(profiles) < 5 {
		t.Fatalf("expected several client profiles, got %d", len(profiles))
	}
	seen := map[string]bool{}
	for _, p := range profiles {
		if p.name == "" || p.description == "" || p.minVersion == 0 || p.maxVersion == 0 {
			t.Fatalf("incomplete profile: %+v", p)
		}
		if p.maxVersion < p.minVersion {
			t.Fatalf("%s: max version below min version", p.name)
		}
		seen[p.name] = true
		if len(p.suites) == 0 && p.minVersion != tls.VersionTLS13 {
			t.Fatalf("%s: no cipher suites resolved", p.name)
		}
	}
	for _, name := range []string{"modern-tls13", "modern-tls12", "compat-tls12", "legacy-rsa", "legacy-tls10", "hybrid-pq-only"} {
		if !seen[name] {
			t.Fatalf("missing client profile %s", name)
		}
	}
}

func TestDeepFindings(t *testing.T) {
	d := &DeepInfo{
		Groups: []GroupInfo{
			{Name: "X25519MLKEM768", PostQuantum: true, Hybrid: true, TLS13: true},
			{Name: "X25519", TLS13: true},
		},
		CipherPreference: &CipherPreferenceInfo{ServerPreference: true, Order: []string{"A", "B"}, PairsTested: 1},
		ALPN:             []ALPNInfo{{Offered: []string{"h2", "http/1.1"}, Negotiated: "h2", Supported: true}},
		Clients: []ClientProfileInfo{
			{Name: "modern-tls13", Supported: true},
			{Name: "modern-tls12", Supported: true},
		},
		Revocation: &RevocationInfo{Checked: true, CRL: &RevocationCheck{Status: "good"}},
	}
	f := deepFindings(d)
	for _, id := range []string{"deep.groups", "deep.pq_groups", "deep.cipher_order", "deep.alpn", "deep.clients", "revocation.good"} {
		if !hasFinding(f, id) {
			t.Fatalf("expected %s, got %+v", id, f)
		}
	}
	d.Revocation.CRL.Status = "revoked"
	f = deepFindings(d)
	if !hasFinding(f, "revocation.revoked") {
		t.Fatal("expected revocation.revoked")
	}
	d.Clients[0].Supported = false
	f = deepFindings(d)
	if !hasFinding(f, "deep.clients") {
		t.Fatal("expected deep.clients warning")
	}
}

func TestURLPort(t *testing.T) {
	cases := map[string]int{
		"http://example.test/crl":      80,
		"https://example.test/crl":     443,
		"http://example.test:8080/crl": 8080,
	}
	for raw, want := range cases {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		if got := urlPort(u); got != want {
			t.Fatalf("%s: got %d want %d", raw, got, want)
		}
	}
}

func TestSelfSignedRootIsNotALeafFinding(t *testing.T) {
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test Root CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "test.example"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		DNSNames:     []string{"test.example"},
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	leafCert, err := x509.ParseCertificate(leafDER)
	if err != nil {
		t.Fatal(err)
	}

	report := AnalyzeCertificates([]*x509.Certificate{leafCert, caCert}, "test.example")
	if report.Leaf.SelfSigned {
		t.Fatal("leaf signed by the test root must not be reported self-signed")
	}
	var rootSeen bool
	for _, c := range report.Chain {
		if c.IsCA && c.SelfSigned {
			rootSeen = true
		}
	}
	if !rootSeen {
		t.Fatal("expected the root CA to be displayed as a self-signed CA")
	}
	if hasFinding(certPassFindings(report), "chain.selfsigned") {
		t.Fatal("a self-signed root CA must not produce the leaf self-signed finding")
	}
	path := verifiedTrustPath([]*x509.Certificate{leafCert, caCert})
	if len(path) != 2 {
		t.Fatalf("expected a two-cert trust path, got %+v", path)
	}
	if !path[0].IsCA || !path[0].SelfSigned {
		t.Fatalf("trust path must start at the self-signed root CA: %+v", path[0])
	}
	if path[len(path)-1].Source != "leaf" {
		t.Fatalf("trust path must end at the leaf: %+v", path[len(path)-1])
	}
}

func TestParseCertificateBytes(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := makeCert(t, key, false, time.Now().Add(-time.Hour), time.Now().Add(time.Hour), "aia.example")
	if got, err := parseCertificateBytes(cert.Raw); err != nil || len(got) != 1 {
		t.Fatalf("DER parse failed: %v %d", err, len(got))
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
	if got, err := parseCertificateBytes(pemBytes); err != nil || len(got) != 1 {
		t.Fatalf("PEM parse failed: %v %d", err, len(got))
	}
	if _, err := parseCertificateBytes([]byte("not a certificate")); err == nil {
		t.Fatal("expected invalid AIA body to fail")
	}
}

func TestLookupAtOrParentClimbsAndFilters(t *testing.T) {
	query := func(name string, qtype uint16) (*dns.Msg, error) {
		msg := new(dns.Msg)
		switch name {
		case "www.example.com":
			rr, _ := dns.NewRR("www.example.com. 60 IN CNAME example.com.")
			msg.Answer = []dns.RR{rr}
		case "example.com":
			rr, _ := dns.NewRR(`example.com. 60 IN CAA 0 issue "letsencrypt.org"`)
			msg.Answer = []dns.RR{rr}
		}
		return msg, nil
	}
	owner, rrs := lookupAtOrParent(query, "www.example.com", dns.TypeCAA)
	if owner != "example.com" || len(rrs) != 1 {
		t.Fatalf("got owner=%q records=%d", owner, len(rrs))
	}
	if _, ok := rrs[0].(*dns.CAA); !ok {
		t.Fatalf("expected CAA record, got %T", rrs[0])
	}
}

func makeCertChain(t *testing.T) (leaf, intermediate, root *x509.Certificate) {
	t.Helper()
	newKey := func() *ecdsa.PrivateKey {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return key
	}
	rootKey := newKey()
	rootTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(10), Subject: pkix.Name{CommonName: "Test Root"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, &rootKey.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	root, err = x509.ParseCertificate(rootDER)
	if err != nil {
		t.Fatal(err)
	}
	interKey := newKey()
	interTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(11), Subject: pkix.Name{CommonName: "Test Intermediate"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	interDER, err := x509.CreateCertificate(rand.Reader, interTmpl, root, &interKey.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	intermediate, err = x509.ParseCertificate(interDER)
	if err != nil {
		t.Fatal(err)
	}
	leafKey := newKey()
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(12), Subject: pkix.Name{CommonName: "test.example"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		DNSNames: []string{"test.example"}, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, intermediate, &leafKey.PublicKey, interKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err = x509.ParseCertificate(leafDER)
	if err != nil {
		t.Fatal(err)
	}
	return leaf, intermediate, root
}

func TestChainViewTrustedAndUntrusted(t *testing.T) {
	leaf, intermediate, root := makeCertChain(t)
	view := buildChainView([]*x509.Certificate{leaf, intermediate, root}, [][]*x509.Certificate{{leaf, intermediate, root}}, true, "")
	if !view.Trusted || len(view.Nodes) != 3 || len(view.Links) != 2 {
		t.Fatalf("unexpected trusted chain view: %+v", view)
	}
	if !view.Nodes[0].SelfSigned || view.Nodes[2].Source != "leaf" {
		t.Fatalf("trusted chain order is wrong: %+v", view.Nodes)
	}
	for _, link := range view.Links {
		if link.Status != "valid" {
			t.Fatalf("trusted link should be valid: %+v", link)
		}
	}

	view = buildChainView([]*x509.Certificate{leaf, intermediate, root}, nil, false, "unknown authority")
	if view.Trusted || len(view.Nodes) != 3 || len(view.Links) != 2 {
		t.Fatalf("unexpected untrusted chain view: %+v", view)
	}
	if view.Links[0].Status != "untrusted-root" {
		t.Fatalf("expected untrusted root link, got %+v", view.Links[0])
	}
}

func TestChainViewMissingIntermediate(t *testing.T) {
	leaf, _, _ := makeCertChain(t)
	view := buildChainView([]*x509.Certificate{leaf}, nil, false, "unknown authority")
	if len(view.Nodes) != 2 || len(view.Links) != 1 {
		t.Fatalf("unexpected missing-chain view: %+v", view)
	}
	if !view.Nodes[0].Missing {
		t.Fatalf("expected a missing issuer node, got %+v", view.Nodes[0])
	}
	if view.Links[0].Status != "broken" {
		t.Fatalf("expected a broken link, got %+v", view.Links[0])
	}
}

func TestChainViewUsesIssuerOrder(t *testing.T) {
	leaf, intermediate, root := makeCertChain(t)
	view := buildChainView([]*x509.Certificate{leaf, root, intermediate}, nil, false, "")
	if len(view.Nodes) != 3 {
		t.Fatalf("unexpected nodes: %+v", view.Nodes)
	}
	if view.Nodes[0].Subject != root.Subject.String() || view.Nodes[1].Subject != intermediate.Subject.String() || view.Nodes[2].Source != "leaf" {
		t.Fatalf("chain view did not follow issuer order: %+v", view.Nodes)
	}
}
