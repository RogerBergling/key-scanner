package tlsscan

import (
	"crypto/dsa"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"time"

	"github.com/RogerBergling/key-scanner/internal/model"
)

var (
	oidSCT        = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 4, 2}
	oidTLSFeature = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 24}
)

// ParsePEMCertificates accepts a PEM bundle or DER certificate(s). Private key
// blocks are rejected with an explicit message.
func ParsePEMCertificates(data []byte) ([]*x509.Certificate, error) {
	text := string(data)
	for _, marker := range []string{
		"-----BEGIN PRIVATE KEY-----", "-----BEGIN RSA PRIVATE KEY-----", "-----BEGIN EC PRIVATE KEY-----",
		"-----BEGIN OPENSSH PRIVATE KEY-----", "-----BEGIN ENCRYPTED PRIVATE KEY-----",
	} {
		if strings.Contains(text, marker) {
			return nil, errors.New("private keys are not accepted; paste or upload only certificates, CSRs, and public keys")
		}
	}
	rest := data
	var certs []*x509.Certificate
	for {
		block, next := pem.Decode(rest)
		if block == nil {
			break
		}
		rest = next
		switch block.Type {
		case "CERTIFICATE", "TRUSTED CERTIFICATE", "X509 CERTIFICATE":
			parsed, err := x509.ParseCertificates(block.Bytes)
			if err != nil {
				return nil, fmt.Errorf("parse certificate: %w", err)
			}
			certs = append(certs, parsed...)
		case "PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY", "OPENSSH PRIVATE KEY", "ENCRYPTED PRIVATE KEY":
			return nil, errors.New("private keys are not accepted; paste or upload only certificates, CSRs, and public keys")
		}
	}
	if len(certs) == 0 {
		// Try raw DER, including concatenated certificates.
		if parsed, err := x509.ParseCertificates(data); err == nil && len(parsed) > 0 {
			certs = parsed
		}
	}
	if len(certs) == 0 {
		return nil, errors.New("no PEM or DER certificate found")
	}
	if len(certs) > 32 {
		return nil, errors.New("too many certificates in one request (maximum 32)")
	}
	return certs, nil
}

// AnalyzeCertificates checks a supplied leaf/chain and grades it. Host may be
// empty for offline analysis.
func AnalyzeCertificates(certs []*x509.Certificate, host string) CertReport {
	now := time.Now()
	report := CertReport{}
	if len(certs) == 0 {
		report.Findings = []model.Finding{finding("cert.empty", "Certificate", "No certificate supplied", "critical", "fail", "The input did not contain a certificate.", "Paste a PEM certificate or chain.")}
		report.Grade, report.Score, report.Summary = Grade(report.Findings, false, false)
		return report
	}
	leaf := certs[0]
	report.Leaf = certInfo(leaf, 0, "leaf")

	roots, _ := x509.SystemCertPool()
	intermediates := x509.NewCertPool()
	for _, c := range certs[1:] {
		if c.IsCA {
			intermediates.AddCert(c)
		}
	}

	verifyOpts := x509.VerifyOptions{
		Intermediates: intermediates,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if roots != nil {
		verifyOpts.Roots = roots
	}
	chains, verifyErr := leaf.Verify(verifyOpts)
	report.Trusted = verifyErr == nil
	if verifyErr != nil {
		report.TrustError = verifyErr.Error()
	}
	if report.Trusted && len(chains) > 0 && len(chains[0]) > 0 {
		report.VerifiedBy = chains[0][len(chains[0])-1].Subject.String()
	}

	// Track which certificates are in the verified path and include the
	// verified root in the display chain.
	verified := map[[32]byte]string{}
	var verifiedRoot *x509.Certificate
	if report.Trusted && len(chains) > 0 {
		for i, c := range chains[0] {
			sum := sha256.Sum256(c.Raw)
			source := "intermediate"
			switch {
			case i == 0:
				source = "leaf"
			case i == len(chains[0])-1:
				source = "root"
				verifiedRoot = c
			}
			verified[sum] = source
		}
	}

	seen := map[[32]byte]bool{}
	for i, c := range certs {
		sum := sha256.Sum256(c.Raw)
		if seen[sum] {
			continue
		}
		seen[sum] = true
		info := certInfo(c, len(report.Chain), sourceFor(i, c, verified[sum]))
		if verified[sum] != "" {
			info.InVerifiedPath = true
		}
		report.Chain = append(report.Chain, *info)
	}
	if verifiedRoot != nil {
		sum := sha256.Sum256(verifiedRoot.Raw)
		if !seen[sum] {
			info := certInfo(verifiedRoot, len(report.Chain), "root")
			info.InVerifiedPath = true
			report.Chain = append(report.Chain, *info)
		}
		if now.After(verifiedRoot.NotAfter) {
			report.Findings = append(report.Findings, finding("chain.root_expiry", "Chain", "Trusted root has expired", "high", "fail",
				verifiedRoot.Subject.String()+" expired on "+verifiedRoot.NotAfter.UTC().Format("2006-01-02")+".", "Update the client trust store."))
		} else if verifiedRoot.NotAfter.Sub(now) < 30*24*time.Hour {
			report.Findings = append(report.Findings, finding("chain.root_expiry", "Chain", "Trusted root expires soon", "medium", "warn",
				verifiedRoot.Subject.String()+" expires on "+verifiedRoot.NotAfter.UTC().Format("2006-01-02")+".", "Update the client trust store."))
		}
	}

	hostnameOK := true
	if host != "" && report.Leaf != nil {
		if err := leaf.VerifyHostname(host); err != nil {
			hostnameOK = false
			report.Findings = append(report.Findings, finding("cert.hostname", "Certificate", "Certificate does not match the hostname", "critical", "fail",
				fmt.Sprintf("%s is not covered by the certificate's subjectAltName: %v", host, err),
				"Issue a certificate for this exact hostname, including every name users type."))
		}
	}

	if !report.Trusted {
		report.Findings = append(report.Findings, finding("chain.trusted", "Chain", "Chain is not trusted by public clients", "critical", "fail",
			"OpenSSL/browser verification against the system trust store failed: "+report.TrustError,
			"Send the complete leaf + intermediate chain. If this is a private CA, install that root only on the clients that need it."))
	}
	if report.Trusted {
		report.Findings = append(report.Findings, finding("chain.trusted", "Chain", "Chain validates to a public root", "info", "pass",
			"Verified against the host trust store"+verifiedByText(report.VerifiedBy)+".", ""))
	}

	chainOrderOK := true
	for i := 0; i+1 < len(certs); i++ {
		if certs[i+1].IsCA {
			if err := certs[i].CheckSignatureFrom(certs[i+1]); err != nil {
				chainOrderOK = false
				break
			}
		}
	}
	if !chainOrderOK {
		report.Findings = append(report.Findings, finding("chain.order", "Chain", "Certificate chain order is wrong", "medium", "warn",
			"At least one certificate is not signed by the next certificate in the supplied bundle.",
			"Order the bundle leaf first, then intermediates, ending with the root if you include it."))
	}
	if report.Trusted && len(report.Chain) < 2 {
		report.Findings = append(report.Findings, finding("chain.length", "Chain", "Chain has no visible intermediate", "low", "warn",
			"The leaf appears to be trusted directly or the chain is incomplete.", "Serve the full intermediate chain; some clients and older Android versions require it."))
	}

	if report.Leaf != nil {
		report.Findings = append(report.Findings, leafFindings(leaf, report.Leaf, report.Trusted)...)
	}
	for i, c := range certs {
		if !c.IsCA && i > 0 {
			continue
		}
		if now.After(c.NotAfter) {
			sev := "high"
			if i == 0 {
				sev = "critical"
			}
			report.Findings = append(report.Findings, finding("chain.expired."+fmt.Sprint(i), "Chain", "A certificate in the chain has expired", sev, "fail",
				fmt.Sprintf("%s expired on %s.", c.Subject.String(), c.NotAfter.UTC().Format("2006-01-02")),
				"Renew and redeploy the complete chain before the expiry date."))
		}
		if now.Before(c.NotBefore) {
			report.Findings = append(report.Findings, finding("chain.notyet."+fmt.Sprint(i), "Chain", "A certificate is not valid yet", "high", "fail",
				fmt.Sprintf("%s becomes valid on %s. Check the scanner clock and the certificate's notBefore value.", c.Subject.String(), c.NotBefore.UTC().Format("2006-01-02")), ""))
		}
		if i > 0 && c.IsCA && c.NotAfter.Sub(now) < 30*24*time.Hour && !now.After(c.NotAfter) {
			report.Findings = append(report.Findings, finding("chain.root_expiry."+fmt.Sprint(i), "Chain", "An intermediate or root expires soon", "medium", "warn",
				fmt.Sprintf("%s expires on %s.", c.Subject.String(), c.NotAfter.UTC().Format("2006-01-02")), "Ask the CA for an updated chain."))
		}
	}

	report.Findings = append(report.Findings, certPassFindings(report)...)
	if report.Trusted && len(chains) > 0 {
		report.TrustPath = verifiedTrustPath(chains[0])
	}
	report.ChainView = buildChainView(certs, chains, report.Trusted, report.TrustError)
	report.Grade, report.Score, report.Summary = Grade(report.Findings, report.Trusted, hostnameOK)
	return report
}

// verifiedTrustPath renders Go's verified chain in trust order: root first,
// leaf last. It intentionally uses only the verified path, not every extra
// cross-signed certificate that a server may send.
func verifiedTrustPath(chain []*x509.Certificate) []CertInfo {
	out := make([]CertInfo, 0, len(chain))
	for i := len(chain) - 1; i >= 0; i-- {
		source := "intermediate"
		switch {
		case i == 0:
			source = "leaf"
		case i == len(chain)-1:
			source = "root"
		}
		info := certInfo(chain[i], len(out), source)
		info.InVerifiedPath = true
		out = append(out, *info)
	}
	return out
}

// buildChainView creates a visual trust graph. A trusted chain uses Go's
// verified path. An untrusted chain is walked from the served leaf by issuer
// name, inserting a missing-issuer node when the next certificate is absent.
func buildChainView(certs []*x509.Certificate, verified [][]*x509.Certificate, trusted bool, trustErr string) *ChainView {
	view := &ChainView{Trusted: trusted, Error: trustErr}
	if len(certs) == 0 {
		return view
	}
	if trusted && len(verified) > 0 && len(verified[0]) > 0 {
		chain := verified[0]
		for i := len(chain) - 1; i >= 0; i-- {
			source := "intermediate"
			switch {
			case i == 0:
				source = "leaf"
			case i == len(chain)-1:
				source = "root"
			}
			info := certInfo(chain[i], len(view.Nodes), source)
			info.InVerifiedPath = true
			view.Nodes = append(view.Nodes, *info)
		}
		for i := 0; i+1 < len(view.Nodes); i++ {
			view.Links = append(view.Links, applyChainTime(ChainLink{
				From: i, To: i + 1, Status: "valid",
			}, view.Nodes[i], view.Nodes[i+1]))
		}
		return view
	}

	type step struct {
		cert    *x509.Certificate
		missing bool
		subject string
		edge    ChainLink
	}
	steps := []step{{cert: certs[0]}}
	used := map[*x509.Certificate]bool{certs[0]: true}
	for len(steps) <= len(certs) {
		child := steps[len(steps)-1].cert
		if child == nil {
			break
		}
		if child.CheckSignatureFrom(child) == nil {
			break
		}
		var parent *x509.Certificate
		for _, candidate := range certs[1:] {
			if used[candidate] {
				continue
			}
			if candidate.Subject.String() == child.Issuer.String() {
				parent = candidate
				break
			}
		}
		if parent == nil {
			steps = append(steps, step{
				missing: true,
				subject: child.Issuer.String(),
				edge: ChainLink{
					Status: "broken",
					Detail: "Issuer certificate not served: " + child.Issuer.String(),
				},
			})
			break
		}
		used[parent] = true
		edge := ChainLink{Status: "valid"}
		if err := child.CheckSignatureFrom(parent); err != nil {
			edge.Status = "invalid-signature"
			edge.Detail = err.Error()
		}
		steps = append(steps, step{cert: parent, edge: edge})
		if edge.Status == "invalid-signature" {
			break
		}
	}

	for i := len(steps) - 1; i >= 0; i-- {
		s := steps[i]
		if s.missing {
			view.Nodes = append(view.Nodes, CertInfo{
				Source:  "missing",
				Subject: s.subject,
				IsCA:    true,
				Missing: true,
			})
			continue
		}
		source := "intermediate"
		switch {
		case i == 0:
			source = "leaf"
		case s.cert.CheckSignatureFrom(s.cert) == nil:
			source = "root"
		}
		info := certInfo(s.cert, len(view.Nodes), source)
		view.Nodes = append(view.Nodes, *info)
	}
	for i := 0; i+1 < len(view.Nodes); i++ {
		stepIndex := len(steps) - 1 - i
		if stepIndex < 0 || stepIndex >= len(steps) {
			continue
		}
		link := steps[stepIndex].edge
		link.From = i
		link.To = i + 1
		link = applyChainTime(link, view.Nodes[i], view.Nodes[i+1])
		view.Links = append(view.Links, link)
	}
	if !trusted && len(view.Nodes) > 1 && view.Nodes[0].SelfSigned && len(view.Links) > 0 && view.Links[0].Status == "valid" {
		view.Links[0].Status = "untrusted-root"
		view.Links[0].Detail = "Root is not in the system trust store."
	}
	return view
}

func applyChainTime(link ChainLink, parent, child CertInfo) ChainLink {
	if link.Status == "broken" || link.Status == "invalid-signature" || parent.Missing || child.Missing {
		return link
	}
	now := time.Now()
	if now.After(parent.NotAfter) || now.After(child.NotAfter) {
		link.Status = "expired"
		link.Detail = "A certificate on this link is expired."
		return link
	}
	if now.Before(parent.NotBefore) || now.Before(child.NotBefore) {
		link.Status = "not-yet-valid"
		link.Detail = "A certificate on this link is not valid yet."
	}
	return link
}

func leafFindings(leaf *x509.Certificate, info *CertInfo, trusted bool) []model.Finding {
	var out []model.Finding
	now := time.Now()

	if now.After(leaf.NotAfter) {
		out = append(out, finding("cert.expired", "Certificate", "The leaf certificate has expired", "critical", "fail",
			"Expired on "+leaf.NotAfter.UTC().Format("2006-01-02 15:04 UTC")+".", "Renew it and automate renewal with ACME or your CA."))
	} else if d := int(leaf.NotAfter.Sub(now).Hours() / 24); d < 14 {
		out = append(out, finding("cert.expiry_soon", "Certificate", "Certificate expires within 14 days", "high", "fail",
			fmt.Sprintf("Only %d days remain.", d), "Renew now and verify automated renewal works."))
	} else if d < 30 {
		out = append(out, finding("cert.expiry_soon", "Certificate", "Certificate expires within 30 days", "medium", "warn",
			fmt.Sprintf("Only %d days remain.", d), "Renew and verify automated renewal works."))
	} else {
		out = append(out, finding("cert.expiry", "Certificate", "Certificate is not near expiry", "info", "pass",
			fmt.Sprintf("%d days remain (expires %s).", info.DaysRemaining, leaf.NotAfter.UTC().Format("2006-01-02")), ""))
	}

	validityDays := info.ValidityDays
	switch {
	case validityDays > 398:
		out = append(out, finding("cert.validity", "Certificate", "Validity exceeds browser/CA-Browser Forum limits", "high", "fail",
			fmt.Sprintf("This certificate is valid for %d days. Public TLS certificates issued after 15 March 2026 are limited to 200 days; 398 days was the previous hard limit. Apple and some clients reject longer-lived certificates.", validityDays),
			"Use short-lived certificates (90 days or less) and automate renewal."))
	case validityDays > 200:
		out = append(out, finding("cert.validity", "Certificate", "Validity exceeds the 2026 CA/Browser Forum maximum", "medium", "warn",
			fmt.Sprintf("This certificate is valid for %d days; the public TLS maximum is 200 days (100 days from March 2027, 47 days from March 2029).", validityDays),
			"Move to short-lived certificates and automated renewal."))
	case validityDays > 90:
		out = append(out, finding("cert.validity", "Certificate", "Validity is longer than the 90-day best practice", "info", "info",
			fmt.Sprintf("This certificate is valid for %d days.", validityDays), "90-day certificates limit exposure and make renewal routine."))
	default:
		out = append(out, finding("cert.validity", "Certificate", "Certificate lifetime is modern", "info", "pass",
			fmt.Sprintf("%d days; within the 90-day best practice.", validityDays), ""))
	}

	keyAlg, bits := publicKeyInfo(leaf.PublicKey)
	switch keyAlg {
	case "RSA":
		switch {
		case bits < 2048:
			out = append(out, finding("cert.key.weak", "Certificate", "RSA key is too small", "critical", "fail",
				fmt.Sprintf("RSA %d-bit keys are factorable with well-funded attackers and violate CA/Browser Forum requirements.", bits),
				"Replace the key with RSA 3072+ or, preferably, ECDSA P-256/Ed25519."))
		case bits < 3072:
			out = append(out, finding("cert.key.legacy", "Certificate", "RSA key is acceptable but not future-proof", "medium", "warn",
				fmt.Sprintf("RSA %d-bit is still accepted, but 3072-bit (or ECDSA/Ed25519) is the long-term baseline.", bits),
				"Plan a rotation to RSA 3072+ or ECDSA P-256."))
		default:
			out = append(out, finding("cert.key.ok", "Certificate", fmt.Sprintf("RSA %d-bit key is strong", bits), "info", "pass", "Meets the modern baseline.", ""))
		}
	case "ECDSA":
		if bits < 256 {
			out = append(out, finding("cert.key.weak", "Certificate", "ECDSA curve is too small", "critical", "fail",
				fmt.Sprintf("ECDSA %d-bit is below the 256-bit minimum.", bits), "Use ECDSA P-256, P-384, or Ed25519."))
		} else {
			out = append(out, finding("cert.key.ok", "Certificate", fmt.Sprintf("ECDSA P-%d key is strong", bits), "info", "pass",
				"Modern, small, and fast; preferred for new deployments.", ""))
		}
	case "Ed25519":
		out = append(out, finding("cert.key.ok", "Certificate", "Ed25519 key is strong", "info", "pass", "Modern signature scheme with a compact key.", ""))
	case "DSA":
		out = append(out, finding("cert.key.weak", "Certificate", "DSA keys are obsolete", "critical", "fail",
			"DSA is deprecated and not accepted by modern clients.", "Replace with ECDSA P-256, Ed25519, or RSA 3072+."))
	default:
		out = append(out, finding("cert.key.weak", "Certificate", "Unknown public key algorithm", "high", "fail",
			"The scanner does not recognize this key type.", "Use ECDSA P-256, Ed25519, or RSA 3072+."))
	}

	sig := leaf.SignatureAlgorithm.String()
	if leaf.SignatureAlgorithm == x509.UnknownSignatureAlgorithm || strings.Contains(sig, "MD5") || strings.Contains(sig, "SHA1") {
		out = append(out, finding("cert.signature", "Certificate", "Certificate uses a broken signature algorithm", "critical", "fail",
			"Signature algorithm: "+sig+". SHA-1/MD5 signatures are forgeable and rejected by browsers.", "Reissue with SHA-256, SHA-384, Ed25519, or RSA-PSS."))
	} else {
		out = append(out, finding("cert.signature", "Certificate", "Certificate signature algorithm is modern", "info", "pass", sig, ""))
	}

	if leaf.IsCA {
		out = append(out, finding("cert.is_ca", "Certificate", "Leaf certificate is a CA certificate", "critical", "fail",
			"BasicConstraints CA:TRUE on a server leaf allows it to sign other certificates.", "Issue a dedicated leaf certificate with CA:FALSE."))
	}
	if leaf.KeyUsage != 0 {
		if leaf.KeyUsage&(x509.KeyUsageDigitalSignature|x509.KeyUsageKeyEncipherment) == 0 {
			out = append(out, finding("cert.keyusage", "Certificate", "Certificate key usage does not permit TLS", "high", "fail",
				"Neither digitalSignature nor keyEncipherment is set.", "Reissue with the correct keyUsage extension."))
		}
	}
	if len(leaf.ExtKeyUsage) > 0 {
		ok := false
		for _, u := range leaf.ExtKeyUsage {
			if u == x509.ExtKeyUsageServerAuth || u == x509.ExtKeyUsageAny {
				ok = true
				break
			}
		}
		if !ok {
			out = append(out, finding("cert.eku", "Certificate", "Extended key usage does not include serverAuth", "high", "fail",
				"This certificate was not issued for TLS server authentication.", "Reissue with extendedKeyUsage=serverAuth."))
		}
	}
	if len(leaf.DNSNames) == 0 && len(leaf.IPAddresses) == 0 {
		out = append(out, finding("cert.san", "Certificate", "Certificate has no subjectAltName", "high", "fail",
			"Browsers ignore legacy CN-only certificates.", "Reissue with SAN entries for every hostname."))
	}

	hasSCT := hasExtension(leaf, oidSCT)
	if hasSCT {
		out = append(out, finding("cert.sct", "Certificate", "Certificate Transparency SCTs are embedded", "info", "pass",
			"Modern browsers can verify public logging.", ""))
	} else if trusted {
		out = append(out, finding("cert.sct", "Certificate", "No embedded Certificate Transparency SCTs", "low", "warn",
			"Public certificates should carry SCTs; Chrome used to require them and they improve detection of misissuance.", "Ask the CA to include SCTs, or serve via a CA that does."))
	}

	if hasTLSFeature(leaf, oidTLSFeature, 5) {
		out = append(out, finding("cert.must_staple", "Certificate", "Certificate requires OCSP must-staple", "info", "info",
			"The TLS Feature extension requests status_request; the server must staple a valid OCSP response.", "Verify OCSP stapling remains healthy across renewals."))
	}
	for _, dns := range leaf.DNSNames {
		if strings.HasPrefix(dns, "*.") && strings.Count(dns, "*") == 1 && strings.Count(dns, ".") == 1 {
			out = append(out, finding("cert.wildcard", "Certificate", "Very broad wildcard certificate", "low", "warn",
				dns+" covers every subdomain of a top-level domain label, which is broader than most deployments need.",
				"Scope the wildcard to a specific second-level domain and use separate certificates where possible."))
		}
	}
	return out
}

func certPassFindings(report CertReport) []model.Finding {
	var out []model.Finding
	if report.Leaf == nil {
		return out
	}
	if report.Leaf.SelfSigned {
		out = append(out, finding("chain.selfsigned", "Chain", "Leaf is self-signed", "critical", "fail",
			"Self-signed certificates are not trusted by browsers or public clients.", "Obtain a certificate from a publicly trusted CA or install your private root where required."))
	}
	return out
}

func certInfo(c *x509.Certificate, pos int, source string) *CertInfo {
	now := time.Now()
	alg, bits := publicKeyInfo(c.PublicKey)
	fp := sha256.Sum256(c.Raw)
	info := &CertInfo{
		Position:      pos,
		Subject:       c.Subject.String(),
		Issuer:        c.Issuer.String(),
		Serial:        serialHex(c.SerialNumber),
		NotBefore:     c.NotBefore.UTC(),
		NotAfter:      c.NotAfter.UTC(),
		ValidityDays:  int(c.NotAfter.Sub(c.NotBefore).Hours() / 24),
		DaysRemaining: int(c.NotAfter.Sub(now).Hours() / 24),
		SignatureAlg:  c.SignatureAlgorithm.String(),
		PublicKeyAlg:  alg,
		KeyBits:       bits,
		DNSNames:      append([]string(nil), c.DNSNames...),
		IsCA:          c.IsCA,
		SelfSigned:    isSelfSigned(c),
		SHA256:        colonHex(fp[:]),
		KeyUsage:      keyUsageNames(c.KeyUsage),
		ExtKeyUsage:   extKeyUsageNames(c.ExtKeyUsage),
		MustStaple:    hasTLSFeature(c, oidTLSFeature, 5),
		EmbeddedSCTs:  hasExtension(c, oidSCT),
		OCSPServers:   append([]string(nil), c.OCSPServer...),
		CRLDistPoints: append([]string(nil), c.CRLDistributionPoints...),
		Source:        source,
	}
	for _, ip := range c.IPAddresses {
		info.IPAddresses = append(info.IPAddresses, ip.String())
	}
	info.EmailAddresses = append(info.EmailAddresses, c.EmailAddresses...)
	for _, u := range c.URIs {
		info.URIs = append(info.URIs, u.String())
	}
	return info
}

// PublicKeyInfo returns the algorithm name and nominal bit size of a public
// key. It is shared with the CSR and SSH analyzers.
func PublicKeyInfo(pub any) (string, int) {
	return publicKeyInfo(pub)
}

func publicKeyInfo(pub any) (string, int) {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		return "RSA", k.N.BitLen()
	case *ecdsa.PublicKey:
		return "ECDSA", k.Curve.Params().BitSize
	case ed25519.PublicKey:
		return "Ed25519", 256
	case *dsa.PublicKey:
		return "DSA", k.P.BitLen()
	default:
		return "Unknown", 0
	}
}

func isSelfSigned(c *x509.Certificate) bool {
	if c.Subject.String() != c.Issuer.String() {
		return false
	}
	return c.CheckSignature(c.SignatureAlgorithm, c.RawTBSCertificate, c.Signature) == nil
}

func hasExtension(c *x509.Certificate, oid asn1.ObjectIdentifier) bool {
	for _, ext := range c.Extensions {
		if ext.Id.Equal(oid) {
			return true
		}
	}
	return false
}

func hasTLSFeature(c *x509.Certificate, oid asn1.ObjectIdentifier, feature int) bool {
	for _, ext := range c.Extensions {
		if !ext.Id.Equal(oid) {
			continue
		}
		var features []int
		if _, err := asn1.Unmarshal(ext.Value, &features); err == nil {
			for _, f := range features {
				if f == feature {
					return true
				}
			}
		}
	}
	return false
}

func sourceFor(index int, c *x509.Certificate, verifiedSource string) string {
	if verifiedSource != "" {
		return verifiedSource
	}
	if index == 0 {
		return "leaf"
	}
	if c.IsCA && isSelfSigned(c) {
		return "root"
	}
	return "supplied"
}

func serialHex(n *big.Int) string {
	if n == nil {
		return ""
	}
	s := strings.ToUpper(n.Text(16))
	if len(s)%2 == 1 {
		s = "0" + s
	}
	return colonHexString(s)
}

func colonHex(b []byte) string {
	const hexdigits = "0123456789ABCDEF"
	parts := make([]string, len(b))
	for i, v := range b {
		parts[i] = string([]byte{hexdigits[v>>4], hexdigits[v&0x0f]})
	}
	return strings.Join(parts, ":")
}

func colonHexString(s string) string {
	var parts []string
	for i := 0; i < len(s); i += 2 {
		if i+2 <= len(s) {
			parts = append(parts, s[i:i+2])
		}
	}
	return strings.Join(parts, ":")
}

func verifiedByText(v string) string {
	if v == "" {
		return ""
	}
	return " (root: " + v + ")"
}

func keyUsageNames(u x509.KeyUsage) []string {
	names := []struct {
		bit  x509.KeyUsage
		name string
	}{
		{x509.KeyUsageDigitalSignature, "digitalSignature"},
		{x509.KeyUsageContentCommitment, "contentCommitment"},
		{x509.KeyUsageKeyEncipherment, "keyEncipherment"},
		{x509.KeyUsageDataEncipherment, "dataEncipherment"},
		{x509.KeyUsageKeyAgreement, "keyAgreement"},
		{x509.KeyUsageCertSign, "certSign"},
		{x509.KeyUsageCRLSign, "crlSign"},
		{x509.KeyUsageEncipherOnly, "encipherOnly"},
		{x509.KeyUsageDecipherOnly, "decipherOnly"},
	}
	var out []string
	for _, n := range names {
		if u&n.bit != 0 {
			out = append(out, n.name)
		}
	}
	return out
}

func extKeyUsageNames(us []x509.ExtKeyUsage) []string {
	m := map[x509.ExtKeyUsage]string{
		x509.ExtKeyUsageAny:                            "any",
		x509.ExtKeyUsageServerAuth:                     "serverAuth",
		x509.ExtKeyUsageClientAuth:                     "clientAuth",
		x509.ExtKeyUsageCodeSigning:                    "codeSigning",
		x509.ExtKeyUsageEmailProtection:                "emailProtection",
		x509.ExtKeyUsageIPSECEndSystem:                 "ipsecEndSystem",
		x509.ExtKeyUsageIPSECTunnel:                    "ipsecTunnel",
		x509.ExtKeyUsageIPSECUser:                      "ipsecUser",
		x509.ExtKeyUsageTimeStamping:                   "timeStamping",
		x509.ExtKeyUsageOCSPSigning:                    "ocspSigning",
		x509.ExtKeyUsageMicrosoftServerGatedCrypto:     "microsoftServerGatedCrypto",
		x509.ExtKeyUsageNetscapeServerGatedCrypto:      "netscapeServerGatedCrypto",
		x509.ExtKeyUsageMicrosoftCommercialCodeSigning: "microsoftCommercialCodeSigning",
		x509.ExtKeyUsageMicrosoftKernelCodeSigning:     "microsoftKernelCodeSigning",
	}
	var out []string
	for _, u := range us {
		if n, ok := m[u]; ok {
			out = append(out, n)
		} else {
			out = append(out, fmt.Sprintf("eku(%d)", u))
		}
	}
	return out
}
