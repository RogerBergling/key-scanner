// Package certtool parses CSRs, certificates, PKCS#7 bundles, and public keys.
// Private keys and PKCS#12 containers are deliberately rejected: they must be
// converted locally with OpenSSL.
package certtool

import (
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"

	"github.com/RogerBergling/key-scanner/internal/model"
	"github.com/RogerBergling/key-scanner/internal/tlsscan"
	"golang.org/x/crypto/ssh"
)

// CSRResult is an analyzed certificate signing request.
type CSRResult struct {
	Subject            string          `json:"subject"`
	SignatureAlgorithm string          `json:"signature_algorithm"`
	PublicKeyAlgorithm string          `json:"public_key_algorithm"`
	KeyBits            int             `json:"key_bits"`
	SignatureValid     bool            `json:"signature_valid"`
	DNSNames           []string        `json:"dns_names,omitempty"`
	IPAddresses        []string        `json:"ip_addresses,omitempty"`
	EmailAddresses     []string        `json:"email_addresses,omitempty"`
	URIs               []string        `json:"uris,omitempty"`
	CertMatch          *bool           `json:"cert_match,omitempty"`
	CertHostnameOK     *bool           `json:"cert_hostname_ok,omitempty"`
	Findings           []model.Finding `json:"findings"`
	Grade              string          `json:"grade"`
	Score              int             `json:"score"`
	Summary            string          `json:"summary"`
	OK                 bool            `json:"ok"`
}

// AnalyzeCSR parses and verifies a CSR. If certPEM is supplied, the public key
// is compared with the certificate; host enables a hostname check.
func AnalyzeCSR(csrData, certData []byte, host string) (*CSRResult, error) {
	csr, err := ParseCSR(csrData)
	if err != nil {
		return nil, err
	}
	sigErr := csr.CheckSignature()
	res := &CSRResult{
		Subject:            csr.Subject.String(),
		SignatureAlgorithm: csr.SignatureAlgorithm.String(),
		PublicKeyAlgorithm: "",
		KeyBits:            0,
		SignatureValid:     sigErr == nil,
		DNSNames:           append([]string(nil), csr.DNSNames...),
		EmailAddresses:     append([]string(nil), csr.EmailAddresses...),
	}
	res.PublicKeyAlgorithm, res.KeyBits = tlsscan.PublicKeyInfo(csr.PublicKey)
	for _, ip := range csr.IPAddresses {
		res.IPAddresses = append(res.IPAddresses, ip.String())
	}
	for _, u := range csr.URIs {
		res.URIs = append(res.URIs, u.String())
	}

	if sigErr != nil {
		res.Findings = append(res.Findings, finding("csr.signature", "CSR", "CSR signature is invalid", "critical", "fail",
			sigErr.Error(), "Regenerate the CSR; do not submit it to a CA."))
	} else {
		res.Findings = append(res.Findings, finding("csr.signature", "CSR", "CSR signature is valid", "info", "pass", "The request was signed by the matching private key.", ""))
	}
	res.Findings = append(res.Findings, keyFindings(csr.PublicKey, csr.SignatureAlgorithm, "CSR")...)

	if len(csr.DNSNames) == 0 && len(csr.IPAddresses) == 0 {
		res.Findings = append(res.Findings, finding("csr.san", "CSR", "CSR has no subjectAltName", "high", "fail",
			"Modern CAs and browsers require SAN entries; CN alone is ignored.", "Add subjectAltName DNS/IP entries, usually via a CSR config file."))
	} else {
		res.Findings = append(res.Findings, finding("csr.san", "CSR", "CSR contains subjectAltName entries", "info", "pass", joinNames(csr), ""))
	}
	if len(csr.Subject.CommonName) > 64 {
		res.Findings = append(res.Findings, finding("csr.cn", "CSR", "Common Name exceeds 64 characters", "low", "warn",
			fmt.Sprintf("CN length is %d.", len(csr.Subject.CommonName)), "Keep CN short; put all names in subjectAltName."))
	}
	for _, dns := range csr.DNSNames {
		if strings.HasPrefix(dns, "*.") && strings.Count(dns, ".") == 1 {
			res.Findings = append(res.Findings, finding("csr.wildcard", "CSR", "Very broad wildcard requested", "low", "warn",
				dns+" is broader than most services need.", "Scope wildcards to a specific second-level domain."))
		}
	}

	if len(certData) > 0 {
		certs, err := tlsscan.ParsePEMCertificates(certData)
		if err != nil {
			return nil, fmt.Errorf("parse certificate: %w", err)
		}
		match := publicKeysEqual(csr.PublicKey, certs[0].PublicKey)
		res.CertMatch = &match
		if match {
			res.Findings = append(res.Findings, finding("csr.cert_match", "CSR", "CSR matches the certificate", "info", "pass", "The certificate contains the same public key as the CSR.", ""))
		} else {
			res.Findings = append(res.Findings, finding("csr.cert_match", "CSR", "CSR does not match the certificate", "high", "fail",
				"The certificate public key differs from the CSR public key; it may have been replaced or re-keyed.",
				"Confirm you are comparing the right CSR and certificate pair."))
		}
		if host != "" {
			ok := certs[0].VerifyHostname(host) == nil
			res.CertHostnameOK = &ok
			if !ok {
				res.Findings = append(res.Findings, finding("csr.cert_hostname", "CSR", "Certificate does not match the hostname", "high", "fail",
					host+" is not present in the certificate SAN.", "Reissue for the exact hostname."))
			}
		}
	}

	res.Grade, res.Score, _ = tlsscan.Grade(res.Findings, res.SignatureValid, true)
	res.Summary = csrSummary(res.Findings, res.SignatureValid)
	res.OK = res.SignatureValid
	return res, nil
}

// ParseCSR accepts PEM or DER certificate signing requests.
func ParseCSR(data []byte) (*x509.CertificateRequest, error) {
	if looksLikePrivateKey(data) {
		return nil, errors.New("private keys are not accepted; paste only the CSR")
	}
	rest := data
	for {
		block, next := pem.Decode(rest)
		if block == nil {
			break
		}
		rest = next
		switch block.Type {
		case "CERTIFICATE REQUEST", "NEW CERTIFICATE REQUEST":
			return x509.ParseCertificateRequest(block.Bytes)
		case "PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY", "OPENSSH PRIVATE KEY", "ENCRYPTED PRIVATE KEY":
			return nil, errors.New("private keys are not accepted; paste only the CSR")
		}
	}
	if csr, err := x509.ParseCertificateRequest(data); err == nil {
		return csr, nil
	}
	return nil, errors.New("no PEM or DER certificate signing request found")
}

// ConvertResult is the output of the format converter.
type ConvertResult struct {
	Kind     string             `json:"kind"`
	Count    int                `json:"count"`
	PEM      string             `json:"pem,omitempty"`
	DER      []string           `json:"der_base64,omitempty"`
	Text     string             `json:"text,omitempty"`
	Details  []tlsscan.CertInfo `json:"details,omitempty"`
	CSR      *CSRResult         `json:"csr,omitempty"`
	SSHKeys  []string           `json:"ssh_authorized_keys,omitempty"`
	Commands []Command          `json:"commands,omitempty"`
	Warnings []string           `json:"warnings,omitempty"`
}

// Command is a copyable local OpenSSL command shown with a result.
type Command struct {
	Title   string `json:"title"`
	Command string `json:"command"`
}

// Convert detects PEM, DER (base64), PKCS#7, certificate, CSR, and public key
// input and returns normalized output.
func Convert(input []byte) (*ConvertResult, error) {
	if len(input) == 0 {
		return nil, errors.New("paste a certificate, CSR, PKCS#7 bundle, or public key")
	}
	if len(input) > 1<<20 {
		return nil, errors.New("input is too large (maximum 1 MiB)")
	}
	if looksLikePrivateKey(input) {
		return nil, errors.New("private keys and PKCS#12 files are not accepted online; use the local OpenSSL commands shown on this page")
	}
	raw := input
	trimmed := strings.TrimSpace(string(input))
	res := &ConvertResult{}

	// PEM handling first.
	if strings.Contains(trimmed, "-----BEGIN") {
		rest := []byte(trimmed)
		var certs []*x509.Certificate
		var csr *x509.CertificateRequest
		var pub any
		for {
			block, next := pem.Decode(rest)
			if block == nil {
				break
			}
			rest = next
			switch block.Type {
			case "CERTIFICATE", "TRUSTED CERTIFICATE":
				parsed, err := x509.ParseCertificates(block.Bytes)
				if err != nil {
					return nil, err
				}
				certs = append(certs, parsed...)
			case "CERTIFICATE REQUEST", "NEW CERTIFICATE REQUEST":
				csr, _ = x509.ParseCertificateRequest(block.Bytes)
			case "PUBLIC KEY":
				pub, _ = x509.ParsePKIXPublicKey(block.Bytes)
			case "PKCS7", "CMS":
				raw = block.Bytes
			case "PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY", "OPENSSH PRIVATE KEY", "ENCRYPTED PRIVATE KEY":
				return nil, errors.New("private keys are not accepted online; use OpenSSL locally")
			}
		}
		if len(certs) > 0 {
			return certConvert(certs, res)
		}
		if csr != nil {
			return csrConvert(csr, res)
		}
		if pub != nil {
			return publicKeyConvert(pub, res)
		}
		if len(raw) == len(input) {
			// No recognized PEM block; fall through to DER/PKCS#7.
		}
	} else {
		// Accept base64 input from file uploads or copy/paste.
		if decoded, err := base64.StdEncoding.DecodeString(stripBase64Whitespace(trimmed)); err == nil {
			raw = decoded
		} else if decoded, err := base64.RawStdEncoding.DecodeString(stripBase64Whitespace(trimmed)); err == nil {
			raw = decoded
		}
	}

	if certs, err := tlsscan.ParsePEMCertificates(raw); err == nil && len(certs) > 0 {
		return certConvert(certs, res)
	}
	if certs, err := parsePKCS7(raw); err == nil && len(certs) > 0 {
		res.Warnings = append(res.Warnings, "PKCS#7/SignedData can contain signer information; this tool extracts certificates only.")
		return certConvert(certs, res)
	}
	if csr, err := x509.ParseCertificateRequest(raw); err == nil {
		return csrConvert(csr, res)
	}
	if pub, err := x509.ParsePKIXPublicKey(raw); err == nil {
		return publicKeyConvert(pub, res)
	}
	if key, comment, _, _, err := ssh.ParseAuthorizedKey(input); err == nil {
		res.Kind = "ssh-public-key"
		line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))
		if comment != "" {
			line += " " + comment
		}
		res.SSHKeys = []string{line}
		res.Text = fmt.Sprintf("SSH key type: %s\nSHA256 fingerprint: %s\n", key.Type(), ssh.FingerprintSHA256(key))
		res.Commands = sshCommands()
		return res, nil
	}
	return nil, errors.New("unrecognized input: expected PEM/DER certificate, CSR, PKCS#7, or public key (PKCS#12/private keys are intentionally rejected)")
}

func certConvert(certs []*x509.Certificate, res *ConvertResult) (*ConvertResult, error) {
	res.Kind = "certificate-chain"
	res.Count = len(certs)
	var pemOut strings.Builder
	for _, c := range certs {
		pemOut.Write(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}))
		res.DER = append(res.DER, base64.StdEncoding.EncodeToString(c.Raw))
	}
	res.PEM = pemOut.String()
	report := tlsscan.AnalyzeCertificates(certs, "")
	res.Details = append(res.Details, report.Chain...)
	res.Text = fmt.Sprintf("Certificates: %d\nGrade: %s (%d/100)\n%s\n", len(certs), report.Grade, report.Score, report.Summary)
	res.Commands = certCommands()
	return res, nil
}

func csrConvert(csr *x509.CertificateRequest, res *ConvertResult) (*ConvertResult, error) {
	analysis, err := AnalyzeCSR(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr.Raw}), nil, "")
	if err != nil {
		return nil, err
	}
	res.Kind = "csr"
	res.Count = 1
	res.PEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr.Raw}))
	res.DER = []string{base64.StdEncoding.EncodeToString(csr.Raw)}
	res.CSR = analysis
	res.Text = "CSR subject: " + csr.Subject.String() + "\nSignature valid: " + fmt.Sprint(analysis.SignatureValid) + "\n"
	res.Commands = csrCommands()
	return res, nil
}

func publicKeyConvert(pub any, res *ConvertResult) (*ConvertResult, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, err
	}
	res.Kind = "public-key"
	res.Count = 1
	res.PEM = string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	res.DER = []string{base64.StdEncoding.EncodeToString(der)}
	alg, bits := tlsscan.PublicKeyInfo(pub)
	res.Text = fmt.Sprintf("Public key algorithm: %s\nKey size: %d bits\n", alg, bits)
	if sshKey, err := ssh.NewPublicKey(pub); err == nil {
		res.SSHKeys = []string{strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshKey)))}
	}
	res.Commands = publicKeyCommands()
	return res, nil
}

// parsePKCS7 extracts certificates from a der-encoded PKCS#7 SignedData.
func parsePKCS7(data []byte) ([]*x509.Certificate, error) {
	type contentInfo struct {
		ContentType asn1.ObjectIdentifier
		Content     asn1.RawValue `asn1:"explicit,tag:0"`
	}
	type signedData struct {
		Version          int
		DigestAlgorithms asn1.RawValue
		EncapContentInfo asn1.RawValue
		Certificates     asn1.RawValue `asn1:"optional,tag:0"`
		CRLs             asn1.RawValue `asn1:"optional,tag:1"`
		SignerInfos      asn1.RawValue
	}
	var ci contentInfo
	if _, err := asn1.Unmarshal(data, &ci); err != nil {
		return nil, err
	}
	if len(ci.Content.Bytes) == 0 {
		return nil, errors.New("no PKCS#7 content")
	}
	var sd signedData
	if _, err := asn1.Unmarshal(ci.Content.Bytes, &sd); err != nil {
		return nil, err
	}
	if len(sd.Certificates.Bytes) == 0 {
		return nil, errors.New("PKCS#7 contains no certificates")
	}
	rest := sd.Certificates.Bytes
	var out []*x509.Certificate
	for len(rest) > 0 {
		var raw asn1.RawValue
		next, err := asn1.Unmarshal(rest, &raw)
		if err != nil {
			break
		}
		rest = next
		cert, err := x509.ParseCertificate(raw.FullBytes)
		if err == nil {
			out = append(out, cert)
			if len(out) > 32 {
				return nil, errors.New("too many certificates in PKCS#7 (maximum 32)")
			}
		}
	}
	if len(out) == 0 {
		return nil, errors.New("no certificates decoded from PKCS#7")
	}
	return out, nil
}

func keyFindings(pub any, sig x509.SignatureAlgorithm, group string) []model.Finding {
	var out []model.Finding
	alg, bits := tlsscan.PublicKeyInfo(pub)
	switch alg {
	case "RSA":
		if bits < 2048 {
			out = append(out, finding("csr.key.weak", group, "RSA key is too small", "critical", "fail",
				fmt.Sprintf("RSA %d-bit", bits), "Generate RSA 3072+ or ECDSA P-256."))
		} else if bits < 3072 {
			out = append(out, finding("csr.key.legacy", group, "RSA key is acceptable but not future-proof", "medium", "warn",
				fmt.Sprintf("RSA %d-bit", bits), "Use RSA 3072+ or ECDSA P-256/Ed25519."))
		} else {
			out = append(out, finding("csr.key.ok", group, fmt.Sprintf("RSA %d-bit key is strong", bits), "info", "pass", "", ""))
		}
	case "ECDSA":
		if bits < 256 {
			out = append(out, finding("csr.key.weak", group, "ECDSA curve is too small", "critical", "fail",
				fmt.Sprintf("ECDSA %d-bit", bits), "Use P-256 or stronger."))
		} else {
			out = append(out, finding("csr.key.ok", group, fmt.Sprintf("ECDSA P-%d key is strong", bits), "info", "pass", "", ""))
		}
	case "Ed25519":
		out = append(out, finding("csr.key.ok", group, "Ed25519 key is strong", "info", "pass", "", ""))
	default:
		out = append(out, finding("csr.key.weak", group, "Unsupported or obsolete key algorithm", "high", "fail",
			alg, "Use ECDSA P-256, Ed25519, or RSA 3072+."))
	}
	sigName := sig.String()
	if sig == x509.UnknownSignatureAlgorithm || strings.Contains(sigName, "SHA1") || strings.Contains(sigName, "MD5") {
		out = append(out, finding("csr.sigalg", group, "Weak signature algorithm", "high", "fail", sigName, "Use SHA-256 or stronger."))
	}
	return out
}

func csrSummary(findings []model.Finding, valid bool) string {
	if !valid {
		return "CSR signature is invalid; do not send this request to a CA."
	}
	for _, f := range findings {
		if f.Status == "fail" || f.Status == "warn" {
			return "Review before submitting: " + f.Title + "."
		}
	}
	return "CSR signature valid, modern key, and subjectAltName entries present."
}

func publicKeysEqual(a, b any) bool {
	ab, err1 := x509.MarshalPKIXPublicKey(a)
	bb, err2 := x509.MarshalPKIXPublicKey(b)
	return err1 == nil && err2 == nil && string(ab) == string(bb)
}

func joinNames(csr *x509.CertificateRequest) string {
	names := append([]string(nil), csr.DNSNames...)
	for _, ip := range csr.IPAddresses {
		names = append(names, ip.String())
	}
	return strings.Join(names, ", ")
}

func looksLikePrivateKey(data []byte) bool {
	s := string(data)
	for _, marker := range []string{
		"-----BEGIN PRIVATE KEY-----", "-----BEGIN RSA PRIVATE KEY-----", "-----BEGIN EC PRIVATE KEY-----",
		"-----BEGIN OPENSSH PRIVATE KEY-----", "-----BEGIN ENCRYPTED PRIVATE KEY-----",
	} {
		if strings.Contains(s, marker) {
			return true
		}
	}
	return false
}

func stripBase64Whitespace(s string) string {
	return strings.Map(func(r rune) rune {
		switch r {
		case '\n', '\r', '\t', ' ':
			return -1
		}
		return r
	}, s)
}

func finding(id, group, title, severity, status, detail, fix string) model.Finding {
	return model.Finding{ID: id, Group: group, Title: title, Severity: severity, Status: status, Detail: detail, Fix: fix}
}

func certCommands() []Command {
	return []Command{
		{"PEM → DER", "openssl x509 -in cert.pem -outform DER -out cert.der"},
		{"DER → PEM", "openssl x509 -inform DER -in cert.der -out cert.pem"},
		{"Inspect certificate", "openssl x509 -in cert.pem -noout -text"},
		{"Verify against a chain", "openssl verify -CAfile chain.pem -untrusted chain.pem leaf.pem"},
		{"PEM chain → PKCS#7", "openssl crl2pkcs7 -nocrl -certfile chain.pem -out chain.p7b -outform DER"},
		{"PKCS#7 → PEM", "openssl pkcs7 -in chain.p7b -print_certs -out chain.pem"},
	}
}

func csrCommands() []Command {
	return []Command{
		{"Verify CSR signature", "openssl req -in request.csr -noout -verify"},
		{"Inspect CSR", "openssl req -in request.csr -noout -text"},
		{"CSR → DER", "openssl req -in request.csr -outform DER -out request.der"},
		{"DER → PEM CSR", "openssl req -inform DER -in request.der -out request.csr"},
		{"Check CSR matches certificate", "openssl x509 -in cert.pem -noout -modulus | openssl sha256\nopenssl req -in request.csr -noout -modulus | openssl sha256"},
	}
}

func publicKeyCommands() []Command {
	return []Command{
		{"Public key details", "openssl pkey -pubin -in public.pem -text -noout"},
		{"PKIX PEM → DER", "openssl pkey -pubin -in public.pem -outform DER -out public.der"},
		{"PKCS#12 → PEM (local only)", "openssl pkcs12 -in bundle.p12 -nodes -out bundle.pem"},
	}
}

func sshCommands() []Command {
	return []Command{
		{"Public key fingerprint", "ssh-keygen -lf key.pub"},
		{"Public key → PKIX PEM", "ssh-keygen -e -m PKCS8 -f key.pub > key.pem"},
		{"PKIX PEM → OpenSSH", "ssh-keygen -i -m PKCS8 -f key.pem > key.pub"},
		{"Remove passphrase (local only)", "ssh-keygen -p -f ~/.ssh/id_ed25519"},
	}
}
