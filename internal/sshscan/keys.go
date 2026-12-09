// Package sshscan analyzes OpenSSH public keys in the browser/API and can
// inspect a host's offered SSH host keys without authenticating.
package sshscan

import (
	"bytes"
	"crypto/dsa"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/RogerBergling/key-scanner/internal/model"
	"golang.org/x/crypto/ssh"
)

// KeyInfo is the analyzed representation of one SSH public key.
type KeyInfo struct {
	Type              string          `json:"type"`
	Bits              int             `json:"bits"`
	FingerprintSHA256 string          `json:"fingerprint_sha256"`
	FingerprintMD5    string          `json:"fingerprint_md5"`
	Comment           string          `json:"comment,omitempty"`
	Options           []string        `json:"options,omitempty"`
	Format            string          `json:"format"`
	AuthorizedKey     string          `json:"authorized_key"`
	Grade             string          `json:"grade"`
	Score             int             `json:"score"`
	Summary           string          `json:"summary"`
	Findings          []model.Finding `json:"findings"`
}

// ParsePublicKey accepts OpenSSH authorized_keys, RFC4716, PKIX PEM, and raw
// base64 SSH key blobs. Private keys are rejected.
func ParsePublicKey(input string) (ssh.PublicKey, string, []string, string, error) {
	input = strings.TrimSpace(input)
	if input == "" {
		return nil, "", nil, "", errors.New("paste or upload an SSH public key")
	}
	if looksPrivate(input) {
		return nil, "", nil, "", errors.New("this looks like a private key; never paste private keys into a website")
	}

	if strings.HasPrefix(input, "---- BEGIN SSH2 PUBLIC KEY ----") {
		key, comment, err := parseRFC4716(input)
		return key, comment, nil, "RFC4716", err
	}
	if strings.HasPrefix(input, "-----BEGIN PUBLIC KEY-----") {
		block, _ := pem.Decode([]byte(input))
		if block == nil {
			return nil, "", nil, "", errors.New("invalid PEM public key")
		}
		pub, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			return nil, "", nil, "", fmt.Errorf("parse PKIX public key: %w", err)
		}
		key, err := ssh.NewPublicKey(pub)
		if err != nil {
			return nil, "", nil, "", fmt.Errorf("convert to SSH public key: %w", err)
		}
		return key, "", nil, "PKIX-PEM", nil
	}

	key, comment, options, rest, err := ssh.ParseAuthorizedKey([]byte(input))
	if err == nil && len(rest) > 0 && len(bytes.TrimSpace(rest)) > 0 {
		// Keep the first key only.
	}
	if err == nil {
		return key, comment, options, "OpenSSH", nil
	}

	if blob, decErr := base64.StdEncoding.DecodeString(stripWhitespace(input)); decErr == nil {
		if key, err := ssh.ParsePublicKey(blob); err == nil {
			return key, "", nil, "OpenSSH-base64", nil
		}
	}
	return nil, "", nil, "", fmt.Errorf("not a recognized SSH public key: %w", err)
}

// AnalyzeKey grades one public key.
func AnalyzeKey(key ssh.PublicKey, comment string, options []string, format string) KeyInfo {
	comment = truncateText(comment, 512)
	options = sanitizeOptions(options)
	info := KeyInfo{
		Type:              key.Type(),
		FingerprintSHA256: ssh.FingerprintSHA256(key),
		FingerprintMD5:    ssh.FingerprintLegacyMD5(key),
		Comment:           comment,
		Options:           options,
		Format:            format,
		AuthorizedKey:     strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key))),
	}
	if comment != "" {
		info.AuthorizedKey += " " + comment
	}
	info.AuthorizedKey = truncateText(info.AuthorizedKey, 8192)
	info.Bits = keyBits(key)

	switch {
	case info.Type == ssh.KeyAlgoED25519:
		info.Findings = append(info.Findings, finding("ssh.ed25519", "Key", "Ed25519 key", "info", "pass",
			"Ed25519 is the recommended default: 256-bit keys, fast, deterministic signatures, and no parameter choices to get wrong.", ""))
	case info.Type == ssh.KeyAlgoSKED25519:
		info.Findings = append(info.Findings, finding("ssh.sk", "Key", "FIDO2/security-key Ed25519 key", "info", "pass",
			"Hardware-backed key; keep a second registered key for recovery.", ""))
	case info.Type == ssh.KeyAlgoSKECDSA256:
		info.Findings = append(info.Findings, finding("ssh.sk", "Key", "FIDO2/security-key ECDSA P-256 key", "info", "pass",
			"Hardware-backed ECDSA-SK key, typically used on older FIDO2 authenticators. Keep a second registered key for recovery.", ""))
	case info.Type == ssh.KeyAlgoECDSA256 || info.Type == ssh.KeyAlgoECDSA384 || info.Type == ssh.KeyAlgoECDSA521:
		info.Findings = append(info.Findings, finding("ssh.ecdsa", "Key", fmt.Sprintf("ECDSA P-%d key", info.Bits), "info", "pass",
			"Strong and widely supported. Ed25519 is usually the better default on modern systems.", ""))
	case info.Type == ssh.KeyAlgoRSA || info.Type == ssh.KeyAlgoRSASHA256 || info.Type == ssh.KeyAlgoRSASHA512:
		switch {
		case info.Bits < 2048:
			info.Findings = append(info.Findings, finding("ssh.rsa_size", "Key", "RSA key is too small", "critical", "fail",
				fmt.Sprintf("RSA %d-bit keys do not meet modern requirements.", info.Bits), "Generate an Ed25519 key, or RSA 3072+ if legacy clients require RSA."))
		case info.Bits < 3072:
			info.Findings = append(info.Findings, finding("ssh.rsa_size", "Key", "RSA key is acceptable but not future-proof", "medium", "warn",
				fmt.Sprintf("RSA %d-bit still works but is below the 3072-bit long-term baseline.", info.Bits), "Prefer Ed25519. If RSA is required, use 3072 or 4096 bits."))
		default:
			info.Findings = append(info.Findings, finding("ssh.rsa_size", "Key", fmt.Sprintf("RSA %d-bit key is strong", info.Bits), "info", "pass",
				"Strong, but larger and slower than Ed25519.", ""))
		}
		info.Findings = append(info.Findings, finding("ssh.rsa_sha1", "Key", "RSA key type is ssh-rsa; use rsa-sha2 signatures", "info", "info",
			"ssh-rsa identifies the RSA key. The deprecated part is the SHA-1 signature algorithm (ssh-rsa), not the key. Modern servers negotiate rsa-sha2-256/512. OpenSSH 8.8+ disables the SHA-1 ssh-rsa signature by default.",
			"Keep the key if it is 3072+ bits and ensure both ends support rsa-sha2-256/512. Ed25519 is still preferable."))
	case info.Type == ssh.KeyAlgoDSA:
		info.Findings = append(info.Findings, finding("ssh.dsa", "Key", "DSA key is obsolete", "critical", "fail",
			"DSA is limited to 1024 bits, uses SHA-1, and is disabled by modern OpenSSH.", "Replace with Ed25519 immediately."))
	default:
		info.Findings = append(info.Findings, finding("ssh.unknown", "Key", "Unknown or unsupported key type", "medium", "warn",
			info.Type, "Use Ed25519 unless a specific compatibility requirement says otherwise."))
	}

	if len(options) > 0 {
		restrictive := false
		for _, o := range options {
			lower := strings.ToLower(o)
			if strings.HasPrefix(lower, "from=") || strings.HasPrefix(lower, "command=") || lower == "restrict" || strings.HasPrefix(lower, "permitopen=") {
				restrictive = true
			}
		}
		if restrictive {
			info.Findings = append(info.Findings, finding("ssh.options", "Authorized keys", "Key has access restrictions", "info", "pass",
				"Options: "+strings.Join(options, ", "), ""))
		} else {
			info.Findings = append(info.Findings, finding("ssh.options", "Authorized keys", "Key has non-restrictive options", "info", "info",
				"Options: "+strings.Join(options, ", "), "Use from=, command=, restrict, or a dedicated tunnel account where possible."))
		}
	}
	if comment != "" && strings.Contains(comment, "@") {
		info.Findings = append(info.Findings, finding("ssh.comment", "Metadata", "Comment contains an email address", "info", "info",
			"Public key comments are not secret and are often published. They can expose personal or infrastructure information.",
			"Use a non-sensitive comment such as a device/host label."))
	}

	info.Grade, info.Score, info.Summary = grade(info.Findings, true)
	return info
}

// AnalyzeInput is the convenience function used by the API.
func AnalyzeInput(input string) (*KeyInfo, error) {
	key, comment, options, format, err := ParsePublicKey(input)
	if err != nil {
		return nil, err
	}
	info := AnalyzeKey(key, comment, options, format)
	return &info, nil
}

func keyBits(key ssh.PublicKey) int {
	if ck, ok := key.(ssh.CryptoPublicKey); ok {
		switch pub := ck.CryptoPublicKey().(type) {
		case *rsa.PublicKey:
			return pub.N.BitLen()
		case *ecdsa.PublicKey:
			return pub.Curve.Params().BitSize
		case ed25519.PublicKey:
			return 256
		case *dsa.PublicKey:
			return pub.P.BitLen()
		}
	}
	switch key.Type() {
	case ssh.KeyAlgoED25519, ssh.KeyAlgoSKED25519:
		return 256
	case ssh.KeyAlgoECDSA256, ssh.KeyAlgoSKECDSA256:
		return 256
	case ssh.KeyAlgoECDSA384:
		return 384
	case ssh.KeyAlgoECDSA521:
		return 521
	case ssh.KeyAlgoDSA:
		return 1024
	}
	return 0
}

func parseRFC4716(input string) (ssh.PublicKey, string, error) {
	lines := strings.Split(input, "\n")
	var body strings.Builder
	var comment string
	inBody := false
	for _, line := range lines {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "---- BEGIN SSH2 PUBLIC KEY ----"):
			inBody = true
		case strings.HasPrefix(line, "---- END SSH2 PUBLIC KEY ----"):
			inBody = false
		case !inBody:
			continue
		case strings.HasPrefix(strings.ToLower(line), "comment:"):
			comment = strings.Trim(strings.TrimSpace(line[len("comment:"):]), `"`)
		case strings.Contains(line, ":") && !strings.Contains(line, "="):
			// Other RFC4716 headers are ignored.
		default:
			body.WriteString(line)
		}
	}
	blob, err := base64.StdEncoding.DecodeString(body.String())
	if err != nil {
		return nil, "", fmt.Errorf("decode RFC4716 body: %w", err)
	}
	key, err := ssh.ParsePublicKey(blob)
	return key, comment, err
}

func truncateText(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

func sanitizeOptions(in []string) []string {
	if len(in) > 20 {
		in = in[:20]
	}
	out := make([]string, 0, len(in))
	for _, option := range in {
		out = append(out, truncateText(option, 256))
	}
	return out
}

func looksPrivate(s string) bool {
	for _, marker := range []string{
		"BEGIN OPENSSH PRIVATE KEY", "BEGIN RSA PRIVATE KEY", "BEGIN EC PRIVATE KEY",
		"BEGIN PRIVATE KEY", "BEGIN ENCRYPTED PRIVATE KEY", "BEGIN SSH2 ENCRYPTED PRIVATE KEY",
		"PuTTY-User-Key-File",
	} {
		if strings.Contains(s, marker) {
			return true
		}
	}
	return false
}

func stripWhitespace(s string) string {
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

func grade(findings []model.Finding, ok bool) (string, int, string) {
	score := 100
	warn := false
	hardFail := false
	for _, f := range findings {
		switch f.Status {
		case "fail":
			if f.Severity == "critical" {
				hardFail = true
			}
			switch f.Severity {
			case "critical":
				score -= 30
			case "high":
				score -= 18
			case "medium":
				score -= 10
			case "low":
				score -= 4
			}
		case "warn":
			warn = true
			switch f.Severity {
			case "critical":
				score -= 15
			case "high":
				score -= 9
			case "medium":
				score -= 5
			case "low":
				score -= 2
			}
		}
	}
	if score < 0 {
		score = 0
	}
	g := "F"
	switch {
	case score >= 90:
		g = "A"
	case score >= 80:
		g = "B"
	case score >= 70:
		g = "C"
	case score >= 60:
		g = "D"
	case score >= 50:
		g = "E"
	}
	if score >= 97 && !warn {
		g = "A+"
	}
	if hardFail {
		g = "F"
		if score > 45 {
			score = 45
		}
	}
	if !ok {
		g = "F"
		if score > 45 {
			score = 45
		}
	}
	return g, score, sshSummary(findings, g)
}

func sshSummary(findings []model.Finding, g string) string {
	if g == "A+" {
		return "Modern SSH key with no meaningful weaknesses."
	}
	var issues []string
	ranked := append([]model.Finding(nil), findings...)
	sort.SliceStable(ranked, func(i, j int) bool {
		return sevRank(ranked[i].Severity) > sevRank(ranked[j].Severity)
	})
	for _, f := range ranked {
		if (f.Status == "fail" || f.Status == "warn") && len(issues) < 3 {
			issues = append(issues, f.Title)
		}
	}
	if len(issues) == 0 {
		return "SSH key analysis completed."
	}
	return strings.Join(issues, "; ") + "."
}

func sevRank(s string) int {
	switch s {
	case "critical":
		return 5
	case "high":
		return 4
	case "medium":
		return 3
	case "low":
		return 2
	default:
		return 1
	}
}
