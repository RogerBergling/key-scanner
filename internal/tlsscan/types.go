// Package tlsscan performs live TLS diagnostics and offline certificate-chain
// grading. Results are graded, persisted by the caller, and only shown to the
// requester and the authenticated admin.
package tlsscan

import (
	"crypto/x509"
	"time"

	"github.com/RogerBergling/key-scanner/internal/model"
)

// Result is the complete output of a live TLS scan.
type Result struct {
	Target      string          `json:"target"`
	Address     string          `json:"address"`
	IPs         []string        `json:"ips"`
	ScannedAt   time.Time       `json:"scanned_at"`
	DurationMS  int64           `json:"duration_ms"`
	Grade       string          `json:"grade"`
	Score       int             `json:"score"`
	Summary     string          `json:"summary"`
	Findings    []model.Finding `json:"findings"`
	Certificate *CertInfo       `json:"certificate,omitempty"`
	Chain       []CertInfo      `json:"chain,omitempty"`
	Trusted     bool            `json:"trusted"`
	TrustError  string          `json:"trust_error,omitempty"`
	VerifiedBy  string          `json:"verified_by,omitempty"`
	Protocols   []ProtocolInfo  `json:"protocols"`
	Ciphers     []CipherInfo    `json:"ciphers"`
	ALPN        string          `json:"alpn,omitempty"`
	OCSP        OCSPInfo        `json:"ocsp"`
	Quantum     QuantumInfo     `json:"quantum"`
	HTTP        *HTTPInfo       `json:"http,omitempty"`
	Notes       []string        `json:"notes,omitempty"`
}

// QuantumInfo separates the two post-quantum migrations that matter for TLS:
// key exchange protects session traffic, while certificate signatures protect
// authentication. Live scanners can observe the negotiated group, but a hybrid
// post-quantum key exchange does not make the certificate signature quantum-safe.
type QuantumInfo struct {
	KeyExchange     string `json:"key_exchange,omitempty"`
	KeyExchangeType string `json:"key_exchange_type,omitempty"`
	KeyExchangePQ   bool   `json:"key_exchange_post_quantum"`
	Signature       string `json:"signature,omitempty"`
	SignaturePQ     bool   `json:"signature_post_quantum"`
}

// CertInfo is the display-safe representation of one certificate.
type CertInfo struct {
	Position       int       `json:"position"`
	Subject        string    `json:"subject"`
	Issuer         string    `json:"issuer"`
	Serial         string    `json:"serial"`
	NotBefore      time.Time `json:"not_before"`
	NotAfter       time.Time `json:"not_after"`
	ValidityDays   int       `json:"validity_days"`
	DaysRemaining  int       `json:"days_remaining"`
	SignatureAlg   string    `json:"signature_algorithm"`
	PublicKeyAlg   string    `json:"public_key_algorithm"`
	KeyBits        int       `json:"key_bits"`
	DNSNames       []string  `json:"dns_names,omitempty"`
	IPAddresses    []string  `json:"ip_addresses,omitempty"`
	EmailAddresses []string  `json:"email_addresses,omitempty"`
	URIs           []string  `json:"uris,omitempty"`
	IsCA           bool      `json:"is_ca"`
	SelfSigned     bool      `json:"self_signed"`
	SHA256         string    `json:"sha256"`
	KeyUsage       []string  `json:"key_usage,omitempty"`
	ExtKeyUsage    []string  `json:"ext_key_usage,omitempty"`
	MustStaple     bool      `json:"must_staple"`
	EmbeddedSCTs   bool      `json:"embedded_scts"`
	OCSPServers    []string  `json:"ocsp_servers,omitempty"`
	CRLDistPoints  []string  `json:"crl_distribution_points,omitempty"`
	InVerifiedPath bool      `json:"in_verified_path"`
	Source         string    `json:"source,omitempty"` // leaf, intermediate, root, supplied
}

// ProtocolInfo records whether a protocol version could be negotiated.
type ProtocolInfo struct {
	Version   string `json:"version"`
	Supported bool   `json:"supported"`
	Cipher    string `json:"cipher,omitempty"`
	Error     string `json:"error,omitempty"`
}

// CipherInfo records one TLS 1.2 cipher suite probe.
type CipherInfo struct {
	Name      string `json:"name"`
	ID        uint16 `json:"id"`
	Supported bool   `json:"supported"`
	Secure    bool   `json:"secure"`
	Forward   bool   `json:"forward_secrecy"`
	AEAD      bool   `json:"aead"`
}

// OCSPInfo describes stapled OCSP status.
type OCSPInfo struct {
	Stapled    bool      `json:"stapled"`
	Status     string    `json:"status,omitempty"`
	ThisUpdate time.Time `json:"this_update,omitempty"`
	NextUpdate time.Time `json:"next_update,omitempty"`
	Error      string    `json:"error,omitempty"`
}

// HSTSInfo is the parsed Strict-Transport-Security policy.
type HSTSInfo struct {
	Present          bool   `json:"present"`
	Raw              string `json:"raw,omitempty"`
	MaxAge           int64  `json:"max_age"`
	IncludeSubDomain bool   `json:"include_subdomains"`
	Preload          bool   `json:"preload"`
}

// CookieInfo reports cookie flags without values.
type CookieInfo struct {
	Name     string `json:"name"`
	Secure   bool   `json:"secure"`
	HTTPOnly bool   `json:"http_only"`
	SameSite string `json:"same_site,omitempty"`
	PrefixOK bool   `json:"prefix_ok"`
}

// HTTPInfo is the result of the HTTP→HTTPS and security-header probe.
type HTTPInfo struct {
	HTTPStatus      int               `json:"http_status"`
	HTTPLocation    string            `json:"http_location,omitempty"`
	HTTPSStatus     int               `json:"https_status"`
	RedirectToHTTPS bool              `json:"redirect_to_https"`
	FinalURL        string            `json:"final_url,omitempty"`
	HSTS            HSTSInfo          `json:"hsts"`
	Headers         map[string]string `json:"headers"`
	Cookies         []CookieInfo      `json:"cookies,omitempty"`
	Server          string            `json:"server,omitempty"`
	PoweredBy       string            `json:"powered_by,omitempty"`
	Error           string            `json:"error,omitempty"`
	HTTPError       string            `json:"http_error,omitempty"`
}

// CertReport is the offline certificate/chain analysis.
type CertReport struct {
	Leaf       *CertInfo       `json:"leaf,omitempty"`
	Chain      []CertInfo      `json:"chain,omitempty"`
	Trusted    bool            `json:"trusted"`
	TrustError string          `json:"trust_error,omitempty"`
	VerifiedBy string          `json:"verified_by,omitempty"`
	Findings   []model.Finding `json:"findings"`
	Grade      string          `json:"grade"`
	Score      int             `json:"score"`
	Summary    string          `json:"summary"`
}

// Certificates is the parsed input for AnalyzeCertificates.
type Certificates struct {
	Certs []*x509.Certificate
	Host  string
}
