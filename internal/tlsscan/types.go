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
	TestedIP    string          `json:"tested_ip,omitempty"`
	IPs         []string        `json:"ips"`
	ScannedAt   time.Time       `json:"scanned_at"`
	DurationMS  int64           `json:"duration_ms"`
	Grade       string          `json:"grade"`
	Score       int             `json:"score"`
	Summary     string          `json:"summary"`
	Findings    []model.Finding `json:"findings"`
	Certificate *CertInfo       `json:"certificate,omitempty"`
	Chain       []CertInfo      `json:"chain,omitempty"`
	TrustPath   []CertInfo      `json:"trust_path,omitempty"`
	ChainView   *ChainView      `json:"chain_view,omitempty"`
	Trusted     bool            `json:"trusted"`
	TrustError  string          `json:"trust_error,omitempty"`
	VerifiedBy  string          `json:"verified_by,omitempty"`
	Protocols   []ProtocolInfo  `json:"protocols"`
	Ciphers     []CipherInfo    `json:"ciphers"`
	ALPN        string          `json:"alpn,omitempty"`
	OCSP        OCSPInfo        `json:"ocsp"`
	Quantum     QuantumInfo     `json:"quantum"`
	Deep        *DeepInfo       `json:"deep,omitempty"`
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

// DeepInfo is the extra evidence gathered by an opt-in deep scan. It is kept
// separate from the fast result so shallow results remain small and comparable.
type DeepInfo struct {
	Addresses        []AddressInfo         `json:"addresses,omitempty"`
	Groups           []GroupInfo           `json:"groups,omitempty"`
	CipherPreference *CipherPreferenceInfo `json:"cipher_preference,omitempty"`
	ALPN             []ALPNInfo            `json:"alpn,omitempty"`
	Clients          []ClientProfileInfo   `json:"clients,omitempty"`
	Revocation       *RevocationInfo       `json:"revocation,omitempty"`
	AIA              *AIAInfo              `json:"aia,omitempty"`
	DNS              *DNSInfo              `json:"dns,omitempty"`
	Probes           int                   `json:"probes"`
	DurationMS       int64                 `json:"duration_ms"`
}

// AddressInfo compares one resolved address family. A dual-stack endpoint can
// serve completely different TLS stacks on IPv4 and IPv6.
type AddressInfo struct {
	IP          string   `json:"ip"`
	Family      string   `json:"family"`
	TLS13       bool     `json:"tls13"`
	TLS12       bool     `json:"tls12"`
	Cipher13    string   `json:"cipher_tls13,omitempty"`
	Cipher12    string   `json:"cipher_tls12,omitempty"`
	Group13     string   `json:"group_tls13,omitempty"`
	WeakCiphers []string `json:"weak_ciphers,omitempty"`
	NoForward   []string `json:"no_forward_secrecy,omitempty"`
	Error       string   `json:"error,omitempty"`
}

// GroupInfo is one TLS key-exchange group probed in isolation.
type GroupInfo struct {
	Name         string `json:"name"`
	PostQuantum  bool   `json:"post_quantum"`
	Hybrid       bool   `json:"hybrid"`
	TLS13        bool   `json:"tls13"`
	TLS12        bool   `json:"tls12"`
	Negotiated13 string `json:"negotiated_tls13,omitempty"`
	Negotiated12 string `json:"negotiated_tls12,omitempty"`
	Error        string `json:"error,omitempty"`
}

// CipherPreferenceInfo reports whether the server enforces its TLS 1.2 cipher
// order or follows the client's order.
type CipherPreferenceInfo struct {
	ServerPreference bool     `json:"server_preference"`
	Order            []string `json:"order,omitempty"`
	PairsTested      int      `json:"pairs_tested"`
	Error            string   `json:"error,omitempty"`
}

// ALPNInfo is one ALPN offer set and the resulting negotiation.
type ALPNInfo struct {
	Offered    []string `json:"offered"`
	Negotiated string   `json:"negotiated,omitempty"`
	Supported  bool     `json:"supported"`
	Error      string   `json:"error,omitempty"`
}

// ClientProfileInfo is a simulated TLS client profile, not a real browser
// fingerprint. It answers "would this class of client connect?".
type ClientProfileInfo struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Supported   bool   `json:"supported"`
	Version     string `json:"version,omitempty"`
	Cipher      string `json:"cipher,omitempty"`
	Error       string `json:"error,omitempty"`
}

// AIAInfo records intermediate certificates fetched from the leaf's AIA URL.
type AIAInfo struct {
	URLs    []string `json:"urls,omitempty"`
	Fetched int      `json:"fetched"`
	Error   string   `json:"error,omitempty"`
}

// RevocationInfo is the live OCSP/CRL result fetched during a deep scan.
type RevocationInfo struct {
	OCSP    *RevocationCheck `json:"ocsp,omitempty"`
	CRL     *RevocationCheck `json:"crl,omitempty"`
	Checked bool             `json:"checked"`
	Error   string           `json:"error,omitempty"`
}

// RevocationCheck is one fetched OCSP response or CRL.
type RevocationCheck struct {
	URL        string    `json:"url"`
	Status     string    `json:"status,omitempty"` // good, revoked, unknown, expired, unavailable
	ThisUpdate time.Time `json:"this_update,omitempty"`
	NextUpdate time.Time `json:"next_update,omitempty"`
	Error      string    `json:"error,omitempty"`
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
	Missing        bool      `json:"missing,omitempty"`
	Source         string    `json:"source,omitempty"` // leaf, intermediate, root, supplied, missing
}

// ChainView is the visual trust graph: nodes are ordered root-first, and each
// link describes the relationship between a parent and its child.
type ChainView struct {
	Nodes   []CertInfo  `json:"nodes"`
	Links   []ChainLink `json:"links"`
	Trusted bool        `json:"trusted"`
	Error   string      `json:"error,omitempty"`
}

// ChainLink is one connector in the visual chain.
type ChainLink struct {
	From   int    `json:"from"`
	To     int    `json:"to"`
	Status string `json:"status"` // valid, broken, invalid-signature, untrusted-root, expired, not-yet-valid
	Detail string `json:"detail,omitempty"`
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
	TrustPath  []CertInfo      `json:"trust_path,omitempty"`
	ChainView  *ChainView      `json:"chain_view,omitempty"`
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
