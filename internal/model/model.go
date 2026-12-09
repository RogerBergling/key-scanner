// Package model contains types shared by the store, scanners, and web UI.
package model

import "time"

// Finding is one graded observation from a scan.
type Finding struct {
	ID       string `json:"id"`
	Group    string `json:"group"`
	Title    string `json:"title"`
	Severity string `json:"severity"` // critical, high, medium, low, info
	Status   string `json:"status"`   // fail, warn, pass, info
	Detail   string `json:"detail"`
	Fix      string `json:"fix,omitempty"`
}

// Request is an observed public HTTP request and the client metadata attached
// to it. It is only ever exposed on the admin listener.
type Request struct {
	ID             string    `json:"id"`
	CreatedAt      time.Time `json:"created_at"`
	Kind           string    `json:"kind"`
	ClientIP       string    `json:"client_ip"`
	RemoteAddr     string    `json:"remote_addr"`
	RemotePort     string    `json:"remote_port"`
	ClientTag      string    `json:"client_tag"`
	Method         string    `json:"method"`
	Scheme         string    `json:"scheme"`
	Host           string    `json:"host"`
	Path           string    `json:"path"`
	Query          string    `json:"query"`
	Proto          string    `json:"proto"`
	UserAgent      string    `json:"user_agent"`
	Referer        string    `json:"referer"`
	AcceptLanguage string    `json:"accept_language"`
	HeadersJSON    string    `json:"headers_json"`
	BrowserJSON    string    `json:"browser_json"`
	ForwardedFor   string    `json:"forwarded_for"`
	TLSJSON        string    `json:"tls_json"`
	Country        string    `json:"country"`
	ASN            string    `json:"asn"`
	ScanID         string    `json:"scan_id"`
	Status         int       `json:"status"`
	DurationMS     int64     `json:"duration_ms"`
	Bytes          int64     `json:"bytes"`
	Blocked        bool      `json:"blocked"`
	Error          string    `json:"error"`
	Note           string    `json:"note"`
}

// Scan is a persisted scan result. Public responses are generated from the
// same result but never served again from the database.
type Scan struct {
	ID           string    `json:"id"`
	CreatedAt    time.Time `json:"created_at"`
	Kind         string    `json:"kind"`
	Target       string    `json:"target"`
	ClientIP     string    `json:"client_ip"`
	ClientTag    string    `json:"client_tag"`
	UserAgent    string    `json:"user_agent"`
	Status       string    `json:"status"`
	Grade        string    `json:"grade"`
	Score        int       `json:"score"`
	Summary      string    `json:"summary"`
	FindingsJSON string    `json:"findings_json"`
	ResultJSON   string    `json:"result_json"`
	DurationMS   int64     `json:"duration_ms"`
	Error        string    `json:"error"`
	Starred      bool      `json:"starred"`
	Note         string    `json:"note"`
	Tags         string    `json:"tags"`
}

// Passkey is a WebAuthn credential bound to one RP ID. Multiple RP domains are
// supported by storing the RP ID alongside each credential.
type Passkey struct {
	ID             string    `json:"id"`
	RPID           string    `json:"rp_id"`
	CredentialJSON string    `json:"credential_json"`
	CredentialID   string    `json:"credential_id"`
	Name           string    `json:"name"`
	SignCount      uint32    `json:"sign_count"`
	CreatedAt      time.Time `json:"created_at"`
	LastUsedAt     time.Time `json:"last_used_at"`
}

// DomainExclusion is an admin-managed domain pattern denied as a live scan
// target. It is matched before DNS resolution.
type DomainExclusion struct {
	ID        string    `json:"id"`
	Pattern   string    `json:"pattern"`
	Note      string    `json:"note"`
	CreatedAt time.Time `json:"created_at"`
}

// Block is an IP or CIDR denied access to the public scanner.
type Block struct {
	ID        string    `json:"id"`
	CIDR      string    `json:"cidr"`
	Note      string    `json:"note"`
	CreatedAt time.Time `json:"created_at"`
}

// Audit is an admin mutation record.
type Audit struct {
	ID       int64     `json:"id"`
	At       time.Time `json:"at"`
	Actor    string    `json:"actor"`
	Action   string    `json:"action"`
	Details  string    `json:"details"`
	ClientIP string    `json:"client_ip"`
}

// Count is a label/count pair used by dashboard queries.
type Count struct {
	Label string `json:"label"`
	Count int64  `json:"count"`
}

// Stats is the admin dashboard summary.
type Stats struct {
	TLS24h      int64
	SSH24h      int64
	Cert24h     int64
	Scans24h    int64
	Requests24h int64
	Blocked24h  int64
	TotalScans  int64
	TotalReqs   int64
	Storage     int64
	Passkeys    int64
	TopTargets  []Count
	TopClients  []Count
	RecentScans []Scan
	Hourly      []Count
}
