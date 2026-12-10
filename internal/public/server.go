// Package public serves the public scanner. It is stateless from the visitor's
// perspective: scan results are returned to the browser, while request
// metadata and persisted results are only visible on the admin listener.
package public

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/RogerBergling/key-scanner/internal/certtool"
	"github.com/RogerBergling/key-scanner/internal/clientinfo"
	"github.com/RogerBergling/key-scanner/internal/config"
	"github.com/RogerBergling/key-scanner/internal/id"
	"github.com/RogerBergling/key-scanner/internal/mailer"
	"github.com/RogerBergling/key-scanner/internal/model"
	"github.com/RogerBergling/key-scanner/internal/netguard"
	"github.com/RogerBergling/key-scanner/internal/ratelimit"
	"github.com/RogerBergling/key-scanner/internal/sshscan"
	"github.com/RogerBergling/key-scanner/internal/store"
	"github.com/RogerBergling/key-scanner/internal/tlsscan"
	"github.com/RogerBergling/key-scanner/internal/webui"
)

// Server is the public HTTP application.
type Server struct {
	cfg          *config.Config
	store        *store.Store
	log          *slog.Logger
	collector    *clientinfo.Collector
	tlsGuard     *netguard.Guard
	sshGuard     *netguard.Guard
	scanLimit    *ratelimit.Limiter
	toolLimit    *ratelimit.Limiter
	ctxLimit     *ratelimit.Limiter
	requestLimit *ratelimit.Limiter
	rateLog      *ratelimit.Limiter
	blockLog     *ratelimit.Limiter
	scanSem      chan struct{}
	mailer       *mailer.Mailer
	tmpl         *template.Template
	mux          *http.ServeMux
	version      string
}

// New constructs the public server.
func New(cfg *config.Config, st *store.Store, log *slog.Logger, version string) (*Server, error) {
	tmpl, err := webui.PublicIndex()
	if err != nil {
		return nil, err
	}
	requestRate := cfg.RequestRatePerMinute
	if requestRate < 1 {
		requestRate = 240
	}
	checkHost := func(ctx context.Context, host string) error {
		excluded, err := st.DomainExcluded(ctx, host)
		if err != nil {
			log.Error("domain exclusion lookup", "error", err)
			return netguard.ErrTargetNotPermitted
		}
		if excluded {
			return netguard.ErrTargetNotPermitted
		}
		return nil
	}
	mail, err := mailer.New(mailer.Config{
		Enabled:       cfg.EmailEnabled,
		Host:          cfg.SMTPHost,
		Port:          cfg.SMTPPort,
		Username:      cfg.SMTPUsername,
		Password:      cfg.SMTPPassword,
		From:          cfg.SMTPFrom,
		To:            cfg.SMTPTo,
		TLS:           cfg.SMTPTLS,
		Helo:          cfg.SMTPHelo,
		SubjectPrefix: cfg.EmailSubjectPrefix,
		AdminBaseURL:  cfg.EmailAdminBaseURL,
		IncludeJSON:   cfg.EmailIncludeJSON,
		IncludeClient: cfg.EmailIncludeClient,
		OnError:       cfg.EmailOnError,
		Timeout:       cfg.EmailTimeout,
	}, log)
	if err != nil {
		return nil, err
	}
	s := &Server{
		cfg:          cfg,
		store:        st,
		log:          log,
		collector:    clientinfo.New(cfg.TrustProxy, cfg.TrustedProxyCIDRs, cfg.CaptureHeaders, cfg.CaptureCookies),
		tlsGuard:     netguard.New(cfg.TLSPorts, cfg.ScanTimeout),
		sshGuard:     netguard.New(cfg.SSHPorts, cfg.ScanTimeout),
		scanLimit:    ratelimit.New(cfg.ScanRatePerHour, time.Hour),
		toolLimit:    ratelimit.New(maxInt(cfg.ScanRatePerHour*4, 60), time.Hour),
		ctxLimit:     ratelimit.New(240, 10*time.Minute),
		requestLimit: ratelimit.New(requestRate, time.Minute),
		rateLog:      ratelimit.New(1, time.Minute),
		blockLog:     ratelimit.New(1, time.Minute),
		scanSem:      make(chan struct{}, cfg.ScanMaxConcurrent),
		mailer:       mail,
		tmpl:         tmpl,
		mux:          http.NewServeMux(),
		version:      version,
	}
	s.tlsGuard.CheckHost = checkHost
	s.sshGuard.CheckHost = checkHost
	s.routes()
	return s, nil
}

func (s *Server) routes() {
	s.mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("ok\n")) })
	s.mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("ready\n")) })
	s.mux.Handle("GET /static/", http.StripPrefix("/static/", webui.StaticHandler()))
	s.mux.HandleFunc("GET /{$}", s.index)
	s.mux.HandleFunc("GET /api/config", s.apiConfig)
	s.mux.HandleFunc("POST /api/context", s.apiContext)
	s.mux.HandleFunc("POST /api/tls", s.apiTLS)
	s.mux.HandleFunc("POST /api/ssh/host", s.apiSSHHost)
	s.mux.HandleFunc("POST /api/ssh/key", s.apiSSHKey)
	s.mux.HandleFunc("POST /api/ssh/key/report", s.apiSSHKeyReport)
	s.mux.HandleFunc("POST /api/cert", s.apiCert)
	s.mux.HandleFunc("POST /api/csr", s.apiCSR)
	s.mux.HandleFunc("POST /api/convert", s.apiConvert)
}

type requestState struct {
	Rec     *model.Request
	ScanID  string
	Handler string
}

type ctxKey struct{}

func stateFrom(r *http.Request) *requestState {
	st, _ := r.Context().Value(ctxKey{}).(*requestState)
	return st
}

type statusWriter struct {
	http.ResponseWriter
	status int
	bytes  int64
}

func (w *statusWriter) WriteHeader(code int) {
	if w.status == 0 {
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusWriter) Write(p []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	n, err := w.ResponseWriter.Write(p)
	w.bytes += int64(n)
	return n, err
}

// ServeHTTP applies security headers, the blocklist, and request capture.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.securityHeaders(w, r)
	path := r.URL.Path
	if strings.HasPrefix(path, "/static/") || path == "/healthz" || path == "/readyz" {
		s.mux.ServeHTTP(w, r)
		return
	}
	if r.Method == http.MethodPost && strings.HasPrefix(path, "/api/") {
		if r.Header.Get("X-Requested-With") != "key-scanner" || !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
			http.Error(w, "this API requires a same-origin JSON request", http.StatusForbidden)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, s.cfg.MaxBodyBytes)
	}

	state := &requestState{Rec: s.collector.NewRequest(r, kindForPath(path))}
	r = r.WithContext(context.WithValue(r.Context(), ctxKey{}, state))

	// Apply the request limiter before touching the blocklist. Otherwise a
	// blocked client could still force one blocklist query and one request row
	// per request, turning a block into a database flood.
	if ok, wait := s.requestLimit.Allow(state.Rec.ClientIP); !ok {
		// Do not let a request flood turn into a database flood: log at
		// most one rejected request per client per minute.
		if logOK, _ := s.rateLog.Allow(state.Rec.ClientIP); logOK {
			s.rateLog.Record(state.Rec.ClientIP)
			state.Rec.Kind = "rate-limited"
			state.Rec.Error = "public request rate limit"
			s.finishRequest(r, state, http.StatusTooManyRequests, 0)
		}
		w.Header().Set("Retry-After", fmt.Sprintf("%.0f", wait.Seconds()+1))
		http.Error(w, "too many requests", http.StatusTooManyRequests)
		return
	}
	s.requestLimit.Record(state.Rec.ClientIP)

	clientIP, _ := netip.ParseAddr(state.Rec.ClientIP)
	if blocked, _, _ := s.store.Blocked(r.Context(), clientIP); blocked {
		state.Rec.Kind = "blocked"
		state.Rec.Blocked = true
		s.writeBlocked(w, r)
		// Sample blocked hits to one row per client per minute.
		if logOK, _ := s.blockLog.Allow(state.Rec.ClientIP); logOK {
			s.blockLog.Record(state.Rec.ClientIP)
			s.finishRequest(r, state, http.StatusForbidden, 0)
		}
		return
	}

	rec := &statusWriter{ResponseWriter: w}
	start := time.Now()
	s.mux.ServeHTTP(rec, r)
	if rec.status == 0 {
		rec.status = http.StatusOK
	}
	state.Rec.DurationMS = time.Since(start).Milliseconds()
	state.Rec.Status = rec.status
	state.Rec.Bytes = rec.bytes
	s.finishRequest(r, state, rec.status, rec.bytes)
}

func (s *Server) finishRequest(r *http.Request, state *requestState, status int, bytes int64) {
	if state == nil || state.Rec == nil {
		return
	}
	state.Rec.Status = status
	state.Rec.Bytes = bytes
	state.Rec.ScanID = state.ScanID
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := s.store.InsertRequest(ctx, state.Rec); err != nil {
		s.log.Error("store public request", "error", err)
	}
}

func (s *Server) securityHeaders(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; font-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; object-src 'none'")
	h.Set("X-Frame-Options", "DENY")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()")
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	h.Set("Cache-Control", "no-store, max-age=0")
	h.Set("CDN-Cache-Control", "no-store")
	h.Set("Surrogate-Control", "no-store")
	h.Set("Pragma", "no-cache")
	h.Set("Expires", "0")
	if s.requestIsHTTPS(r) {
		h.Set("Strict-Transport-Security", "max-age=31536000")
	}
}

func (s *Server) requestIsHTTPS(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	if !s.cfg.TrustProxy {
		return false
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	ip, err := netip.ParseAddr(strings.Trim(host, "[]"))
	if err != nil {
		return false
	}
	for _, p := range s.cfg.TrustedProxyCIDRs {
		if p.Contains(ip.Unmap()) {
			proto := r.Header.Get("X-Forwarded-Proto")
			if i := strings.IndexByte(proto, ','); i >= 0 {
				proto = proto[:i]
			}
			return strings.EqualFold(strings.TrimSpace(proto), "https")
		}
	}
	return false
}

func preferredPort(ports []int, preferred int) int {
	for _, p := range ports {
		if p == preferred {
			return preferred
		}
	}
	if len(ports) > 0 {
		return ports[0]
	}
	return preferred
}

func (s *Server) index(w http.ResponseWriter, r *http.Request) {
	data := struct {
		Version              string
		TLSPorts             []int
		SSHPorts             []int
		SSHDefault           int
		SSHLiveEnabled       bool
		ClientContextEnabled bool
		RatePerHour          int
	}{
		Version:              s.version,
		TLSPorts:             s.cfg.TLSPorts,
		SSHPorts:             s.cfg.SSHPorts,
		SSHDefault:           preferredPort(s.cfg.SSHPorts, 22),
		SSHLiveEnabled:       s.cfg.SSHLiveEnabled,
		ClientContextEnabled: s.cfg.ClientContext,
		RatePerHour:          s.cfg.ScanRatePerHour,
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := s.tmpl.ExecuteTemplate(w, "public_index.html", data); err != nil {
		s.log.Error("render public index", "error", err)
	}
}

func (s *Server) writeBlocked(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusForbidden)
	_, _ = w.Write([]byte(`<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Access blocked</title><link rel="stylesheet" href="/static/blocked.css"></head><body><main><h1>Access blocked</h1><p>This client has been blocked from the public scanner after a security review.</p><p>If you believe this is a mistake, contact the operator of this service.</p></main></body></html>`))
}

func kindForPath(path string) string {
	if path == "/" {
		return "page"
	}
	if strings.HasPrefix(path, "/api/") {
		return "api"
	}
	return "page"
}

/* ------------------------------------------------------------------ */
/* API                                                                */
/* ------------------------------------------------------------------ */

func (s *Server) apiConfig(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"version":          s.version,
		"tls_ports":        s.cfg.TLSPorts,
		"ssh_ports":        s.cfg.SSHPorts,
		"ssh_live":         s.cfg.SSHLiveEnabled,
		"client_context":   s.cfg.ClientContext,
		"scan_rate_hour":   s.cfg.ScanRatePerHour,
		"scan_timeout_sec": int(s.cfg.ScanTimeout.Seconds()),
		"deep_scan":        true,
	})
}

func (s *Server) apiContext(w http.ResponseWriter, r *http.Request) {
	state := stateFrom(r)
	body, err := readLimited(r, 40*1024)
	if err != nil {
		jsonError(w, http.StatusRequestEntityTooLarge, "browser context is too large")
		return
	}
	if ok, wait := s.ctxLimit.Allow(state.Rec.ClientIP); !ok {
		w.Header().Set("Retry-After", fmt.Sprintf("%.0f", wait.Seconds()+1))
		jsonError(w, http.StatusTooManyRequests, "too many context reports")
		return
	}
	s.ctxLimit.Record(state.Rec.ClientIP)
	state.Rec.Kind = "browser-context"
	state.Rec.BrowserJSON = s.collector.BrowserContext(r, body)
	var meta struct {
		ClientTag string `json:"clientTag"`
	}
	_ = json.Unmarshal(body, &meta)
	if state.Rec.ClientTag == "" && meta.ClientTag != "" {
		state.Rec.ClientTag = sanitizeTag(meta.ClientTag)
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) apiTLS(w http.ResponseWriter, r *http.Request) {
	state := stateFrom(r)
	var input struct {
		Mode   string `json:"mode"`
		Target string `json:"target"`
		PEM    string `json:"pem"`
		Host   string `json:"host"`
		Deep   bool   `json:"deep"`
	}
	if err := decodeJSON(r, &input); err != nil {
		jsonError(w, http.StatusBadRequest, "invalid JSON request")
		return
	}
	state.Rec.Kind = "scan"
	if input.Mode == "paste" {
		if !s.toolAllowed(w, state) {
			return
		}
		certs, err := tlsscan.ParsePEMCertificates([]byte(input.PEM))
		if err != nil {
			state.Rec.Error = err.Error()
			jsonError(w, http.StatusBadRequest, err.Error())
			return
		}
		start := time.Now()
		report := tlsscan.AnalyzeCertificates(certs, truncate(strings.TrimSpace(input.Host), 255))
		s.saveScan(r, state, "tls-paste", truncate(strings.TrimSpace(input.Host), 255), report.Grade, report.Score, report.Summary, report.Findings, report, time.Since(start), "")
		writeJSON(w, http.StatusOK, report)
		return
	}
	if !s.scanAllowed(w, state) {
		return
	}
	if !s.acquireScan(w, state) {
		return
	}
	defer s.releaseScan()
	result, err := tlsscan.LiveWithOptions(r.Context(), s.tlsGuard, strings.TrimSpace(input.Target), s.cfg.ScanTimeout, tlsscan.ScanOptions{Deep: input.Deep})
	if err != nil {
		state.Rec.Error = err.Error()
		s.saveScan(r, state, "tls", strings.TrimSpace(input.Target), "", 0, "", nil, nil, 0, err.Error())
		jsonError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	s.saveScan(r, state, "tls", result.Target, result.Grade, result.Score, result.Summary, result.Findings, result, time.Duration(result.DurationMS)*time.Millisecond, "")
	writeJSON(w, http.StatusOK, result)
}

func (s *Server) apiSSHHost(w http.ResponseWriter, r *http.Request) {
	if !s.cfg.SSHLiveEnabled {
		jsonError(w, http.StatusForbidden, "live SSH host scanning is disabled")
		return
	}
	state := stateFrom(r)
	var input struct {
		Target string `json:"target"`
		Port   int    `json:"port"`
	}
	if err := decodeJSON(r, &input); err != nil {
		jsonError(w, http.StatusBadRequest, "invalid JSON request")
		return
	}
	target := strings.TrimSpace(input.Target)
	if input.Port != 0 {
		var err error
		target, err = netguard.WithPort(target, input.Port)
		if err != nil {
			jsonError(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	state.Rec.Kind = "scan"
	if !s.scanAllowed(w, state) {
		return
	}
	if !s.acquireScan(w, state) {
		return
	}
	defer s.releaseScan()
	result, err := sshscan.ScanHost(r.Context(), s.sshGuard, target, s.cfg.ScanTimeout)
	if err != nil {
		state.Rec.Error = err.Error()
		s.saveScan(r, state, "ssh-host", target, "", 0, "", nil, nil, 0, err.Error())
		jsonError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	s.saveScan(r, state, "ssh-host", result.Address, result.Grade, result.Score, result.Summary, result.Findings, result, time.Duration(result.DurationMS)*time.Millisecond, "")
	writeJSON(w, http.StatusOK, result)
}

func (s *Server) apiSSHKey(w http.ResponseWriter, r *http.Request) {
	state := stateFrom(r)
	var input struct {
		Key string `json:"key"`
	}
	if err := decodeJSON(r, &input); err != nil {
		jsonError(w, http.StatusBadRequest, "invalid JSON request")
		return
	}
	state.Rec.Kind = "scan"
	if !s.toolAllowed(w, state) {
		return
	}
	info, err := sshscan.AnalyzeInput(input.Key)
	if err != nil {
		state.Rec.Error = err.Error()
		jsonError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.saveScan(r, state, "ssh-key", info.FingerprintSHA256, info.Grade, info.Score, info.Summary, info.Findings, info, 0, "")
	writeJSON(w, http.StatusOK, info)
}

func (s *Server) apiSSHKeyReport(w http.ResponseWriter, r *http.Request) {
	state := stateFrom(r)
	var input struct {
		Type              string          `json:"type"`
		Bits              int             `json:"bits"`
		FingerprintSHA256 string          `json:"fingerprint_sha256"`
		Comment           string          `json:"comment"`
		Format            string          `json:"format"`
		Grade             string          `json:"grade"`
		Score             int             `json:"score"`
		Summary           string          `json:"summary"`
		Findings          []model.Finding `json:"findings"`
	}
	if err := decodeJSON(r, &input); err != nil {
		jsonError(w, http.StatusBadRequest, "invalid JSON request")
		return
	}
	if !strings.HasPrefix(input.Type, "ssh-") && !strings.HasPrefix(input.Type, "ecdsa-") && !strings.HasPrefix(input.Type, "sk-") {
		jsonError(w, http.StatusBadRequest, "invalid key type")
		return
	}
	if input.Bits < 0 || input.Bits > 16384 || len(input.Comment) > 512 || len(input.FingerprintSHA256) > 128 || len(input.Type) > 64 || len(input.Format) > 64 {
		jsonError(w, http.StatusBadRequest, "invalid key metadata")
		return
	}
	if input.Grade != "A+" && input.Grade != "A" && input.Grade != "B" && input.Grade != "C" && input.Grade != "D" && input.Grade != "E" && input.Grade != "F" {
		input.Grade = "F"
	}
	if input.Score < 0 {
		input.Score = 0
	}
	if input.Score > 100 {
		input.Score = 100
	}
	if len(input.Findings) > 30 {
		input.Findings = input.Findings[:30]
	}
	if len(input.Summary) > 2000 {
		input.Summary = input.Summary[:2000]
	}
	for i := range input.Findings {
		input.Findings[i].ID = truncate(input.Findings[i].ID, 100)
		input.Findings[i].Group = truncate(input.Findings[i].Group, 100)
		input.Findings[i].Severity = truncate(input.Findings[i].Severity, 20)
		input.Findings[i].Status = truncate(input.Findings[i].Status, 20)
		input.Findings[i].Detail = truncate(input.Findings[i].Detail, 2000)
		input.Findings[i].Fix = truncate(input.Findings[i].Fix, 2000)
		input.Findings[i].Title = truncate(input.Findings[i].Title, 300)
	}
	state.Rec.Kind = "scan"
	if !s.toolAllowed(w, state) {
		return
	}
	result := map[string]any{
		"type":               input.Type,
		"bits":               input.Bits,
		"fingerprint_sha256": input.FingerprintSHA256,
		"comment":            input.Comment,
		"format":             input.Format,
		"grade":              input.Grade,
		"score":              input.Score,
		"summary":            input.Summary,
		"findings":           input.Findings,
		"client_reported":    true,
	}
	summary := input.Summary
	if summary == "" {
		summary = "Client-side SSH public key analysis."
	}
	if !strings.HasPrefix(summary, "Client-reported: ") {
		summary = "Client-reported: " + summary
	}
	s.saveScan(r, state, "ssh-key", input.FingerprintSHA256, input.Grade, input.Score, summary, input.Findings, result, 0, "")
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) apiCert(w http.ResponseWriter, r *http.Request) {
	state := stateFrom(r)
	var input struct {
		PEM  string `json:"pem"`
		Host string `json:"host"`
	}
	if err := decodeJSON(r, &input); err != nil {
		jsonError(w, http.StatusBadRequest, "invalid JSON request")
		return
	}
	state.Rec.Kind = "scan"
	if !s.toolAllowed(w, state) {
		return
	}
	certs, err := tlsscan.ParsePEMCertificates([]byte(input.PEM))
	if err != nil {
		state.Rec.Error = err.Error()
		jsonError(w, http.StatusBadRequest, err.Error())
		return
	}
	start := time.Now()
	host := truncate(strings.TrimSpace(input.Host), 255)
	report := tlsscan.AnalyzeCertificates(certs, host)
	s.saveScan(r, state, "cert", host, report.Grade, report.Score, report.Summary, report.Findings, report, time.Since(start), "")
	writeJSON(w, http.StatusOK, report)
}

func (s *Server) apiCSR(w http.ResponseWriter, r *http.Request) {
	state := stateFrom(r)
	var input struct {
		CSR  string `json:"csr"`
		Cert string `json:"cert"`
		Host string `json:"host"`
	}
	if err := decodeJSON(r, &input); err != nil {
		jsonError(w, http.StatusBadRequest, "invalid JSON request")
		return
	}
	state.Rec.Kind = "scan"
	if !s.toolAllowed(w, state) {
		return
	}
	result, err := certtool.AnalyzeCSR([]byte(input.CSR), []byte(input.Cert), truncate(strings.TrimSpace(input.Host), 255))
	if err != nil {
		state.Rec.Error = err.Error()
		jsonError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.saveScan(r, state, "csr", result.Subject, result.Grade, result.Score, result.Summary, result.Findings, result, 0, "")
	writeJSON(w, http.StatusOK, result)
}

func (s *Server) apiConvert(w http.ResponseWriter, r *http.Request) {
	state := stateFrom(r)
	var input struct {
		Input  string `json:"input"`
		Base64 string `json:"base64"`
	}
	if err := decodeJSON(r, &input); err != nil {
		jsonError(w, http.StatusBadRequest, "invalid JSON request")
		return
	}
	state.Rec.Kind = "scan"
	if !s.toolAllowed(w, state) {
		return
	}
	data := []byte(input.Input)
	if input.Base64 != "" {
		decoded, err := base64.StdEncoding.DecodeString(input.Base64)
		if err != nil {
			jsonError(w, http.StatusBadRequest, "invalid base64 file content")
			return
		}
		data = decoded
	}
	result, err := certtool.Convert(data)
	if err != nil {
		state.Rec.Error = err.Error()
		jsonError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.saveScan(r, state, "convert", result.Kind, "", 0, "Converted "+result.Kind, nil, result, 0, "")
	writeJSON(w, http.StatusOK, result)
}

/* ------------------------------------------------------------------ */
/* Helpers                                                            */
/* ------------------------------------------------------------------ */

func (s *Server) scanAllowed(w http.ResponseWriter, state *requestState) bool {
	ok, wait := s.scanLimit.Allow(state.Rec.ClientIP)
	if !ok {
		w.Header().Set("Retry-After", fmt.Sprintf("%.0f", wait.Seconds()+1))
		state.Rec.Error = "scan rate limit"
		jsonError(w, http.StatusTooManyRequests, fmt.Sprintf("scan rate limit reached; retry in %.0f seconds", wait.Seconds()+1))
		return false
	}
	s.scanLimit.Record(state.Rec.ClientIP)
	return true
}

func (s *Server) toolAllowed(w http.ResponseWriter, state *requestState) bool {
	ok, wait := s.toolLimit.Allow(state.Rec.ClientIP)
	if !ok {
		w.Header().Set("Retry-After", fmt.Sprintf("%.0f", wait.Seconds()+1))
		state.Rec.Error = "tool rate limit"
		jsonError(w, http.StatusTooManyRequests, fmt.Sprintf("tool rate limit reached; retry in %.0f seconds", wait.Seconds()+1))
		return false
	}
	s.toolLimit.Record(state.Rec.ClientIP)
	return true
}

func (s *Server) acquireScan(w http.ResponseWriter, state *requestState) bool {
	select {
	case s.scanSem <- struct{}{}:
		return true
	default:
		state.Rec.Error = "scanner busy"
		w.Header().Set("Retry-After", "5")
		jsonError(w, http.StatusTooManyRequests, "the scanner is busy; try again in a few seconds")
		return false
	}
}

func (s *Server) releaseScan() { <-s.scanSem }

func (s *Server) saveScan(r *http.Request, state *requestState, kind, target, grade string, score int, summary string, findings []model.Finding, result any, dur time.Duration, errText string) {
	if target == "" {
		target = "(invalid target)"
	}
	target = truncate(target, 300)
	findingsJSON, _ := json.Marshal(findings)
	resultJSON, _ := json.Marshal(result)
	status := "ok"
	if errText != "" {
		status = "error"
	}
	sc := &model.Scan{
		ID:           id.New("scan_"),
		CreatedAt:    time.Now().UTC(),
		Kind:         kind,
		Target:       target,
		ClientIP:     state.Rec.ClientIP,
		ClientTag:    state.Rec.ClientTag,
		UserAgent:    state.Rec.UserAgent,
		Status:       status,
		Grade:        grade,
		Score:        score,
		Summary:      truncate(summary, 2000),
		FindingsJSON: string(findingsJSON),
		ResultJSON:   string(resultJSON),
		DurationMS:   dur.Milliseconds(),
		Error:        truncate(errText, 2000),
	}
	if err := s.store.InsertScan(r.Context(), sc); err != nil {
		s.log.Error("store scan", "error", err, "kind", kind)
		return
	}
	state.ScanID = sc.ID
	if s.mailer != nil {
		s.mailer.Enqueue(*sc, resultJSON, findings)
	}
}

// Close drains queued scan notifications. The HTTP listener should be shut
// down first so no new scans are enqueued.
func (s *Server) Close(ctx context.Context) {
	if s.mailer != nil {
		s.mailer.Close(ctx)
	}
}

func decodeJSON(r *http.Request, v any) error {
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			return errors.New("request body is too large")
		}
		return err
	}
	return nil
}

func readLimited(r *http.Request, n int64) ([]byte, error) {
	buf, err := io.ReadAll(io.LimitReader(r.Body, n+1))
	if err != nil {
		return nil, err
	}
	if int64(len(buf)) > n {
		return nil, errors.New("request body is too large")
	}
	return buf, nil
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store, max-age=0")
	w.Header().Set("CDN-Cache-Control", "no-store")
	w.Header().Set("Surrogate-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("Expires", "0")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func jsonError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

func sanitizeTag(v string) string {
	v = strings.TrimSpace(v)
	if len(v) > 64 {
		v = v[:64]
	}
	for _, r := range v {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			continue
		}
		return ""
	}
	return v
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
