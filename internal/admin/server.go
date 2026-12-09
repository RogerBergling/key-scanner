// Package admin serves the private administration listener. It is protected
// by a socket-peer CIDR allowlist, a password login with optional passkeys,
// server-side sessions, and per-session CSRF tokens.
package admin

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"html/template"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/RogerBergling/key-scanner/internal/config"
	"github.com/RogerBergling/key-scanner/internal/netguard"
	"github.com/RogerBergling/key-scanner/internal/ratelimit"
	"github.com/RogerBergling/key-scanner/internal/store"
	"github.com/RogerBergling/key-scanner/internal/webui"
)

const (
	sessionCookie   = "ks_admin"
	loginCookie     = "ks_login"
	challengeCookie = "ks_wa"
)

// Server is the admin application.
type Server struct {
	cfg        *config.Config
	store      *store.Store
	log        *slog.Logger
	templates  map[string]*template.Template
	loginTmpl  *template.Template
	reportTmpl *template.Template
	mux        *http.ServeMux
	login      *ratelimit.Login
	waLimit    *ratelimit.Limiter
	rateLimit  *ratelimit.Limiter
	tlsGuard   *netguard.Guard
	sshGuard   *netguard.Guard
	scanSem    chan struct{}
	version    string
	started    time.Time
}

// New constructs the admin server.
func New(cfg *config.Config, st *store.Store, log *slog.Logger, version string) (*Server, error) {
	tmpls, err := webui.AdminTemplates()
	if err != nil {
		return nil, err
	}
	loginTmpl, err := webui.LoginTemplate()
	if err != nil {
		return nil, err
	}
	reportTmpl, err := webui.ReportTemplate()
	if err != nil {
		return nil, err
	}
	concurrency := cfg.ScanMaxConcurrent
	if concurrency < 1 {
		concurrency = 4
	}
	s := &Server{
		cfg:        cfg,
		store:      st,
		log:        log,
		templates:  tmpls,
		loginTmpl:  loginTmpl,
		reportTmpl: reportTmpl,
		mux:        http.NewServeMux(),
		login:      ratelimit.NewLogin(cfg.AdminLoginMaxFailed, cfg.AdminLoginWindow),
		waLimit:    ratelimit.New(60, 5*time.Minute),
		rateLimit:  ratelimit.New(600, time.Minute),
		tlsGuard:   netguard.New(cfg.TLSPorts, cfg.ScanTimeout),
		sshGuard:   netguard.New(cfg.SSHPorts, cfg.ScanTimeout),
		scanSem:    make(chan struct{}, concurrency),
		version:    version,
		started:    time.Now(),
	}
	// Admin scans are privileged: private and loopback targets are allowed.
	// The public listener keeps public-only guards and domain exclusions.
	s.tlsGuard.AllowPrivate = true
	s.sshGuard.AllowPrivate = true
	s.routes()
	return s, nil
}

func (s *Server) routes() {
	s.mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("ok\n")) })
	s.mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("ready\n")) })

	s.mux.Handle("GET /static/", http.StripPrefix("/static/", webui.StaticHandler()))

	s.mux.HandleFunc("GET /login", s.loginPage)
	s.mux.HandleFunc("POST /login", s.loginSubmit)
	s.mux.HandleFunc("POST /logout", s.withSession(s.logout))
	s.mux.HandleFunc("POST /passkey/login/begin", s.passkeyLoginBegin)
	s.mux.HandleFunc("POST /passkey/login/finish", s.passkeyLoginFinish)
	s.mux.HandleFunc("POST /passkey/register/begin", s.withSession(s.passkeyRegisterBegin))
	s.mux.HandleFunc("POST /passkey/register/finish", s.withSession(s.passkeyRegisterFinish))
	s.mux.HandleFunc("POST /passkey/{id}/delete", s.withSession(s.passkeyDelete))

	s.mux.HandleFunc("GET /{$}", s.withSession(s.dashboard))
	s.mux.HandleFunc("GET /scan", s.withSession(s.adminScanPage))
	s.mux.HandleFunc("POST /scan", s.withSession(s.adminScanSubmit))
	s.mux.HandleFunc("GET /scans", s.withSession(s.scansPage))
	s.mux.HandleFunc("POST /scans/bulk", s.withSession(s.scansBulk))
	s.mux.HandleFunc("GET /scans/{id}", s.withSession(s.scanDetail))
	s.mux.HandleFunc("POST /scans/{id}/meta", s.withSession(s.scanMeta))
	s.mux.HandleFunc("POST /scans/{id}/delete", s.withSession(s.scanDelete))
	s.mux.HandleFunc("GET /traffic", s.withSession(s.trafficPage))
	s.mux.HandleFunc("GET /traffic/{id}", s.withSession(s.trafficDetail))
	s.mux.HandleFunc("POST /traffic/{id}/delete", s.withSession(s.trafficDelete))
	s.mux.HandleFunc("POST /traffic/{id}/block", s.withSession(s.trafficBlock))
	s.mux.HandleFunc("GET /clients", s.withSession(s.clientsPage))
	s.mux.HandleFunc("GET /blocklist", s.withSession(s.blocklistPage))
	s.mux.HandleFunc("POST /blocklist", s.withSession(s.blocklistAdd))
	s.mux.HandleFunc("POST /blocklist/{id}/delete", s.withSession(s.blocklistDelete))
	s.mux.HandleFunc("GET /exclusions", s.withSession(s.domainExclusionsPage))
	s.mux.HandleFunc("POST /exclusions", s.withSession(s.domainExclusionAdd))
	s.mux.HandleFunc("POST /exclusions/{id}/delete", s.withSession(s.domainExclusionDelete))
	s.mux.HandleFunc("GET /security", s.withSession(s.securityPage))
	s.mux.HandleFunc("GET /audit", s.withSession(s.auditPage))
	s.mux.HandleFunc("GET /purge", s.withSession(s.purgePage))
	s.mux.HandleFunc("POST /purge", s.withSession(s.purgeSubmit))
	s.mux.HandleFunc("GET /metrics", s.withSession(s.metrics))
}

// ServeHTTP applies the network allowlist and security headers.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.securityHeaders(w, r)
	if !s.allowedPeer(r) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if ok, wait := s.rateLimit.Allow(peerIP(r).String()); !ok {
		w.Header().Set("Retry-After", strconv.Itoa(int(wait.Seconds())+1))
		http.Error(w, "too many requests", http.StatusTooManyRequests)
		return
	}
	s.rateLimit.Record(peerIP(r).String())
	if r.Method == http.MethodPost && s.cfg.MaxAdminBody > 0 {
		r.Body = http.MaxBytesReader(w, r.Body, s.cfg.MaxAdminBody)
	}
	s.mux.ServeHTTP(w, r)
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
	if s.secureRequest(r) {
		h.Set("Strict-Transport-Security", "max-age=31536000")
	}
}

func (s *Server) allowedPeer(r *http.Request) bool {
	if len(s.cfg.AdminAllowedCIDRs) == 0 {
		return true
	}
	ip := peerIP(r)
	if !ip.IsValid() {
		return false
	}
	for _, p := range s.cfg.AdminAllowedCIDRs {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

func peerIP(r *http.Request) netip.Addr {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	ip, err := netip.ParseAddr(strings.Trim(host, "[]"))
	if err != nil {
		return netip.Addr{}
	}
	return ip.Unmap()
}

func (s *Server) secureRequest(r *http.Request) bool {
	switch s.cfg.AdminCookieSecure {
	case "true":
		return true
	case "false":
		return false
	}
	if r.TLS != nil {
		return true
	}
	if s.cfg.TrustProxy {
		ip := peerIP(r)
		for _, p := range s.cfg.TrustedProxyCIDRs {
			if p.Contains(ip) {
				if strings.EqualFold(firstValue(r.Header.Get("X-Forwarded-Proto")), "https") {
					return true
				}
			}
		}
	}
	return false
}

func firstValue(v string) string {
	if i := strings.IndexByte(v, ','); i >= 0 {
		return strings.TrimSpace(v[:i])
	}
	return strings.TrimSpace(v)
}

/* ------------------------------------------------------------------ */
/* Sessions and rendering                                             */
/* ------------------------------------------------------------------ */

type baseData struct {
	Title          string
	Active         string
	User           string
	CSRF           string
	Version        string
	Now            time.Time
	Flash          string
	Error          string
	Path           string
	PasskeyEnabled bool
	PasskeyCount   int
	CurrentRPID    string
	SecureContext  bool
}

func (s *Server) base(r *http.Request, sess *store.AdminSession, active, title string) baseData {
	rpID, ok := s.rpIDForHost(r.Host)
	count := 0
	if ok {
		count, _ = s.store.CountPasskeysForRP(r.Context(), rpID)
	}
	return baseData{
		Title:          title,
		Active:         active,
		User:           s.cfg.AdminUser,
		CSRF:           sess.CSRF,
		Version:        s.version,
		Now:            time.Now().UTC(),
		Flash:          flashMessage(r),
		Error:          errorMessage(r),
		Path:           r.URL.Path,
		PasskeyEnabled: ok && count > 0,
		PasskeyCount:   count,
		CurrentRPID:    rpID,
		SecureContext:  s.secureRequest(r) || isLocalHost(r.Host),
	}
}

func (s *Server) render(w http.ResponseWriter, page string, data any) {
	t, ok := s.templates[page]
	if !ok {
		http.Error(w, "template not found", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := t.ExecuteTemplate(w, "layout", data); err != nil {
		s.log.Error("render admin page", "page", page, "error", err)
	}
}

func (s *Server) withSession(fn func(http.ResponseWriter, *http.Request, *store.AdminSession)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		sess, err := s.session(r)
		if err != nil {
			next := url.QueryEscape(truncate(r.URL.RequestURI(), 2048))
			http.Redirect(w, r, "/login?next="+next, http.StatusSeeOther)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			if !s.checkCSRF(r, sess) {
				http.Error(w, "CSRF token invalid", http.StatusForbidden)
				return
			}
		}
		fn(w, r, sess)
	}
}

func (s *Server) session(r *http.Request) (*store.AdminSession, error) {
	c, err := r.Cookie(sessionCookie)
	if err != nil || c.Value == "" {
		return nil, errors.New("no session")
	}
	return s.store.GetAdminSession(r.Context(), hashToken(c.Value))
}

func (s *Server) createSession(w http.ResponseWriter, r *http.Request) error {
	token, err := randomToken()
	if err != nil {
		return err
	}
	csrf, err := randomToken()
	if err != nil {
		return err
	}
	if err := s.store.CreateAdminSession(r.Context(), hashToken(token), s.cfg.AdminUser, csrf, peerIP(r).String(), truncate(r.UserAgent(), 512), s.cfg.AdminSessionTTL); err != nil {
		return err
	}
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookie,
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		Secure:   s.secureRequest(r),
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int(s.cfg.AdminSessionTTL.Seconds()),
	})
	return nil
}

func (s *Server) clearSession(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(sessionCookie); err == nil && c.Value != "" {
		_ = s.store.DeleteAdminSession(r.Context(), hashToken(c.Value))
	}
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: "", Path: "/", HttpOnly: true, Secure: s.secureRequest(r), SameSite: http.SameSiteLaxMode, MaxAge: -1})
}

func (s *Server) checkCSRF(r *http.Request, sess *store.AdminSession) bool {
	token := r.Header.Get("X-CSRF-Token")
	if token == "" {
		token = r.FormValue("csrf")
	}
	return token != "" && secureEqual(token, sess.CSRF)
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request, sess *store.AdminSession) {
	s.clearSession(w, r)
	s.audit(r, "logout", "admin session ended")
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func (s *Server) audit(r *http.Request, action, details string) {
	_ = s.store.Audit(context.Background(), s.cfg.AdminUser, action, details, peerIP(r).String())
}

/* ------------------------------------------------------------------ */
/* Login                                                              */
/* ------------------------------------------------------------------ */

func (s *Server) loginPage(w http.ResponseWriter, r *http.Request) {
	if _, err := s.session(r); err == nil {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	csrf := s.loginCSRF(w, r)
	next := safeNext(r.URL.Query().Get("next"))
	rpID, rpOK := s.rpIDForHost(r.Host)
	count := 0
	if rpOK {
		count, _ = s.store.CountPasskeysForRP(r.Context(), rpID)
	}
	data := struct {
		Title          string
		Version        string
		CSRF           string
		Next           string
		Error          string
		PasskeyEnabled bool
		PasskeyCount   int
		CurrentRPID    string
		SecureContext  bool
	}{
		Title:          "Sign in",
		Version:        s.version,
		CSRF:           csrf,
		Next:           next,
		Error:          errorMessage(r),
		PasskeyEnabled: rpOK && count > 0,
		PasskeyCount:   count,
		CurrentRPID:    rpID,
		SecureContext:  s.secureRequest(r) || isLocalHost(r.Host),
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := s.loginTmpl.ExecuteTemplate(w, "login", data); err != nil {
		s.log.Error("render login", "error", err)
	}
}

func (s *Server) loginCSRF(w http.ResponseWriter, r *http.Request) string {
	if c, err := r.Cookie(loginCookie); err == nil && len(c.Value) >= 16 {
		return c.Value
	}
	token, err := randomToken()
	if err != nil {
		return ""
	}
	http.SetCookie(w, &http.Cookie{
		Name: loginCookie, Value: token, Path: "/", HttpOnly: true,
		Secure: s.secureRequest(r), SameSite: http.SameSiteLaxMode, MaxAge: 600,
	})
	return token
}

func (s *Server) loginSubmit(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid form", http.StatusBadRequest)
		return
	}
	ip := peerIP(r).String()
	if ok, wait := s.login.Allowed(ip); !ok {
		w.Header().Set("Retry-After", strconv.Itoa(int(wait.Seconds())+1))
		http.Error(w, "too many failed attempts; try again later", http.StatusTooManyRequests)
		return
	}
	c, err := r.Cookie(loginCookie)
	if err != nil || !secureEqual(r.FormValue("csrf"), c.Value) {
		http.Error(w, "login form expired; reload and try again", http.StatusForbidden)
		return
	}
	userOK := secureEqual(r.FormValue("username"), s.cfg.AdminUser)
	passOK := secureEqual(r.FormValue("password"), s.cfg.AdminPassword)
	if !userOK || !passOK {
		s.login.Fail(ip)
		s.audit(r, "login_failed", "invalid credentials")
		http.Redirect(w, r, "/login?err=invalid", http.StatusSeeOther)
		return
	}
	s.login.Reset(ip)
	if err := s.createSession(w, r); err != nil {
		s.log.Error("create admin session", "error", err)
		http.Error(w, "could not create session", http.StatusInternalServerError)
		return
	}
	http.SetCookie(w, &http.Cookie{Name: loginCookie, Value: "", Path: "/", MaxAge: -1, HttpOnly: true, Secure: s.secureRequest(r), SameSite: http.SameSiteLaxMode})
	s.audit(r, "login", "password login")
	// #nosec G710 -- safeNext rejects absolute, protocol-relative, backslash,
	// encoded-slash, control-character, and invalid-UTF-8 targets.
	http.Redirect(w, r, safeNext(r.FormValue("next")), http.StatusSeeOther)
}

func safeNext(v string) string {
	if v == "" || len(v) > 2048 || !utf8.ValidString(v) {
		return "/"
	}
	// A backslash or encoded slash can be normalized into //host by some
	// browsers, turning a local path into a protocol-relative redirect.
	lower := strings.ToLower(v)
	if strings.Contains(lower, "%2f") || strings.Contains(lower, "%5c") {
		return "/"
	}
	for _, r := range v {
		if r < 0x20 || r == 0x7f || r == '\\' {
			return "/"
		}
	}
	u, err := url.Parse(v)
	if err != nil || u.Scheme != "" || u.Host != "" || u.User != nil {
		return "/"
	}
	if u.Path == "" || !strings.HasPrefix(u.Path, "/") || strings.HasPrefix(u.Path, "//") {
		return "/"
	}
	for _, r := range u.Path {
		if r < 0x20 || r == 0x7f || r == '\\' {
			return "/"
		}
	}
	return u.RequestURI()
}

/* ------------------------------------------------------------------ */
/* Helpers                                                            */
/* ------------------------------------------------------------------ */

func randomToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func hashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func secureEqual(a, b string) bool {
	ah := sha256.Sum256([]byte(a))
	bh := sha256.Sum256([]byte(b))
	return subtle.ConstantTimeCompare(ah[:], bh[:]) == 1
}

func isLocalHost(host string) bool {
	h := host
	if hh, _, err := net.SplitHostPort(host); err == nil {
		h = hh
	}
	h = strings.ToLower(strings.Trim(h, "[]"))
	return h == "localhost" || h == "127.0.0.1" || h == "::1"
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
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

func flashMessage(r *http.Request) string {
	switch r.URL.Query().Get("msg") {
	case "deleted":
		return "Deleted."
	case "saved":
		return "Saved."
	case "blocked":
		return "Client blocked."
	case "unblocked":
		return "Block removed."
	case "passkey-added":
		return "Passkey added."
	case "passkey-removed":
		return "Passkey removed."
	case "domain-added":
		return "Domain exclusion added."
	case "domain-removed":
		return "Domain exclusion removed."
	case "purged":
		return "Data purged."
	case "logged-out":
		return "Signed out."
	}
	return ""
}

func errorMessage(r *http.Request) string {
	switch r.URL.Query().Get("err") {
	case "invalid":
		return "Invalid username or password."
	case "invalid-input":
		return "That input was not valid."
	case "notfound":
		return "Not found."
	case "passkey":
		return "Passkey operation failed. Check the origin, HTTPS, and try again."
	case "csrf":
		return "The form expired. Reload and try again."
	}
	return ""
}
