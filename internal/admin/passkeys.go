package admin

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/RogerBergling/key-scanner/internal/id"
	"github.com/RogerBergling/key-scanner/internal/model"
	"github.com/RogerBergling/key-scanner/internal/store"
	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
)

type waUser struct {
	handle      []byte
	name        string
	displayName string
	credentials []webauthn.Credential
}

func (u *waUser) WebAuthnID() []byte                         { return u.handle }
func (u *waUser) WebAuthnName() string                       { return u.name }
func (u *waUser) WebAuthnDisplayName() string                { return u.displayName }
func (u *waUser) WebAuthnCredentials() []webauthn.Credential { return u.credentials }

type challengePayload struct {
	Session webauthn.SessionData `json:"session"`
	Name    string               `json:"name,omitempty"`
}

/* ------------------------------------------------------------------ */
/* RP configuration                                                   */
/* ------------------------------------------------------------------ */

func (s *Server) rpIDForHost(hostport string) (string, bool) {
	host := hostport
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		host = h
	}
	host = strings.ToLower(strings.TrimSuffix(strings.Trim(host, "[]"), "."))
	for _, rp := range s.cfg.WebAuthnRPIDs {
		if strings.EqualFold(host, rp) {
			return rp, true
		}
	}
	return "", false
}

func (s *Server) webauthnForRP(rpID string) (*webauthn.WebAuthn, error) {
	var origins []string
	for _, origin := range s.cfg.WebAuthnOrigins {
		if strings.EqualFold(originHost(origin), rpID) {
			origins = append(origins, origin)
		}
	}
	if len(origins) == 0 {
		return nil, fmt.Errorf("no WebAuthn origin configured for %s", rpID)
	}
	return webauthn.New(&webauthn.Config{
		RPID:          rpID,
		RPDisplayName: s.cfg.WebAuthnRPName,
		RPOrigins:     origins,
	})
}

func originHost(origin string) string {
	rest := strings.TrimPrefix(strings.TrimPrefix(origin, "https://"), "http://")
	if i := strings.IndexByte(rest, '/'); i >= 0 {
		rest = rest[:i]
	}
	if h, _, err := net.SplitHostPort(rest); err == nil {
		rest = h
	}
	return strings.ToLower(strings.Trim(rest, "[]"))
}

/* ------------------------------------------------------------------ */
/* Users and credentials                                              */
/* ------------------------------------------------------------------ */

func adminUserID(username string) []byte {
	sum := sha256.Sum256([]byte("key-scanner-admin:" + username))
	return sum[:]
}

func (s *Server) userForRP(r *http.Request, rpID string) (*waUser, error) {
	passkeys, err := s.store.ListPasskeysForRP(r.Context(), rpID)
	if err != nil {
		return nil, err
	}
	u := &waUser{
		handle:      adminUserID(s.cfg.AdminUser),
		name:        s.cfg.AdminUser,
		displayName: s.cfg.AdminUser,
	}
	for _, p := range passkeys {
		var cred webauthn.Credential
		if err := json.Unmarshal([]byte(p.CredentialJSON), &cred); err != nil {
			continue
		}
		u.credentials = append(u.credentials, cred)
	}
	return u, nil
}

func credentialIDString(id []byte) string {
	return base64.RawURLEncoding.EncodeToString(id)
}

/* ------------------------------------------------------------------ */
/* Challenge cookie                                                   */
/* ------------------------------------------------------------------ */

func (s *Server) setChallengeCookie(w http.ResponseWriter, r *http.Request, token string) {
	http.SetCookie(w, &http.Cookie{
		Name: challengeCookie, Value: token, Path: "/", HttpOnly: true,
		Secure: s.secureRequest(r), SameSite: http.SameSiteLaxMode, MaxAge: 300,
	})
}

func (s *Server) clearChallengeCookie(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{Name: challengeCookie, Value: "", Path: "/", HttpOnly: true, Secure: s.secureRequest(r), SameSite: http.SameSiteLaxMode, MaxAge: -1})
}

func (s *Server) takeChallenge(r *http.Request) (kind, rpID, data string, token string, err error) {
	c, err := r.Cookie(challengeCookie)
	if err != nil || c.Value == "" {
		return "", "", "", "", errors.New("no WebAuthn challenge cookie")
	}
	kind, rpID, data, err = s.store.TakeChallenge(r.Context(), hashToken(c.Value))
	return kind, rpID, data, c.Value, err
}

/* ------------------------------------------------------------------ */
/* Login with passkey (discoverable)                                  */
/* ------------------------------------------------------------------ */

func (s *Server) passkeyLoginBegin(w http.ResponseWriter, r *http.Request) {
	ip := peerIP(r).String()
	if ok, wait := s.waLimit.Allow(ip); !ok {
		w.Header().Set("Retry-After", fmt.Sprintf("%.0f", wait.Seconds()+1))
		jsonError(w, http.StatusTooManyRequests, "too many passkey attempts; try again later")
		return
	}
	rpID, ok := s.rpIDForHost(r.Host)
	if !ok {
		jsonError(w, http.StatusBadRequest, "passkeys are not configured for this hostname")
		return
	}
	wa, err := s.webauthnForRP(rpID)
	if err != nil {
		jsonError(w, http.StatusBadRequest, err.Error())
		return
	}
	options, session, err := wa.BeginDiscoverableLogin(webauthn.WithUserVerification(protocol.VerificationPreferred))
	if err != nil {
		jsonError(w, http.StatusInternalServerError, "could not begin passkey login")
		return
	}
	data, _ := json.Marshal(session)
	token, err := randomToken()
	if err != nil {
		jsonError(w, http.StatusInternalServerError, "could not create challenge")
		return
	}
	if err := s.store.PutChallenge(r.Context(), hashToken(token), "login", rpID, string(data), 5*time.Minute); err != nil {
		jsonError(w, http.StatusInternalServerError, "could not store challenge")
		return
	}
	s.waLimit.Record(ip)
	s.setChallengeCookie(w, r, token)
	writeJSON(w, http.StatusOK, options)
}

func (s *Server) passkeyLoginFinish(w http.ResponseWriter, r *http.Request) {
	kind, rpID, data, _, err := s.takeChallenge(r)
	if err != nil || kind != "login" {
		jsonError(w, http.StatusBadRequest, "challenge expired; try again")
		return
	}
	s.clearChallengeCookie(w, r)
	currentRP, ok := s.rpIDForHost(r.Host)
	if !ok || currentRP != rpID {
		jsonError(w, http.StatusBadRequest, "passkey challenge does not match this origin")
		return
	}
	wa, err := s.webauthnForRP(rpID)
	if err != nil {
		jsonError(w, http.StatusBadRequest, err.Error())
		return
	}
	var sessionData webauthn.SessionData
	if err := json.Unmarshal([]byte(data), &sessionData); err != nil {
		jsonError(w, http.StatusBadRequest, "invalid challenge data")
		return
	}
	user, err := s.userForRP(r, rpID)
	if err != nil {
		jsonError(w, http.StatusInternalServerError, "could not load passkeys")
		return
	}
	handler := func(rawID, userHandle []byte) (webauthn.User, error) {
		if len(userHandle) == 0 || !bytes.Equal(userHandle, user.handle) {
			return nil, errors.New("unknown user handle")
		}
		return user, nil
	}
	credential, err := wa.FinishDiscoverableLogin(handler, sessionData, r)
	if err != nil {
		s.log.Warn("passkey login failed", "error", err, "ip", peerIP(r).String())
		s.login.Fail(peerIP(r).String())
		jsonError(w, http.StatusUnauthorized, "passkey login failed")
		return
	}
	_ = s.store.UpdatePasskeyUsed(r.Context(), credentialIDString(credential.ID), credential.Authenticator.SignCount)
	if err := s.createSession(w, r); err != nil {
		jsonError(w, http.StatusInternalServerError, "could not create session")
		return
	}
	s.login.Reset(peerIP(r).String())
	s.audit(r, "login", "passkey login: "+credentialIDString(credential.ID))
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "redirect": "/"})
}

/* ------------------------------------------------------------------ */
/* Register a passkey (authenticated)                                 */
/* ------------------------------------------------------------------ */

func (s *Server) passkeyRegisterBegin(w http.ResponseWriter, r *http.Request, sess *store.AdminSession) {
	rpID, ok := s.rpIDForHost(r.Host)
	if !ok {
		jsonError(w, http.StatusBadRequest, "passkeys are not configured for this hostname; add it to WEBAUTHN_RPIDS and use its HTTPS origin")
		return
	}
	if !s.secureRequest(r) && !isLocalHost(r.Host) {
		jsonError(w, http.StatusBadRequest, "passkeys require HTTPS (or localhost)")
		return
	}
	var input struct {
		Name string `json:"name"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	_ = json.NewDecoder(r.Body).Decode(&input)
	name := strings.TrimSpace(input.Name)
	if name == "" {
		name = "passkey"
	}
	if len(name) > 80 {
		name = name[:80]
	}
	wa, err := s.webauthnForRP(rpID)
	if err != nil {
		jsonError(w, http.StatusBadRequest, err.Error())
		return
	}
	user, err := s.userForRP(r, rpID)
	if err != nil {
		jsonError(w, http.StatusInternalServerError, "could not load user")
		return
	}
	options, session, err := wa.BeginRegistration(user,
		webauthn.WithResidentKeyRequirement(protocol.ResidentKeyRequirementRequired),
	)
	if err != nil {
		jsonError(w, http.StatusInternalServerError, "could not begin registration")
		return
	}
	payload, _ := json.Marshal(challengePayload{Session: *session, Name: name})
	token, err := randomToken()
	if err != nil {
		jsonError(w, http.StatusInternalServerError, "could not create challenge")
		return
	}
	if err := s.store.PutChallenge(r.Context(), hashToken(token), "register", rpID, string(payload), 5*time.Minute); err != nil {
		jsonError(w, http.StatusInternalServerError, "could not store challenge")
		return
	}
	s.setChallengeCookie(w, r, token)
	writeJSON(w, http.StatusOK, options)
}

func (s *Server) passkeyRegisterFinish(w http.ResponseWriter, r *http.Request, sess *store.AdminSession) {
	kind, rpID, data, _, err := s.takeChallenge(r)
	if err != nil || kind != "register" {
		jsonError(w, http.StatusBadRequest, "challenge expired; try again")
		return
	}
	s.clearChallengeCookie(w, r)
	currentRP, ok := s.rpIDForHost(r.Host)
	if !ok || currentRP != rpID {
		jsonError(w, http.StatusBadRequest, "challenge does not match this origin")
		return
	}
	wa, err := s.webauthnForRP(rpID)
	if err != nil {
		jsonError(w, http.StatusBadRequest, err.Error())
		return
	}
	var payload challengePayload
	if err := json.Unmarshal([]byte(data), &payload); err != nil {
		jsonError(w, http.StatusBadRequest, "invalid challenge data")
		return
	}
	user, err := s.userForRP(r, rpID)
	if err != nil {
		jsonError(w, http.StatusInternalServerError, "could not load user")
		return
	}
	credential, err := wa.FinishRegistration(user, payload.Session, r)
	if err != nil {
		s.log.Warn("passkey registration failed", "error", err, "ip", peerIP(r).String())
		jsonError(w, http.StatusBadRequest, "passkey registration failed")
		return
	}
	credJSON, err := json.Marshal(credential)
	if err != nil {
		jsonError(w, http.StatusInternalServerError, "could not encode credential")
		return
	}
	pk := &model.Passkey{
		ID:             id.New("pk_"),
		RPID:           rpID,
		CredentialJSON: string(credJSON),
		CredentialID:   credentialIDString(credential.ID),
		Name:           payload.Name,
		SignCount:      credential.Authenticator.SignCount,
		CreatedAt:      time.Now().UTC(),
	}
	if err := s.store.AddPasskey(r.Context(), pk); err != nil {
		jsonError(w, http.StatusConflict, "this passkey is already registered")
		return
	}
	s.audit(r, "passkey_add", "added "+pk.Name+" for "+rpID)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) passkeyDelete(w http.ResponseWriter, r *http.Request, sess *store.AdminSession) {
	idValue := r.PathValue("id")
	if err := s.store.DeletePasskey(r.Context(), idValue); err != nil {
		http.Redirect(w, r, "/security?err=notfound", http.StatusSeeOther)
		return
	}
	s.audit(r, "passkey_delete", "removed "+idValue)
	http.Redirect(w, r, "/security?msg=passkey-removed", http.StatusSeeOther)
}
