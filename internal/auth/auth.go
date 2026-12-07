// Package auth implements OpenID Connect login for secret creators, with
// email-domain / email allow-lists and signed session cookies that can be
// revoked server-side (modelled on Yopass).
package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
	"golang.org/x/sync/singleflight"

	"github.com/HBTGmbH/hush/internal/config"
	"github.com/HBTGmbH/hush/internal/emailaddr"
	"github.com/HBTGmbH/hush/internal/events"
)

const loginTTL = 10 * time.Minute

// User is the signed-in identity. ID (issuer + subject) is the stable key
// used for ownership; Email is for display, allow-lists and audit.
type User struct {
	ID    string `json:"-"`
	Email string `json:"email"`
	Name  string `json:"name"`
	// EmailVerified records whether the IdP vouched for Email at login.
	EmailVerified bool `json:"emailVerified"`
	// Service is true for API-token callers (ID "service:<name>", no email).
	Service bool `json:"-"`
}

// session is what the cookie carries.
type session struct {
	SID   string `json:"sid"`
	Iss   string `json:"iss"`
	Sub   string `json:"sub"`
	Email string `json:"email"`
	Name  string `json:"name"`
	EV    bool   `json:"ev,omitempty"` // email verified at login (absent in old sessions)
	Exp   int64  `json:"exp"`
}

// Revocations records logged-out sessions until they would have expired.
type Revocations interface {
	Revoke(ctx context.Context, sid string, until time.Time) error
	Revoked(ctx context.Context, sid string) bool
}

// EmitFunc records an event enriched with request metadata.
type EmitFunc func(r *http.Request, e events.Event)

type Auth struct {
	cfg     config.Auth
	baseURL string
	origin  string // scheme://host[:port] of baseURL, lowercased, default port dropped
	secure  bool
	sign    signer
	emit    EmitFunc
	revoked Revocations
	secureF func(*http.Request) bool
	mock    *MockProvider
	tokens  []apiToken
	// home is the separately hosted web UI (frontend_url; "" = the
	// embedded UI at baseURL). listed: CORS origins that count as
	// first-party (frontend_url's and http.cors.allowed_origins).
	// crossSite: one of them is cross-site to baseURL, so the session
	// cookie is SameSite=None.
	home      string
	listed    map[string]bool
	crossSite bool
	// httpClient carries every request to the IdP (discovery, JWKS, token
	// exchange): bounded timeouts, so a slow provider cannot pin goroutines.
	httpClient *http.Client

	endSession string // RP-initiated logout endpoint (discovered)

	mu       sync.Mutex
	provider *oidc.Provider
	verifier *oidc.IDTokenVerifier
	oauth    *oauth2.Config

	discovery            singleflight.Group
	discoveryErr         error     // last discovery failure (under mu)
	discoveryFailedUntil time.Time // discoveryErr is served until then
	clock                func() time.Time
	log                  *slog.Logger // request-time logs; nil: slog.Default() (tests set it)
}

func (a *Auth) logger() *slog.Logger {
	if a.log != nil {
		return a.log
	}
	return slog.Default()
}

// New builds the authenticator. baseURL is the externally visible origin
// (e.g. https://secrets.example.com) used for the OIDC redirect URI.
func New(cfg config.Auth, baseURL string, emit EmitFunc, revoked Revocations) (*Auth, error) {
	key := []byte(cfg.SessionKey)
	if len(key) == 0 {
		key = make([]byte, 32)
		rand.Read(key)
		if cfg.Enabled {
			slog.Warn("auth.session_key not set: using a random key; sessions will not survive restarts or work across replicas")
		}
	}
	if cfg.Enabled && !cfg.RequireVerified {
		slog.Warn("auth.require_verified_email is false: the identity provider's email claim is trusted without proof of verification")
	}
	origin, secure := originOf(baseURL)
	a := &Auth{
		cfg:        cfg,
		baseURL:    strings.TrimRight(baseURL, "/"),
		origin:     origin,
		secure:     secure,
		sign:       signer{key: key},
		emit:       emit,
		revoked:    revoked,
		httpClient: newHTTPClient(),
	}
	toks, err := config.ParseAPITokens(cfg.APITokens)
	if err != nil {
		return nil, err
	}
	for _, t := range toks {
		a.tokens = append(a.tokens, apiToken{name: t.Name, hash: sha256.Sum256([]byte(t.Secret))})
	}
	if cfg.Enabled && cfg.Mock {
		slog.Warn("auth.mock is enabled: anyone can sign in as anyone. Never use this in production.")
		m, err := NewMockProvider(a.baseURL + "/mock-oidc")
		if err != nil {
			return nil, err
		}
		a.mock = m
		a.cfg.Issuer = a.baseURL + "/mock-oidc"
		a.cfg.ClientID = mockClientID
		a.cfg.ClientSecret = mockClientSecret
	}
	return a, nil
}

func (a *Auth) Enabled() bool { return a.cfg.Enabled }

// SetFrontend configures a separately hosted UI (docs/DESIGN.md
// "Cross-origin UI"): home is frontend_url ("" for the embedded UI), origins
// the CORS origins treated as first-party (exact, as normalised by config),
// crossSite whether one of them is cross-site to the public URL.
func (a *Auth) SetFrontend(home string, origins []string, crossSite bool) {
	a.home = strings.TrimRight(home, "/")
	a.listed = make(map[string]bool, len(origins))
	for _, o := range origins {
		a.listed[strings.ToLower(o)] = true
	}
	a.crossSite = crossSite
	if a.mock != nil {
		a.mock.SetFrontend(a.home)
	}
}

// homeURL is where sign-in failures and sign-out lead: the separate UI's
// home page, else "/" (the embedded UI).
func (a *Auth) homeURL() string {
	if a.home != "" {
		return a.home + "/"
	}
	return "/"
}

// listedOrigin reports whether r carries the Origin of a first-party UI
// (frontend_url or http.cors.allowed_origins). Browsers set Origin on every
// CORS request; pages cannot forge it.
func (a *Auth) listedOrigin(r *http.Request) bool {
	o := r.Header.Get("Origin")
	return o != "" && a.listed[strings.ToLower(strings.TrimRight(o, "/"))]
}

// foreign is foreignOrigin with the listed origins treated as first-party.
func (a *Auth) foreign(r *http.Request) bool {
	return !a.listedOrigin(r) && foreignOrigin(r, a.origin)
}

// sessionSameSite: Lax, unless a listed UI is cross-site (then None: a
// browser sends a Lax cookie only on same-site requests; config validation
// requires an https public_url, so the cookie is Secure).
func (a *Auth) sessionSameSite() http.SameSite {
	if a.crossSite {
		return http.SameSiteNoneMode
	}
	return http.SameSiteLaxMode
}

// SetSecureFunc tells the authenticator how to detect HTTPS requests that
// arrive through a trusted TLS-terminating proxy (X-Forwarded-Proto).
func (a *Auth) SetSecureFunc(f func(*http.Request) bool) { a.secureF = f }

func (a *Auth) isSecure(r *http.Request) bool {
	return a.secure || (a.secureF != nil && a.secureF(r))
}

// Cookie names. Over HTTPS the __Host- prefix stops other hosts of the same
// site from planting or shadowing our cookies (it requires Secure, Path=/ and
// no Domain attribute).
func (a *Auth) sessionCookie(r *http.Request) string {
	if a.isSecure(r) {
		return "__Host-hush_session"
	}
	return "hush_session"
}

func (a *Auth) loginCookie(r *http.Request) string {
	if a.isSecure(r) {
		return "__Host-hush_login"
	}
	return "hush_login"
}

// setCookie sets the login-flow cookie: SameSite=Lax always (it is read on
// the IdP's top-level redirect to the callback, which Lax allows).
func (a *Auth) setCookie(w http.ResponseWriter, r *http.Request, name, value string, maxAge int) {
	a.setCookieSameSite(w, r, name, value, maxAge, http.SameSiteLaxMode)
}

// setSessionCookie sets (or clears) the session cookie: SameSite=Lax, or
// None when a listed UI is cross-site.
func (a *Auth) setSessionCookie(w http.ResponseWriter, r *http.Request, value string, maxAge int) {
	a.setCookieSameSite(w, r, a.sessionCookie(r), value, maxAge, a.sessionSameSite())
}

func (a *Auth) setCookieSameSite(w http.ResponseWriter, r *http.Request, name, value string, maxAge int, sameSite http.SameSite) {
	http.SetCookie(w, &http.Cookie{Name: name, Value: value, Path: "/", MaxAge: maxAge, //nolint:gosec // G124: HttpOnly; SameSite=Lax, or None (then always Secure: cross-site UIs need an https public_url); Secure on every HTTPS request (plain HTTP is only allowed on loopback by config validation)
		HttpOnly: true, Secure: a.isSecure(r) || sameSite == http.SameSiteNoneMode, SameSite: sameSite})
}

// Mux is where Routes registers its handlers (*http.ServeMux, or a wrapper
// that also records the patterns).
type Mux interface {
	Handle(pattern string, handler http.Handler)
	HandleFunc(pattern string, handler func(http.ResponseWriter, *http.Request))
}

// Routes registers /auth/* (and /mock-oidc/* in mock mode).
func (a *Auth) Routes(mux Mux) {
	if !a.cfg.Enabled {
		return
	}
	mux.HandleFunc("GET /auth/login", a.login)
	mux.HandleFunc("GET /auth/callback", a.callback)
	mux.HandleFunc("POST /auth/logout", a.logout)
	if a.mock != nil {
		mux.Handle("/mock-oidc/", http.StripPrefix("/mock-oidc", a.mock))
	}
}

type ctxKey struct{}

type resolved struct {
	user      *User // session user
	sess      *session
	service   *User // API-token caller
	badBearer bool
}

type apiToken struct {
	name string
	hash [32]byte
}

// bearer resolves an "Authorization: Bearer" API token. ok is false when a
// bearer token was presented but matches none (every token is compared, in
// constant time, so timing reveals nothing about which one nearly matched).
func (a *Auth) bearer(r *http.Request) (u *User, presented, ok bool) {
	h := r.Header.Get("Authorization")
	scheme, tok, _ := strings.Cut(strings.TrimSpace(h), " ")
	if !strings.EqualFold(scheme, "Bearer") {
		return nil, false, false // other schemes are not ours
	}
	tok = strings.TrimSpace(tok)
	sum := sha256.Sum256([]byte(tok))
	var match string
	for _, t := range a.tokens {
		if subtle.ConstantTimeCompare(sum[:], t.hash[:]) == 1 {
			match = t.name
		}
	}
	if match == "" || tok == "" {
		return nil, true, false
	}
	return &User{ID: "service:" + match, Name: match, Service: true}, true, true
}

// Middleware resolves the session once per request (it may hit the
// revocation store) and caches it on the request context.
func (a *Auth) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if a.cfg.Enabled {
			res := resolved{}
			if svc, presented, ok := a.bearer(r); presented {
				// A bearer request is a machine client: never also a browser session.
				res.service, res.badBearer = svc, !ok
			} else if !a.foreign(r) {
				res = a.resolve(r)
			}
			if res.badBearer && strings.HasPrefix(r.URL.Path, "/api/") {
				a.emit(r, events.Event{Type: events.AccessDenied, Details: map[string]any{"reason": "invalid_api_token", "path": r.URL.Path}})
				w.Header().Set("Content-Type", "application/json; charset=utf-8")
				w.Header().Set("WWW-Authenticate", `Bearer realm="hush"`)
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"error":"invalid API token","code":"unauthorized"}` + "\n")) // a failed write means the client is gone
				return
			}
			r = r.WithContext(context.WithValue(r.Context(), ctxKey{}, res))
		}
		next.ServeHTTP(w, r)
	})
}

// foreignOrigin reports requests initiated by another site. As in Yopass,
// session cookies are ignored for them, so a cross-site page can neither act
// as the user (beyond SameSite=Lax) nor probe whether they are signed in.
// The OIDC callback is exempt: it is always a cross-site navigation.
// origin is the public origin as computed by originOf.
func foreignOrigin(r *http.Request, origin string) bool {
	if r.URL.Path == "/auth/callback" {
		return false
	}
	switch r.Header.Get("Sec-Fetch-Site") {
	case "cross-site", "same-site":
		return true
	}
	o := r.Header.Get("Origin")
	if o == "null" {
		// Opaque origin (sandboxed frame, data: URL, some redirects): it
		// can't be ours, so a state-changing request from it is foreign.
		return r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions
	}
	if o != "" && !strings.EqualFold(strings.TrimRight(o, "/"), origin) {
		return true
	}
	return false
}

func (a *Auth) resolve(r *http.Request) resolved {
	c, err := r.Cookie(a.sessionCookie(r))
	if err != nil {
		return resolved{}
	}
	var s session
	if err := a.sign.open("session", c.Value, &s); err != nil || s.Email == "" || s.Sub == "" || s.SID == "" {
		return resolved{}
	}
	// Allow-lists are re-checked on every request so config changes apply immediately.
	if !a.Allowed(s.Email) || (a.revoked != nil && a.revoked.Revoked(r.Context(), s.SID)) {
		return resolved{}
	}
	return resolved{user: &User{ID: subjectID(s.Iss, s.Sub), Email: s.Email, Name: s.Name, EmailVerified: s.EV}, sess: &s}
}

// subjectID is the stable owner key for a user: the provider's subject,
// scoped to its issuer. Emails can be reassigned or (with some IdPs) chosen by
// users; subjects cannot.
func subjectID(iss, sub string) string {
	h := sha256.Sum256([]byte(iss + "\x00" + sub))
	return hex.EncodeToString(h[:16])
}

func (a *Auth) resolved(r *http.Request) resolved {
	if !a.cfg.Enabled {
		return resolved{}
	}
	if v, ok := r.Context().Value(ctxKey{}).(resolved); ok {
		return v
	}
	if svc, presented, ok := a.bearer(r); presented {
		return resolved{service: svc, badBearer: !ok}
	}
	if a.foreign(r) {
		return resolved{}
	}
	return a.resolve(r)
}

// User returns the signed-in (browser session) user, or nil. API-token
// callers are never returned here.
func (a *Auth) User(r *http.Request) *User { return a.resolved(r).user }

// PageUser is the signed-in user a page is rendered for (the server's
// prerendered first view). A top-level navigation counts even when another
// site started it, such as a link in webmail: that page can't read the
// response, and the page itself reads /api/config same-origin as the user
// right after, so this reveals nothing the app doesn't show anyway. For any
// other request it is User.
func (a *Auth) PageUser(r *http.Request) *User {
	if !a.cfg.Enabled {
		return nil
	}
	if u := a.User(r); u != nil {
		return u
	}
	h := r.Header
	if r.Method != http.MethodGet || h.Get("Sec-Fetch-Mode") != "navigate" || h.Get("Sec-Fetch-Dest") != "document" || h.Get("Authorization") != "" {
		return nil
	}
	return a.resolve(r).user
}

// Caller returns the session user or, failing that, the API-token service
// identity. Only endpoints that API tokens may use should call it.
func (a *Auth) Caller(r *http.Request) *User {
	res := a.resolved(r)
	if res.user != nil {
		return res.user
	}
	return res.service
}

// ---- email-code grants (restricted recipients) ----

type grant struct {
	SecretID string `json:"s"`
	Email    string `json:"e"`
}

// GrantTTL is how long a verified email code unlocks its secret.
const GrantTTL = 15 * time.Minute

// GrantCookieName is the per-secret grant cookie name.
func GrantCookieName(secretID string) string { return "hush_grant_" + secretID }

// SetGrant issues a cookie, scoped to one secret's API path, proving that the
// holder verified email for that secret only.
func (a *Auth) SetGrant(w http.ResponseWriter, r *http.Request, secretID, email string) error {
	v, err := a.sign.seal("grant", grant{SecretID: secretID, Email: email}, GrantTTL)
	if err != nil {
		return err
	}
	c := &http.Cookie{Name: GrantCookieName(secretID), Value: v, Path: "/api/secrets/" + secretID,
		MaxAge: int(GrantTTL.Seconds()), HttpOnly: true, Secure: a.isSecure(r), SameSite: http.SameSiteStrictMode}
	if a.crossSite {
		// A cross-site UI sets and sends it from its own pages (fetch):
		// SameSite=None, partitioned under the UI's site (CHIPS), so no
		// other top-level site ever sees it.
		c.SameSite, c.Secure, c.Partitioned = http.SameSiteNoneMode, true, true
	}
	http.SetCookie(w, c) //nolint:gosec // G124: HttpOnly; SameSite=Strict, or None+Partitioned+Secure for a cross-site UI; Secure on every HTTPS request (plain HTTP is only allowed on loopback)
	return nil
}

// Grant returns the email proven by a valid grant cookie for secretID, or
// "". Like the session, it is ignored on requests from foreign origins.
func (a *Auth) Grant(r *http.Request, secretID string) string {
	if a.foreign(r) {
		return ""
	}
	c, err := r.Cookie(GrantCookieName(secretID))
	if err != nil {
		return ""
	}
	var g grant
	if a.sign.open("grant", c.Value, &g) != nil || g.SecretID != secretID || g.Email == "" {
		return ""
	}
	return g.Email
}

// EqualEmail compares addresses ASCII-case-insensitively (no Unicode folding).
func EqualEmail(a, b string) bool {
	return a != "" && asciiEqualFold(NormalizeEmail(a), NormalizeEmail(b))
}

// asciiEqualFold compares case-insensitively for ASCII letters only, so that
// Unicode case folding (e.g. U+017F "ſ" == "s") cannot bypass allow-lists.
func asciiEqualFold(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		x, y := a[i], b[i]
		if 'A' <= x && x <= 'Z' {
			x += 'a' - 'A'
		}
		if 'A' <= y && y <= 'Z' {
			y += 'a' - 'A'
		}
		if x != y {
			return false
		}
	}
	return true
}

// NormalizeEmail trims surrounding space and lowercases ASCII letters only
// (emailaddr.Normalize).
func NormalizeEmail(e string) string { return emailaddr.Normalize(e) }

// Allowed reports whether the email is a valid address (emailaddr.Valid)
// that passes the domain/email allow-lists.
func (a *Auth) Allowed(email string) bool {
	email = NormalizeEmail(email)
	if !emailaddr.Valid(email) {
		return false
	}
	if len(a.cfg.AllowedDomains) == 0 && len(a.cfg.AllowedEmails) == 0 {
		return true
	}
	if slices.ContainsFunc(a.cfg.AllowedEmails, func(e string) bool { return asciiEqualFold(strings.TrimSpace(e), email) }) {
		return true
	}
	_, domain, _ := strings.Cut(email, "@") // Valid: exactly one '@'
	return slices.ContainsFunc(a.cfg.AllowedDomains, func(d string) bool {
		return asciiEqualFold(strings.TrimPrefix(strings.TrimSpace(d), "@"), domain)
	})
}

// discoveryFailTTL is how long a failed OIDC discovery is remembered: logins
// in that window fail fast (502) instead of queueing on a dead provider.
const discoveryFailTTL = 30 * time.Second

// setup returns the OIDC client, discovering the provider on first use.
// Discovery runs outside a.mu and at most once at a time (singleflight), on
// a context detached from any one request, so a slow or failing provider
// neither serialises logins nor lets one cancelled request fail the others.
func (a *Auth) setup(ctx context.Context) (*oauth2.Config, *oidc.IDTokenVerifier, error) {
	a.mu.Lock()
	if a.provider != nil {
		defer a.mu.Unlock()
		return a.oauth, a.verifier, nil
	}
	if a.discoveryErr != nil && a.now().Before(a.discoveryFailedUntil) {
		err := a.discoveryErr
		a.mu.Unlock()
		return nil, nil, err
	}
	a.mu.Unlock()
	ch := a.discovery.DoChan("discover", func() (any, error) { return nil, a.discover() }) //nolint:contextcheck // detached on purpose (see above)
	select {
	case res := <-ch:
		if res.Err != nil {
			return nil, nil, res.Err
		}
	case <-ctx.Done():
		return nil, nil, ctx.Err()
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.oauth, a.verifier, nil
}

func (a *Auth) now() time.Time {
	if a.clock != nil {
		return a.clock()
	}
	return time.Now()
}

func (a *Auth) discover() error {
	// Re-check under the lock: a caller that passed setup's cooldown check
	// just before the previous flight failed must not start a new one.
	a.mu.Lock()
	if a.provider != nil {
		a.mu.Unlock()
		return nil
	}
	if a.discoveryErr != nil && a.now().Before(a.discoveryFailedUntil) {
		err := a.discoveryErr
		a.mu.Unlock()
		return err
	}
	a.mu.Unlock()
	ctx, cancel := context.WithTimeout(a.clientCtx(context.Background()), 10*time.Second)
	defer cancel()
	p, err := oidc.NewProvider(ctx, a.cfg.Issuer)
	a.mu.Lock()
	defer a.mu.Unlock()
	if err != nil {
		a.discoveryErr = fmt.Errorf("oidc discovery: %w", err)
		a.discoveryFailedUntil = a.now().Add(discoveryFailTTL)
		return a.discoveryErr
	}
	a.discoveryErr = nil
	var meta struct {
		EndSession  string   `json:"end_session_endpoint"`
		AuthMethods []string `json:"token_endpoint_auth_methods_supported"`
	}
	if p.Claims(&meta) == nil {
		if u, err := url.Parse(meta.EndSession); err == nil && (u.Scheme == "https" || (u.Scheme == "http" && a.mock != nil) || (u.Scheme == "http" && isLoopbackHost(u.Hostname()))) {
			a.endSession = meta.EndSession
		}
	}
	a.verifier = p.Verifier(&oidc.Config{ClientID: a.cfg.ClientID})
	ep := p.Endpoint()
	ep.AuthStyle = tokenAuthStyle(meta.AuthMethods)
	a.oauth = &oauth2.Config{
		ClientID:     a.cfg.ClientID,
		ClientSecret: a.cfg.ClientSecret,
		Endpoint:     ep,
		RedirectURL:  a.baseURL + "/auth/callback",
		Scopes:       a.cfg.Scopes,
	}
	a.provider = p
	return nil
}

// tokenAuthStyle picks how the client secret is sent to the token endpoint
// from the provider's token_endpoint_auth_methods_supported (absent means
// client_secret_basic, RFC 8414). It must never be left to oauth2's
// auto-detection: that probes by re-sending the authorization code with
// the other style after any failure, i.e. it retries the code exchange.
func tokenAuthStyle(methods []string) oauth2.AuthStyle {
	if !slices.Contains(methods, "client_secret_basic") && slices.Contains(methods, "client_secret_post") {
		return oauth2.AuthStyleInParams
	}
	return oauth2.AuthStyleInHeader
}

// clientCtx carries the IdP HTTP client for go-oidc (discovery; the JWKS
// key set inherits the discovery client) and oauth2 (token exchange).
func (a *Auth) clientCtx(ctx context.Context) context.Context {
	c := a.httpClient
	if a.mock != nil {
		c = a.mock.Client()
	}
	if c == nil {
		c = newHTTPClient()
	}
	ctx = oidc.ClientContext(ctx, c)
	return context.WithValue(ctx, oauth2.HTTPClient, c)
}

type loginState struct {
	State    string `json:"s"`
	Nonce    string `json:"n"`
	Verifier string `json:"v"`
	Next     string `json:"x"`
}

// SafeNext only allows same-origin relative paths.
func SafeNext(next string) string {
	if next == "" || !strings.HasPrefix(next, "/") || strings.HasPrefix(next, "//") || strings.ContainsAny(next, "\\\r\n") {
		return "/"
	}
	if u, err := url.Parse(next); err != nil || u.Host != "" || u.Scheme != "" {
		return "/"
	}
	return next
}

func (a *Auth) login(w http.ResponseWriter, r *http.Request) {
	oc, _, err := a.setup(a.clientCtx(r.Context()))
	if err != nil {
		a.logger().Error("oidc setup", "err", err)
		http.Error(w, "identity provider unavailable", http.StatusBadGateway)
		return
	}
	st := loginState{State: rand.Text(), Nonce: rand.Text(), Verifier: oauth2.GenerateVerifier(), Next: SafeNext(r.URL.Query().Get("next"))}
	v, err := a.sign.seal("login", st, loginTTL)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	a.setCookie(w, r, a.loginCookie(r), v, int(loginTTL.Seconds()))
	http.Redirect(w, r, oc.AuthCodeURL(st.State, oidc.Nonce(st.Nonce), oauth2.S256ChallengeOption(st.Verifier)), http.StatusFound)
}

func (a *Auth) fail(w http.ResponseWriter, r *http.Request, status int, msg string, details map[string]any) {
	a.emit(r, events.Event{Type: events.AuthLoginDenied, Details: details})
	a.setCookie(w, r, a.loginCookie(r), "", -1)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	// The empty data: icon keeps Firefox from requesting /favicon.ico, which this CSP would block
	// (and report as a violation): Firefox applies the page's img-src to its favicon load.
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; img-src data:; frame-ancestors 'none'; sandbox")
	w.WriteHeader(status)
	_, _ = fmt.Fprintf(w, `<!doctype html><meta charset="utf-8"><title>Sign-in failed</title><link rel="icon" href="data:,">
<body style="font-family:system-ui;max-width:32rem;margin:4rem auto;padding:0 1rem">
<h1>Sign-in failed</h1><p>%s</p><p><a href="%s">Back</a></p>`, htmlEscape(msg), htmlEscape(a.homeURL()))
}

// maxProviderErrorBytes bounds the IdP "error" code kept in logs and audit
// events (RFC 6749 codes are short ASCII tokens).
const maxProviderErrorBytes = 64

// MaxNameRunes bounds the display name taken from the ID token.
const MaxNameRunes = 200

// CleanName makes an IdP-supplied display name safe to store and show:
// invalid UTF-8 is replaced, control characters (C0, DEL, C1), line/paragraph
// separators and bidi controls (U+200E/F, U+061C, U+202A-U+202E,
// U+2066-U+2069) are removed, white space is trimmed and the result is
// clipped to MaxNameRunes runes.
func CleanName(s string) string {
	var b strings.Builder
	for _, r := range strings.ToValidUTF8(s, "\uFFFD") {
		if unicode.IsControl(r) || isBidiControl(r) || r == '\u2028' || r == '\u2029' {
			continue
		}
		b.WriteRune(r)
	}
	out := strings.TrimSpace(b.String())
	if utf8.RuneCountInString(out) > MaxNameRunes {
		out = strings.TrimSpace(string([]rune(out)[:MaxNameRunes]))
	}
	return out
}

func isBidiControl(r rune) bool {
	return r == '\u200e' || r == '\u200f' || r == '\u061c' ||
		('\u202a' <= r && r <= '\u202e') || ('\u2066' <= r && r <= '\u2069')
}

type idClaims struct {
	Email         string    `json:"email"`
	EmailVerified *flexBool `json:"email_verified"`
	Name          string    `json:"name"`
}

// flexBool decodes a boolean claim with claimTrue: some providers send
// email_verified as the string "true"/"false". Anything else decodes as
// false, so an odd value fails closed instead of failing the whole sign-in.
type flexBool bool

func (b *flexBool) UnmarshalJSON(p []byte) error {
	*b = flexBool(claimTrue(p))
	return nil
}

// claimTrue is the one rule for verification claims (email_verified and
// auth.verified_email_claim): JSON true, or the string "true" in any ASCII
// case. Everything else (1, "1", "yes", the address, lists, null) is false.
func claimTrue(p json.RawMessage) bool {
	var b bool
	if json.Unmarshal(p, &b) == nil {
		return b
	}
	var s string
	return json.Unmarshal(p, &s) == nil && asciiEqualFold(s, "true")
}

// emailVerified implements Yopass-style verification: email_verified when
// the ID token has it; only when it is absent (or null), a configured
// provider-specific claim (e.g. Entra's xms_edov). Both are read with
// claimTrue. An explicit email_verified=false is never overridden.
func (a *Auth) emailVerified(c idClaims, raw map[string]json.RawMessage) bool {
	if c.EmailVerified != nil {
		return bool(*c.EmailVerified)
	}
	if a.cfg.VerifiedEmailClaim == "" {
		return false
	}
	v, ok := raw[a.cfg.VerifiedEmailClaim]
	return ok && claimTrue(v)
}

func (a *Auth) callback(w http.ResponseWriter, r *http.Request) {
	ctx := a.clientCtx(r.Context())
	oc, verifier, err := a.setup(ctx)
	if err != nil {
		a.fail(w, r, http.StatusBadGateway, "The identity provider is unavailable.", map[string]any{"reason": "provider_unavailable"})
		return
	}
	c, err := r.Cookie(a.loginCookie(r))
	var st loginState
	if err != nil || a.sign.open("login", c.Value, &st) != nil {
		a.fail(w, r, http.StatusBadRequest, "Your sign-in session expired. Please try again.", map[string]any{"reason": "missing_state"})
		return
	}
	q := r.URL.Query()
	if e := q.Get("error"); e != "" {
		// Never reflect IdP-supplied text: anyone can craft this URL.
		e = events.Clip(events.SingleLine(e), maxProviderErrorBytes)
		// Debug only: anyone can craft this URL. The login_denied audit event
		// below is rate-limited per client.
		a.logger().DebugContext(r.Context(), "oidc: identity provider returned an error", "provider_error", e,
			"description", events.Clip(events.SingleLine(q.Get("error_description")), events.MaxFieldBytes))
		a.fail(w, r, http.StatusUnauthorized, "The identity provider reported an error. Please try again or contact your administrator.",
			map[string]any{"reason": "provider_error", "error": e})
		return
	}
	if q.Get("state") != st.State {
		a.fail(w, r, http.StatusBadRequest, "Invalid sign-in state.", map[string]any{"reason": "state_mismatch"})
		return
	}
	tok, err := oc.Exchange(ctx, q.Get("code"), oauth2.VerifierOption(st.Verifier))
	if err != nil {
		a.fail(w, r, http.StatusUnauthorized, "Could not complete sign-in.", map[string]any{"reason": "exchange_failed"})
		return
	}
	rawToken, _ := tok.Extra("id_token").(string)
	idt, err := verifier.Verify(ctx, rawToken)
	if err != nil || idt.Nonce != st.Nonce || idt.Subject == "" {
		a.fail(w, r, http.StatusUnauthorized, "Invalid identity token.", map[string]any{"reason": "invalid_id_token"})
		return
	}
	var claims idClaims
	var raw map[string]json.RawMessage
	if idt.Claims(&claims) != nil || idt.Claims(&raw) != nil || strings.TrimSpace(claims.Email) == "" {
		a.fail(w, r, http.StatusForbidden, "Your account has no email address.", map[string]any{"reason": "no_email"})
		return
	}
	email := NormalizeEmail(claims.Email)
	if !emailaddr.Valid(email) {
		a.fail(w, r, http.StatusForbidden, "Your account's email address is not supported.",
			map[string]any{"reason": "invalid_email", "email": events.Clip(email, events.MaxFieldBytes)})
		return
	}
	if a.cfg.RequireVerified && !a.emailVerified(claims, raw) {
		a.fail(w, r, http.StatusForbidden, "Your email address is not verified.", map[string]any{"reason": "unverified_email", "email": email})
		return
	}
	if !a.Allowed(email) {
		a.fail(w, r, http.StatusForbidden, "Your account ("+email+") is not allowed to use this service.", map[string]any{"reason": "not_allowed", "email": email})
		return
	}
	// A new login replaces (and revokes) any session this browser had.
	if old := a.resolve(r).sess; old != nil && a.revoked != nil {
		if rerr := a.revoked.Revoke(context.WithoutCancel(r.Context()), old.SID, time.Unix(old.Exp, 0)); rerr != nil {
			a.logger().Error("revoke replaced session", "err", rerr)
		}
	}
	ttl := a.cfg.SessionTTL.D()
	s := session{SID: rand.Text(), Iss: idt.Issuer, Sub: idt.Subject, Email: email, Name: CleanName(claims.Name),
		EV: a.emailVerified(claims, raw), Exp: time.Now().Add(ttl).Unix()}
	v, err := a.sign.seal("session", s, ttl)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	a.setCookie(w, r, a.loginCookie(r), "", -1)
	a.setSessionCookie(w, r, v, int(ttl.Seconds()))
	a.emit(r, events.Event{Type: events.AuthLogin, Actor: events.Clip(email, events.MaxFieldBytes)})
	// st.Next passed SafeNext (a path on our own origin): with a separate
	// UI it is a path there.
	http.Redirect(w, r, a.home+st.Next, http.StatusSeeOther)
}

var ErrCSRF = errors.New("missing X-Hush-Client header")

func (a *Auth) logout(w http.ResponseWriter, r *http.Request) {
	// Logout is state-changing: require the CSRF header or a first-party
	// Origin (our own, or a listed UI's).
	if r.Header.Get("X-Hush-Client") == "" && !sameOrigin(r, a.origin) && !a.listedOrigin(r) {
		http.Error(w, ErrCSRF.Error(), http.StatusForbidden)
		return
	}
	// Drop cached pages and cookies, never "storage": localStorage holds
	// the user's request keys and receipt tokens.
	w.Header().Set("Clear-Site-Data", `"cache", "cookies"`)
	revoked := true
	if res := a.resolved(r); res.sess != nil {
		// Server-side revocation: the cookie stops working everywhere, not
		// just in this browser. Detached: a client that gives up must not
		// leave a stolen copy of the cookie valid.
		if a.revoked != nil {
			if err := a.revoked.Revoke(context.WithoutCancel(r.Context()), res.sess.SID, time.Unix(res.sess.Exp, 0)); err != nil {
				a.logger().ErrorContext(r.Context(), "logout: server-side session revocation failed", "err", err)
				revoked = false
				// The cookie is still cleared here, but a copy of it stays
				// valid until it expires: tell the user.
				w.Header().Set("X-Hush-Revocation", "failed")
			}
		}
		a.emit(r, events.Event{Type: events.AuthLogout, Actor: events.Clip(res.user.Email, events.MaxFieldBytes)})
	}
	a.setSessionCookie(w, r, "", -1)
	target := a.logoutTarget(r.Context())
	if r.Header.Get("X-Hush-Client") != "" { // fetch: let the SPA navigate
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		if err := json.NewEncoder(w).Encode(map[string]any{"redirect": target, "revoked": revoked}); err != nil {
			a.logger().Debug("logout: write response", "err", err)
		}
		return
	}
	http.Redirect(w, r, target, http.StatusSeeOther)
}

// logoutTarget is where the browser goes after signing out: the IdP's
// end_session_endpoint with logout_redirect, else the home page (the
// separate UI's with frontend_url).
func (a *Auth) logoutTarget(ctx context.Context) string {
	home := a.homeURL()
	if !a.cfg.LogoutRedirect {
		return home
	}
	if _, _, err := a.setup(a.clientCtx(ctx)); err != nil {
		a.logger().Error("logout redirect: provider discovery failed", "err", err)
		return home
	}
	a.mu.Lock()
	ep := a.endSession
	a.mu.Unlock()
	if ep == "" {
		return home
	}
	u, err := url.Parse(ep)
	if err != nil {
		return home
	}
	back := a.baseURL + "/"
	if a.home != "" {
		back = a.home + "/"
	}
	q := u.Query()
	q.Set("client_id", a.cfg.ClientID)
	q.Set("post_logout_redirect_uri", back)
	u.RawQuery = q.Encode()
	return u.String()
}

// CheckLogoutEndpoint discovers the provider and fails when logout_redirect
// is on but the provider has no end_session_endpoint (Yopass refuses to
// start in that case).
func (a *Auth) CheckLogoutEndpoint(ctx context.Context) error {
	if !a.cfg.Enabled || !a.cfg.LogoutRedirect {
		return nil
	}
	if _, _, err := a.setup(a.clientCtx(ctx)); err != nil {
		return err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.endSession == "" {
		return errors.New("auth.logout_redirect: the identity provider has no end_session_endpoint")
	}
	return nil
}

func sameOrigin(r *http.Request, origin string) bool {
	o := r.Header.Get("Origin")
	return o != "" && strings.EqualFold(strings.TrimRight(o, "/"), origin)
}

func htmlEscape(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&#39;").Replace(s)
}

func isLoopbackHost(h string) bool {
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// originOf returns the serialised origin of the public URL as browsers send
// it in the Origin header (lowercase scheme and host, no path, default port
// dropped) and whether it is HTTPS. "HTTPS://Host:443/app" and
// "https://host" are the same origin.
func originOf(base string) (origin string, secure bool) {
	u, err := url.Parse(strings.TrimSpace(base))
	if err != nil || u.Scheme == "" || u.Host == "" {
		o := strings.ToLower(strings.TrimRight(base, "/"))
		return o, strings.HasPrefix(o, "https://")
	}
	scheme, host, port := strings.ToLower(u.Scheme), strings.ToLower(u.Hostname()), u.Port()
	if (scheme == "https" && port == "443") || (scheme == "http" && port == "80") {
		port = ""
	}
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if port != "" {
		host += ":" + port
	}
	return scheme + "://" + host, scheme == "https"
}

// IdP HTTP limits. The authorization-code exchange is a POST and is never
// retried (neither oauth2 nor net/http retries a request the server may
// have received), so a timeout simply fails that one sign-in.
const (
	idpTimeout           = 10 * time.Second
	idpIdleConnTimeout   = 30 * time.Second
	idpDialTimeout       = 5 * time.Second
	idpTLSTimeout        = 5 * time.Second
	idpHeaderTimeout     = 10 * time.Second
	idpMaxResponseHeader = 64 << 10
)

// newHTTPClient is the client for every request to the identity provider
// (discovery, JWKS refreshes, token exchange). go-oidc fetches JWKS on a
// context without a deadline, so the client-level Timeout is what bounds it.
func newHTTPClient() *http.Client {
	d := &net.Dialer{Timeout: idpDialTimeout, KeepAlive: 30 * time.Second}
	return &http.Client{
		Timeout: idpTimeout,
		Transport: &http.Transport{
			Proxy:                  http.ProxyFromEnvironment,
			DialContext:            d.DialContext,
			ForceAttemptHTTP2:      true,
			TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12},
			TLSHandshakeTimeout:    idpTLSTimeout,
			ResponseHeaderTimeout:  idpHeaderTimeout,
			ExpectContinueTimeout:  time.Second,
			IdleConnTimeout:        idpIdleConnTimeout,
			MaxIdleConns:           8,
			MaxIdleConnsPerHost:    4,
			MaxResponseHeaderBytes: idpMaxResponseHeader,
		},
	}
}
