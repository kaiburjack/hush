package auth

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

// MockProvider is a minimal in-process OpenID Connect provider for local
// development and tests. It lets the user type any email address.
type MockProvider struct {
	issuer string
	key    *rsa.PrivateKey
	signer jose.Signer

	mu    sync.Mutex
	codes map[string]mockCode
	mux   *http.ServeMux
	// frontend is the separately hosted UI (frontend_url, no trailing
	// slash; "" for none), registered like a client's URIs at a real IdP.
	frontend string
}

type mockCode struct {
	email, name, nonce, challenge, redirect string
	verified                                bool
	exp                                     time.Time
}

const mockClientID, mockClientSecret = "hush-dev", "hush-dev-secret" //nolint:gosec // G101: fixed credentials of the dev-only mock IdP, refused outside loopback

func NewMockProvider(issuer string) (*MockProvider, error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	s, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key},
		(&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", "mock"))
	if err != nil {
		return nil, err
	}
	m := &MockProvider{issuer: issuer, key: key, signer: s, codes: map[string]mockCode{}, mux: http.NewServeMux()}
	m.mux.HandleFunc("GET /.well-known/openid-configuration", m.discovery)
	m.mux.HandleFunc("GET /jwks", m.jwks)
	m.mux.HandleFunc("GET /authorize", m.authorizeForm)
	m.mux.HandleFunc("POST /authorize", m.authorize)
	m.mux.HandleFunc("POST /token", m.token)
	m.mux.HandleFunc("GET /logout", m.logout)
	return m, nil
}

func (m *MockProvider) callbackURL() string {
	return strings.TrimSuffix(m.issuer, "/mock-oidc") + "/auth/callback"
}

// SetFrontend registers a separately hosted UI (frontend_url; "" for none),
// as an operator registers the client's URIs at a real identity provider:
// its home page becomes a registered post-logout URI, and its origin may end
// the sign-in redirect chain (Hush's callback redirects there).
func (m *MockProvider) SetFrontend(home string) {
	m.mu.Lock()
	m.frontend = strings.TrimRight(home, "/")
	m.mu.Unlock()
}

// postLogoutURIs are the registered post_logout_redirect_uri values: the
// embedded UI's home and, when set, the separate UI's.
func (m *MockProvider) postLogoutURIs() []string {
	uris := []string{strings.TrimSuffix(m.issuer, "/mock-oidc") + "/"}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.frontend != "" {
		uris = append(uris, m.frontend+"/")
	}
	return uris
}

// formAction is the sign-in page's CSP form-action: browsers (Chrome) apply
// it to the whole redirect chain after the POST, so it lists exactly the
// origins of that chain: this page, Hush's callback and, when set, the
// separate UI the callback redirects to.
func (m *MockProvider) formAction() string {
	srcs := []string{"'self'"}
	add := func(u string) {
		if o, _ := originOf(u); o != "" && !slices.Contains(srcs, o) {
			srcs = append(srcs, o)
		}
	}
	add(m.callbackURL())
	m.mu.Lock()
	home := m.frontend
	m.mu.Unlock()
	if home != "" {
		add(home)
	}
	return strings.Join(srcs, " ")
}

func (m *MockProvider) ServeHTTP(w http.ResponseWriter, r *http.Request) { m.mux.ServeHTTP(w, r) }

// Client returns an HTTP client whose requests to the issuer are served
// in-process, so the backend never needs to reach its own public URL.
func (m *MockProvider) Client() *http.Client {
	return &http.Client{Timeout: idpTimeout, Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if !strings.HasPrefix(r.URL.String(), m.issuer) {
			return http.DefaultTransport.RoundTrip(r)
		}
		r2 := r.Clone(r.Context())
		r2.URL.Path = strings.TrimPrefix(r.URL.Path, mustPath(m.issuer))
		r2.RequestURI = ""
		rec := httptest.NewRecorder()
		m.ServeHTTP(rec, r2)
		return rec.Result(), nil
	})}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func mustPath(u string) string {
	p, _ := url.Parse(u)
	return p.Path
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(v); err != nil {
		slog.Debug("mock-oidc: write response", "err", err)
	}
}

func (m *MockProvider) discovery(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, 200, map[string]any{
		"issuer":                                m.issuer,
		"authorization_endpoint":                m.issuer + "/authorize",
		"token_endpoint":                        m.issuer + "/token",
		"jwks_uri":                              m.issuer + "/jwks",
		"response_types_supported":              []string{"code"},
		"subject_types_supported":               []string{"public"},
		"id_token_signing_alg_values_supported": []string{"RS256"},
		"code_challenge_methods_supported":      []string{"S256"},
		"scopes_supported":                      []string{"openid", "email", "profile"},
		"end_session_endpoint":                  m.issuer + "/logout",
	})
}

func (m *MockProvider) jwks(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, 200, jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &m.key.PublicKey, KeyID: "mock", Algorithm: "RS256", Use: "sig"}}})
}

func (m *MockProvider) authorizeForm(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	if q.Get("client_id") != mockClientID || q.Get("response_type") != "code" || q.Get("code_challenge_method") != "S256" ||
		q.Get("redirect_uri") != m.callbackURL() {
		http.Error(w, "mock-oidc: invalid authorization request", http.StatusBadRequest)
		return
	}
	hidden := ""
	for _, k := range []string{"redirect_uri", "state", "nonce", "code_challenge"} {
		hidden += `<input type="hidden" name="` + k + `" value="` + html.EscapeString(q.Get(k)) + `">`
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	// The empty data: icon keeps Firefox from requesting /favicon.ico, which this CSP would block.
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; img-src data:; form-action "+m.formAction()+"; frame-ancestors 'none'")
	_, _ = fmt.Fprintf(w, `<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width">
<title>Mock identity provider</title><link rel="icon" href="data:,">
<style>body{font-family:system-ui,sans-serif;background:#f4f4f5;display:grid;place-items:center;min-height:100vh;margin:0}
form{background:#fff;padding:2rem;border-radius:12px;box-shadow:0 1px 3px #0002;width:min(22rem,90vw)}
label{display:block;margin:.75rem 0 .25rem;font-size:.9rem}input[type=email],input[type=text]{width:100%%;padding:.55rem;box-sizing:border-box;border:1px solid #ccc;border-radius:6px}
button{margin-top:1.25rem;width:100%%;padding:.65rem;border:0;border-radius:6px;background:#3b5bdb;color:#fff;font-weight:600}
.warn{background:#fff4e6;color:#a34700;padding:.5rem .75rem;border-radius:6px;font-size:.85rem}</style>
<form method="post"><h1 style="font-size:1.2rem;margin:0 0 .75rem">Mock sign-in</h1>
<p class="warn">Development identity provider — any email is accepted.</p>%s
<label for="email">Email</label><input id="email" name="email" type="email" required value="dev@example.com" autofocus>
<label for="name">Name</label><input id="name" name="name" type="text" value="Dev User">
<label><input type="checkbox" name="verified" value="1" checked> Email verified</label>
<button type="submit">Sign in</button></form></html>`, hidden)
}

func (m *MockProvider) authorize(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	redirect := r.PostForm.Get("redirect_uri")
	// Only our own callback: anything else would leak the code to another host.
	if redirect != m.callbackURL() {
		http.Error(w, "mock-oidc: invalid redirect_uri", http.StatusBadRequest)
		return
	}
	// Build the redirect from our own callback, not from the request value.
	ru, err := url.Parse(m.callbackURL())
	if err != nil {
		http.Error(w, "mock-oidc: invalid issuer", http.StatusInternalServerError)
		return
	}
	code := rand.Text()
	m.mu.Lock()
	for k, c := range m.codes {
		if time.Now().After(c.exp) {
			delete(m.codes, k)
		}
	}
	m.codes[code] = mockCode{
		email: r.PostForm.Get("email"), name: r.PostForm.Get("name"), nonce: r.PostForm.Get("nonce"),
		challenge: r.PostForm.Get("code_challenge"), redirect: redirect, verified: r.PostForm.Get("verified") == "1",
		exp: time.Now().Add(time.Minute),
	}
	m.mu.Unlock()
	q := ru.Query()
	q.Set("code", code)
	q.Set("state", r.PostForm.Get("state"))
	ru.RawQuery = q.Encode()
	http.Redirect(w, r, ru.String(), http.StatusFound)
}

func (m *MockProvider) token(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		writeJSON(w, 400, map[string]string{"error": "invalid_request"})
		return
	}
	id, secret, ok := r.BasicAuth()
	if !ok {
		id, secret = r.PostForm.Get("client_id"), r.PostForm.Get("client_secret")
	}
	if id != mockClientID || secret != mockClientSecret {
		writeJSON(w, 401, map[string]string{"error": "invalid_client"})
		return
	}
	m.mu.Lock()
	c, found := m.codes[r.PostForm.Get("code")]
	delete(m.codes, r.PostForm.Get("code"))
	m.mu.Unlock()
	sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
	if !found || time.Now().After(c.exp) || r.PostForm.Get("grant_type") != "authorization_code" ||
		base64.RawURLEncoding.EncodeToString(sum[:]) != c.challenge || r.PostForm.Get("redirect_uri") != c.redirect {
		writeJSON(w, 400, map[string]string{"error": "invalid_grant"})
		return
	}
	now := time.Now()
	claims := struct {
		jwt.Claims
		Nonce         string `json:"nonce"`
		Email         string `json:"email"`
		EmailVerified bool   `json:"email_verified"`
		Name          string `json:"name"`
	}{
		Claims: jwt.Claims{Issuer: m.issuer, Subject: "mock|" + c.email, Audience: jwt.Audience{mockClientID},
			IssuedAt: jwt.NewNumericDate(now), Expiry: jwt.NewNumericDate(now.Add(5 * time.Minute))},
		Nonce: c.nonce, Email: c.email, EmailVerified: c.verified, Name: c.name,
	}
	idToken, err := jwt.Signed(m.signer).Claims(claims).Serialize()
	if err != nil {
		writeJSON(w, 500, map[string]string{"error": "server_error"})
		return
	}
	writeJSON(w, 200, map[string]any{"access_token": rand.Text(), "token_type": "Bearer", "expires_in": 300, "id_token": idToken})
}

// logout implements RP-initiated logout: it holds no sessions, so it only
// validates the request and returns to the post-logout URI, which must match
// a registered one exactly (as at a real IdP: no prefix or origin matching).
func (m *MockProvider) logout(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	uris := m.postLogoutURIs()
	i := slices.Index(uris, q.Get("post_logout_redirect_uri"))
	if q.Get("client_id") != mockClientID || i < 0 {
		http.Error(w, "mock-oidc: invalid logout request", http.StatusBadRequest)
		return
	}
	// Redirect to the registered value, not the request's.
	http.Redirect(w, r, uris[i], http.StatusFound)
}
