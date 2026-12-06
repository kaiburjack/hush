package auth

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/go-jose/go-jose/v4"
)

const issuer = "http://localhost:9/mock-oidc"

func newMock(t *testing.T) *MockProvider {
	m, err := NewMockProvider(issuer)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func challenge(v string) string {
	s := sha256.Sum256([]byte(v))
	return base64.RawURLEncoding.EncodeToString(s[:])
}

func call(t *testing.T, m *MockProvider, method, path string, form url.Values, hdr ...string) *httptest.ResponseRecorder {
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	r := httptest.NewRequestWithContext(t.Context(), method, path, body)
	if form != nil {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		r.Header.Set(hdr[i], hdr[i+1])
	}
	w := httptest.NewRecorder()
	m.ServeHTTP(w, r)
	return w
}

// code obtains an authorization code for verifier "v".
func code(t *testing.T, m *MockProvider, email string) string {
	t.Helper()
	w := call(t, m, "POST", "/authorize", url.Values{"redirect_uri": {m.callbackURL()}, "state": {"st"}, "nonce": {"n"},
		"code_challenge": {challenge("v")}, "email": {email}, "verified": {"1"}})
	if w.Code != http.StatusFound {
		t.Fatalf("authorize: %d %s", w.Code, w.Body)
	}
	loc, _ := url.Parse(w.Header().Get("Location"))
	if loc.Query().Get("state") != "st" || !strings.HasPrefix(loc.String(), "http://localhost:9/auth/callback?") {
		t.Fatalf("redirect %s", loc)
	}
	return loc.Query().Get("code")
}

func tokenForm(c, verifier string) url.Values {
	return url.Values{"grant_type": {"authorization_code"}, "code": {c}, "code_verifier": {verifier},
		"redirect_uri": {"http://localhost:9/auth/callback"}, "client_id": {mockClientID}, "client_secret": {mockClientSecret}}
}

func TestMockDiscoveryAndJWKS(t *testing.T) {
	t.Parallel()

	m := newMock(t)
	var d map[string]any
	if err := json.Unmarshal(call(t, m, "GET", "/.well-known/openid-configuration", nil).Body.Bytes(), &d); err != nil {
		t.Fatal(err)
	}
	if d["issuer"] != issuer || d["token_endpoint"] != issuer+"/token" {
		t.Fatalf("discovery %+v", d)
	}
	var ks jose.JSONWebKeySet
	if err := json.Unmarshal(call(t, m, "GET", "/jwks", nil).Body.Bytes(), &ks); err != nil || len(ks.Keys) != 1 || !ks.Keys[0].IsPublic() {
		t.Fatalf("jwks: %v %+v", err, ks)
	}
}

func TestMockAuthorizeForm(t *testing.T) {
	t.Parallel()

	m := newMock(t)
	good := url.Values{"client_id": {mockClientID}, "response_type": {"code"}, "code_challenge_method": {"S256"},
		"redirect_uri": {m.callbackURL()}, "state": {`"><script>alert(1)</script>`}, "nonce": {"n"}, "code_challenge": {"c"}}
	w := call(t, m, "GET", "/authorize?"+good.Encode(), nil)
	if w.Code != 200 || strings.Contains(w.Body.String(), "<script>alert") || !strings.Contains(w.Header().Get("Content-Security-Policy"), "default-src 'none'") {
		t.Fatalf("form: %d csp=%q", w.Code, w.Header().Get("Content-Security-Policy"))
	}
	for k, v := range map[string]string{"client_id": "other", "response_type": "token", "code_challenge_method": "plain", "redirect_uri": "https://evil.test/auth/callback"} {
		bad := url.Values{}
		for kk, vv := range good {
			bad[kk] = vv
		}
		bad.Set(k, v)
		if w := call(t, m, "GET", "/authorize?"+bad.Encode(), nil); w.Code != 400 {
			t.Errorf("%s=%s: %d", k, v, w.Code)
		}
	}
}

func TestMockAuthorizeRedirectPinned(t *testing.T) {
	t.Parallel()

	m := newMock(t)
	for _, ru := range []string{"https://evil.test/auth/callback", "http://localhost:9/auth/callback/../x", "http://localhost:9/auth/callback?x=1", "", "javascript:alert(1)", "http://localhost:9/other"} {
		w := call(t, m, "POST", "/authorize", url.Values{"redirect_uri": {ru}, "email": {"a@b.c"}})
		if w.Code != 400 {
			t.Errorf("redirect_uri %q: %d", ru, w.Code)
		}
	}
}

func TestMockTokenEndpoint(t *testing.T) {
	t.Parallel()

	m := newMock(t)

	c := code(t, m, "a@example.com")
	if w := call(t, m, "POST", "/token", tokenForm(c, "wrong-verifier")); w.Code != 400 || !strings.Contains(w.Body.String(), "invalid_grant") {
		t.Fatalf("bad verifier: %d %s", w.Code, w.Body)
	}
	if w := call(t, m, "POST", "/token", tokenForm(c, "v")); w.Code != 400 {
		t.Fatalf("code must be single-use even after a failed attempt: %d", w.Code)
	}

	c = code(t, m, "a@example.com")
	w := call(t, m, "POST", "/token", tokenForm(c, "v"))
	if w.Code != 200 {
		t.Fatalf("token: %d %s", w.Code, w.Body)
	}
	var tok struct {
		IDToken string `json:"id_token"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &tok); err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(tok.IDToken, ".")
	if len(parts) != 3 {
		t.Fatalf("id token %q", tok.IDToken)
	}
	claims, _ := base64.RawURLEncoding.DecodeString(parts[1])
	var cl map[string]any
	if err := json.Unmarshal(claims, &cl); err != nil {
		t.Fatal(err)
	}
	if cl["iss"] != issuer || cl["aud"] != mockClientID || cl["email"] != "a@example.com" || cl["nonce"] != "n" || cl["email_verified"] != true || cl["sub"] == "" {
		t.Fatalf("claims %+v", cl)
	}
	if w := call(t, m, "POST", "/token", tokenForm(c, "v")); w.Code != 400 {
		t.Fatalf("reused code: %d", w.Code)
	}

	c = code(t, m, "a@example.com")
	f := tokenForm(c, "v")
	f.Set("client_secret", "nope")
	if w := call(t, m, "POST", "/token", f); w.Code != 401 {
		t.Fatalf("wrong client secret: %d", w.Code)
	}
	c = code(t, m, "a@example.com")
	f = tokenForm(c, "v")
	f.Del("client_id")
	f.Del("client_secret")
	if w := call(t, m, "POST", "/token", f, "Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(mockClientID+":"+mockClientSecret))); w.Code != 200 {
		t.Fatalf("basic auth client: %d %s", w.Code, w.Body)
	}

	c = code(t, m, "a@example.com")
	f = tokenForm(c, "v")
	f.Set("redirect_uri", "http://localhost:9/other")
	if w := call(t, m, "POST", "/token", f); w.Code != 400 {
		t.Fatalf("redirect_uri mismatch: %d", w.Code)
	}
	c = code(t, m, "a@example.com")
	f = tokenForm(c, "v")
	f.Set("grant_type", "refresh_token")
	if w := call(t, m, "POST", "/token", f); w.Code != 400 {
		t.Fatalf("wrong grant: %d", w.Code)
	}
	if w := call(t, m, "POST", "/token", tokenForm("unknown", "v")); w.Code != 400 {
		t.Fatalf("unknown code: %d", w.Code)
	}
}

func TestMockClientRoutesInProcess(t *testing.T) {
	t.Parallel()

	m := newMock(t)
	if r := get(t, m.Client(), issuer+"/.well-known/openid-configuration"); r.status != 200 {
		t.Fatalf("in-process discovery: %d", r.status)
	}
	// Non-issuer URLs go to the real transport (and fail here: nothing listens on port 1).
	res, err := m.Client().Do(newRequest(t, "GET", "http://127.0.0.1:1/x", nil))
	if err == nil {
		_ = res.Body.Close() // already failing the test
		t.Fatal("non-issuer request was served in-process")
	}
}

// formActionOf returns the form-action sources of the sign-in page's CSP.
func formActionOf(t *testing.T, m *MockProvider) []string {
	t.Helper()
	q := url.Values{"client_id": {mockClientID}, "response_type": {"code"}, "code_challenge_method": {"S256"},
		"redirect_uri": {m.callbackURL()}, "state": {"s"}, "nonce": {"n"}, "code_challenge": {"c"}}
	w := call(t, m, "GET", "/authorize?"+q.Encode(), nil)
	if w.Code != 200 {
		t.Fatalf("form: %d", w.Code)
	}
	for d := range strings.SplitSeq(w.Header().Get("Content-Security-Policy"), ";") {
		if f := strings.Fields(d); len(f) > 0 && f[0] == "form-action" {
			return f[1:]
		}
	}
	t.Fatal("no form-action")
	return nil
}

// The sign-in page's form-action covers the redirect chain after the POST
// (Chrome enforces it there): itself, Hush's callback and the separate UI's
// origin when there is one, and nothing else.
func TestMockFormAction(t *testing.T) {
	t.Parallel()

	m := newMock(t)
	if got := strings.Join(formActionOf(t, m), " "); got != "'self' http://localhost:9" {
		t.Errorf("form-action without frontend: %q", got)
	}
	m.SetFrontend("https://UI.example.com:443/")
	if got := strings.Join(formActionOf(t, m), " "); got != "'self' http://localhost:9 https://ui.example.com" {
		t.Errorf("form-action with frontend: %q", got)
	}
	m.SetFrontend("http://localhost:9") // same origin as the callback: listed once
	if got := strings.Join(formActionOf(t, m), " "); got != "'self' http://localhost:9" {
		t.Errorf("form-action with same-origin frontend: %q", got)
	}
}

// RP-initiated logout accepts exactly the registered post-logout URIs
// (public_url/ and frontend_url/), and redirects to the registered value.
func TestMockLogoutRegisteredURIs(t *testing.T) {
	t.Parallel()

	m := newMock(t)
	logout := func(client, uri string) *httptest.ResponseRecorder {
		return call(t, m, "GET", "/logout?"+url.Values{"client_id": {client}, "post_logout_redirect_uri": {uri}}.Encode(), nil)
	}
	ok := func(uri string) {
		t.Helper()
		if w := logout(mockClientID, uri); w.Code != http.StatusFound || w.Header().Get("Location") != uri {
			t.Errorf("%q: %d %q", uri, w.Code, w.Header().Get("Location"))
		}
	}
	refused := func(client, uri string) {
		t.Helper()
		if w := logout(client, uri); w.Code != http.StatusBadRequest || w.Header().Get("Location") != "" {
			t.Errorf("client %q, %q: %d %q", client, uri, w.Code, w.Header().Get("Location"))
		}
	}

	ok("http://localhost:9/")
	refused(mockClientID, "https://ui.example.com/") // not registered yet
	m.SetFrontend("https://ui.example.com/")
	ok("http://localhost:9/")
	ok("https://ui.example.com/")
	for _, uri := range []string{"", "https://ui.example.com", "https://ui.example.com/x", "https://ui.example.com/?a=1",
		"https://ui.example.com//evil.test/", "HTTPS://UI.EXAMPLE.COM/", "https://ui.example.com.evil.test/",
		"http://ui.example.com/", "https://evil.test/", "http://localhost:9", "http://localhost:9/x", "javascript:alert(1)//"} {
		refused(mockClientID, uri)
	}
	refused("other", "https://ui.example.com/")
	refused("", "http://localhost:9/")
	m.SetFrontend("")
	refused(mockClientID, "https://ui.example.com/")
}
