package auth

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"golang.org/x/oauth2"

	"github.com/HBTGmbH/hush/internal/config"
	"github.com/HBTGmbH/hush/internal/events"
)

// ---- public URL: scheme case, path and default port ----

func newTestAuth(t *testing.T, base string, mut func(*config.Auth)) *Auth {
	t.Helper()
	cfg := config.Default().Auth
	cfg.Enabled = true
	cfg.Issuer, cfg.ClientID = "https://idp.example.com", "x"
	cfg.SessionKey = strings.Repeat("k", 32)
	if mut != nil {
		mut(&cfg)
	}
	a, err := New(cfg, base, func(*http.Request, events.Event) {}, nil)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// An upper-case scheme in public_url still means HTTPS: Secure, __Host-
// cookies even when TLS is terminated by an untrusted proxy.
func TestPublicURLSchemeCaseIsSecure(t *testing.T) {
	t.Parallel()

	for _, base := range []string{"HTTPS://secrets.example.com", "Https://Secrets.Example.com:443/"} {
		a := newTestAuth(t, base, nil)
		if !a.secure {
			t.Errorf("%s: not treated as HTTPS", base)
		}
		r := httptest.NewRequestWithContext(t.Context(), "GET", "/", nil)
		rec := httptest.NewRecorder()
		a.setCookie(rec, r, a.sessionCookie(r), "v", 60)
		if c := rec.Header().Get("Set-Cookie"); !strings.HasPrefix(c, "__Host-hush_session=") || !strings.Contains(c, "; Secure") {
			t.Errorf("%s: cookie %q", base, c)
		}
	}
	if a := newTestAuth(t, "http://localhost:8080", nil); a.secure {
		t.Error("http public_url treated as HTTPS")
	}
}

func TestOriginOf(t *testing.T) {
	t.Parallel()

	for base, want := range map[string]string{
		"https://hush.example.com":          "https://hush.example.com",
		"https://hush.example.com/":         "https://hush.example.com",
		"https://hush.example.com/app":      "https://hush.example.com",
		"https://hush.example.com:443":      "https://hush.example.com",
		"HTTPS://HUSH.Example.com:443/app/": "https://hush.example.com",
		"https://hush.example.com:8443/x":   "https://hush.example.com:8443",
		"http://localhost:80":               "http://localhost",
		"http://127.0.0.1:8080":             "http://127.0.0.1:8080",
		"http://[::1]:8080/":                "http://[::1]:8080",
		"https://hush.example.com?x=1#frag": "https://hush.example.com",
	} {
		if got, _ := originOf(base); got != want {
			t.Errorf("originOf(%q) = %q, want %q", base, got, want)
		}
	}
}

// A path or an explicit default port in public_url must not make every
// same-origin request look foreign (which would silently drop the session).
func TestForeignOriginWithPublicURLPathOrPort(t *testing.T) {
	t.Parallel()

	for _, base := range []string{"https://secrets.example.com/app", "https://secrets.example.com:443", "https://Secrets.Example.com/"} {
		a := newTestAuth(t, base, nil)
		for origin, foreign := range map[string]bool{
			"https://secrets.example.com":      false,
			"https://secrets.example.com:8443": true,
			"http://secrets.example.com":       true,
			"https://evil.test":                true,
		} {
			r := httptest.NewRequestWithContext(t.Context(), "POST", "/api/secrets", nil)
			r.Header.Set("Origin", origin)
			if got := foreignOrigin(r, a.origin); got != foreign {
				t.Errorf("base %q, Origin %q: foreign=%v, want %v", base, origin, got, foreign)
			}
			if got := sameOrigin(r, a.origin); got == foreign {
				t.Errorf("base %q, Origin %q: sameOrigin=%v", base, origin, got)
			}
		}
	}
}

// ---- verification claims: one rule ----

// email_verified and auth.verified_email_claim accept exactly the same
// values: JSON true or the string "true" in any case.
func TestVerificationClaimsShareOneRule(t *testing.T) {
	t.Parallel()

	a := &Auth{cfg: config.Auth{VerifiedEmailClaim: "xms_edov"}}
	for in, want := range map[string]bool{
		`true`: true, `"true"`: true, `"TRUE"`: true, `"True"`: true, "\"tru\\u0065\"": true,
		`false`: false, `"false"`: false, `1`: false, `"1"`: false, `0`: false, `"yes"`: false,
		`"on"`: false, `"true "`: false, `""`: false, `"a@b.c"`: false, `["a@b.c"]`: false,
		`["true"]`: false, `{}`: false, "\"\uff54rue\"": false,
	} {
		var fb flexBool
		if err := fb.UnmarshalJSON([]byte(in)); err != nil {
			t.Fatalf("%s: %v", in, err)
		}
		var viaEV idClaims
		if err := json.Unmarshal([]byte(`{"email":"a@b.c","email_verified":`+in+`}`), &viaEV); err != nil {
			t.Fatalf("%s: %v", in, err)
		}
		viaClaim := a.emailVerified(idClaims{Email: "a@b.c"}, map[string]json.RawMessage{"xms_edov": json.RawMessage(in)})
		if bool(fb) != want || claimTrue(json.RawMessage(in)) != want || a.emailVerified(viaEV, nil) != want || viaClaim != want {
			t.Errorf("%s: flexBool=%v email_verified=%v claim=%v, want %v", in, bool(fb), a.emailVerified(viaEV, nil), viaClaim, want)
		}
	}
}

// ---- ID-token claims ----

func TestCleanName(t *testing.T) {
	t.Parallel()

	long := strings.Repeat("\u00e9", 300)
	for in, want := range map[string]string{
		"Dev User":                             "Dev User",
		"  Dev  ":                              "Dev",
		"Ann\u202eresU\u202c":                  "AnnresU",
		"a\u200eb\u200fc\u061cd":               "abcd",
		"x\u202ay\u202bz\u202d\u2066w":         "xyzw",
		"\u2067i\u2068j\u2069":                 "ij",
		"tab\tnew\nline\r\x00\x7f\u0085":       "tabnewline",
		"line\u2028sep\u2029":                  "linesep",
		"bad\xffutf8":                          "bad\ufffdutf8",
		"J\u00fcrgen \u00d6lmann \u5c71\u7530": "J\u00fcrgen \u00d6lmann \u5c71\u7530",
		long:                                   strings.Repeat("\u00e9", MaxNameRunes),
		"":                                     "",
	} {
		if got := CleanName(in); got != want {
			t.Errorf("CleanName(%q) = %q, want %q", in, got, want)
		}
	}
	if n := utf8.RuneCountInString(CleanName(strings.Repeat("\u202e", 1000) + long)); n != MaxNameRunes {
		t.Errorf("clipped to %d runes", n)
	}
}

func TestLoginCleansNameClaim(t *testing.T) {
	t.Parallel()

	h := newHarness(t, nil)
	f := h.authorize("/")
	f.Set("name", "\u202eAdmin\u2066\x00 "+strings.Repeat("x", 500))
	if res, body := h.submit(f); res.status != 200 {
		t.Fatalf("login %d %s", res.status, body)
	}
	u := h.me()
	if u == nil {
		t.Fatal("not signed in")
	}
	if strings.ContainsAny(u.Name, "\u202e\u2066\x00") || utf8.RuneCountInString(u.Name) != MaxNameRunes || !strings.HasPrefix(u.Name, "Admin x") {
		t.Fatalf("name %q (%d runes)", u.Name, utf8.RuneCountInString(u.Name))
	}
}

// The email claim must be a valid address (emailaddr.Valid) or the login is
// denied, even when the domain part would pass the allow-list.
func TestLoginRejectsInvalidEmailClaim(t *testing.T) {
	t.Parallel()

	for _, email := range []string{
		"a@b@example.com", // last '@' would yield an allowed domain
		"a..b@example.com",
		".a@example.com",
		"a@example.com.",
		"a@example.com/x",
		"a@example.com?x",
		"ann\u202e@example.com",
		"j\u00fcrgen@example.com",
		"a@b\u00fccher.example",
		"a b@example.com",
		strings.Repeat("a", 65) + "@example.com",
	} {
		t.Run(email, func(t *testing.T) {
			t.Parallel()

			h := newHarness(t, func(c *config.Auth) { c.AllowedDomains = []string{"example.com", "b\u00fccher.example"} })
			f := h.authorize("/")
			f.Set("email", email)
			res, body := h.submit(f)
			if res.status != http.StatusForbidden || h.lastDenied() != "invalid_email" {
				t.Fatalf("status %d reason %q", res.status, h.lastDenied())
			}
			if h.sessionCookie() != nil || h.me() != nil {
				t.Fatal("session created")
			}
			if strings.Contains(body, "\u202e") {
				t.Fatal("bidi control reflected")
			}
		})
	}
	// Punycode is the supported IDN form.
	h := newHarness(t, func(c *config.Auth) { c.AllowedDomains = []string{"xn--bcher-kva.example"} })
	if code := h.login("Ann@XN--BCHER-KVA.example"); code != 200 || h.me() == nil || h.me().Email != "ann@xn--bcher-kva.example" {
		t.Fatalf("punycode login %d", code)
	}
}

func TestAllowedSplitsOnTheSingleAt(t *testing.T) {
	t.Parallel()

	a := &Auth{cfg: config.Auth{AllowedDomains: []string{"example.com"}, AllowedEmails: []string{"kim@partner.org"}}}
	if !a.Allowed("\tA@EXAMPLE.com ") {
		t.Error("surrounding white space and case not normalised")
	}
	for email, want := range map[string]bool{
		"a@example.com":           true,
		"a@b@example.com":         false,
		"example.com@evil.test":   false,
		"a@evil.test@example.com": false,
		"kim@partner.org":         true,
		"kim@partner.org@x":       false,
		"a@example.com.":          false,
		"a@example.com/x":         false,
		"a..b@example.com":        false,
	} {
		if got := a.Allowed(email); got != want {
			t.Errorf("Allowed(%q) = %v, want %v", email, got, want)
		}
	}
	open := &Auth{}
	for email, want := range map[string]bool{"a@b@c.d": false, "a@x": true, "a@x/y": false, "j\u00fcrgen@x.de": false} {
		if got := open.Allowed(email); got != want {
			t.Errorf("no lists: Allowed(%q) = %v, want %v", email, got, want)
		}
	}
}

// ---- IdP error parameters are never reflected ----

func TestProviderErrorNotReflected(t *testing.T) {
	t.Parallel()

	h := newHarness(t, nil)
	f := h.authorize("/")
	marker := "Call+1-555-SCAM+now"
	q := url.Values{"state": {f.Get("state")}, "error": {"access_denied_" + strings.Repeat("e", 500)},
		"error_description": {marker + "<img src=x>"}, "error_uri": {"https://evil.test/"}}
	req, err := http.NewRequestWithContext(t.Context(), "GET", h.ts.URL+"/auth/callback?"+q.Encode(), nil)
	if err != nil {
		t.Fatal(err)
	}
	res, err := h.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(res.Body)
	_ = res.Body.Close()
	body := string(b)
	if res.StatusCode != http.StatusUnauthorized || h.lastDenied() != "provider_error" {
		t.Fatalf("status %d reason %q", res.StatusCode, h.lastDenied())
	}
	for _, s := range []string{"SCAM", "access_denied", "img", "evil.test"} {
		if strings.Contains(body, s) {
			t.Errorf("response reflects %q: %s", s, body)
		}
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	last := h.events[len(h.events)-1]
	if e, _ := last.Details["error"].(string); !strings.HasPrefix(e, "access_denied_") || len(e) > maxProviderErrorBytes+len("\u2026") {
		t.Errorf("audit error detail %q not clipped", e)
	}
	if _, ok := last.Details["error_description"]; ok {
		t.Error("description stored in the audit event")
	}
}

// ---- IdP HTTP client, discovery cooldown, no exchange retries ----

func TestIDPHTTPClientHasTimeouts(t *testing.T) {
	t.Parallel()

	a := newTestAuth(t, "https://secrets.example.com", nil)
	c := a.httpClient
	if c == nil || c.Timeout != 10*time.Second {
		t.Fatalf("client %+v", c)
	}
	tr, ok := c.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("transport %T", c.Transport)
	}
	if tr.IdleConnTimeout != 30*time.Second || tr.TLSHandshakeTimeout <= 0 || tr.TLSHandshakeTimeout > 10*time.Second ||
		tr.ResponseHeaderTimeout <= 0 || tr.ResponseHeaderTimeout > 10*time.Second || tr.DialContext == nil ||
		tr.MaxResponseHeaderBytes <= 0 || tr.TLSClientConfig == nil || tr.TLSClientConfig.MinVersion == 0 {
		t.Fatalf("transport limits missing: %+v", tr)
	}
	if m, err := NewMockProvider("http://localhost:1/mock-oidc"); err != nil || m.Client().Timeout != 10*time.Second {
		t.Fatalf("mock client without timeout (%v)", err)
	}
}

// externalIdP serves the mock provider on a real listener, as a remote
// IdP: hush reaches it only through its own HTTP client.
type externalIdP struct {
	m       *MockProvider
	ts      *httptest.Server
	mu      sync.Mutex
	hits    map[string]int
	tokenFn func(w http.ResponseWriter, r *http.Request) bool // true: handled (failure injected)
}

func newExternalIdP(t *testing.T) *externalIdP {
	t.Helper()
	x := &externalIdP{hits: map[string]int{}}
	x.ts = httptest.NewUnstartedServer(nil)
	m, err := NewMockProvider("http://" + x.ts.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	x.m = m
	x.ts.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		x.mu.Lock()
		x.hits[r.URL.Path]++
		fn := x.tokenFn
		x.mu.Unlock()
		if r.URL.Path == "/token" && fn != nil && fn(w, r) {
			return
		}
		m.ServeHTTP(w, r)
	})
	x.ts.Start()
	t.Cleanup(x.ts.Close)
	return x
}

func (x *externalIdP) count(path string) int {
	x.mu.Lock()
	defer x.mu.Unlock()
	return x.hits[path]
}

type recordingRT struct {
	next  http.RoundTripper
	mu    sync.Mutex
	paths []string
}

func (r *recordingRT) RoundTrip(req *http.Request) (*http.Response, error) {
	r.mu.Lock()
	r.paths = append(r.paths, req.URL.Path)
	r.mu.Unlock()
	return r.next.RoundTrip(req)
}

// signIn runs /auth/login and /auth/callback against the external IdP,
// minting the authorization code directly (no browser).
func signIn(t *testing.T, mux http.Handler, x *externalIdP, email string) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), "GET", "/auth/login", nil))
	if rec.Code != http.StatusFound {
		t.Fatalf("login: %d %s", rec.Code, rec.Body)
	}
	loc, err := url.Parse(rec.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	q := loc.Query()
	code := "code-" + q.Get("state")
	x.m.mu.Lock()
	x.m.codes[code] = mockCode{email: email, name: "N", nonce: q.Get("nonce"), challenge: q.Get("code_challenge"),
		redirect: q.Get("redirect_uri"), verified: true, exp: time.Now().Add(time.Minute)}
	x.m.mu.Unlock()
	cb := httptest.NewRequestWithContext(t.Context(), "GET", "/auth/callback?"+url.Values{"state": {q.Get("state")}, "code": {code}}.Encode(), nil)
	for _, c := range rec.Result().Cookies() {
		cb.AddCookie(c)
	}
	out := httptest.NewRecorder()
	mux.ServeHTTP(out, cb)
	return out
}

func newExternalAuth(t *testing.T, x *externalIdP) (*Auth, *http.ServeMux, *recordingRT) {
	t.Helper()
	a := newTestAuth(t, "http://127.0.0.1:1", func(c *config.Auth) {
		c.Issuer, c.ClientID, c.ClientSecret = x.ts.URL, mockClientID, mockClientSecret
	})
	rt := &recordingRT{next: a.httpClient.Transport}
	a.httpClient.Transport = rt
	mux := http.NewServeMux()
	a.Routes(mux)
	return a, mux, rt
}

// Discovery, JWKS and the token exchange all go through the bounded client.
func TestIDPRequestsUseConfiguredClient(t *testing.T) {
	t.Parallel()

	x := newExternalIdP(t)
	_, mux, rt := newExternalAuth(t, x)
	if res := signIn(t, mux, x, "a@b.example"); res.Code != http.StatusSeeOther {
		t.Fatalf("callback %d %s", res.Code, res.Body)
	}
	rt.mu.Lock()
	defer rt.mu.Unlock()
	got := strings.Join(rt.paths, " ")
	for _, p := range []string{"/.well-known/openid-configuration", "/jwks", "/token"} {
		if !strings.Contains(got, p) {
			t.Errorf("%s not fetched through the IdP client (saw %q)", p, got)
		}
	}
}

// The authorization code is single-use: a failed or reset token request is
// never retried (exactly one request reaches the IdP), and the next sign-in
// works.
func TestCodeExchangeNeverRetried(t *testing.T) {
	t.Parallel()

	failures := map[string]func(http.ResponseWriter, *http.Request){
		"connection reset": func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.Copy(io.Discard, r.Body)
			hj, ok := w.(http.Hijacker)
			if !ok {
				t.Error("response writer cannot hijack")
				return
			}
			if conn, _, err := hj.Hijack(); err == nil {
				_ = conn.Close()
			}
		},
		"server error": func(w http.ResponseWriter, _ *http.Request) {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "server_error"})
		},
		"unavailable": func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Retry-After", "0")
			w.WriteHeader(http.StatusServiceUnavailable)
		},
	}
	for name, fail := range failures {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			x := newExternalIdP(t)
			var once atomic.Bool
			x.tokenFn = func(w http.ResponseWriter, r *http.Request) bool {
				if once.CompareAndSwap(false, true) {
					fail(w, r)
					return true
				}
				return false
			}
			_, mux, _ := newExternalAuth(t, x)
			if res := signIn(t, mux, x, "a@b.example"); res.Code != http.StatusUnauthorized {
				t.Fatalf("callback %d, want 401", res.Code)
			}
			if n := x.count("/token"); n != 1 {
				t.Fatalf("token endpoint hit %d times, want exactly 1", n)
			}
			if res := signIn(t, mux, x, "a@b.example"); res.Code != http.StatusSeeOther {
				t.Fatalf("next sign-in: %d %s", res.Code, res.Body)
			}
			if n := x.count("/token"); n != 2 {
				t.Fatalf("token endpoint hit %d times after the second sign-in, want 2", n)
			}
		})
	}
}

// Concurrent logins against a failing IdP cause at most one discovery
// attempt per cooldown window, including logins that passed the cooldown
// check just before the failure was recorded.
func TestDiscoveryCooldownHoldsUnderConcurrentLogins(t *testing.T) {
	t.Parallel()

	var hits atomic.Int64
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable) // fail fast: widens the race
	}))
	defer idp.Close()
	a := newTestAuth(t, "http://127.0.0.1:1", func(c *config.Auth) { c.Issuer = idp.URL })
	var mu sync.Mutex
	now := time.Now()
	a.clock = func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	mux := http.NewServeMux()
	a.Routes(mux)

	burst := func() {
		start := make(chan struct{})
		var wg sync.WaitGroup
		for range 20 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				rec := httptest.NewRecorder()
				mux.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), "GET", "/auth/login", nil))
				if rec.Code != http.StatusBadGateway {
					t.Errorf("login during outage: %d", rec.Code)
				}
			}()
		}
		close(start)
		wg.Wait()
	}
	for window := int64(1); window <= 3; window++ {
		for range 5 {
			burst()
		}
		// A login that passed setup's cooldown check just before the failure
		// was recorded, and so starts a new flight, must not reach the IdP.
		if err := a.discover(); err == nil {
			t.Fatal("discovery succeeded against a failing IdP")
		}
		if n := hits.Load(); n != window {
			t.Fatalf("window %d: %d discovery attempts, want %d", window, n, window)
		}
		mu.Lock()
		now = now.Add(discoveryFailTTL + time.Second)
		mu.Unlock()
	}
}

func TestTokenAuthStyleIsExplicit(t *testing.T) {
	t.Parallel()

	for methods, want := range map[string]oauth2.AuthStyle{
		"":                                       oauth2.AuthStyleInHeader,
		"client_secret_basic":                    oauth2.AuthStyleInHeader,
		"client_secret_post":                     oauth2.AuthStyleInParams,
		"client_secret_post client_secret_basic": oauth2.AuthStyleInHeader,
		"private_key_jwt":                        oauth2.AuthStyleInHeader,
	} {
		if got := tokenAuthStyle(strings.Fields(methods)); got != want {
			t.Errorf("%q: %v, want %v", methods, got, want)
		}
	}
	x := newExternalIdP(t)
	a, mux, _ := newExternalAuth(t, x)
	signIn(t, mux, x, "a@b.example")
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.oauth == nil || a.oauth.Endpoint.AuthStyle == oauth2.AuthStyleAutoDetect {
		t.Fatal("token auth style left to auto-detection (it retries the code exchange)")
	}
}

// ---- audit actor ----

func TestAuditActorIsTheNormalisedEmail(t *testing.T) {
	t.Parallel()

	h := newHarness(t, nil)
	h.login("  Ann@EXAMPLE.com ")
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, e := range h.events {
		if e.Type == events.AuthLogin {
			if e.Actor != "ann@example.com" {
				t.Fatalf("actor %q", e.Actor)
			}
			return
		}
	}
	t.Fatal("no login event")
}
