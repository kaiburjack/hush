package auth

import (
	"context"
	"encoding/json"
	"errors"
	"html"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/HBTGmbH/hush/internal/config"
	"github.com/HBTGmbH/hush/internal/events"
)

// response is a fully read and closed HTTP response.
type response struct {
	status int
	url    *url.URL // the final URL, after redirects
	body   []byte
}

// decode unmarshals the JSON body into v.
func (r response) decode(t *testing.T, v any) {
	t.Helper()
	if err := json.Unmarshal(r.body, v); err != nil {
		t.Fatalf("decode %s: %v", r.body, err)
	}
}

// newRequest builds a request bound to the test's context.
func newRequest(t *testing.T, method, target string, body io.Reader) *http.Request {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, target, body)
	if err != nil {
		t.Fatal(err)
	}
	return req
}

// do sends req with c, then reads and closes the body.
func do(t *testing.T, c *http.Client, req *http.Request) response {
	t.Helper()
	res, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, rerr := io.ReadAll(res.Body)
	if err := errors.Join(rerr, res.Body.Close()); err != nil {
		t.Fatal(err)
	}
	final := req.URL
	if res.Request != nil { // nil from a bare RoundTripper (the in-process mock IdP)
		final = res.Request.URL
	}
	return response{status: res.StatusCode, url: final, body: b}
}

func get(t *testing.T, c *http.Client, target string) response {
	t.Helper()
	return do(t, c, newRequest(t, "GET", target, nil))
}

func postForm(t *testing.T, c *http.Client, target string, form url.Values) response {
	t.Helper()
	req := newRequest(t, "POST", target, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return do(t, c, req)
}

// addCookie sends name=value the way a browser would: a request carries
// only the pair, so no cookie attributes apply.
func addCookie(r *http.Request, name, value string) {
	r.Header.Add("Cookie", name+"="+value)
}

// fakeRevocations records revocations in memory and can simulate failures.
type fakeRevocations struct {
	mu      sync.Mutex
	revoked map[string]time.Time
	lookups int
	forceOn bool  // Revoked always true (e.g. store down → fail closed)
	failErr error // Revoke fails with this (store outage)
	ctxErr  error // the context error Revoke saw
}

func (f *fakeRevocations) Revoke(ctx context.Context, sid string, until time.Time) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ctxErr = ctx.Err()
	if f.failErr != nil {
		return f.failErr
	}
	f.revoked[sid] = until
	return nil
}

func (f *fakeRevocations) Revoked(_ context.Context, sid string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lookups++
	_, ok := f.revoked[sid]
	return ok || f.forceOn
}

type harness struct {
	t      *testing.T
	a      *Auth
	ts     *httptest.Server
	client *http.Client
	rev    *fakeRevocations
	mu     sync.Mutex
	events []events.Event
}

func newHarness(t *testing.T, mut func(*config.Auth)) *harness {
	t.Helper()
	return newHarnessLog(t, mut, nil)
}

// newHarnessLog is newHarness with the authenticator logging to log (nil:
// slog.Default()).
func newHarnessLog(t *testing.T, mut func(*config.Auth), log *slog.Logger) *harness {
	t.Helper()
	cfg := config.Default().Auth
	cfg.Enabled, cfg.Mock = true, true
	cfg.AllowedDomains = []string{"example.com"}
	cfg.SessionKey = strings.Repeat("k", 32)
	if mut != nil {
		mut(&cfg)
	}
	h := &harness{t: t, rev: &fakeRevocations{revoked: map[string]time.Time{}}}
	h.ts = httptest.NewUnstartedServer(nil)
	base := "http://" + h.ts.Listener.Addr().String()
	a, err := New(cfg, base, func(_ *http.Request, e events.Event) {
		h.mu.Lock()
		h.events = append(h.events, e)
		h.mu.Unlock()
	}, h.rev)
	if err != nil {
		t.Fatal(err)
	}
	a.log = log
	h.a = a
	mux := http.NewServeMux()
	a.Routes(mux)
	mux.HandleFunc("GET /me", func(w http.ResponseWriter, r *http.Request) {
		// Call User several times: the middleware must cache the lookup.
		a.User(r)
		a.User(r)
		u := a.User(r)
		id := ""
		if u != nil {
			id = u.ID
		}
		if err := json.NewEncoder(w).Encode(map[string]any{"user": u, "id": id}); err != nil {
			t.Errorf("/me: %v", err)
		}
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if _, err := io.WriteString(w, "home "+html.EscapeString(r.URL.Path)); err != nil {
			t.Errorf("home: %v", err)
		}
	})
	h.ts.Config.Handler = a.Middleware(mux)
	h.ts.Start()
	t.Cleanup(h.ts.Close)
	jar, _ := cookiejar.New(nil)
	h.client = &http.Client{Transport: testTransport, Jar: jar}
	return h
}

// authorize starts a login and returns the mock's authorize form values.
func (h *harness) authorize(next string) url.Values {
	h.t.Helper()
	res := get(h.t, h.client, h.ts.URL+"/auth/login?next="+url.QueryEscape(next))
	q := res.url.Query()
	if !strings.HasSuffix(res.url.Path, "/mock-oidc/authorize") {
		h.t.Fatalf("not at authorize: %s", res.url)
	}
	return url.Values{"redirect_uri": {q.Get("redirect_uri")}, "state": {q.Get("state")}, "nonce": {q.Get("nonce")},
		"code_challenge": {q.Get("code_challenge")}, "email": {"dev@example.com"}, "name": {"Dev"}, "verified": {"1"}}
}

func (h *harness) submit(form url.Values) (response, string) {
	h.t.Helper()
	res := postForm(h.t, h.client, h.ts.URL+"/mock-oidc/authorize", form)
	return res, string(res.body)
}

func (h *harness) login(email string) int {
	f := h.authorize("/")
	f.Set("email", email)
	res, _ := h.submit(f)
	return res.status
}

func (h *harness) me() *User {
	h.t.Helper()
	var out struct {
		User *User
		ID   string
	}
	get(h.t, h.client, h.ts.URL+"/me").decode(h.t, &out)
	if out.User != nil {
		out.User.ID = out.ID
	}
	return out.User
}

func (h *harness) lastDenied() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	for i := len(h.events) - 1; i >= 0; i-- {
		if h.events[i].Type == events.AuthLoginDenied {
			r, _ := h.events[i].Details["reason"].(string)
			return r
		}
	}
	return ""
}

func (h *harness) sessionCookie() *http.Cookie {
	u, _ := url.Parse(h.ts.URL)
	for _, c := range h.client.Jar.Cookies(u) {
		if c.Name == "hush_session" {
			return c
		}
	}
	return nil
}

func TestLoginSuccessAndNext(t *testing.T) {
	t.Parallel()

	h := newHarness(t, nil)
	f := h.authorize("/dashboard?tab=requests")
	f.Set("email", "  Alice@Example.COM ")
	res, body := h.submit(f)
	if res.status != 200 || res.url.Path != "/dashboard" || res.url.RawQuery != "tab=requests" || !strings.HasPrefix(body, "home") {
		t.Fatalf("landed on %s (%d)", res.url, res.status)
	}
	u := h.me()
	if u == nil || u.Email != "alice@example.com" || u.Name != "Dev" || u.ID == "" {
		t.Fatalf("me = %+v", u)
	}
	if len(u.ID) != 32 {
		t.Fatalf("owner id %q", u.ID)
	}
	// The login cookie is cleared after use.
	base, _ := url.Parse(h.ts.URL)
	for _, c := range h.client.Jar.Cookies(base) {
		if c.Name == "hush_login" {
			t.Fatal("login cookie not cleared")
		}
	}
	h.rev.mu.Lock()
	lookups := h.rev.lookups
	h.rev.mu.Unlock()
	if lookups == 0 {
		t.Fatal("revocation never consulted")
	}
}

func TestMiddlewareCachesResolution(t *testing.T) {
	t.Parallel()

	h := newHarness(t, nil)
	h.login("a@example.com")
	h.rev.mu.Lock()
	h.rev.lookups = 0
	h.rev.mu.Unlock()
	h.me() // handler calls User 3 times
	h.rev.mu.Lock()
	defer h.rev.mu.Unlock()
	if h.rev.lookups != 1 {
		t.Fatalf("revocation lookups per request = %d", h.rev.lookups)
	}
}

func TestSubjectIDIsStableAndScoped(t *testing.T) {
	t.Parallel()

	h := newHarness(t, nil)
	h.login("a@example.com")
	id1 := h.me().ID
	h.login("a@example.com")
	if h.me().ID != id1 {
		t.Fatal("same subject got a different owner id")
	}
	h.login("b@example.com")
	if h.me().ID == id1 {
		t.Fatal("different subjects share an owner id")
	}
	if subjectID("iss1", "sub") == subjectID("iss2", "sub") || subjectID("a", "bc") == subjectID("ab", "c") {
		t.Fatal("subject ids collide across issuers / boundaries")
	}
}

func TestCallbackFailureMatrix(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name   string
		mut    func(*config.Auth)
		form   func(url.Values)
		status int
		reason string
	}{
		{"state mismatch", nil, func(f url.Values) { f.Set("state", "forged") }, 400, "state_mismatch"},
		{"nonce mismatch", nil, func(f url.Values) { f.Set("nonce", "other") }, 401, "invalid_id_token"},
		{"pkce mismatch", nil, func(f url.Values) { f.Set("code_challenge", "AAAA") }, 401, "exchange_failed"},
		{"unverified email", nil, func(f url.Values) { f.Del("verified") }, 403, "unverified_email"},
		{"unverified, claim configured but absent", func(c *config.Auth) { c.VerifiedEmailClaim = "xms_edov" }, func(f url.Values) { f.Del("verified") }, 403, "unverified_email"},
		{"no email", nil, func(f url.Values) { f.Set("email", "  ") }, 403, "no_email"},
		{"disallowed domain", nil, func(f url.Values) { f.Set("email", "eve@evil.com") }, 403, "not_allowed"},
		{"subdomain not allowed", nil, func(f url.Values) { f.Set("email", "eve@sub.example.com") }, 403, "not_allowed"},
		{"lookalike domain", nil, func(f url.Values) { f.Set("email", "eve@example.com.evil.com") }, 403, "not_allowed"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()

			h := newHarness(t, c.mut)
			f := h.authorize("/")
			c.form(f)
			res, body := h.submit(f)
			if res.status != c.status {
				t.Fatalf("status %d (%s)", res.status, body)
			}
			if got := h.lastDenied(); got != c.reason {
				t.Fatalf("reason %q, want %q", got, c.reason)
			}
			if h.sessionCookie() != nil || h.me() != nil {
				t.Fatal("session created despite failure")
			}
			if strings.Contains(body, "<script") {
				t.Fatal("unescaped content in error page")
			}
		})
	}
}

func TestUnverifiedAllowedWhenNotRequired(t *testing.T) {
	t.Parallel()

	h := newHarness(t, func(c *config.Auth) { c.RequireVerified = false })
	f := h.authorize("/")
	f.Del("verified")
	if res, _ := h.submit(f); res.status != 200 || h.me() == nil {
		t.Fatalf("login %d", res.status)
	}
}

func TestCallbackWithoutLoginCookieOrWithProviderError(t *testing.T) {
	t.Parallel()

	h := newHarness(t, nil)
	res := get(t, testClient, h.ts.URL+"/auth/callback?state=x&code=y")
	if res.status != 400 || h.lastDenied() != "missing_state" {
		t.Fatalf("no login cookie: %d %q", res.status, h.lastDenied())
	}
	// Tampered login cookie.
	req := newRequest(t, "GET", h.ts.URL+"/auth/callback?state=x&code=y", nil)
	addCookie(req, "hush_login", "garbage.value")
	if res = do(t, testClient, req); res.status != 400 {
		t.Fatalf("tampered login cookie: %d", res.status)
	}
	// Provider-reported error after a real login start: the IdP's text is
	// never reflected (see TestProviderErrorNotReflected).
	f := h.authorize("/")
	res = get(t, h.client, h.ts.URL+"/auth/callback?state="+url.QueryEscape(f.Get("state"))+"&error="+url.QueryEscape("<script>x</script>"))
	if res.status != 401 || h.lastDenied() != "provider_error" || strings.Contains(string(res.body), "script") {
		t.Fatalf("provider error: %d %s", res.status, res.body)
	}
	// A bogus code fails the exchange.
	f = h.authorize("/")
	res = get(t, h.client, h.ts.URL+"/auth/callback?state="+url.QueryEscape(f.Get("state"))+"&code=bogus")
	if res.status != 401 || h.lastDenied() != "exchange_failed" {
		t.Fatalf("bogus code: %d %q", res.status, h.lastDenied())
	}
}

func TestAllowListRecheckedPerRequest(t *testing.T) {
	t.Parallel()

	h := newHarness(t, nil)
	if h.login("a@example.com") != 200 || h.me() == nil {
		t.Fatal("login")
	}
	h.a.cfg.AllowedDomains = []string{"other.org"} // admin removes the domain
	if h.me() != nil {
		t.Fatal("session survived allow-list change")
	}
	h.a.cfg.AllowedDomains = nil
	h.a.cfg.AllowedEmails = []string{"a@example.com"}
	if h.me() == nil {
		t.Fatal("email allow-list not honoured")
	}
}

func TestLogoutCSRFAndRevocation(t *testing.T) {
	t.Parallel()

	h := newHarness(t, nil)
	h.login("a@example.com")
	stolen := h.sessionCookie()
	post := func(hdr map[string]string) int {
		req := newRequest(t, "POST", h.ts.URL+"/auth/logout", nil)
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		c := &http.Client{Transport: testTransport, Jar: h.client.Jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		return do(t, c, req).status
	}
	if code := post(nil); code != 403 {
		t.Fatalf("logout without header/origin: %d", code)
	}
	if code := post(map[string]string{"Origin": "https://evil.test"}); code != 403 {
		t.Fatalf("foreign origin logout: %d", code)
	}
	if code := post(map[string]string{"Origin": "null"}); code != 403 {
		t.Fatalf("null origin logout: %d", code)
	}
	if h.me() == nil {
		t.Fatal("rejected logouts must not end the session")
	}
	if code := post(map[string]string{"Origin": strings.ToUpper(h.ts.URL) + "/"}); code != 303 {
		t.Fatalf("same-origin logout: %d", code)
	}
	h.rev.mu.Lock()
	n := len(h.rev.revoked)
	var until time.Time
	for _, u := range h.rev.revoked {
		until = u
	}
	h.rev.mu.Unlock()
	if n != 1 || until.Before(time.Now().Add(11*time.Hour)) {
		t.Fatalf("revocations %d until %v", n, until)
	}
	// Replaying the old cookie fails.
	req := newRequest(t, "GET", h.ts.URL+"/me", nil)
	req.AddCookie(stolen)
	var out struct{ User *User }
	do(t, testClient, req).decode(t, &out)
	if out.User != nil {
		t.Fatal("revoked cookie accepted")
	}
	// Logout with the CSRF header and no session is harmless.
	if code := post(map[string]string{"X-Hush-Client": "1"}); code != 200 { // fetch logout answers JSON {redirect}
		t.Fatalf("logout without session: %d", code)
	}
	h.mu.Lock()
	logouts := 0
	for _, e := range h.events {
		if e.Type == events.AuthLogout {
			logouts++
		}
	}
	h.mu.Unlock()
	if logouts != 1 {
		t.Fatalf("logout events %d", logouts)
	}
}

func TestReloginRevokesPrevious(t *testing.T) {
	t.Parallel()

	h := newHarness(t, nil)
	h.login("a@example.com")
	h.login("a@example.com")
	h.rev.mu.Lock()
	defer h.rev.mu.Unlock()
	if len(h.rev.revoked) != 1 {
		t.Fatalf("revoked %d sessions", len(h.rev.revoked))
	}
}

func TestRevocationLookupFailsClosed(t *testing.T) {
	t.Parallel()

	h := newHarness(t, nil)
	h.login("a@example.com")
	if h.me() == nil {
		t.Fatal("login")
	}
	h.rev.mu.Lock()
	h.rev.forceOn = true
	h.rev.mu.Unlock()
	if h.me() != nil {
		t.Fatal("session accepted while revocation store reports revoked/unavailable")
	}
}

func TestForgedAndIncompleteSessionsRejected(t *testing.T) {
	t.Parallel()

	h := newHarness(t, nil)
	other := signer{key: []byte(strings.Repeat("x", 32))}
	good := h.a.sign
	mk := func(s signer, sess session) string {
		v, _ := s.seal("session", sess, time.Hour)
		return v
	}
	full := session{SID: "sid", Iss: "iss", Sub: "sub", Email: "a@example.com", Exp: time.Now().Add(time.Hour).Unix()}
	cases := map[string]string{
		"other key":        mk(other, full),
		"no sid":           mk(good, session{Iss: "i", Sub: "s", Email: "a@example.com"}),
		"no sub":           mk(good, session{SID: "x", Iss: "i", Email: "a@example.com"}),
		"no email":         mk(good, session{SID: "x", Iss: "i", Sub: "s"}),
		"disallowed email": mk(good, session{SID: "x", Iss: "i", Sub: "s", Email: "a@evil.com"}),
		"login purpose": func() string {
			v, _ := good.seal("login", full, time.Hour)
			return v
		}(),
	}
	for name, v := range cases {
		req := newRequest(t, "GET", h.ts.URL+"/me", nil)
		addCookie(req, "hush_session", v)
		var out struct{ User *User }
		do(t, testClient, req).decode(t, &out)
		if out.User != nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// Sanity: the well-formed one works.
	req := newRequest(t, "GET", h.ts.URL+"/me", nil)
	addCookie(req, "hush_session", mk(good, full))
	var out struct {
		User *User
		ID   string
	}
	do(t, testClient, req).decode(t, &out)
	if out.User == nil || out.ID != subjectID("iss", "sub") {
		t.Fatalf("valid forged-by-us session rejected: %+v", out.User)
	}
}

func TestForeignOrigin(t *testing.T) {
	t.Parallel()

	base := "https://secrets.example.com"
	cases := []struct {
		path string
		hdr  map[string]string
		want bool
	}{
		{"/api/me", nil, false},
		{"/api/me", map[string]string{"Sec-Fetch-Site": "same-origin"}, false},
		{"/api/me", map[string]string{"Sec-Fetch-Site": "none"}, false},
		{"/api/me", map[string]string{"Sec-Fetch-Site": "cross-site"}, true},
		{"/api/me", map[string]string{"Sec-Fetch-Site": "same-site"}, true},
		{"/api/me", map[string]string{"Origin": "https://secrets.example.com"}, false},
		{"/api/me", map[string]string{"Origin": "HTTPS://SECRETS.EXAMPLE.COM/"}, false},
		{"/api/me", map[string]string{"Origin": "null"}, false},
		{"/api/me", map[string]string{"Origin": "https://evil.test"}, true},
		{"/api/me", map[string]string{"Origin": "https://secrets.example.com.evil.test"}, true},
		{"/api/me", map[string]string{"Origin": "http://secrets.example.com"}, true},
		{"/auth/callback", map[string]string{"Sec-Fetch-Site": "cross-site", "Origin": "https://idp.test"}, false},
	}
	for _, c := range cases {
		r := httptest.NewRequestWithContext(t.Context(), "GET", c.path, nil)
		for k, v := range c.hdr {
			r.Header.Set(k, v)
		}
		if got := foreignOrigin(r, base); got != c.want {
			t.Errorf("%s %v: %v, want %v", c.path, c.hdr, got, c.want)
		}
	}
}

func TestForeignOriginIgnoresSessionEndToEnd(t *testing.T) {
	t.Parallel()

	h := newHarness(t, nil)
	h.login("a@example.com")
	c := h.sessionCookie()
	for hdr, want := range map[string]bool{"same-origin": true, "cross-site": false, "same-site": false} {
		req := newRequest(t, "GET", h.ts.URL+"/me", nil)
		req.AddCookie(c)
		req.Header.Set("Sec-Fetch-Site", hdr)
		var out struct{ User *User }
		do(t, testClient, req).decode(t, &out)
		if (out.User != nil) != want {
			t.Errorf("%s: user=%v", hdr, out.User)
		}
	}
}

func TestCookieNamesAndSecureFlag(t *testing.T) {
	t.Parallel()

	plain, _ := New(config.Auth{Enabled: true}, "http://localhost:1", nil, nil)
	tls, _ := New(config.Auth{Enabled: true}, "https://secrets.example.com", nil, nil)
	proxied, _ := New(config.Auth{Enabled: true}, "http://internal:1337", nil, nil)
	proxied.SetSecureFunc(func(r *http.Request) bool { return r.Header.Get("X-Forwarded-Proto") == "https" })

	r := httptest.NewRequestWithContext(t.Context(), "GET", "/", nil)
	rp := httptest.NewRequestWithContext(t.Context(), "GET", "/", nil)
	rp.Header.Set("X-Forwarded-Proto", "https")
	cases := []struct {
		name          string
		a             *Auth
		r             *http.Request
		session, lgin string
		secure        bool
	}{
		{"http", plain, r, "hush_session", "hush_login", false},
		{"https base", tls, r, "__Host-hush_session", "__Host-hush_login", true},
		{"proxy no header", proxied, r, "hush_session", "hush_login", false},
		{"proxy https", proxied, rp, "__Host-hush_session", "__Host-hush_login", true},
	}
	for _, c := range cases {
		if c.a.sessionCookie(c.r) != c.session || c.a.loginCookie(c.r) != c.lgin {
			t.Errorf("%s: names %s %s", c.name, c.a.sessionCookie(c.r), c.a.loginCookie(c.r))
		}
		rec := httptest.NewRecorder()
		c.a.setCookie(rec, c.r, c.a.sessionCookie(c.r), "v", 60)
		ck := rec.Result().Cookies()[0]
		if ck.Secure != c.secure || !ck.HttpOnly || ck.Path != "/" || ck.Domain != "" || ck.SameSite != http.SameSiteLaxMode {
			t.Errorf("%s: cookie attrs %+v", c.name, ck)
		}
		// __Host- cookies are only valid with Secure, Path=/ and no Domain.
		if strings.HasPrefix(ck.Name, "__Host-") && (!ck.Secure || ck.Path != "/" || ck.Domain != "") {
			t.Errorf("%s: invalid __Host- cookie", c.name)
		}
	}
}

func TestLoginOverTLSUsesHostPrefix(t *testing.T) {
	t.Parallel()

	cfg := config.Auth{Enabled: true, Mock: true, RequireVerified: true, Scopes: []string{"openid", "email"}, SessionTTL: config.Duration(time.Hour)}
	ts := httptest.NewUnstartedServer(nil)
	ts.StartTLS()
	defer ts.Close()
	a, err := New(cfg, ts.URL, func(*http.Request, events.Event) {}, &fakeRevocations{revoked: map[string]time.Time{}})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	a.Routes(mux)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {})
	ts.Config.Handler = a.Middleware(mux)
	client := ts.Client()
	var setCookies []string
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		setCookies = append(setCookies, req.Response.Header.Values("Set-Cookie")...)
		return nil
	}
	jar, _ := cookiejar.New(nil)
	client.Jar = jar
	q := get(t, client, ts.URL+"/auth/login").url.Query()
	postForm(t, client, ts.URL+"/mock-oidc/authorize", url.Values{"email": {"a@b.co"}, "verified": {"1"},
		"redirect_uri": {q.Get("redirect_uri")}, "state": {q.Get("state")}, "nonce": {q.Get("nonce")}, "code_challenge": {q.Get("code_challenge")}})
	all := strings.Join(setCookies, "\n")
	if !strings.Contains(all, "__Host-hush_login=") || !strings.Contains(all, "__Host-hush_session=") || !strings.Contains(all, "Secure") {
		t.Fatalf("Set-Cookie headers: %s", all)
	}
	if strings.Contains(all, "\nhush_session=") || strings.HasPrefix(all, "hush_session=") {
		t.Fatal("unprefixed session cookie over TLS")
	}
}

func TestDisabledAuth(t *testing.T) {
	t.Parallel()

	a, err := New(config.Auth{}, "http://x", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	a.Routes(mux)
	if _, p := mux.Handler(httptest.NewRequestWithContext(t.Context(), "GET", "/auth/login", nil)); p != "" {
		t.Fatal("auth routes registered while disabled")
	}
	r := httptest.NewRequestWithContext(t.Context(), "GET", "/", nil)
	addCookie(r, "hush_session", "x")
	if a.User(r) != nil || a.Enabled() {
		t.Fatal("disabled auth returned a user")
	}
	called := false
	a.Middleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called = true })).ServeHTTP(httptest.NewRecorder(), r)
	if !called {
		t.Fatal("middleware did not pass through")
	}
}

func TestProviderUnavailable(t *testing.T) {
	t.Parallel()

	var denied []string
	a, _ := New(config.Auth{Enabled: true, Issuer: "http://127.0.0.1:1/nope", ClientID: "x"}, "http://localhost:2",
		func(_ *http.Request, e events.Event) {
			r, _ := e.Details["reason"].(string)
			denied = append(denied, r)
		}, nil)
	mux := http.NewServeMux()
	a.Routes(mux)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), "GET", "/auth/login", nil))
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("login with unreachable IdP: %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), "GET", "/auth/callback?code=x&state=y", nil))
	if rec.Code != http.StatusBadGateway || len(denied) != 1 || denied[0] != "provider_unavailable" {
		t.Fatalf("callback with unreachable IdP: %d %v", rec.Code, denied)
	}
}

func TestSafeNextTable(t *testing.T) {
	t.Parallel()

	for in, want := range map[string]string{
		"/":                    "/",
		"/dashboard":           "/dashboard",
		"/s/abc?x=1#frag":      "/s/abc?x=1#frag",
		"":                     "/",
		"dashboard":            "/",
		"//evil.com":           "/",
		"///evil.com":          "/",
		"/\\evil.com":          "/",
		"\\\\evil.com":         "/",
		"https://evil.com":     "/",
		"javascript:alert(1)":  "/",
		"/ok\r\nSet-Cookie: x": "/",
		"/ok\nx":               "/",
		"/%2F%2Fevil.com":      "/%2F%2Fevil.com", // stays a same-origin path
		"/\tevil":              "/",
	} {
		if got := SafeNext(in); got != want {
			t.Errorf("SafeNext(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestNormalizeEmail(t *testing.T) {
	t.Parallel()

	for _, c := range []struct{ in, want string }{{" A@B.COM ", "a@b.com"}, {"ÄÖ@X.de", "ÄÖ@x.de"}, {"a@b", "a@b"}, {"", ""}} {
		if got := NormalizeEmail(c.in); got != c.want {
			t.Errorf("%q -> %q, want %q", c.in, got, c.want)
		}
	}
}

func TestAllowedWithoutLists(t *testing.T) {
	t.Parallel()

	a := &Auth{}
	for e, want := range map[string]bool{"a@b.c": true, "nope": false, "a@": false, "@b": false, "": false} {
		if a.Allowed(e) != want {
			t.Errorf("%q", e)
		}
	}
	a.cfg.AllowedDomains = []string{" @Example.com "}
	if !a.Allowed("x@example.COM") {
		t.Error("domain list entries should be trimmed and may start with @")
	}
}

func TestHTMLEscape(t *testing.T) {
	t.Parallel()

	if got := htmlEscape(`<a href="x">'&'</a>`); got != "&lt;a href=&quot;x&quot;&gt;&#39;&amp;&#39;&lt;/a&gt;" {
		t.Fatal(got)
	}
}
