package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/HBTGmbH/hush/internal/config"
	"github.com/HBTGmbH/hush/internal/events"
	"github.com/HBTGmbH/hush/internal/logging"
	"github.com/HBTGmbH/hush/internal/metrics"
	"github.com/HBTGmbH/hush/internal/store"
)

var baselineHeaders = map[string]string{
	"Referrer-Policy":                   "no-referrer",
	"X-Content-Type-Options":            "nosniff",
	"X-Frame-Options":                   "DENY",
	"Cross-Origin-Opener-Policy":        "same-origin",
	"Cross-Origin-Resource-Policy":      "same-origin",
	"Cross-Origin-Embedder-Policy":      "require-corp",
	"Origin-Agent-Cluster":              "?1",
	"X-Permitted-Cross-Domain-Policies": "none",
	"X-DNS-Prefetch-Control":            "off",
	"Permissions-Policy":                permissionsPolicy,
}

// checkHeaders asserts the security headers every response carries, and
// that its CSP is either the inert one or the strict HTML one.
func checkHeaders(t *testing.T, name string, h http.Header) {
	t.Helper()
	for k, v := range baselineHeaders {
		if h.Get(k) != v {
			t.Errorf("%s: %s = %q", name, k, h.Get(k))
		}
	}
	if h.Get("X-XSS-Protection") != "" {
		t.Errorf("%s: X-XSS-Protection sent", name)
	}
	// Tokens Chrome no longer recognises log a console error on every page.
	for _, obsolete := range []string{"interest-cohort", "ambient-light-sensor"} {
		if strings.Contains(h.Get("Permissions-Policy"), obsolete) {
			t.Errorf("%s: obsolete Permissions-Policy feature %s", name, obsolete)
		}
	}
	csp := h.Get("Content-Security-Policy")
	if !strings.Contains(csp, "frame-ancestors 'none'") {
		t.Errorf("%s: CSP lacks frame-ancestors: %s", name, csp)
	}
	if strings.HasPrefix(csp, "default-src 'none'") {
		if !strings.Contains(csp, "sandbox") {
			t.Errorf("%s: inert CSP without sandbox: %s", name, csp)
		}
		return
	}
	for _, d := range []string{"default-src 'self'", "script-src 'self'", "object-src 'none'", "base-uri 'none'",
		"require-trusted-types-for 'script'", "trusted-types hush-sw", "font-src 'self';"} {
		if !strings.Contains(csp, d) {
			t.Errorf("%s: CSP lacks %q", name, d)
		}
	}
	if strings.Contains(csp, "unsafe-eval") || strings.Contains(csp, "unsafe-inline") || strings.Contains(csp, "data:;") && strings.Contains(csp, "font-src 'self' data:") {
		t.Errorf("%s: unsafe source in CSP: %s", name, csp)
	}
}

func TestSecurityHeadersOnEveryResponseClass(t *testing.T) {
	t.Parallel()

	e := newEnv(t, func(c *config.Config) { c.RateLimit.Enabled, c.RateLimit.PerMinute, c.RateLimit.Burst = true, 1, 1 })
	e.srv.mux.HandleFunc("GET /api/test-panic", func(http.ResponseWriter, *http.Request) { panic("boom") })
	e.do("POST", "/api/secrets", map[string]any{"ciphertext": envelope(false, 64), "expiresIn": 3600}) // use the burst
	cases := []struct {
		name, m, p string
		status     int
		noStore    bool
	}{
		{"spa", "GET", "/s/abc", 200, false},
		{"spa root", "GET", "/", 200, false},
		{"asset", "GET", "/assets/app-1.js", 200, false},
		{"missing asset", "GET", "/assets/nope.js", 404, false},
		{"spa wrong method", "POST", "/s/abc", 405, false},
		{"health", "GET", "/healthz", 200, false},
		{"api json", "GET", "/api/config", 200, true},
		{"api 404", "GET", "/api/secrets/nope", 404, true},
		{"api unknown", "GET", "/api/zzz", 404, true},
		{"csrf 403", "POST", "/api/secrets", 429, true}, // rate-limited first (burst used)
		{"panic 500", "GET", "/api/test-panic", 500, true},
	}
	for _, c := range cases {
		r := e.raw(c.m, c.p, nil, "", "X-Hush-Client", "")
		if r.status != c.status {
			t.Errorf("%s: status %d", c.name, r.status)
		}
		checkHeaders(t, c.name, r.header)
		if c.noStore && r.header.Get("Cache-Control") != ccAPI {
			t.Errorf("%s: Cache-Control %q", c.name, r.header.Get("Cache-Control"))
		}
		if r.header.Get("Strict-Transport-Security") != "" {
			t.Errorf("%s: HSTS over plain http", c.name)
		}
	}
	if !strings.Contains(string(e.raw("GET", "/api/test-panic", nil, "").body), `"code":"internal"`) {
		t.Error("panic response is not a JSON API error")
	}
}

func httpsServer(t *testing.T, mut func(*config.Config)) *Server {
	t.Helper()
	cfg := config.Default()
	cfg.Database.Driver = "memory"
	cfg.Files.Enabled = false
	cfg.TrustedProxies = []string{"10.0.0.0/8"}
	if mut != nil {
		mut(&cfg)
	}
	srv, err := New(Options{Config: cfg, Store: store.NewMemory(), BaseURL: "https://secrets.example.com",
		Static: fstest.MapFS{"index.html": {Data: []byte("<html><head><title>x</title><style>b{color:red}</style></head></html>")}}})
	if err != nil {
		t.Fatal(err)
	}
	return srv
}

// H4: HSTS only on requests that really arrived over HTTPS, for an https
// public_url; includeSubDomains by default, preload on request.
func TestHSTSAndCSPImageHostsOnHTTPS(t *testing.T) {
	t.Parallel()

	srv := httpsServer(t, func(c *config.Config) {
		c.Theme.LogoURL = "https://cdn.example.com/logo.png"
		c.Theme.FaviconURL = "http://insecure.example.com/f.ico" // not https: not allowed in CSP
	})
	get := func(remote, proto string, tls bool) http.Header {
		r := httptest.NewRequestWithContext(t.Context(), "GET", "/", nil)
		r.RemoteAddr = remote
		if proto != "" {
			r.Header.Set("X-Forwarded-Proto", proto)
		}
		if !tls {
			r.TLS = nil
		}
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, r)
		return rec.Header()
	}
	if h := get("10.1.2.3:5", "https", false); h.Get("Strict-Transport-Security") != "max-age=63072000; includeSubDomains" {
		t.Fatalf("trusted proxy https: %q", h.Get("Strict-Transport-Security"))
	}
	if h := get("203.0.113.9:5", "https", false); h.Get("Strict-Transport-Security") != "" {
		t.Fatal("HSTS for a spoofed X-Forwarded-Proto from an untrusted client")
	}
	if h := get("10.1.2.3:5", "http", false); h.Get("Strict-Transport-Security") != "" {
		t.Fatal("HSTS on a plain-http request")
	}
	h := get("10.1.2.3:5", "https", false)
	csp := h.Get("Content-Security-Policy")
	if !strings.Contains(csp, "https://cdn.example.com") || strings.Contains(csp, "insecure.example.com") {
		t.Fatalf("img-src: %s", csp)
	}
	if !strings.Contains(csp, "upgrade-insecure-requests") {
		t.Fatalf("no upgrade-insecure-requests: %s", csp)
	}
	// The inline <style> is listed by hash, never via 'unsafe-inline'.
	if !strings.Contains(csp, "style-src 'self' 'sha256-") || strings.Contains(csp, "unsafe-inline") {
		t.Fatalf("style-src: %s", csp)
	}
	// External logo: COEP credentialless instead of require-corp.
	if h.Get("Cross-Origin-Embedder-Policy") != "credentialless" {
		t.Fatalf("COEP %q", h.Get("Cross-Origin-Embedder-Policy"))
	}
	pre := httpsServer(t, func(c *config.Config) { c.HTTP.HSTSPreload = true })
	r := httptest.NewRequestWithContext(t.Context(), "GET", "/", nil)
	r.RemoteAddr = "10.0.0.1:1"
	r.Header.Set("X-Forwarded-Proto", "https")
	rec := httptest.NewRecorder()
	pre.ServeHTTP(rec, r)
	if rec.Header().Get("Strict-Transport-Security") != "max-age=63072000; includeSubDomains; preload" {
		t.Fatalf("preload: %q", rec.Header().Get("Strict-Transport-Security"))
	}
	if rec.Header().Get("Cross-Origin-Embedder-Policy") != "require-corp" {
		t.Fatal("COEP without external images")
	}
	noSub := httpsServer(t, func(c *config.Config) { c.HTTP.HSTSIncludeSubdomains = false })
	rec = httptest.NewRecorder()
	noSub.ServeHTTP(rec, r)
	if rec.Header().Get("Strict-Transport-Security") != "max-age=63072000" {
		t.Fatalf("no subdomains: %q", rec.Header().Get("Strict-Transport-Security"))
	}
}

// H1: with a real IdP on another origin, sign-in is a plain GET navigation
// (a 302, never a form), and form-action still lists the IdP origin so a
// form-triggered redirect to it would not be blocked.
func TestFormActionAllowsIdPOrigin(t *testing.T) {
	t.Parallel()

	srv := httpsServer(t, func(c *config.Config) {
		c.Auth.Enabled, c.Auth.Issuer, c.Auth.ClientID, c.Auth.ClientSecret = true, "https://idp.example.org/realms/x", "hush", "s"
		c.Auth.SessionKey = strings.Repeat("k", 32)
	})
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), "GET", "/", nil))
	if csp := rec.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "form-action 'self' https://idp.example.org;") {
		t.Fatalf("form-action: %s", csp)
	}
}

// H1: the CSP report endpoint is wired into every CSP variant.
func TestCSPReportURI(t *testing.T) {
	t.Parallel()

	srv := httpsServer(t, func(c *config.Config) { c.HTTP.CSPReportURI = "/csp-report" })
	for _, p := range []string{"/", "/api/config", "/healthz"} {
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), "GET", p, nil))
		if !strings.Contains(rec.Header().Get("Content-Security-Policy"), "report-uri /csp-report; report-to csp") ||
			rec.Header().Get("Reporting-Endpoints") != `csp="/csp-report"` {
			t.Fatalf("%s: %v", p, rec.Header())
		}
	}
	for _, bad := range []string{"http://x.example/r", "//x/r", "/a;b", "javascript:x"} {
		c := config.Default()
		c.HTTP.CSPReportURI = bad
		if c.Validate() == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

// apiRoutes lists every state-changing API route.
var apiRoutes = []struct{ m, p string }{
	{"POST", "/api/secrets"},
	{"POST", "/api/secrets/x/open"},
	{"PUT", "/api/secrets/x/file"},
	{"DELETE", "/api/receipts"},
	{"POST", "/api/requests"},
	{"POST", "/api/requests/x/response"},
	{"DELETE", "/api/requests/x"},
	{"DELETE", "/api/me/secrets/x"},
	{"DELETE", "/api/me/requests/x"},
	{"PATCH", "/api/secrets/x"},
	{"POST", "/api/anything-unknown"},
}

func TestCSRFOnEveryStateChangingRoute(t *testing.T) {
	t.Parallel()

	e := newEnv(t, nil)
	before := e.count(events.AccessDenied, nil)
	for _, rt := range apiRoutes {
		r := e.raw(rt.m, rt.p, []byte("{}"), "application/json", "X-Hush-Client", "")
		if r.status != 403 || !strings.Contains(string(r.body), "X-Hush-Client") {
			t.Errorf("%s %s without header: %d", rt.m, rt.p, r.status)
		}
		// With the header the request gets past CSRF (any non-403 outcome).
		if r := e.raw(rt.m, rt.p, []byte("{}"), "application/json"); r.status == 403 && strings.Contains(string(r.body), "X-Hush-Client") {
			t.Errorf("%s %s with header still CSRF-rejected", rt.m, rt.p)
		}
	}
	if n := e.count(events.AccessDenied, func(ev events.Event) bool { return ev.Details["reason"] == "csrf" }) - before; n != len(apiRoutes) {
		t.Fatalf("csrf audit events %d", n)
	}
	// Safe methods never need the header.
	for _, p := range []string{"/api/config", "/api/me", "/api/secrets/x"} {
		if r := e.raw("GET", p, nil, "", "X-Hush-Client", ""); r.status == 403 {
			t.Errorf("GET %s rejected", p)
		}
	}
}

func serve(s *Server, method, path, remote string, hdr ...string) *httptest.ResponseRecorder {
	r := httptest.NewRequestWithContext(context.Background(), method, path, strings.NewReader("{}"))
	r.RemoteAddr = remote
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-Hush-Client", "1")
	for i := 0; i+1 < len(hdr); i += 2 {
		r.Header.Set(hdr[i], hdr[i+1])
	}
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	return w
}

func TestRateLimiterScope(t *testing.T) {
	t.Parallel()

	e := newEnv(t, func(c *config.Config) { c.RateLimit.Enabled, c.RateLimit.PerMinute, c.RateLimit.Burst = true, 1, 2 })
	s := e.srv
	// PUT uploads and DELETEs count.
	codes := []int{}
	for range 3 {
		codes = append(codes, serve(s, "PUT", "/api/secrets/x/file", "203.0.113.1:1").Code)
	}
	if codes[2] != 429 {
		t.Fatalf("PUT not limited: %v", codes)
	}
	if w := serve(s, "DELETE", "/api/receipts", "203.0.113.1:1"); w.Code != 429 || w.Header().Get("Retry-After") == "" {
		t.Fatalf("DELETE after budget: %d", w.Code)
	}
	// GETs never count, and other clients are unaffected.
	for range 10 {
		if w := serve(s, "GET", "/api/config", "203.0.113.1:1"); w.Code != 200 {
			t.Fatalf("GET limited: %d", w.Code)
		}
	}
	if w := serve(s, "POST", "/api/secrets", "203.0.113.2:1"); w.Code == 429 {
		t.Fatal("other client limited")
	}
	// Logout / auth POSTs count too.
	for range 2 {
		serve(s, "POST", "/auth/logout", "203.0.113.3:1")
	}
	if w := serve(s, "POST", "/auth/logout", "203.0.113.3:1"); w.Code != 429 {
		t.Fatalf("auth POST not limited: %d", w.Code)
	}
	// IPv6: one /64 shares a budget, a different /64 has its own.
	for i := range 2 {
		serve(s, "POST", "/api/secrets", "[2001:db8:aa:bb::"+string(rune('1'+i))+"]:1")
	}
	if w := serve(s, "POST", "/api/secrets", "[2001:db8:aa:bb:ffff::9]:1"); w.Code != 429 {
		t.Fatalf("same /64 not limited: %d", w.Code)
	}
	if w := serve(s, "POST", "/api/secrets", "[2001:db8:aa:cc::1]:1"); w.Code == 429 {
		t.Fatal("different /64 limited")
	}
	// IPv4-mapped IPv6 is treated as IPv4.
	if limitKey("::ffff:203.0.113.9") == limitKey("::ffff:203.0.113.10") {
		t.Fatal("IPv4-mapped addresses collapsed into one bucket")
	}
}

// L2: limiter memory is bounded; at the cap the least recently seen client
// is evicted.
func TestLimiterBoundedLRU(t *testing.T) {
	t.Parallel()

	l := newIPLimiter(1, 1, 3)
	l.allow("a")
	l.allow("b")
	l.allow("c")
	l.allow("a") // a is now the most recent; b the least
	l.allow("d")
	if l.size() != 3 {
		t.Fatalf("size %d", l.size())
	}
	if l.has("b") {
		t.Fatal("least recently seen entry not evicted")
	}
	if !l.has("a") {
		t.Fatal("recently seen entry evicted")
	}
	if !l.allow("e") || l.allow("e") {
		t.Fatal("burst of 1 not honoured")
	}
	for i := range 10_000 {
		l.allow("k" + strconv.Itoa(i))
	}
	if l.size() != 3 {
		t.Fatalf("size %d after a flood of keys", l.size())
	}
}

func TestClientIPAndSecureRequest(t *testing.T) {
	t.Parallel()

	e := newEnv(t, func(c *config.Config) { c.TrustedProxies = []string{"10.0.0.0/8", "fd00::1"} })
	s := e.srv
	req := func(remote string, hdr ...string) *http.Request {
		r := httptest.NewRequestWithContext(t.Context(), "GET", "/", nil)
		r.RemoteAddr = remote
		for i := 0; i+1 < len(hdr); i += 2 {
			r.Header.Add(hdr[i], hdr[i+1])
		}
		return r
	}
	ipCases := []struct {
		r    *http.Request
		want string
	}{
		{req("10.1.1.1:5", "X-Forwarded-For", "198.51.100.1", "X-Forwarded-For", "10.2.2.2"), "198.51.100.1"}, // multiple header lines
		{req("[fd00::1]:5", "X-Forwarded-For", "2001:db8::5"), "2001:db8::5"},
		{req("[fd00::2]:5", "X-Forwarded-For", "2001:db8::5"), "fd00::2"},
		{req("10.1.1.1:5", "X-Forwarded-For", " 198.51.100.1 ,  "), "10.1.1.1"},
		{req("10.1.1.1:5"), "10.1.1.1"},
		{req("10.1.1.1:5", "X-Forwarded-For", "10.3.3.3, 10.4.4.4"), "10.3.3.3"}, // all trusted: left-most
		{req("not-an-addr"), "not-an-addr"},
	}
	for i, c := range ipCases {
		if got := s.clientIP(c.r); got != c.want {
			t.Errorf("case %d: %s, want %s", i, got, c.want)
		}
	}
	secCases := []struct {
		r    *http.Request
		want bool
	}{
		{req("10.1.1.1:5", "X-Forwarded-Proto", "https"), true},
		{req("10.1.1.1:5", "X-Forwarded-Proto", "http, HTTPS"), true},
		{req("10.1.1.1:5", "X-Forwarded-Proto", "HTTPS, http"), false}, // rightmost (the proxy's) counts
		{req("10.1.1.1:5", "X-Forwarded-Proto", "http"), false},
		{req("203.0.113.1:5", "X-Forwarded-Proto", "https"), false}, // untrusted peer
		{req("10.1.1.1:5"), false},
	}
	for i, c := range secCases {
		if got := s.secureRequest(c.r); got != c.want {
			t.Errorf("secure case %d: %v", i, got)
		}
	}
	tlsReq := req("203.0.113.1:5")
	tlsReq.TLS = &tlsState
	if !s.secureRequest(tlsReq) {
		t.Error("direct TLS not secure")
	}
	if _, err := parseCIDRs([]string{"10.0.0.0/33"}); err == nil {
		t.Error("bad prefix accepted")
	}
	if n, err := parseCIDRs([]string{" 192.0.2.1 ", "2001:db8::1", "10.0.0.0/8"}); err != nil || len(n) != 3 {
		t.Errorf("parse: %v %v", n, err)
	}
}

func TestAuditIPUsesTrustedProxyChain(t *testing.T) {
	t.Parallel()

	e := newEnv(t, func(c *config.Config) { c.TrustedProxies = []string{"127.0.0.1"} })
	e.do("POST", "/api/secrets", map[string]any{"ciphertext": envelope(false, 64), "expiresIn": 3600}, "X-Forwarded-For", "198.51.100.77")
	var got string
	for _, ev := range e.audit.events() {
		if ev.Type == events.SecretCreated {
			got = ev.IP
		}
	}
	if got != "198.51.100.77" {
		t.Fatalf("audit IP %q", got)
	}
	e2 := newEnv(t, nil) // nothing trusted: XFF is ignored
	e2.do("POST", "/api/secrets", map[string]any{"ciphertext": envelope(false, 64), "expiresIn": 3600}, "X-Forwarded-For", "198.51.100.77")
	for _, ev := range e2.audit.events() {
		if ev.Type == events.SecretCreated && ev.IP != "127.0.0.1" {
			t.Fatalf("spoofed audit IP %q", ev.IP)
		}
	}
}

func TestHealth(t *testing.T) {
	t.Parallel()

	fs := &flakyStore{Store: store.NewMemory()}
	e := newEnvWith(t, fs, nil)
	if r := e.do("GET", "/healthz", nil); r.status != 200 || string(r.body) != "ok" {
		t.Fatalf("healthy: %d %s", r.status, r.body)
	}
	fs.set(false, true)
	if r := e.do("GET", "/healthz", nil); r.status != 503 {
		t.Fatalf("unhealthy: %d", r.status)
	}
}

// Q2: a storage outage is 503 unavailable (with Retry-After), never 404 or a bare 500.
func TestStoreFailuresReturn503(t *testing.T) {
	t.Parallel()

	fs := &flakyStore{Store: store.NewMemory()}
	e := newEnvWith(t, fs, nil)
	fs.set(false, true)
	if r := e.do("POST", "/api/secrets", map[string]any{"ciphertext": envelope(false, 64), "expiresIn": 3600}); r.status != 503 || r.header.Get("Retry-After") == "" {
		t.Fatalf("create with store down: %d", r.status)
	}
	if r := e.do("POST", "/api/requests", map[string]any{"publicKey": requestKey(), "replyVerifier": replyVerifier(), "expiresIn": 3600, "responseExpiresIn": 3600}); r.status != 503 {
		t.Fatalf("request with store down: %d", r.status)
	}
}

func TestRevocationsAdapter(t *testing.T) {
	t.Parallel()

	st := &flakyStore{Store: store.NewMemory()}
	v := revocations{st: st, log: &logging.Sampler{}}
	ctx := context.Background()
	if v.Revoked(ctx, "s1") {
		t.Fatal("unknown sid revoked")
	}
	if err := v.Revoke(ctx, "s1", time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := v.Revoke(ctx, "s1", time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("idempotent revoke: %v", err)
	}
	if !v.Revoked(ctx, "s1") {
		t.Fatal("revocation not recorded")
	}
	if err := v.Revoke(ctx, "s2", time.Now().Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Store.Get(ctx, store.KindRevokedSession, "s2"); err == nil {
		t.Fatal("already-expired session stored a revocation")
	}
	st.set(true, false)
	if !v.Revoked(ctx, "never-revoked") {
		t.Fatal("store error must fail closed")
	}
	st.set(false, true)
	if err := v.Revoke(ctx, "s3", time.Now().Add(time.Hour)); err == nil {
		t.Fatal("store error swallowed on revoke")
	}
}

func TestSweeperRequestsReceiptsAndRevocations(t *testing.T) {
	// Not parallel: pins the global store.Now clock.
	e := newEnv(t, nil)
	ctx := context.Background()
	open := createRequest(t, e, "expiresIn", 3600, "responseExpiresIn", 3600)
	done := createRequest(t, e, "expiresIn", 3600, "responseExpiresIn", 3600)
	respond(e, done.ID)
	cancelled := createRequest(t, e, "expiresIn", 3600, "responseExpiresIn", 3600)
	e.do("DELETE", "/api/requests/"+cancelled.ID, nil, "X-Request-Token", cancelled.ManageToken)
	mv := createText(e, false)
	e.open(mv.ID)
	if err := (revocations{st: e.st}).Revoke(ctx, "sid-x", time.Now().Add(30*time.Minute)); err != nil {
		t.Fatal(err)
	}

	setNow(t, time.Now().Add(3*time.Hour))
	e.srv.SweepOnce(ctx)

	expiredEvents := e.count(events.RequestExpired, nil)
	if expiredEvents != 1 || e.count(events.RequestExpired, func(ev events.Event) bool { return ev.RequestFingerprint == events.Fingerprint(open.ID) }) != 1 {
		t.Fatalf("request.expired events %d (only the open request should emit)", expiredEvents)
	}
	if rc := e.receipt(*mv.ReceiptToken); rc.Status != statusExpired || rc.Views != 1 {
		t.Fatalf("receipt %+v", rc)
	}
	if _, err := e.st.Get(ctx, store.KindRevokedSession, "sid-x"); err == nil {
		t.Fatal("revocation outlived its session")
	}
	for _, ev := range e.audit.events() {
		if ev.Type == events.SecretDeleted && ev.Details["reason"] == events.ReasonExpired && ev.Actor != "system" {
			t.Fatalf("expiry actor %q", ev.Actor)
		}
	}
	// A second sweep finds nothing new.
	before := len(e.audit.events())
	e.srv.SweepOnce(ctx)
	if len(e.audit.events()) != before {
		t.Fatal("second sweep emitted events")
	}
}

func TestSweepManyInBatches(t *testing.T) {
	// Not parallel: pins the global store.Now clock.
	e := newEnv(t, nil)
	for range 1100 {
		createText(e, true)
	}
	setNow(t, time.Now().Add(2*time.Hour))
	e.srv.SweepOnce(context.Background())
	if n := e.count(events.SecretDeleted, nil); n != 1100 {
		t.Fatalf("swept %d of 1100 (batching stopped early?)", n)
	}
}

func TestRunSweeperStopsOnCancel(t *testing.T) {
	t.Parallel()

	e := newEnv(t, nil)
	createText(e, true)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { e.srv.RunSweeper(ctx, 10*time.Millisecond); close(done) }()
	time.Sleep(30 * time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("RunSweeper did not stop")
	}
}

func TestOrphanSweepKeepsBlobsWhenStoreErrors(t *testing.T) {
	t.Parallel()

	fs := &flakyStore{Store: store.NewMemory()}
	e := newEnvWith(t, fs, nil)
	c := uploadFlow(t, e, false, []byte("0123456789abcdef-encrypted-bytes"))
	// A legacy-named file (stored under its ID) is checked against the
	// store: an unhealthy store must not make it look orphaned.
	orphan := "orphanorphanorphan99"
	if err := os.WriteFile(filepath.Join(e.srv.cfg.Files.Dir, orphan), []byte("abc"), 0o600); err != nil {
		t.Fatal(err)
	}
	fs.set(true, false)
	e.srv.SweepOrphanBlobs(context.Background(), -time.Minute)
	for _, id := range []string{c.ID, orphan} {
		if _, _, err := e.blobs.Get(context.Background(), id); err != nil {
			t.Fatalf("%s deleted while the store was failing", id)
		}
	}
	fs.set(false, false)
	e.srv.SweepOrphanBlobs(context.Background(), time.Hour) // grace: nothing is old enough
	if _, _, err := e.blobs.Get(context.Background(), orphan); err != nil {
		t.Fatal("orphan deleted within the grace period")
	}
	e.srv.SweepOrphanBlobs(context.Background(), -time.Minute)
	if _, _, err := e.blobs.Get(context.Background(), orphan); err == nil {
		t.Fatal("orphan kept after recovery")
	}
	if _, _, err := e.blobs.Get(context.Background(), c.ID); err != nil {
		t.Fatal("live blob deleted")
	}
}

func TestBrandingAssets(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	assets := filepath.Join(root, "branding")
	if err := os.MkdirAll(filepath.Join(assets, "img"), 0o750); err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, filepath.Join(assets, "custom.css"), "body{color:red}")
	writeTestFile(t, filepath.Join(assets, "img", "logo.svg"), "<svg/>")
	writeTestFile(t, filepath.Join(root, "secret.yaml"), "session_key: hunter2")
	e := newEnv(t, func(c *config.Config) { c.Theme.AssetsDir, c.Theme.CustomCSS = assets, "custom.css" })
	if r := e.do("GET", "/branding/custom.css", nil); r.status != 200 || string(r.body) != "body{color:red}" {
		t.Fatalf("css: %d", r.status)
	}
	if r := e.do("GET", "/branding/img/logo.svg", nil); r.status != 200 {
		t.Fatalf("nested asset: %d", r.status)
	}
	for _, p := range []string{"/branding/", "/branding/img/", "/branding/../secret.yaml", "/branding/%2e%2e/secret.yaml",
		"/branding/..%2fsecret.yaml", "/branding/img/../../secret.yaml", "/branding/missing.css"} {
		r := e.do("GET", p, nil)
		if r.status == 200 && (strings.Contains(string(r.body), "hunter2") || strings.Contains(string(r.body), "custom.css")) {
			t.Errorf("%s leaked: %s", p, r.body)
		}
		if strings.Contains(string(r.body), "hunter2") {
			t.Errorf("%s exposed a file outside the assets dir", p)
		}
	}
	if r := e.do("GET", "/branding/", nil); r.status != 404 {
		t.Errorf("directory listing: %d", r.status)
	}
	if r := e.raw("POST", "/branding/custom.css", nil, ""); r.status == 200 {
		t.Error("POST to branding served")
	}
}

func TestSPAInjectionEscaped(t *testing.T) {
	t.Parallel()

	e := newEnv(t, func(c *config.Config) {
		c.Theme.AppName = `</title><script>alert(1)</script>`
		c.Theme.FaviconURL = `"><script>alert(2)</script>`
		c.Theme.PrimaryColor = `red"><script>alert(3)</script>`
		c.Theme.CustomCSS, c.Theme.AssetsDir = `x"><script>alert(4)</script>.css`, t.TempDir()
	})
	r := e.do("GET", "/", nil)
	body := string(r.body)
	if strings.Contains(body, "<script>alert") {
		t.Fatalf("unescaped theme value in index: %s", body)
	}
	for _, want := range []string{"&lt;/title&gt;&lt;script&gt;", `<link rel="icon" href="&quot;&gt;`, `<meta name="theme-color" content="red&quot;&gt;`, `<link rel="stylesheet" href="/branding/x&quot;&gt;`} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %q", want)
		}
	}
	if strings.Count(body, "<title>") != 1 || r.header.Get("Content-Type") != "text/html; charset=utf-8" || r.header.Get("Cache-Control") != "no-cache" {
		t.Fatalf("index headers/body: %v %s", r.header, body)
	}
}

func TestSPARoutingEdges(t *testing.T) {
	t.Parallel()

	e := newEnv(t, nil)
	for p, want := range map[string]int{
		"/":                       200,
		"/index.html":             200,
		"/s/abc":                  200,
		"/r/abc":                  200,
		"/inbox/abc":              200,
		"/deep/nested/route":      200,
		"/assets/app-1.js":        200,
		"/assets/":                200, // directory: falls back to the SPA, no listing
		"/favicon.ico":            404,
		"/../../etc/passwd":       200, // cleaned to an SPA route, never a file read
		"/assets/../../go.mod":    404,
		"/assets/%2e%2e/index.js": 404,
	} {
		r := e.do("GET", p, nil)
		if r.status != want {
			t.Errorf("%s: %d, want %d", p, r.status, want)
		}
		if strings.Contains(string(r.body), "module hush") || strings.Contains(string(r.body), "root:") {
			t.Errorf("%s leaked a file", p)
		}
	}
	if r := e.raw("HEAD", "/s/abc", nil, ""); r.status != 200 {
		t.Errorf("HEAD spa: %d", r.status)
	}
	r := e.raw("DELETE", "/s/abc", nil, "")
	if r.status != 405 || r.header.Get("Allow") != "GET, HEAD" {
		t.Errorf("DELETE spa: %d %v", r.status, r.header)
	}

	// Without a built frontend, non-API routes 404 instead of panicking.
	cfg := config.Default()
	cfg.Database.Driver, cfg.Files.Enabled = "memory", false
	srv, err := New(Options{Config: cfg, Store: store.NewMemory(), BaseURL: "http://x"})
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), "GET", "/", nil))
	if w.Code != 404 {
		t.Fatalf("no static: %d", w.Code)
	}
	if _, err := New(Options{Config: cfg, Store: store.NewMemory(), BaseURL: "http://x", Static: fstest.MapFS{}}); err == nil {
		t.Fatal("missing index.html accepted")
	}
}

func TestMetricsRouteAndCounters(t *testing.T) {
	t.Parallel()

	m := metrics.New()
	cfg := config.Default()
	cfg.Database.Driver, cfg.Files.Dir = "memory", t.TempDir()
	cfg.Metrics.Enabled = true
	srv, err := New(Options{Config: cfg, Store: store.NewMemory(), Metrics: m, BaseURL: "http://x"})
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), "GET", "/api/config", nil))
	w = httptest.NewRecorder()
	srv.ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), "GET", "/metrics", nil))
	if w.Code != 200 || !strings.Contains(w.Body.String(), `hush_http_requests_total{code="200",method="GET",route="GET /api/config"} 1`) {
		t.Fatalf("metrics: %d %s", w.Code, w.Body.String())
	}
	// Separate listener configured: not on the public mux.
	cfg.Metrics.Addr = "127.0.0.1:0"
	srv2, _ := New(Options{Config: cfg, Store: store.NewMemory(), Metrics: m, BaseURL: "http://x"})
	w = httptest.NewRecorder()
	srv2.ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), "GET", "/metrics", nil))
	if w.Code == 200 && strings.Contains(w.Body.String(), "hush_http_requests_total") {
		t.Fatal("metrics served on the public listener despite metrics.addr")
	}
	// Disabled by default.
	cfg2 := config.Default()
	cfg2.Database.Driver, cfg2.Files.Enabled = "memory", false
	srv3, _ := New(Options{Config: cfg2, Store: store.NewMemory(), Metrics: m, BaseURL: "http://x"})
	w = httptest.NewRecorder()
	srv3.ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), "GET", "/metrics", nil))
	if strings.Contains(w.Body.String(), "hush_http_requests_total") {
		t.Fatal("metrics exposed by default")
	}
}

var tlsState = tlsConnState()

// L11: JSON errors name fields by their JSON tag, never Go types or structs.
func TestJSONErrorsDoNotLeakGoNames(t *testing.T) {
	t.Parallel()

	e := newEnv(t, nil)
	for _, tc := range []struct {
		body, want string
	}{
		{`{"expiresIn":"x"}`, `invalid value for field \"expiresIn\"`},
		{`{"ciphertext":5}`, `invalid value for field \"ciphertext\"`},
		{`{"plaintext":"oops"}`, `unknown field \"plaintext\"`},
		{`{"ciphertext":`, `invalid JSON body`},
		{`[1,2]`, `invalid JSON body`},
	} {
		r := e.raw("POST", "/api/secrets", []byte(tc.body), "application/json", "X-Hush-Client", "1")
		if r.status != 400 || !strings.Contains(string(r.body), tc.want) {
			t.Errorf("%s: %d %s, want %q", tc.body, r.status, r.body, tc.want)
		}
		for _, leak := range []string{"Go ", "struct", "createSecretReq", "int64", "json:"} {
			if strings.Contains(string(r.body), leak) {
				t.Errorf("%s: response leaks %q: %s", tc.body, leak, r.body)
			}
		}
	}
}
