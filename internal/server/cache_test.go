package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"github.com/HBTGmbH/hush/internal/config"
	"github.com/HBTGmbH/hush/internal/store"
)

type pingFailStore struct {
	*store.Memory
	fail bool
}

func (p *pingFailStore) Ping(ctx context.Context) error {
	if p.fail {
		return errors.New("down")
	}
	return p.Memory.Ping(ctx)
}

type cacheResp struct {
	status int
	h      http.Header
	body   string
}

// fetch performs one request without following redirects; cookie is sent
// verbatim (signed-in variant).
func cacheFetch(t *testing.T, base, method, path, cookie string, hdr ...string) cacheResp {
	t.Helper()
	req := newRequest(t, method, base+path, nil)
	if cookie != "" {
		req.Header.Set("Cookie", cookie)
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	c := &http.Client{Transport: testTransport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	r := fetch(t, c, req)
	return cacheResp{r.status, r.header, string(r.body)}
}

// C1–C8 + H6: every route class gets the exact Cache-Control, validators
// and Vary where cacheable, no Set-Cookie on cacheable responses, and the
// security headers.
func TestCachePolicyEveryRouteClass(t *testing.T) {
	t.Parallel()

	brandDir := t.TempDir()
	writeTestFile(t, filepath.Join(brandDir, "custom.css"), "body{color:teal}")
	writeTestFile(t, filepath.Join(brandDir, "logo.svg"), `<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>`)
	st := &pingFailStore{Memory: store.NewMemory()}
	e := newEnvWith(t, st, func(c *config.Config) {
		c.RateLimit.Enabled, c.RateLimit.PerMinute, c.RateLimit.Burst = true, 1, 1
	})
	e2 := newEnv(t, func(c *config.Config) {
		c.Addr, c.Auth.Enabled, c.Auth.Mock = "127.0.0.1:0", true, true
		c.Theme.AssetsDir, c.Theme.CustomCSS, c.Theme.LogoURL = brandDir, "custom.css", "/branding/logo.svg"
	})
	in := e2.signedIn(t, "a@example.com")
	var cookie string
	for _, c := range in.client.Jar.Cookies(mustURL(t, e2.ts.URL)) {
		cookie += c.Name + "=" + c.Value + "; "
	}
	if cookie == "" {
		t.Fatal("no session cookie")
	}
	cssV := e2.srv.brand.version("custom.css")
	gz := e2.srv.assets["assets/big-2.js"]
	if gz == nil || gz.gz == nil {
		t.Fatal("test asset not compressible")
	}
	type tc struct {
		name, method, path string
		hdr                []string
		status             int
		cc                 string
		etag, vary         bool
	}
	cases := []tc{
		{"hashed asset identity", "GET", "/assets/big-2.js", []string{"Accept-Encoding", "identity"}, 200, ccImmutable, true, true},
		{"hashed asset gzip", "GET", "/assets/big-2.js", []string{"Accept-Encoding", "gzip"}, 200, ccImmutable, true, true},
		{"hashed asset gzip 304", "GET", "/assets/big-2.js", []string{"Accept-Encoding", "gzip", "If-None-Match", gz.gzET}, 304, ccImmutable, true, true},
		{"hashed asset identity 304", "GET", "/assets/big-2.js", []string{"Accept-Encoding", "identity", "If-None-Match", gz.etag}, 304, ccImmutable, true, true},
		{"index", "GET", "/", []string{"Accept-Encoding", "identity"}, 200, ccHTML, true, false},
		{"spa secret route", "GET", "/s/abc", []string{"Accept-Encoding", "identity"}, 200, ccPrivate, true, false},
		{"spa request route", "GET", "/r/abc", []string{"Accept-Encoding", "identity"}, 200, ccPrivate, true, false},
		{"spa secret route 304", "GET", "/s/abc", []string{"Accept-Encoding", "identity", "If-None-Match", e2.srv.indexA.etag}, 304, ccPrivate, true, false},
		{"index 304", "GET", "/", []string{"Accept-Encoding", "identity", "If-None-Match", e2.srv.indexA.etag}, 304, ccHTML, true, false},
		{"favicon", "GET", "/favicon.svg", nil, 200, ccRevalidate, true, false},
		{"branding versioned", "GET", "/branding/custom.css?v=" + cssV, nil, 200, ccImmutable, true, false},
		{"branding unversioned", "GET", "/branding/custom.css", nil, 200, ccRevalidate, true, false},
		{"branding stale version", "GET", "/branding/custom.css?v=0000", nil, 200, ccRevalidate, true, false},
		{"branding 304", "GET", "/branding/custom.css", []string{"If-None-Match", `"b-` + cssV + `"`}, 304, ccRevalidate, true, false},
		{"branding missing", "GET", "/branding/nope.css", nil, 404, ccNoStore, false, false},
		{"branding dir redirect", "GET", "/branding", nil, 307, ccNoStore, false, false},
		{"missing asset", "GET", "/assets/nope-1.js", nil, 404, ccNoStore, false, false},
		{"spa 405", "POST", "/s/abc", nil, 405, ccNoStore, false, false},
		{"api 200", "GET", "/api/config", nil, 200, ccAPI, false, false},
		{"api 404", "GET", "/api/secrets/nope", nil, 404, ccAPI, false, false},
		{"api unknown", "GET", "/api/zzz", nil, 404, ccAPI, false, false},
		{"auth redirect", "GET", "/auth/login", nil, 302, ccAPI, false, false},
		{"livez", "GET", "/livez", nil, 200, ccNoStore, false, false},
		{"healthz", "GET", "/healthz", nil, 200, ccNoStore, false, false},
		{"readyz", "GET", "/readyz", nil, 200, ccNoStore, false, false},
		{"mock idp page", "GET", "/mock-oidc/authorize", nil, 400, ccNoStore, false, false},
	}
	for _, signed := range []string{"", cookie} {
		var indexBody, indexTag string
		for _, c := range cases {
			name := c.name
			if signed != "" {
				name += " (signed in)"
			}
			r := cacheFetch(t, e2.ts.URL, c.method, c.path, signed, c.hdr...)
			if r.status != c.status {
				t.Errorf("%s: status %d", name, r.status)
				continue
			}
			if got := r.h.Get("Cache-Control"); got != c.cc {
				t.Errorf("%s: Cache-Control %q, want %q", name, got, c.cc)
			}
			if c.etag && r.h.Get("ETag") == "" {
				t.Errorf("%s: no ETag", name)
			}
			if c.vary && r.h.Get("Vary") != "Accept-Encoding" {
				t.Errorf("%s: Vary %q", name, r.h.Get("Vary"))
			}
			if cacheable(c.cc) && len(r.h.Values("Set-Cookie")) > 0 {
				t.Errorf("%s: cacheable response sets a cookie", name)
			}
			checkHeaders(t, name, r.h)
			if c.name == "index" {
				indexBody, indexTag = r.body, r.h.Get("ETag")
			}
		}
		// C7: the shell is identical for every user.
		r := cacheFetch(t, e2.ts.URL, "GET", "/", "", "Accept-Encoding", "identity")
		if r.body != indexBody || r.h.Get("ETag") != indexTag {
			t.Errorf("index differs signed in vs out")
		}
	}
	// Branding: sandboxed, inline, sniff-proof; the emitted URLs carry ?v=.
	r := cacheFetch(t, e2.ts.URL, "GET", "/branding/logo.svg", "")
	if r.h.Get("Content-Security-Policy") != brandingCSP || r.h.Get("Content-Disposition") != "inline" ||
		r.h.Get("Content-Type") != "image/svg+xml" || r.h.Get("X-Content-Type-Options") != "nosniff" {
		t.Errorf("branding headers %v", r.h)
	}
	cfgBody := cacheFetch(t, e2.ts.URL, "GET", "/api/config", "").body
	if !strings.Contains(cfgBody, `"/branding/custom.css?v=`+cssV+`"`) || !strings.Contains(cfgBody, `"/branding/logo.svg?v=`) {
		t.Errorf("config URLs not versioned: %s", cfgBody)
	}
	if !strings.Contains(string(e2.srv.index), `href="/branding/custom.css?v=`+cssV+`"`) {
		t.Errorf("index link not versioned: %s", e2.srv.index)
	}
	// Non-HTML errors and JSON get the inert CSP.
	for _, p := range []string{"/api/config", "/healthz", "/assets/nope-1.js"} {
		if csp := cacheFetch(t, e2.ts.URL, "GET", p, "").h.Get("Content-Security-Policy"); csp != minimalCSP {
			t.Errorf("%s: CSP %q", p, csp)
		}
	}

	// 429 (API) and /healthz 503 / /readyz 503.
	e.do("POST", "/api/secrets", map[string]any{"ciphertext": envelope(false, 64), "expiresIn": 3600})
	if r := cacheFetch(t, e.ts.URL, "POST", "/api/secrets", "", "X-Hush-Client", "1"); r.status != 429 || r.h.Get("Cache-Control") != ccAPI || r.h.Get("Retry-After") == "" {
		t.Errorf("429: %d %v", r.status, r.h)
	} else {
		checkHeaders(t, "429", r.h)
	}
	st.fail = true
	// Every 503 is JSON {"code":"unavailable","error":...} with Retry-After.
	unavailable := func(name string, r cacheResp) {
		t.Helper()
		var body struct {
			Code  string `json:"code"`
			Error string `json:"error"`
		}
		if r.status != 503 || r.h.Get("Cache-Control") != ccNoStore || r.h.Get("Retry-After") != "5" ||
			!strings.HasPrefix(r.h.Get("Content-Type"), "application/json") ||
			json.Unmarshal([]byte(r.body), &body) != nil || body.Code != "unavailable" || body.Error == "" {
			t.Errorf("%s 503: %d %v %s", name, r.status, r.h, r.body)
		}
	}
	unavailable("healthz", cacheFetch(t, e.ts.URL, "GET", "/healthz", ""))
	e.srv.SetNotReady()
	ready := cacheFetch(t, e.ts.URL, "GET", "/readyz", "")
	unavailable("readyz", ready)
	if !strings.Contains(ready.body, `"status":"draining"`) {
		t.Errorf("readyz body %s", ready.body)
	}
	// /livez (liveness) never touches the store: still 200 with the store
	// failing and while draining.
	if r := cacheFetch(t, e.ts.URL, "GET", "/livez", ""); r.status != 200 || r.body != "ok" || r.h.Get("Cache-Control") != ccNoStore {
		t.Errorf("livez during a store outage and drain: %d %v %s", r.status, r.h, r.body)
	}
}

// C7: http.html_cdn_max_age adds edge-cache headers to the shell only.
func TestHTMLCDNMaxAge(t *testing.T) {
	t.Parallel()

	e := newEnv(t, func(c *config.Config) { c.HTTP.HTMLCDNMaxAge = config.Duration(60e9) })
	r := cacheFetch(t, e.ts.URL, "GET", "/", "")
	if r.h.Get("CDN-Cache-Control") != "public, max-age=60" || r.h.Get("Surrogate-Control") != "max-age=60" || r.h.Get("Cache-Control") != ccHTML {
		t.Fatalf("%v", r.h)
	}
	for _, p := range []string{"/assets/app-1.js", "/favicon.svg"} {
		if h := cacheFetch(t, e.ts.URL, "GET", p, "").h; h.Get("CDN-Cache-Control") != "" || h.Get("Surrogate-Control") != "" {
			t.Errorf("%s: edge headers %v", p, h)
		}
	}
	// Pages and API paths that may carry an ID: never stored by an edge.
	for _, p := range []string{"/s/x", "/api/config"} {
		if h := cacheFetch(t, e.ts.URL, "GET", p, "").h; h.Get("CDN-Cache-Control") != ccNoStore || h.Get("Surrogate-Control") != ccNoStore {
			t.Errorf("%s: edge headers %v", p, h)
		}
	}
}

// C6: a cacheable response that would carry Set-Cookie is downgraded.
func TestCacheGuardNeverCachesCookies(t *testing.T) {
	t.Parallel()

	rec := httptest.NewRecorder()
	g := &cacheGuard{ResponseWriter: rec}
	g.Header().Set("Cache-Control", ccImmutable)
	g.Header().Set("CDN-Cache-Control", "public, max-age=60")
	g.Header().Add("Set-Cookie", "a=b")
	if _, err := g.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	if rec.Header().Get("Cache-Control") != "private, no-store" || rec.Header().Get("CDN-Cache-Control") != "" {
		t.Fatalf("%v", rec.Header())
	}
	// C1: an error without a policy is never heuristically cacheable.
	for _, code := range []int{301, 308, 404, 405, 410, 500} {
		crec := httptest.NewRecorder()
		(&cacheGuard{ResponseWriter: crec}).WriteHeader(code)
		if crec.Header().Get("Cache-Control") != ccNoStore {
			t.Errorf("%d: %q", code, crec.Header().Get("Cache-Control"))
		}
	}
	rec = httptest.NewRecorder()
	(&cacheGuard{ResponseWriter: rec}).WriteHeader(304)
	if rec.Header().Get("Cache-Control") != "" {
		t.Error("304 given no-store")
	}
}

// H5: logout clears cache and cookies, never storage (request keys and
// receipts live in localStorage).
func TestLogoutClearSiteData(t *testing.T) {
	t.Parallel()

	e := newEnv(t, func(c *config.Config) { c.Addr, c.Auth.Enabled, c.Auth.Mock = "127.0.0.1:0", true, true })
	in := e.signedIn(t, "a@example.com")
	r := in.do("POST", "/auth/logout", nil)
	if r.status != 200 || r.header.Get("Clear-Site-Data") != `"cache", "cookies"` {
		t.Fatalf("%d %v", r.status, r.header)
	}
	checkHeaders(t, "logout", r.header)
}

// H6: recoverer 500s keep the security headers and are never cached.
func TestPanicResponseHeaders(t *testing.T) {
	t.Parallel()

	e := newEnv(t, nil)
	e.srv.mux.HandleFunc("GET /boom", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Cache-Control", ccImmutable)
		panic("x")
	})
	r := cacheFetch(t, e.ts.URL, "GET", "/boom", "")
	if r.status != 500 || r.h.Get("Cache-Control") != ccNoStore {
		t.Fatalf("%d %v", r.status, r.h)
	}
	checkHeaders(t, "panic", r.h)
}

func mustURL(t *testing.T, s string) *url.URL {
	u, err := url.Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	return u
}
