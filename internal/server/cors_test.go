package server

import (
	"log/slog"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"github.com/HBTGmbH/hush/internal/config"
	"github.com/HBTGmbH/hush/internal/events"
)

const (
	uiSameSite  = "https://ui.example.com"
	uiCrossSite = "https://ui.example.org"
)

// corsEnv: the API at https://api.example.com with a separately hosted UI.
func corsEnv(t *testing.T, frontend string, extra ...string) *env {
	t.Helper()
	return newEnv(t, func(c *config.Config) {
		c.PublicURL, c.FrontendURL = "https://api.example.com", frontend
		c.HTTP.CORS.AllowedOrigins = extra
	})
}

func TestCORSPreflight(t *testing.T) {
	t.Parallel()

	e := corsEnv(t, uiSameSite, "https://admin.example.org")
	for _, origin := range []string{uiSameSite, "https://admin.example.org"} {
		r := e.do("OPTIONS", "/api/secrets/abcdefgh/file", nil, "Origin", origin, "Access-Control-Request-Method", "PUT",
			"Access-Control-Request-Headers", "content-type,x-hush-client,x-upload-token", "X-Hush-Client", "")
		h := r.header
		if r.status != http.StatusNoContent || h.Get("Access-Control-Allow-Origin") != origin || h.Get("Access-Control-Allow-Credentials") != "true" {
			t.Fatalf("preflight from %s: %d %v", origin, r.status, h)
		}
		for _, m := range []string{"GET", "POST", "PUT", "DELETE"} {
			if !strings.Contains(h.Get("Access-Control-Allow-Methods"), m) {
				t.Errorf("Allow-Methods %q lacks %s", h.Get("Access-Control-Allow-Methods"), m)
			}
		}
		for _, hdr := range []string{"Content-Type", "X-Hush-Client", "X-Upload-Token", "X-Download-Token", "X-Receipt-Token", "X-Request-Token", "X-Request-ID"} {
			if !strings.Contains(h.Get("Access-Control-Allow-Headers"), hdr) {
				t.Errorf("Allow-Headers %q lacks %s", h.Get("Access-Control-Allow-Headers"), hdr)
			}
		}
		if strings.Contains(h.Get("Access-Control-Allow-Headers"), "Authorization") {
			t.Error("browsers must not send API tokens cross-origin")
		}
		if h.Get("Access-Control-Max-Age") != "600" || !strings.Contains(strings.Join(h.Values("Vary"), ","), "Origin") {
			t.Errorf("Max-Age/Vary: %v", h)
		}
	}
	// Unlisted, a near miss, a wildcard-looking or opaque origin: no CORS headers.
	for _, origin := range []string{"https://evil.test", "https://ui.example.com:8443", "http://ui.example.com", "https://UI.example.com", "null"} {
		r := e.do("OPTIONS", "/api/secrets", nil, "Origin", origin, "Access-Control-Request-Method", "POST", "X-Hush-Client", "")
		if r.status != http.StatusForbidden || r.header.Get("Access-Control-Allow-Origin") != "" || r.header.Get("Access-Control-Allow-Credentials") != "" {
			t.Errorf("preflight from %s: %d %v", origin, r.status, r.header)
		}
	}
	// Pages and probes are never cross-origin resources.
	if r := e.do("GET", "/livez", nil, "Origin", uiSameSite); r.header.Get("Access-Control-Allow-Origin") != "" {
		t.Errorf("/livez carries CORS headers: %v", r.header)
	}
}

func TestCORSActualResponses(t *testing.T) {
	t.Parallel()

	e := corsEnv(t, uiCrossSite)
	r := e.do("GET", "/api/config", nil, "Origin", uiCrossSite)
	if r.header.Get("Access-Control-Allow-Origin") != uiCrossSite || r.header.Get("Access-Control-Allow-Credentials") != "true" ||
		!strings.Contains(r.header.Get("Access-Control-Expose-Headers"), "X-Request-ID") ||
		!strings.Contains(r.header.Get("Access-Control-Expose-Headers"), "Retry-After") {
		t.Fatalf("config from the UI: %v", r.header)
	}
	if r.header.Get("Access-Control-Allow-Origin") == "*" || r.header.Get("Content-Security-Policy") != minimalCSP {
		t.Fatalf("API headers: %v", r.header)
	}
	// Errors carry them too (the UI must read the error body).
	r = e.do("POST", "/api/secrets", map[string]any{"ciphertext": "x"}, "Origin", uiCrossSite)
	if r.status != http.StatusBadRequest || r.header.Get("Access-Control-Allow-Origin") != uiCrossSite {
		t.Fatalf("error from the UI: %d %v", r.status, r.header)
	}
	r = e.do("GET", "/api/config", nil, "Origin", "https://evil.test")
	if r.status != 200 || r.header.Get("Access-Control-Allow-Origin") != "" || !strings.Contains(strings.Join(r.header.Values("Vary"), ","), "Origin") {
		t.Fatalf("config from an unlisted origin: %v", r.header)
	}

	// 429s are readable (Retry-After) by the UI.
	rl := newEnv(t, func(c *config.Config) {
		c.PublicURL, c.FrontendURL = "https://api.example.com", uiSameSite
		c.RateLimit = config.Default().RateLimit
		c.RateLimit.RequestsBurst, c.RateLimit.RequestsPerMinute = 1, 1
	})
	rl.do("GET", "/api/config", nil, "Origin", uiSameSite)
	r = rl.do("GET", "/api/config", nil, "Origin", uiSameSite)
	if r.status != http.StatusTooManyRequests || r.header.Get("Access-Control-Allow-Origin") != uiSameSite {
		t.Fatalf("429: %d %v", r.status, r.header)
	}
}

// Without frontend_url / allowed_origins nothing changes: no CORS headers,
// and a preflight is not answered.
func TestNoCORSByDefault(t *testing.T) {
	t.Parallel()

	e := newEnv(t, nil)
	r := e.do("OPTIONS", "/api/secrets", nil, "Origin", "https://ui.example.com", "Access-Control-Request-Method", "POST", "X-Hush-Client", "")
	if r.header.Get("Access-Control-Allow-Origin") != "" || r.status == http.StatusNoContent || r.header.Get("Vary") != "" {
		t.Fatalf("preflight: %d %v", r.status, r.header)
	}
	if r := e.do("GET", "/", nil); r.status != 200 {
		t.Fatalf("embedded UI: %d", r.status)
	}
}

// corsMockEnv signs in through the mock IdP, with a UI on another port of
// the same host (same site, so the cookie stays Lax).
const mockUI = "http://127.0.0.1:5173"

func corsMockEnv(t *testing.T, extra ...string) *env {
	t.Helper()
	return newEnv(t, func(c *config.Config) {
		c.Addr, c.Auth.Enabled, c.Auth.Mock = "127.0.0.1:0", true, true
		c.Auth.AllowedDomains = []string{"example.com"}
		c.FrontendURL = mockUI
		c.HTTP.CORS.AllowedOrigins = extra
	})
}

// loginVia signs in starting at /auth/login?next=<next> and returns where
// the callback sent the browser (not followed: the UI is not running).
func loginVia(t *testing.T, e *env, email, next string) *url.URL {
	t.Helper()
	c := &http.Client{Transport: testTransport, Jar: e.client.Jar, CheckRedirect: func(req *http.Request, _ []*http.Request) error {
		if req.URL.Host != e.ts.Listener.Addr().String() {
			return http.ErrUseLastResponse
		}
		return nil
	}}
	authURL := fetch(t, c, newRequest(t, "GET", e.ts.URL+"/auth/login?next="+url.QueryEscape(next), nil)).url
	q := authURL.Query()
	form := url.Values{"email": {email}, "name": {"Tester"}, "verified": {"1"},
		"redirect_uri": {q.Get("redirect_uri")}, "state": {q.Get("state")}, "nonce": {q.Get("nonce")}, "code_challenge": {q.Get("code_challenge")}}
	req := newRequest(t, "POST", authURL.String(), strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r := fetch(t, c, req)
	if r.status != http.StatusSeeOther {
		t.Fatalf("callback: %d %s", r.status, r.body)
	}
	loc, err := url.Parse(r.header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	return loc
}

func TestOIDCRedirectsToFrontend(t *testing.T) {
	t.Parallel()

	e := corsMockEnv(t)
	if loc := loginVia(t, e, "bob@example.com", "/dashboard?tab=requests"); loc.String() != mockUI+"/dashboard?tab=requests" {
		t.Fatalf("after login: %s", loc)
	}
	// next is still SafeNext: never another host.
	for _, next := range []string{"//evil.test/x", "https://evil.test", "/\\evil.test"} {
		if loc := loginVia(t, e, "bob@example.com", next); loc.String() != mockUI+"/" {
			t.Errorf("next %q: %s", next, loc)
		}
	}
	// Sign-out from the UI (fetch with X-Hush-Client): revoked, back to the UI.
	c := sessionCookie(e)
	if meWithCookie(t, e, c, "Origin", mockUI, "Sec-Fetch-Site", "same-site") == nil {
		t.Fatal("the UI does not see the session")
	}
	var out struct {
		Redirect string `json:"redirect"`
		Revoked  bool   `json:"revoked"`
	}
	r := e.do("POST", "/auth/logout", nil, "Origin", mockUI)
	r.json(&out)
	if r.status != 200 || out.Redirect != mockUI+"/" || !out.Revoked || r.header.Get("Access-Control-Allow-Origin") != mockUI {
		t.Fatalf("logout: %d %+v %v", r.status, out, r.header)
	}
	if meWithCookie(t, e, c) != nil {
		t.Fatal("session survived logout")
	}
	// A plain form POST from the listed UI is first-party too (303 to the UI);
	// from anywhere else it is refused.
	r = e.do("POST", "/auth/logout", nil, "Origin", "https://evil.test", "X-Hush-Client", "")
	if r.status != http.StatusForbidden {
		t.Fatalf("foreign logout: %d", r.status)
	}
	nc := &http.Client{Transport: testTransport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req := newRequest(t, "POST", e.ts.URL+"/auth/logout", nil)
	req.Header.Set("Origin", mockUI)
	if r := fetch(t, nc, req); r.status != http.StatusSeeOther || r.header.Get("Location") != mockUI+"/" {
		t.Fatalf("form logout: %d %v", r.status, r.header)
	}
}

// Listed origins are first-party for the CSRF and cookie checks; every
// other origin is stripped of cookies (and still needs X-Hush-Client).
func TestCSRFListedVersusUnlisted(t *testing.T) {
	t.Parallel()

	const extra = "http://127.0.0.1:6006"
	e := corsMockEnv(t, extra)
	loginVia(t, e, "carol@example.com", "/")
	c := sessionCookie(e)
	if c == nil {
		t.Fatal("no session")
	}
	for origin, sees := range map[string]bool{
		mockUI:                  true,
		extra:                   true,
		"http://127.0.0.1:7007": false, // same site, but not listed
		"https://evil.test":     false,
	} {
		site := "same-site"
		if origin == "https://evil.test" {
			site = "cross-site"
		}
		if got := meWithCookie(t, e, c, "Origin", origin, "Sec-Fetch-Site", site) != nil; got != sees {
			t.Errorf("Origin %s: session seen=%v, want %v", origin, got, sees)
		}
	}
	body := map[string]any{"ciphertext": envelope(false, 64), "expiresIn": 3600, "oneTime": true}
	create := func(origin string, hdr ...string) int {
		req := append([]string{"Origin", origin, "Sec-Fetch-Site", "same-site"}, hdr...)
		return e.as().withCookie(c).do("POST", "/api/secrets", body, req...).status
	}
	if got := create(mockUI); got != http.StatusCreated {
		t.Errorf("create from the UI: %d", got)
	}
	// Creating requires sign-in: an unlisted origin's request is anonymous.
	if got := create("http://127.0.0.1:7007"); got != http.StatusUnauthorized {
		t.Errorf("create from an unlisted same-site origin: %d", got)
	}
	// The custom header is still required from listed origins.
	if got := create(mockUI, "X-Hush-Client", ""); got != http.StatusForbidden {
		t.Errorf("create without X-Hush-Client: %d", got)
	}
	if got := create("null"); got != http.StatusForbidden {
		t.Errorf("create from an opaque origin: %d", got)
	}
	if n := e.count(events.AccessDenied, func(ev events.Event) bool { return ev.Details["reason"] == "csrf" }); n < 2 {
		t.Errorf("csrf denials audited: %d", n)
	}
}

// withCookie returns e with c in its jar (requests then carry it).
func (e *env) withCookie(c *http.Cookie) *env {
	u, _ := url.Parse(e.ts.URL)
	e.client.Jar.SetCookies(u, []*http.Cookie{c})
	return e
}

func TestFrontendLinksAndConfig(t *testing.T) {
	t.Parallel()

	brand := t.TempDir()
	writeTestFile(t, filepath.Join(brand, "logo.svg"), "<svg/>")
	e := newEnv(t, func(c *config.Config) {
		c.PublicURL, c.FrontendURL = "https://api.example.com", uiCrossSite
		c.Theme.AssetsDir, c.Theme.LogoURL, c.Theme.FaviconURL = brand, "/branding/logo.svg", "/branding/logo.svg"
	})
	var cfg map[string]any
	e.do("GET", "/api/config", nil).json(&cfg)
	base := e.ts.URL // the API's base URL (BaseURL)
	a := subMap(t, cfg, "auth")
	if cfg["linksUrl"] != uiCrossSite || cfg["apiUrl"] != "https://api.example.com" ||
		a["loginUrl"] != base+"/auth/login" || a["logoutUrl"] != base+"/auth/logout" {
		t.Fatalf("config: %+v", cfg)
	}
	if logo, _ := cfg["logoUrl"].(string); !strings.HasPrefix(logo, base+"/branding/logo.svg?v=") {
		t.Fatalf("logoUrl %v", cfg["logoUrl"])
	}
	if fav, _ := subMap(t, cfg, "theme")["faviconUrl"].(string); !strings.HasPrefix(fav, base+"/branding/logo.svg") {
		t.Fatalf("faviconUrl %v", fav)
	}
	if got := e.srv.homeURL(); got != uiCrossSite {
		t.Errorf("mail home %q", got)
	}
	// Branding is loaded by the UI as no-cors subresources.
	if r := e.do("GET", "/branding/logo.svg", nil); r.status != 200 || r.header.Get("Cross-Origin-Resource-Policy") != "cross-origin" {
		t.Fatalf("branding: %d %v", r.status, r.header)
	}
	if r := e.do("GET", "/api/config", nil); r.header.Get("Cross-Origin-Resource-Policy") != "same-origin" {
		t.Fatalf("API CORP: %v", r.header)
	}

	// Same-site UI: CORP same-site; links_url still wins for share links.
	s := newEnv(t, func(c *config.Config) {
		c.PublicURL, c.FrontendURL, c.LinksURL = "https://api.example.com", uiSameSite, "https://read.example.com"
		c.Theme.AssetsDir = brand
	})
	s.do("GET", "/api/config", nil).json(&cfg)
	if cfg["linksUrl"] != "https://read.example.com" || s.srv.homeURL() != uiSameSite {
		t.Fatalf("links %v, home %q", cfg["linksUrl"], s.srv.homeURL())
	}
	if r := s.do("GET", "/branding/logo.svg", nil); r.header.Get("Cross-Origin-Resource-Policy") != "same-site" {
		t.Fatalf("branding CORP: %v", r.header)
	}

	// No separate UI: relative URLs, same-origin CORP, as before.
	d := newEnv(t, func(c *config.Config) { c.PublicURL, c.Theme.AssetsDir = "https://api.example.com", brand })
	d.do("GET", "/api/config", nil).json(&cfg)
	if subMap(t, cfg, "auth")["loginUrl"] != "/auth/login" || cfg["linksUrl"] != "https://api.example.com" {
		t.Fatalf("default config: %+v", cfg)
	}
	if r := d.do("GET", "/branding/logo.svg", nil); r.header.Get("Cross-Origin-Resource-Policy") != "same-origin" {
		t.Fatalf("default branding CORP: %v", r.header)
	}
}

// With frontend_url the embedded UI's pages redirect there, keeping path
// and query (the browser keeps a share link's #key); assets stay.
func TestEmbeddedUIRedirectsToFrontend(t *testing.T) {
	t.Parallel()

	e := corsEnv(t, uiSameSite)
	nc := &http.Client{Transport: testTransport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	for path, want := range map[string]string{
		"/":                 uiSameSite + "/",
		"/s/abcdefgh":       uiSameSite + "/s/abcdefgh",
		"/r/abcdefgh?x=1":   uiSameSite + "/r/abcdefgh?x=1",
		"/index.html":       uiSameSite + "/index.html",
		"/dashboard/":       uiSameSite + "/dashboard/",
		"/@evil.test/x?a=b": uiSameSite + "/@evil.test/x?a=b",
	} {
		r := fetch(t, nc, newRequest(t, "GET", e.ts.URL+path, nil))
		if r.status != http.StatusFound || r.header.Get("Location") != want || r.header.Get("Cache-Control") != ccNoStore {
			t.Errorf("%s: %d %q %v", path, r.status, r.header.Get("Location"), r.header)
		}
		if u, err := url.Parse(r.header.Get("Location")); err != nil || u.Host != "ui.example.com" {
			t.Errorf("%s: redirect leaves the UI host: %q", path, r.header.Get("Location"))
		}
	}
	if r := e.do("GET", "/assets/app-1.js", nil); r.status != 200 {
		t.Fatalf("asset: %d", r.status)
	}
	if r := e.do("GET", "/api/config", nil); r.status != 200 {
		t.Fatalf("api: %d", r.status)
	}
}

// Startup warnings: a cross-site UI, and files.sweep off.
func TestConfigWarnings(t *testing.T) {
	// Not parallel: captures the global slog default.
	logs := captureSlog(t, slog.LevelInfo)
	s := &Server{cfg: config.Default()}
	s.cfg.PublicURL, s.cfg.FrontendURL = "https://api.example.com", uiCrossSite
	s.cfg.Files.Sweep = false
	s.configWarnings()
	s.cfg.Files.Driver = "s3"
	s.configWarnings()
	out := logs.String()
	for _, want := range []string{"cross-site to public_url", "SameSite=None", "files.sweep is off with the disk driver", "older_than_days=31",
		"S3 lifecycle rule", "expire_after_days=31"} {
		if !strings.Contains(out, want) {
			t.Errorf("warnings lack %q:\n%s", want, out)
		}
	}
}
