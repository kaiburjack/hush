package server

import (
	"net/http"
	"testing"

	"github.com/HBTGmbH/hush/internal/config"
)

// H6: the remaining response classes carry the full security header set:
// redirects, 304, mux 405s (http.Error), auth errors and the mock IdP pages.
// (net/http's own pre-handler errors, 400 for a malformed request and 431,
// are written before any handler runs and cannot carry headers: DESIGN.)
func TestSecurityHeadersOnRedirectsAnd304AndMock(t *testing.T) {
	t.Parallel()

	e := newEnv(t, func(c *config.Config) {
		c.Addr = "127.0.0.1:1337"
		c.Auth.Enabled, c.Auth.Mock = true, true
		c.Auth.SessionKey = parityKey
	})
	e.client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	asset := e.raw("GET", "/assets/app-1.js", nil, "")
	etag := asset.header.Get("ETag")
	if etag == "" {
		t.Fatal("asset without ETag")
	}
	cases := []struct {
		name, m, p string
		status     int
		hdr        []string
	}{
		{"login redirect", "GET", "/auth/login", http.StatusFound, nil},
		{"asset 304", "GET", "/assets/app-1.js", http.StatusNotModified, []string{"If-None-Match", etag}},
		{"shell 304", "GET", "/", http.StatusNotModified, []string{"If-None-Match", e.raw("GET", "/", nil, "").header.Get("ETag")}},
		{"mux 405", "PUT", "/healthz", http.StatusMethodNotAllowed, nil},
		{"callback error", "GET", "/auth/callback?state=x&code=y", http.StatusBadRequest, nil},
		{"mock discovery", "GET", "/mock-oidc/.well-known/openid-configuration", http.StatusOK, nil},
		{"mock authorize page", "GET", "/mock-oidc/authorize?client_id=hush&redirect_uri=x&state=s&nonce=n&response_type=code", 0, nil},
		{"mock 404", "GET", "/mock-oidc/nope", http.StatusNotFound, nil},
	}
	for _, c := range cases {
		r := e.raw(c.m, c.p, nil, "", c.hdr...)
		if c.status != 0 && r.status != c.status {
			t.Errorf("%s: status %d, want %d", c.name, r.status, c.status)
		}
		checkHeaders(t, c.name, r.header)
	}
}
