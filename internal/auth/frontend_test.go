package auth

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/HBTGmbH/hush/internal/config"
)

// setCookieHeader runs set against a recorder and returns the one Set-Cookie line.
func setCookieHeader(t *testing.T, set func(w http.ResponseWriter, r *http.Request)) string {
	t.Helper()
	w := httptest.NewRecorder()
	set(w, httptest.NewRequestWithContext(t.Context(), "GET", "/auth/callback", nil))
	got := w.Result().Header.Values("Set-Cookie")
	if len(got) != 1 {
		t.Fatalf("Set-Cookie: %q", got)
	}
	return got[0]
}

// The session cookie is SameSite=Lax unless a listed UI is cross-site; then
// SameSite=None; Secure (and still __Host-, HttpOnly). The login-flow cookie
// stays Lax in both modes (it rides the IdP's top-level redirect).
func TestSessionCookieSameSiteModes(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name      string
		crossSite bool
		want      string
	}{
		{"same-site UI", false, "SameSite=Lax"},
		{"cross-site UI", true, "SameSite=None"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			a := newTestAuth(t, "https://api.example.com", nil)
			a.SetFrontend("https://ui.example.com", []string{"https://ui.example.com"}, tc.crossSite)
			c := setCookieHeader(t, func(w http.ResponseWriter, r *http.Request) { a.setSessionCookie(w, r, "v", 60) })
			for _, part := range []string{"__Host-hush_session=v", "Path=/", "HttpOnly", "Secure", tc.want} {
				if !strings.Contains(c, part) {
					t.Errorf("session cookie %q lacks %q", c, part)
				}
			}
			if strings.Contains(c, "Domain=") || strings.Contains(c, "Partitioned") {
				t.Errorf("session cookie %q: no Domain, not partitioned (it is set in the API's own top-level context)", c)
			}
			login := setCookieHeader(t, func(w http.ResponseWriter, r *http.Request) { a.setCookie(w, r, a.loginCookie(r), "s", 60) })
			if !strings.Contains(login, "SameSite=Lax") {
				t.Errorf("login cookie %q is not Lax", login)
			}
			grant := setCookieHeader(t, func(w http.ResponseWriter, r *http.Request) {
				if err := a.SetGrant(w, r, "abcdefgh", "x@example.com"); err != nil {
					t.Fatal(err)
				}
			})
			wantGrant := []string{"SameSite=Strict", "Secure", "HttpOnly", "Path=/api/secrets/abcdefgh"}
			if tc.crossSite {
				wantGrant = []string{"SameSite=None", "Secure", "Partitioned", "HttpOnly", "Path=/api/secrets/abcdefgh"}
			}
			for _, part := range wantGrant {
				if !strings.Contains(grant, part) {
					t.Errorf("grant cookie %q lacks %q", grant, part)
				}
			}
		})
	}
}

// Without SetFrontend nothing changes: Lax session cookie, relative home.
func TestNoFrontendKeepsDefaults(t *testing.T) {
	t.Parallel()

	a := newTestAuth(t, "http://127.0.0.1:1337", nil)
	c := setCookieHeader(t, func(w http.ResponseWriter, r *http.Request) { a.setSessionCookie(w, r, "v", 60) })
	if !strings.Contains(c, "hush_session=v") || !strings.Contains(c, "SameSite=Lax") || strings.Contains(c, "Secure") {
		t.Errorf("session cookie %q", c)
	}
	if got := a.logoutTarget(context.Background()); got != "/" {
		t.Errorf("logout target %q", got)
	}
}

// Listed origins are first-party: the session and grant cookies are read
// for them even when the browser says same-site/cross-site; any other
// origin is still foreign. Matching is exact (scheme, host and port).
func TestListedOriginsAreFirstParty(t *testing.T) {
	t.Parallel()

	a := newTestAuth(t, "https://api.example.com", nil)
	a.SetFrontend("https://ui.example.com", []string{"https://ui.example.com", "https://admin.example.org"}, true)
	for _, tc := range []struct {
		origin, site string
		foreign      bool
	}{
		{"https://ui.example.com", "same-site", false},
		{"https://admin.example.org", "cross-site", false},
		{"https://api.example.com", "same-origin", false},
		{"https://ui.example.com:8443", "same-site", true},
		{"http://ui.example.com", "cross-site", true},
		{"https://evil.example.com", "same-site", true},
		{"https://evil.test", "cross-site", true},
		{"null", "cross-site", true},
		{"", "cross-site", true}, // a cross-site navigation or <img>: no Origin
	} {
		r := httptest.NewRequestWithContext(t.Context(), "POST", "/api/secrets", nil)
		if tc.origin != "" {
			r.Header.Set("Origin", tc.origin)
		}
		r.Header.Set("Sec-Fetch-Site", tc.site)
		if got := a.foreign(r); got != tc.foreign {
			t.Errorf("Origin %q (%s): foreign=%v, want %v", tc.origin, tc.site, got, tc.foreign)
		}
		// The grant cookie follows the same rule.
		w := httptest.NewRecorder()
		if err := a.SetGrant(w, r, "abcdefgh", "x@example.com"); err != nil {
			t.Fatal(err)
		}
		for _, c := range w.Result().Cookies() {
			r.AddCookie(c)
		}
		if got := a.Grant(r, "abcdefgh") != ""; got == tc.foreign {
			t.Errorf("Origin %q (%s): grant honoured=%v", tc.origin, tc.site, got)
		}
	}
}

// Sign-out leads to the separate UI: the home page, or the IdP's logout
// with post_logout_redirect_uri on frontend_url.
func TestLogoutTargetUsesFrontend(t *testing.T) {
	t.Parallel()

	a := newTestAuth(t, "https://api.example.com", nil)
	a.SetFrontend("https://ui.example.com", []string{"https://ui.example.com"}, false)
	if got := a.logoutTarget(context.Background()); got != "https://ui.example.com/" {
		t.Errorf("logout target %q", got)
	}
	if got := a.homeURL(); got != "https://ui.example.com/" {
		t.Errorf("home %q", got)
	}

	idp := httptest.NewUnstartedServer(nil)
	issuer := "http://" + idp.Listener.Addr().String()
	m, err := NewMockProvider(issuer)
	if err != nil {
		t.Fatal(err)
	}
	idp.Config.Handler = m
	idp.Start()
	t.Cleanup(idp.Close)
	b := newTestAuth(t, "https://api.example.com", func(c *config.Auth) {
		c.Issuer, c.LogoutRedirect = issuer, true
	})
	b.SetFrontend("https://ui.example.com", []string{"https://ui.example.com"}, false)
	got := b.logoutTarget(t.Context())
	if !strings.Contains(got, "post_logout_redirect_uri=https%3A%2F%2Fui.example.com%2F") {
		t.Errorf("IdP logout %q does not return to the UI", got)
	}
}

// The sign-in failure page links back to the UI's home.
func TestFailPageLinksHome(t *testing.T) {
	t.Parallel()

	a := newTestAuth(t, "https://api.example.com", nil)
	a.SetFrontend("https://ui.example.com", []string{"https://ui.example.com"}, false)
	w := httptest.NewRecorder()
	a.fail(w, httptest.NewRequestWithContext(t.Context(), "GET", "/auth/callback", nil), http.StatusBadRequest, "x", nil)
	if b := w.Body.String(); !strings.Contains(b, `<a href="https://ui.example.com/">Back</a>`) {
		t.Errorf("fail page: %s", b)
	}
}
