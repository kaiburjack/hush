package auth

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/HBTGmbH/hush/internal/config"
)

// PageUser: the session counts for a top-level navigation even when another
// site started it (a link in webmail); for anything else it is User, which
// ignores the session on cross-site requests.
func TestPageUser(t *testing.T) {
	t.Parallel()

	a := newTestAuth(t, "http://localhost:8080", func(c *config.Auth) { c.AllowedDomains = []string{"example.com"} })
	v, err := a.sign.seal("session", session{SID: "sid", Iss: "https://idp.example.com", Sub: "sub", Email: "me@example.com", Exp: time.Now().Add(time.Hour).Unix()}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	nav := map[string]string{"Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document"}
	for _, tc := range []struct {
		name    string
		method  string
		headers map[string]string
		cookie  bool
		want    bool
	}{
		{"same-origin navigation", "GET", merge(nav, "Sec-Fetch-Site", "same-origin"), true, true},
		{"typed URL", "GET", merge(nav, "Sec-Fetch-Site", "none"), true, true},
		{"link from another site", "GET", merge(nav, "Sec-Fetch-Site", "cross-site"), true, true},
		{"cross-site fetch", "GET", map[string]string{"Sec-Fetch-Mode": "cors", "Sec-Fetch-Dest": "empty", "Sec-Fetch-Site": "cross-site"}, true, false},
		{"cross-site frame", "GET", map[string]string{"Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "iframe", "Sec-Fetch-Site": "cross-site"}, true, false},
		{"cross-site HEAD", "HEAD", merge(nav, "Sec-Fetch-Site", "cross-site"), true, false},
		{"cross-site with a bearer token", "GET", merge(merge(nav, "Sec-Fetch-Site", "cross-site"), "Authorization", "Bearer x"), true, false},
		{"no session", "GET", merge(nav, "Sec-Fetch-Site", "cross-site"), false, false},
	} {
		r := httptest.NewRequestWithContext(t.Context(), tc.method, "/s/abc", nil)
		for k, v := range tc.headers {
			r.Header.Set(k, v)
		}
		if tc.cookie {
			r.AddCookie(sessionCookie(v))
		}
		u := a.PageUser(r)
		if (u != nil) != tc.want || u != nil && u.Email != "me@example.com" {
			t.Errorf("%s: user %+v, want signed in %v", tc.name, u, tc.want)
		}
	}
	// Accounts off: nobody.
	off := newTestAuth(t, "http://localhost:8080", func(c *config.Auth) { c.Enabled = false })
	r := httptest.NewRequestWithContext(t.Context(), "GET", "/", nil)
	r.AddCookie(sessionCookie(v))
	if u := off.PageUser(r); u != nil {
		t.Errorf("accounts off: %+v", u)
	}
}

// sessionCookie is the session cookie as the browser sends it back (only
// name and value go on a request; the attributes are what Hush sets).
func sessionCookie(v string) *http.Cookie {
	return &http.Cookie{Name: "hush_session", Value: v, Path: "/", HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode}
}

func merge(m map[string]string, k, v string) map[string]string {
	out := map[string]string{k: v}
	for a, b := range m {
		if !strings.EqualFold(a, k) {
			out[a] = b
		}
	}
	return out
}
