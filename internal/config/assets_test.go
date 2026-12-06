package config

import (
	"strings"
	"testing"
)

func TestAssetsURLValidation(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		in, want, err string
	}{
		{"https://static.example.com/hush", "https://static.example.com/hush", ""},
		{"HTTPS://Static.Example.com/hush/", "https://static.example.com/hush", ""},
		{"https://static.example.com", "https://static.example.com", ""},
		{"https://static.example.com:8443/a/b/", "https://static.example.com:8443/a/b", ""},
		{"http://localhost:8081", "http://localhost:8081", ""},
		{"http://127.0.0.1:8081/x", "http://127.0.0.1:8081/x", ""},
		{"http://static.example.com", "", "must be https"},
		{"ftp://static.example.com", "", "absolute https URL"},
		{"/assets", "", "absolute https URL"},
		{"https://", "", "absolute https URL"},
		{"https://static.example.com/?v=1", "", "query or fragment"},
		{"https://static.example.com/?", "", "query or fragment"},
		{"https://static.example.com/#x", "", "query or fragment"},
		{"https://u:p@static.example.com", "", "user name"},
		{"https://static.example.com/a b", "", "plain URL"},
		{`https://static.example.com/"onload=x`, "", "plain URL"},
		{"https://static.example.com/x;y", "", "plain URL"},
		{"https://static.example.com/a/../b", "", ". or .."},
		{"https://static.example.com/%2e%2e", "", "escaped"},
	} {
		c := Default()
		c.HTTP.AssetsURL = tc.in
		err := c.Validate()
		switch {
		case tc.err == "" && err != nil:
			t.Errorf("%q: %v", tc.in, err)
		case tc.err == "" && c.HTTP.AssetsURL != tc.want:
			t.Errorf("%q normalised to %q, want %q", tc.in, c.HTTP.AssetsURL, tc.want)
		case tc.err != "" && (err == nil || !strings.Contains(err.Error(), tc.err)):
			t.Errorf("%q: got %v, want an error containing %q", tc.in, err, tc.err)
		}
	}
}

// With frontend_url Hush serves no pages, so assets_url would do nothing.
func TestAssetsURLWithFrontendURL(t *testing.T) {
	t.Parallel()

	c := frontendCfg(func(c *Config) {
		c.FrontendURL = "https://ui.example.com"
		c.HTTP.AssetsURL = "https://static.example.com"
	})
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "no effect with frontend_url") {
		t.Fatalf("assets_url with frontend_url: %v", err)
	}
}

func TestHTMLCacheControlValidation(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		in, want, err string
	}{
		{"no-cache", "no-cache", ""},
		{"public, max-age=60, stale-while-revalidate=300", "public, max-age=60, stale-while-revalidate=300", ""},
		{" Public ,MAX-AGE=60 ", "public, max-age=60", ""},
		{"no-store", "no-store", ""},
		{"private, no-store", "private, no-store", ""},
		{"no-store, no-cache, no-transform", "no-store, no-cache, no-transform", ""},
		{"public, s-maxage=300, max-age=0, must-revalidate, proxy-revalidate", "public, s-maxage=300, max-age=0, must-revalidate, proxy-revalidate", ""},
		{"private, max-age=30, stale-if-error=60", "private, max-age=30, stale-if-error=60", ""},
		{"", "", "must not be empty"},
		{"  ", "", "must not be empty"},
		{"no-cache,", "", "empty directive"},
		{"max-age", "", "needs a number"},
		{"max-age=", "", "needs a number"},
		{"max-age=-1", "", "needs a number"},
		{"max-age=+1", "", "needs a number"},
		{"max-age=1.5", "", "needs a number"},
		{`max-age="60"`, "", "needs a number"},
		{"max-age=99999999999", "", "needs a number"},
		{"no-cache=x", "", "takes no value"},
		{"max-age=1, max-age=2", "", "given twice"},
		{"must-understand", "", "unknown directive"},
		{"no-cache, foo", "", "unknown directive"},
		{"public, max-age=60, immutable", "", "immutable is not allowed"},
		{"public, private", "", "contradict"},
		{"private, s-maxage=60", "", "shared caches"},
		{"private, proxy-revalidate", "", "shared caches"},
		{"no-store, max-age=60", "", "no-store contradicts max-age"},
		{"public, no-store", "", "no-store contradicts public"},
		{"no-store, stale-if-error=5", "", "no-store contradicts"},
	} {
		c := Default()
		c.HTTP.HTMLCacheControl = tc.in
		err := c.Validate()
		switch {
		case tc.err == "" && err != nil:
			t.Errorf("%q: %v", tc.in, err)
		case tc.err == "" && c.HTTP.HTMLCacheControl != tc.want:
			t.Errorf("%q normalised to %q, want %q", tc.in, c.HTTP.HTMLCacheControl, tc.want)
		case tc.err != "" && (err == nil || !strings.Contains(err.Error(), tc.err)):
			t.Errorf("%q: got %v, want an error containing %q", tc.in, err, tc.err)
		}
	}
}

func TestCacheControlReuse(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		in              string
		browser, shared bool
	}{
		{"no-cache", false, false},
		{"no-store", false, false},
		{"max-age=0", false, false},
		{"public, max-age=60", true, true},
		{"private, max-age=60", true, false},
		{"no-cache, max-age=60", false, false},
		{"max-age=0, stale-while-revalidate=300", true, true},
		{"public, s-maxage=300", false, true},
		{"public, s-maxage=0", false, false},
	} {
		cc, err := ParseCacheControl(tc.in)
		if err != nil {
			t.Fatalf("%q: %v", tc.in, err)
		}
		if cc.BrowserReuse() != tc.browser || cc.SharedReuse() != tc.shared {
			t.Errorf("%q: browser %v shared %v, want %v %v", tc.in, cc.BrowserReuse(), cc.SharedReuse(), tc.browser, tc.shared)
		}
	}
}

func TestAssetsEnv(t *testing.T) {
	t.Parallel()

	env := testEnv{}
	env.set("HUSH_HTTP_ASSETS_URL", "https://static.example.com/hush/")
	env.set("HUSH_HTTP_HTML_CACHE_CONTROL", "public, max-age=60")
	c, err := env.load("")
	if err != nil {
		t.Fatal(err)
	}
	if c.HTTP.AssetsURL != "https://static.example.com/hush" || c.HTTP.HTMLCacheControl != "public, max-age=60" {
		t.Fatalf("env not applied: %q %q", c.HTTP.AssetsURL, c.HTTP.HTMLCacheControl)
	}
}
