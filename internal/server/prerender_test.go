package server

import (
	"encoding/json"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/HBTGmbH/hush/internal/config"
)

func TestPrTemplate(t *testing.T) {
	t.Parallel()

	tpl, err := parsePrTemplate(`a<!--hush:if logo hideAppName-->L<!--hush:elif !auth-->N<!--hush:else-->E<!--hush:end-->b<!--hush:if user-->U<!--hush:end-->c`)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		flags map[string]bool
		want  string
	}{
		{map[string]bool{"logo": true, "hideAppName": true, "user": true}, "aLbUc"},
		{map[string]bool{"logo": true, "auth": true}, "aEbc"},
		{map[string]bool{"logo": true}, "aNbc"},
		{nil, "aNbc"},
	} {
		if got := tpl.eval(tc.flags); got != tc.want {
			t.Errorf("%v: %q, want %q", tc.flags, got, tc.want)
		}
	}
	for _, bad := range []string{
		`<!--hush:if a-->`,                       // unknown flag
		`<!--hush:if user-->x`,                   // no end
		`<!--hush:if user--><!--hush:if auth-->`, // nested
		`<!--hush:else--><!--hush:end-->`,        // no if
		`<!--hush:if user--><!--hush:else--><!--hush:elif auth--><!--hush:end-->`,
		`<!--hush:if user--><!--hush:elif--><!--hush:end-->`,
		`<!--hush:if user--><!--hush:end auth-->`,
	} {
		if _, err := parsePrTemplate(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

// The app writes the sign-in link's return path with encodeURIComponent.
func TestEncodeURIComponent(t *testing.T) {
	t.Parallel()

	for in, want := range map[string]string{
		"/s/abc":    "%2Fs%2Fabc",
		"a b!~*'()": "a%20b!~*'()",
		"ä?&=#%2F+": "%C3%A4%3F%26%3D%23%252F%2B",
		"AZaz09-_.": "AZaz09-_.",
	} {
		if got := encodeURIComponent(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

func prerenderFS(t *testing.T) fstest.MapFS {
	t.Helper()
	view := func(lang string) string {
		return `<header class="topbar"><span>hushpr-app-name</span>` +
			`<!--hush:if auth user--><button title="hushpr-email@hushpr.invalid">out</button>` +
			`<!--hush:elif auth--><a href="/hushpr-login-url?next=hushpr-next">in</a><!--hush:end--></header>` +
			`<main><!--hush:if readOnly--><h1>RO ` + lang + `</h1><!--hush:else--><h1>RW ` + lang + `</h1><!--hush:end--></main>`
	}
	routes := []map[string]any{}
	for _, p := range []string{"/", "/s/:id", "*"} {
		routes = append(routes, map[string]any{"pattern": p, "views": map[string]string{"en": view("en"), "de": view("de")}})
	}
	doc, err := json.Marshal(map[string]any{
		"v": 1, "flags": []string{"readOnly", "auth", "user"}, "langs": []string{"en", "de"},
		"tokens": map[string]string{"appName": "hushpr-app-name", "logoUrl": "/hushpr-logo-url", "loginUrl": "/hushpr-login-url",
			"next": "hushpr-next", "email": "hushpr-email@hushpr.invalid"},
		"routes": routes, "script": "boot()",
		"offline": map[string]string{
			"en": `<header class="topbar"><span>hushpr-app-name</span></header><main><!--hush:if readOnly--><p>RO</p><!--hush:end--><h1>Offline en</h1><button data-reload="">Try</button></main>`,
			"de": `<header class="topbar"><span>hushpr-app-name</span></header><main><h1>Offline de</h1></main>`,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	fsys := viteFS(viteIndex)
	fsys[prerenderFile] = &fstest.MapFile{Data: doc}
	return fsys
}

func TestPrerenderedPages(t *testing.T) {
	t.Parallel()

	srv, err := assetServer(t, prerenderFS(t), func(c *config.Config) {
		c.Theme.AppName, c.Theme.PrimaryColor, c.Theme.Mode = `A&B "Vault"`, "#c2410c", "dark"
	})
	if err != nil {
		t.Fatal(err)
	}
	res := get(srv, "/")
	html := res.Body.String()
	for _, want := range []string{
		`<div id="root"></div><template id="hush-pr-en"><header class="topbar"><span>A&amp;B &quot;Vault&quot;</span></header><main><h1>RW en</h1></main></template>`,
		`<template id="hush-pr-de">`, `<h1>RW de</h1>`,
		`<script type="application/json" id="hush-config">{"appName":"A\u0026B \"Vault\"",`,
		`<script data-mode="dark" data-primary="#c2410c" data-accent="#0ca678" data-theme-switcher data-lang-switcher>boot()</script>`,
		// The bundle's stylesheets inline.
		`<style>` + strings.Repeat("body{color:red}\n", 200) + `</style>`,
		`<style>p{margin:0}</style>`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("page lacks %s:\n%s", want, html)
		}
	}
	if strings.Contains(html, "hushpr") || strings.Contains(html, "<!--hush:") || strings.Contains(html, `rel="stylesheet"`) {
		t.Errorf("placeholders or markers left:\n%s", html)
	}
	csp := res.Header().Get("Content-Security-Policy")
	if !strings.Contains(csp, "script-src 'self' "+cspHash([]byte("boot()"))) ||
		!strings.Contains(csp, cspHash([]byte(strings.Repeat("body{color:red}\n", 200)))) {
		t.Errorf("CSP %s", csp)
	}
	// Without accounts nothing in it depends on the request: shared caches may keep it.
	if cc, v := res.Header().Get("Cache-Control"), res.Header().Values("Vary"); cc != "no-cache" || strings.Join(v, ",") != "Accept-Encoding" {
		t.Errorf("Cache-Control %q, Vary %q", cc, v)
	}
	// Every route, the catch-all included, and a read-only instance's variant.
	if b := get(srv, "/no/such/page").Body.String(); !strings.Contains(b, "<h1>RW en</h1>") {
		t.Errorf("catch-all: %s", b)
	}
	ro, err := assetServer(t, prerenderFS(t), func(c *config.Config) { c.ReadOnly = true })
	if err != nil {
		t.Fatal(err)
	}
	if b := get(ro, "/s/x").Body.String(); !strings.Contains(b, "<h1>RO en</h1>") || strings.Contains(b, "RW") {
		t.Errorf("read-only: %s", b)
	}
}

// With accounts a page depends on the session: never in a shared cache, and
// the sign-in link returns to the page's own path.
func TestPrerenderedPagesWithAccounts(t *testing.T) {
	t.Parallel()

	srv, err := assetServer(t, prerenderFS(t), func(c *config.Config) {
		c.Auth.Enabled, c.Auth.Mock = true, true
		c.Auth.SessionKey = strings.Repeat("k", 32)
		c.HTTP.HTMLCDNMaxAge = config.Duration(600e9)
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"/", "/s/a%20b"} {
		res := get(srv, p)
		h := res.Header()
		if h.Get("Cache-Control") != "private, no-cache" || h.Get("CDN-Cache-Control") != "no-store" ||
			h.Get("Surrogate-Control") != "no-store" || !strings.Contains(strings.Join(h.Values("Vary"), ","), "Cookie") {
			t.Errorf("%s: headers %v", p, h)
		}
		want := `<a href="/auth/login?next=` + encodeURIComponent(p) + `">in</a>`
		if b := res.Body.String(); !strings.Contains(b, want) {
			t.Errorf("%s: no %s in %s", p, want, b)
		}
	}
	// Gzip for a page rendered per request.
	res := get(srv, "/s/abc", "Accept-Encoding", "gzip")
	if res.Header().Get("Content-Encoding") != "gzip" || !strings.Contains(string(gunzip(t, res.Body.Bytes())), "next=%2Fs%2Fabc") {
		t.Errorf("gzip: %v", res.Header())
	}
}

func TestPrerenderBadFile(t *testing.T) {
	t.Parallel()

	for name, mut := range map[string]func(fstest.MapFS){
		"not JSON":     func(f fstest.MapFS) { f[prerenderFile] = &fstest.MapFile{Data: []byte("{")} },
		"unknown flag": func(f fstest.MapFS) { replaceIn(f, prerenderFile, `"readOnly"`, `"nope"`) },
		"bad marker": func(f fstest.MapFS) {
			replaceIn(f, prerenderFile, `\u003c!--hush:end--\u003e\u003c/header\u003e`, `\u003c/header\u003e`)
		},
		"no root":        func(f fstest.MapFS) { replaceIn(f, "index.html", `<div id="root"></div>`, `<div id="app"></div>`) },
		"version":        func(f fstest.MapFS) { replaceIn(f, prerenderFile, `"v":1`, `"v":2`) },
		"no catch-all":   func(f fstest.MapFS) { replaceIn(f, prerenderFile, `"pattern":"*"`, `"pattern":"/x"`) },
		"script escapes": func(f fstest.MapFS) { replaceIn(f, prerenderFile, `"boot()"`, `"\u003c/script\u003e"`) },
	} {
		f := prerenderFS(t)
		mut(f)
		if _, err := assetServer(t, f, nil); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// No file: the plain shell.
	srv, err := assetServer(t, viteFS(viteIndex), nil)
	if err != nil || srv.prerender != nil || !strings.Contains(get(srv, "/").Body.String(), `<div id="root"></div></body>`) {
		t.Fatalf("without prerender.json: %v", err)
	}
}

func replaceIn(f fstest.MapFS, name, old, repl string) {
	s := string(f[name].Data)
	if !strings.Contains(s, old) {
		panic(name + " lacks " + old)
	}
	f[name] = &fstest.MapFile{Data: []byte(strings.Replace(s, old, repl, 1))}
}
