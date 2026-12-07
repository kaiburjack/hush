package server

import (
	"encoding/json"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/HBTGmbH/hush/internal/config"
)

func TestWebManifest(t *testing.T) {
	t.Parallel()

	srv, err := assetServer(t, viteFS(viteIndex), nil)
	if err != nil {
		t.Fatal(err)
	}
	res := get(srv, "/manifest.webmanifest")
	var m webManifest
	if err = json.Unmarshal(res.Body.Bytes(), &m); err != nil || res.Code != 200 {
		t.Fatalf("%d %v: %s", res.Code, err, res.Body)
	}
	if ct := res.Header().Get("Content-Type"); ct != "application/manifest+json" {
		t.Errorf("Content-Type %q", ct)
	}
	if m.Name != "Hush" || m.ID != "/" || m.StartURL != "/" || m.Display != "standalone" || m.ThemeColor != config.Default().Theme.PrimaryColor ||
		m.BackgroundColor != paperLight || len(m.Icons) != len(defaultIcons) {
		t.Errorf("default manifest %+v", m)
	}
	if cc := res.Header().Get("Cache-Control"); cc != ccRevalidate {
		t.Errorf("Cache-Control %q", cc)
	}

	// The instance's name, colors and icon (only that: Hush's would show the wrong brand).
	branded, err := assetServer(t, viteFS(viteIndex), func(c *config.Config) {
		c.Theme.AppName, c.Theme.PrimaryColor, c.Theme.Mode = "Vault", "#c2410c", "dark"
		c.Theme.FaviconURL = "https://cdn.example/brand/icon.svg?v=2"
	})
	if err != nil {
		t.Fatal(err)
	}
	m = webManifest{}
	if err := json.Unmarshal(get(branded, "/manifest.webmanifest").Body.Bytes(), &m); err != nil {
		t.Fatal(err)
	}
	want := []manifestIcon{{Src: "https://cdn.example/brand/icon.svg?v=2", Sizes: "any", Type: "image/svg+xml"}}
	if m.Name != "Vault" || m.ShortName != "Vault" || m.ThemeColor != "#c2410c" || m.BackgroundColor != paperDark ||
		len(m.Icons) != 1 || m.Icons[0] != want[0] {
		t.Errorf("branded manifest %+v", m)
	}
}

// The home screen icon follows theme.favicon_url (iOS doesn't read the manifest's icons).
func TestAppleTouchIcon(t *testing.T) {
	t.Parallel()

	index := strings.Replace(viteIndex, `<title>`, `<link rel="apple-touch-icon" href="/apple-touch-icon.png" /><title>`, 1)
	plain, err := assetServer(t, viteFS(index), nil)
	if err != nil {
		t.Fatal(err)
	}
	if b := get(plain, "/").Body.String(); !strings.Contains(b, `<link rel="apple-touch-icon" href="/apple-touch-icon.png" />`) {
		t.Errorf("default icon gone: %s", b)
	}
	branded, err := assetServer(t, viteFS(index), func(c *config.Config) { c.Theme.FaviconURL = "https://cdn.example/icon.png" })
	if err != nil {
		t.Fatal(err)
	}
	b := get(branded, "/").Body.String()
	if !strings.Contains(b, `<link rel="apple-touch-icon" href="https://cdn.example/icon.png">`) || strings.Contains(b, "/apple-touch-icon.png") {
		t.Errorf("branded icon: %s", b)
	}
}

// The worker's script: its own CSP (it only fetches from this origin), revalidated on
// every check, never immutable.
func TestServiceWorkerScript(t *testing.T) {
	t.Parallel()

	fsys := viteFS(viteIndex)
	fsys[swFile] = &fstest.MapFile{Data: []byte("self.addEventListener('fetch',()=>{});\n")}
	srv, err := assetServer(t, fsys, nil)
	if err != nil {
		t.Fatal(err)
	}
	res := get(srv, "/sw.js")
	h := res.Header()
	if res.Code != 200 || !strings.HasPrefix(h.Get("Content-Type"), "text/javascript") || h.Get("Content-Security-Policy") != swCSP ||
		h.Get("Cache-Control") != ccRevalidate || h.Get("Integrity-Policy") != "" {
		t.Errorf("%d %v", res.Code, h)
	}
	if b := res.Body.String(); !strings.HasPrefix(b, "self.addEventListener('fetch',()=>{});\n// offline.html, favicon.svg: ") {
		t.Errorf("script %q", b)
	}
	// Pages allow exactly the policy that registers it.
	if csp := get(srv, "/").Header().Get("Content-Security-Policy"); !strings.Contains(csp, "require-trusted-types-for 'script'; trusted-types hush-sw") {
		t.Errorf("page CSP %s", csp)
	}
}

func TestOfflinePage(t *testing.T) {
	t.Parallel()

	srv, err := assetServer(t, prerenderFS(t), func(c *config.Config) {
		c.Theme.AppName = "A&B"
		c.Auth.Enabled, c.Auth.Mock = true, true
		c.Auth.SessionKey = strings.Repeat("k", 32)
	})
	if err != nil {
		t.Fatal(err)
	}
	res := get(srv, "/offline.html")
	b, h := res.Body.String(), res.Header()
	for _, want := range []string{
		`<template id="hush-pr-en"><header class="topbar"><span>A&amp;B</span></header><main><h1>Offline en</h1><button data-reload="">Try</button></main></template>`,
		`<template id="hush-pr-de">`,
		`data-theme-switcher data-lang-switcher data-offline>boot()</script>`,
		`<style>p{margin:0}</style>`, // the stylesheets inline, as on every page
	} {
		if !strings.Contains(b, want) {
			t.Errorf("offline.html lacks %s:\n%s", want, b)
		}
	}
	// No app runs there: no bundle, no config; nothing per visitor.
	for _, not := range []string{"<script type=\"module\"", "modulepreload", "/assets/index-1.js", "hush-config", "hushpr"} {
		if strings.Contains(b, not) {
			t.Errorf("offline.html has %s:\n%s", not, b)
		}
	}
	// The default favicon, which the service worker has.
	if !strings.Contains(b, `<link rel="icon" href="/favicon.svg" type="image/svg+xml" />`) {
		t.Errorf("default favicon gone:\n%s", b)
	}
	if res.Code != 200 || h.Get("Content-Type") != "text/html; charset=utf-8" || h.Get("Cache-Control") != ccRevalidate ||
		h.Get("Cdn-Cache-Control") != "" || !strings.Contains(h.Get("Content-Security-Policy"), cspHash([]byte("boot()"))) {
		t.Errorf("%d %v", res.Code, h)
	}

	// An operator's favicon: the worker doesn't have it, so offline.html requests no icon.
	branded, err := assetServer(t, prerenderFS(t), func(c *config.Config) { c.Theme.FaviconURL = "https://cdn.example/icon.svg" })
	if err != nil {
		t.Fatal(err)
	}
	ob := get(branded, "/offline.html").Body.String()
	if strings.Count(ob, `rel="icon"`) != 1 || !strings.Contains(ob, `<link rel="icon" href="data:,">`) {
		t.Errorf("branded offline.html icons:\n%s", ob)
	}

	// What the worker caches besides its build changes with the config: so does its script, and
	// browsers install it again (with the new offline page).
	scripts := map[string]bool{}
	for _, name := range []string{"A", "B", "B"} {
		f := prerenderFS(t)
		f[swFile] = &fstest.MapFile{Data: []byte("worker();\n")}
		x, xErr := assetServer(t, f, func(c *config.Config) { c.Theme.AppName = name })
		if xErr != nil {
			t.Fatal(xErr)
		}
		scripts[get(x, "/sw.js").Body.String()] = true
	}
	if len(scripts) != 2 {
		t.Errorf("the worker's script doesn't follow the offline page: %v", scripts)
	}

	// A UI build without an offline view: no such page.
	fsys := prerenderFS(t)
	var doc map[string]any
	if err = json.Unmarshal(fsys[prerenderFile].Data, &doc); err != nil {
		t.Fatal(err)
	}
	delete(doc, "offline")
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	fsys[prerenderFile] = &fstest.MapFile{Data: raw}
	without, err := assetServer(t, fsys, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res := get(without, "/offline.html"); res.Code != 404 {
		t.Errorf("without an offline view: %d", res.Code)
	}
}
