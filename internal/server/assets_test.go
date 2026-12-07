package server

import (
	"bytes"
	"compress/gzip"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"io/fs"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/HBTGmbH/hush/internal/config"
	"github.com/HBTGmbH/hush/internal/store"
)

// viteIndex is index.html as Vite writes it (crossorigin on every tag).
const viteIndex = `<!doctype html>
<html lang="en">
  <head>
    <meta charset="UTF-8" />
    <link rel="icon" href="/favicon.svg" type="image/svg+xml" />
    <link rel="icon" href="/assets/icon-1.svg" />
    <title>Hush</title>
    <script type="module" crossorigin src="/assets/index-1.js"></script>
    <link rel="modulepreload" crossorigin href="/assets/chunk-1.js">
    <link rel="stylesheet" crossorigin href="/assets/index-1.css">
    <link rel="stylesheet" href="/assets/plain-1.css" />
  </head>
  <body><div id="root"></div></body>
</html>`

func viteFS(index string) fstest.MapFS {
	return fstest.MapFS{
		"index.html":         {Data: []byte(index)},
		"assets/index-1.js":  {Data: []byte(strings.Repeat("console.log('hush');\n", 300))},
		"assets/chunk-1.js":  {Data: []byte("export const x = 1;\n")},
		"assets/index-1.css": {Data: []byte(strings.Repeat("body{color:red}\n", 200))},
		"assets/plain-1.css": {Data: []byte("p{margin:0}")},
		"assets/icon-1.svg":  {Data: []byte("<svg/>")},
		// The passphrase word list: data the app fetch()es, not a tag.
		"assets/wordlist-1.txt": {Data: []byte("# attribution\n" + strings.Repeat("abacus\nabdomen\n", 200))},
		"favicon.svg":           {Data: []byte("<svg/>")},
	}
}

func assetServer(t *testing.T, fsys fstest.MapFS, mut func(*config.Config)) (*Server, error) {
	t.Helper()
	cfg := config.Default()
	cfg.Database.Driver = "memory"
	cfg.Files.Enabled = false
	if mut != nil {
		mut(&cfg)
	}
	return New(Options{Config: cfg, Store: store.NewMemory(), Static: fsys, BaseURL: "https://secrets.example.com"})
}

func sri(b []byte) string {
	sum := sha512.Sum384(b)
	return "sha384-" + base64.StdEncoding.EncodeToString(sum[:])
}

var tagRe = regexp.MustCompile(`<(?:script|link)[^>]*>`)

// tagFor returns the start tag in html that references name.
func tagFor(t *testing.T, html, name string) string {
	t.Helper()
	for _, tag := range tagRe.FindAllString(html, -1) {
		if strings.Contains(tag, name+`"`) {
			return tag
		}
	}
	t.Fatalf("no tag for %s in %s", name, html)
	return ""
}

func TestIndexSubresourceIntegrity(t *testing.T) {
	t.Parallel()

	fsys := viteFS(viteIndex)
	for _, base := range []string{"", "https://static.example.com/hush"} {
		srv, err := assetServer(t, fsys, func(c *config.Config) { c.HTTP.AssetsURL = base })
		if err != nil {
			t.Fatal(err)
		}
		html := get(srv, "/").Body.String()
		for _, name := range []string{"index-1.js", "chunk-1.js", "index-1.css", "plain-1.css"} {
			tag := tagFor(t, html, name)
			want := ` integrity="` + sri(fsys["assets/"+name].Data) + `"`
			if !strings.Contains(tag, want) || strings.Count(tag, "integrity=") != 1 {
				t.Errorf("base %q: %s lacks %s", base, tag, want)
			}
			if !strings.Contains(tag, `"`+base+`/assets/`+name+`"`) {
				t.Errorf("base %q: %s not loaded from the asset origin", base, tag)
			}
			cross := strings.Count(tag, "crossorigin")
			switch {
			case name == "plain-1.css" && base == "" && cross != 0:
				t.Errorf("crossorigin added without assets_url: %s", tag)
			case (name != "plain-1.css" || base != "") && cross != 1:
				t.Errorf("base %q: %s: want exactly one crossorigin", base, tag)
			}
			if strings.HasSuffix(tag, "/>") {
				t.Errorf("malformed tag %s", tag)
			}
		}
		// Icons are images: they stay on this origin, without integrity.
		if tag := tagFor(t, html, "icon-1.svg"); tag != `<link rel="icon" href="/assets/icon-1.svg" />` {
			t.Errorf("icon tag rewritten: %s", tag)
		}
		if !strings.Contains(html, `<meta name="hush-build" content="`+srv.buildID+`">`) || len(srv.buildID) != buildIDLen {
			t.Errorf("no build meta (%q) in %s", srv.buildID, html)
		}
	}
}

// An index that references an asset missing from the build fails startup;
// an existing integrity attribute is kept.
func TestIndexAssetErrors(t *testing.T) {
	t.Parallel()

	fsys := viteFS(strings.Replace(viteIndex, "/assets/index-1.css", "/assets/gone-1.css", 1))
	if _, err := assetServer(t, fsys, nil); err == nil || !strings.Contains(err.Error(), "/assets/gone-1.css, which is not in the build") {
		t.Fatalf("missing asset accepted: %v", err)
	}
	fsys = viteFS(strings.Replace(viteIndex, `crossorigin src="/assets/index-1.js"`, `src="/assets/index-1.js" integrity="sha384-x"`, 1))
	srv, err := assetServer(t, fsys, func(c *config.Config) { c.HTTP.AssetsURL = "https://static.example.com" })
	if err != nil {
		t.Fatal(err)
	}
	tag := tagFor(t, get(srv, "/").Body.String(), "index-1.js")
	if tag != `<script type="module" src="https://static.example.com/assets/index-1.js" integrity="sha384-x" crossorigin="anonymous">` {
		t.Errorf("tag %s", tag)
	}
}

// SRI hashes the decoded body: the precompressed (gzip) form of an asset
// still matches the integrity value in index.html.
func TestSRIMatchesCompressedAssets(t *testing.T) {
	t.Parallel()

	srv, err := assetServer(t, viteFS(viteIndex), nil)
	if err != nil {
		t.Fatal(err)
	}
	html := get(srv, "/", "Accept-Encoding", "identity").Body.String()
	for _, name := range []string{"index-1.js", "index-1.css"} {
		w := get(srv, "/assets/"+name, "Accept-Encoding", "gzip")
		if w.Header().Get("Content-Encoding") != "gzip" {
			t.Fatalf("%s not served compressed", name)
		}
		if body := gunzip(t, w.Body.Bytes()); !strings.Contains(tagFor(t, html, name), `integrity="`+sri(body)+`"`) {
			t.Errorf("%s: decoded body does not match the integrity value", name)
		}
	}
}

func TestAssetsCSPAndIntegrityPolicy(t *testing.T) {
	t.Parallel()

	for _, base := range []string{"", "https://static.example.com:8443/hush"} {
		srv, err := assetServer(t, viteFS(viteIndex), func(c *config.Config) { c.HTTP.AssetsURL = base })
		if err != nil {
			t.Fatal(err)
		}
		h := get(srv, "/").Header()
		csp := h.Get("Content-Security-Policy")
		script, style, connect := "script-src 'self';", "style-src 'self';", "connect-src 'self';"
		if base != "" {
			script, style = "script-src 'self' https://static.example.com:8443;", "style-src 'self' https://static.example.com:8443;"
			// The word list is fetched from the asset origin (CORS, with integrity).
			connect = "connect-src 'self' https://static.example.com:8443;"
		}
		if !strings.Contains(csp, script) || !strings.Contains(csp, style) || !strings.Contains(csp, connect) ||
			strings.Count(csp, "static.example.com") != 3*min(len(base), 1) ||
			!strings.Contains(csp, "require-trusted-types-for 'script'; trusted-types hush-sw") {
			t.Errorf("base %q: CSP %s", base, csp)
		}
		if h.Get("Integrity-Policy") != integrityPolicy {
			t.Errorf("page without Integrity-Policy: %v", h)
		}
		for _, p := range []string{"/api/config", "/assets/index-1.js", "/favicon.svg"} {
			if v := get(srv, p).Header().Get("Integrity-Policy"); v != "" {
				t.Errorf("%s: Integrity-Policy %q on a non-page", p, v)
			}
		}
	}
}

// Every API response (errors and 429s included) carries the build ID, the
// same as the page's meta tag and /api/config; pages and assets don't.
func TestBuildHeader(t *testing.T) {
	t.Parallel()

	e := newEnv(t, func(c *config.Config) {
		c.RateLimit.Enabled, c.RateLimit.PerMinute, c.RateLimit.Burst = true, 1, 1
		c.PublicURL, c.FrontendURL = "", ""
	})
	id := e.srv.buildID
	if len(id) != buildIDLen || id == buildID(nil) {
		t.Fatalf("build ID %q", id)
	}
	var cfg struct {
		Build string `json:"build"`
	}
	r := cacheFetch(t, e.ts.URL, "GET", "/api/config", "")
	if err := json.Unmarshal([]byte(r.body), &cfg); err != nil || cfg.Build != id || r.h.Get(buildHeader) != id {
		t.Fatalf("/api/config build %q header %q, want %q", cfg.Build, r.h.Get(buildHeader), id)
	}
	if r := cacheFetch(t, e.ts.URL, "GET", "/api/secrets/nope", ""); r.status != 404 || r.h.Get(buildHeader) != id {
		t.Errorf("404: %d %q", r.status, r.h.Get(buildHeader))
	}
	codes := map[int]bool{}
	for range 3 {
		r := cacheFetch(t, e.ts.URL, "POST", "/api/secrets", "")
		codes[r.status] = true
		if r.h.Get(buildHeader) != id {
			t.Errorf("POST %d without the build header", r.status)
		}
	}
	if !codes[http.StatusTooManyRequests] {
		t.Errorf("no 429 seen: %v", codes)
	}
	for _, p := range []string{"/", "/s/x", "/assets/app-1.js", "/livez"} {
		if v := cacheFetch(t, e.ts.URL, "GET", p, "").h.Get(buildHeader); v != "" {
			t.Errorf("%s carries %s %q", p, buildHeader, v)
		}
	}
	if !strings.Contains(corsExposeHeaders, buildHeader) {
		t.Errorf("CORS does not expose %s", buildHeader)
	}
	// Another bundle, another ID.
	fsys := viteFS(viteIndex)
	a, _ := assetServer(t, fsys, nil)
	fsys["assets/index-1.css"] = &fstest.MapFile{Data: []byte("b{}")}
	b, _ := assetServer(t, fsys, nil)
	if a.buildID == b.buildID {
		t.Error("build ID ignores asset content")
	}
}

func TestExportAssets(t *testing.T) {
	t.Parallel()

	fsys := viteFS(viteIndex)
	dir := filepath.Join(t.TempDir(), "out")
	m, err := ExportAssets(fsys, dir, "1.2.3")
	if err != nil {
		t.Fatal(err)
	}
	srv, err := assetServer(t, fsys, nil)
	if err != nil {
		t.Fatal(err)
	}
	if m.Version != "1.2.3" || m.Build != srv.buildID || len(m.Files) != 6 {
		t.Fatalf("manifest %+v", m)
	}
	out := os.DirFS(dir)
	for name, f := range fsys {
		got, rerr := fs.ReadFile(out, name)
		switch {
		case !strings.HasPrefix(name, "assets/"):
			if rerr == nil {
				t.Errorf("%s exported", name)
			}
		case rerr != nil || !bytes.Equal(got, f.Data) || m.Files[name] != sri(f.Data):
			t.Errorf("%s: %v, sri %q", name, rerr, m.Files[name])
		}
	}
	gz, err := fs.ReadFile(out, "assets/index-1.js.gz")
	if err != nil || !bytes.Equal(gunzip(t, gz), fsys["assets/index-1.js"].Data) {
		t.Fatalf("gzip sibling: %v", err)
	}
	// The word list (.txt) gets a gzip sibling for gzip_static too.
	gz, err = fs.ReadFile(out, "assets/wordlist-1.txt.gz")
	if err != nil || !bytes.Equal(gunzip(t, gz), fsys["assets/wordlist-1.txt"].Data) || m.Files["assets/wordlist-1.txt"] != sri(fsys["assets/wordlist-1.txt"].Data) {
		t.Fatalf("word list: gzip sibling %v, sri %q", err, m.Files["assets/wordlist-1.txt"])
	}
	if _, err := os.Stat(filepath.Join(dir, "assets", "chunk-1.js.gz")); err == nil {
		t.Error("gzip sibling for a file gzip doesn't shrink")
	}
	var onDisk AssetManifest
	b, _ := fs.ReadFile(out, "manifest.json")
	if err := json.Unmarshal(b, &onDisk); err != nil || onDisk.Build != m.Build || onDisk.Files["assets/index-1.css"] != m.Files["assets/index-1.css"] {
		t.Fatalf("manifest.json %s: %v", b, err)
	}
	// Again (and with another version's files around): fine. A gzip
	// sibling compressed differently but with the same content: fine.
	if err := os.WriteFile(filepath.Join(dir, "assets", "old-0.js"), []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	var other bytes.Buffer
	zw, _ := gzip.NewWriterLevel(&other, gzip.BestSpeed)
	_, _ = zw.Write(fsys["assets/index-1.js"].Data)
	_ = zw.Close()
	if err := os.WriteFile(filepath.Join(dir, "assets", "index-1.js.gz"), other.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ExportAssets(fsys, dir, "1.2.4"); err != nil {
		t.Fatalf("re-export: %v", err)
	}
	// Same name, other bytes: refused, nothing overwritten.
	if err := os.WriteFile(filepath.Join(dir, "assets", "index-1.css"), []byte("tampered"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ExportAssets(fsys, dir, "1.2.4"); err == nil || !strings.Contains(err.Error(), "index-1.css exists with different content") {
		t.Fatalf("conflict accepted: %v", err)
	}
	if b, _ := fs.ReadFile(out, "assets/index-1.css"); string(b) != "tampered" {
		t.Error("conflicting file overwritten")
	}
	if err := os.WriteFile(filepath.Join(dir, "assets", "index-1.js.gz"), []byte("not gzip"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ExportAssets(fsys, dir, "1.2.4"); err == nil || !strings.Contains(err.Error(), "index-1.js.gz exists") {
		t.Fatalf("corrupt gzip sibling accepted: %v", err)
	}
	// No assets, or an unusable directory: errors.
	if _, err := ExportAssets(fstest.MapFS{"index.html": {Data: []byte("x")}}, t.TempDir(), "1"); err == nil {
		t.Error("empty build exported")
	}
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ExportAssets(fsys, file, "1"); err == nil {
		t.Error("export into a regular file succeeded")
	}
}

// http.html_cache_control applies to ID-free pages; pages that may carry
// an ID get private, no-cache (no-store stays no-store); ETags still work.
func TestHTMLCacheControl(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct{ cc, idFree, idPage string }{
		{"no-cache", "no-cache", ccPrivate},
		{"public, max-age=60, stale-while-revalidate=300", "public, max-age=60, stale-while-revalidate=300", ccPrivate},
		{"public, s-maxage=600, max-age=0", "public, s-maxage=600, max-age=0", ccPrivate},
		{"no-store", "no-store", ccNoStore},
		{"", "no-cache", ccPrivate}, // unvalidated config: the default
	} {
		srv, err := assetServer(t, viteFS(viteIndex), func(c *config.Config) { c.HTTP.HTMLCacheControl = tc.cc })
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range []string{"/", "/index.html", "/help", "/dashboard", "/receipt"} {
			w := get(srv, p)
			if got := w.Header().Get("Cache-Control"); got != tc.idFree {
				t.Errorf("%q %s: %q, want %q", tc.cc, p, got, tc.idFree)
			}
			if w304 := get(srv, p, "If-None-Match", w.Header().Get("ETag")); w304.Code != http.StatusNotModified || w304.Header().Get("Cache-Control") != tc.idFree {
				t.Errorf("%q %s: revalidation %d %v", tc.cc, p, w304.Code, w304.Header())
			}
		}
		for _, p := range []string{"/s/abc", "/r/abc", "/inbox/abc", "/receipt/x", "/nope", "/help/"} {
			w := get(srv, p)
			if got := w.Header().Get("Cache-Control"); got != tc.idPage || w.Header().Get("CDN-Cache-Control") != ccNoStore {
				t.Errorf("%q %s: %v", tc.cc, p, w.Header())
			}
			if w304 := get(srv, p, "If-None-Match", w.Header().Get("ETag")); w304.Code != http.StatusNotModified || w304.Header().Get("Cache-Control") != tc.idPage {
				t.Errorf("%q %s: revalidation %d %v", tc.cc, p, w304.Code, w304.Header())
			}
		}
	}
}

// Shells that browsers or an edge may reuse without asking need assets_url
// for rolling updates: Hush warns at startup when it is missing.
func TestCacheWarnings(t *testing.T) {
	// Not parallel: replaces the default logger.
	old := slog.Default()
	defer slog.SetDefault(old)

	for _, tc := range []struct {
		name             string
		mut              func(*config.Config)
		browser, edgeHit bool
	}{
		{"default", func(*config.Config) {}, false, false},
		{"browser max-age", func(c *config.Config) { c.HTTP.HTMLCacheControl = "max-age=60" }, true, true},
		{"private max-age", func(c *config.Config) { c.HTTP.HTMLCacheControl = "private, max-age=60" }, true, false},
		{"swr", func(c *config.Config) { c.HTTP.HTMLCacheControl = "no-cache, stale-while-revalidate=60" }, false, false},
		{"s-maxage", func(c *config.Config) { c.HTTP.HTMLCacheControl = "public, s-maxage=60" }, false, true},
		{"cdn max age", func(c *config.Config) { c.HTTP.HTMLCDNMaxAge = config.Duration(60e9) }, false, true},
		{"with assets_url", func(c *config.Config) {
			c.HTTP.HTMLCacheControl, c.HTTP.HTMLCDNMaxAge, c.HTTP.AssetsURL = "max-age=60", config.Duration(60e9), "https://static.example.com"
		}, false, false},
	} {
		logs := &syncBuf{}
		slog.SetDefault(slog.New(slog.NewTextHandler(logs, nil)))
		if _, err := assetServer(t, viteFS(viteIndex), tc.mut); err != nil {
			t.Fatal(err)
		}
		logs.mu.Lock()
		out := logs.b.String()
		logs.mu.Unlock()
		if got := strings.Contains(out, "lets browsers reuse the HTML shell"); got != tc.browser {
			t.Errorf("%s: browser warning %v: %s", tc.name, got, out)
		}
		if got := strings.Contains(out, "lets an edge cache serve the HTML shell"); got != tc.edgeHit {
			t.Errorf("%s: edge warning %v: %s", tc.name, got, out)
		}
	}
}

// Hard rule: no response for a path that may carry a secret, request or
// inbox ID is ever storable by a shared cache, whatever the route, method,
// status (200, 304, redirects, errors, 429) or caching config: its
// Cache-Control is private or no-store, and CDN-Cache-Control and
// Surrogate-Control say no-store.
func TestIDPathsNeverSharedCacheable(t *testing.T) {
	t.Parallel()

	const id = "IDq7Zx9K2mN4pR"
	brandDir := t.TempDir()
	writeTestFile(t, filepath.Join(brandDir, "custom.css"), "body{color:teal}")
	configs := map[string]func(*config.Config){
		"default": func(*config.Config) {},
		"public html": func(c *config.Config) {
			c.HTTP.HTMLCacheControl = "public, max-age=600, s-maxage=3600, stale-while-revalidate=60, stale-if-error=600"
			c.HTTP.HTMLCDNMaxAge = config.Duration(3600e9)
			c.HTTP.AssetsURL = "https://static.example.com"
		},
		"mock auth, branding, rate limits": func(c *config.Config) {
			c.Addr, c.Auth.Enabled, c.Auth.Mock = "127.0.0.1:0", true, true
			c.Theme.AssetsDir, c.Theme.CustomCSS = brandDir, "custom.css"
			c.RateLimit.Enabled, c.RateLimit.PerMinute, c.RateLimit.Burst = true, 1, 1
			c.HTTP.HTMLCacheControl = "public, max-age=60"
		},
		"frontend_url": func(c *config.Config) {
			c.PublicURL, c.FrontendURL = "http://localhost:1", "http://localhost:5173"
			c.HTTP.HTMLCacheControl, c.HTTP.HTMLCDNMaxAge = "public, max-age=60", config.Duration(60e9)
		},
	}
	paths := []string{"/s/" + id, "/s/" + id + "/", "/r/" + id, "/inbox/" + id, "/" + id, "/x/" + id,
		"/index.html/" + id, "/help/" + id, "/receipt/" + id, "/assets/" + id + ".js", "/assets/../s/" + id,
		"/branding/" + id, "/branding/../s/" + id, "/favicon.svg/" + id, "/mock-oidc/" + id, "/auth/" + id,
		"/api/secrets/" + id, "/api/secrets/" + id + "/open", "/api/secrets/" + id + "/file", "/api/secrets/" + id + "/code",
		"/api/requests/" + id, "/api/requests/" + id + "/response", "/api/requests/" + id + "/key",
		"/api/me/secrets/" + id, "/api/me/requests/" + id, "/api/" + id, "/livez/" + id, "/metrics/" + id}
	methods := []string{"GET", "HEAD", "POST", "PUT", "DELETE", "OPTIONS"}
	for name, mut := range configs {
		e := newEnv(t, mut)
		etag := e.srv.indexA.etag
		for _, p := range paths {
			for _, m := range methods {
				for _, hdr := range [][]string{nil, {"If-None-Match", etag}, {"If-None-Match", "*"},
					{"Origin", "http://localhost:5173", "Access-Control-Request-Method", "PUT"}} {
					r := cacheFetch(t, e.ts.URL, m, p, "", hdr...)
					cc := strings.ToLower(r.h.Get("Cache-Control"))
					if !strings.Contains(cc, "private") && !strings.Contains(cc, "no-store") ||
						r.h.Get("CDN-Cache-Control") != ccNoStore || r.h.Get("Surrogate-Control") != ccNoStore {
						t.Errorf("%s: %s %s %v: %d shared-cacheable: Cache-Control %q, CDN %q, Surrogate %q",
							name, m, p, hdr, r.status, cc, r.h.Get("CDN-Cache-Control"), r.h.Get("Surrogate-Control"))
					}
				}
			}
		}
	}
}

// cacheGuard overrides whatever a handler set on an ID path.
func TestCacheGuardIDPath(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct{ set, want string }{
		{ccImmutable, ccPrivate}, {"public, s-maxage=60", ccPrivate}, {"", ccPrivate}, {ccNoStore, ccNoStore}, {ccAPI, ccAPI},
	} {
		for _, code := range []int{200, 304, 302, 404, 500} {
			rec := httptest.NewRecorder()
			g := &cacheGuard{ResponseWriter: rec, idPath: true}
			if tc.set != "" {
				g.Header().Set("Cache-Control", tc.set)
			}
			g.Header().Set("CDN-Cache-Control", "public, max-age=60")
			g.Header().Set("Surrogate-Control", "max-age=60")
			g.WriteHeader(code)
			h := rec.Header()
			want := tc.want
			if tc.set == "" && code >= 300 && code != 304 {
				want = ccNoStore
			}
			if h.Get("Cache-Control") != want || h.Get("CDN-Cache-Control") != ccNoStore || h.Get("Surrogate-Control") != ccNoStore {
				t.Errorf("%q %d: %v", tc.set, code, h)
			}
		}
	}
}

// The word list is served as UTF-8 text (explicitly: the FROM scratch image
// has no mime.types), compressed when the client accepts gzip, and its
// decoded body matches the SRI value the bundle carries.
func TestWordlistAssetServed(t *testing.T) {
	t.Parallel()
	fsys := viteFS(viteIndex)
	srv, err := assetServer(t, fsys, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, enc := range []string{"identity", "gzip"} {
		w := get(srv, "/assets/wordlist-1.txt", "Accept-Encoding", enc)
		body := w.Body.Bytes()
		if enc == "gzip" {
			if w.Header().Get("Content-Encoding") != "gzip" {
				t.Fatal("word list not served compressed")
			}
			body = gunzip(t, body)
		}
		if w.Code != 200 || w.Header().Get("Content-Type") != "text/plain; charset=utf-8" || w.Header().Get("X-Content-Type-Options") != "nosniff" ||
			!bytes.Equal(body, fsys["assets/wordlist-1.txt"].Data) || srv.assets["assets/wordlist-1.txt"].sri != sri(body) {
			t.Errorf("%s: %d %v", enc, w.Code, w.Header())
		}
	}
}
