package server

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io/fs"
	"log/slog"
	"net/http"
	"path"
	"regexp"
	"strconv"
	"strings"
	"sync"

	"github.com/HBTGmbH/hush/internal/auth"
	"github.com/HBTGmbH/hush/internal/config"
)

// Prerendered first views (web/src/prerender/render.tsx): the UI build
// writes each route's top bar and page heading, in every language, to
// dist/prerender.json, as templates with conditions on the config and
// placeholders for the instance's values. At startup they are completed for
// this config and put into index.html as one <template> per language, with
// the boot script (web/src/boot/inline.ts, allowed by its hash) that shows
// the visitor's language before the first paint. The page's largest text is
// then on screen as soon as the HTML and CSS are, not after the bundle and
// /api/config; the app's first render draws the same view over it.
//
// The page also carries what the first render needs, so that nothing else
// is waited for: the bundle's stylesheet inline (no request before the first
// paint; allowed by its hash) and the /api/config document for the visitor
// (the app renders as soon as the bundle runs).
//
// Signed-out visitors get a page computed at startup (unless it names the
// path, as the sign-in link's return path on a secret's page does); signed-in
// ones get theirs rendered per request (it names them), never cached by
// shared caches.
//
// The file also has the offline page's view (pwa.go): offline.html is made
// from it at startup like a signed-out page, without the bundle.

const prerenderFile = "prerender.json"

// prerenderDoc is prerender.json (format version 1).
type prerenderDoc struct {
	V      int               `json:"v"`
	Flags  []string          `json:"flags"`
	Tokens map[string]string `json:"tokens"`
	Langs  []string          `json:"langs"`
	Routes []struct {
		Pattern string            `json:"pattern"`
		Views   map[string]string `json:"views"`
	} `json:"routes"`
	// Offline is offline.html's view by language (optional).
	Offline map[string]string `json:"offline"`
	Script  string            `json:"script"`
}

// prerenderFlags are the conditions this server evaluates (render.tsx FLAGS).
var prerenderFlags = map[string]bool{"readOnly": true, "requests": true, "receipts": true, "helpPage": true,
	"auth": true, "user": true, "requireForCreate": true, "logo": true, "hideAppName": true}

// prerenderTokens are the placeholders this server fills in (render.tsx TOKENS).
var prerenderTokens = []string{"appName", "logoUrl", "loginUrl", "next", "email"}

type prLit struct {
	flag string
	neg  bool
}

type prBranch struct {
	when []prLit // all must hold; none: always
	html string
}

// prPart is literal HTML, or a conditional block (the first branch that
// holds is kept).
type prPart struct {
	html     string
	branches []prBranch
}

type prTemplate []prPart

var prMarkerRe = regexp.MustCompile(`<!--hush:(if|elif|else|end)((?: !?[A-Za-z]+)*)-->`)

func parsePrTemplate(s string) (prTemplate, error) {
	var t prTemplate
	var block *prPart
	last := 0
	for _, m := range prMarkerRe.FindAllStringSubmatchIndex(s, -1) {
		text := s[last:m[0]]
		last = m[1]
		kind, cond := s[m[2]:m[3]], s[m[4]:m[5]]
		if block == nil {
			t = append(t, prPart{html: text})
		} else {
			block.branches[len(block.branches)-1].html = text
		}
		var when []prLit
		for _, f := range strings.Fields(cond) {
			l := prLit{flag: strings.TrimPrefix(f, "!"), neg: strings.HasPrefix(f, "!")}
			if !prerenderFlags[l.flag] {
				return nil, fmt.Errorf("unknown flag %q", l.flag)
			}
			when = append(when, l)
		}
		switch {
		case kind == "if" && block == nil:
			block = &prPart{branches: []prBranch{{when: when}}}
		case (kind == "elif" || kind == "else") && block != nil && (kind == "elif") == (len(when) > 0):
			if b := block.branches[len(block.branches)-1]; len(b.when) == 0 {
				return nil, errors.New("a branch after <!--hush:else-->")
			}
			block.branches = append(block.branches, prBranch{when: when})
		case kind == "end" && block != nil && len(when) == 0:
			t = append(t, *block)
			block = nil
		default:
			return nil, fmt.Errorf("misplaced <!--hush:%s%s-->", kind, cond)
		}
	}
	if block != nil {
		return nil, errors.New("<!--hush:if--> without <!--hush:end-->")
	}
	return append(t, prPart{html: s[last:]}), nil
}

func (t prTemplate) eval(flags map[string]bool) string {
	var b strings.Builder
	for _, p := range t {
		if p.branches == nil {
			b.WriteString(p.html)
			continue
		}
	branches:
		for _, br := range p.branches {
			for _, l := range br.when {
				if flags[l.flag] == l.neg {
					continue branches
				}
			}
			b.WriteString(br.html)
			break
		}
	}
	return b.String()
}

type prRoute struct {
	segs []string // literal or ":param" segments; nil: any path ("*")
	// path is the route's one path when it has no parameters ("" otherwise).
	path  string
	views map[string]prTemplate
	// anon is the signed-out page, computed at startup: for any path of the
	// route (anonAnyPath), or only for path.
	anon        *staticAsset
	anonAnyPath bool
}

func (rt *prRoute) matches(parts []string) bool {
	if rt.segs == nil {
		return true
	}
	if len(parts) != len(rt.segs) {
		return false
	}
	for i, p := range rt.segs {
		if !strings.HasPrefix(p, ":") && !strings.EqualFold(p, parts[i]) {
			return false
		}
	}
	return true
}

type prerendered struct {
	routes []*prRoute
	langs  []string
	tokens map[string]string // name → placeholder
	// head is index.html up to and including the root element (the bundle's
	// stylesheet inline), tail the rest; script is the boot script element.
	head, tail, script []byte
	// scriptCSP is the boot script's CSP source ('sha256-…'), styleCSP the
	// inlined stylesheets'.
	scriptCSP string
	styleCSP  []string
	// offline is offline.html (nil: the UI build has no offline view).
	offline *staticAsset
}

// loadPrerender reads prerender.json and completes the views for this
// server's config. No file (a UI built without it): nil, the plain shell. A
// file this server can't use is an error: the binary and its UI are built
// together, so it means a broken build.
func (s *Server) loadPrerender(static fs.FS, index []byte) (*prerendered, error) {
	raw, err := fs.ReadFile(static, prerenderFile)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var doc prerenderDoc
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("%s: %w", prerenderFile, err)
	}
	if doc.V != 1 {
		return nil, fmt.Errorf("%s: format version %d, want 1", prerenderFile, doc.V)
	}
	for _, f := range doc.Flags {
		if !prerenderFlags[f] {
			return nil, fmt.Errorf("%s: unknown flag %q", prerenderFile, f)
		}
	}
	for _, k := range prerenderTokens {
		if len(doc.Tokens[k]) < 8 {
			return nil, fmt.Errorf("%s: no placeholder for %s", prerenderFile, k)
		}
	}
	const rootEl = `<div id="root"></div>`
	at := bytes.Index(index, []byte(rootEl))
	if at < 0 || bytes.Count(index, []byte(rootEl)) != 1 || doc.Script == "" || len(doc.Langs) == 0 {
		return nil, fmt.Errorf("%s: index.html needs exactly one %s, and a boot script and languages", prerenderFile, rootEl)
	}
	if strings.Contains(strings.ToLower(doc.Script), "</script") {
		return nil, fmt.Errorf("%s: the boot script contains </script", prerenderFile)
	}
	p := &prerendered{langs: doc.Langs, tokens: doc.Tokens, tail: index[at+len(rootEl):]}
	p.head, p.styleCSP = s.inlineStylesheets(index[:at+len(rootEl)])
	p.scriptCSP = cspHash([]byte(doc.Script))
	p.script = []byte(s.bootScriptTag(doc.Script, false))

	catchAll := false
	for _, r := range doc.Routes {
		rt := &prRoute{views: map[string]prTemplate{}}
		switch {
		case r.Pattern == "*":
			catchAll = true
		case strings.HasPrefix(r.Pattern, "/"):
			rt.segs = strings.FieldsFunc(r.Pattern, func(c rune) bool { return c == '/' })
			if !strings.Contains(r.Pattern, ":") {
				rt.path = r.Pattern
			}
			if rt.segs == nil {
				rt.segs = []string{}
			}
		default:
			return nil, fmt.Errorf("%s: route %q", prerenderFile, r.Pattern)
		}
		for _, l := range doc.Langs {
			t, err := parsePrTemplate(r.Views[l])
			if err != nil {
				return nil, fmt.Errorf("%s: route %s (%s): %w", prerenderFile, r.Pattern, l, err)
			}
			rt.views[l] = t
		}
		p.routes = append(p.routes, rt)
	}
	if !catchAll {
		return nil, fmt.Errorf("%s: no catch-all route", prerenderFile)
	}
	// Signed-out pages, once: those that name the path only for routes with one path.
	for _, rt := range p.routes {
		page := s.prerenderPage(p, rt, nil, "")
		switch {
		case !bytes.Contains(page, []byte(p.tokens["next"])):
			rt.anonAnyPath = true
		case rt.path != "":
			page = s.prerenderPage(p, rt, nil, rt.path)
		default:
			continue
		}
		rt.anon = newStaticAsset("index.html", page)
		rt.anon.ctype = "text/html; charset=utf-8"
	}
	if len(doc.Offline) > 0 {
		views := map[string]prTemplate{}
		for _, l := range doc.Langs {
			t, err := parsePrTemplate(doc.Offline[l])
			if err != nil {
				return nil, fmt.Errorf("%s: offline (%s): %w", prerenderFile, l, err)
			}
			views[l] = t
		}
		p.offline = newStaticAsset(offlineFile, s.offlinePage(p, views, doc.Script))
	}
	return p, nil
}

var (
	externalScriptRe = regexp.MustCompile(`(?is)<script\b[^>]*\bsrc\s*=[^>]*>\s*</script>`)
	modulePreloadRe  = regexp.MustCompile(`(?is)<link\b[^>]*\brel\s*=\s*"modulepreload"[^>]*>`)
	iconLinkRe       = regexp.MustCompile(`(?is)<link\b[^>]*\brel\s*=\s*"icon"[^>]*>`)
)

// offlinePage is offline.html: the page without the bundle (no app runs
// there, and none could load), the offline view in every language as a
// signed-out visitor would see it, and the boot script, which shows it and
// makes its button reload the page. Nothing on it needs the network: the
// service worker has the default favicon; an operator's (theme.favicon_url)
// gives way to an empty icon.
func (s *Server) offlinePage(p *prerendered, views map[string]prTemplate, script string) []byte {
	strip := func(b []byte) []byte { return modulePreloadRe.ReplaceAll(externalScriptRe.ReplaceAll(b, nil), nil) }
	head := strip(p.head)
	if s.cfg.Theme.FaviconURL != "" {
		first := true
		head = iconLinkRe.ReplaceAllFunc(head, func([]byte) []byte {
			if !first {
				return nil
			}
			first = false
			return []byte(`<link rel="icon" href="data:,">`)
		})
	}
	flags, r := s.prerenderFlags(nil), s.prerenderReplacer(p, nil, "")
	var b bytes.Buffer
	b.Write(head)
	for _, l := range p.langs {
		b.WriteString(`<template id="hush-pr-` + l + `">`)
		_, _ = r.WriteString(&b, views[l].eval(flags)) // a bytes.Buffer never fails
		b.WriteString(`</template>`)
	}
	b.WriteString(s.bootScriptTag(script, true))
	b.Write(strip(p.tail))
	return b.Bytes()
}

func cspHash(b []byte) string {
	sum := sha256.Sum256(b)
	return "'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'"
}

var stylesheetLinkRe = regexp.MustCompile(`(?is)<link\b[^>]*\brel\s*=\s*"stylesheet"[^>]*>`)

// inlineStylesheets replaces the links to the bundle's stylesheets (by now
// with integrity, maybe on http.assets_url) with the stylesheets themselves,
// and returns their CSP sources. One that refers to other files (url(),
// @import: relative to the stylesheet) or can't be inlined stays a link, as
// do the operator's (theme.custom_css).
func (s *Server) inlineStylesheets(b []byte) ([]byte, []string) {
	var hashes []string
	out := stylesheetLinkRe.ReplaceAllFunc(b, func(tag []byte) []byte {
		m := hrefRe.FindSubmatch(tag)
		integrity := string(integrityOf(tag))
		if m == nil || integrity == "" {
			return tag
		}
		// The bundle's file this tag loads (rewriteAssetTags made it name its
		// integrity, wherever it is loaded from).
		var a *staticAsset
		for name, x := range s.assets {
			if x.sri == integrity && path.Ext(name) == ".css" && bytes.HasSuffix(m[1], []byte("/"+name)) {
				a = x
			}
		}
		if a == nil {
			return tag
		}
		low := bytes.ToLower(a.raw)
		if bytes.Contains(low, []byte("</style")) || bytes.Contains(low, []byte("url(")) || bytes.Contains(low, []byte("@import")) {
			return tag
		}
		hashes = append(hashes, cspHash(a.raw))
		return append(append([]byte("<style>"), a.raw...), "</style>"...)
	})
	return out, hashes
}

var (
	hrefRe      = regexp.MustCompile(`(?is)\shref\s*=\s*"([^"]*)"`)
	integrityRe = regexp.MustCompile(`(?is)\sintegrity\s*=\s*"([^"]*)"`)
)

func integrityOf(tag []byte) []byte {
	if m := integrityRe.FindSubmatch(tag); m != nil {
		return m[1]
	}
	return nil
}

// bootScriptTag is the boot script with this instance's theme settings,
// which it reads from its own data attributes (the CSP hash covers only the
// script's text, so it is the same for every instance); offline: on
// offline.html.
func (s *Server) bootScriptTag(script string, offline bool) string {
	t, ui := s.cfg.Theme, s.cfg.UI
	var b strings.Builder
	b.WriteString("<script")
	if t.Mode == "light" || t.Mode == "dark" {
		b.WriteString(` data-mode="` + t.Mode + `"`)
	}
	if t.PrimaryColor != "" {
		b.WriteString(` data-primary="` + htmlEscape(t.PrimaryColor) + `"`)
	}
	if t.AccentColor != "" {
		b.WriteString(` data-accent="` + htmlEscape(t.AccentColor) + `"`)
	}
	if ui.ThemeSwitcher {
		b.WriteString(" data-theme-switcher")
	}
	if ui.LanguageSwitcher {
		b.WriteString(" data-lang-switcher")
	}
	if offline {
		b.WriteString(" data-offline")
	}
	b.WriteString(">" + script + "</script>")
	return b.String()
}

// prerenderPage is rt's page for user (nil: signed out). path is the page's
// path (escaped, as the browser has it) for the sign-in link's return path;
// "" leaves the placeholder.
func (s *Server) prerenderPage(p *prerendered, rt *prRoute, user *auth.User, path string) []byte {
	flags, r := s.prerenderFlags(user), s.prerenderReplacer(p, user, path)
	var b bytes.Buffer
	b.Grow(len(p.head) + len(p.tail) + len(p.script) + 12<<10)
	b.Write(p.head)
	for _, l := range p.langs {
		b.WriteString(`<template id="hush-pr-` + l + `">`)
		_, _ = r.WriteString(&b, rt.views[l].eval(flags)) // a bytes.Buffer never fails
		b.WriteString(`</template>`)
	}
	// The app's config (web/src/api.ts embeddedConfig): a data block, not a
	// script (no CSP source needed); JSON's HTML escaping keeps "</script"
	// out of it.
	b.WriteString(`<script type="application/json" id="hush-config">`)
	if user != nil {
		b.Write(bytes.TrimSpace(configJSON(s.configDoc(user, user))))
	} else {
		b.Write(bytes.TrimSpace(s.anonConfigJSON()))
	}
	b.WriteString(`</script>`)
	b.Write(p.script)
	b.Write(p.tail)
	return b.Bytes()
}

// prerenderFlags are the templates' conditions for user (nil: signed out).
func (s *Server) prerenderFlags(user *auth.User) map[string]bool {
	c := s.cfg
	return map[string]bool{
		"readOnly": c.ReadOnly, "requests": c.Requests.Enabled, "receipts": c.Receipts.Enabled,
		"helpPage": c.UI.HelpPage, "auth": c.Auth.Enabled, "user": c.Auth.Enabled && user != nil,
		"requireForCreate": c.Auth.Enabled && (c.Auth.RequireForCreate || c.Auth.RequireForAll),
		"logo":             s.logoURL() != "", "hideAppName": c.UI.HideAppName,
	}
}

// prerenderReplacer fills in the placeholders: the values /api/config gives
// the app (configDoc), so its first render matches. path "" leaves the
// sign-in link's return path, a nil user the email.
func (s *Server) prerenderReplacer(p *prerendered, user *auth.User, path string) *strings.Replacer {
	c := s.cfg
	repl := []string{
		p.tokens["appName"], htmlEscape(c.Theme.AppName),
		p.tokens["logoUrl"], htmlEscape(s.logoURL()),
		p.tokens["loginUrl"], htmlEscape(s.apiURL("/auth/login")),
	}
	if path != "" {
		// encodeURIComponent leaves only A-Z a-z 0-9 - _ . ! ~ * ' ( ) and
		// %XX, safe in the double-quoted href it goes into; escaping its '
		// too keeps it safe in any attribute.
		repl = append(repl, p.tokens["next"], html.EscapeString(encodeURIComponent(path)))
	}
	if user != nil {
		repl = append(repl, p.tokens["email"], htmlEscape(user.Email))
	}
	return strings.NewReplacer(repl...)
}

// logoURL is /api/config's logoUrl ("" without a logo).
func (s *Server) logoURL() string {
	return s.apiURL(s.brandingURL(s.cfg.Theme.LogoURL))
}

// prerenderCacheWarning: with accounts, prerendered pages depend on the
// session, so the settings that let shared caches store pages don't apply.
func (s *Server) prerenderCacheWarning() {
	c := s.cfg.HTTP
	if s.prerender == nil || !s.cfg.Auth.Enabled {
		return
	}
	cc, err := config.ParseCacheControl(c.HTMLCacheControl)
	if c.HTMLCDNMaxAge.D() > 0 || err == nil && cc.SharedReuse() {
		slog.Warn("with accounts (auth.enabled) the pages depend on the session (signed-in top bar and config), so no shared cache "+
			"may store them: http.html_cdn_max_age and a shared http.html_cache_control don't apply to them (they are private)",
			"html_cdn_max_age", c.HTMLCDNMaxAge.D().String(), "html_cache_control", c.HTMLCacheControl)
	}
}

// servePrerendered writes the page for r. Signed-out visitors get the page
// computed at startup where there is one; anything else is rendered now.
// It reports false when the shell should be served instead.
func (s *Server) servePrerendered(w http.ResponseWriter, r *http.Request, cc string, cdn bool) bool {
	p := s.prerender
	if p == nil {
		return false
	}
	escaped := r.URL.EscapedPath()
	parts := strings.FieldsFunc(escaped, func(c rune) bool { return c == '/' })
	var rt *prRoute
	for _, x := range p.routes {
		if x.matches(parts) {
			rt = x
			break
		}
	}
	if rt == nil {
		return false
	}
	h := w.Header()
	if s.cfg.Auth.Enabled {
		// With accounts the page depends on the session cookie (and on how
		// the browser asked: PageUser), so no shared cache may store it. Vary
		// alone wouldn't do: many CDNs ignore it (but for Accept-Encoding). It
		// still tells the browser's own cache.
		h.Add("Vary", "Cookie")
		h["Cdn-Cache-Control"] = noStoreV
		h["Surrogate-Control"] = noStoreV
		cdn = false
		if !strings.Contains(cc, "no-store") {
			cc = ccPrivate
		}
	}
	user := s.auth.PageUser(r)
	if user == nil && rt.anon != nil && (rt.anonAnyPath || escaped == rt.path) {
		h.Set("Cache-Control", cc)
		if cdn {
			s.htmlCDNHeaders(h)
		}
		rt.anon.serve(w, r, "index.html")
		return true
	}
	if cdn {
		s.htmlCDNHeaders(h)
	}
	h.Set("Cache-Control", cc)
	serveHTMLNow(w, r, s.prerenderPage(p, rt, user, escaped))
	return true
}

var gzipWriters = sync.Pool{New: func() any {
	zw, _ := gzip.NewWriterLevel(nil, gzip.DefaultCompression) // a valid level: never fails
	return zw
}}

// serveHTMLNow writes a page rendered for this request (gzipped when the
// client accepts it). No ETag: the next request renders it again.
func serveHTMLNow(w http.ResponseWriter, r *http.Request, page []byte) {
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Add("Vary", "Accept-Encoding")
	body := page
	if acceptsGzip(r.Header.Get("Accept-Encoding")) {
		var b bytes.Buffer
		zw, ok := gzipWriters.Get().(*gzip.Writer)
		if !ok {
			zw = gzip.NewWriter(nil)
		}
		zw.Reset(&b)
		_, err := zw.Write(page)
		if err == nil {
			err = zw.Close()
		}
		gzipWriters.Put(zw)
		if err == nil {
			body = b.Bytes()
			h.Set("Content-Encoding", "gzip")
		}
	}
	h.Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(body) // a failed write means the client is gone
	}
}

// encodeURIComponent is JavaScript's: everything but A-Z a-z 0-9 - _ . ! ~ * ' ( )
// percent-encoded (UTF-8), as the app writes the sign-in link's return path.
func encodeURIComponent(s string) string {
	const hex = "0123456789ABCDEF"
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || strings.IndexByte("-_.!~*'()", c) >= 0 {
			b.WriteByte(c)
			continue
		}
		b.WriteByte('%')
		b.WriteByte(hex[c>>4])
		b.WriteByte(hex[c&15])
	}
	return b.String()
}
