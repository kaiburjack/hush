package server

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/url"
	"path"
	"strings"
)

// The installable app (README "Install as an app"): the web app manifest,
// built from the theme; the service worker (web/src/sw, built into
// dist/sw.js), served with its own CSP; and the offline page it shows when a
// page can't load for want of a connection (prerender.go). The worker stores
// only the UI build's files and that page: never a page, an API answer or
// anything else that could carry a secret, a request or a visitor's data.

const (
	swFile       = "sw.js"
	manifestFile = "manifest.webmanifest"
	offlineFile  = "offline.html"

	// swCSP is the service worker's own policy (a worker's fetches follow
	// its script's CSP, not a page's): it fetches from this origin only
	// (this build's files, the offline page, page loads) and loads no
	// script. Not minimalCSP: sandbox has no meaning for a worker.
	swCSP = "default-src 'none'; connect-src 'self'"

	// swPolicy is the Trusted Types policy that registers the worker
	// (web/src/lib/sw.ts): it turns exactly "/sw.js" into a script URL.
	swPolicy = "hush-sw"
)

// The UI's default colors (web/src/styles.css: --primary; --paper, light and dark).
const (
	defaultPrimary = "#0f6e6a"
	paperLight     = "#edf1f2"
	paperDark      = "#0f1519"
)

type manifestIcon struct {
	Src     string `json:"src"`
	Sizes   string `json:"sizes"`
	Type    string `json:"type,omitempty"`
	Purpose string `json:"purpose,omitempty"`
}

type webManifest struct {
	ID              string         `json:"id"`
	Name            string         `json:"name"`
	ShortName       string         `json:"short_name"`
	StartURL        string         `json:"start_url"`
	Scope           string         `json:"scope"`
	Display         string         `json:"display"`
	ThemeColor      string         `json:"theme_color"`
	BackgroundColor string         `json:"background_color"`
	Icons           []manifestIcon `json:"icons"`
}

// defaultIcons are web/public's (web/scripts/icons.mjs draws them from the favicon).
var defaultIcons = []manifestIcon{
	{Src: "/icon-192.png", Sizes: "192x192", Type: "image/png"},
	{Src: "/icon-512.png", Sizes: "512x512", Type: "image/png"},
	{Src: "/icon-maskable-512.png", Sizes: "512x512", Type: "image/png", Purpose: "maskable"},
	{Src: "/favicon.svg", Sizes: "any", Type: "image/svg+xml"},
}

// webManifestAsset is /manifest.webmanifest for this instance: its name,
// colors and icon. With theme.favicon_url that is the app's only icon (an SVG,
// or a PNG of at least 512 px, makes the app installable everywhere): Hush's
// own would show the wrong brand.
func (s *Server) webManifestAsset() (*staticAsset, error) {
	t := s.cfg.Theme
	m := webManifest{
		ID: "/", Name: t.AppName, ShortName: t.AppName, StartURL: "/", Scope: "/", Display: "standalone",
		ThemeColor: t.PrimaryColor, BackgroundColor: paperLight, Icons: defaultIcons,
	}
	if m.ThemeColor == "" {
		m.ThemeColor = defaultPrimary
	}
	if t.Mode == "dark" {
		m.BackgroundColor = paperDark
	}
	if t.FaviconURL != "" {
		icon := manifestIcon{Src: s.brandingURL(t.FaviconURL), Sizes: "any"}
		p := icon.Src
		if u, err := url.Parse(p); err == nil {
			p = u.Path
		}
		switch strings.ToLower(path.Ext(p)) {
		case ".svg":
			icon.Type = "image/svg+xml"
		case ".png":
			icon.Type = "image/png"
		}
		m.Icons = []manifestIcon{icon}
	}
	b, err := json.Marshal(m)
	if err != nil {
		return nil, err
	}
	return newStaticAsset(manifestFile, b), nil
}

// stampServiceWorker appends to the worker's script a hash of what it caches
// besides its build's files: offline.html (made from this config) and the
// favicon. The browser compares the script byte for byte on each page load,
// so a change to either (a new app name, colors, nav, favicon) is a new
// worker, which caches the new copies; the build's own files are named in
// the script already.
func (s *Server) stampServiceWorker() {
	sw := s.public[swFile]
	if sw == nil {
		return
	}
	h := sha256.New()
	if s.prerender != nil && s.prerender.offline != nil {
		h.Write(s.prerender.offline.raw)
	}
	if fav := s.public["favicon.svg"]; fav != nil {
		h.Write(fav.raw)
	}
	stamp := "// offline.html, favicon.svg: " + hex.EncodeToString(h.Sum(nil)[:12]) + "\n"
	s.public[swFile] = newStaticAsset(swFile, append(bytes.Clone(sw.raw), stamp...))
}
