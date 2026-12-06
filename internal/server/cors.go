package server

import (
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/HBTGmbH/hush/internal/config"
)

// Cross-origin UI (docs/DESIGN.md "Cross-origin UI"): with frontend_url
// and/or http.cors.allowed_origins, the listed origins may call /api/ and
// /auth/ with credentials. Everything else about cross-origin requests is
// unchanged: unlisted origins get no CORS headers (so a browser never lets
// them send X-Hush-Client, read a response, or pass a preflight), and their
// requests are still stripped of cookies (auth.foreign).
const (
	// corsAllowMethods: every method the API routes use.
	corsAllowMethods = "GET, HEAD, POST, PUT, DELETE"
	// corsAllowHeaders: the request headers the web UI sends that are not
	// CORS-safelisted (Accept is). Not Authorization: API tokens are for
	// machine clients, never for browsers.
	corsAllowHeaders = "Content-Type, X-Hush-Client, X-Upload-Token, X-Download-Token, X-Receipt-Token, X-Request-Token, X-Reply-Token, X-Request-ID"
	// corsExposeHeaders: response headers the UI reads besides the
	// safelisted ones (Content-Type, Content-Length, Cache-Control, ...).
	corsExposeHeaders = "Retry-After, X-Request-ID, X-Hush-Revocation, " + buildHeader
	// corsMaxAge: browsers cache a preflight this long (Chromium caps it at
	// 2h). Short, so a removed origin stops passing preflights soon; requests
	// from it are stripped of cookies at once anyway.
	corsMaxAge = 10 * time.Minute
)

// corsPath: the API and auth endpoints; pages, assets and probes are never
// cross-origin resources.
func corsPath(p string) bool {
	return strings.HasPrefix(p, "/api/") || strings.HasPrefix(p, "/auth/")
}

// cors answers preflights from listed origins and adds the credentialed
// CORS headers (Access-Control-Allow-Origin: <that origin>, never "*") to
// their API responses, error and 429 responses included (set before the
// handlers run). Without listed origins it is a no-op.
func (s *Server) cors(next http.Handler) http.Handler {
	origins := s.cfg.CORSOrigins()
	if len(origins) == 0 {
		return next
	}
	listed := make(map[string]bool, len(origins))
	for _, o := range origins {
		listed[o] = true
	}
	one := func(v string) []string { return []string{v}[:1:1] }
	credV, methodsV, headersV, exposeV := one("true"), one(corsAllowMethods), one(corsAllowHeaders), one(corsExposeHeaders)
	maxAgeV := one(strconv.Itoa(int(corsMaxAge / time.Second)))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !corsPath(r.URL.Path) {
			next.ServeHTTP(w, r)
			return
		}
		h := w.Header()
		// The response differs by Origin (API responses are no-store, but a
		// cache must still never mix them up).
		h.Add("Vary", "Origin")
		origin := r.Header.Get("Origin")
		// Exact match: browsers serialise Origin as scheme://host[:port],
		// lower case without a default port, as config normalises the list.
		ok := origin != "" && listed[origin]
		if r.Method == http.MethodOptions && r.Header.Get("Access-Control-Request-Method") != "" {
			h.Add("Vary", "Access-Control-Request-Method, Access-Control-Request-Headers")
			if !ok {
				// No CORS headers: the browser refuses the real request.
				apiError(w, http.StatusForbidden, "forbidden", "origin not allowed")
				return
			}
			h["Access-Control-Allow-Origin"] = one(origin)
			h["Access-Control-Allow-Credentials"] = credV
			h["Access-Control-Allow-Methods"] = methodsV
			h["Access-Control-Allow-Headers"] = headersV
			h["Access-Control-Max-Age"] = maxAgeV
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if ok {
			h["Access-Control-Allow-Origin"] = one(origin)
			h["Access-Control-Allow-Credentials"] = credV
			h["Access-Control-Expose-Headers"] = exposeV
		}
		next.ServeHTTP(w, r)
	})
}

// apiURL makes a path on this server absolute (public_url + path) when UIs
// on other origins read it from /api/config; otherwise it stays as is.
func (s *Server) apiURL(u string) string {
	if len(s.cfg.CORSOrigins()) == 0 || s.baseURL == "" || !strings.HasPrefix(u, "/") || strings.HasPrefix(u, "//") {
		return u
	}
	return s.baseURL + u
}

// toFrontend redirects a page of the embedded UI to the same path on
// frontend_url (and reports whether it did). The fragment of a share link
// (/s/<id>#key) never reaches the server, and browsers carry it over to a
// Location without one, so old links keep working. The target is always
// frontend_url's origin plus our own path: never an open redirect.
func (s *Server) toFrontend(w http.ResponseWriter, r *http.Request) bool {
	if s.cfg.FrontendURL == "" {
		return false
	}
	target := s.cfg.FrontendURL + r.URL.EscapedPath()
	if r.URL.RawQuery != "" {
		target += "?" + r.URL.RawQuery
	}
	w.Header().Set("Cache-Control", ccNoStore)
	http.Redirect(w, r, target, http.StatusFound) //nolint:gosec // G710: the host is always frontend_url's (operator config); only our own request path and query follow it
	return true
}

// configWarnings logs startup warnings about the cross-origin UI and the
// file sweep.
func (s *Server) configWarnings() {
	c := s.cfg
	s.cacheWarnings()
	if site := c.CrossSiteOrigin(); site != "" {
		slog.Warn("a listed UI origin is cross-site to public_url: the session cookie is SameSite=None. "+
			"Browsers that block or partition third-party cookies (Safari, Firefox, Chrome with third-party cookies off) "+
			"will not keep that UI signed in, and SameSite no longer helps against cross-site requests "+
			"(the X-Hush-Client and Origin checks still do). Prefer a UI on the same site as the API (e.g. ui.example.com and api.example.com)",
			"origin", site, "public_url", c.PublicURL)
	}
	if !c.Files.Enabled || c.Files.Sweep {
		return
	}
	days := config.LifecycleDays(c.Limits.MaxExpiry.D())
	if c.Files.Driver == "disk" {
		slog.Warn("files.sweep is off with the disk driver: files whose delete failed (an outage, a crash mid-upload) are never removed, "+
			"and nothing else expires files on disk. Turn it on, or delete files in files.dir older than the given age yourself",
			"dir", c.Files.Dir, "older_than_days", days)
		return
	}
	slog.Info("files.sweep is off: an S3 lifecycle rule must delete objects under files.s3.prefix older than the given age (README \"S3 lifecycle rules\")",
		"expire_after_days", days)
}

// cacheWarnings: a shell that browsers or an edge reuse without asking
// Hush names asset files that only instances of its own version have.
// During a rolling update such a page may reach an instance of another
// version and find its /assets/ missing (a blank page), unless
// http.assets_url hosts every version's files.
func (s *Server) cacheWarnings() {
	c := s.cfg.HTTP
	cc, err := config.ParseCacheControl(c.HTMLCacheControl)
	if c.AssetsURL != "" || s.static == nil || s.cfg.FrontendURL != "" || err != nil {
		return
	}
	if cc.BrowserReuse() {
		slog.Warn("http.html_cache_control lets browsers reuse the HTML shell without asking (max-age or stale-while-revalidate) "+
			"but http.assets_url is unset: during a rolling update a reused page may reach an instance of another version "+
			"and miss its /assets/ files. Set http.assets_url (README \"Zero-downtime updates and asset hosting\") or use no-cache",
			"html_cache_control", cc.String())
	}
	if c.HTMLCDNMaxAge.D() > 0 || cc.SharedReuse() {
		slog.Warn("http.html_cdn_max_age or http.html_cache_control lets an edge cache serve the HTML shell without asking, "+
			"but http.assets_url is unset: during and after a rolling update the edge may serve a shell whose /assets/ files "+
			"some instances no longer have. Set http.assets_url (README \"Zero-downtime updates and asset hosting\")",
			"html_cdn_max_age", c.HTMLCDNMaxAge.D().String(), "html_cache_control", cc.String())
	}
}
