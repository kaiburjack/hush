package server

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/HBTGmbH/hush/internal/config"
)

// HTTP caching policy (works behind Varnish or a CDN; see README "Behind
// Varnish or a CDN"):
//
//	/assets/* (content-hashed)      public, max-age=31536000, immutable (+ETag, Vary)
//	ID-free SPA pages (idFreePages) http.html_cache_control, default no-cache (+ETag; optional CDN-Cache-Control)
//	every other path (may carry an  private, no-cache (no-store stays no-store) and
//	  ID: /s/<id>, /r/<id>, API…)     CDN-Cache-Control/Surrogate-Control: no-store, always
//	other embedded files (favicon)  public, no-cache (+ETag)
//	/branding/*?v=<current hash>    public, max-age=31536000, immutable
//	/branding/* otherwise           public, no-cache or theme.assets_max_age (+ETag)
//	/api/*, /auth/*                 no-store, no-transform
//	/livez, /healthz, /readyz       no-store
//	any other status >= 300 (≠304)  no-store unless the handler chose otherwise
const (
	ccImmutable  = "public, max-age=31536000, immutable"
	ccRevalidate = "public, no-cache"
	ccHTML       = "no-cache"
	ccPrivate    = "private, no-cache"
	ccNoStore    = "no-store"
	ccAPI        = "no-store, no-transform"
)

// cacheGuard enforces the policy's two invariants on every response:
// errors and redirects are never heuristically cached (a 404 for a new
// hashed asset served by an old instance mid-deploy must not stick in a
// shared cache), and a cacheable response never carries Set-Cookie.
type cacheGuard struct {
	http.ResponseWriter
	wrote      bool
	minimalCSP string
	// idPath: the request path may carry a secret, request or inbox ID
	// (anything not known to be ID-free): no shared cache may store the
	// response, whatever the handler chose (see idFreePath).
	idPath bool
	// brandPath: a /branding/ file. Operator content, ID-free when it is
	// served (200, 304); any other answer is treated like an ID path.
	brandPath bool
}

// noStoreV is the shared header value "no-store" (capacity-capped).
var noStoreV = []string{ccNoStore}[:1:1]

var cookieGuardOnce sync.Once

func (g *cacheGuard) WriteHeader(code int) {
	if !g.wrote && code >= 200 {
		g.wrote = true
		h := g.Header()
		cc := h.Get("Cache-Control")
		// Error and redirect bodies that aren't HTML pages get the inert CSP.
		if code >= 300 && code != http.StatusNotModified && g.minimalCSP != "" &&
			!strings.HasPrefix(h.Get("Content-Type"), "text/html") {
			h.Set("Content-Security-Policy", g.minimalCSP)
		}
		if cc == "" && code >= 300 && code != http.StatusNotModified {
			h.Set("Cache-Control", ccNoStore)
		} else if len(h.Values("Set-Cookie")) > 0 && cacheable(cc) {
			h.Set("Cache-Control", "private, no-store")
			h.Del("CDN-Cache-Control")
			h.Del("Surrogate-Control")
			cookieGuardOnce.Do(func() { slog.Warn("cacheable response carried Set-Cookie; downgraded to private, no-store") })
		}
		if g.idPath || g.brandPath && code != http.StatusOK && code != http.StatusNotModified {
			// 304s and errors included: a shared cache could otherwise key
			// an entry (and its logs) by the ID. Explicit CDN headers too,
			// for edges configured to ignore Cache-Control.
			if !strings.Contains(strings.ToLower(h.Get("Cache-Control")), "no-store") {
				h.Set("Cache-Control", ccPrivate)
			}
			h["Cdn-Cache-Control"] = noStoreV
			h["Surrogate-Control"] = noStoreV
		}
	}
	g.ResponseWriter.WriteHeader(code)
}

func (g *cacheGuard) Write(b []byte) (int, error) {
	if !g.wrote {
		g.WriteHeader(http.StatusOK)
	}
	return g.ResponseWriter.Write(b)
}

func (g *cacheGuard) ReadFrom(r io.Reader) (int64, error) {
	if !g.wrote {
		g.WriteHeader(http.StatusOK)
	}
	return io.Copy(g.ResponseWriter, r)
}

func (g *cacheGuard) Unwrap() http.ResponseWriter { return g.ResponseWriter }

// cacheable: a shared cache may store a response with this Cache-Control
// (absent counts: heuristic freshness).
func cacheable(cc string) bool {
	cc = strings.ToLower(cc)
	return !strings.Contains(cc, "no-store") && !strings.Contains(cc, "private")
}

// ---- non-hashed embedded files (favicon.svg, …) ----

// loadPublicFiles precomputes the embedded files outside assets/ (the
// copies of web/public), served "public, no-cache" with an ETag.
func loadPublicFiles(static fs.FS) (map[string]*staticAsset, error) {
	out := map[string]*staticAsset{}
	err := fs.WalkDir(static, ".", func(p string, d fs.DirEntry, err error) error {
		switch {
		case err != nil:
			return err
		case d.IsDir() && p == "assets":
			return fs.SkipDir
		case d.IsDir() || p == "index.html" || p == prerenderFile: // the server's own input
			return nil
		}
		b, err := fs.ReadFile(static, p)
		if err != nil {
			return err
		}
		out[p] = newStaticAsset(p, b)
		return nil
	})
	return out, err
}

// ---- /branding/ (theme.assets_dir) ----

// branding serves theme.assets_dir. Each file's ETag is its content hash,
// cached by (size, mtime) so an edited file is picked up without a
// restart. URLs this server emits carry ?v=<hash at startup>: such a
// request whose v matches the current content is immutable; anything else
// revalidates (or uses theme.assets_max_age).
type branding struct {
	dir    string
	maxAge time.Duration
	mu     sync.Mutex
	hashes map[string]brandHash
}

type brandHash struct {
	size  int64
	mtime time.Time
	hash  string
}

const brandingMaxHashBytes = 16 << 20

func newBranding(dir string, maxAge time.Duration) *branding {
	return &branding{dir: dir, maxAge: maxAge, hashes: map[string]brandHash{}}
}

// open resolves name inside dir (no traversal, no directories) and returns
// the file with its content hash.
func (b *branding) open(name string) (*os.File, fs.FileInfo, string, error) {
	name = path.Clean("/" + name)[1:]
	if name == "" || name == "." {
		return nil, nil, "", fs.ErrNotExist
	}
	// No dotfiles or dot-directories (.git, .env, ...), and no symlink that
	// resolves outside assets_dir.
	for _, seg := range strings.Split(name, "/") {
		if strings.HasPrefix(seg, ".") {
			return nil, nil, "", fs.ErrNotExist
		}
	}
	if !b.inside(name) {
		return nil, nil, "", fs.ErrNotExist
	}
	f, err := http.Dir(b.dir).Open("/" + name)
	if err != nil {
		return nil, nil, "", err
	}
	osf, ok := f.(*os.File)
	if !ok {
		_ = f.Close() // read-only: Close cannot lose data
		return nil, nil, "", fs.ErrNotExist
	}
	st, err := osf.Stat()
	if err != nil || st.IsDir() || st.Size() > brandingMaxHashBytes {
		_ = osf.Close() // read-only: Close cannot lose data
		return nil, nil, "", fs.ErrNotExist
	}
	b.mu.Lock()
	h, ok := b.hashes[name]
	b.mu.Unlock()
	if !ok || h.size != st.Size() || !h.mtime.Equal(st.ModTime()) {
		sum := sha256.New()
		if _, err := io.Copy(sum, osf); err != nil {
			_ = osf.Close() // read-only: Close cannot lose data
			return nil, nil, "", err
		}
		if _, err := osf.Seek(0, io.SeekStart); err != nil {
			_ = osf.Close() // read-only: Close cannot lose data
			return nil, nil, "", err
		}
		h = brandHash{size: st.Size(), mtime: st.ModTime(), hash: hex.EncodeToString(sum.Sum(nil)[:8])}
		b.mu.Lock()
		b.hashes[name] = h
		b.mu.Unlock()
	}
	return osf, st, h.hash, nil
}

// inside reports whether name, with symlinks resolved, stays in the
// (resolved) assets directory.
func (b *branding) inside(name string) bool {
	root, err := filepath.EvalSymlinks(b.dir)
	if err != nil {
		return false
	}
	real, err := filepath.EvalSymlinks(filepath.Join(b.dir, filepath.FromSlash(name)))
	if err != nil {
		return false
	}
	rel, err := filepath.Rel(root, real)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel)
}

// version returns the current content hash of name ("" if unreadable).
func (b *branding) version(name string) string {
	f, _, h, err := b.open(name)
	if err != nil {
		return ""
	}
	_ = f.Close() // read-only: Close cannot lose data
	return h
}

func (b *branding) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimPrefix(r.URL.Path, "/branding/")
	if name == "" || strings.HasSuffix(name, "/") {
		w.Header().Set("Cache-Control", ccNoStore)
		http.NotFound(w, r)
		return
	}
	f, st, hash, err := b.open(name)
	if err != nil {
		w.Header().Set("Cache-Control", ccNoStore)
		http.NotFound(w, r)
		return
	}
	defer func() { _ = f.Close() }() // read-only: Close cannot lose data
	h := w.Header()
	switch {
	case r.URL.Query().Get("v") == hash:
		h.Set("Cache-Control", ccImmutable)
	case b.maxAge > 0:
		h.Set("Cache-Control", "public, max-age="+strconv.FormatInt(int64(b.maxAge/time.Second), 10))
	default:
		h.Set("Cache-Control", ccRevalidate)
	}
	h.Set("ETag", `"b-`+hash+`"`)
	h.Set("Content-Disposition", "inline")
	http.ServeContent(w, r, st.Name(), st.ModTime(), f)
}

// brandingURL appends ?v=<content hash> to a /branding/ URL (other URLs
// are returned unchanged).
func (s *Server) brandingURL(u string) string {
	if s.brand == nil || !strings.HasPrefix(u, "/branding/") || strings.ContainsAny(u, "?#") {
		return u
	}
	name, err := url.PathUnescape(strings.TrimPrefix(u, "/branding/"))
	if err != nil {
		return u
	}
	if v := s.brand.version(filepath.ToSlash(name)); v != "" {
		return u + "?v=" + v
	}
	return u
}

// idFreePath reports whether no response for path p can carry a secret,
// request or inbox ID: the ID-free SPA pages (idFreePages) and the
// embedded files. Default deny: everything else (/s/<id>, /r/<id>,
// /inbox/<id>, unknown paths, the API, unclean paths that the mux
// redirects) counts as carrying an ID; /branding/ files are decided by
// cacheGuard once it is known whether a file was served (brandingPath).
func (s *Server) idFreePath(p string) bool {
	if p == "/" || idFreePages[p] || p == "/"+offlineFile && s.prerender != nil && s.prerender.offline != nil {
		return true
	}
	if !cleanPath(p) {
		return false
	}
	if strings.HasPrefix(p, "/assets/") {
		return s.assets[p[1:]] != nil
	}
	return s.public[p[1:]] != nil
}

// brandingPath: a clean path under /branding/ with branding configured.
func (s *Server) brandingPath(p string) bool {
	return s.brand != nil && strings.HasPrefix(p, "/branding/") && cleanPath(p)
}

func cleanPath(p string) bool { return strings.HasPrefix(p, "/") && path.Clean(p) == p }

// htmlCacheControls returns the shell's Cache-Control for ID-free pages
// (http.html_cache_control, validated by config) and for every other page:
// "private, no-cache", or "no-store" when the configured value has it.
func htmlCacheControls(v string) (idFree, idPage string) {
	cc, err := config.ParseCacheControl(v)
	if err != nil { // not validated (tests): the default
		return ccHTML, ccPrivate
	}
	if cc.Has("no-store") {
		return cc.String(), ccNoStore
	}
	return cc.String(), ccPrivate
}

// htmlCDNHeaders lets an edge cache keep the HTML shell for
// http.html_cdn_max_age while browsers still revalidate (RFC 9213).
func (s *Server) htmlCDNHeaders(h http.Header) {
	if n := int64(s.cfg.HTTP.HTMLCDNMaxAge.D() / time.Second); n > 0 {
		v := strconv.FormatInt(n, 10)
		h.Set("CDN-Cache-Control", "public, max-age="+v)
		h.Set("Surrogate-Control", "max-age="+v)
	}
}
