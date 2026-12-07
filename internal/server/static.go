package server

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"io/fs"
	"mime"
	"net/http"
	"path"
	"strconv"
	"strings"
	"time"
)

// staticAsset is an embedded frontend file with its gzip form computed once
// at startup, so compression costs no CPU per request. Only the SPA's JS,
// CSS, index HTML and word list are compressed: API JSON (BREACH-style length leaks
// next to secrets) and encrypted file downloads (incompressible) never are.
type staticAsset struct {
	ctype      string
	raw, gz    []byte // gz is nil when compression doesn't help
	etag, gzET string
	// sri is the Subresource Integrity value of raw ("sha384-<base64>"):
	// SRI hashes the decoded body, so it holds for the gzip form too.
	sri string
}

var compressible = map[string]bool{".js": true, ".mjs": true, ".css": true, ".html": true, ".txt": true}

// assetTypes are set explicitly: mime.TypeByExtension knows .txt only from
// the system's mime.types (absent in the FROM scratch image, and without a
// charset on macOS). The passphrase word list is assets/wordlist-<hash>.txt.
var assetTypes = map[string]string{".txt": "text/plain; charset=utf-8", ".webmanifest": "application/manifest+json"}

func newStaticAsset(name string, raw []byte) *staticAsset {
	ctype := assetTypes[path.Ext(name)]
	if ctype == "" {
		ctype = mime.TypeByExtension(path.Ext(name))
	}
	if ctype == "" {
		ctype = http.DetectContentType(raw)
	}
	sum := sha256.Sum256(raw)
	tag := hex.EncodeToString(sum[:12])
	sri := sha512.Sum384(raw)
	a := &staticAsset{ctype: ctype, raw: raw, etag: `"` + tag + `"`, gzET: `"` + tag + `-gz"`,
		sri: "sha384-" + base64.StdEncoding.EncodeToString(sri[:])}
	if compressible[path.Ext(name)] {
		var b bytes.Buffer
		zw, err := gzip.NewWriterLevel(&b, gzip.BestCompression)
		if err == nil {
			_, err = zw.Write(raw)
		}
		if err == nil {
			err = zw.Close()
		}
		if err == nil && b.Len() < len(raw) { // otherwise serve it uncompressed
			a.gz = b.Bytes()
		}
	}
	return a
}

// loadAssets precomputes every file under assets/ in the embedded frontend.
func loadAssets(static fs.FS) (map[string]*staticAsset, error) {
	out := map[string]*staticAsset{}
	err := fs.WalkDir(static, "assets", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if p == "assets" {
				return fs.SkipDir // no assets directory (tests)
			}
			return err
		}
		if d.IsDir() {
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

// acceptsGzip parses Accept-Encoding: gzip (or *) with a non-zero q value.
// An explicit "gzip;q=0" wins over "*".
func acceptsGzip(h string) bool {
	star, gz := false, -1
	for _, part := range strings.Split(h, ",") {
		name, params, _ := strings.Cut(strings.TrimSpace(part), ";")
		name = strings.ToLower(strings.TrimSpace(name))
		ok := true
		for _, p := range strings.Split(params, ";") {
			k, v, _ := strings.Cut(strings.TrimSpace(p), "=")
			if strings.EqualFold(strings.TrimSpace(k), "q") {
				if q, err := strconv.ParseFloat(strings.TrimSpace(v), 64); err == nil && q <= 0 {
					ok = false
				}
			}
		}
		switch name {
		case "gzip", "x-gzip":
			if ok {
				gz = 1
			} else {
				gz = 0
			}
		case "*":
			star = ok
		}
	}
	if gz >= 0 {
		return gz == 1
	}
	return star
}

// serve writes the asset, gzipped when the client accepts it, with an ETag
// per representation. The identity form goes through ServeContent
// (conditional requests, ranges); the gzip form is sent whole with an exact
// Content-Length (ServeContent omits it when Content-Encoding is set).
func (a *staticAsset) serve(w http.ResponseWriter, r *http.Request, name string) {
	h := w.Header()
	h.Set("Content-Type", a.ctype)
	if a.gz == nil {
		h.Set("ETag", a.etag)
		http.ServeContent(w, r, name, time.Time{}, bytes.NewReader(a.raw))
		return
	}
	h.Add("Vary", "Accept-Encoding")
	if !acceptsGzip(r.Header.Get("Accept-Encoding")) {
		h.Set("ETag", a.etag)
		http.ServeContent(w, r, name, time.Time{}, bytes.NewReader(a.raw))
		return
	}
	h.Set("ETag", a.gzET)
	if etagMatches(r.Header.Get("If-None-Match"), a.gzET) {
		h.Del("Content-Type")
		w.WriteHeader(http.StatusNotModified)
		return
	}
	h.Set("Content-Encoding", "gzip")
	h.Set("Content-Length", strconv.Itoa(len(a.gz)))
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(a.gz) // a failed write means the client is gone
	}
}

// etagMatches implements If-None-Match's weak comparison.
func etagMatches(header, etag string) bool {
	for _, t := range strings.Split(header, ",") {
		t = strings.TrimPrefix(strings.TrimSpace(t), "W/")
		if t == "*" || t == etag {
			return true
		}
	}
	return false
}
