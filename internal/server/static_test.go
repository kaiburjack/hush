package server

import (
	"bytes"
	"compress/gzip"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/HBTGmbH/hush/internal/config"
	"github.com/HBTGmbH/hush/internal/store"
)

func staticServer(t *testing.T) (*Server, []byte) {
	t.Helper()
	js := []byte(strings.Repeat("console.log('hush asset');\n", 400))
	fsys := fstest.MapFS{
		"index.html":        {Data: []byte("<html><head><title>x</title></head><body>" + strings.Repeat("<div>spa</div>", 100) + "</body></html>")},
		"assets/app-1.js":   {Data: js},
		"assets/app-1.css":  {Data: []byte(strings.Repeat("body{color:red}\n", 200))},
		"assets/logo-1.png": {Data: []byte("\x89PNG\r\n\x1a\nnot-really-a-png")},
		"assets/tiny-1.js":  {Data: []byte("1")},
		"favicon.svg":       {Data: []byte("<svg/>")},
	}
	cfg := config.Default()
	cfg.Database.Driver = "memory"
	cfg.Files.Enabled = false
	srv, err := New(Options{Config: cfg, Store: store.NewMemory(), Static: fsys, BaseURL: "http://localhost:1"})
	if err != nil {
		t.Fatal(err)
	}
	return srv, js
}

func get(srv http.Handler, path string, hdr ...string) *httptest.ResponseRecorder {
	req := httptest.NewRequestWithContext(context.Background(), "GET", path, nil)
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)
	return w
}

func gunzip(t *testing.T, b []byte) []byte {
	t.Helper()
	zr, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	out, err := io.ReadAll(zr)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestStaticGzip(t *testing.T) {
	t.Parallel()

	srv, js := staticServer(t)

	gz := get(srv, "/assets/app-1.js", "Accept-Encoding", "br, gzip;q=0.8")
	h := gz.Header()
	if gz.Code != 200 || h.Get("Content-Encoding") != "gzip" || !strings.Contains(h.Get("Vary"), "Accept-Encoding") {
		t.Fatalf("gzip response: %d %v", gz.Code, h)
	}
	if cl, _ := strconv.Atoi(h.Get("Content-Length")); cl != gz.Body.Len() || cl >= len(js) {
		t.Fatalf("content-length %s body %d raw %d", h.Get("Content-Length"), gz.Body.Len(), len(js))
	}
	if !bytes.Equal(gunzip(t, gz.Body.Bytes()), js) {
		t.Fatal("gzip body does not decompress to the asset")
	}
	if !strings.HasPrefix(h.Get("Content-Type"), "text/javascript") || h.Get("Cache-Control") != "public, max-age=31536000, immutable" {
		t.Fatalf("headers %v", h)
	}

	plain := get(srv, "/assets/app-1.js")
	ph := plain.Header()
	if ph.Get("Content-Encoding") != "" || !bytes.Equal(plain.Body.Bytes(), js) || ph.Get("Content-Length") != strconv.Itoa(len(js)) ||
		!strings.Contains(ph.Get("Vary"), "Accept-Encoding") {
		t.Fatalf("identity response: %v len %d", ph, plain.Body.Len())
	}
	if ph.Get("ETag") == "" || ph.Get("ETag") == h.Get("ETag") {
		t.Fatalf("each representation needs its own ETag: %q vs %q", ph.Get("ETag"), h.Get("ETag"))
	}

	// Conditional requests per representation.
	if w := get(srv, "/assets/app-1.js", "Accept-Encoding", "gzip", "If-None-Match", h.Get("ETag")); w.Code != 304 || w.Body.Len() != 0 {
		t.Fatalf("gzip 304: %d", w.Code)
	}
	if w := get(srv, "/assets/app-1.js", "If-None-Match", ph.Get("ETag")); w.Code != 304 {
		t.Fatalf("identity 304: %d", w.Code)
	}
	if w := get(srv, "/assets/app-1.js", "Accept-Encoding", "gzip", "If-None-Match", ph.Get("ETag")); w.Code != 200 {
		t.Fatalf("identity etag must not validate the gzip representation: %d", w.Code)
	}
	if w := get(srv, "/assets/app-1.js", "Accept-Encoding", "gzip", "If-None-Match", `"x", W/`+h.Get("ETag")); w.Code != 304 {
		t.Fatalf("weak/list etag: %d", w.Code)
	}
	head := httptest.NewRequestWithContext(t.Context(), "HEAD", "/assets/app-1.js", nil)
	head.Header.Set("Accept-Encoding", "gzip")
	hw := httptest.NewRecorder()
	srv.ServeHTTP(hw, head)
	if hw.Code != 200 || hw.Body.Len() != 0 || hw.Header().Get("Content-Length") != h.Get("Content-Length") {
		t.Fatalf("HEAD: %d len %d %v", hw.Code, hw.Body.Len(), hw.Header())
	}
}

func TestAcceptsGzip(t *testing.T) {
	t.Parallel()

	for h, want := range map[string]bool{
		"": false, "gzip": true, "GZIP": true, "deflate, gzip": true, "gzip;q=0": false, "gzip; q=0.0": false,
		"gzip;q=0.5": true, "*": true, "*;q=0": false, "*, gzip;q=0": false, "br": false, "identity": false, "x-gzip": true,
	} {
		if got := acceptsGzip(h); got != want {
			t.Errorf("acceptsGzip(%q) = %v", h, got)
		}
	}
}

func TestStaticIndexGzipAndOthersUncompressed(t *testing.T) {
	t.Parallel()

	srv, _ := staticServer(t)
	for _, p := range []string{"/", "/s/someid", "/index.html"} {
		w := get(srv, p, "Accept-Encoding", "gzip")
		if w.Header().Get("Content-Encoding") != "gzip" || w.Header().Get("Content-Type") != "text/html; charset=utf-8" ||
			w.Header().Get("Cache-Control") != map[bool]string{true: "no-cache", false: "private, no-cache"}[p != "/s/someid"] || w.Header().Get("ETag") == "" {
			t.Fatalf("%s: %v", p, w.Header())
		}
		if !strings.Contains(string(gunzip(t, w.Body.Bytes())), "<div>spa</div>") {
			t.Fatalf("%s: index body", p)
		}
	}
	// Images, tiny files where gzip doesn't help, and non-asset files: identity.
	for _, p := range []string{"/assets/logo-1.png", "/assets/tiny-1.js", "/favicon.svg"} {
		if w := get(srv, p, "Accept-Encoding", "gzip"); w.Code != 200 || w.Header().Get("Content-Encoding") != "" {
			t.Fatalf("%s: %d %v", p, w.Code, w.Header())
		}
	}
}

func TestAPINeverCompressed(t *testing.T) {
	t.Parallel()

	e := newEnv(t, nil)
	payload := bytes.Repeat([]byte("A"), 4096) // compressible, yet must be sent as-is
	c := uploadFlow(t, e, false, payload)
	var o openResp
	e.do("POST", "/api/secrets/"+c.ID+"/open", nil, "Accept-Encoding", "gzip").json(&o)
	for _, path := range []string{"/api/config", "/api/secrets/" + c.ID} {
		req := newRequest(t, "GET", e.ts.URL+path, nil)
		req.Header.Set("Accept-Encoding", "gzip") // set by hand: no transparent decompression
		if res := fetch(t, http.DefaultClient, req); res.header.Get("Content-Encoding") != "" {
			t.Fatalf("%s compressed", path)
		}
	}
	req := newRequest(t, "GET", e.ts.URL+*o.DownloadURL, nil)
	req.Header.Set("Accept-Encoding", "gzip")
	req.Header.Set("X-Download-Token", *o.DownloadToken)
	res := fetch(t, http.DefaultClient, req)
	if res.header.Get("Content-Encoding") != "" || !bytes.Equal(res.body, payload) {
		t.Fatalf("download compressed or altered: %v", res.header)
	}
}
