package blob

import (
	"bufio"
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/HBTGmbH/hush/internal/config"
)

func configFiles(driver, dir string) config.Files {
	return config.Files{Enabled: true, Driver: driver, Dir: dir}
}

// fakeS3 implements the handful of S3 calls minio-go makes for our Store:
// PutObject (incl. aws-chunked streaming bodies, user metadata), CopyObject,
// GetObject, HeadObject, RemoveObject and ListObjectsV2, path-style.
type fakeS3 struct {
	mu      sync.Mutex
	objects map[string][]byte
	mtime   map[string]time.Time
	meta    map[string]http.Header // x-amz-meta-* headers per object
	reqs    []string               // every request: method and path (with keys)
}

func userMeta(h http.Header) http.Header {
	m := http.Header{}
	for k, v := range h {
		if strings.HasPrefix(strings.ToLower(k), "x-amz-meta-") {
			m[k] = v
		}
	}
	return m
}

func (f *fakeS3) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	parts := strings.SplitN(strings.TrimPrefix(r.URL.Path, "/"), "/", 2)
	key := ""
	if len(parts) == 2 {
		key = parts[1]
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reqs = append(f.reqs, r.Method+" "+r.URL.String())
	switch {
	case r.Method == http.MethodPut && key != "" && r.Header.Get("X-Amz-Copy-Source") != "":
		src, _ := url.PathUnescape(strings.TrimPrefix(r.Header.Get("X-Amz-Copy-Source"), "/"))
		src = strings.TrimPrefix(src, parts[0]+"/")
		b, ok := f.objects[src]
		w.Header().Set("Content-Type", "application/xml")
		if !ok {
			w.WriteHeader(404)
			_, _ = fmt.Fprintf(w, `<?xml version="1.0" encoding="UTF-8"?><Error><Code>NoSuchKey</Code><Message>no</Message><Key>%s</Key></Error>`, html.EscapeString(src))
			return
		}
		f.objects[key] = bytes.Clone(b)
		f.mtime[key] = time.Now()
		f.meta[key] = f.meta[src]
		if strings.EqualFold(r.Header.Get("X-Amz-Metadata-Directive"), "REPLACE") {
			f.meta[key] = userMeta(r.Header)
		}
		_, _ = fmt.Fprintf(w, `<CopyObjectResult><LastModified>%s</LastModified><ETag>"etag"</ETag></CopyObjectResult>`, f.mtime[key].UTC().Format(time.RFC3339))
	case r.Method == http.MethodPut && key != "":
		body, err := readS3Body(r)
		if err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		f.objects[key] = body
		f.mtime[key] = time.Now()
		f.meta[key] = userMeta(r.Header)
		w.Header().Set("ETag", `"etag"`)
		w.WriteHeader(200)
	case (r.Method == http.MethodGet || r.Method == http.MethodHead) && key != "":
		b, ok := f.objects[key]
		if !ok {
			w.Header().Set("Content-Type", "application/xml")
			w.WriteHeader(404)
			if r.Method == http.MethodGet {
				_, _ = fmt.Fprintf(w, `<?xml version="1.0" encoding="UTF-8"?><Error><Code>NoSuchKey</Code><Message>no</Message><Key>%s</Key></Error>`, html.EscapeString(key))
			}
			return
		}
		for k, v := range f.meta[key] {
			w.Header()[k] = v
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(b)))
		w.Header().Set("Last-Modified", f.mtime[key].UTC().Format(http.TimeFormat))
		w.Header().Set("ETag", `"etag"`)
		w.Header().Set("Content-Type", "application/octet-stream")
		w.WriteHeader(200)
		if r.Method == http.MethodGet {
			_, _ = w.Write(b) // a failed write shows up as a short read in the client
		}
	case r.Method == http.MethodDelete && key != "":
		delete(f.objects, key)
		delete(f.meta, key)
		w.WriteHeader(204)
	case r.Method == http.MethodGet && key == "" && r.URL.Query().Get("list-type") == "2":
		prefix := r.URL.Query().Get("prefix")
		type content struct {
			Key          string `xml:"Key"`
			LastModified string `xml:"LastModified"`
			Size         int    `xml:"Size"`
			ETag         string `xml:"ETag"`
		}
		res := struct {
			XMLName     xml.Name  `xml:"ListBucketResult"`
			Name        string    `xml:"Name"`
			Prefix      string    `xml:"Prefix"`
			KeyCount    int       `xml:"KeyCount"`
			MaxKeys     int       `xml:"MaxKeys"`
			IsTruncated bool      `xml:"IsTruncated"`
			Contents    []content `xml:"Contents"`
		}{Name: parts[0], Prefix: prefix, MaxKeys: 1000}
		var keys []string
		for k := range f.objects {
			if strings.HasPrefix(k, prefix) {
				keys = append(keys, k)
			}
		}
		sort.Strings(keys)
		for _, k := range keys {
			res.Contents = append(res.Contents, content{Key: k, LastModified: f.mtime[k].UTC().Format(time.RFC3339Nano), Size: len(f.objects[k]), ETag: `"etag"`})
		}
		res.KeyCount = len(res.Contents)
		w.Header().Set("Content-Type", "application/xml")
		if err := xml.NewEncoder(w).Encode(res); err != nil {
			http.Error(w, err.Error(), 500)
		}
	default:
		http.Error(w, "unsupported "+r.Method+" "+r.URL.String(), 501)
	}
}

// readS3Body decodes aws-chunked streaming uploads ("<hex>;chunk-signature=..\r\n<data>\r\n").
func readS3Body(r *http.Request) ([]byte, error) {
	if !strings.HasPrefix(r.Header.Get("X-Amz-Content-Sha256"), "STREAMING-") {
		return io.ReadAll(r.Body)
	}
	br := bufio.NewReader(r.Body)
	var out bytes.Buffer
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return nil, err
		}
		hexLen, _, _ := strings.Cut(strings.TrimSpace(line), ";")
		n, err := strconv.ParseInt(hexLen, 16, 64)
		if err != nil {
			return nil, err
		}
		if n == 0 {
			return out.Bytes(), nil
		}
		if _, err := io.CopyN(&out, br, n); err != nil {
			return nil, err
		}
		if _, err := br.ReadString('\n'); err != nil { // the chunk's trailing CRLF
			return nil, err
		}
	}
}

func newFakeS3(t *testing.T, prefix string) (*S3, *fakeS3) {
	f := &fakeS3{objects: map[string][]byte{}, mtime: map[string]time.Time{}, meta: map[string]http.Header{}}
	ts := httptest.NewServer(f)
	t.Cleanup(ts.Close)
	u, _ := url.Parse(ts.URL)
	s, err := New(config.Files{Driver: "s3", S3: config.S3{Endpoint: u.Host, Bucket: "bucket", Region: "us-east-1",
		AccessKey: "AK", SecretKey: "SK", Prefix: prefix}}, testNamer(t, 1))
	if err != nil {
		t.Fatal(err)
	}
	s3, ok := s.(*S3)
	if !ok {
		t.Fatalf("New returned %T, want *S3", s)
	}
	return s3, f
}

func (f *fakeS3) keys(prefix string) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for k := range f.objects {
		out = append(out, strings.TrimPrefix(k, prefix))
	}
	sort.Strings(out)
	return out
}

func TestS3Conformance(t *testing.T) {
	t.Parallel()

	s, f := newFakeS3(t, "hush/")
	conformance(t, &s.keyed, func() []string { return f.keys("hush/") })
	// Stored under the prefix only.
	f.mu.Lock()
	defer f.mu.Unlock()
	for k := range f.objects {
		if !strings.HasPrefix(k, "hush/") {
			t.Fatalf("object outside prefix: %s", k)
		}
	}
}

// After an upload, the bucket listing, and the object keys of every
// request, carry no secret ID; the expiry travels as user metadata.
func TestS3KeysRevealNoIDs(t *testing.T) {
	t.Parallel()

	s, f := newFakeS3(t, "p/")
	id := "SecretIDvisible42"
	exp := time.Date(2031, 2, 3, 4, 5, 6, 0, time.UTC)
	if err := s.Put(ctx, id, strings.NewReader("ciphertext"), 10, exp); err != nil {
		t.Fatal(err)
	}
	if got := readAll(t, s, id); got != "ciphertext" {
		t.Fatalf("read %q", got)
	}
	keys := f.keys("p/")
	if len(keys) != 1 || strings.Contains(keys[0], id) || !isKeyedName(keys[0]) {
		t.Fatalf("keys %v", keys)
	}
	f.mu.Lock()
	meta := f.meta["p/"+keys[0]].Get("X-Amz-Meta-Hush-Expires")
	reqs := strings.Join(f.reqs, "\n")
	f.mu.Unlock()
	if meta != "2031-02-03T04:05:06Z" {
		t.Fatalf("expiry metadata %q", meta)
	}
	if strings.Contains(reqs, id) {
		t.Fatalf("a request named the ID:\n%s", reqs)
	}
}

// An object without (or with unparsable) expiry metadata reports a zero
// expiry: the orphan sweep then falls back to its age.
func TestS3MissingExpiryMetadata(t *testing.T) {
	t.Parallel()

	s, f := newFakeS3(t, "")
	name := s.n.Name("noMetaID_1")
	f.mu.Lock()
	f.objects[name] = []byte("x")
	f.mtime[name] = time.Now().Add(-time.Hour)
	f.meta[name] = http.Header{"X-Amz-Meta-Hush-Expires": {"not-a-time"}}
	f.mu.Unlock()
	es := scanAll(t, s)
	if len(es) != 1 || es[0].LegacyID != "" || es[0].Modified.IsZero() || !es[0].Expires.IsZero() {
		t.Fatalf("scan %+v", es)
	}
	if got, err := s.Expiry(ctx, es[0]); err != nil || !got.IsZero() {
		t.Fatalf("expiry %v %v", got, err)
	}
	f.mu.Lock()
	delete(f.objects, name)
	f.mu.Unlock()
	if _, err := s.Expiry(ctx, es[0]); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expiry of a deleted object: %v", err)
	}
}

func TestS3PutExactSizeAndIDs(t *testing.T) {
	t.Parallel()

	s, f := newFakeS3(t, "")
	exp := time.Now().Add(time.Hour)
	if err := s.Put(ctx, "s3shortone", strings.NewReader("abc"), 5, exp); err == nil {
		t.Fatal("short upload accepted")
	}
	if err := s.Put(ctx, "s3longone1", strings.NewReader("abcdefg"), 5, exp); err == nil {
		t.Fatal("long upload accepted")
	}
	if keys := f.keys(""); len(keys) != 0 {
		t.Fatalf("failed upload stored: %v", keys)
	}
	for _, id := range []string{"../x", "short", ""} {
		if s.Put(ctx, id, strings.NewReader("x"), 1, exp) == nil || s.Delete(ctx, id) == nil {
			t.Errorf("invalid id %q accepted", id)
		}
		if _, _, err := s.Get(ctx, id); err == nil {
			t.Errorf("Get(%q) accepted", id)
		}
	}
	// Keys that are neither keyed names nor IDs are skipped by Scan.
	f.mu.Lock()
	f.objects["weird.key"] = []byte("x")
	f.mtime["weird.key"] = time.Now().Add(-time.Hour)
	f.mu.Unlock()
	if es := scanAll(t, s); len(es) != 0 {
		t.Fatalf("non-file keys listed: %+v", es)
	}
}
