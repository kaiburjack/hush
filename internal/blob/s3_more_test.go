package blob

import (
	"bufio"
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/HBTGmbH/hush/internal/config"
)

// discardS3 accepts multipart uploads, records each part's decoded size and
// keeps nothing, so the test process's memory reflects the client only.
type discardS3 struct {
	mu        sync.Mutex
	parts     []int64
	bucketOK  bool
	getFails  atomic.Int32 // GETs to answer 503 before succeeding
	gets      atomic.Int32
	midBody   bool // cut the connection halfway through the body
	objectLen int
}

func countS3Body(r *http.Request) (int64, error) {
	if !strings.HasPrefix(r.Header.Get("X-Amz-Content-Sha256"), "STREAMING-") {
		return io.Copy(io.Discard, r.Body)
	}
	br := bufio.NewReader(r.Body)
	var total int64
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return total, err
		}
		hexLen, _, _ := strings.Cut(strings.TrimSpace(line), ";")
		n, err := strconv.ParseInt(hexLen, 16, 64)
		if err != nil {
			return total, err
		}
		if n == 0 {
			return total, nil
		}
		if _, err := io.CopyN(io.Discard, br, n); err != nil {
			return total, err
		}
		total += n
		if _, err := br.ReadString('\n'); err != nil { // the chunk's trailing CRLF
			return total, err
		}
	}
}

func (f *discardS3) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	path := strings.Trim(r.URL.Path, "/")
	bucketOnly := !strings.Contains(path, "/")
	switch {
	case r.Method == http.MethodHead && bucketOnly:
		if f.bucketOK {
			w.WriteHeader(200)
		} else {
			w.WriteHeader(404)
		}
	case r.Method == http.MethodPost && q.Has("uploads"):
		_, _ = fmt.Fprintf(w, `<InitiateMultipartUploadResult><Bucket>b</Bucket><Key>k</Key><UploadId>up1</UploadId></InitiateMultipartUploadResult>`)
	case r.Method == http.MethodPut && q.Get("uploadId") != "":
		n, err := countS3Body(r)
		if err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		f.mu.Lock()
		f.parts = append(f.parts, n)
		f.mu.Unlock()
		w.Header().Set("ETag", `"p`+q.Get("partNumber")+`"`)
	case r.Method == http.MethodPost && q.Get("uploadId") != "":
		if _, err := io.Copy(io.Discard, r.Body); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		_, _ = fmt.Fprintf(w, `<CompleteMultipartUploadResult><Bucket>b</Bucket><Key>k</Key><ETag>"x"</ETag></CompleteMultipartUploadResult>`)
	case r.Method == http.MethodPut:
		n, _ := countS3Body(r)
		f.mu.Lock()
		f.parts = append(f.parts, n)
		f.mu.Unlock()
		w.Header().Set("ETag", `"x"`)
	case r.Method == http.MethodHead:
		w.Header().Set("Content-Length", strconv.Itoa(f.objectLen))
		w.Header().Set("Last-Modified", time.Now().UTC().Format(http.TimeFormat))
		w.Header().Set("ETag", `"x"`)
		w.WriteHeader(200)
	case r.Method == http.MethodGet:
		f.gets.Add(1)
		if f.getFails.Load() > 0 {
			f.getFails.Add(-1)
			w.Header().Set("Content-Type", "application/xml")
			w.WriteHeader(503)
			_, _ = fmt.Fprint(w, `<Error><Code>SlowDown</Code><Message>busy</Message></Error>`)
			return
		}
		w.Header().Set("Content-Length", strconv.Itoa(f.objectLen))
		w.Header().Set("Last-Modified", time.Now().UTC().Format(http.TimeFormat))
		w.Header().Set("ETag", `"x"`)
		w.WriteHeader(200)
		chunk := make([]byte, 32<<10)
		sent := 0
		for sent < f.objectLen {
			if f.midBody && sent >= f.objectLen/2 {
				rc := http.NewResponseController(w)
				if err := rc.Flush(); err != nil {
					return
				}
				if conn, _, err := rc.Hijack(); err == nil {
					_ = conn.Close() // the abrupt close is the injected failure
				}
				return
			}
			n := min(len(chunk), f.objectLen-sent)
			if _, err := w.Write(chunk[:n]); err != nil {
				return
			}
			sent += n
		}
	default:
		http.Error(w, "unsupported", 501)
	}
}

func newDiscardS3(t *testing.T, f *discardS3) *S3 {
	ts := httptest.NewServer(f)
	t.Cleanup(ts.Close)
	u, _ := url.Parse(ts.URL)
	s, err := NewS3(config.S3{Endpoint: u.Host, Bucket: "bucket", Region: "us-east-1", AccessKey: "AK", SecretKey: "SK"}, testNamer(t, 1))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// Uploads are sent in 5 MiB parts, so each in-flight upload buffers at most
// one 5 MiB part (minio-go's default is 16 MiB or more).
func TestS3PartSizeBoundsMemory(t *testing.T) {
	// Not parallel: measures the process-wide heap (runtime.ReadMemStats), which parallel tests would inflate.
	f := &discardS3{}
	s := newDiscardS3(t, f)
	const size = 23 << 20
	var peak atomic.Uint64
	runtime.GC()
	var base runtime.MemStats
	runtime.ReadMemStats(&base)
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		var m runtime.MemStats
		for {
			select {
			case <-stop:
				return
			case <-time.After(2 * time.Millisecond):
			}
			runtime.ReadMemStats(&m)
			if m.HeapAlloc > peak.Load() {
				peak.Store(m.HeapAlloc)
			}
		}
	}()
	var wg sync.WaitGroup
	for i := range 3 { // three concurrent uploads
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := s.Put(context.Background(), fmt.Sprintf("bigupload%d", i), io.LimitReader(rand.Reader, size), size, time.Now().Add(time.Hour)); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	close(stop)
	<-done
	f.mu.Lock()
	defer f.mu.Unlock()
	var total int64
	for _, p := range f.parts {
		if p > s3PartSize {
			t.Fatalf("part of %d bytes exceeds %d", p, s3PartSize)
		}
		total += p
	}
	if total != 3*size || len(f.parts) != 3*5 {
		t.Fatalf("parts %v", f.parts)
	}
	// 3 uploads x 16 MiB (the default) would be >= 48 MiB.
	if p := peak.Load(); p > base.HeapAlloc && p-base.HeapAlloc > 40<<20 {
		t.Fatalf("peak heap growth %d MiB for 3 concurrent uploads", (p-base.HeapAlloc)>>20)
	}
}

func TestS3Check(t *testing.T) {
	t.Parallel()

	f := &discardS3{bucketOK: true}
	s := newDiscardS3(t, f)
	if err := s.Check(context.Background()); err != nil {
		t.Fatal(err)
	}
	f.bucketOK = false
	if err := s.Check(context.Background()); err == nil || !strings.Contains(err.Error(), "does not exist") {
		t.Fatalf("missing bucket: %v", err)
	}
}

func TestDiskCheck(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	d, _ := NewDisk(dir, testNamer(t, 1))
	if err := d.Check(context.Background()); err != nil {
		t.Fatal(err)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Fatalf("health check left files: %v", entries)
	}
	gone, err := NewDisk(filepath.Join(dir, "x"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(filepath.Join(dir, "x")); err != nil {
		t.Fatal(err)
	}
	if err := gone.Check(context.Background()); err == nil {
		t.Fatal("missing dir reported writable")
	}
	if os.Geteuid() != 0 {
		if err := os.Chmod(dir, 0o500); err != nil { //nolint:gosec // G302: a directory needs the x bit; 0500 is read-only for the owner
			t.Fatal(err)
		}
		defer func() {
			if err := os.Chmod(dir, 0o700); err != nil { //nolint:gosec // G302: restores the owner-only directory mode t.TempDir() created
				t.Error(err)
			}
		}()
		if err := d.Check(context.Background()); err == nil {
			t.Fatal("read-only dir reported writable")
		}
	}
}

// R2: GET is retried on 503 before any byte is delivered...
func TestS3GetRetriesBeforeBody(t *testing.T) {
	t.Parallel()

	f := &discardS3{objectLen: 100 << 10}
	f.getFails.Store(2)
	s := newDiscardS3(t, f)
	rc, size, err := s.Get(context.Background(), "someobject1")
	if err != nil {
		t.Fatal(err)
	}
	n, err := io.Copy(io.Discard, rc)
	if cerr := rc.Close(); cerr != nil {
		t.Fatal(cerr)
	}
	if err != nil || n != size || size != 100<<10 || f.gets.Load() != 3 {
		t.Fatalf("n=%d size=%d err=%v gets=%d", n, size, err, f.gets.Load())
	}
}

// ...but a failure mid-body ends the stream: it is never restarted.
func TestS3GetMidBodyFailureIsNotRestarted(t *testing.T) {
	t.Parallel()

	f := &discardS3{objectLen: 4 << 20, midBody: true}
	s := newDiscardS3(t, f)
	rc, _, err := s.Get(context.Background(), "someobject1")
	if err != nil {
		t.Fatal(err)
	}
	n, err := io.Copy(io.Discard, rc)
	if err == nil || n >= 4<<20 {
		t.Fatalf("truncated stream reported as complete: n=%d err=%v", n, err)
	}
	if _, err2 := rc.Read(make([]byte, 10)); err2 == nil {
		t.Fatal("read after a stream error succeeded")
	}
	if err := rc.Close(); err != nil {
		t.Fatal(err)
	}
	if g := f.gets.Load(); g != 1 {
		t.Fatalf("GET issued %d times: the stream was restarted", g)
	}
}
