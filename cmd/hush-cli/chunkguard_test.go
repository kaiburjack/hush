package main

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/HBTGmbH/hush/internal/hushcrypto"
)

// L6: a retried upload re-encrypts with the same key and nonce. A file
// changed in between (same size and mtime) must abort the retry before any
// changed chunk is encrypted and sent again.
func TestUploadRetryRefusesChangedChunk(t *testing.T) {
	t.Parallel()

	const chunk = 16
	plain := bytes.Repeat([]byte("a"), 3*chunk-4) // three chunks
	path := writeFile(t, t.TempDir(), "f.bin", plain)
	f, err := os.Open(path) //nolint:gosec // G304: a test file in t.TempDir
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }() // read-only
	st0, err := f.Stat()
	if err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	var bodies [][]byte
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body) // a cut-off body is what the test looks at
		mu.Lock()
		bodies = append(bodies, b)
		first := len(bodies) == 1
		mu.Unlock()
		if first {
			// Change the second chunk, keeping size and mtime, then fail
			// this attempt so the CLI retries.
			changed := bytes.Clone(plain)
			changed[chunk+1] = 'b'
			if werr := os.WriteFile(path, changed, 0o600); werr != nil {
				t.Error(werr)
			}
			if cerr := os.Chtimes(path, st0.ModTime(), st0.ModTime()); cerr != nil {
				t.Error(cerr)
			}
			w.Header().Set("Retry-After", "0")
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"error":"unavailable","code":"unavailable"}`))
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(ts.Close)

	c, err := newClient(ts.URL, "")
	if err != nil {
		t.Fatal(err)
	}
	c.clk.sleep = func(ctx context.Context, _ time.Duration) error { return ctx.Err() }
	meta := hushcrypto.FilePayload{Name: "f.bin", Size: int64(len(plain)), ChunkSize: chunk, Nonce: hushcrypto.NewFileNonce()}
	encSize := hushcrypto.EncryptedSize(meta.Size, chunk)
	err = upload(context.Background(), c, "AAAAAAAAAAAAAAAAAAAAAA", "tok", f, meta, keysFor(t), encSize, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "changed since the first attempt") {
		t.Fatalf("upload of a changed file: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(bodies) == 0 || int64(len(bodies[0])) != encSize {
		t.Fatalf("first attempt: %d bodies", len(bodies))
	}
	for _, b := range bodies[1:] {
		// At most the unchanged first chunk (and its tag) went out again.
		if len(b) > chunk+hushcrypto.TagSize || !bytes.Equal(b, bodies[0][:len(b)]) {
			t.Fatalf("retry sent %d bytes (changed data re-encrypted under the same nonce)", len(b))
		}
	}
}

// An unchanged file is sent identically on a retry.
func TestChunkGuardUnchanged(t *testing.T) {
	t.Parallel()

	data := []byte(strings.Repeat("xyz", 20))
	g := &chunkGuard{chunkSize: 7}
	for pass := range 2 {
		g.reset(bytes.NewReader(data), int64(len(data)))
		got, err := io.ReadAll(g)
		if err != nil || !bytes.Equal(got, data) {
			t.Fatalf("pass %d: %q %v", pass, got, err)
		}
	}
	changed := bytes.Clone(data)
	changed[0] = 'q'
	g.reset(bytes.NewReader(changed), int64(len(changed)))
	if n, err := g.Read(make([]byte, 64)); n != 0 || err != errFileChanged { //nolint:errorlint // the sentinel itself
		t.Fatalf("changed first chunk: %d %v", n, err)
	}
}
