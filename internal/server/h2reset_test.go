package server

import (
	"bytes"
	"crypto/tls"
	"io"
	"net/http/httptest"
	"runtime"
	"testing"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"

	"github.com/HBTGmbH/hush/internal/config"
)

// h2RapidReset opens n streams on one HTTP/2 connection to addr, resetting
// each right after its HEADERS (CVE-2023-44487 style), and returns once all
// were sent.
func h2RapidReset(t *testing.T, addr, path string, n int) {
	t.Helper()
	conn, err := (&tls.Dialer{Config: &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2"}}}).DialContext(t.Context(), "tcp", addr) //nolint:gosec // G402: the test server's self-signed certificate
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()              // test cleanup
	go func() { _, _ = io.Copy(io.Discard, conn) }() // drain the server's frames
	if _, err := conn.Write([]byte(http2.ClientPreface)); err != nil {
		t.Fatal(err)
	}
	fr := http2.NewFramer(conn, nil)
	if err := fr.WriteSettings(); err != nil {
		t.Fatal(err)
	}
	var hb bytes.Buffer
	enc := hpack.NewEncoder(&hb)
	for _, f := range []hpack.HeaderField{{Name: ":method", Value: "GET"}, {Name: ":scheme", Value: "https"},
		{Name: ":authority", Value: addr}, {Name: ":path", Value: path}} {
		if err := enc.WriteField(f); err != nil {
			t.Fatal(err)
		}
	}
	block := hb.Bytes()
	for i := range n {
		id := uint32(2*i + 1) //nolint:gosec // G115: i < n, small
		if err := fr.WriteHeaders(http2.HeadersFrameParam{StreamID: id, BlockFragment: block, EndStream: true, EndHeaders: true}); err != nil {
			t.Fatalf("stream %d: %v", i, err)
		}
		if err := fr.WriteRSTStream(id, http2.ErrCodeCancel); err != nil {
			t.Fatalf("reset %d: %v", i, err)
		}
	}
}

func heapInuse() uint64 {
	runtime.GC()
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	return ms.HeapInuse
}

// Perf finding: Go's HTTP/2 server arms a timer per stream deadline set via
// http.ResponseController, also for a stream the client already reset, and
// never stops it: a rapid-reset flood pinned every stream for the API
// timeouts (30s/60s) and grew the process to 13 GB. With our own timers,
// stopped when the handler returns, the heap and goroutines return to
// their baseline right after the flood.
func TestH2RapidResetIsBounded(t *testing.T) {
	// Not parallel: measures process-wide heap and goroutine counts.
	if testing.Short() {
		t.Skip("load test")
	}
	e := newEnv(t, func(c *config.Config) { c.RateLimit.Enabled = false }) // deadlines must be reached
	ts := httptest.NewUnstartedServer(e.srv)
	ts.EnableHTTP2 = true
	ts.StartTLS()
	t.Cleanup(ts.Close)
	addr := ts.Listener.Addr().String()

	h2RapidReset(t, addr, "/api/config", 200) // warm up
	time.Sleep(200 * time.Millisecond)
	baseG, baseHeap := runtime.NumGoroutine(), heapInuse()

	const conns, streams = 4, 15_000
	done := make(chan struct{}, conns)
	for range conns {
		go func() {
			defer func() { done <- struct{}{} }()
			h2RapidReset(t, addr, "/api/config", streams)
		}()
	}
	for range conns {
		<-done
	}
	// Handlers finish within moments; nothing may stay pinned.
	deadline := time.Now().Add(5 * time.Second)
	for runtime.NumGoroutine() > baseG+20 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if g := runtime.NumGoroutine(); g > baseG+20 {
		t.Fatalf("goroutines %d after the flood, baseline %d", g, baseG)
	}
	t.Logf("heap grew %d KiB", (int64(heapInuse())-int64(baseHeap))>>10) //nolint:gosec // G115: heap sizes fit int64
	if grew := int64(heapInuse()) - int64(baseHeap); grew > 16<<20 {     //nolint:gosec // G115: heap sizes fit int64
		t.Fatalf("heap grew by %d MiB after %d reset streams", grew>>20, conns*streams)
	}
}
