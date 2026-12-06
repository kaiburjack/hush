package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"runtime"
	"testing"

	"github.com/HBTGmbH/hush/internal/config"
	"github.com/HBTGmbH/hush/internal/store"
)

// benchServer is a server on the in-memory store with rate limits off and
// the anonymous size limit raised to the signed-in one, for handler
// benchmarks and the allocation test below.
func benchServer(tb testing.TB) *Server {
	tb.Helper()
	cfg := config.Default()
	cfg.Database.Driver = "memory"
	cfg.Files.Dir = tb.TempDir()
	cfg.RateLimit.Enabled = false
	cfg.Limits.MaxSecretBytesAnonymous = cfg.Limits.MaxSecretBytes
	if err := cfg.Validate(); err != nil {
		tb.Fatal(err)
	}
	srv, err := New(Options{Config: cfg, Store: store.NewMemory(), BaseURL: "http://localhost"})
	if err != nil {
		tb.Fatal(err)
	}
	return srv
}

// createBody is a create request carrying a random envelope of size bytes.
func createBody(tb testing.TB, size int) []byte {
	tb.Helper()
	b, err := json.Marshal(map[string]any{"ciphertext": envelope(false, size), "expiresIn": 3600, "oneTime": true})
	if err != nil {
		tb.Fatal(err)
	}
	return b
}

// serveCreate runs one create request through the full handler chain and
// returns the new secret's ID.
func serveCreate(tb testing.TB, srv *Server, body []byte) string {
	req := httptest.NewRequestWithContext(tb.Context(), http.MethodPost, "/api/secrets", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Hush-Client", "1")
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		tb.Fatalf("create: %d %s", rec.Code, rec.Body.Bytes())
	}
	var out createSecretResp
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		tb.Fatal(err)
	}
	return out.ID
}

var perfSizes = []int{1 << 10, 8 << 10, 32 << 10, 64 << 10, 256 << 10}

// BenchmarkCreateSecret: POST /api/secrets with envelopes of 1 KiB to
// 256 KiB (the throughput and bytes allocated per op should stay flat
// and linear in the size).
func BenchmarkCreateSecret(b *testing.B) {
	for _, size := range perfSizes {
		b.Run(fmt.Sprintf("%dKiB", size>>10), func(b *testing.B) {
			srv := benchServer(b)
			body := createBody(b, size)
			b.SetBytes(int64(len(body)))
			b.ReportAllocs()
			for b.Loop() {
				serveCreate(b, srv, body)
			}
		})
	}
}

// BenchmarkOpenSecret: POST /api/secrets/{id}/open of a one-time secret
// (the create that precedes each open is not timed).
func BenchmarkOpenSecret(b *testing.B) {
	for _, size := range perfSizes {
		b.Run(fmt.Sprintf("%dKiB", size>>10), func(b *testing.B) {
			srv := benchServer(b)
			body := createBody(b, size)
			b.SetBytes(int64(len(body)))
			b.ReportAllocs()
			for b.Loop() {
				b.StopTimer()
				id := serveCreate(b, srv, body)
				b.StartTimer()
				req := httptest.NewRequestWithContext(b.Context(), http.MethodPost, "/api/secrets/"+id+"/open", nil)
				req.Header.Set("X-Hush-Client", "1")
				rec := httptest.NewRecorder()
				srv.ServeHTTP(rec, req)
				if rec.Code != http.StatusOK {
					b.Fatalf("open: %d %s", rec.Code, rec.Body.Bytes())
				}
			}
		})
	}
}

// createAllocBytes returns the bytes one create of an envelope of size
// bytes allocates (the least of a few rounds, so stray allocations of
// other goroutines don't count), and the request body's length.
func createAllocBytes(t *testing.T, srv *Server, size int) (perOp float64, bodyLen int) {
	body := createBody(t, size)
	serveCreate(t, srv, body) // warm up pools and maps
	const rounds, n = 3, 8
	best := -1.0
	var ms0, ms1 runtime.MemStats
	for range rounds {
		runtime.ReadMemStats(&ms0)
		for range n {
			serveCreate(t, srv, body)
		}
		runtime.ReadMemStats(&ms1)
		if d := float64(ms1.TotalAlloc-ms0.TotalAlloc) / n; best < 0 || d < best {
			best = d
		}
	}
	return best, len(body)
}

// The create path's memory work is linear in the payload and small: each
// extra byte of request body costs a bounded number of bytes allocated
// (the body, the decoded string and envelope, the stored record and the
// in-memory store's copy are about 5.5). Reading the body with io.ReadAll,
// decoding it twice through encoding/json's growing Decoder buffers and
// materialising the ciphertext in the strictness scan cost over 13; a
// quadratic step would show as a growing slope between the sizes.
func TestCreateAllocationIsLinear(t *testing.T) {
	// Not parallel: measures process-wide allocation (runtime.ReadMemStats
	// TotalAlloc), which parallel tests would inflate.
	const maxSlope = 8.0
	srv := benchServer(t)
	a1, b1 := createAllocBytes(t, srv, 1<<10)
	a64, b64 := createAllocBytes(t, srv, 64<<10)
	a256, b256 := createAllocBytes(t, srv, 256<<10)
	slope1 := (a64 - a1) / float64(b64-b1)
	slope2 := (a256 - a64) / float64(b256-b64)
	t.Logf("bytes allocated per create: %.0f (1 KiB), %.0f (64 KiB), %.0f (256 KiB); per body byte %.2f, %.2f", a1, a64, a256, slope1, slope2)
	if slope1 > maxSlope || slope2 > maxSlope {
		t.Errorf("create allocates %.1f and %.1f bytes per request byte (1->64 KiB, 64->256 KiB), want at most %.0f", slope1, slope2, maxSlope)
	}
}
