package auth

import (
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/HBTGmbH/hush/internal/config"
	"github.com/HBTGmbH/hush/internal/events"
)

// L5: OIDC discovery runs outside the mutex and only once at a time; a
// failure is remembered for 30 s, during which logins get 502 immediately.
func TestDiscoverySingleflightAndFailureCache(t *testing.T) {
	t.Parallel()

	var hits atomic.Int64
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		time.Sleep(500 * time.Millisecond)
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer idp.Close()
	cfg := config.Default().Auth
	cfg.Enabled, cfg.Issuer, cfg.ClientID = true, idp.URL, "hush"
	a, err := New(cfg, "http://127.0.0.1", func(*http.Request, events.Event) {}, nil)
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	now := time.Now()
	a.clock = func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	mux := http.NewServeMux()
	a.Routes(mux)
	login := func() (int, time.Duration) {
		t0 := time.Now()
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), "GET", "/auth/login", nil))
		return rec.Code, time.Since(t0)
	}

	var wg sync.WaitGroup
	t0 := time.Now()
	for range 6 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if code, _ := login(); code != http.StatusBadGateway {
				t.Errorf("login during outage: %d", code)
			}
		}()
	}
	wg.Wait()
	if d := time.Since(t0); d > 1500*time.Millisecond {
		t.Errorf("6 concurrent logins took %v: discovery is serialised", d)
	}
	if n := hits.Load(); n != 1 {
		t.Errorf("discovery calls = %d, want 1 (singleflight)", n)
	}
	// Within the failure window: immediate 502, no new discovery.
	if code, d := login(); code != http.StatusBadGateway || d > 100*time.Millisecond {
		t.Errorf("cached failure: %d after %v", code, d)
	}
	if n := hits.Load(); n != 1 {
		t.Errorf("discovery retried within the failure window (%d calls)", n)
	}
	// After 30 s it is retried.
	mu.Lock()
	now = now.Add(31 * time.Second)
	mu.Unlock()
	login()
	if n := hits.Load(); n != 2 {
		t.Errorf("discovery calls after the window = %d, want 2", n)
	}
}
