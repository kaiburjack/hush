package webhook

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/HBTGmbH/hush/internal/config"
	"github.com/HBTGmbH/hush/internal/events"
)

// Shutdown delivers queued events, drops retries, and reports the count.
func TestShutdownFlushesAndCounts(t *testing.T) {
	t.Parallel()

	var ok, failing atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/fail" {
			failing.Add(1)
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		ok.Add(1)
	}))
	defer srv.Close()
	good := NewDispatcher([]config.Webhook{{URL: srv.URL + "/ok", Secret: "0123456789abcdef"}})
	for range 20 {
		good.Handle(context.Background(), events.Event{Type: events.SecretViewed, Time: time.Now()})
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if n := good.Shutdown(ctx); n != 0 || ok.Load() != 20 {
		t.Fatalf("dropped %d, delivered %d of 20", n, ok.Load())
	}

	bad := NewDispatcher([]config.Webhook{{URL: srv.URL + "/fail", Secret: "0123456789abcdef"}})
	bad.SetBackoff([]time.Duration{time.Minute})
	var outcomes atomic.Int32
	bad.OnOutcome = func(_, o string) {
		if o == "dropped" {
			outcomes.Add(1)
		}
	}
	bad.Handle(context.Background(), events.Event{Type: events.SecretViewed, Time: time.Now()})
	deadline := time.Now().Add(5 * time.Second)
	for bad.retrying.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	start := time.Now()
	if n := bad.Shutdown(ctx); n != 1 || outcomes.Load() != 1 {
		t.Fatalf("dropped %d (outcomes %d), want 1", n, outcomes.Load())
	}
	if time.Since(start) > 2*time.Second {
		t.Fatal("Shutdown waited for the retry backoff")
	}
	// Events after shutdown are dropped and counted, never queued.
	bad.Handle(context.Background(), events.Event{Type: events.SecretViewed, Time: time.Now()})
	if bad.dropped.Load() != 2 {
		t.Fatalf("dropped after shutdown = %d", bad.dropped.Load())
	}
}
