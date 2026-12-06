package webhook

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/HBTGmbH/hush/internal/config"
	"github.com/HBTGmbH/hush/internal/events"
)

type attempt struct {
	id, ts, sig string
}

// R3: only network errors, timeouts, 408, 425, 429 and 5xx are retried.
func TestRetryOnlyTransientStatuses(t *testing.T) {
	t.Parallel()

	for status, want := range map[int]int{
		400: 1, 401: 1, 403: 1, 404: 1, 410: 1, 422: 1,
		408: 3, 425: 3, 429: 3, 500: 3, 502: 3, 503: 3,
	} {
		var calls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls.Add(1)
			w.WriteHeader(status)
		}))
		var o outcomes
		d := NewDispatcher([]config.Webhook{{URL: srv.URL, Secret: sec}})
		d.OnOutcome = o.add
		d.SetBackoff([]time.Duration{time.Millisecond, time.Millisecond})
		d.Handle(context.Background(), events.Event{Type: events.SecretViewed})
		waitFor(t, func() bool { return o.get("secret.viewed/failed") == 1 })
		d.Close()
		srv.Close()
		if got := int(calls.Load()); got != want {
			t.Errorf("status %d: %d attempts, want %d", status, got, want)
		}
	}
}

// Same delivery ID on every attempt, fresh timestamp and signature each time.
func TestRetryKeepsIDAndResigns(t *testing.T) {
	t.Parallel()

	var mu sync.Mutex
	var seen []attempt
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, attempt{r.Header.Get(HeaderID), r.Header.Get(HeaderTimestamp), r.Header.Get(HeaderSignature)})
		n := len(seen)
		mu.Unlock()
		if n < 2 {
			w.WriteHeader(503)
		}
	}))
	defer srv.Close()
	var o outcomes
	d := NewDispatcher([]config.Webhook{{URL: srv.URL, Secret: sec}})
	d.OnOutcome = o.add
	d.SetBackoff([]time.Duration{1100 * time.Millisecond}) // the timestamp has 1 s resolution
	d.jitter = nil
	d.Handle(context.Background(), events.Event{Type: events.SecretViewed})
	waitFor(t, func() bool { return o.get("secret.viewed/delivered") == 1 })
	d.Close()
	mu.Lock()
	defer mu.Unlock()
	if len(seen) != 2 || seen[0].id != seen[1].id || seen[0].ts == seen[1].ts || seen[0].sig == seen[1].sig {
		t.Fatalf("attempts %+v", seen)
	}
}

func TestJitterWithin20Percent(t *testing.T) {
	t.Parallel()

	lo, hi := time.Hour, time.Duration(0)
	for range 2000 {
		j := jitter(10 * time.Second)
		lo, hi = min(lo, j), max(hi, j)
	}
	if lo < 8*time.Second || hi > 12*time.Second || hi-lo < 3*time.Second {
		t.Fatalf("jitter range [%v, %v]", lo, hi)
	}
}

func TestRetryAfterParsing(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	h := func(v string) http.Header { return http.Header{"Retry-After": {v}} }
	for v, want := range map[string]time.Duration{
		"7":                             7 * time.Second,
		"99999":                         maxRetryAfter,
		"Sat, 05 Dec 2026 12:00:30 GMT": 30 * time.Second,
		"Sat, 05 Dec 2026 13:00:00 GMT": maxRetryAfter,
		"Sat, 05 Dec 2026 11:00:00 GMT": 0,
	} {
		if got, ok := retryAfter(h(v), now); !ok || got != want {
			t.Errorf("%q -> %v %v, want %v", v, got, ok, want)
		}
	}
	for _, v := range []string{"", "-1", "soon"} {
		if _, ok := retryAfter(h(v), now); ok {
			t.Errorf("%q accepted", v)
		}
	}
}

// Retry-After on 429/503 is honoured (capped at 5 min) but never shortens
// the schedule.
func TestRetryAfterHonoured(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		status int
		ra     string
		want   time.Duration
	}{
		{429, "3", 3 * time.Second},
		{503, "3", 3 * time.Second},
		{503, "600", maxRetryAfter},
		{429, "0", time.Second}, // below the schedule
		{500, "3", time.Second}, // only 429/503
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Retry-After", tc.ra)
			w.WriteHeader(tc.status)
		}))
		d := NewDispatcher([]config.Webhook{{URL: srv.URL, Secret: sec}})
		d.SetBackoff([]time.Duration{time.Second})
		d.jitter = nil
		got := make(chan time.Duration, 1)
		d.OnRetry = func(_ int, delay time.Duration) { got <- delay }
		d.Handle(context.Background(), events.Event{Type: events.SecretViewed})
		select {
		case delay := <-got:
			if delay != tc.want {
				t.Errorf("%d Retry-After %s: delay %v, want %v", tc.status, tc.ra, delay, tc.want)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("no retry scheduled")
		}
		d.Close()
		srv.Close()
	}
}

func TestWebhookTransportIdleTimeout(t *testing.T) {
	t.Parallel()

	d := NewDispatcher(nil)
	defer d.Close()
	if tr, ok := d.client.Transport.(*http.Transport); !ok || tr.IdleConnTimeout != 30*time.Second {
		t.Fatalf("transport %+v", d.client.Transport)
	}
}

// L8: deliveries waiting to retry are capped (with the queue); beyond the
// cap they are dropped and counted instead of piling up goroutines.
func TestRetryBacklogCapped(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(503) }))
	defer srv.Close()
	var o outcomes
	d := NewDispatcher([]config.Webhook{{URL: srv.URL, Secret: sec}})
	d.maxPending = 5
	d.OnOutcome = o.add
	d.SetBackoff([]time.Duration{time.Hour})
	for range 12 {
		d.Handle(context.Background(), events.Event{Type: events.SecretViewed})
	}
	waitFor(t, func() bool { return o.get("secret.viewed/dropped") == 7 })
	if n := d.retrying.Load(); n != 5 {
		t.Fatalf("%d deliveries waiting, want 5", n)
	}
	d.Close()
}
