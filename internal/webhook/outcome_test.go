package webhook

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/HBTGmbH/hush/internal/config"
	"github.com/HBTGmbH/hush/internal/events"
)

type outcomes struct {
	mu sync.Mutex
	m  map[string]int
}

func (o *outcomes) add(event, outcome string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.m == nil {
		o.m = map[string]int{}
	}
	o.m[event+"/"+outcome]++
}

func (o *outcomes) get(k string) int {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.m[k]
}

func TestOutcomes(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name   string
		status int
		want   string
	}{
		{"delivered", 204, "secret.viewed/delivered"},
		{"failed after retries", 500, "secret.viewed/failed"},
		{"failed permanently", 400, "secret.viewed/failed"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(tc.status) }))
			defer srv.Close()
			var o outcomes
			d := NewDispatcher([]config.Webhook{{URL: srv.URL, Secret: sec}})
			d.OnOutcome = o.add
			d.SetBackoff([]time.Duration{time.Millisecond})
			d.Handle(context.Background(), events.Event{Type: events.SecretViewed})
			waitFor(t, func() bool { return o.get(tc.want) == 1 })
			time.Sleep(30 * time.Millisecond) // no second outcome for the same delivery
			d.Close()
			o.mu.Lock()
			defer o.mu.Unlock()
			if len(o.m) != 1 {
				t.Fatalf("outcomes %v", o.m)
			}
		})
	}
	t.Run("dropped", func(t *testing.T) {
		t.Parallel()

		release := make(chan struct{})
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { <-release }))
		var o outcomes
		d := NewDispatcher([]config.Webhook{{URL: srv.URL, Secret: sec}})
		d.OnOutcome = o.add
		d.SetBackoff(nil)
		for range 1024 + 4 + 10 {
			d.Handle(context.Background(), events.Event{Type: events.SecretCreated})
		}
		if o.get("secret.created/dropped") == 0 {
			t.Fatal("no dropped outcome with a full queue")
		}
		close(release)
		d.Close()
		srv.Close()
	})
}

// Close accounts for every pending delivery: queued, in flight and waiting
// to retry ones all end as "dropped", and a summary line is logged.
func TestCloseDrainsPendingAsDropped(t *testing.T) {
	t.Parallel()

	block := make(chan struct{})
	var calls sync.WaitGroup
	calls.Add(4)
	var once [4]sync.Once
	var n int
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		i := n
		n++
		mu.Unlock()
		if i < 4 {
			once[i].Do(calls.Done)
		}
		select { // every worker stays busy until Close cancels it
		case <-block:
		case <-r.Context().Done():
		}
	}))
	defer srv.Close()
	defer close(block)
	failing := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(500) }))
	defer failing.Close()

	var o outcomes
	d := NewDispatcher([]config.Webhook{{URL: srv.URL, Secret: sec}})
	d.OnOutcome = o.add
	d.SetBackoff([]time.Duration{time.Hour}) // a failed attempt waits to retry
	const total = 10
	for range total {
		d.Handle(context.Background(), events.Event{Type: events.SecretCreated})
	}
	calls.Wait() // 4 in flight, 6 queued
	d.Close()
	if got := o.get("secret.created/dropped"); got != total {
		t.Fatalf("dropped outcomes = %d, want %d (%v)", got, total, o.m)
	}
	// A delivery waiting in its retry backoff is dropped too.
	var o2 outcomes
	d2 := NewDispatcher([]config.Webhook{{URL: failing.URL, Secret: sec}})
	d2.OnOutcome = o2.add
	d2.SetBackoff([]time.Duration{time.Hour})
	d2.Handle(context.Background(), events.Event{Type: events.SecretViewed})
	time.Sleep(200 * time.Millisecond)
	d2.Close()
	if got := o2.get("secret.viewed/dropped"); got != 1 {
		t.Fatalf("retrying delivery: outcomes %v", o2.m)
	}
	// After Close, new events are dropped, not queued forever.
	d2.Handle(context.Background(), events.Event{Type: events.SecretViewed})
	if got := o2.get("secret.viewed/dropped"); got != 2 {
		t.Fatalf("after close: outcomes %v", o2.m)
	}
}
