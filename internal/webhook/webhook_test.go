package webhook

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/HBTGmbH/hush/internal/config"
	"github.com/HBTGmbH/hush/internal/events"
)

func TestDeliverySignedAndRetried(t *testing.T) {
	t.Parallel()

	const secret = "0123456789abcdef-secret"
	var calls atomic.Int32
	got := make(chan Payload, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if err := Verify(secret, r.Header, body, 5*time.Minute, time.Now()); err != nil {
			t.Errorf("verify: %v", err)
		}
		if calls.Add(1) < 3 { // fail twice, then succeed
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		var p Payload
		if err := json.Unmarshal(body, &p); err != nil {
			t.Errorf("payload: %v", err)
		}
		got <- p
	}))
	defer srv.Close()

	d := NewDispatcher([]config.Webhook{{URL: srv.URL, Secret: secret}})
	d.SetBackoff([]time.Duration{10 * time.Millisecond, 10 * time.Millisecond, 10 * time.Millisecond})
	defer d.Close()

	d.Handle(context.Background(), events.Event{Type: events.SecretViewed, SecretID: "abc", Actor: "anonymous", Time: time.Now()})
	// Not a webhook event: must be ignored.
	d.Handle(context.Background(), events.Event{Type: events.AuthLogin})

	select {
	case p := <-got:
		if p.Type != events.SecretViewed || p.Data["secretFingerprint"] != events.Fingerprint("abc") || p.Data["secretId"] != nil {
			t.Fatalf("payload: %+v", p)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no successful delivery")
	}
	if c := calls.Load(); c != 3 {
		t.Fatalf("expected 3 attempts, got %d", c)
	}
}

func TestEventFilter(t *testing.T) {
	t.Parallel()

	hit := make(chan string, 4)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var p Payload
		if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
			t.Errorf("payload: %v", err)
		}
		hit <- string(p.Type)
	}))
	defer srv.Close()
	d := NewDispatcher([]config.Webhook{{URL: srv.URL, Secret: "0123456789abcdef", Events: []string{"request.fulfilled"}}})
	defer d.Close()
	d.Handle(context.Background(), events.Event{Type: events.SecretCreated})
	d.Handle(context.Background(), events.Event{Type: events.RequestFulfilled})
	select {
	case typ := <-hit:
		if typ != "request.fulfilled" {
			t.Fatalf("got %s", typ)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timeout")
	}
	select {
	case typ := <-hit:
		t.Fatalf("unexpected extra delivery %s", typ)
	case <-time.After(100 * time.Millisecond):
	}
}

func TestVerifyRejects(t *testing.T) {
	t.Parallel()

	body := []byte(`{"x":1}`)
	now := time.Now()
	h := http.Header{}
	h.Set(HeaderID, "evt_1")
	h.Set(HeaderTimestamp, "1")
	h.Set(HeaderSignature, Sign("s", "evt_1", 1, body))
	if Verify("s", h, body, time.Minute, now) == nil {
		t.Fatal("stale timestamp accepted")
	}
	h.Set(HeaderTimestamp, "") // malformed
	if Verify("s", h, body, time.Minute, now) == nil {
		t.Fatal("bad timestamp accepted")
	}
	ts := now.Unix()
	h.Set(HeaderTimestamp, strconv.FormatInt(ts, 10))
	h.Set(HeaderSignature, Sign("other", "evt_1", ts, body))
	if Verify("s", h, body, time.Minute, now) == nil {
		t.Fatal("wrong secret accepted")
	}
	h.Set(HeaderSignature, Sign("s", "evt_1", ts, body))
	if err := Verify("s", h, body, time.Minute, now); err != nil {
		t.Fatal(err)
	}
	if Verify("s", h, []byte(`{"x":2}`), time.Minute, now) == nil {
		t.Fatal("tampered body accepted")
	}
}

func TestRedirectsAreNotFollowed(t *testing.T) {
	t.Parallel()

	var hits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1) }))
	defer target.Close()
	redir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusTemporaryRedirect)
	}))
	defer redir.Close()
	d := NewDispatcher([]config.Webhook{{URL: redir.URL, Secret: strings.Repeat("s", 16)}})
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, redir.URL, strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := d.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if err := res.Body.Close(); err != nil {
		t.Fatal(err)
	}
	if res.StatusCode != http.StatusTemporaryRedirect || hits.Load() != 0 {
		t.Fatalf("redirect followed: status %d hits %d", res.StatusCode, hits.Load())
	}
}
