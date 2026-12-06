package webhook

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/HBTGmbH/hush/internal/config"
	"github.com/HBTGmbH/hush/internal/events"
)

const sec = "0123456789abcdef-secret"

type results struct {
	mu   sync.Mutex
	ok   int
	fail int
}

func (r *results) hook(_ string, ok bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if ok {
		r.ok++
	} else {
		r.fail++
	}
}

func (r *results) get() (int, int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.ok, r.fail
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("timed out")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestGivesUpAfterBackoffSchedule(t *testing.T) {
	t.Parallel()

	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(500)
	}))
	defer srv.Close()
	var res results
	d := NewDispatcher([]config.Webhook{{URL: srv.URL, Secret: sec}})
	d.OnResult = res.hook
	d.SetBackoff([]time.Duration{time.Millisecond, 2 * time.Millisecond})
	d.Handle(context.Background(), events.Event{Type: events.SecretCreated})
	waitFor(t, func() bool { _, f := res.get(); return f == 3 })
	time.Sleep(50 * time.Millisecond)
	d.Close()
	if c := calls.Load(); c != 3 {
		t.Fatalf("attempts = %d, want 1 + len(backoff)", c)
	}
	if ok, fail := res.get(); ok != 0 || fail != 3 {
		t.Fatalf("results ok=%d fail=%d", ok, fail)
	}
}

func TestStatusClassification(t *testing.T) {
	t.Parallel()

	for code, want := range map[int]bool{200: true, 202: true, 204: true, 299: true, 400: false, 401: false, 404: false, 500: false, 503: false} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(code) }))
		var res results
		d := NewDispatcher([]config.Webhook{{URL: srv.URL, Secret: sec}})
		d.OnResult = res.hook
		d.SetBackoff(nil) // no retries
		d.Handle(context.Background(), events.Event{Type: events.SecretViewed})
		waitFor(t, func() bool { ok, fail := res.get(); return ok+fail == 1 })
		d.Close()
		srv.Close()
		if ok, _ := res.get(); (ok == 1) != want {
			t.Errorf("status %d: success=%v", code, ok == 1)
		}
	}
}

func TestPayloadAndHeaders(t *testing.T) {
	t.Parallel()

	type got struct {
		h    http.Header
		body []byte
	}
	ch := make(chan got, 4)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		ch <- got{r.Header.Clone(), b}
	}))
	defer srv.Close()
	d := NewDispatcher([]config.Webhook{{URL: srv.URL, Secret: sec}, {URL: srv.URL + "/two", Secret: "another-secret-16chars"}})
	defer d.Close()
	ts := time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)
	d.Handle(context.Background(), events.Event{Type: events.RequestFulfilled, Time: ts, Actor: "a@b.c", SecretID: "s1", RequestID: "r1",
		IP: "203.0.113.1", UserAgent: "UA", Details: map[string]any{"hasFile": true}})
	a, b := <-ch, <-ch
	for _, g := range []got{a, b} {
		if g.h.Get("Content-Type") != "application/json" || g.h.Get("User-Agent") != "Hush-Webhook/1" {
			t.Fatalf("headers %v", g.h)
		}
		var p Payload
		if err := json.Unmarshal(g.body, &p); err != nil {
			t.Fatal(err)
		}
		if p.ID != g.h.Get(HeaderID) || p.Type != events.RequestFulfilled || !p.CreatedAt.Equal(ts) {
			t.Fatalf("payload %+v", p)
		}
		if p.Data["actor"] != "a@b.c" || p.Data["secretFingerprint"] != events.Fingerprint("s1") || p.Data["requestFingerprint"] != events.Fingerprint("r1") || p.Data["hasFile"] != true {
			t.Fatalf("data %+v", p.Data)
		}
		if _, leak := p.Data["ip"]; leak {
			t.Fatal("IP leaked to webhook")
		}
		if bytes.Contains(g.body, []byte(`"s1"`)) || bytes.Contains(g.body, []byte(`"r1"`)) {
			t.Fatalf("raw ID in webhook payload: %s", g.body)
		}
	}
	if a.h.Get(HeaderID) != b.h.Get(HeaderID) {
		t.Fatal("one event should carry one id to all endpoints")
	}
	if a.h.Get(HeaderSignature) == b.h.Get(HeaderSignature) {
		t.Fatal("endpoints with different secrets got identical signatures")
	}
	// Each endpoint verifies with its own secret only.
	okA := Verify(sec, a.h, a.body, time.Minute, time.Now()) == nil || Verify(sec, b.h, b.body, time.Minute, time.Now()) == nil
	okB := Verify("another-secret-16chars", a.h, a.body, time.Minute, time.Now()) == nil || Verify("another-secret-16chars", b.h, b.body, time.Minute, time.Now()) == nil
	if !okA || !okB {
		t.Fatal("signatures don't verify with their own secrets")
	}
}

func TestVerifyMatrix(t *testing.T) {
	t.Parallel()

	body := []byte(`{"id":"evt_1"}`)
	now := time.Unix(1_800_000_000, 0)
	ts := now.Unix()
	mk := func(id string, ts int64, sig string) http.Header {
		h := http.Header{}
		h.Set(HeaderID, id)
		h.Set(HeaderTimestamp, strconv.FormatInt(ts, 10))
		h.Set(HeaderSignature, sig)
		return h
	}
	good := Sign(sec, "evt_1", ts, body)
	cases := []struct {
		name string
		h    http.Header
		body []byte
		ok   bool
	}{
		{"good", mk("evt_1", ts, good), body, true},
		{"rotated secrets list", mk("evt_1", ts, Sign("old-secret-xxxxxxxx", "evt_1", ts, body)+", "+good), body, true},
		{"within tolerance (past)", mk("evt_1", ts-299, Sign(sec, "evt_1", ts-299, body)), body, true},
		{"within tolerance (future)", mk("evt_1", ts+299, Sign(sec, "evt_1", ts+299, body)), body, true},
		{"stale", mk("evt_1", ts-301, Sign(sec, "evt_1", ts-301, body)), body, false},
		{"future", mk("evt_1", ts+301, Sign(sec, "evt_1", ts+301, body)), body, false},
		{"tampered id", mk("evt_2", ts, good), body, false},
		{"tampered timestamp", mk("evt_1", ts+1, good), body, false},
		{"tampered body", mk("evt_1", ts, good), []byte(`{"id":"evt_2"}`), false},
		{"missing signature", mk("evt_1", ts, ""), body, false},
		{"bare hex without v1=", mk("evt_1", ts, good[3:]), body, false},
		{"uppercase hex", mk("evt_1", ts, "v1="+upper(good[3:])), body, false},
		{"non-numeric timestamp", func() http.Header { h := mk("evt_1", ts, good); h.Set(HeaderTimestamp, "12abc"); return h }(), body, false},
	}
	for _, c := range cases {
		err := Verify(sec, c.h, c.body, 5*time.Minute, now)
		if (err == nil) != c.ok {
			t.Errorf("%s: err=%v", c.name, err)
		}
	}
	// Sign is HMAC-SHA256 over "<id>.<timestamp>.<body>", hex, with a v1= prefix,
	// so it is deterministic and bound to the id and the timestamp.
	mac := hmac.New(sha256.New, []byte(sec))
	mac.Write([]byte("a.1."))
	mac.Write(body)
	want := "v1=" + hex.EncodeToString(mac.Sum(nil))
	first, again := Sign(sec, "a", 1, body), Sign(sec, "a", 1, body)
	if first != want || again != want {
		t.Fatalf("Sign = %q, then %q; want %q", first, again, want)
	}
	if Sign(sec, "a", 2, body) == want {
		t.Fatal("Sign not bound to the timestamp")
	}
	if Sign(sec, "b", 1, body) == want {
		t.Fatal("Sign not bound to the id")
	}
}

func upper(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'a' && c <= 'f' {
			b[i] = c - 32
		}
	}
	return string(b)
}

func TestQueueFullDropsWithoutBlocking(t *testing.T) {
	t.Parallel()

	release := make(chan struct{})
	var served atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		served.Add(1)
		<-release
	}))
	var res results
	d := NewDispatcher([]config.Webhook{{URL: srv.URL, Secret: sec}})
	d.OnResult = res.hook
	d.SetBackoff(nil)
	start := time.Now()
	const n = 3000
	for range n {
		d.Handle(context.Background(), events.Event{Type: events.SecretCreated})
	}
	if el := time.Since(start); el > 2*time.Second {
		t.Fatalf("Handle blocked for %v with a stalled endpoint", el)
	}
	waitFor(t, func() bool { return served.Load() == 4 }) // all workers stuck
	close(release)
	waitFor(t, func() bool { ok, _ := res.get(); return ok >= 4+1024 || len(d.queue) == 0 })
	waitFor(t, func() bool { return len(d.queue) == 0 })
	time.Sleep(50 * time.Millisecond)
	d.Close()
	srv.Close()
	ok, fail := res.get()
	if total := ok + fail; total > 4+1024 || total < 1024 {
		t.Fatalf("delivered %d of %d (queue cap 1024 + 4 in flight)", total, n)
	}
}

func TestCloseCancelsPendingRetriesAndInflight(t *testing.T) {
	t.Parallel()

	block := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/slow" {
			select {
			case <-block:
			case <-r.Context().Done():
			}
			return
		}
		w.WriteHeader(500)
	}))
	defer srv.Close()
	defer close(block)
	var res results
	d := NewDispatcher([]config.Webhook{{URL: srv.URL, Secret: sec}, {URL: srv.URL + "/slow", Secret: sec}})
	d.OnResult = res.hook
	d.SetBackoff([]time.Duration{time.Hour})
	d.Handle(context.Background(), events.Event{Type: events.SecretCreated})
	waitFor(t, func() bool { _, f := res.get(); return f >= 1 })
	done := make(chan struct{})
	go func() { d.Close(); close(done) }()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("Close blocked on a pending retry or in-flight delivery")
	}
}

func TestUnreachableAndInvalidURLs(t *testing.T) {
	t.Parallel()

	var res results
	d := NewDispatcher([]config.Webhook{{URL: "http://127.0.0.1:1/nothing", Secret: sec}, {URL: "http://bad\x7fhost/", Secret: sec}})
	d.OnResult = res.hook
	d.SetBackoff(nil)
	d.Handle(context.Background(), events.Event{Type: events.SecretDeleted})
	waitFor(t, func() bool { _, f := res.get(); return f == 1 })
	d.Close()
	if ok, f := res.get(); ok != 0 || f != 1 { // invalid URL fails before an attempt is recorded
		t.Fatalf("ok=%d fail=%d", ok, f)
	}
}

func TestOnlyWebhookTypesAndUnmarshalableDetails(t *testing.T) {
	t.Parallel()

	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1) }))
	defer srv.Close()
	d := NewDispatcher([]config.Webhook{{URL: srv.URL, Secret: sec}})
	for _, ty := range []events.Type{events.AuthLogin, events.AuthLoginDenied, events.AuthLogout, events.AccessDenied, events.ReceiptViewed, events.SecretFileUploaded} {
		d.Handle(context.Background(), events.Event{Type: ty})
	}
	d.Handle(context.Background(), events.Event{Type: events.SecretCreated, Details: map[string]any{"bad": make(chan int)}})
	time.Sleep(100 * time.Millisecond)
	d.Close()
	if h := hits.Load(); h != 0 {
		t.Fatalf("%d deliveries for non-webhook / unencodable events", h)
	}
}

func TestEventIDsUnique(t *testing.T) {
	t.Parallel()

	seen := map[string]bool{}
	for range 1000 {
		id := newID()
		if seen[id] || len(id) != 36 {
			t.Fatalf("id %q", id)
		}
		seen[id] = true
	}
}
