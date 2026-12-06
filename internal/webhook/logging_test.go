package webhook

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/HBTGmbH/hush/internal/config"
	"github.com/HBTGmbH/hush/internal/events"
)

type lockedBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuf) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// testLogger returns a debug-level logger (set it as Dispatcher.log) that
// writes to the returned buffer.
func testLogger() (*lockedBuf, *slog.Logger) {
	buf := &lockedBuf{}
	return buf, slog.New(slog.NewTextHandler(buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
}

// review5 H1 + M2 (probe TestZZQueueFullLogsRawURL): a full queue logged
// the raw URL (query token included) once per dropped event. Now logs name
// the hook and its scheme://host only, and one summary line covers the
// interval.
func TestQueueFullLogsNoURLAndIsSummarised(t *testing.T) {
	t.Parallel()

	logs, log := testLogger()
	block := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-block }))
	defer srv.Close()
	u := srv.URL + "/services/PATHTOKENMARK/hook?token=QTOKENMARK"
	d := NewDispatcher([]config.Webhook{{Name: "ops", URL: u, Secret: "0123456789abcdef0123"}})
	d.log = log
	for range 1100 {
		d.Handle(context.Background(), events.Event{Type: events.SecretCreated})
	}
	close(block)
	d.Close()
	out := logs.String()
	for _, m := range []string{"QTOKENMARK", "PATHTOKENMARK"} {
		if strings.Contains(out, m) {
			t.Errorf("LEAK %s in slog:\n%s", m, out)
		}
	}
	if n := strings.Count(out, "webhook delivery problems"); n == 0 || n > 2 {
		t.Errorf("want 1-2 summary lines (first + final flush), got %d:\n%s", n, out)
	}
	if !strings.Contains(out, "hook=ops") || !strings.Contains(out, "host="+srv.URL) {
		t.Errorf("summary should name the hook and host:\n%s", out)
	}
}

// review5 H1 (probe TestZZLogProbe): net/http rewrites userinfo to
// "user:***@" in *url.Error, so the old string-replace redaction missed
// and logged the query token on every retry. Failures now log only the
// error's operation and cause, once per interval.
func TestRetryErrorsLogNoURL(t *testing.T) {
	t.Parallel()

	logs, log := testLogger()
	d := NewDispatcher([]config.Webhook{{URL: "http://hookuser:HOOKPWMARK@127.0.0.1:1/x/PATHMARK?token=HOOKQMARK", Secret: "0123456789abcdef0123"}}) //nolint:gosec // G101: a fake credential, the point of the test
	d.log = log
	d.SetBackoff([]time.Duration{time.Millisecond, time.Millisecond, time.Millisecond})
	d.jitter = nil
	var mu sync.Mutex
	failed := 0
	d.OnOutcome = func(_, o string) {
		mu.Lock()
		defer mu.Unlock()
		if o == "failed" {
			failed++
		}
	}
	for range 5 {
		d.Handle(context.Background(), events.Event{Type: events.SecretCreated})
	}
	waitFor(t, func() bool { mu.Lock(); defer mu.Unlock(); return failed == 5 })
	d.Close()
	out := logs.String()
	for _, m := range []string{"HOOKPWMARK", "HOOKQMARK", "PATHMARK", "hookuser"} {
		if strings.Contains(out, m) {
			t.Errorf("LEAK %s in slog:\n%s", m, out)
		}
	}
	// 5 events x 4 attempts: at most the first line plus the final flush.
	if n := strings.Count(out, "webhook delivery problems"); n == 0 || n > 2 {
		t.Errorf("want 1-2 summary lines, got %d:\n%s", n, out)
	}
	if !strings.Contains(out, "connection refused") || !strings.Contains(out, "hook=webhook-0") {
		t.Errorf("summary should keep the cause and label:\n%s", out)
	}
}

// review5 Info: event details cannot override the payload's reserved keys.
func TestDetailsCannotOverrideReservedKeys(t *testing.T) {
	t.Parallel()

	got := make(chan Payload, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var p Payload
		_ = json.Unmarshal(b, &p)
		got <- p
	}))
	defer srv.Close()
	d := NewDispatcher([]config.Webhook{{URL: srv.URL, Secret: "0123456789abcdef0123"}})
	defer d.Close()
	d.Handle(context.Background(), events.Event{Type: events.SecretCreated, Actor: "alice@example.com", SecretID: "SECRETID1234",
		Details: map[string]any{"actor": "mallory", "secretFingerprint": "forged", "type": "x", "time": "y", "oneTime": true}})
	select {
	case p := <-got:
		if p.Data["actor"] != "alice@example.com" || p.Data["secretFingerprint"] != events.Fingerprint("SECRETID1234") {
			t.Fatalf("reserved keys overridden: %v", p.Data)
		}
		if _, ok := p.Data["type"]; ok {
			t.Fatalf("reserved key added: %v", p.Data)
		}
		if p.Data["oneTime"] != true {
			t.Fatalf("ordinary detail lost: %v", p.Data)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no delivery")
	}
}
