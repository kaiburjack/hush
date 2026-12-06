package main

import (
	"context"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/HBTGmbH/hush/internal/config"
	"github.com/HBTGmbH/hush/internal/store"
)

// review5 Info: the startup line summarises the configuration (files
// driver, audit output, metrics, webhook count, log level) without URLs.
func TestStartupSummary(t *testing.T) {
	// Not parallel: replaces the global slog default to check no package logs the webhook URL.
	logs := captureLogs(t)
	cfg := testConfig(t, 2*time.Second, 0, 0)
	cfg.Webhooks = []config.Webhook{{URL: "https://hooks.example.com/services/PATHTOKEN?token=QTOKEN", Secret: strings.Repeat("s", 20)}}
	cfg.Metrics.Enabled = true
	r := startRun(t, cfg, testOpts())
	r.signal()
	r.wait(t, 5*time.Second)
	l := logs.String()
	var line string
	for _, s := range strings.Split(l, "\n") {
		if strings.Contains(s, "hush listening") {
			line = s
		}
	}
	for _, f := range []string{"version=dev", "files=disk", "audit=disabled", "metrics=/metrics", "webhooks=1", "log_level=info", "log_format=text", "database=memory"} {
		if !strings.Contains(line, f) {
			t.Errorf("startup line lacks %s: %s", f, line)
		}
	}
	if strings.Contains(l, "PATHTOKEN") || strings.Contains(l, "QTOKEN") || strings.Contains(l, "hooks.example.com") {
		t.Errorf("webhook URL logged:\n%s", l)
	}
}

// slowGetStore makes secret lookups slow and fails the test on any use
// after Close.
type slowGetStore struct {
	*store.Memory
	t       *testing.T
	delay   time.Duration
	closed  atomic.Bool
	inGet   atomic.Int32
	misused atomic.Int32
}

func (s *slowGetStore) Get(ctx context.Context, k store.Kind, id string) (store.Record, error) {
	if k == store.KindSecret {
		s.inGet.Add(1)
		time.Sleep(s.delay) // deliberately ignores ctx
		if s.closed.Load() {
			s.misused.Add(1)
			s.t.Error("store used by a request handler after Close")
		}
	}
	return s.Memory.Get(ctx, k, id)
}

func (s *slowGetStore) Close() error { s.closed.Store(true); return nil }

// review6 L10: phase 3 cuts connections at its deadline, but their handlers
// keep running; the store is closed only once they have finished (within
// the remaining budget).
func TestShutdownWaitsForHandlersBeforeStoreClose(t *testing.T) {
	t.Parallel()

	st := &slowGetStore{Memory: store.NewMemory(), t: t, delay: 2700 * time.Millisecond}
	o := runOpts{openStore: func(config.Database) (store.Store, error) { return st, nil }}
	r := startRun(t, testConfig(t, 3*time.Second, 0, 0), o)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		req, _ := http.NewRequestWithContext(ctx, "GET", "http://"+r.addr+"/api/secrets/AAAAAAAAAAAAAAAAAAAAAA", nil)
		if res, err := http.DefaultClient.Do(req); err == nil {
			_ = res.Body.Close()
		}
	}()
	for st.inGet.Load() == 0 {
		time.Sleep(time.Millisecond)
	}
	r.signal()
	r.wait(t, 6*time.Second)
	if st.misused.Load() != 0 || !st.closed.Load() {
		t.Fatalf("misused=%d closed=%v", st.misused.Load(), st.closed.Load())
	}
}
