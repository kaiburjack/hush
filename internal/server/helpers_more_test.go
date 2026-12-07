package server

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"github.com/HBTGmbH/hush/internal/audit"
	"github.com/HBTGmbH/hush/internal/blob"
	"github.com/HBTGmbH/hush/internal/config"
	"github.com/HBTGmbH/hush/internal/events"
	"github.com/HBTGmbH/hush/internal/store"
)

// raw sends a request with an explicit body and content type.
func (e *env) raw(method, path string, body []byte, ct string, headers ...string) resp {
	e.t.Helper()
	req := newRequest(e.t, method, e.ts.URL+path, bytes.NewReader(body))
	if ct != "" {
		req.Header.Set("Content-Type", ct)
	}
	if method != http.MethodGet && method != http.MethodHead {
		req.Header.Set("X-Hush-Client", "1")
	}
	for i := 0; i+1 < len(headers); i += 2 {
		if headers[i+1] == "" {
			req.Header.Del(headers[i])
		} else {
			req.Header.Set(headers[i], headers[i+1])
		}
	}
	return fetch(e.t, e.client, req)
}

// as returns a copy of the env with its own cookie jar (a second browser).
func (e *env) as() *env {
	jar, _ := cookiejar.New(nil)
	c := *e
	c.client = &http.Client{Transport: testTransport, Jar: jar}
	return &c
}

// count counts audit events of type t (matching pred) once the server's
// running handlers have finished: some events (a one-time download's burn)
// are emitted after the client already has the whole response.
func (e *env) count(t events.Type, pred func(events.Event) bool) int {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	e.srv.WaitIdle(ctx)
	cancel()
	n := 0
	for _, ev := range e.audit.events() {
		if ev.Type == t && (pred == nil || pred(ev)) {
			n++
		}
	}
	return n
}

func (e *env) receipt(tok string) receiptResp {
	e.t.Helper()
	var rc receiptResp
	r := e.do("GET", "/api/receipts", nil, "X-Receipt-Token", tok)
	if r.status != 200 {
		e.t.Fatalf("receipt: %d %s", r.status, r.body)
	}
	r.json(&rc)
	return rc
}

func (e *env) open(id string) (openResp, int) {
	e.t.Helper()
	r := e.do("POST", "/api/secrets/"+id+"/open", nil)
	var o openResp
	if r.status == 200 {
		r.json(&o)
	}
	return o, r.status
}

func setNow(t *testing.T, at time.Time) {
	store.Now = func() time.Time { return at }
	t.Cleanup(func() { store.Now = time.Now })
}

// flakyStore wraps a Store and can make individual operations fail.
type flakyStore struct {
	store.Store
	mu      sync.Mutex
	failGet bool
	failAll bool
}

var errFlaky = errors.New("store unavailable")

func (f *flakyStore) set(get, all bool) {
	f.mu.Lock()
	f.failGet, f.failAll = get, all
	f.mu.Unlock()
}

func (f *flakyStore) Get(ctx context.Context, k store.Kind, id string) (store.Record, error) {
	f.mu.Lock()
	fail := f.failGet || f.failAll
	f.mu.Unlock()
	if fail {
		return store.Record{}, errFlaky
	}
	return f.Store.Get(ctx, k, id)
}

func (f *flakyStore) Create(ctx context.Context, r store.Record) error {
	f.mu.Lock()
	fail := f.failAll
	f.mu.Unlock()
	if fail {
		return errFlaky
	}
	return f.Store.Create(ctx, r)
}

func (f *flakyStore) Update(ctx context.Context, k store.Kind, id string, fn store.UpdateFunc) (store.Record, error) {
	f.mu.Lock()
	fail := f.failAll
	f.mu.Unlock()
	if fail {
		return store.Record{}, errFlaky
	}
	return f.Store.Update(ctx, k, id, fn)
}

func (f *flakyStore) Ping(ctx context.Context) error {
	f.mu.Lock()
	fail := f.failAll
	f.mu.Unlock()
	if fail {
		return errFlaky
	}
	return nil
}

// newEnvWith builds an env around a caller-provided store and base URL.
func newEnvWith(t *testing.T, st store.Store, mutate func(*config.Config)) *env {
	t.Helper()
	cfg := config.Default()
	cfg.Database.Driver = "memory"
	cfg.Files.Dir = t.TempDir()
	cfg.RateLimit.Enabled = false
	if mutate != nil {
		mutate(&cfg)
	}
	bl, err := blob.NewDisk(cfg.Files.Dir, testNamer(t))
	if err != nil {
		t.Fatal(err)
	}
	buf := &syncBuf{}
	bus := &events.Bus{}
	bus.Subscribe(audit.New(buf, true))
	ts := httptest.NewUnstartedServer(nil)
	static := fstest.MapFS{"index.html": {Data: []byte("<html><head><title>x</title></head><body></body></html>")}}
	srv, err := New(Options{Config: cfg, Store: st, Blobs: bl, Bus: bus, Static: static, BaseURL: "http://" + ts.Listener.Addr().String()})
	if err != nil {
		t.Fatal(err)
	}
	ts.Config.Handler = srv
	ts.Start()
	t.Cleanup(ts.Close)
	jar, _ := cookiejar.New(nil)
	return &env{t: t, ts: ts, srv: srv, st: st, blobs: bl, audit: buf, client: &http.Client{Transport: testTransport, Jar: jar}}
}
